import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { chromium } from "playwright-core";

const UI_ROOT = path.resolve(import.meta.dirname, "..");
const REPO_ROOT = path.resolve(UI_ROOT, "..");
const DIST_DIR = path.join(UI_ROOT, "dist");
const DIST_INDEX = path.join(DIST_DIR, "index.html");
const ARTIFACTS_DIR = path.join(UI_ROOT, ".audit-artifacts", "pc-live");
const REPORT_PATH = path.join(ARTIFACTS_DIR, "report.json");

const DAEMON_BIN = path.join(REPO_ROOT, "target", "debug", "diskreted.exe");
const CTL_BIN = path.join(REPO_ROOT, "target", "debug", "diskrete-ctl.exe");
const DESKTOP_BIN = path.join(REPO_ROOT, "src-tauri", "target", "debug", "diskrete-desktop.exe");

fs.rmSync(ARTIFACTS_DIR, { recursive: true, force: true });
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// Helpers: Bencode + valid v1 .torrent builder
// ---------------------------------------------------------------------------
function bencode(val) {
  if (typeof val === "number") return Buffer.from(`i${Math.trunc(val)}e`, "ascii");
  if (Buffer.isBuffer(val)) return Buffer.concat([Buffer.from(`${val.length}:`, "ascii"), val]);
  if (typeof val === "string") {
    const b = Buffer.from(val, "utf8");
    return Buffer.concat([Buffer.from(`${b.length}:`, "ascii"), b]);
  }
  if (Array.isArray(val)) {
    return Buffer.concat([Buffer.from("l"), ...val.map(bencode), Buffer.from("e")]);
  }
  if (val && typeof val === "object") {
    const keys = Object.keys(val).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    const parts = [Buffer.from("d")];
    for (const k of keys) {
      parts.push(bencode(k), bencode(val[k]));
    }
    parts.push(Buffer.from("e"));
    return Buffer.concat(parts);
  }
  throw new Error(`Unsupported bencode type: ${typeof val}`);
}

function buildSingleFileTorrent(name, payload, pieceLength = 16384, announce = "http://127.0.0.1:9/announce") {
  const pieces = [];
  for (let off = 0; off < payload.length; off += pieceLength) {
    const slice = payload.subarray(off, Math.min(off + pieceLength, payload.length));
    pieces.push(crypto.createHash("sha1").update(slice).digest());
  }
  const info = {
    length: payload.length,
    name,
    "piece length": pieceLength,
    pieces: Buffer.concat(pieces),
  };
  const infoHash = crypto.createHash("sha1").update(bencode(info)).digest("hex");
  const torrentBytes = bencode({
    announce,
    info,
  });
  return { torrentBytes, infoHash };
}

function makeMp4Payload(sizeBytes = 65536, marker = 0x41) {
  const buf = Buffer.alloc(sizeBytes, marker);
  // Minimal ISO BMFF ftyp box header so magic-byte inspection sees MP4
  const ftyp = Buffer.from([
    0x00, 0x00, 0x00, 0x18,
    0x66, 0x74, 0x79, 0x70, // "ftyp"
    0x69, 0x73, 0x6f, 0x6d, // "isom"
    0x00, 0x00, 0x02, 0x00,
    0x69, 0x73, 0x6f, 0x6d,
    0x6d, 0x70, 0x34, 0x31,
  ]);
  ftyp.copy(buf, 0);
  // Unique tail byte variation per 16 KiB block for Range checks
  for (let i = 0; i < sizeBytes; i += 256) {
    buf[Math.max(24, i)] = (i >> 8) & 0xff;
  }
  return buf;
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
};

const results = [];
const screenshots = [];
const spawnedPids = new Set();
let shotSeq = 0;

function record(part, id, pass, detail, evidence = undefined) {
  results.push({
    part,
    id,
    pass: Boolean(pass),
    detail: String(detail),
    ...(evidence ? { evidence } : {}),
  });
  console.log(`[${pass ? "PASS" : "FAIL"}] ${part} :: ${id} -> ${String(detail).slice(0, 140)}`);
}

async function runCheck(part, id, fn, pageForFailShot = null) {
  try {
    const out = await fn();
    const pass = out && typeof out === "object" && "pass" in out ? Boolean(out.pass) : Boolean(out);
    const detail = out && typeof out === "object" && "detail" in out ? out.detail : pass ? "ok" : "failed";
    const evidence = out && typeof out === "object" ? out.evidence : undefined;
    let shot;
    if (!pass && pageForFailShot) {
      shot = await capture(pageForFailShot, `${part}-${id}-fail`);
    }
    record(part, id, pass, detail, shot ? { ...(evidence || {}), screenshot: shot } : evidence);
  } catch (err) {
    let shot;
    if (pageForFailShot) {
      shot = await capture(pageForFailShot, `${part}-${id}-err`);
    }
    record(
      part,
      id,
      false,
      `EXCEPTION: ${err instanceof Error ? err.message : String(err)}`,
      shot ? { screenshot: shot } : undefined,
    );
  }
}

async function capture(page, label) {
  shotSeq += 1;
  const safe = label.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").slice(0, 72);
  const filename = `${String(shotSeq).padStart(2, "0")}-${safe}.png`;
  const full = path.join(ARTIFACTS_DIR, filename);
  try {
    await page.screenshot({ path: full, fullPage: false, animations: "disabled", timeout: 10000 });
    screenshots.push(filename);
    return filename;
  } catch (err) {
    return `screenshot-failed:${err instanceof Error ? err.message : String(err)}`;
  }
}

async function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function findOpenssl() {
  const candidates = [
    "openssl",
    "C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
    "C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe",
  ];
  for (const c of candidates) {
    try {
      execFileSync(c, ["version"], { stdio: "ignore", windowsHide: true });
      return c;
    } catch {
      // continue
    }
  }
  return null;
}

function generateProxyCert(certDir) {
  const openssl = findOpenssl();
  if (!openssl) return null;
  const keyPath = path.join(certDir, "proxy-key.pem");
  const certPath = path.join(certDir, "proxy-cert.pem");
  try {
    execFileSync(
      openssl,
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1,DNS:localhost",
      ],
      { stdio: "ignore", windowsHide: true },
    );
    return {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath),
    };
  } catch {
    return null;
  }
}

function startProxyServer(daemonPort, proxyPort, tlsCreds) {
  const useHttps = Boolean(tlsCreds);
  const proto = useHttps ? "https" : "http";
  const handler = (req, res) => {
    const reqUrl = new URL(req.url || "/", `${proto}://127.0.0.1:${proxyPort}`);
    const pathname = reqUrl.pathname;

    if (pathname.startsWith("/api/") || pathname === "/pair") {
      const headers = { ...req.headers };
      headers.host = `127.0.0.1:${daemonPort}`;
      if (headers.origin) headers.origin = `https://127.0.0.1:${daemonPort}`;
      if (headers.referer) headers.referer = `https://127.0.0.1:${daemonPort}${pathname}`;

      const proxyReq = https.request(
        {
          hostname: "127.0.0.1",
          port: daemonPort,
          path: reqUrl.pathname + reqUrl.search,
          method: req.method,
          headers,
          rejectUnauthorized: false,
        },
        (proxyRes) => {
          const outHeaders = { ...proxyRes.headers };
          if (!useHttps && outHeaders["set-cookie"]) {
            const rewrite = (v) => v.replace(/;\s*Secure\b/gi, "");
            outHeaders["set-cookie"] = Array.isArray(outHeaders["set-cookie"])
              ? outHeaders["set-cookie"].map(rewrite)
              : rewrite(outHeaders["set-cookie"]);
          }
          res.writeHead(proxyRes.statusCode || 502, outHeaders);
          proxyRes.pipe(res);
        },
      );
      proxyReq.on("error", (err) => {
        if (!res.headersSent) res.writeHead(502, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ code: "proxy_error", error: err.message }));
      });
      req.pipe(proxyReq);
      return;
    }

    const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    let fullPath = path.resolve(DIST_DIR, relPath);
    if (
      !fullPath.startsWith(path.resolve(DIST_DIR)) ||
      !fs.existsSync(fullPath) ||
      fs.statSync(fullPath).isDirectory()
    ) {
      fullPath = DIST_INDEX;
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    fs.createReadStream(fullPath).pipe(res);
  };

  const server = useHttps ? https.createServer(tlsCreds, handler) : http.createServer(handler);
  server.on("upgrade", (req, clientSocket, head) => {
    clientSocket.pause();
    const reqUrl = new URL(req.url || "/", `${proto}://127.0.0.1:${proxyPort}`);
    const upstream = tls.connect(
      { host: "127.0.0.1", port: daemonPort, rejectUnauthorized: false },
      () => {
        const headerLines = [`${req.method || "GET"} ${reqUrl.pathname}${reqUrl.search} HTTP/1.1`];
        for (const [rawKey, rawVal] of Object.entries(req.headers)) {
          if (rawVal === undefined) continue;
          const keyLower = rawKey.toLowerCase();
          let val = Array.isArray(rawVal) ? rawVal.join(", ") : String(rawVal);
          if (keyLower === "host") val = `127.0.0.1:${daemonPort}`;
          else if (keyLower === "origin") val = `https://127.0.0.1:${daemonPort}`;
          headerLines.push(`${rawKey}: ${val}`);
        }
        upstream.write(`${headerLines.join("\r\n")}\r\n\r\n`);
        if (head && head.length > 0) upstream.write(head);
        clientSocket.resume();
        clientSocket.pipe(upstream);
        upstream.pipe(clientSocket);
      },
    );
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(proxyPort, "127.0.0.1", () => resolve({ server, proto }));
  });
}

function httpsJson(port, method, apiPath, body = undefined, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: apiPath,
        method,
        rejectUnauthorized: false,
        headers: {
          Host: `127.0.0.1:${port}`,
          ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const rawBuf = Buffer.concat(chunks);
          let json = null;
          try {
            json = JSON.parse(rawBuf.toString("utf8"));
          } catch {
            // binary or plain text
          }
          resolve({ status: res.statusCode || 0, headers: res.headers, rawBuf, json });
        });
      },
    );
    req.setTimeout(8000, () => req.destroy(new Error("request timeout")));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function waitForDaemonHealth(port, proc, logs) {
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`diskreted exited early (${proc.exitCode}): ${logs.join("")}`);
    }
    try {
      const r = await httpsJson(port, "GET", "/api/v1/health");
      if (r.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for diskreted HTTPS health on 127.0.0.1:${port}`);
}

async function waitForCdp(cdpPort, proc, logs) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`diskrete-desktop exited early (${proc.exitCode}): ${logs.join("")}`);
    }
    const ok = await new Promise((resolve) => {
      const req = http.get(
        { hostname: "127.0.0.1", port: cdpPort, path: "/json/version", timeout: 1000 },
        (res) => {
          res.resume();
          resolve(res.statusCode === 200);
        },
      );
      req.on("error", () => resolve(false));
      req.on("timeout", () => {
        req.destroy();
        resolve(false);
      });
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

async function launchBrowser() {
  for (const attempt of [
    { label: "channel:msedge", opts: { headless: true, channel: "msedge" } },
    { label: "channel:chrome", opts: { headless: true, channel: "chrome" } },
    { label: "bundled-chromium", opts: { headless: true } },
  ]) {
    try {
      const browser = await chromium.launch(attempt.opts);
      return { browser, label: attempt.label };
    } catch {
      // next
    }
  }
  throw new Error("Could not launch any Chromium browser");
}

function killPidTree(pid) {
  if (!pid) return;
  try {
    execFileSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
  } catch {
    // already exited
  }
}

function cleanupOrphanedTestDaemons(tempMarker) {
  try {
    const psCmd = `Get-CimInstance Win32_Process | Where-Object { ($_.Name -eq 'diskreted.exe' -or $_.Name -eq 'diskrete-desktop.exe') -and $_.CommandLine -like '*${tempMarker}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
    execFileSync("powershell", ["-NoProfile", "-Command", psCmd], { stdio: "ignore", windowsHide: true });
  } catch {
    // ignore
  }
}

// ===========================================================================
// MAIN
// ===========================================================================
const tempMarker = `diskrete-p2-${Date.now()}`;
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), `${tempMarker}-`));
const meta = {
  generatedAt: new Date().toISOString(),
  tempRoot,
  httpsProxyMode: "unknown",
  binaries: {
    daemonExists: fs.existsSync(DAEMON_BIN),
    ctlExists: fs.existsSync(CTL_BIN),
    desktopExists: fs.existsSync(DESKTOP_BIN),
  },
  daemonConsoleErrors: [],
  daemonPageErrors: [],
  desktopConsoleErrors: [],
  desktopPageErrors: [],
  desktopCspViolations: [],
};

let daemonProc = null;
let desktopProc = null;
let proxyServer = null;
let browser = null;
let cdpBrowser = null;

try {
  // -------------------------------------------------------------------------
  // PART A: Real diskreted.exe + HTTPS + Real NTFS Hardlinks + Named Pipe CLI
  // -------------------------------------------------------------------------
  console.log("=== PART A: Real diskreted.exe + HTTPS + NTFS + Named Pipe CLI ===");
  const dataDir = path.join(tempRoot, "daemon-data");
  const downloadsDir = path.join(tempRoot, "downloads");
  const clusterADir = path.join(downloadsDir, "cluster-a");
  const clusterBDir = path.join(downloadsDir, "cluster-b");
  const createSrcDir = path.join(downloadsDir, "create-src");
  const certDir = path.join(tempRoot, "certs");
  const pwFile = path.join(tempRoot, "remote_password.txt");
  for (const d of [dataDir, downloadsDir, clusterADir, clusterBDir, createSrcDir, certDir]) {
    fs.mkdirSync(d, { recursive: true });
  }

  // Real NTFS payload + hardlink sibling
  const sharedPayload = makeMp4Payload(65536, 0x42);
  const clusterAFile = path.join(clusterADir, "shared-media.mp4");
  const clusterBFile = path.join(clusterBDir, "shared-media.mp4");
  fs.writeFileSync(clusterAFile, sharedPayload);
  fs.linkSync(clusterAFile, clusterBFile); // genuine NTFS hardlink!
  const { torrentBytes: sharedTorrentBytes, infoHash: sharedInfoHash } = buildSingleFileTorrent(
    "shared-media.mp4",
    sharedPayload,
  );

  // Create-torrent source file & orphan file
  fs.writeFileSync(path.join(createSrcDir, "readme.txt"), Buffer.alloc(32768, 0x55));
  const orphanPath = path.join(downloadsDir, "unowned-orphan.tmp");
  fs.writeFileSync(orphanPath, Buffer.alloc(16384, 0x3c));

  const password = "phase2-live-admin-password";
  fs.writeFileSync(pwFile, `${password}\n`, { encoding: "utf8", mode: 0o600 });

  const daemonPort = await findFreePort();
  const btListenPort = await findFreePort();
  const proxyPort = await findFreePort();

  const daemonLogs = [];
  daemonProc = spawn(
    DAEMON_BIN,
    [
      "--data-dir", dataDir,
      "--save-root", downloadsDir,
      "--compartment-mode", "clearnet",
      "--lan-ip", "127.0.0.1",
      "--lan-port", String(daemonPort),
      "--listen-port", String(btListenPort),
      "--password-file", pwFile,
    ],
    { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
  );
  if (daemonProc.pid) spawnedPids.add(daemonProc.pid);
  daemonProc.stdout.on("data", (d) => daemonLogs.push(d.toString("utf8")));
  daemonProc.stderr.on("data", (d) => daemonLogs.push(d.toString("utf8")));

  await waitForDaemonHealth(daemonPort, daemonProc, daemonLogs);
  const tlsCreds = generateProxyCert(certDir);
  const startedProxy = await startProxyServer(daemonPort, proxyPort, tlsCreds);
  proxyServer = startedProxy.server;
  meta.httpsProxyMode = startedProxy.proto;
  const baseUrl = `${startedProxy.proto}://127.0.0.1:${proxyPort}`;
  console.log(`Real daemon ready at https://127.0.0.1:${daemonPort} | Proxy: ${baseUrl}`);

  const launched = await launchBrowser();
  browser = launched.browser;
  meta.browserChannel = launched.label;

  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    ignoreHTTPSErrors: true,
  });
  const page = await ctx.newPage();
  let allowExpected401 = false;
  let allowExpected409 = false;
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const t = msg.text();
      if (allowExpected401 && t.includes("401")) return;
      if (allowExpected409 && t.includes("409")) return;
      meta.daemonConsoleErrors.push(t);
    }
  });
  page.on("pageerror", (e) => meta.daemonPageErrors.push(String(e)));

  // A1: HTTPS cross-origin QR rejection
  await runCheck("PartA-Daemon", "https-cross-origin-qr-guard", async () => {
    await page.goto(baseUrl, { waitUntil: "networkidle" });
    if (meta.httpsProxyMode !== "https") {
      return { pass: false, detail: "Skipped HTTPS guard verification: openssl unavailable, fell back to HTTP proxy" };
    }
    await page.getByTestId("switch-auth-qr").click();
    const qrInput = page.locator('input[type="url"], input[type="text"], textarea').first();
    await qrInput.fill(`https://evil.example.com:8443/pair?fp=${"ab".repeat(32)}#deadbeef`);
    await page.waitForTimeout(200);
    const errText = (await page.getByTestId("pair-error-banner").textContent().catch(() => "")) || "";
    const spkiVis = await page.getByTestId("spki-verify-box").isVisible().catch(() => false);
    return {
      pass: /cross-origin|blocked/i.test(errText) && !spkiVis,
      detail: `proto=https err="${errText}" spkiShown=${spkiVis}`,
    };
  }, page);

  // A2: Real auth (401 -> admin -> Live WS inside collapsed details)
  await runCheck("PartA-Daemon", "auth-and-live-ws", async () => {
    await page.goto(baseUrl, { waitUntil: "networkidle" });
    allowExpected401 = true;
    await page.getByLabel("Remote Password").fill("definitely-wrong-pw");
    await page.getByRole("button", { name: "Sign In" }).click();
    await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 5000 });
    allowExpected401 = false;

    await page.getByLabel("Remote Password").fill(password);
    await page.getByRole("button", { name: "Sign In" }).click();
    await page.getByTestId("app-shell").waitFor({ state: "visible", timeout: 10000 });

    const details = page.getByTestId("sb-network-details");
    if ((await details.getAttribute("open")) === null) {
      await details.locator("summary").click();
    }
    await page.waitForFunction(
      () => document.querySelector('[data-testid="ws-state-badge"]')?.textContent?.trim() === "Live",
      undefined,
      { timeout: 10000 },
    );
    const cookies = await ctx.cookies();
    const hasSecureCookie = cookies.some((c) => c.secure);
    await capture(page, "live-01-authenticated-shell");
    return {
      pass: true,
      detail: `ws=Live, proto=${meta.httpsProxyMode}, cookieCount=${cookies.length}, hasSecureCookie=${hasSecureCookie}`,
    };
  }, page);

  // Direct API admin token for deterministic backend assertions
  const loginRes = await httpsJson(daemonPort, "POST", "/api/v1/auth/login", { password });
  const adminToken = loginRes.json?.raw_token || "";
  const authHeader = { Authorization: `Bearer ${adminToken}` };

  // A3: Real QR ticket generation, secret wipe, and /pair redemption
  await runCheck("PartA-Daemon", "qr-ticket-generate-and-redeem", async () => {
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });
    await page.getByTestId("open-phone-qr-btn").click();
    await page.getByTestId("generate-qr-btn").click();
    await page.getByTestId("qr-ticket-box").waitFor({ state: "visible", timeout: 5000 });
    const qrSvg = await page.getByTestId("qr-code-svg").isVisible().catch(() => false);
    const pairUrl = (await page.getByTestId("qr-active-pairing-url").textContent().catch(() => "")) || "";
    const fpText = (await page.getByTestId("qr-spki-fingerprint").textContent().catch(() => "")) || "";
    await page.getByRole("dialog").first().getByRole("button", { name: /Close/i }).first().click().catch(() => page.keyboard.press("Escape"));
    await page.waitForTimeout(150);
    await page.getByTestId("open-phone-qr-btn").click();
    await page.waitForTimeout(150);
    const wiped = !(await page.getByTestId("qr-ticket-box").isVisible().catch(() => false));
    await page.keyboard.press("Escape");

    // Mint a ticket via API and redeem its fragment code via POST /pair
    const ticketRes = await httpsJson(daemonPort, "POST", "/api/v1/auth/pair-qr", { scope: "ReadOnly" }, authHeader);
    const code = ticketRes.json?.code || "";
    const pairRes = code ? await httpsJson(daemonPort, "POST", "/pair", { code }) : { status: 0, json: {} };
    const redeemedScope = pairRes.json?.scope || "";
    return {
      pass: qrSvg && wiped && pairRes.status === 200 && redeemedScope === "ReadOnly",
      detail: `qrSvg=${qrSvg} spkiLen=${fpText.trim().length} urlHasPair=${pairUrl.includes("/pair")} wiped=${wiped} redeemStatus=${pairRes.status} scope=${redeemedScope}`,
    };
  }, page);

  // A4: Real CreateTorrentModal
  await runCheck("PartA-Daemon", "create-torrent-modal-real", async () => {
    await page.getByRole("button", { name: /^Downloads$/i }).first().click();
    await page.getByTestId("columns-picker-btn").click();
    await page.getByTestId("open-create-torrent-btn").click();
    await page.getByTestId("create-source-path-input").waitFor({ state: "visible", timeout: 4000 });
    await page.getByTestId("create-source-path-input").fill(createSrcDir);
    const submitBtn = page.locator('dialog[open] button[type="submit"], dialog[open] button:has-text("Create Torrent")').last();
    await submitBtn.click();
    await page.waitForTimeout(1000);
    const dlgText = (await page.locator("dialog[open]").first().textContent().catch(() => "")) || "";
    const ok = /created|info.?hash|saved|\.torrent/i.test(dlgText);
    await capture(page, "live-02-create-torrent");
    await page.keyboard.press("Escape").catch(() => {});
    return { pass: ok, detail: `resultSnippet="${dlgText.replace(/\s+/g, " ").trim().slice(0, 110)}"` };
  }, page);

  // A5: Add real NTFS hardlinked torrents (cluster-a & cluster-b), Inspect, Scan, Range Stream, Cluster Safety & Unlink
  let torrentAId = null;
  let torrentBId = null;
  await runCheck("PartA-Daemon", "add-real-ntfs-hardlinked-pair", async () => {
    const b64 = sharedTorrentBytes.toString("base64");
    const rA = await httpsJson(daemonPort, "POST", "/api/v1/torrents", {
      torrent_base64: b64,
      save_path: clusterADir,
      start_paused: true,
    }, authHeader);
    // Note: same info_hash cannot usually be added twice in a single client; check response!
    torrentAId = rA.json?.id ?? rA.json?.torrent_id ?? null;
    if (torrentAId) {
      await httpsJson(daemonPort, "POST", `/api/v1/torrents/${torrentAId}/recheck`, {}, authHeader);
    }
    // Create a second distinct torrent pointing to the SAME NTFS hardlinked file via a different info dict (piece length 32768)
    const { torrentBytes: bytesB } = buildSingleFileTorrent("shared-media.mp4", sharedPayload, 32768);
    const rB = await httpsJson(daemonPort, "POST", "/api/v1/torrents", {
      torrent_base64: bytesB.toString("base64"),
      save_path: clusterBDir,
      start_paused: true,
    }, authHeader);
    torrentBId = rB.json?.id ?? rB.json?.torrent_id ?? null;
    if (torrentBId) {
      await httpsJson(daemonPort, "POST", `/api/v1/torrents/${torrentBId}/recheck`, {}, authHeader);
    }
    await page.waitForTimeout(1200);
    return {
      pass: Boolean(torrentAId && torrentBId),
      detail: `torrentAId=${torrentAId} (HTTP ${rA.status}), torrentBId=${torrentBId} (HTTP ${rB.status}), infoHashA=${sharedInfoHash.slice(0, 12)}`,
    };
  }, page);

  await runCheck("PartA-Daemon", "inspect-scan-and-http-range-stream", async () => {
    if (!torrentAId) return { pass: false, detail: "Skipped: torrentAId missing" };
    // Ensure recheck finished
    await page.waitForTimeout(500);
    const row = page.getByTestId(`torrent-row-${torrentAId}`);
    await row.waitFor({ state: "visible", timeout: 5000 });
    await row.click({ position: { x: 160, y: 18 } });
    await page.getByTestId("inspector-panel").waitFor({ state: "visible", timeout: 4000 });
    await page.getByTestId("inspector-tab-files").click();
    await page.waitForTimeout(350);

    const inspRes = await httpsJson(daemonPort, "POST", `/api/v1/torrents/${torrentAId}/inspect/0`, {}, authHeader);
    const scanRes = await httpsJson(daemonPort, "POST", `/api/v1/torrents/${torrentAId}/scan/0`, {}, authHeader);
    const streamRes = await httpsJson(
      daemonPort,
      "GET",
      `/api/v1/torrents/${torrentAId}/stream/0`,
      undefined,
      { ...authHeader, Range: "bytes=0-1023" },
    );
    const byteMatch =
      streamRes.rawBuf.length === 1024 &&
      streamRes.rawBuf.equals(sharedPayload.subarray(0, 1024));
    const nosniff = String(streamRes.headers["x-content-type-options"] || "").toLowerCase() === "nosniff";
    const acceptRanges = String(streamRes.headers["accept-ranges"] || "").toLowerCase() === "bytes";
    const cr = String(streamRes.headers["content-range"] || "");
    await capture(page, "live-03-inspector-files");
    return {
      pass: inspRes.status === 200 && scanRes.status === 200 && streamRes.status === 206 && byteMatch && nosniff && acceptRanges,
      detail: `inspect=${inspRes.status} scan=${scanRes.status} stream=${streamRes.status} bytes=${streamRes.rawBuf.length} match=${byteMatch} nosniff=${nosniff} acceptRanges=${acceptRanges} cr="${cr}"`,
    };
  }, page);

  await runCheck("PartA-Daemon", "ntfs-hardlink-cluster-detect-and-safe-unlink", async () => {
    if (!torrentAId || !torrentBId) return { pass: false, detail: "Skipped: missing hardlinked torrent IDs" };
    await page.getByTestId("inspector-tab-overview").click();
    await page.waitForTimeout(250);
    await page.getByTestId("cluster-refresh-btn").click().catch(() => {});
    await page.waitForTimeout(400);
    const clusterApi = await httpsJson(daemonPort, "GET", `/api/v1/torrents/${torrentAId}/cluster`, undefined, authHeader);
    const siblingCount = clusterApi.json?.linked_siblings?.length || 0;
    const siblingBadge = await page.getByTestId("cluster-sibling-count-badge").isVisible().catch(() => false);
    await capture(page, "live-04-ntfs-cluster-overview");

    // Attempt DELETE with delete_files=true and no delete_mode -> expect 409 linked_cluster_conflict
    const conflictRes = await httpsJson(daemonPort, "DELETE", `/api/v1/torrents/${torrentAId}?delete_files=true`, undefined, authHeader);
    const got409 = conflictRes.status === 409 && conflictRes.json?.code === "linked_cluster_conflict";

    // Also verify UI opens ClusterDeleteModal
    await page.getByTestId(`row-actions-menu-btn-${torrentAId}`).click().catch(() => {});
    await page.waitForTimeout(100);
    allowExpected409 = true;
    await page.locator('[role="menuitem"]', { hasText: /Remove \+ Delete Files/i }).click().catch(() => {});
    await page.waitForTimeout(350);
    allowExpected409 = false;
    const modalOpened = await page.getByTestId("cluster-delete-form").isVisible().catch(() => false);
    let siblingIntact = false;
    if (modalOpened) {
      await page.getByTestId("cluster-delete-mode-unlink").click().catch(() => {});
      await page.getByTestId("cluster-delete-submit-btn").click();
      await page.waitForTimeout(450);
      siblingIntact = fs.existsSync(clusterBFile);
    }
    return {
      pass: siblingCount >= 1 && siblingBadge && got409 && modalOpened && siblingIntact,
      detail: `siblingCount=${siblingCount} badge=${siblingBadge} conflict409=${got409} modal=${modalOpened} siblingIntact=${siblingIntact}`,
    };
  }, page);

  // A6: Real Windows adapters, DPAPI vault, Leak Self-Test, Debug Logs, Orphan Sweeper, Trackers, Updates
  await runCheck("PartA-Daemon", "windows-adapters-and-dpapi-vault", async () => {
    const netRes = await httpsJson(daemonPort, "GET", "/api/v1/admin/network", undefined, authHeader);
    const secRes = await httpsJson(daemonPort, "GET", "/api/v1/admin/secrets", undefined, authHeader);
    const ifaceCount = netRes.json?.detected_interfaces?.length ?? 0;
    const vaultInfo = JSON.stringify(secRes.json || {}).slice(0, 100);
    return {
      pass: netRes.status === 200 && secRes.status === 200 && ifaceCount >= 1,
      detail: `net=${netRes.status} ifaces=${ifaceCount} secrets=${secRes.status} vault=${vaultInfo}`,
    };
  });

  await runCheck("PartA-Daemon", "leak-self-test-live-verdicts", async () => {
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });
    await page.getByTestId("open-leak-test-btn").click();
    await page.locator("dialog[open]").first().waitFor({ state: "visible", timeout: 4000 });
    await page.locator("dialog[open]").first().getByRole("button", { name: /Run|Re-run/i }).first().click();
    await page.getByTestId("leak-report").waitFor({ state: "visible", timeout: 8000 });
    const overall = (await page.getByTestId("leak-test-overall").textContent().catch(() => "")) || "";
    const stepTexts = await page.locator('[data-testid^="leak-badge-"]').allTextContents();
    await capture(page, "live-05-leak-self-test");
    await page.keyboard.press("Escape").catch(() => {});
    return { pass: overall.trim().length > 0, detail: `overall="${overall.trim()}" steps=[${stepTexts.join(", ")}]` };
  }, page);

  await runCheck("PartA-Daemon", "debug-logs-real-file-on-disk", async () => {
    await page.getByTestId("open-debug-logs-btn").click();
    await page.getByTestId("debug-mode-toggle").waitFor({ state: "visible", timeout: 4000 });
    await page.getByTestId("debug-mode-toggle").click();
    await page.waitForTimeout(1600);
    const dataFiles = fs.readdirSync(dataDir);
    const hasLog = dataFiles.some((f) => /log/i.test(f));
    await page.getByTestId("debug-logs-refresh-btn").click().catch(() => {});
    await page.getByTestId("debug-logs-search-input").fill("api");
    await page.getByTestId("debug-logs-search-input").fill("");
    await page.getByTestId("debug-logs-clear-btn").click().catch(() => {});
    await page.getByTestId("debug-mode-toggle").click();
    await page.waitForTimeout(200);
    await page.getByTestId("close-debug-logs-btn").click();
    return { pass: hasLog, detail: `dataDirFiles=[${dataFiles.join(", ")}]` };
  }, page);

  await runCheck("PartA-Daemon", "orphan-sweeper-quarantine-on-disk", async () => {
    await page.getByTestId("settings-tool-orphan-sweeper-btn").click();
    await page.getByTestId("orphan-scan-btn").click();
    await page.getByTestId("orphan-scan-results").waitFor({ state: "visible", timeout: 5000 });
    const listText = (await page.getByTestId("orphan-entries-list").textContent().catch(() => "")) || "";
    const foundOrphan = listText.includes("unowned-orphan.tmp");
    await page.getByTestId("orphan-mode-quarantine").click();
    await page.getByTestId("orphan-confirm-checkbox").check();
    await page.getByTestId("orphan-sweep-submit-btn").click();
    await page.getByTestId("orphan-sweep-result").waitFor({ state: "visible", timeout: 5000 });
    const qDir = path.join(downloadsDir, ".diskrete-quarantine");
    const moved = !fs.existsSync(orphanPath) && fs.existsSync(qDir);
    await page.keyboard.press("Escape").catch(() => {});
    return { pass: foundOrphan && moved, detail: `foundOrphan=${foundOrphan} movedToQuarantine=${moved}` };
  }, page);

  await runCheck("PartA-Daemon", "updates-url-blur-validation-and-tracker-policy", async () => {
    await page.getByRole("tab", { name: /Updates/i }).click();
    const urlInp = page.getByTestId("updates-manifest-url-input");
    await urlInp.waitFor({ state: "visible", timeout: 4000 });
    await urlInp.fill("http://insecure.example.com/feed.json");
    await urlInp.blur();
    await page.waitForTimeout(150);
    const urlErr = await page.getByTestId("updates-manifest-url-error").isVisible().catch(() => false);
    await page.getByTestId("updates-discard-btn").click().catch(() => {});

    // Tracker policy persistence via real daemon API
    const putPol = await httpsJson(
      daemonPort,
      "PUT",
      "/api/v1/trackers/policies",
      { policies: [{ domain: "tracker.example.org", target_ratio: 1.5, max_seed_time_mins: null, max_upload_kib_s: 256, max_download_kib_s: null }] },
      authHeader,
    );
    const getPol = await httpsJson(daemonPort, "GET", "/api/v1/trackers/policies", undefined, authHeader);
    const persisted = (getPol.json?.policies || []).some((p) => p.domain === "tracker.example.org");
    return { pass: urlErr && putPol.status === 200 && persisted, detail: `urlErrOnBlur=${urlErr} putPolicy=${putPol.status} persisted=${persisted}` };
  }, page);

  // A7: Real Named Pipe CLI (diskrete-ctl.exe)
  await runCheck("PartA-Daemon", "named-pipe-cli-status-and-list", async () => {
    const statusOut = execFileSync(CTL_BIN, ["--data-dir", dataDir, "--json", "status"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 8000,
    });
    const listOut = execFileSync(CTL_BIN, ["--data-dir", dataDir, "--json", "list"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 8000,
    });
    const statusJson = JSON.parse(statusOut);
    const listJson = JSON.parse(listOut);
    const count = Array.isArray(listJson) ? listJson.length : listJson?.torrents?.length ?? -1;
    return {
      pass: Boolean(statusJson && statusJson.stats !== undefined && count >= 1),
      detail: `statusOk=${Boolean(statusJson.stats)} listedTorrents=${count}`,
    };
  });

  await ctx.close();
  await browser.close();
  browser = null;

  // -------------------------------------------------------------------------
  // PART B: Real Native Windows Tauri v2 Desktop App (WebView2)
  // -------------------------------------------------------------------------
  console.log("=== PART B: Real Native Windows Tauri v2 Desktop App (WebView2) ===");
  const desktopDataDir = path.join(tempRoot, "desktop-data");
  const desktopDownloadsDir = path.join(tempRoot, "desktop-downloads");
  const secondTorrentPath = path.join(tempRoot, "second-deeplink.torrent");
  fs.mkdirSync(desktopDataDir, { recursive: true });
  fs.mkdirSync(desktopDownloadsDir, { recursive: true });

  const desktopPayload = makeMp4Payload(65536, 0x33);
  const desktopMediaPath = path.join(desktopDownloadsDir, "desktop-seed.mp4");
  fs.writeFileSync(desktopMediaPath, desktopPayload);
  const { torrentBytes: desktopTorrentBytes } = buildSingleFileTorrent("desktop-seed.mp4", desktopPayload);
  const { torrentBytes: secondTorrentBytes } = buildSingleFileTorrent(
    "second-deeplink.bin",
    Buffer.alloc(32768, 0x77),
  );
  fs.writeFileSync(secondTorrentPath, secondTorrentBytes);

  const cdpPort = await findFreePort();
  const desktopLogs = [];
  desktopProc = spawn(DESKTOP_BIN, [], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      BT_DATA_DIR: desktopDataDir,
      BT_SAVE_ROOT: desktopDownloadsDir,
      BT_DISKRETED_BIN: DAEMON_BIN,
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${cdpPort}`,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (desktopProc.pid) spawnedPids.add(desktopProc.pid);
  desktopProc.stdout.on("data", (d) => desktopLogs.push(d.toString("utf8")));
  desktopProc.stderr.on("data", (d) => desktopLogs.push(d.toString("utf8")));

  const cdpReady = await waitForCdp(cdpPort, desktopProc, desktopLogs);
  meta.desktopCdpReady = cdpReady;
  if (!cdpReady) {
    record("PartB-Desktop", "webview2-cdp-connect", false, `CDP did not bind on 127.0.0.1:${cdpPort}. Logs: ${desktopLogs.join("").slice(0, 200)}`);
  } else {
    cdpBrowser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
    const dCtx = cdpBrowser.contexts()[0];
    let dPage = dCtx.pages()[0];
    const deadline = Date.now() + 10000;
    while (!dPage && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 200));
      dPage = dCtx.pages()[0];
    }
    if (!dPage) throw new Error("No WebView2 page found over CDP");

    dPage.on("console", (msg) => {
      if (msg.type() === "error") meta.desktopConsoleErrors.push(msg.text());
    });
    dPage.on("pageerror", (e) => meta.desktopPageErrors.push(String(e)));
    await dPage.addInitScript(() => {
      document.addEventListener("securitypolicyviolation", (e) => {
        window.__cspViolations = window.__cspViolations || [];
        window.__cspViolations.push(`${e.violatedDirective}: ${e.blockedURI}`);
      });
    });
    await dPage.waitForLoadState("domcontentloaded", { timeout: 10000 });
    await dPage.waitForTimeout(1500);

    // B1: Verify native IPC bridge & DesktopUi scope
    await runCheck("PartB-Desktop", "native-ipc-bridge-env", async () => {
      const env = await dPage.evaluate(async () => {
        if (!window.__BT_DESKTOP_BRIDGE__) return { missing: true };
        return window.__BT_DESKTOP_BRIDGE__.getEnvironment();
      });
      return {
        pass: env && env.isLocalIpc === true && env.scope === "DesktopUi",
        detail: JSON.stringify(env),
      };
    }, dPage);

    // B2: Complete FirstRunWizard if shown -> reach app-shell
    await runCheck("PartB-Desktop", "first-run-and-app-shell", async () => {
      const wiz = dPage.getByTestId("wizard-step-1");
      if (await wiz.isVisible({ timeout: 3000 }).catch(() => false)) {
        const skipBtn = dPage.getByRole("button", { name: /Skip for Now/i });
        if (await skipBtn.isVisible().catch(() => false)) {
          await skipBtn.click();
        }
      }
      await dPage.getByTestId("app-shell").waitFor({ state: "visible", timeout: 10000 });
      await capture(dPage, "desktop-01-shell");
      return { pass: true, detail: `app-shell rendered at ${dPage.url()}` };
    }, dPage);

    // B3: Add real torrent via DesktopBridge IPC, confirm bt://delta-sync & Show in Folder + overlay check in real WebView2
    let deskTorrentId = null;
    await runCheck("PartB-Desktop", "ipc-add-torrent-and-row-menu-webview2", async () => {
      const addResp = await dPage.evaluate(
        async ({ b64, savePath }) => {
          return window.__BT_DESKTOP_BRIDGE__.request({
            method: "POST",
            path: "/api/v1/torrents",
            body: { torrent_base64: b64, save_path: savePath, start_paused: true },
          });
        },
        { b64: desktopTorrentBytes.toString("base64"), savePath: desktopDownloadsDir },
      );
      deskTorrentId = addResp?.data?.id ?? addResp?.data?.torrent_id ?? null;
      if (!deskTorrentId) return { pass: false, detail: `Add failed: ${JSON.stringify(addResp)}` };
      await dPage.getByTestId(`torrent-row-${deskTorrentId}`).waitFor({ state: "visible", timeout: 8000 });
      await dPage.getByTestId(`torrent-row-${deskTorrentId}`).click({ position: { x: 160, y: 18 } });
      await dPage.getByTestId("inspector-panel").waitFor({ state: "visible", timeout: 5000 });
      await dPage.getByTestId(`row-actions-menu-btn-${deskTorrentId}`).click();
      await dPage.waitForTimeout(200);
      await capture(dPage, "desktop-02-row-menu-inspector");

      const menuCheck = await dPage.evaluate((tid) => {
        const menu = document.querySelector(`[data-testid="row-actions-menu-${tid}"]`);
        if (!menu) return { found: false };
        const items = [...menu.querySelectorAll('[role="menuitem"]')].map((m) => (m.textContent || "").trim());
        const mr = menu.getBoundingClientRect();
        const insp = document.querySelector('[data-testid="inspector-panel"]');
        const ir = insp ? insp.getBoundingClientRect() : null;
        const overlapY = ir && mr.bottom > ir.top ? Math.round(mr.bottom - ir.top) : 0;
        const tbl = document.querySelector(".torrent-table-panel");
        const tr = tbl ? tbl.getBoundingClientRect() : null;
        const clipBottom = tr && mr.bottom > tr.bottom ? Math.round(mr.bottom - tr.bottom) : 0;
        return { found: true, hasShowInFolder: items.some((t) => /Show in Folder/i.test(t)), items, overlapY, clipBottom };
      }, deskTorrentId);
      await dPage.keyboard.press("Escape").catch(() => {});
      return {
        pass: menuCheck.found && menuCheck.hasShowInFolder,
        detail: `showInFolder=${menuCheck.hasShowInFolder} overlapY=${menuCheck.overlapY}px clipBottom=${menuCheck.clipBottom}px (WebView2)`,
        evidence: menuCheck,
      };
    }, dPage);

    // B4: Test diskrete-stream custom URI scheme inside real WebView2
    await runCheck("PartB-Desktop", "custom-stream-protocol-webview2", async () => {
      if (!deskTorrentId) return { pass: false, detail: "Skipped: deskTorrentId missing" };
      const streamInfo = await dPage.evaluate(async (tid) => {
        const url = window.__BT_DESKTOP_BRIDGE__.resolveStreamUrl(tid, 0, "");
        let fetchResult = "untested";
        try {
          const r = await fetch(url, { headers: { Range: "bytes=0-63" } });
          fetchResult = `HTTP ${r.status}`;
        } catch (e) {
          fetchResult = `blocked:${e instanceof Error ? e.message : String(e)}`;
        }
        return { url, fetchResult, csp: window.__cspViolations || [] };
      }, deskTorrentId);
      meta.desktopCspViolations = streamInfo.csp;
      return {
        pass: streamInfo.url.startsWith("http://diskrete-stream.localhost/"),
        detail: `url=${streamInfo.url} fetchFromJs=${streamInfo.fetchResult} cspCount=${streamInfo.csp.length}`,
        evidence: streamInfo,
      };
    }, dPage);

    // B5: Desktop-only UI controls (Close-to-tray, Browse..., Open Log Folder, MigrationWizard)
    await runCheck("PartB-Desktop", "desktop-only-ui-surfaces", async () => {
      await dPage.getByRole("button", { name: "Settings" }).click();
      await dPage.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });
      await dPage.getByRole("tab", { name: /Appearance/i }).click();
      const trayChk = dPage.getByTestId("pref-close-to-tray");
      const trayVis = await trayChk.isVisible().catch(() => false);
      if (trayVis) {
        await trayChk.click();
        await dPage.waitForTimeout(150);
        await trayChk.click();
      }
      await dPage.getByRole("tab", { name: /Downloads & Folders/i }).click();
      const pickBtn = await dPage.getByTestId("settings-pick-folder-btn").isVisible().catch(() => false);
      await dPage.getByTestId("open-debug-logs-btn").click();
      await dPage.getByTestId("debug-logs-open-folder-btn").waitFor({ state: "visible", timeout: 4000 });
      const openLogBtn = await dPage.getByTestId("debug-logs-open-folder-btn").isVisible().catch(() => false);
      await dPage.getByTestId("close-debug-logs-btn").click();
      await dPage.getByRole("tab", { name: /Downloads & Folders/i }).click().catch(() => {});
      await dPage.getByTestId("open-migration-wizard-btn").scrollIntoViewIfNeeded().catch(() => {});
      const migBtn = await dPage.getByTestId("open-migration-wizard-btn").isVisible().catch(() => false);
      if (migBtn) {
        await dPage.getByTestId("open-migration-wizard-btn").click();
        await dPage.waitForTimeout(250);
        await capture(dPage, "desktop-03-migration-wizard");
        await dPage.getByTestId("migration-close-btn").click().catch(() => dPage.keyboard.press("Escape"));
      }
      return {
        pass: trayVis && pickBtn && openLogBtn,
        detail: `closeToTray=${trayVis} pickFolder=${pickBtn} openLogFolder=${openLogBtn} migrationWizardBtn=${migBtn}`,
      };
    }, dPage);

    // B6: Single-instance deep-link forwarding
    await runCheck("PartB-Desktop", "single-instance-deeplink-forwarding", async () => {
      const fwdExit = await new Promise((resolve) => {
        const p2 = spawn(DESKTOP_BIN, [secondTorrentPath], {
          cwd: REPO_ROOT,
          env: {
            ...process.env,
            BT_DATA_DIR: desktopDataDir,
            BT_SAVE_ROOT: desktopDownloadsDir,
            BT_DISKRETED_BIN: DAEMON_BIN,
          },
          stdio: "ignore",
          windowsHide: true,
        });
        const t = setTimeout(() => {
          killPidTree(p2.pid);
          resolve("timeout");
        }, 8000);
        p2.on("exit", (code) => {
          clearTimeout(t);
          resolve(code);
        });
      });
      await dPage.waitForTimeout(1000);
      const stillAlive = desktopProc.exitCode === null;
      return {
        pass: fwdExit === 0 && stillAlive,
        detail: `secondInstanceExit=${fwdExit}, primaryStillAlive=${stillAlive}`,
      };
    }, dPage);
  }
} finally {
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  const report = {
    ...meta,
    total: results.length,
    passed,
    failed,
    screenshots,
    results,
  };
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  console.log(`\nPHASE 2 PC LIVE DONE: ${passed}/${results.length} passed, ${failed} failed.`);
  console.log(`Report: ${REPORT_PATH}`);

  if (cdpBrowser) await cdpBrowser.close().catch(() => {});
  if (browser) await browser.close().catch(() => {});
  if (proxyServer) await new Promise((r) => proxyServer.close(() => r()));
  for (const pid of spawnedPids) killPidTree(pid);
  cleanupOrphanedTestDaemons(tempMarker);
  await new Promise((r) => setTimeout(r, 400));
  try {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  } catch {
    // Windows may briefly hold handle on exiting process
  }
}
