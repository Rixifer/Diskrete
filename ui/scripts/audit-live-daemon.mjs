import { spawn } from "node:child_process";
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
const ARTIFACTS_DIR = path.join(UI_ROOT, ".audit-artifacts", "live");
const REPORT_PATH = path.join(ARTIFACTS_DIR, "report.json");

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

function resolveDaemonBinary() {
  if (process.env.DISKRETE_DAEMON_BIN) {
    return path.resolve(process.env.DISKRETE_DAEMON_BIN);
  }
  const exeName = process.platform === "win32" ? "diskreted.exe" : "diskreted";
  const debugBin = path.join(REPO_ROOT, "target", "debug", exeName);
  if (fs.existsSync(debugBin)) return debugBin;
  const releaseBin = path.join(REPO_ROOT, "target", "release", exeName);
  if (fs.existsSync(releaseBin)) return releaseBin;
  return debugBin;
}

const DAEMON_BIN = resolveDaemonBinary();
if (!fs.existsSync(DAEMON_BIN)) {
  console.error(
    `Missing compiled diskreted binary at ${DAEMON_BIN}.\nRun: cargo build -p bt-app --bin diskreted --locked --offline`,
  );
  process.exit(1);
}
if (!fs.existsSync(DIST_INDEX)) {
  console.error(`Missing ${DIST_INDEX}.\nRun: pnpm --dir ui build`);
  process.exit(1);
}

fs.rmSync(ARTIFACTS_DIR, { recursive: true, force: true });
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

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

async function launchBrowser() {
  const attempts = [];
  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH) {
    attempts.push({
      label: `executablePath(${process.env.PLAYWRIGHT_EXECUTABLE_PATH})`,
      opts: { headless: true, executablePath: process.env.PLAYWRIGHT_EXECUTABLE_PATH },
    });
  }
  attempts.push(
    { label: "channel:msedge", opts: { headless: true, channel: "msedge" } },
    { label: "channel:chrome", opts: { headless: true, channel: "chrome" } },
    { label: "bundled-chromium", opts: { headless: true } },
  );

  let lastErr = null;
  for (const attempt of attempts) {
    try {
      const browser = await chromium.launch(attempt.opts);
      return { browser, channel: attempt.label };
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(
    `Failed to launch any Chromium browser (${attempts.map((a) => a.label).join(", ")}): ${
      lastErr instanceof Error ? lastErr.message : String(lastErr)
    }`,
  );
}

async function waitForDaemonHealth(daemonPort, childRef, logs) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (childRef.exitCode !== null) {
      throw new Error(
        `diskreted exited early with code ${childRef.exitCode}.\nLogs:\n${logs.join("")}`,
      );
    }
    const ok = await new Promise((resolve) => {
      const req = https.request(
        {
          hostname: "127.0.0.1",
          port: daemonPort,
          path: "/api/v1/health",
          method: "GET",
          rejectUnauthorized: false,
          headers: { Host: `127.0.0.1:${daemonPort}` },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode === 200);
        },
      );
      req.setTimeout(1000, () => req.destroy());
      req.on("error", () => resolve(false));
      req.end();
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(
    `Timed out waiting for diskreted HTTPS health on 127.0.0.1:${daemonPort}.\nLogs:\n${logs.join("")}`,
  );
}

function sanitizeSetCookie(headerValue) {
  const rewrite = (v) => v.replace(/;\s*Secure\b/gi, "");
  return Array.isArray(headerValue) ? headerValue.map(rewrite) : rewrite(headerValue);
}

function startProxyServer(daemonPort, proxyPort) {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${proxyPort}`);
    const pathname = reqUrl.pathname;

    if (pathname.startsWith("/api/") || pathname === "/pair") {
      const headers = { ...req.headers };
      headers.host = `127.0.0.1:${daemonPort}`;
      if (headers.origin) {
        headers.origin = `https://127.0.0.1:${daemonPort}`;
      }
      if (headers.referer) {
        headers.referer = `https://127.0.0.1:${daemonPort}${pathname}`;
      }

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
          if (outHeaders["set-cookie"]) {
            outHeaders["set-cookie"] = sanitizeSetCookie(outHeaders["set-cookie"]);
          }
          res.writeHead(proxyRes.statusCode || 502, outHeaders);
          proxyRes.pipe(res);
        },
      );
      proxyReq.on("error", (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { "Content-Type": "application/json" });
        }
        res.end(JSON.stringify({ code: "proxy_error", error: err.message }));
      });
      req.pipe(proxyReq);
      return;
    }

    // Serve real ui/dist/ static bundle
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
  });

  server.on("upgrade", (req, clientSocket, head) => {
    clientSocket.pause();
    const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${proxyPort}`);
    const upstream = tls.connect(
      {
        host: "127.0.0.1",
        port: daemonPort,
        rejectUnauthorized: false,
      },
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
    server.listen(proxyPort, "127.0.0.1", () => resolve(server));
  });
}

const checks = [];
const screenshots = [];

function record(id, pass, detail, evidence = undefined) {
  checks.push({ id, pass: Boolean(pass), detail, ...(evidence ? { evidence } : {}) });
}

async function capture(page, filename) {
  const full = path.join(ARTIFACTS_DIR, filename);
  await page.screenshot({ path: full, fullPage: false });
  screenshots.push(filename);
  return filename;
}

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "diskrete-live-qa-"));
const dataDir = path.join(tempRoot, "data");
const downloadsDir = path.join(tempRoot, "downloads");
const pwFile = path.join(tempRoot, "remote_password.txt");
const logs = [];
let daemonProc = null;
let proxyServer = null;
let browser = null;

try {
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(downloadsDir, { recursive: true });
  const sampleFile = path.join(downloadsDir, "sample-asset.bin");
  const orphanFile = path.join(downloadsDir, "unowned-orphan.tmp");
  fs.writeFileSync(sampleFile, Buffer.alloc(256 * 1024, 0x5a));
  fs.writeFileSync(orphanFile, Buffer.alloc(16 * 1024, 0x3c));
  const password = "live-qa-password-2026";
  fs.writeFileSync(pwFile, `${password}\n`, { encoding: "utf8", mode: 0o600 });

  const daemonPort = await findFreePort();
  const btListenPort = await findFreePort();
  const proxyPort = await findFreePort();

  daemonProc = spawn(
    DAEMON_BIN,
    [
      "--data-dir",
      dataDir,
      "--save-root",
      downloadsDir,
      "--compartment-mode",
      "clearnet",
      "--lan-ip",
      "127.0.0.1",
      "--lan-port",
      String(daemonPort),
      "--listen-port",
      String(btListenPort),
      "--password-file",
      pwFile,
    ],
    {
      cwd: REPO_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    },
  );
  daemonProc.stdout.on("data", (d) => logs.push(d.toString("utf8")));
  daemonProc.stderr.on("data", (d) => logs.push(d.toString("utf8")));

  await waitForDaemonHealth(daemonPort, daemonProc, logs);
  proxyServer = await startProxyServer(daemonPort, proxyPort);
  const baseUrl = `http://127.0.0.1:${proxyPort}`;

  const launched = await launchBrowser();
  browser = launched.browser;
  const channel = launched.channel;

  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  let allowExpected401 = false;

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const text = msg.text();
      if (allowExpected401 && text.includes("401")) return;
      consoleErrors.push(text);
    }
  });
  page.on("pageerror", (err) => {
    pageErrors.push(err instanceof Error ? err.message : String(err));
  });
  page.on("response", (res) => {
    const status = res.status();
    if (status >= 400) {
      if (allowExpected401 && status === 401 && res.url().endsWith("/api/v1/auth/login")) {
        return;
      }
      failedRequests.push(`${status} ${res.url()}`);
    }
  });

  // 1. Wrong password check, then valid sign-in + Live WebSocket connection
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  allowExpected401 = true;
  await page.getByLabel("Remote Password").fill("definitely-wrong-password");
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("pair-error-banner").waitFor({ state: "visible" });
  allowExpected401 = false;

  await page.getByLabel("Remote Password").fill(password);
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("app-shell").waitFor({ state: "visible" });

  // Handle FirstRunWizard if triggered on fresh state
  const wizardVisible = await page
    .getByTestId("first-run-wizard")
    .isVisible()
    .catch(() => false);
  if (wizardVisible) {
    await page.getByRole("button", { name: "Next" }).click();
    await page.getByTestId("wizard-step-2").waitFor({ state: "visible" });
    await page.getByRole("button", { name: "Next" }).click();
    await page.getByTestId("wizard-step-3").waitFor({ state: "visible" });
    await page.getByRole("button", { name: /Finish Setup|Save/i }).click();
    await page.getByTestId("first-run-wizard").waitFor({ state: "hidden" });
  }

  const netDetails = page.getByTestId("sb-network-details");
  if (await netDetails.isVisible().catch(() => false)) {
    if ((await netDetails.getAttribute("open")) === null) {
      await netDetails.locator("summary").click();
    }
  }
  await page.getByTestId("ws-state-badge").waitFor({ state: "visible" });
  try {
    await page.waitForFunction(
      () => document.querySelector('[data-testid="ws-state-badge"]')?.textContent?.trim() === "Live",
      undefined,
      { timeout: 10_000 },
    );
  } catch (err) {
    const wsText = await page.getByTestId("ws-state-badge").textContent().catch(() => null);
    await capture(page, "live-00-ws-debug.png").catch(() => undefined);
    throw new Error(
      `WebSocket did not reach Live (wsText=${JSON.stringify(wsText)}, failedRequests=${JSON.stringify(failedRequests)}, consoleErrors=${JSON.stringify(consoleErrors)}): ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const initShot = await capture(page, "live-01-initial.png");
  record("live-auth-and-websocket", true, "Signed in and reached Live WebSocket state", initShot);

  // 2. Create a real torrent from sample-asset.bin & start seeding immediately
  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("open-create-torrent-btn").click();
  await page.getByTestId("create-torrent-modal").waitFor({ state: "visible" });
  await page.getByTestId("create-source-path-input").fill(sampleFile);
  await page.getByTestId("create-start-seeding-checkbox").check();
  await page.getByTestId("submit-create-torrent-btn").click();
  await page.getByTestId("create-result-card").waitFor({ state: "visible" });
  await page.getByTestId("create-seeded-badge").waitFor({ state: "visible" });
  await page.locator('[data-testid="create-torrent-modal"] button[aria-label^="Close"]').click();

  await page.locator(".torrent-row").first().waitFor({ state: "visible" });
  const seededShot = await capture(page, "live-02-created-seeding.png");
  const rowCount = await page.locator(".torrent-row").count();
  record(
    "live-create-torrent-and-seed",
    rowCount >= 1,
    `Created real .torrent and observed ${rowCount} row(s) in queue`,
    seededShot,
  );

  // 3. Inspect all 5 tabs against real diskreted responses
  await page.locator(".torrent-row").first().click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  await page.getByTestId("cluster-safety-section").waitFor({ state: "visible" });
  await page.getByTestId("cluster-standalone-badge").waitFor({ state: "visible" });

  await page.getByRole("tab", { name: /Files & Stream/i }).click();
  await page.locator(".file-entry-card").first().waitFor({ state: "visible" });
  await page.getByRole("tab", { name: "Peers" }).click();
  await page.getByTestId("inspector-encrypted-peers").waitFor({ state: "visible" });
  await page.getByRole("tab", { name: /Trackers/i }).click();
  await page.getByTestId("inspector-trackers-pane").waitFor({ state: "visible" });
  await page.getByRole("tab", { name: "Pieces" }).click();
  await page.getByRole("tab", { name: "Overview" }).click();
  const inspectorShot = await capture(page, "live-03-inspector-live.png");
  record("live-inspector-5-tabs-and-cluster", true, "All 5 live Inspector tabs loaded", inspectorShot);

  // 4. Open TrackerManagerModal against real daemon
  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("open-tracker-manager-btn").click();
  await page.getByTestId("tracker-manager-modal").waitFor({ state: "visible" });
  await page.getByTestId("tracker-summary-pane").waitFor({ state: "visible" });
  await page.getByTestId("tracker-tab-policies").click();
  await page.getByTestId("tracker-policies-pane").waitFor({ state: "visible" });
  const tmShot = await capture(page, "live-04-tracker-manager.png");
  await page.locator('[data-testid="tracker-manager-modal"] button[aria-label^="Close"]').click();
  record("live-tracker-manager", true, "Tracker summary and policies loaded from daemon", tmShot);

  // 5. Visit all 8 Settings tabs + real Lifecycle & Updates status + Orphan dry-run scan
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByTestId("settings-view").waitFor({ state: "visible" });
  for (const label of [
    "Privacy & Network",
    "Downloads & Folders",
    "Speed & Queue",
    "Remote Access & Pairing",
    "Automation",
    "Appearance",
    "Updates",
    "All Settings",
  ]) {
    await page.getByRole("tab", { name: label }).click();
    await page.waitForTimeout(40);
  }
  await page.getByRole("tab", { name: "Updates" }).click();
  await page.getByTestId("updates-current-version").waitFor({ state: "visible" });
  const updatesShot = await capture(page, "live-05-settings-updates.png");

  await page.getByRole("tab", { name: "Automation" }).click();
  await page.getByTestId("open-orphan-sweeper-btn").click();
  await page.getByTestId("orphan-scan-btn").click();
  await page.getByTestId("orphan-scan-results").waitFor({ state: "visible" });
  const orphanText = await page.getByTestId("orphan-scan-results").textContent();
  const orphanDetected = Boolean(orphanText?.includes("unowned-orphan.tmp"));
  const orphanShot = await capture(page, "live-06-orphan-scan.png");
  await page.locator('.modal-card button[aria-label^="Close"]').first().click();

  record(
    "live-settings-updates-and-real-orphan-scan",
    orphanDetected,
    JSON.stringify({ orphanDetected }),
    orphanShot,
  );
  void updatesShot;

  // 6. Real Phone Pairing QR & Leak Self-Test
  await page.getByRole("tab", { name: "Privacy & Network" }).click();
  await page.getByTestId("open-phone-qr-btn").click();
  await page.getByTestId("generate-qr-btn").click();
  await page.getByTestId("qr-ticket-box").waitFor({ state: "visible" });
  const qrShot = await capture(page, "live-07-phone-pairing.png");
  await page.locator('.modal-card button[aria-label^="Close"]').first().click();

  await page.getByTestId("open-leak-test-btn").click();
  await page.getByRole("button", { name: "Run Leak Self-Test" }).click();
  await page.getByTestId("leak-test-overall").waitFor({ state: "visible" });
  const leakShot = await capture(page, "live-08-leak-test.png");
  await page.locator('.modal-card button[aria-label^="Close"]').first().click();
  record("live-qr-pairing-and-leak-test", true, "Real QR ticket and leak test completed", qrShot);
  void leakShot;

  // 7. Pause, resume, and remove the created torrent cleanly
  await page.getByRole("button", { name: /^Downloads$/i }).first().click();
  await page.getByTestId("sidebar-filter-all").click();
  const inspVisible = await page.getByTestId("inspector-panel").isVisible().catch(() => false);
  if (!inspVisible) {
    await page.locator(".torrent-row").first().click();
    await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  }
  await page.locator('[data-testid="inspector-panel"] button', { hasText: "Pause" }).click();
  await page.locator('[data-testid="inspector-panel"] button', { hasText: "Resume" }).waitFor({ state: "visible" });
  await page.locator('[data-testid="inspector-panel"] button', { hasText: "Resume" }).click();
  await page.locator('[data-testid="inspector-panel"] button', { hasText: "Pause" }).waitFor({ state: "visible" });
  await page.locator('[data-testid="inspector-panel"] button', { hasText: /^Remove$/ }).click();
  await page.getByTestId("torrent-empty-state").waitFor({ state: "visible" });

  record(
    "live-pause-resume-remove",
    true,
    "Paused, resumed, and removed live torrent cleanly",
  );
  record(
    "live-zero-console-network-or-daemon-errors",
    consoleErrors.length === 0 &&
      pageErrors.length === 0 &&
      failedRequests.length === 0 &&
      daemonProc.exitCode === null,
    JSON.stringify({
      channel,
      consoleErrors,
      pageErrors,
      failedRequests,
      daemonAlive: daemonProc.exitCode === null,
    }),
  );
} finally {
  if (browser) {
    await browser.close().catch(() => undefined);
  }
  if (proxyServer) {
    await new Promise((resolve) => proxyServer.close(() => resolve())).catch(() => undefined);
  }
  if (daemonProc && daemonProc.exitCode === null) {
    daemonProc.kill("SIGTERM");
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (daemonProc && daemonProc.exitCode === null) {
          daemonProc.kill("SIGKILL");
        }
        resolve();
      }, 3000);
      daemonProc.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  fs.rmSync(tempRoot, { recursive: true, force: true });
}

const passed = checks.filter((c) => c.pass).length;
const failed = checks.filter((c) => !c.pass).length;
fs.writeFileSync(
  REPORT_PATH,
  JSON.stringify({ timestamp: new Date().toISOString(), summary: { total: checks.length, passed, failed }, screenshots, checks }, null, 2),
  "utf8",
);

console.log(`\nDiskrete Live-Daemon E2E Audit — ${passed}/${checks.length} passed, ${failed} failed\n`);
for (const c of checks) {
  console.log(`${c.pass ? "PASS" : "FAIL"}  ${c.id}`);
  if (!c.pass) console.log(`      ${c.detail}`);
}
console.log(`\nReport: ${REPORT_PATH}`);
console.log(`Screenshots (${screenshots.length}): ${ARTIFACTS_DIR}`);

if (failed > 0) {
  process.exit(1);
}
