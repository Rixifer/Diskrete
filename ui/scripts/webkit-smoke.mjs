import fs from "node:fs";
import path from "node:path";
import { chromium, webkit } from "playwright-core";
import { startDemoServer } from "./demo-preview-server.mjs";

const UI_ROOT = path.resolve(import.meta.dirname, "..");
const DIST_INDEX = path.join(UI_ROOT, "dist", "index.html");

if (!fs.existsSync(DIST_INDEX)) {
  console.error(`Missing ${DIST_INDEX}. Run "pnpm --dir ui build" first.`);
  process.exit(1);
}

async function launchSmokeBrowser() {
  const mode = (process.env.DISKRETE_SMOKE_BROWSER ?? "webkit").trim().toLowerCase();
  if (mode === "webkit") {
    const browser = await webkit.launch({ headless: true });
    return { browser, label: "playwright-webkit" };
  }
  if (mode === "chromium") {
    const attempts = [
      { label: "channel:msedge", opts: { headless: true, channel: "msedge" } },
      { label: "channel:chrome", opts: { headless: true, channel: "chrome" } },
      { label: "bundled-chromium", opts: { headless: true } },
    ];
    let lastErr = null;
    for (const attempt of attempts) {
      try {
        const browser = await chromium.launch(attempt.opts);
        return { browser, label: attempt.label };
      } catch (err) {
        lastErr = err;
      }
    }
    throw new Error(
      `Failed to launch Chromium fallback: ${
        lastErr instanceof Error ? lastErr.message : String(lastErr)
      }`,
    );
  }
  throw new Error(`Unsupported DISKRETE_SMOKE_BROWSER='${mode}' (expected 'webkit' or 'chromium')`);
}

const checks = [];
function record(id, pass, detail) {
  checks.push({ id, pass: Boolean(pass), detail });
}

const { browser, label } = await launchSmokeBrowser();
const server = await startDemoServer({ port: 0, host: "127.0.0.1" });

const consoleErrors = [];
const pageErrors = [];
const failedRequests = [];
let allowExpected401 = false;
let allowExpected409 = false;

try {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();

  page.on("console", (msg) => {
    if (msg.type() === "error") {
      const text = msg.text();
      if (allowExpected401 && text.includes("401")) return;
      if (allowExpected409 && text.includes("409")) return;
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
      if (allowExpected409 && status === 409 && res.url().includes("/api/v1/torrents/")) {
        return;
      }
      failedRequests.push(`${status} ${res.url()}`);
    }
  });

  // 1. Sign-in error handling & admin login
  await page.goto(server.url, { waitUntil: "networkidle" });
  await page.getByLabel("Remote Password").fill("wrong");
  allowExpected401 = true;
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("pair-error-banner").waitFor({ state: "visible" });
  allowExpected401 = false;

  await page.getByLabel("Remote Password").fill("admin");
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("app-shell").waitFor({ state: "visible" });
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });

  const shellOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  record(
    "webkit-signin-and-app-shell",
    shellOverflow <= 1,
    JSON.stringify({ overflowX: shellOverflow }),
  );

  // 2. Inspector open, all tabs, and close
  await page.getByTestId("torrent-row-1").click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  for (const tabPat of [/Files & Stream/i, /^Peers$/i, /^Trackers$/i, /^Pieces$/i]) {
    await page.locator('.inspector-tabs [role="tab"]', { hasText: tabPat }).click();
  }
  const inspectorOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  await page.getByRole("button", { name: "Close Inspector" }).click();
  await page.getByTestId("inspector-panel").waitFor({ state: "detached" });
  record(
    "webkit-inspector-tabs",
    inspectorOverflow <= 1,
    JSON.stringify({ overflowX: inspectorOverflow }),
  );

  // 3. Native <dialog open> modals & Escape dismissal
  await page.getByTestId("open-add-torrent-btn").click();
  await page.getByTestId("add-torrent-sheet").waitFor({ state: "visible" });
  const addDialogOpen = await page.evaluate(
    () => document.querySelector('dialog[open][data-testid="add-torrent-sheet"]') !== null,
  );
  await page.keyboard.press("Escape");
  await page.getByTestId("add-torrent-sheet").waitFor({ state: "detached" });
  record("webkit-add-torrent-dialog-escape", addDialogOpen, JSON.stringify({ addDialogOpen }));

  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByTestId("settings-view").waitFor({ state: "visible" });
  await page.getByRole("tab", { name: "Privacy & Network" }).click();
  await page.getByTestId("open-leak-test-btn").click();
  await page.getByTestId("leak-self-test-modal").waitFor({ state: "visible" });
  const leakDialogOpen = await page.evaluate(
    () => document.querySelector('dialog[open][data-testid="leak-self-test-modal"]') !== null,
  );
  await page.getByRole("button", { name: "Run Leak Self-Test" }).click();
  await page.getByTestId("leak-test-overall").waitFor({ state: "visible" });
  await page.keyboard.press("Escape");
  await page.getByTestId("leak-self-test-modal").waitFor({ state: "detached" });
  record("webkit-leak-test-dialog-escape", leakDialogOpen, JSON.stringify({ leakDialogOpen }));

  // 4. Settings tabs render cleanly without horizontal overflow
  const settingsTabChecks = [];
  for (const tabName of [
    "Downloads & Save Roots",
    "Automation",
    "Updates",
    "Appearance",
  ]) {
    await page.getByRole("tab", { name: tabName }).click();
    if (tabName === "Automation") {
      await page.getByTestId("lifecycle-settings-form").waitFor({ state: "visible" });
    } else if (tabName === "Updates") {
      await page.getByTestId("updates-settings-section").waitFor({ state: "visible" });
    } else if (tabName === "Appearance") {
      await page.getByTestId("settings-appearance-panel").waitFor({ state: "visible" });
    }
    const overflowX = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    settingsTabChecks.push({ tabName, overflowX });
  }
  record(
    "webkit-settings-tabs",
    settingsTabChecks.every((t) => t.overflowX <= 1),
    JSON.stringify(settingsTabChecks),
  );
  await page.close();
  await context.close();

  // 5. Desktop WebView bridge preload path
  const desktopContext = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 1,
  });
  const desktopPage = await desktopContext.newPage();
  desktopPage.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(`desktop: ${msg.text()}`);
  });
  desktopPage.on("pageerror", (err) => {
    pageErrors.push(`desktop: ${err instanceof Error ? err.message : String(err)}`);
  });
  await desktopPage.addInitScript(() => {
    const mockBridge = {
      request: async (req) => {
        const p = req?.path || "";
        if (p === "/api/v1/health") return { status: 200, data: { status: "ok", rid: 1 } };
        if (p === "/api/v1/status") {
          return {
            status: 200,
            data: {
              stats: {
                rid: 1,
                total_torrents: 0,
                active_torrents: 0,
                paused_torrents: 0,
                seeding_torrents: 0,
                connected_peers: 0,
                total_uploaded: 0,
                total_downloaded: 0,
              },
              client_ip: "127.0.0.1",
              compartment_policy: "clearnet",
              compartment_ready: false,
              restart_required: false,
              privacy_health: {
                compartment_mode: "clearnet",
                compartment_ready: false,
                bound_interface: "",
                dns_policy: "interface_dns_only",
                ipv6_leak_risk: false,
                ipv6_leak_risk_unknown: false,
                encrypted_peers: 0,
                total_peers: 0,
              },
            },
          };
        }
        if (p === "/api/v1/admin/network") {
          return {
            status: 200,
            data: {
              default_save_path: "/downloads",
              approved_save_roots: ["/downloads"],
              live_compartment: "clearnet",
              live_compartment_ready: false,
              detected_interfaces: [],
              local_scanner: { available: false },
            },
          };
        }
        if (p === "/api/v1/automation/schedule") {
          return {
            status: 200,
            data: {
              enabled: false,
              manual_override: null,
              normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
              alt_limits: { download_kib_s: 512, upload_kib_s: 128 },
              hour_grid_utc: Array(168).fill(false),
              alt_active_now: false,
              effective_limits: { download_kib_s: 0, upload_kib_s: 0 },
            },
          };
        }
        if (p === "/api/v1/automation/lifecycle") {
          return {
            status: 200,
            data: {
              config: {
                enabled: false,
                min_free_bytes: 10 * 1024 * 1024 * 1024,
                resume_free_bytes: 15 * 1024 * 1024 * 1024,
                unregistered_tag: "unregistered",
                unregistered_grace_secs: 86400,
              },
              paused_for_low_space: [],
              tagged_unregistered: {},
            },
          };
        }
        if (p === "/api/v1/system/updates") {
          return {
            status: 200,
            data: {
              current_version: "0.3.3",
              target_triple: "x86_64-unknown-linux-gnu",
              install_method: "standalone",
              package_manager_hint: null,
              pinned_key_configured: true,
              config: { auto_check_enabled: false, check_interval_hours: 24, manifest_url: null },
              effective_manifest_url:
                "https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json",
              compartment_mode: "clearnet",
              compartment_ready: false,
              min_seq: 3,
              last_checked_unix_secs: null,
              last_error: null,
              candidate: null,
              downloaded: null,
            },
          };
        }
        if (p.startsWith("/api/v1/torrents")) {
          return {
            status: 200,
            data: { rid: 1, total_torrents: 0, total_matching: 0, offset: 0, limit: 100, items: [] },
          };
        }
        return { status: 200, data: {} };
      },
      subscribeDeltaSync: () => () => undefined,
    };
    window.__BT_DESKTOP_BRIDGE__ = mockBridge;
  });

  await desktopPage.goto(server.url, { waitUntil: "networkidle" });
  await desktopPage.getByTestId("app-shell").waitFor({ state: "visible" });
  const signInCount = await desktopPage.getByLabel("Remote Password").count();
  const wizard = desktopPage.getByTestId("first-run-wizard");
  if ((await wizard.count()) > 0 && (await wizard.isVisible())) {
    await desktopPage.getByRole("button", { name: "Skip for Now" }).click();
    await wizard.waitFor({ state: "detached" });
  }
  await desktopPage.getByRole("button", { name: "Settings" }).click();
  await desktopPage.getByRole("tab", { name: "Downloads & Save Roots" }).click();
  const dlOverflow = await desktopPage.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  await desktopPage.getByRole("tab", { name: "Updates" }).click();
  await desktopPage.getByTestId("updates-settings-section").waitFor({ state: "visible" });
  const updOverflow = await desktopPage.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  await desktopPage.close();
  await desktopContext.close();

  record(
    "webkit-desktop-bridge-preload",
    signInCount === 0 && dlOverflow <= 1 && updOverflow <= 1,
    JSON.stringify({ signInCount, dlOverflow, updOverflow }),
  );

  record(
    "webkit-zero-runtime-errors",
    consoleErrors.length === 0 && pageErrors.length === 0 && failedRequests.length === 0,
    JSON.stringify({ consoleErrors, pageErrors, failedRequests }),
  );
} finally {
  await browser.close();
  await server.close();
}

const passed = checks.filter((c) => c.pass).length;
const failed = checks.filter((c) => !c.pass).length;
console.log(`\nDiskrete WebKit UI Smoke (${label}) - ${passed}/${checks.length} passed, ${failed} failed\n`);
for (const c of checks) {
  console.log(`${c.pass ? "PASS" : "FAIL"}  ${c.id}  ${c.detail}`);
}
if (failed > 0) {
  process.exit(1);
}
