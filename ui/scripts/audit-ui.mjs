import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import { startDemoServer } from "./demo-preview-server.mjs";

const UI_ROOT = path.resolve(import.meta.dirname, "..");
const DIST_INDEX = path.join(UI_ROOT, "dist", "index.html");
const ARTIFACTS_DIR = path.join(UI_ROOT, ".audit-artifacts");
const REPORT_PATH = path.join(ARTIFACTS_DIR, "report.json");

if (!fs.existsSync(DIST_INDEX)) {
  console.error(`Missing ${DIST_INDEX}. Run "pnpm build" first.`);
  process.exit(1);
}

fs.rmSync(ARTIFACTS_DIR, { recursive: true, force: true });
fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });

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

async function postDemoFixture(baseUrl, fixture) {
  const resp = await fetch(`${baseUrl}/api/v1/demo/${fixture}`, { method: "POST" });
  if (!resp.ok) {
    throw new Error(`POST /api/v1/demo/${fixture} failed with HTTP ${resp.status}`);
  }
  return resp.json();
}

const { browser, channel } = await launchBrowser();
const server = await startDemoServer({ port: 0, host: "127.0.0.1" });

const consoleErrors = [];
const pageErrors = [];
const failedRequests = [];
let allowExpected401 = false;
let allowExpected409 = false;

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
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

  // -----------------------------------------------------------------------
  // 1. Sign-In & OLED-Safe Card Checks (1440x900)
  // -----------------------------------------------------------------------
  await page.goto(server.url, { waitUntil: "networkidle" });
  await page.getByLabel("Remote Password").fill("wrong");

  allowExpected401 = true;
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("pair-error-banner").waitFor({ state: "visible" });
  allowExpected401 = false;

  const signInShot = await capture(page, "01-signin-password-1440.png");

  const signInAudit = await page.evaluate(() => {
    const card = document.querySelector(".pair-intake-card");
    const wordmark = document.querySelector(".pair-wordmark");
    const form = document.querySelector(".pair-form");
    const errBanner = document.querySelector('[data-testid="pair-error-banner"]');
    const altButtons = document.querySelectorAll(".pair-alt-btn");
    if (!card || !wordmark || !form || !errBanner) {
      return { ok: false, reason: "Missing sign-in card, wordmark, form, or error banner" };
    }
    const cardStyle = getComputedStyle(card);
    const beforeStyle = getComputedStyle(card, "::before");
    const errStyle = getComputedStyle(errBanner);
    const cardRect = card.getBoundingClientRect();
    const wordmarkRect = wordmark.getBoundingClientRect();
    const formRect = form.getBoundingClientRect();
    const errRect = errBanner.getBoundingClientRect();

    const wordmarkCenterDeltaPx = Math.abs(
      wordmarkRect.left + wordmarkRect.width / 2 - (cardRect.left + cardRect.width / 2),
    );

    const strippedShadow = cardStyle.boxShadow.replace(/rgba?\([^)]*\)/gi, "");
    const blurRadii = strippedShadow
      .split(",")
      .map((layer) => {
        const nums = layer.match(/-?\d+(?:\.\d+)?px/g) ?? [];
        return nums.length >= 3 ? parseFloat(nums[2]) : 0;
      });
    const maxBlur = blurRadii.length ? Math.max(...blurRadii) : 0;

    return {
      ok: true,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      gapPx: Number((formRect.top - errRect.bottom).toFixed(2)),
      wordmarkCenterDeltaPx: Number(wordmarkCenterDeltaPx.toFixed(2)),
      altBtnCount: altButtons.length,
      borderLeft: errStyle.borderLeftWidth,
      borderRight: errStyle.borderRightWidth,
      maxShadowBlurPx: maxBlur,
      ditherBlendMode: beforeStyle.mixBlendMode,
    };
  });

  record(
    "signin-layout-and-oled",
    Boolean(
      signInAudit.ok &&
        signInAudit.overflowX <= 1 &&
        signInAudit.gapPx >= 8 &&
        signInAudit.wordmarkCenterDeltaPx <= 2 &&
        signInAudit.altBtnCount === 2 &&
        signInAudit.borderLeft === "1px" &&
        signInAudit.borderRight === "1px" &&
        signInAudit.maxShadowBlurPx < 20 &&
        signInAudit.ditherBlendMode === "normal",
    ),
    JSON.stringify(signInAudit),
    signInShot,
  );

  // Sign in as admin
  await page.getByLabel("Remote Password").fill("admin");
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("app-shell").waitFor({ state: "visible" });
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });
  await page.waitForTimeout(150);

  // -----------------------------------------------------------------------
  // 2. Downloads Default Compact (1440x900)
  // -----------------------------------------------------------------------
  const compactShot = await capture(page, "02-downloads-compact-1440.png");

  const compactAudit = await page.evaluate(() => {
    const shell = document.querySelector('[data-testid="app-shell"]');
    const density = shell?.getAttribute("data-density") ?? null;
    const overflowX = document.documentElement.scrollWidth - window.innerWidth;

    const toolbar = document.querySelector(".toolbar-secondary-row");
    const toolbarText = toolbar?.textContent ?? "";
    const hasRenderedRowsText = /rendered rows/i.test(toolbarText);
    const serverPagedCount = document.querySelectorAll(".server-paged-toggle").length;

    const rows = Array.from(document.querySelectorAll(".torrent-row"));
    const hasAllCapsPrivate = rows.some((r) => /\bPRIVATE\b/.test(r.textContent ?? ""));

    const headers = Array.from(document.querySelectorAll('.torrent-grid-header [role="columnheader"]'));
    const firstRow = document.querySelector('[data-testid="torrent-row-1"]');
    const firstCells = firstRow ? Array.from(firstRow.querySelectorAll('[role="gridcell"]')) : [];

    const headerAlignmentIssues = [];
    const headerAlignStyles = [];
    for (let i = 0; i < headers.length; i++) {
      const h = headers[i];
      const c = firstCells[i];
      const hStyle = getComputedStyle(h);
      const colLabel = (h.textContent?.trim() ?? "").toLowerCase();
      const expectCentered = colLabel === "size" || colLabel === "actions";
      headerAlignStyles.push({
        col: h.textContent?.trim(),
        justify: hStyle.justifyContent,
      });
      if (expectCentered && hStyle.justifyContent !== "center") {
        headerAlignmentIssues.push(`Header "${h.textContent?.trim()}" expected center, got ${hStyle.justifyContent}`);
      } else if (!expectCentered && (hStyle.justifyContent === "center" || hStyle.justifyContent === "flex-end")) {
        headerAlignmentIssues.push(`Header "${h.textContent?.trim()}" has justifyContent=${hStyle.justifyContent}`);
      }
      if (c) {
        if (expectCentered && getComputedStyle(c).justifyContent !== "center") {
          headerAlignmentIssues.push(`Cell "${h.textContent?.trim()}" expected justifyContent=center`);
        }
        const hr = h.getBoundingClientRect();
        const cr = c.getBoundingClientRect();
        const dx = Math.abs(hr.left - cr.left);
        const dw = Math.abs(hr.width - cr.width);
        if (dx > 1.5 || dw > 1.5) {
          headerAlignmentIssues.push(
            `Col "${h.textContent?.trim()}" dx=${dx.toFixed(2)} dw=${dw.toFixed(2)}`,
          );
        }
      }
    }

    const clipped = [];
    for (const el of document.querySelectorAll(".cell-size, .cell-speed, .cell-eta, .cell-peers, .filter-pills .pill-btn, .workspace-sidebar .sb-item")) {
      if (el.scrollWidth > el.clientWidth + 1) {
        clipped.push(`${el.className}:${el.textContent?.trim()}`);
      }
    }

    const remoteEl = document.querySelector('[data-testid="transport-mode-badge"]');
    const liveEl = document.querySelector('[data-testid="ws-state-badge"]');
    let statusDeltaY = 999;
    if (remoteEl && liveEl) {
      const rr = remoteEl.getBoundingClientRect();
      const lr = liveEl.getBoundingClientRect();
      statusDeltaY = Math.abs((rr.top + rr.height / 2) - (lr.top + lr.height / 2));
    }

    const nestedIpv6HelpCount = document.querySelectorAll(
      '[data-testid="watchdog-ipv6-warn"] .help-tip-trigger',
    ).length;

    return {
      density,
      overflowX,
      hasRenderedRowsText,
      serverPagedCount,
      hasAllCapsPrivate,
      headerCount: headers.length,
      cellCount: firstCells.length,
      headerAlignmentIssues,
      clipped,
      statusDeltaY: Number(statusDeltaY.toFixed(2)),
      nestedIpv6HelpCount,
    };
  });

  record(
    "downloads-compact-invariants-1440",
    Boolean(
      compactAudit.density === "compact" &&
        compactAudit.overflowX <= 1 &&
        !compactAudit.hasRenderedRowsText &&
        compactAudit.serverPagedCount === 0 &&
        !compactAudit.hasAllCapsPrivate &&
        compactAudit.headerCount === compactAudit.cellCount &&
        compactAudit.headerAlignmentIssues.length === 0 &&
        compactAudit.clipped.length === 0 &&
        compactAudit.statusDeltaY <= 2 &&
        compactAudit.nestedIpv6HelpCount === 0,
    ),
    JSON.stringify(compactAudit),
    compactShot,
  );

  // -----------------------------------------------------------------------
  // 2a. Brand Full Wordmark in Sidebar, Hover Latch & Clean Topbar
  // -----------------------------------------------------------------------
  const brandRestMetrics = await page.evaluate(() => {
    const topbarBrandCount = document.querySelectorAll(".topbar-brand-label").length;
    const tail = document.querySelector('[data-testid="brand-logo-btn"] .brand-wordmark-tail');
    const tailRect = tail?.getBoundingClientRect();
    const opacity = tail ? parseFloat(getComputedStyle(tail).opacity) : 0;
    return {
      topbarBrandCount,
      restWidth: tailRect ? Number(tailRect.width.toFixed(2)) : 0,
      restOpacity: Number(opacity.toFixed(2)),
    };
  });
  await page.getByTestId("brand-logo-btn").hover();
  await page.waitForTimeout(300);
  const brandHoverShot = await capture(page, "02b-brand-hover-reveal-1440.png");
  const brandHoverMetrics = await page.evaluate(() => {
    const pill = document.querySelector('[data-testid="brand-logo-btn"]');
    const mark = pill?.querySelector(".brand-mark");
    const h1 = document.querySelector(".workspace-topbar h1");
    const tail = document.querySelector('[data-testid="brand-logo-btn"] .brand-wordmark-tail');
    const tailRect = tail?.getBoundingClientRect();
    const pillRect = pill?.getBoundingClientRect();
    const h1Rect = h1?.getBoundingClientRect();
    const opacity = tail ? parseFloat(getComputedStyle(tail).opacity) : 0;
    const clearsHeading = Boolean(pillRect && h1Rect && pillRect.right <= h1Rect.left - 4);
    return {
      hoverWidth: tailRect ? Number(tailRect.width.toFixed(2)) : 0,
      opacity: Number(opacity.toFixed(2)),
      tailText: (tail?.textContent ?? "").trim(),
      isAnimating: Boolean(mark?.classList.contains("is-animating")),
      clearsHeading,
      pillRight: pillRect ? Number(pillRect.right.toFixed(2)) : 0,
      h1Left: h1Rect ? Number(h1Rect.left.toFixed(2)) : 0,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    };
  });
  await page.mouse.move(10, 10);
  await page.waitForTimeout(280);

  record(
    "brand-monogram-hover-reveal-and-clean-topbar",
    Boolean(
      brandRestMetrics.topbarBrandCount === 0 &&
        brandRestMetrics.restWidth >= 45 &&
        brandRestMetrics.restOpacity >= 0.9 &&
        brandHoverMetrics.hoverWidth >= 45 &&
        brandHoverMetrics.opacity >= 0.9 &&
        brandHoverMetrics.tailText === "iskrete" &&
        brandHoverMetrics.isAnimating &&
        brandHoverMetrics.clearsHeading &&
        brandHoverMetrics.overflowX <= 1,
    ),
    JSON.stringify({ ...brandRestMetrics, ...brandHoverMetrics }),
    brandHoverShot,
  );

  // -----------------------------------------------------------------------
  // 2b. Privacy Route Indicator Hover Tooltip & No Duplicate Nav Shield
  // -----------------------------------------------------------------------
  const dupNavShieldCount = await page
    .locator('.workspace-sidebar button[aria-label="Privacy & Network Setup"], .dock-rail button[aria-label="Privacy & Network Setup"]')
    .count();
  await page.getByTestId("privacy-pill-btn").hover();
  const pillTooltip = page.getByTestId("privacy-pill-tooltip");
  await pillTooltip.waitFor({ state: "visible" });
  const pillTooltipBox = await pillTooltip.boundingBox();
  const pillTooltipText = (await pillTooltip.textContent()) ?? "";
  await page.mouse.move(10, 10);
  await page.waitForTimeout(80);

  record(
    "privacy-route-pill-tooltip-and-no-dup-nav",
    Boolean(
      dupNavShieldCount === 0 &&
        pillTooltipBox &&
        pillTooltipBox.x >= 0 &&
        pillTooltipBox.y >= 0 &&
        pillTooltipBox.x + pillTooltipBox.width <= 1440 &&
        pillTooltipBox.y + pillTooltipBox.height <= 900 &&
        pillTooltipText.includes("Privacy & Network Setup") &&
        pillTooltipText.includes("does not turn off your kill-switch"),
    ),
    JSON.stringify({ dupNavShieldCount, pillTooltipBox, pillTooltipText }),
    compactShot,
  );

  // -----------------------------------------------------------------------
  // 3. Zero-Shift Pause/Resume Toggle & Click Feedback
  // -----------------------------------------------------------------------
  const pauseBtn = page.locator('[data-testid="torrent-row-1"] button[aria-label^="Pause "]');
  const pauseBox = await pauseBtn.boundingBox();
  await pauseBtn.click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });
  const pauseToastText = await page.getByTestId("app-toast").textContent();

  const resumeBtn = page.locator('[data-testid="torrent-row-1"] button[aria-label^="Resume "]');
  await resumeBtn.waitFor({ state: "visible" });
  const resumeBox = await resumeBtn.boundingBox();
  await resumeBtn.click();
  await page.waitForTimeout(100);
  await pauseBtn.waitFor({ state: "visible" });
  const resumeToastText = await page.getByTestId("app-toast").textContent();

  const widthDelta = pauseBox && resumeBox ? Math.abs(pauseBox.width - resumeBox.width) : 999;
  const xDelta = pauseBox && resumeBox ? Math.abs(pauseBox.x - resumeBox.x) : 999;
  record(
    "zero-shift-pause-resume-and-toast",
    Boolean(
      pauseBox &&
        resumeBox &&
        widthDelta <= 0.5 &&
        xDelta <= 0.5 &&
        pauseToastText?.includes("Paused") &&
        resumeToastText?.includes("Resumed"),
    ),
    JSON.stringify({
      pauseBox,
      resumeBox,
      widthDelta: Number(widthDelta.toFixed(2)),
      xDelta: Number(xDelta.toFixed(2)),
      pauseToastText,
      resumeToastText,
    }),
    compactShot,
  );

  // -----------------------------------------------------------------------
  // 4. Popovers & Viewport Containment (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("sort-picker-btn").click();
  const sortPopoverBox = await page.getByTestId("sort-menu-popover").boundingBox();
  await page.keyboard.press("Escape");

  await page.getByTestId("columns-picker-btn").click();
  const colsPopoverBox = await page.locator(".columns-menu-popover").boundingBox();
  await page.keyboard.press("Escape");

  await page.getByTestId("row-actions-menu-btn-5").click();
  const row5MenuBox = await page.getByTestId("row-actions-menu-5").boundingBox();
  await page.keyboard.press("Escape");

  await page.getByTestId("row-actions-menu-btn-1").click();
  const row1MenuBox = await page.getByTestId("row-actions-menu-1").boundingBox();
  const popoversShot = await capture(page, "05-downloads-popovers-1440.png");

  await page.locator('[data-testid="row-actions-menu-1"] button', { hasText: "Copy Info Hash" }).click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });
  const copyToast = await page.getByTestId("app-toast").textContent();

  const fits1440 = (b) =>
    Boolean(b && b.x >= 0 && b.y >= 0 && b.x + b.width <= 1440 && b.y + b.height <= 900);

  record(
    "popovers-viewport-containment",
    Boolean(
      fits1440(sortPopoverBox) &&
        fits1440(colsPopoverBox) &&
        fits1440(row5MenuBox) &&
        fits1440(row1MenuBox) &&
        copyToast?.includes("Info hash copied"),
    ),
    JSON.stringify({ sortPopoverBox, colsPopoverBox, row5MenuBox, row1MenuBox, copyToast }),
    popoversShot,
  );

  // -----------------------------------------------------------------------
  // 4b. Tracker Column Clarity & Alignment (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("column-toggle-tracker").click();
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);
  const trackerShot = await capture(page, "05b-downloads-tracker-col-1440.png");
  const trackerAudit = await page.evaluate(() => {
    const header = document.querySelector('.torrent-grid-header .col-tracker');
    const firstCell = document.querySelector('[data-testid="torrent-row-1"] .cell-tracker');
    const hr = header?.getBoundingClientRect();
    const cr = firstCell?.getBoundingClientRect();
    const dx = hr && cr ? Math.abs(hr.left - cr.left) : 999;
    const dw = hr && cr ? Math.abs(hr.width - cr.width) : 999;
    const cells = Array.from(document.querySelectorAll(".cell-tracker"));
    const labels = cells.map((el) => (el.textContent ?? "").trim());
    const clipped = cells.filter((el) => el.scrollWidth > el.clientWidth + 1).length;
    const hasAllCaps = labels.some((t) => /\bPRIVATE\b/.test(t));
    return {
      dx: Number(dx.toFixed(2)),
      dw: Number(dw.toFixed(2)),
      clipped,
      hasPrivateLabel: labels.includes("Private"),
      hasPublicLabel: labels.includes("Public"),
      hasAllCaps,
    };
  });
  record(
    "tracker-column-alignment-and-clarity",
    Boolean(
      trackerAudit.dx <= 1.5 &&
        trackerAudit.dw <= 1.5 &&
        trackerAudit.clipped === 0 &&
        trackerAudit.hasPrivateLabel &&
        trackerAudit.hasPublicLabel &&
        !trackerAudit.hasAllCaps,
    ),
    JSON.stringify(trackerAudit),
    trackerShot,
  );
  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("column-toggle-tracker").click();
  await page.keyboard.press("Escape");
  await page.waitForTimeout(80);

  // -----------------------------------------------------------------------
  // 5. Inspector — Ocean.Expedition File Preview (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("torrent-row-2").click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  await page.getByTestId("magnet-preview-card").waitFor({ state: "visible" });

  await page.locator(".file-preview-toolbar button", { hasText: "Select Safe Only" }).click();
  const safeToast = await page.getByTestId("app-toast").textContent();

  const oceanShot = await capture(page, "03-downloads-inspector-ocean-1440.png");

  const oceanAudit = await page.evaluate(() => {
    const tabsBar = document.querySelector(".inspector-tabs");
    const tabs = Array.from(document.querySelectorAll(".inspector-tabs .tab-btn"));
    const tabsRect = tabsBar?.getBoundingClientRect();
    const tabClipped = [];
    for (const t of tabs) {
      const r = t.getBoundingClientRect();
      if (t.scrollWidth > t.clientWidth + 1 || (tabsRect && r.right > tabsRect.right + 1)) {
        tabClipped.push(`${t.textContent?.trim()} (sw=${t.scrollWidth}, cw=${t.clientWidth}, right=${r.right.toFixed(1)} vs ${tabsRect?.right.toFixed(1)})`);
      }
    }
    const presetBtns = Array.from(document.querySelectorAll(".file-preview-toolbar button"));
    const w0 = presetBtns[0]?.getBoundingClientRect().width ?? 0;
    const w1 = presetBtns[1]?.getBoundingClientRect().width ?? 0;
    const scrollWrap = document.querySelector(".compact-table-scroll");
    const scrollRect = scrollWrap?.getBoundingClientRect();
    const scrollOverflowX = scrollWrap ? scrollWrap.scrollWidth - scrollWrap.clientWidth : 0;
    const actionsHeader = document.querySelector('.torrent-grid-header .col-actions');
    const actionsHeaderRect = actionsHeader?.getBoundingClientRect();
    const actionsVisibleInWrap = Boolean(
      scrollRect &&
        actionsHeaderRect &&
        actionsHeaderRect.left >= scrollRect.left - 1 &&
        actionsHeaderRect.right <= scrollRect.right + 1,
    );
    const groupHeadersClipped = Array.from(document.querySelectorAll(".torrent-group-header")).filter(
      (g) => {
        const r = g.getBoundingClientRect();
        return g.scrollWidth > g.clientWidth + 1 || (scrollRect && r.right > scrollRect.right + 1);
      },
    ).length;
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      tabCount: tabs.length,
      tabClipped,
      presetWidthDiff: Number(Math.abs(w0 - w1).toFixed(2)),
      scrollOverflowX,
      actionsVisibleInWrap,
      groupHeadersClipped,
    };
  });

  record(
    "inspector-ocean-preview-invariants",
    Boolean(
      oceanAudit.overflowX <= 1 &&
        oceanAudit.tabCount === 5 &&
        oceanAudit.tabClipped.length === 0 &&
        oceanAudit.presetWidthDiff <= 1.5 &&
        oceanAudit.scrollOverflowX <= 1 &&
        oceanAudit.actionsVisibleInWrap &&
        oceanAudit.groupHeadersClipped === 0 &&
        safeToast?.includes("Selected"),
    ),
    JSON.stringify({ ...oceanAudit, safeToast }),
    oceanShot,
  );

  // -----------------------------------------------------------------------
  // 6. Inspector — Suspect.Bundle Quarantine & Files (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("torrent-row-3").click();
  await page.getByTestId("quarantine-alert-banner").waitFor({ state: "visible" });
  await page.getByRole("tab", { name: /Files & Stream/i }).click();
  await page.locator(".file-entry-card").first().waitFor({ state: "visible" });

  // Trigger Inspect & Scan on first entries if available
  const inspectButtons = page.locator(".file-entry-card button", { hasText: /^Inspect/i });
  if ((await inspectButtons.count()) > 0) {
    await inspectButtons.first().click();
    await page.waitForTimeout(100);
  }
  const scanButtons = page.locator(".file-entry-card button", { hasText: /^Scan/i });
  if ((await scanButtons.count()) > 1) {
    await scanButtons.nth(1).click();
    await page.waitForTimeout(100);
  }

  const suspectShot = await capture(page, "04-downloads-inspector-suspect-1440.png");
  const suspectOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  record(
    "inspector-suspect-files-overflow",
    suspectOverflow <= 1,
    JSON.stringify({ overflowX: suspectOverflow }),
    suspectShot,
  );

  await page.getByRole("button", { name: "Close Inspector" }).click();

  // -----------------------------------------------------------------------
  // 7. Comfortable Mode & Appearance Settings (1440x900)
  // -----------------------------------------------------------------------
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByTestId("settings-view").waitFor({ state: "visible" });
  await page.getByRole("tab", { name: "Appearance" }).click();
  await page.getByTestId("settings-appearance-panel").waitFor({ state: "visible" });

  await page.getByTestId("density-toggle-comfortable").click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });

  await page.getByRole("button", { name: /^Downloads$/i }).first().click();
  await page.getByTestId("sidebar-filter-all").click();
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });
  await page.waitForTimeout(120);
  const comfortableShot = await capture(page, "06-downloads-comfortable-1440.png");

  const comfortableAudit = await page.evaluate(() => {
    const line = document.querySelector('[data-testid="torrent-row-1"] .comfortable-metrics-line');
    if (!line) return { ok: false, reason: "Missing .comfortable-metrics-line" };
    const cells = Array.from(line.querySelectorAll(".metric-cell")).filter(
      (el) => getComputedStyle(el).display !== "none",
    );
    const centers = cells.map((el) => {
      const r = el.getBoundingClientRect();
      return r.top + r.height / 2;
    });
    const maxCenterDelta =
      centers.length > 1 ? Math.max(...centers) - Math.min(...centers) : 0;
    const fonts = [...new Set(cells.map((el) => getComputedStyle(el).fontFamily))];
    const variants = [...new Set(cells.map((el) => getComputedStyle(el).fontVariantNumeric))];
    return {
      ok: true,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      cellCount: cells.length,
      maxCenterDelta: Number(maxCenterDelta.toFixed(2)),
      fontFamilies: fonts,
      fontVariants: variants,
    };
  });

  record(
    "comfortable-metrics-alignment-and-font",
    Boolean(
      comfortableAudit.ok &&
        comfortableAudit.overflowX <= 1 &&
        comfortableAudit.maxCenterDelta <= 2 &&
        comfortableAudit.fontFamilies.length === 1 &&
        comfortableAudit.fontVariants.some((v) => v.includes("tabular-nums")),
    ),
    JSON.stringify(comfortableAudit),
    comfortableShot,
  );

  // Switch back to compact & capture Settings -> Appearance
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("tab", { name: "Appearance" }).click();
  await page.getByTestId("density-toggle-compact").click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });
  const appearanceShot = await capture(page, "08-settings-appearance-1440.png");

  // -----------------------------------------------------------------------
  // 8. Settings Privacy, Feedback, Watchdog Popover & Leak Self-Test (1440x900)
  // -----------------------------------------------------------------------
  await page.getByRole("tab", { name: "Privacy & Network" }).click();
  await page.getByTestId("use-recommended-btn").click();
  await page.waitForTimeout(100);
  const recBtnText = await page.getByTestId("use-recommended-btn").textContent();
  const recToastText = await page.getByTestId("app-toast").textContent();

  const summaryTipCount = await page.getByTestId("help-tip-watchdog-summary").count();
  const privacyShot = await capture(page, "07-settings-privacy-1440.png");

  const settingsTabsAudit = await page.evaluate(() => {
    const tabs = Array.from(document.querySelectorAll(".settings-tabs .tab-btn"));
    const clipped = tabs
      .filter((t) => t.scrollWidth > t.clientWidth + 1)
      .map((t) => t.textContent?.trim());
    return { tabCount: tabs.length, clipped };
  });

  await page.getByRole("button", { name: /^Downloads$/i }).first().click();
  const netDetailsUi = page.getByTestId("sb-network-details");
  if ((await netDetailsUi.getAttribute("open")) === null) {
    await netDetailsUi.locator("summary").click();
  }
  await page.getByTestId("watchdog-row-ipv6").hover();
  const watchdogTooltip = page.getByRole("tooltip");
  await watchdogTooltip.waitFor({ state: "visible" });
  const watchdogBox = await watchdogTooltip.boundingBox();
  await page.mouse.move(10, 10);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("tab", { name: "Privacy & Network" }).click();

  record(
    "settings-privacy-feedback-and-watchdog",
    Boolean(
      summaryTipCount === 0 &&
        settingsTabsAudit.tabCount === 8 &&
        settingsTabsAudit.clipped.length === 0 &&
        (recBtnText?.includes("✓") || Boolean(recToastText)) &&
        fits1440(watchdogBox) &&
        Boolean(watchdogBox && watchdogBox.height <= 260),
    ),
    JSON.stringify({ summaryTipCount, settingsTabsAudit, recBtnText, recToastText, watchdogBox }),
    privacyShot,
  );

  // Leak Self-Test Modal
  await page.getByTestId("open-leak-test-btn").click();
  await page.getByTestId("leak-self-test-modal").waitFor({ state: "visible" });
  await page.getByRole("button", { name: "Run Leak Self-Test" }).click();
  await page.getByTestId("leak-test-overall").waitFor({ state: "visible" });
  const leakShot = await capture(page, "10-modal-leak-selftest-1440.png");
  const leakAudit = await page.evaluate(() => {
    const modal = document.querySelector('[data-testid="leak-self-test-modal"]');
    const text = modal?.textContent ?? "";
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      hasDevJargon: /ip netns|\.sh\b/i.test(text),
    };
  });
  record(
    "modal-leak-selftest-plain-english",
    Boolean(leakAudit.overflowX <= 1 && !leakAudit.hasDevJargon),
    JSON.stringify(leakAudit),
    leakShot,
  );
  await page.locator('[data-testid="leak-self-test-modal"] button[aria-label="Close"]').click();

  // -----------------------------------------------------------------------
  // 9. Add Torrent Modal (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("open-add-torrent-btn").click();
  await page.getByTestId("add-torrent-sheet").waitFor({ state: "visible" });
  const addModalShot = await capture(page, "09-modal-add-torrent-1440.png");
  const addModalAudit = await page.evaluate(() => {
    const card = document.querySelector('[data-testid="add-torrent-sheet"]');
    if (!card) return { ok: false };
    const stripped = getComputedStyle(card).boxShadow.replace(/rgba?\([^)]*\)/gi, "");
    const blurRadii = stripped
      .split(",")
      .map((l) => {
        const nums = l.match(/-?\d+(?:\.\d+)?px/g) ?? [];
        return nums.length >= 3 ? parseFloat(nums[2]) : 0;
      });
    return {
      ok: true,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      maxShadowBlurPx: blurRadii.length ? Math.max(...blurRadii) : 0,
    };
  });
  record(
    "modal-add-torrent-oled-and-overflow",
    Boolean(addModalAudit.ok && addModalAudit.overflowX <= 1 && addModalAudit.maxShadowBlurPx < 20),
    JSON.stringify(addModalAudit),
    addModalShot,
  );
  await page.locator('[data-testid="add-torrent-sheet"] button[aria-label="Close"]').click();

  // -----------------------------------------------------------------------
  // 10. Stress, Scale & Empty Fixtures (1440x900)
  // -----------------------------------------------------------------------
  await page.getByRole("button", { name: /^Downloads$/i }).first().click();
  await page.getByTestId("sidebar-filter-all").click();
  await postDemoFixture(server.url, "stress");
  await page.getByTestId("torrent-row-6").waitFor({ state: "visible" });
  await page.waitForTimeout(120);
  const stressShot = await capture(page, "11-downloads-stress-1440.png");
  const stressAudit = await page.evaluate(() => {
    const lowercaseStatePills = Array.from(document.querySelectorAll(".state-pill"))
      .map((el) => (el.textContent ?? "").trim())
      .filter((text) => /^[a-z]/.test(text) || text.includes("_"));
    const row8SizeText =
      document.querySelector('[data-testid="torrent-row-8"] .cell-size')?.textContent?.trim() ?? "";
    const row8EtaText =
      document.querySelector('[data-testid="torrent-row-8"] .cell-eta')?.textContent?.trim() ?? "";
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      rowCount: document.querySelectorAll(".torrent-row").length,
      lowercaseStatePills,
      row8SizeText,
      row8EtaText,
    };
  });
  record(
    "fixture-stress-180char-zero-overflow",
    Boolean(
      stressAudit.overflowX <= 1 &&
        stressAudit.rowCount >= 8 &&
        stressAudit.lowercaseStatePills.length === 0 &&
        !stressAudit.row8SizeText.includes("0 B") &&
        !stressAudit.row8SizeText.includes("Complete") &&
        stressAudit.row8SizeText.includes("Pending") &&
        !stressAudit.row8EtaText.includes("∞"),
    ),
    JSON.stringify(stressAudit),
    stressShot,
  );

  await postDemoFixture(server.url, "scale");
  await page.locator(".server-paged-toggle").waitFor({ state: "visible" });
  const scaleAudit = await page.evaluate(() => ({
    serverPagedCount: document.querySelectorAll(".server-paged-toggle").length,
    renderedDomRows: document.querySelectorAll(".torrent-row").length,
    overflowX: document.documentElement.scrollWidth - window.innerWidth,
  }));
  record(
    "fixture-scale-virtualization-and-server-paged",
    Boolean(
      scaleAudit.serverPagedCount >= 1 &&
        scaleAudit.renderedDomRows > 0 &&
        scaleAudit.renderedDomRows <= 40 &&
        scaleAudit.overflowX <= 1,
    ),
    JSON.stringify(scaleAudit),
  );

  await postDemoFixture(server.url, "empty");
  await page.locator(".empty-state").waitFor({ state: "visible" });
  const emptyAudit = await page.evaluate(() => ({
    hasEmptyState: Boolean(document.querySelector(".empty-state")),
    overflowX: document.documentElement.scrollWidth - window.innerWidth,
  }));
  record(
    "fixture-empty-state",
    Boolean(emptyAudit.hasEmptyState && emptyAudit.overflowX <= 1),
    JSON.stringify(emptyAudit),
  );

  await postDemoFixture(server.url, "reset");
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });

  // -----------------------------------------------------------------------
  // 11. Responsive Matrix (1280x800, 1024x768, 390x844)
  // -----------------------------------------------------------------------
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByTestId("torrent-row-1").click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  await page.waitForTimeout(150);
  const shot1280 = await capture(page, "12-downloads-compact-1280.png");
  const audit1280 = await page.evaluate(() => {
    const headers = Array.from(document.querySelectorAll('.torrent-grid-header [role="columnheader"]'));
    const firstCells = Array.from(document.querySelectorAll('[data-testid="torrent-row-1"] [role="gridcell"]'));
    const alignIssues = [];
    for (let i = 0; i < headers.length; i++) {
      const hr = headers[i].getBoundingClientRect();
      const cr = firstCells[i]?.getBoundingClientRect();
      if (!cr || Math.abs(hr.left - cr.left) > 1.5 || Math.abs(hr.width - cr.width) > 1.5) {
        alignIssues.push(headers[i].textContent?.trim());
      }
    }
    const tabsBar = document.querySelector(".inspector-tabs");
    const tabsRect = tabsBar?.getBoundingClientRect();
    const tabClipped = Array.from(document.querySelectorAll(".inspector-tabs .tab-btn")).filter((t) => {
      const r = t.getBoundingClientRect();
      return t.scrollWidth > t.clientWidth + 1 || (tabsRect && r.right > tabsRect.right + 1);
    }).length;
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      alignIssues,
      tabClipped,
    };
  });
  record(
    "responsive-1280x800-with-inspector",
    Boolean(audit1280.overflowX <= 1 && audit1280.alignIssues.length === 0 && audit1280.tabClipped === 0),
    JSON.stringify(audit1280),
    shot1280,
  );

  await page.setViewportSize({ width: 1024, height: 768 });
  await page.waitForTimeout(150);
  const shot1024 = await capture(page, "13-downloads-compact-1024.png");
  const audit1024 = await page.evaluate(() => {
    const tabsBar = document.querySelector(".inspector-tabs");
    const tabsRect = tabsBar?.getBoundingClientRect();
    const tabClipped = Array.from(document.querySelectorAll(".inspector-tabs .tab-btn")).filter((t) => {
      const r = t.getBoundingClientRect();
      return t.scrollWidth > t.clientWidth + 1 || (tabsRect && r.right > tabsRect.right + 1);
    }).length;
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      tabClipped,
    };
  });
  record(
    "responsive-1024x768-with-inspector",
    Boolean(audit1024.overflowX <= 1 && audit1024.tabClipped === 0),
    JSON.stringify(audit1024),
    shot1024,
  );

  await page.getByRole("button", { name: "Close Inspector" }).click();

  // -----------------------------------------------------------------------
  // 11b. Multi-Resolution Alignment Sweep (1920x1080 .. 390x844)
  // -----------------------------------------------------------------------
  const sweepMatrix = [
    [1920, 1080],
    [1440, 900],
    [1280, 800],
    [1120, 800],
    [1024, 768],
    [900, 720],
    [820, 720],
    [768, 800],
    [680, 800],
    [540, 800],
    [390, 844],
  ];
  const sweepResults = [];
  for (const [w, h] of sweepMatrix) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(160);
    if (w === 900) await capture(page, "15-downloads-900x720.png");
    if (w === 820) await capture(page, "15b-downloads-820x720.png");
    if (w === 768) await capture(page, "15c-downloads-768x800.png");
    if (w === 680) await capture(page, "16-downloads-680x800.png");
    if (w === 540) await capture(page, "17-downloads-540x800.png");
    const m = await page.evaluate((vw) => {
      const overflowX = document.documentElement.scrollWidth - window.innerWidth;
      const isDesktopSidebar = vw > 680;
      const expectedSidebarWidth = vw > 960 ? 220 : 196;
      let rightEdgeDelta = 0;
      let sidebarWidth = 0;
      if (isDesktopSidebar) {
        const sidebar = document.querySelector(".workspace-sidebar");
        sidebarWidth = sidebar ? Number(sidebar.getBoundingClientRect().width.toFixed(2)) : 0;
        const topbar = document.querySelector(".workspace-topbar");
        const toolbar2 = document.querySelector(".toolbar-secondary-row");
        const topRight = topbar
          ? topbar.getBoundingClientRect().right - parseFloat(getComputedStyle(topbar).paddingRight)
          : 0;
        const tbRight = toolbar2 ? toolbar2.getBoundingClientRect().right : 0;
        rightEdgeDelta = Number(Math.abs(topRight - tbRight).toFixed(2));
      } else {
        const privBar = document.querySelector(".privacy-shield-bar");
        const toolbar1 = document.querySelector(".toolbar-primary-row");
        const privRight = privBar ? privBar.getBoundingClientRect().right : 0;
        const tbRight = toolbar1 ? toolbar1.getBoundingClientRect().right : 0;
        rightEdgeDelta = Number(Math.abs(privRight - tbRight).toFixed(2));
      }

      const clipped = [];
      for (const el of document.querySelectorAll(
        ".cell-size, .cell-speed, .cell-eta, .cell-peers, .filter-pills .pill-btn, .workspace-sidebar .sb-item, .watchdog-chip, .telemetry-pill, .btn-compact",
      )) {
        if (el.scrollWidth > el.clientWidth + 1) {
          clipped.push(`${el.className}:${el.textContent?.trim()}`);
        }
      }

      const pillsContainer = document.querySelector(".filter-pills");
      const pillsRect = pillsContainer?.getBoundingClientRect();
      const pillsRadius = pillsContainer
        ? parseFloat(getComputedStyle(pillsContainer).borderTopLeftRadius)
        : 0;
      const pillsCapsuleWrapped = Boolean(pillsRect && pillsRect.height > 44 && pillsRadius > 20);

      let alignIssues = [];
      let mobileCenterDelta = 0;
      let mobileBtnWidthDelta = 0;
      if (vw > 768) {
        const headers = Array.from(document.querySelectorAll('.torrent-grid-header [role="columnheader"]'));
        const cells = Array.from(document.querySelectorAll('[data-testid="torrent-row-1"] [role="gridcell"]'));
        for (let i = 0; i < headers.length; i++) {
          const hr = headers[i].getBoundingClientRect();
          const cr = cells[i]?.getBoundingClientRect();
          if (!cr || Math.abs(hr.left - cr.left) > 1.5 || Math.abs(hr.width - cr.width) > 1.5) {
            alignIssues.push(headers[i].textContent?.trim());
          }
        }
      } else {
        const metricsLine = document.querySelector('[data-testid="torrent-row-1"] .mobile-card-metrics');
        const mCells = metricsLine
          ? Array.from(metricsLine.children).filter((el) => getComputedStyle(el).display !== "none")
          : [];
        const centers = mCells.map((el) => {
          const r = el.getBoundingClientRect();
          return r.top + r.height / 2;
        });
        mobileCenterDelta =
          centers.length > 1 ? Number((Math.max(...centers) - Math.min(...centers)).toFixed(2)) : 0;
        const row1Btns = Array.from(
          document.querySelectorAll('[data-testid="torrent-row-1"] .mobile-card-actions button'),
        );
        const widths = row1Btns.map((b) => b.getBoundingClientRect().width);
        mobileBtnWidthDelta =
          widths.length > 1 ? Number((Math.max(...widths) - Math.min(...widths)).toFixed(2)) : 0;
      }

      let privBarRow1Delta = 0;
      let watchdogBelowRow1 = true;
      if (vw <= 680) {
        const pillEl = document.querySelector(".privacy-pill");
        const statusEl = document.querySelector(".transport-status-line");
        const wdEl = document.querySelector(".privacy-watchdog-row");
        if (pillEl && statusEl) {
          const pr = pillEl.getBoundingClientRect();
          const sr = statusEl.getBoundingClientRect();
          privBarRow1Delta = Number(
            Math.abs(pr.top + pr.height / 2 - (sr.top + sr.height / 2)).toFixed(2),
          );
          if (wdEl) {
            watchdogBelowRow1 = wdEl.getBoundingClientRect().top >= Math.min(pr.bottom, sr.bottom) - 1;
          }
        }
      }

      const pass =
        overflowX <= 1 &&
        (!isDesktopSidebar || Math.abs(sidebarWidth - expectedSidebarWidth) <= 2) &&
        rightEdgeDelta <= 2 &&
        clipped.length === 0 &&
        !pillsCapsuleWrapped &&
        alignIssues.length === 0 &&
        mobileCenterDelta <= 2 &&
        mobileBtnWidthDelta <= 1 &&
        privBarRow1Delta <= 4 &&
        watchdogBelowRow1;

      return {
        viewport: `${vw}x${window.innerHeight}`,
        pass,
        overflowX,
        sidebarWidth,
        rightEdgeDelta,
        clipped,
        pillsCapsuleWrapped,
        alignIssues,
        mobileCenterDelta,
        mobileBtnWidthDelta,
        privBarRow1Delta,
        watchdogBelowRow1,
      };
    }, w);
    sweepResults.push(m);
  }
  const failedSweep = sweepResults.filter((r) => !r.pass);
  record(
    "responsive-alignment-11-viewports",
    failedSweep.length === 0,
    JSON.stringify({ total: sweepResults.length, failedCount: failedSweep.length, failedSweep }),
    "15-downloads-900x720.png",
  );

  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(150);
  const shot390 = await capture(page, "14-downloads-mobile-390.png");
  const audit390 = await page.evaluate(() => {
    const pillsContainer = document.querySelector(".filter-pills");
    const pillsRect = pillsContainer?.getBoundingClientRect();
    const pillsRadius = pillsContainer
      ? parseFloat(getComputedStyle(pillsContainer).borderTopLeftRadius)
      : 0;
    const pillsCapsuleWrapped = Boolean(pillsRect && pillsRect.height > 44 && pillsRadius > 20);
    const pillsOut = Array.from(document.querySelectorAll(".filter-pills .pill-btn")).filter((p) => {
      const r = p.getBoundingClientRect();
      return r.left < 0 || r.right > 390.5 || p.scrollWidth > p.clientWidth + 1;
    }).length;
    const metricsLine = document.querySelector('[data-testid="torrent-row-1"] .mobile-card-metrics');
    const cells = metricsLine
      ? Array.from(metricsLine.children).filter((el) => getComputedStyle(el).display !== "none")
      : [];
    const centers = cells.map((el) => {
      const r = el.getBoundingClientRect();
      return r.top + r.height / 2;
    });
    const maxCenterDelta = centers.length > 1 ? Math.max(...centers) - Math.min(...centers) : 0;
    const clippedCells = cells.filter((el) => el.scrollWidth > el.clientWidth + 1).length;
    const watchdogDotContent = Array.from(
      document.querySelectorAll(".privacy-watchdog-row:not(.is-sidebar-kv) .watchdog-chip"),
    )
      .map((el) => getComputedStyle(el, "::before").content)
      .filter((c) => c && c !== "none" && c !== '""');
    return {
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      pillsOut,
      pillsHeight: pillsRect ? Number(pillsRect.height.toFixed(2)) : 0,
      pillsRadius: Number(pillsRadius.toFixed(2)),
      pillsCapsuleWrapped,
      maxCenterDelta: Number(maxCenterDelta.toFixed(2)),
      clippedCells,
      watchdogDotContent,
    };
  });
  record(
    "responsive-390x844-mobile",
    Boolean(
      audit390.overflowX <= 1 &&
        audit390.pillsOut === 0 &&
        !audit390.pillsCapsuleWrapped &&
        audit390.maxCenterDelta <= 2 &&
        audit390.clippedCells === 0 &&
        audit390.watchdogDotContent.length === 0,
    ),
    JSON.stringify(audit390),
    shot390,
  );

  // -----------------------------------------------------------------------
  // 12. Inspector All Tabs + Hardlink Cluster Modals (1440x900)
  // -----------------------------------------------------------------------
  await page.setViewportSize({ width: 1440, height: 900 });
  await postDemoFixture(server.url, "reset");
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });
  await page.getByTestId("torrent-row-1").click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  await page.getByTestId("cluster-safety-section").waitFor({ state: "visible" });
  await page.getByTestId("cluster-sibling-count-badge").waitFor({ state: "visible" });
  const clusterOverviewShot = await capture(page, "18-inspector-cluster-overview-1440.png");

  // Visit Peers, Trackers (on torrent #3 with unregistered badge), and Pieces tabs
  await page.getByRole("tab", { name: "Peers" }).click();
  await page.getByTestId("inspector-encrypted-peers").waitFor({ state: "visible" });
  await page.getByTestId("torrent-row-3").click();
  await page.getByRole("tab", { name: /Trackers/i }).click();
  await page.getByTestId("inspector-trackers-pane").waitFor({ state: "visible" });
  const trackersTabShot = await capture(page, "18b-inspector-trackers-1440.png");
  const trackersTabAudit = await page.evaluate(() => {
    const pane = document.querySelector('[data-testid="inspector-trackers-pane"]');
    const urlText = document.querySelector('[data-testid="inspector-tracker-url-0"]')?.textContent ?? "";
    const hasUnregBadge = Boolean(document.querySelector('[data-testid="inspector-unregistered-badge"]'));
    return {
      hasPane: Boolean(pane),
      passkeyRedacted: urlText.includes("<redacted>"),
      hasUnregBadge,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    };
  });
  await page.getByRole("tab", { name: "Pieces" }).click();
  await page.waitForTimeout(80);
  await page.getByRole("tab", { name: "Overview" }).click();
  await page.getByTestId("torrent-row-1").click();
  await page.getByTestId("cluster-sibling-count-badge").waitFor({ state: "visible" });

  record(
    "inspector-all-5-tabs-and-cluster-overview",
    Boolean(
      trackersTabAudit.hasPane &&
        trackersTabAudit.passkeyRedacted &&
        trackersTabAudit.hasUnregBadge &&
        trackersTabAudit.overflowX <= 1,
    ),
    JSON.stringify(trackersTabAudit),
    clusterOverviewShot,
  );
  void trackersTabShot;

  // Cluster Relocate Modal
  await page.getByTestId("cluster-relocate-open-btn").click();
  await page.getByTestId("cluster-relocate-modal").waitFor({ state: "visible" });
  const relocateShot = await capture(page, "19-cluster-relocate-modal.png");
  const relocateOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  await page.getByTestId("cluster-relocate-dest-input").fill("/media/movies");
  await page.getByTestId("cluster-relocate-submit-btn").click();
  await page.getByTestId("cluster-relocate-result").waitFor({ state: "visible" });
  await page.locator('[data-testid="cluster-relocate-modal"] button[aria-label^="Close"]').click();

  // Cluster Delete 409 Conflict Modal
  allowExpected409 = true;
  await page.locator('[data-testid="inspector-panel"] button', { hasText: "Delete Files" }).click();
  await page.getByTestId("cluster-delete-modal").waitFor({ state: "visible" });
  allowExpected409 = false;
  const clusterDeleteShot = await capture(page, "20-cluster-delete-409-modal.png");
  const clusterDeleteAudit = await page.evaluate(() => ({
    hasModal: Boolean(document.querySelector('[data-testid="cluster-delete-modal"]')),
    hasDeleteForm: Boolean(document.querySelector('[data-testid="cluster-delete-form"]')),
    siblingRows: document.querySelectorAll('[data-testid="cluster-delete-siblings"] tbody tr').length,
    overflowX: document.documentElement.scrollWidth - window.innerWidth,
  }));
  await page.getByTestId("cluster-delete-submit-btn").click();
  await page.getByTestId("cluster-delete-modal").waitFor({ state: "hidden" });

  record(
    "cluster-relocate-and-delete-409-modals",
    Boolean(
      relocateOverflow <= 1 &&
        clusterDeleteAudit.hasModal &&
        clusterDeleteAudit.hasDeleteForm &&
        clusterDeleteAudit.siblingRows >= 1 &&
        clusterDeleteAudit.overflowX <= 1,
    ),
    JSON.stringify({ relocateOverflow, ...clusterDeleteAudit }),
    clusterDeleteShot,
  );
  void relocateShot;

  // Reset demo data before next modals
  await postDemoFixture(server.url, "reset");
  await page.getByTestId("torrent-row-1").waitFor({ state: "visible" });

  // -----------------------------------------------------------------------
  // 13. Create Torrent Modal, Tracker Manager & Command Palette (1440x900)
  // -----------------------------------------------------------------------
  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("open-create-torrent-btn").click();
  await page.getByTestId("create-torrent-modal").waitFor({ state: "visible" });
  await page.getByTestId("create-source-path-input").fill("/downloads/DemoRelease");
  await page.getByTestId("create-trackers-textarea").fill("https://tracker.opentrackr.org/announce");
  await page.getByTestId("create-start-seeding-checkbox").check();
  await page.getByTestId("submit-create-torrent-btn").click();
  await page.getByTestId("create-result-card").waitFor({ state: "visible" });
  const createShot = await capture(page, "21-create-torrent-modal.png");
  const createOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  await page.locator('[data-testid="create-torrent-modal"] button[aria-label^="Close"]').click();

  await page.getByTestId("columns-picker-btn").click();
  await page.getByTestId("open-tracker-manager-btn").click();
  await page.getByTestId("tracker-manager-modal").waitFor({ state: "visible" });
  await page.getByTestId("tracker-summary-pane").waitFor({ state: "visible" });
  await page.getByTestId("tracker-tab-batch").click();
  await page.getByTestId("batch-from-domain-input").fill("tracker.example.org");
  await page.getByTestId("batch-to-domain-input").fill("tracker.migrated.org");
  await page.getByTestId("batch-preview-btn").click();
  await page.getByTestId("batch-preview-report").waitFor({ state: "visible" });
  const trackerModalShot = await capture(page, "22-tracker-manager-modal.png");
  await page.getByTestId("tracker-tab-policies").click();
  await page.getByTestId("tracker-policies-pane").waitFor({ state: "visible" });
  const trackerPoliciesOverflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  await page.locator('[data-testid="tracker-manager-modal"] button[aria-label^="Close"]').click();

  await page.keyboard.press("Control+k");
  await page.getByTestId("command-palette-input").waitFor({ state: "visible" });
  await page.getByTestId("command-palette-input").fill("Orphan");
  await page.getByTestId("command-option-orphan-sweeper").waitFor({ state: "visible" });
  const paletteShot = await capture(page, "23-command-palette.png");
  await page.keyboard.press("Escape");

  record(
    "create-tracker-manager-and-command-palette",
    Boolean(createOverflow <= 1 && trackerPoliciesOverflow <= 1),
    JSON.stringify({ createOverflow, trackerPoliciesOverflow }),
    trackerModalShot,
  );
  void createShot;
  void paletteShot;

  // -----------------------------------------------------------------------
  // 14. All 8 Settings Tabs, Orphan Sweeper & Phone Pairing (1440x900)
  // -----------------------------------------------------------------------
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByTestId("settings-view").waitFor({ state: "visible" });

  await page.getByRole("tab", { name: "Downloads & Folders" }).click();
  await page.waitForTimeout(200);
  await capture(page, "24-settings-downloads.png");

  await page.getByRole("tab", { name: "Speed & Queue" }).click();
  await page.getByTestId("bandwidth-schedule-panel").waitFor({ state: "visible" });
  await page.waitForTimeout(200);
  await capture(page, "25-settings-speed-schedule.png");

  await page.getByRole("tab", { name: "Remote Access & Pairing" }).click();
  await page.waitForTimeout(200);
  await capture(page, "26-settings-remote-pairing.png");

  // Phone Pairing Modal from Diagnostics/Pairing button
  await page.getByTestId("open-phone-qr-btn").click();
  await page.getByTestId("generate-qr-btn").click();
  await page.getByTestId("qr-ticket-box").waitFor({ state: "visible" });
  await capture(page, "32-phone-pairing-modal.png");
  await page.locator('.modal-card button[aria-label^="Close"]').first().click();

  // Automation + Lifecycle + Orphan Sweeper
  await page.getByRole("tab", { name: "Automation" }).click();
  await page.getByTestId("lifecycle-settings-section").waitFor({ state: "visible" });
  await page.waitForTimeout(200);
  await capture(page, "27-settings-automation-lifecycle.png");

  await page.getByTestId("open-orphan-sweeper-btn").click();
  await page.getByTestId("orphan-scan-btn").waitFor({ state: "visible" });
  await page.getByTestId("orphan-scan-btn").click();
  await page.getByTestId("orphan-scan-results").waitFor({ state: "visible" });
  const orphanShot = await capture(page, "31-orphan-sweeper-modal.png");
  const orphanOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  await page.locator('.modal-card button[aria-label^="Close"]').first().click();

  await page.getByRole("tab", { name: "Updates" }).click();
  await page.getByTestId("updates-settings-section").waitFor({ state: "visible" });
  await page.getByTestId("updates-check-now-btn").click();
  await page.getByTestId("updates-candidate-card").waitFor({ state: "visible" });
  await page.waitForTimeout(200);
  await capture(page, "29-settings-updates.png");

  await page.getByRole("tab", { name: "All Settings" }).click();
  await page.getByTestId("settings-topbar-search").fill("kill");
  await page.waitForTimeout(200);
  await capture(page, "30-settings-all-search.png");
  await page.getByTestId("settings-topbar-search").fill("");

  record(
    "all-8-settings-tabs-orphan-and-updates",
    orphanOverflow <= 1,
    JSON.stringify({ orphanOverflow }),
    orphanShot,
  );

  // -----------------------------------------------------------------------
  // 15. Daylight Light Theme Contrast & Visual Audit (1440x900)
  // -----------------------------------------------------------------------
  await page.getByRole("tab", { name: "Appearance" }).click();
  await page.getByTestId("theme-option-daylight").click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });
  await page.waitForTimeout(220);
  const daylightSettingsShot = await capture(page, "35-daylight-settings-1440.png");

  const measureContrastIssues = async (surfaceName) =>
    page.evaluate((surface) => {
      const parseRgb = (str) => {
        const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([0-9.]+))?\)/);
        if (!m) return null;
        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1];
      };
      const blendOver = (fg, bg) => {
        const a = fg[3];
        return [
          fg[0] * a + bg[0] * (1 - a),
          fg[1] * a + bg[1] * (1 - a),
          fg[2] * a + bg[2] * (1 - a),
        ];
      };
      const luminance = ([r, g, b]) => {
        const ch = [r, g, b].map((v) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
      };
      const contrastRatio = (c1, c2) => {
        const l1 = luminance(c1);
        const l2 = luminance(c2);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      };
      const findOpaqueBg = (el) => {
        let cur = el;
        const layers = [];
        while (cur && cur.nodeType === 1) {
          const bg = parseRgb(getComputedStyle(cur).backgroundColor);
          if (bg && bg[3] > 0) layers.push(bg);
          if (bg && bg[3] >= 0.999) break;
          cur = cur.parentElement;
        }
        let rgb = [248, 249, 251];
        for (let i = layers.length - 1; i >= 0; i--) {
          rgb = blendOver(layers[i], rgb);
        }
        return rgb;
      };
      const selectors = [
        ".badge",
        ".state-pill",
        ".privacy-pill",
        ".muted-text",
        ".watchdog-chip",
        ".sb-item",
        ".tab-btn",
        ".btn-compact",
        ".btn-primary",
        ".btn-danger",
        ".kv-val",
        ".quarantine-alert-card strong",
        ".warn-banner",
        ".success-banner",
        ".error-banner",
      ].join(", ");
      const lowContrast = [];
      for (const el of document.querySelectorAll(selectors)) {
        const st = getComputedStyle(el);
        if (st.display === "none" || st.visibility === "hidden" || el.offsetParent === null) continue;
        if (!el.textContent?.trim()) continue;
        const fgRaw = parseRgb(st.color);
        if (!fgRaw) continue;
        const bg = findOpaqueBg(el);
        const fg = blendOver(fgRaw, bg);
        const ratio = contrastRatio(fg, bg);
        const threshold = el.matches(".badge, .muted-text, .watchdog-chip") ? 3.2 : 4.2;
        if (ratio < threshold) {
          lowContrast.push({
            surface,
            cls: el.className,
            text: el.textContent.trim().slice(0, 36),
            ratio: Number(ratio.toFixed(2)),
            fg: st.color,
            bg: bg.map(Math.round),
          });
        }
      }
      return lowContrast;
    }, surfaceName);

  const settingsContrastIssues = await measureContrastIssues("daylight-settings");
  await page.getByRole("button", { name: /^Downloads$/i }).first().click();
  await page.getByTestId("sidebar-filter-all").click();
  await page.getByTestId("torrent-row-3").click();
  await page.getByTestId("inspector-panel").waitFor({ state: "visible" });
  await page.waitForTimeout(120);
  const daylightDownloadsShot = await capture(page, "34-daylight-downloads-inspector-1440.png");
  const downloadsContrastIssues = await measureContrastIssues("daylight-downloads-inspector");
  const allDaylightContrast = [...settingsContrastIssues, ...downloadsContrastIssues];

  record(
    "daylight-theme-wcag-contrast",
    allDaylightContrast.length === 0,
    JSON.stringify({ issueCount: allDaylightContrast.length, sample: allDaylightContrast.slice(0, 8) }),
    daylightDownloadsShot,
  );
  void daylightSettingsShot;

  // Restore Obsidian before First-Run Wizard & Migration checks
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("tab", { name: "Appearance" }).click();
  await page.getByTestId("theme-option-obsidian").click();
  await page.getByTestId("app-toast").waitFor({ state: "visible" });

  // -----------------------------------------------------------------------
  // 16. First-Run Wizard (Unconfigured Fixture, 1440x900)
  // -----------------------------------------------------------------------
  await postDemoFixture(server.url, "unconfigured");
  await page.reload({ waitUntil: "networkidle" });
  await page.getByLabel("Remote Password").fill("admin");
  await page.getByRole("button", { name: "Sign In" }).click();
  await page.getByTestId("wizard-step-1").waitFor({ state: "visible" });
  const wizardShot = await capture(page, "36-first-run-wizard-1440.png");
  const wizardOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByTestId("wizard-step-2").waitFor({ state: "visible" });
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByTestId("wizard-step-3").waitFor({ state: "visible" });
  await page.getByRole("button", { name: "Finish & Apply Setup" }).click();
  await postDemoFixture(server.url, "reset");

  record(
    "first-run-wizard-3-steps",
    wizardOverflow <= 1,
    JSON.stringify({ wizardOverflow }),
    wizardShot,
  );

  // -----------------------------------------------------------------------
  // 17. Migration Wizard via Desktop Bridge Stub Page (1440x900)
  // -----------------------------------------------------------------------
  const desktopPage = await context.newPage();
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
        if (p.startsWith("/api/v1/torrents")) {
          return {
            status: 200,
            data: { rid: 1, total_torrents: 0, total_matching: 0, offset: 0, limit: 100, items: [] },
          };
        }
        return { status: 200, data: {} };
      },
      pickImportSource: async () => "C:\\Users\\demo\\AppData\\Local\\qBittorrent\\BT_backup",
      previewMigration: async (sourceDir) => ({
        detected_kind: "qbittorrent",
        source_dir: sourceDir,
        total_found: 2,
        ready_count: 2,
        missing_path_count: 0,
        already_exists_count: 0,
        error_count: 0,
        private_count: 1,
        unique_save_roots: ["/downloads/Movies"],
        categories: [
          { name: "movies", original_save_path: "D:\\Movies", remapped_save_path: "/downloads/Movies" },
        ],
        items: [
          {
            index: 0,
            source_kind: "qbittorrent",
            info_hash_hex: "0123456789abcdef0123456789abcdef01234567",
            name: "Sample.Linux.ISO.2026",
            is_private: true,
            total_size: 2_147_483_648,
            piece_count: 512,
            have_pieces: 512,
            original_save_path: "D:\\Movies",
            remapped_save_path: "/downloads/Movies",
            save_path_exists: true,
            payload_present: true,
            paused: false,
            sequential: false,
            category: "movies",
            tags: ["linux"],
            uploaded_bytes: 1_073_741_824,
            downloaded_bytes: 2_147_483_648,
            file_remap_count: 0,
            action: "import_ready",
            warnings: [],
          },
        ],
        truncated: false,
      }),
      executeMigration: async () => ({
        detected_kind: "qbittorrent",
        total_scanned: 2,
        imported_count: 2,
        paused_missing_count: 0,
        skipped_duplicates: 0,
        skipped_errors: 0,
        categories_merged: 1,
        approved_roots_added: 1,
        total_lazy_verify_pieces: 12,
        warnings: [],
        errors: [],
      }),
      subscribeDeltaSync: () => () => undefined,
    };
    window.__BT_DESKTOP_BRIDGE__ = mockBridge;
  });
  await desktopPage.goto(server.url, { waitUntil: "networkidle" });
  await desktopPage.getByRole("button", { name: "Settings" }).click();
  await desktopPage.getByRole("tab", { name: "Downloads & Folders" }).click();
  await desktopPage.getByTestId("open-migration-wizard-btn").click();
  await desktopPage.getByTestId("migration-pick-source-btn").click();
  await desktopPage.waitForFunction(
    () =>
      document.querySelector('[data-testid="migration-source-path"]')?.textContent?.includes("BT_backup"),
  );
  await desktopPage.getByTestId("migration-preview-submit-btn").click();
  await desktopPage.getByTestId("migration-preview-table").waitFor({ state: "visible" });
  const migrationShot = await capture(desktopPage, "37-migration-wizard-preview-1440.png");
  const migrationOverflow = await desktopPage.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  await desktopPage.getByTestId("migration-execute-btn").click();
  await desktopPage.getByTestId("migration-report-panel").waitFor({ state: "visible" });
  await desktopPage.close();

  record(
    "migration-wizard-desktop-3-steps",
    migrationOverflow <= 1,
    JSON.stringify({ migrationOverflow }),
    migrationShot,
  );

  record(
    "zero-runtime-console-and-network-errors",
    consoleErrors.length === 0 && pageErrors.length === 0 && failedRequests.length === 0,
    JSON.stringify({ consoleErrors, pageErrors, failedRequests }),
  );
} finally {
  await browser.close();
  await server.close();
}

const passed = checks.filter((c) => c.pass).length;
const failed = checks.filter((c) => !c.pass).length;
const report = {
  timestamp: new Date().toISOString(),
  browserChannel: channel,
  summary: { total: checks.length, passed, failed },
  screenshots,
  checks,
};
fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2), "utf8");

console.log(`\nDiskrete UI Audit (${channel}) — ${passed}/${checks.length} passed, ${failed} failed\n`);
for (const c of checks) {
  console.log(`${c.pass ? "PASS" : "FAIL"}  ${c.id}`);
  if (!c.pass) {
    console.log(`      ${c.detail}`);
  }
}
console.log(`\nReport: ${REPORT_PATH}`);
console.log(`Screenshots (${screenshots.length}): ${ARTIFACTS_DIR}`);

if (failed > 0) {
  process.exit(1);
}
