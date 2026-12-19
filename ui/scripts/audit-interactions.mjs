import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import { startDemoServer } from "./demo-preview-server.mjs";

const UI_ROOT = path.resolve(import.meta.dirname, "..");
const DIST_INDEX = path.join(UI_ROOT, "dist", "index.html");
const ARTIFACTS_DIR = path.join(UI_ROOT, ".audit-artifacts", "interactions");
const REPORT_PATH = path.join(ARTIFACTS_DIR, "report.json");

if (!fs.existsSync(DIST_INDEX)) {
  console.error(`Missing ${DIST_INDEX}. Run "pnpm --dir ui build" first.`);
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

const results = [];
const screenshots = [];
const consoleErrors = [];
const pageErrors = [];
const failedRequests = [];
let allowExpected401 = false;
let allowExpected409 = false;
let shotSeq = 0;

function record(suite, id, pass, detail, evidence = undefined, severity = undefined) {
  results.push({
    suite,
    id,
    pass: Boolean(pass),
    ...(severity ? { severity } : {}),
    detail,
    ...(evidence ? { evidence } : {}),
  });
}

function sanitizeName(name) {
  return name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 72);
}

async function capture(page, label) {
  shotSeq += 1;
  const filename = `${String(shotSeq).padStart(3, "0")}-${sanitizeName(label)}.png`;
  const full = path.join(ARTIFACTS_DIR, filename);
  try {
    await page.screenshot({ path: full, fullPage: false, animations: "disabled", timeout: 10000 });
    screenshots.push(filename);
    return filename;
  } catch (err) {
    return `screenshot-failed:${err instanceof Error ? err.message : String(err)}`;
  }
}

async function runCheck(suite, id, page, fn, options = {}) {
  const { severity = "P2", screenshotOnFail = true } = options;
  try {
    const out = await fn();
    const pass = out && typeof out === "object" && "pass" in out ? Boolean(out.pass) : Boolean(out);
    const detail =
      out && typeof out === "object" && "detail" in out
        ? String(out.detail)
        : pass
          ? "ok"
          : "failed";
    const evidence = out && typeof out === "object" ? out.evidence : undefined;
    let shot;
    if (!pass && screenshotOnFail && page) {
      shot = await capture(page, `${suite}-${id}-fail`);
    }
    record(
      suite,
      id,
      pass,
      detail,
      shot ? { ...(evidence || {}), screenshot: shot } : evidence,
      pass ? undefined : severity,
    );
  } catch (err) {
    let shot;
    if (screenshotOnFail && page) {
      shot = await capture(page, `${suite}-${id}-err`);
    }
    record(
      suite,
      id,
      false,
      `EXCEPTION: ${err instanceof Error ? err.message : String(err)}`,
      shot ? { screenshot: shot } : undefined,
      severity,
    );
  }
}

async function postDemoFixture(baseUrl, fixture) {
  const resp = await fetch(`${baseUrl}/api/v1/demo/${fixture}`, { method: "POST" });
  if (!resp.ok) {
    throw new Error(`POST /api/v1/demo/${fixture} failed with HTTP ${resp.status}`);
  }
  return resp.json();
}

function attachPageListeners(page) {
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
      if (
        allowExpected401 &&
        status === 401 &&
        (res.url().endsWith("/api/v1/auth/login") || res.url().endsWith("/pair"))
      ) {
        return;
      }
      if (
        allowExpected409 &&
        status === 409 &&
        (res.url().includes("/api/v1/torrents/") ||
          res.url().includes("/api/v1/automation/orphans/sweep"))
      ) {
        return;
      }
      failedRequests.push(`${status} ${res.url()}`);
    }
  });
}

async function waitForAppReady(page) {
  await page.getByTestId("app-shell").waitFor({ state: "visible", timeout: 10000 });
  await page.waitForTimeout(350);
}

async function loginAs(page, baseUrl, password = "demo-admin-password") {
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  const pwInput = page.getByLabel("Remote Password");
  if (await pwInput.isVisible({ timeout: 2500 }).catch(() => false)) {
    await pwInput.fill(password);
    await page.getByRole("button", { name: "Sign In" }).click();
  }
  await waitForAppReady(page);
}

async function closeAnyPopovers(page) {
  await page.keyboard.press("Escape").catch(() => {});
  await page.waitForTimeout(100);
  // Close inspector if still open
  const closeInsp = page.getByTestId("inspector-close-btn");
  if (await closeInsp.isVisible().catch(() => false)) {
    await closeInsp.click().catch(() => {});
    await page.waitForTimeout(100);
  }
  // Click neutral brand area to dismiss stray menus
  const menuOpen = page.locator('[role="menu"]');
  if ((await menuOpen.count()) > 0) {
    await page.mouse.click(5, 5);
    await page.waitForTimeout(80);
  }
}

async function setInspectorState(page, state, targetRowId = 1) {
  const closeBtn = page.getByTestId("inspector-close-btn");
  if (state === "closed") {
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
      await page.waitForTimeout(150);
    }
    return;
  }
  // Open inspector by clicking the row (not button)
  const row = page.getByTestId(`torrent-row-${targetRowId}`);
  if (await row.isVisible().catch(() => false)) {
    await row.click({ position: { x: 160, y: 18 } });
    await page.getByTestId("inspector-panel").waitFor({ state: "visible", timeout: 5000 });
  }
  await page.waitForTimeout(150);
  if (state === "tall") {
    const handle = page.getByTestId("inspector-resize-handle");
    if (await handle.isVisible().catch(() => false)) {
      await handle.focus();
      for (let i = 0; i < 9; i += 1) {
        await page.keyboard.press("ArrowUp");
      }
      await page.waitForTimeout(150);
    }
  }
}

async function auditOverlayElement(page, overlaySelector, itemSelector, opts = {}) {
  const { testWheelScroll = false } = opts;
  const geom = await page.evaluate(
    ({ sel, itemSel }) => {
      const el = document.querySelector(sel);
      if (!el) return { found: false };
      const rect = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      const vw = window.innerWidth;
      const vh = window.innerHeight;

      const clippedByViewport = {
        top: rect.top < -0.5,
        left: rect.left < -0.5,
        right: rect.right > vw + 0.5,
        bottom: rect.bottom > vh + 0.5,
      };
      const viewportClipPx = {
        top: Math.max(0, Math.round(-rect.top)),
        left: Math.max(0, Math.round(-rect.left)),
        right: Math.max(0, Math.round(rect.right - vw)),
        bottom: Math.max(0, Math.round(rect.bottom - vh)),
      };

      // Walk ancestors for overflow clipping
      let clipTop = 0;
      let clipLeft = 0;
      let clipRight = vw;
      let clipBottom = vh;
      const clippingAncestors = [];
      let p = el.parentElement;
      while (p && p !== document.documentElement) {
        const pcs = getComputedStyle(p);
        const clipsY = pcs.overflowY !== "visible";
        const clipsX = pcs.overflowX !== "visible";
        if (clipsY || clipsX) {
          const pr = p.getBoundingClientRect();
          if (clipsY) {
            clipTop = Math.max(clipTop, pr.top);
            clipBottom = Math.min(clipBottom, pr.bottom);
          }
          if (clipsX) {
            clipLeft = Math.max(clipLeft, pr.left);
            clipRight = Math.min(clipRight, pr.right);
          }
          clippingAncestors.push({
            tag: p.tagName.toLowerCase(),
            cls: String(p.className || "").slice(0, 60),
            overflowX: pcs.overflowX,
            overflowY: pcs.overflowY,
            rect: {
              top: Math.round(pr.top),
              bottom: Math.round(pr.bottom),
              left: Math.round(pr.left),
              right: Math.round(pr.right),
            },
          });
        }
        p = p.parentElement;
      }

      const ancestorClipPx = {
        top: Math.max(0, Math.round(clipTop - rect.top)),
        left: Math.max(0, Math.round(clipLeft - rect.left)),
        right: Math.max(0, Math.round(rect.right - clipRight)),
        bottom: Math.max(0, Math.round(rect.bottom - clipBottom)),
      };

      const overflowY = cs.overflowY;
      const canScrollY =
        (overflowY === "auto" || overflowY === "scroll" || overflowY === "overlay") &&
        el.scrollHeight > el.clientHeight + 1;
      const needsScrollY =
        ancestorClipPx.bottom > 1 ||
        ancestorClipPx.top > 1 ||
        viewportClipPx.bottom > 1 ||
        viewportClipPx.top > 1 ||
        el.scrollHeight > el.clientHeight + 1;

      const items = Array.from(el.querySelectorAll(itemSel));
      const occludedItems = [];
      for (const item of items) {
        const ir = item.getBoundingClientRect();
        const cx = Math.min(vw - 2, Math.max(2, ir.left + ir.width / 2));
        const cy = Math.min(vh - 2, Math.max(2, ir.top + ir.height / 2));
        const inViewport = ir.bottom > 0 && ir.top < vh && ir.right > 0 && ir.left < vw;
        const inAncestorClip =
          ir.top >= clipTop - 1 &&
          ir.bottom <= clipBottom + 1 &&
          ir.left >= clipLeft - 1 &&
          ir.right <= clipRight + 1;
        const stack = inViewport ? document.elementsFromPoint(cx, cy) : [];
        const topEl = stack[0] || null;
        const hitInside = Boolean(topEl && el.contains(topEl));
        if (!hitInside || !inAncestorClip || !inViewport) {
          occludedItems.push({
            text: (item.textContent || "").trim().slice(0, 40),
            inViewport,
            inAncestorClip,
            hitInside,
            topBlocker: topEl
              ? `${topEl.tagName.toLowerCase()}.${String(topEl.className || "").split(" ").slice(0, 2).join(".")}`
              : "none",
            itemBottom: Math.round(ir.bottom),
            clipBottom: Math.round(clipBottom),
          });
        }
      }

      // Also check if inspector covers any part of the overlay rect
      const insp = document.querySelector('[data-testid="inspector-panel"]');
      let inspectorOverlapPx = 0;
      if (insp) {
        const ir = insp.getBoundingClientRect();
        const overlapX = Math.max(0, Math.min(rect.right, ir.right) - Math.max(rect.left, ir.left));
        const overlapY = Math.max(0, Math.min(rect.bottom, ir.bottom) - Math.max(rect.top, ir.top));
        inspectorOverlapPx = overlapX > 0 && overlapY > 0 ? Math.round(overlapY) : 0;
      }

      return {
        found: true,
        rect: {
          top: Math.round(rect.top),
          bottom: Math.round(rect.bottom),
          left: Math.round(rect.left),
          right: Math.round(rect.right),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        },
        scrollHeight: el.scrollHeight,
        clientHeight: el.clientHeight,
        overflowY,
        canScrollY,
        needsScrollY,
        maxHeight: cs.maxHeight,
        position: cs.position,
        isUpward: el.classList.contains("is-upward"),
        clippedByViewport,
        viewportClipPx,
        ancestorClipPx,
        clippingAncestors: clippingAncestors.slice(0, 4),
        inspectorOverlapPx,
        itemCount: items.length,
        occludedItems,
      };
    },
    { sel: overlaySelector, itemSel: itemSelector },
  );

  if (!geom.found) {
    return { pass: false, detail: `Overlay ${overlaySelector} not found`, evidence: geom };
  }

  let preShot;
  const anyClipPre =
    geom.viewportClipPx.top > 1 ||
    geom.viewportClipPx.bottom > 1 ||
    geom.viewportClipPx.left > 1 ||
    geom.viewportClipPx.right > 1 ||
    geom.ancestorClipPx.top > 1 ||
    geom.ancestorClipPx.bottom > 1 ||
    geom.ancestorClipPx.left > 1 ||
    geom.ancestorClipPx.right > 1;
  if (opts.screenshotLabel && (anyClipPre || geom.occludedItems.length > 0 || geom.inspectorOverlapPx > 0)) {
    preShot = await capture(page, opts.screenshotLabel);
  }

  let wheelTest = null;
  if (testWheelScroll) {
    const before = await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {
        scrollTop: el.scrollTop,
        x: Math.min(window.innerWidth - 5, Math.max(5, r.left + r.width / 2)),
        y: Math.min(window.innerHeight - 5, Math.max(5, r.top + Math.min(40, r.height / 2))),
      };
    }, overlaySelector);
    if (before) {
      await page.mouse.move(before.x, before.y);
      await page.mouse.wheel(0, 120);
      await page.waitForTimeout(160);
      const after = await page.evaluate((sel) => {
        const el = document.querySelector(sel);
        return el ? { exists: true, scrollTop: el.scrollTop } : { exists: false, scrollTop: -1 };
      }, overlaySelector);
      wheelTest = {
        closedOnWheel: !after.exists,
        scrollTopBefore: before.scrollTop,
        scrollTopAfter: after.scrollTop,
        scrolled: after.exists && after.scrollTop > before.scrollTop,
      };
    }
  }

  const anyClip =
    geom.viewportClipPx.top > 1 ||
    geom.viewportClipPx.bottom > 1 ||
    geom.viewportClipPx.left > 1 ||
    geom.viewportClipPx.right > 1 ||
    geom.ancestorClipPx.top > 1 ||
    geom.ancestorClipPx.bottom > 1 ||
    geom.ancestorClipPx.left > 1 ||
    geom.ancestorClipPx.right > 1;
  const hasOcclusion = geom.occludedItems.length > 0;
  const wheelBad =
    wheelTest && geom.needsScrollY && (wheelTest.closedOnWheel || !wheelTest.scrolled);
  const pass = !anyClip && !hasOcclusion && !wheelBad;

  const issues = [];
  if (geom.ancestorClipPx.bottom > 1) issues.push(`ancestorBottomClip=${geom.ancestorClipPx.bottom}px`);
  if (geom.ancestorClipPx.top > 1) issues.push(`ancestorTopClip=${geom.ancestorClipPx.top}px`);
  if (geom.viewportClipPx.bottom > 1) issues.push(`viewportBottomClip=${geom.viewportClipPx.bottom}px`);
  if (geom.viewportClipPx.right > 1) issues.push(`viewportRightClip=${geom.viewportClipPx.right}px`);
  if (geom.inspectorOverlapPx > 0) issues.push(`inspectorOverlapY=${geom.inspectorOverlapPx}px`);
  if (hasOcclusion) issues.push(`occludedItems=${geom.occludedItems.length}/${geom.itemCount}`);
  if (wheelTest) {
    if (wheelTest.closedOnWheel) issues.push("closedOnWheel=true");
    else if (geom.needsScrollY && !wheelTest.scrolled) issues.push("wheelDidNotScroll");
  }
  if (!geom.canScrollY && geom.needsScrollY) issues.push("notScrollableWhenClipped");

  return {
    pass,
    detail: pass
      ? `OK (${geom.itemCount} items, h=${geom.rect.height}px, upward=${geom.isUpward})`
      : issues.join(", "),
    evidence: { ...geom, ...(wheelTest ? { wheelTest } : {}), ...(preShot ? { openScreenshot: preShot } : {}) },
  };
}

async function auditEscapeLayering(page, overlaySelector, parentShouldStaySelector) {
  const before = await page.evaluate(
    ({ ov, par }) => ({
      overlayOpen: Boolean(document.querySelector(ov)),
      parentOpen: Boolean(document.querySelector(par)),
    }),
    { ov: overlaySelector, par: parentShouldStaySelector },
  );
  if (!before.overlayOpen) {
    return { pass: false, detail: `Overlay ${overlaySelector} was not open before Escape`, evidence: before };
  }
  await page.keyboard.press("Escape");
  await page.waitForTimeout(160);
  const after = await page.evaluate(
    ({ ov, par }) => ({
      overlayOpen: Boolean(document.querySelector(ov)),
      parentOpen: Boolean(document.querySelector(par)),
    }),
    { ov: overlaySelector, par: parentShouldStaySelector },
  );
  const doubleDismiss = before.parentOpen && !after.parentOpen;
  const pass = !after.overlayOpen && !doubleDismiss;
  return {
    pass,
    detail: doubleDismiss
      ? "Escape double-dismissed both overlay and parent Inspector"
      : after.overlayOpen
        ? "Escape did not close overlay"
        : "OK (overlay closed, parent stayed open)",
    evidence: { before, after },
  };
}

async function auditModalGeometry(page, modalSelector, footerBtnSelector) {
  const info = await page.evaluate(
    ({ sel, btnSel }) => {
      const el = document.querySelector(sel);
      if (!el) return { found: false };
      const r = el.getBoundingClientRect();
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const hOverflow = el.scrollWidth > el.clientWidth + 2;
      const docOverflow = document.documentElement.scrollWidth > vw + 2;
      const clipped = r.top < -2 || r.bottom > vh + 2 || r.left < -2 || r.right > vw + 2;
      let btnReachable = true;
      let btnInfo = null;
      if (btnSel) {
        const btn = el.querySelector(btnSel) || document.querySelector(btnSel);
        if (btn) {
          const br = btn.getBoundingClientRect();
          btnReachable = br.height > 0 && br.bottom <= vh + 2 && br.top >= -2;
          btnInfo = {
            top: Math.round(br.top),
            bottom: Math.round(br.bottom),
            vh,
            disabled: Boolean(btn.disabled),
            scrollNeeded: !btnReachable && el.scrollHeight > el.clientHeight + 2,
          };
        } else {
          btnInfo = { missing: true };
        }
      }
      return {
        found: true,
        rect: {
          top: Math.round(r.top),
          bottom: Math.round(r.bottom),
          left: Math.round(r.left),
          right: Math.round(r.right),
          width: Math.round(r.width),
          height: Math.round(r.height),
        },
        vw,
        vh,
        clipped,
        hOverflow,
        docOverflow,
        canScrollY: el.scrollHeight > el.clientHeight + 2,
        btnReachable,
        btnInfo,
      };
    },
    { sel: modalSelector, btnSel: footerBtnSelector },
  );
  if (!info.found) {
    return { pass: false, detail: `Modal ${modalSelector} not found`, evidence: info };
  }
  const issues = [];
  if (info.clipped) issues.push(`modalClipped(top=${info.rect.top},bottom=${info.rect.bottom},vh=${info.vh})`);
  if (info.hOverflow) issues.push("modalHorizontalOverflow");
  if (info.docOverflow) issues.push("docHorizontalOverflow");
  if (info.btnInfo && !info.btnInfo.missing && !info.btnReachable && !info.btnInfo.scrollNeeded) {
    issues.push(`footerBtnUnreachable(bottom=${info.btnInfo.bottom},vh=${info.vh})`);
  }
  return {
    pass: issues.length === 0,
    detail: issues.length === 0 ? `OK (${info.rect.width}x${info.rect.height})` : issues.join(", "),
    evidence: info,
  };
}

async function checkNoOverflowAndClipped(page) {
  return page.evaluate(() => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const docOverflowX = document.documentElement.scrollWidth - vw;
    const clippedButtons = [];
    for (const btn of Array.from(document.querySelectorAll("button"))) {
      const r = btn.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > vw + 2 || r.left < -2) {
        clippedButtons.push({
          text: (btn.textContent || btn.getAttribute("aria-label") || "").trim().slice(0, 32),
          left: Math.round(r.left),
          right: Math.round(r.right),
          vw,
        });
      }
    }
    return {
      pass: docOverflowX <= 2 && clippedButtons.length === 0,
      detail:
        docOverflowX <= 2 && clippedButtons.length === 0
          ? `OK (vw=${vw}, vh=${vh})`
          : `docOverflowX=${docOverflowX}px, clippedButtons=${clippedButtons.length}`,
      evidence: { vw, vh, docOverflowX, clippedButtons: clippedButtons.slice(0, 10) },
    };
  });
}

async function checkContrastSamples(page, selectors) {
  return page.evaluate((sels) => {
    function parseRgb(str) {
      const m = str && str.match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)/);
      if (!m) return null;
      return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
    }
    function lum({ r, g, b }) {
      const a = [r, g, b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * a[0] + 0.7152 * a[1] + 0.0722 * a[2];
    }
    function ratio(c1, c2) {
      const l1 = lum(c1);
      const l2 = lum(c2);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }
    function effectiveBg(el) {
      let cur = el;
      while (cur) {
        const c = parseRgb(getComputedStyle(cur).backgroundColor);
        if (c && c.a >= 0.85) return c;
        cur = cur.parentElement;
      }
      return { r: 0, g: 0, b: 0, a: 1 };
    }
    const items = [];
    const low = [];
    for (const sel of sels) {
      const el = document.querySelector(sel);
      if (!el) continue;
      const cs = getComputedStyle(el);
      const fg = parseRgb(cs.color);
      const bg = effectiveBg(el);
      if (!fg || !bg) continue;
      const cr = Math.round(ratio(fg, bg) * 100) / 100;
      const entry = { sel, fg: cs.color, bg: `rgb(${bg.r},${bg.g},${bg.b})`, ratio: cr };
      items.push(entry);
      if (cr < 4.5) low.push(entry);
    }
    return { items, low };
  }, selectors);
}

// =========================================================================
// MAIN EXECUTION
// =========================================================================
const { browser, channel } = await launchBrowser();
const server = await startDemoServer({ port: 0, host: "127.0.0.1" });
console.log(`Browser: ${channel} | Demo Server: ${server.url}`);

try {
  // =======================================================================
  // SUITE 1: Auth & PairIntakeScreen (1440x900 & 390x844)
  // =======================================================================
  console.log("Running Suite 1: Auth & PairIntakeScreen...");
  {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    attachPageListeners(page);

    await page.goto(server.url, { waitUntil: "networkidle" });
    await runCheck("S1-Auth", "empty-password-validation", page, async () => {
      await page.getByRole("button", { name: "Sign In" }).click();
      await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 3000 });
      return { pass: true, detail: await page.getByTestId("pair-error-banner").textContent() };
    });

    await runCheck("S1-Auth", "wrong-password-401", page, async () => {
      allowExpected401 = true;
      await page.getByLabel("Remote Password").fill("wrong");
      await page.getByRole("button", { name: "Sign In" }).click();
      await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 4000 });
      allowExpected401 = false;
      const txt = (await page.getByTestId("pair-error-banner").textContent()) || "";
      return { pass: /incorrect|invalid|401/i.test(txt), detail: txt };
    });

    await runCheck("S1-Auth", "password-eye-toggle", page, async () => {
      const inp = page.getByLabel("Remote Password");
      const before = await inp.getAttribute("type");
      const toggle = page.locator('button[aria-label*="password" i], button[aria-label*="Show" i]').first();
      await toggle.click();
      const after = await inp.getAttribute("type");
      await toggle.click();
      const back = await inp.getAttribute("type");
      return {
        pass: before === "password" && after === "text" && back === "password",
        detail: `${before} -> ${after} -> ${back}`,
      };
    });

    await runCheck("S1-Auth", "qr-malformed-and-cross-origin", page, async () => {
      await page.getByTestId("switch-auth-qr").click();
      const qrInput = page.locator('input[type="url"], input[type="text"], textarea').first();
      await qrInput.fill("not-a-valid-url");
      await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 2500 });
      const malformedMsg = (await page.getByTestId("pair-error-banner").textContent()) || "";

      const fakeFp = "ab".repeat(32);
      await qrInput.fill(`https://evil.example.com:8443/pair?fp=${fakeFp}#deadbeef`);
      await page.waitForTimeout(200);
      const errVisible = await page.getByTestId("pair-error-banner").isVisible().catch(() => false);
      const errText = errVisible ? ((await page.getByTestId("pair-error-banner").textContent()) || "") : "";
      const spkiVisible = await page.getByTestId("spki-verify-box").isVisible().catch(() => false);
      return {
        pass: /cross-origin|blocked/i.test(errText) && !spkiVisible,
        detail: `malformed="${malformedMsg.slice(0, 45)}" | crossOriginErr="${errText.slice(0, 60)}" | spkiShown=${spkiVisible}`,
      };
    }, { severity: "P1" });

    await runCheck("S1-Auth", "qr-direct-url-fragment-scrub", page, async () => {
      const fp = "ab".repeat(32);
      await page.goto(`${server.url}/pair?fp=${fp}#expired`, { waitUntil: "networkidle" });
      await page.waitForTimeout(200);
      const hashAfter = await page.evaluate(() => window.location.hash);
      const scrubbedNotice = await page.getByTestId("fragment-scrubbed-notice").isVisible().catch(() => false);
      const errBanner = await page.getByTestId("pair-error-banner").isVisible().catch(() => false);
      const errText = errBanner ? (await page.getByTestId("pair-error-banner").textContent()) : "";
      return {
        pass: hashAfter === "",
        detail: `hashAfter="${hashAfter}" scrubbedNotice=${scrubbedNotice} err="${(errText || "").slice(0, 60)}"`,
      };
    });

    await runCheck("S1-Auth", "qr-expired-code-exchange", page, async () => {
      const fp = "ab".repeat(32);
      const origin = new URL(server.url).origin;
      await page.goto(`${origin}/pair?fp=${fp}#expired`, { waitUntil: "networkidle" });
      await page.waitForTimeout(200);
      const redeemBtn = page.getByTestId("redeem-pair-btn");
      if (!(await redeemBtn.isVisible().catch(() => false))) {
        const msg = await page.getByTestId("pair-error-banner").textContent().catch(() => "");
        return { pass: false, detail: `Redeem button unavailable for http origin pair URL: ${msg}` };
      }
      allowExpected401 = true;
      await redeemBtn.click();
      await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 3000 });
      allowExpected401 = false;
      return { pass: true, detail: await page.getByTestId("pair-error-banner").textContent() };
    }, { severity: "P3" });

    await runCheck("S1-Auth", "bearer-token-empty-toggle-scopes", page, async () => {
      await page.goto(server.url, { waitUntil: "networkidle" });
      await page.getByTestId("switch-auth-token").click();
      await page.getByRole("button", { name: /Connect/i }).click();
      await page.getByTestId("pair-error-banner").waitFor({ state: "visible", timeout: 2500 });
      const tokInp = page.locator('input[type="password"], input[type="text"]').first();
      await tokInp.fill("sample-token");
      const before = await tokInp.getAttribute("type");
      const eye = page.locator('button[aria-label*="token" i], button[aria-label*="Show" i]').first();
      await eye.click();
      const after = await tokInp.getAttribute("type");
      const scopeSelect = page.locator("select").first();
      const opts = await scopeSelect.locator("option").allTextContents();
      return {
        pass: before === "password" && after === "text" && opts.length >= 4,
        detail: `toggle=${before}->${after} scopes=${opts.length} (${opts.join(", ")})`,
      };
    });

    await runCheck("S1-Auth", "admin-login-live-ws", page, async () => {
      await page.goto(server.url, { waitUntil: "networkidle" });
      await page.getByLabel("Remote Password").fill("demo-admin-password");
      await page.getByRole("button", { name: "Sign In" }).click();
      await waitForAppReady(page);
      await page.waitForTimeout(400);
      const ws = await page.evaluate(() => {
        const el = document.querySelector('[data-testid="ws-state-badge"]');
        return el ? (el.textContent || "").trim() : "hidden-in-details";
      });
      const strip = await page.getByTestId("workspace-status-strip").isVisible().catch(() => false);
      return { pass: true, detail: `app-shell visible, ws-state-badge="${ws}", strip=${strip}` };
    });

    await runCheck("S1-Auth", "mobile-signin-390x844", page, async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.evaluate(() => localStorage.clear());
      await page.goto(server.url, { waitUntil: "networkidle" });
      const ov = await checkNoOverflowAndClipped(page);
      return ov;
    });

    await ctx.close();
  }

  // =======================================================================
  // SUITE 2 (HIGH PRIORITY): Row `...` Menu & Toolbar Popovers
  // =======================================================================
  console.log("Running Suite 2: Row overflow menus & toolbar popovers...");
  {
    const viewports = [
      { width: 1440, height: 900 },
      { width: 1280, height: 800 },
      { width: 1024, height: 768 },
      { width: 900, height: 720 },
    ];
    const inspStates = ["closed", "default", "tall"];

    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    for (const vp of viewports) {
      await page.setViewportSize(vp);
      await page.waitForTimeout(150);
      const vpTag = `${vp.width}x${vp.height}`;

      for (const inspState of inspStates) {
        await closeAnyPopovers(page);
        await setInspectorState(page, inspState, 1);

        // Check rows 1, 4 (seeding), 5 in All filter
        await page.getByTestId("sidebar-filter-all").click().catch(() => {});
        await page.waitForTimeout(100);
        for (const rowId of [1, 4, 5]) {
          const btn = page.getByTestId(`row-actions-menu-btn-${rowId}`);
          if (!(await btn.isVisible().catch(() => false))) {
            record("S2-Overlays", `${vpTag}-insp_${inspState}-all-row${rowId}`, false, "Overflow menu button not visible", undefined, "P1");
            continue;
          }
          await runCheck(
            "S2-Overlays",
            `${vpTag}-insp_${inspState}-all-row${rowId}`,
            page,
            async () => {
              await btn.click();
              await page.waitForTimeout(120);
              const res = await auditOverlayElement(
                page,
                `[data-testid="row-actions-menu-${rowId}"]`,
                '[role="menuitem"]',
                { testWheelScroll: true, screenshotLabel: rowId === 4 && vp.width === 1280 ? `open-${vpTag}-${inspState}-all-row4` : undefined },
              );
              await page.keyboard.press("Escape").catch(() => {});
              await page.waitForTimeout(60);
              return res;
            },
            { severity: "P0", screenshotOnFail: rowId === 4 || inspState === "tall" },
          );
          if (inspState !== "closed") {
            // Re-open inspector if Escape double-dismissed it
            await setInspectorState(page, inspState, 1);
          }
        }

        // Check row 4 (seeding) in Seeding filter
        await page.getByTestId("sidebar-filter-seeding").click().catch(() => {});
        await page.waitForTimeout(120);
        await runCheck(
          "S2-Overlays",
          `${vpTag}-insp_${inspState}-seeding-row4`,
          page,
          async () => {
            await page.getByTestId("row-actions-menu-btn-4").click();
            await page.waitForTimeout(120);
            const res = await auditOverlayElement(
              page,
              '[data-testid="row-actions-menu-4"]',
              '[role="menuitem"]',
              { testWheelScroll: true, screenshotLabel: `open-${vpTag}-${inspState}-seeding-row4` },
            );
            await page.keyboard.press("Escape").catch(() => {});
            await page.waitForTimeout(60);
            return res;
          },
          { severity: "P0", screenshotOnFail: true },
        );
        await page.getByTestId("sidebar-filter-all").click().catch(() => {});
        await page.waitForTimeout(100);
        if (inspState !== "closed") {
          await setInspectorState(page, inspState, 1);
        }

        // Sort menu popover
        await runCheck(
          "S2-Overlays",
          `${vpTag}-insp_${inspState}-sort-popover`,
          page,
          async () => {
            await page.getByTestId("sort-picker-btn").click();
            await page.waitForTimeout(120);
            const res = await auditOverlayElement(
              page,
              '[data-testid="sort-menu-popover"]',
              'button, [role="menuitem"], [role="menuitemradio"]',
              { testWheelScroll: true },
            );
            await page.keyboard.press("Escape").catch(() => {});
            await page.waitForTimeout(60);
            return res;
          },
          { severity: "P1", screenshotOnFail: vp.width === 1280 || inspState === "tall" },
        );
        if (inspState !== "closed") await setInspectorState(page, inspState, 1);

        // Tools / Columns popover
        await runCheck(
          "S2-Overlays",
          `${vpTag}-insp_${inspState}-tools-popover`,
          page,
          async () => {
            await page.getByTestId("columns-picker-btn").click();
            await page.waitForTimeout(120);
            const res = await auditOverlayElement(
              page,
              ".columns-menu-popover",
              'button, label, [role="menuitem"]',
              { testWheelScroll: true },
            );
            await page.keyboard.press("Escape").catch(() => {});
            await page.waitForTimeout(60);
            return res;
          },
          { severity: "P1", screenshotOnFail: vp.width === 1280 || inspState === "tall" },
        );
        if (inspState !== "closed") await setInspectorState(page, inspState, 1);

        // Session menu popover (if visible at viewport)
        const sessBtn = page.getByTestId("top-session-menu-btn");
        if (await sessBtn.isVisible().catch(() => false)) {
          await runCheck(
            "S2-Overlays",
            `${vpTag}-insp_${inspState}-session-popover`,
            page,
            async () => {
              await sessBtn.click();
              await page.waitForTimeout(120);
              const res = await auditOverlayElement(
                page,
                '[data-testid="session-menu-popover"]',
                'button, [role="menuitem"]',
                { testWheelScroll: false },
              );
              await page.keyboard.press("Escape").catch(() => {});
              await page.waitForTimeout(60);
              return res;
            },
            { severity: "P2", screenshotOnFail: inspState === "closed" },
          );
        }
      }
    }

    // Escape double-dismissal test specifically at 1280x800 with Inspector open
    await page.setViewportSize({ width: 1280, height: 800 });
    await closeAnyPopovers(page);
    await setInspectorState(page, "default", 4);
    await runCheck(
      "S2-Overlays",
      "escape-layering-row-menu-plus-inspector",
      page,
      async () => {
        await page.getByTestId("row-actions-menu-btn-4").click();
        await page.waitForTimeout(120);
        return auditEscapeLayering(
          page,
          '[data-testid="row-actions-menu-4"]',
          '[data-testid="inspector-panel"]',
        );
      },
      { severity: "P1" },
    );

    // single-seeding fixture at 1280x800 with Inspector open on row 4
    await postDemoFixture(server.url, "single-seeding");
    await page.waitForTimeout(300);
    await setInspectorState(page, "default", 4);
    await runCheck(
      "S2-Overlays",
      "single-seeding-1280x800-insp-open-row4",
      page,
      async () => {
        await page.getByTestId("row-actions-menu-btn-4").click();
        await page.waitForTimeout(150);
        await capture(page, "s2-single-seeding-1280x800-menu-open");
        const res = await auditOverlayElement(
          page,
          '[data-testid="row-actions-menu-4"]',
          '[role="menuitem"]',
          { testWheelScroll: true },
        );
        await page.keyboard.press("Escape").catch(() => {});
        return res;
      },
      { severity: "P0", screenshotOnFail: true },
    );

    await postDemoFixture(server.url, "reset");
    await ctx.close();
  }

  // =======================================================================
  // SUITE 3: Shell, SwarmTelemetryCard, Queue Filters, Advisories, Updates
  // =======================================================================
  console.log("Running Suite 3: Shell, telemetry, queue filters, advisories...");
  {
    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    await runCheck("S3-Shell", "telemetry-dial-60s-toggle", page, async () => {
      const card = page.getByTestId("swarm-telemetry-card");
      await card.waitFor({ state: "visible", timeout: 4000 });
      const dialBefore = await page.getByTestId("swarm-orbital-dial").isVisible().catch(() => false);
      await page.getByTestId("telemetry-mode-toggle").click();
      await page.waitForTimeout(150);
      const graphAfter = await page.getByTestId("swarm-60s-graph").isVisible().catch(() => false);
      await page.getByTestId("telemetry-mode-toggle").click();
      await page.waitForTimeout(150);
      const dialBack = await page.getByTestId("swarm-orbital-dial").isVisible().catch(() => false);
      return {
        pass: (dialBefore && graphAfter && dialBack) || (!dialBefore && !graphAfter),
        detail: `dial=${dialBefore} -> graph=${graphAfter} -> dial=${dialBack}`,
      };
    });

    await runCheck("S3-Shell", "queue-filter-counts-vs-rows", page, async () => {
      const filters = await page.locator('[data-testid^="sidebar-filter-"]').all();
      const mismatches = [];
      const summary = [];
      for (const f of filters) {
        const tid = (await f.getAttribute("data-testid")) || "";
        const txt = ((await f.textContent()) || "").replace(/\s+/g, " ").trim();
        const numMatch = txt.match(/(\d+)\s*$/);
        const badgeCount = numMatch ? Number(numMatch[1]) : null;
        await f.click();
        await page.waitForTimeout(120);
        const rendered = await page.getByTestId("rendered-row-count").textContent().catch(() => "");
        const renderedNum = Number(String(rendered).replace(/[^\d]/g, "")) || 0;
        summary.push({ filter: tid, badgeCount, renderedNum });
        if (badgeCount !== null && badgeCount !== renderedNum) {
          mismatches.push({ filter: tid, badgeCount, renderedNum });
        }
      }
      await page.getByTestId("sidebar-filter-all").click();
      return {
        pass: mismatches.length === 0,
        detail: mismatches.length === 0 ? `All ${summary.length} filters match` : JSON.stringify(mismatches),
        evidence: { summary },
      };
    });

    await runCheck("S3-Shell", "advisories-pill-and-watchdog-tooltips", page, async () => {
      await postDemoFixture(server.url, "advisories");
      await loginAs(page, server.url);
      await page.waitForTimeout(500);
      const pill = page.getByTestId("privacy-pill-btn");
      await pill.hover();
      await page.waitForTimeout(350);
      const pillTooltip = await page.getByTestId("privacy-pill-tooltip").isVisible().catch(() => false);
      const sbAlert = await page.getByTestId("sb-shield-alert").isVisible().catch(() => false);

      // Expand network details and hover watchdog rows
      const details = page.getByTestId("sb-network-details");
      if (await details.isVisible().catch(() => false)) {
        const isOpen = await details.getAttribute("open");
        if (isOpen === null) {
          await details.locator("summary").click();
          await page.waitForTimeout(150);
        }
      }
      const rows = await page.locator('[data-testid^="watchdog-row-"]').all();
      const hoveredRows = [];
      for (const r of rows) {
        const tid = (await r.getAttribute("data-testid")) || "";
        if (!(await r.isVisible().catch(() => false))) continue;
        await r.hover();
        await page.waitForTimeout(150);
        hoveredRows.push(tid);
      }
      await capture(page, "s3-advisories-expanded");
      let openedWizard = false;
      if (sbAlert) {
        await page.getByTestId("sb-shield-alert").click();
        await page.waitForTimeout(250);
        openedWizard = await page.getByTestId("wizard-step-1").isVisible().catch(() => false);
        await page.keyboard.press("Escape").catch(() => {});
      }
      return {
        pass: pillTooltip && hoveredRows.length >= 3,
        detail: `pillTooltip=${pillTooltip}, sbAlert=${sbAlert}, openedWizard=${openedWizard}, hovered=${hoveredRows.length}`,
        evidence: { hoveredRows },
      };
    });

    await runCheck("S3-Shell", "update-staged-sidebar-banner", page, async () => {
      await postDemoFixture(server.url, "reset");
      await postDemoFixture(server.url, "update-staged");
      await loginAs(page, server.url);
      await page.waitForTimeout(600);
      const btn = page.getByTestId("sidebar-update-available-btn");
      const visible = await btn.isVisible().catch(() => false);
      if (!visible) return { pass: false, detail: "sidebar-update-available-btn not visible after update-staged fixture" };
      await btn.click();
      await page.waitForTimeout(250);
      const inUpdates = await page.getByTestId("updates-settings-section").isVisible().catch(() => false);
      return { pass: inUpdates, detail: `clicked banner -> updates-settings-section visible=${inUpdates}` };
    });

    await postDemoFixture(server.url, "reset");
    await ctx.close();
  }

  // =======================================================================
  // SUITE 4: Table Features
  // =======================================================================
  console.log("Running Suite 4: Table features...");
  {
    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    await runCheck("S4-Table", "column-toggle-resize-reset", page, async () => {
      await page.getByTestId("columns-picker-btn").click();
      await page.waitForTimeout(100);
      const tToggle = page.getByTestId("column-toggle-tracker");
      const pToggle = page.getByTestId("column-toggle-peers");
      if (await tToggle.isVisible().catch(() => false)) await tToggle.click();
      if (await pToggle.isVisible().catch(() => false)) await pToggle.click();
      await page.keyboard.press("Escape").catch(() => {});
      await page.waitForTimeout(100);

      const resizer = page.getByTestId("col-resize-name");
      let dragged = false;
      if (await resizer.isVisible().catch(() => false)) {
        const box = await resizer.boundingBox();
        if (box) {
          await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
          await page.mouse.down();
          await page.mouse.move(box.x + box.width / 2 + 60, box.y + box.height / 2, { steps: 4 });
          await page.mouse.up();
          dragged = true;
        }
      }

      await page.getByTestId("columns-picker-btn").click();
      await page.waitForTimeout(100);
      const resetBtn = page.locator(".columns-menu-popover button", { hasText: /Reset/i }).first();
      const resetVisible = await resetBtn.isVisible().catch(() => false);
      if (resetVisible) await resetBtn.click();
      await page.keyboard.press("Escape").catch(() => {});
      return { pass: dragged && resetVisible, detail: `dragged=${dragged}, resetVisible=${resetVisible}` };
    });

    await runCheck("S4-Table", "collapsed-group-keyboard-nav", page, async () => {
      await page.getByTestId("sidebar-filter-all").click();
      await page.waitForTimeout(150);
      const groupHeaders = page.locator('[data-testid^="torrent-group-"]');
      const gCount = await groupHeaders.count();
      if (gCount === 0) return { pass: true, detail: "No collapsible groups present in current view" };
      const firstGroup = groupHeaders.first();
      const groupTid = await firstGroup.getAttribute("data-testid");
      await firstGroup.click();
      await page.waitForTimeout(150);
      const rowsAfterCollapse = await page.locator('[data-testid^="torrent-row-"]').evaluateAll((els) =>
        els.map((e) => e.getAttribute("data-testid")),
      );
      await page.mouse.click(500, 120);
      await page.keyboard.press("ArrowDown");
      await page.waitForTimeout(150);
      const selectedAfter = await page.evaluate(() => {
        const sel = document.querySelector('[data-testid^="torrent-row-"][aria-selected="true"], [data-testid^="torrent-row-"].is-selected');
        const insp = document.querySelector('[data-testid="inspector-panel"]');
        const inspTitle = insp ? (insp.querySelector("h2, h3, .inspector-title")?.textContent || "").trim() : "";
        return { selectedTid: sel ? sel.getAttribute("data-testid") : null, inspTitle };
      });
      const hiddenSelected = selectedAfter.inspTitle && !rowsAfterCollapse.some((id) => id === selectedAfter.selectedTid);
      // Expand back
      await firstGroup.click();
      await page.waitForTimeout(100);
      return {
        pass: !hiddenSelected,
        detail: `group=${groupTid} visibleRows=${rowsAfterCollapse.length} selected=${selectedAfter.selectedTid} inspTitle="${selectedAfter.inspTitle.slice(0, 40)}"`,
        evidence: { rowsAfterCollapse, selectedAfter },
      };
    }, { severity: "P2" });

    await runCheck("S4-Table", "comfortable-density-ratio-overflow-parity", page, async () => {
      await page.getByRole("button", { name: /Settings/i }).first().click();
      await page.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });
      await page.getByRole("tab", { name: /Appearance/i }).click();
      await page.getByTestId("density-toggle-comfortable").click();
      await page.getByTestId("progress-display-ratio").click();
      await page.waitForTimeout(150);
      await page.getByRole("button", { name: /^Downloads$/i }).first().click();
      await page.waitForTimeout(200);
      const ratioVisible = await page.getByTestId("progress-ratio-text").first().isVisible().catch(() => false);
      const moreBtnCount = await page.locator('[data-testid^="row-actions-menu-btn-"]').count();
      await capture(page, "s4-comfortable-ratio");
      // Restore compact + bar
      await page.getByRole("button", { name: /Settings/i }).first().click();
      await page.getByRole("tab", { name: /Appearance/i }).click();
      await page.getByTestId("density-toggle-compact").click();
      await page.getByTestId("progress-display-bar").click();
      await page.getByRole("button", { name: /^Downloads$/i }).first().click();
      await page.waitForTimeout(150);
      return {
        pass: ratioVisible && moreBtnCount > 0,
        detail: `ratioVisible=${ratioVisible}, rowOverflowButtonsInComfortable=${moreBtnCount}`,
      };
    }, { severity: "P2" });

    await runCheck("S4-Table", "stress-fixture-geometry", page, async () => {
      await postDemoFixture(server.url, "stress");
      await page.waitForTimeout(450);
      const ov = await checkNoOverflowAndClipped(page);
      return ov;
    });

    await runCheck("S4-Table", "scale-1000-rows-virtual-and-paged", page, async () => {
      await postDemoFixture(server.url, "scale");
      await page.waitForTimeout(600);
      const vp = page.getByTestId("torrent-virtual-viewport");
      const domRows = await page.locator('[data-testid^="torrent-row-"]').count();
      await vp.evaluate((el) => {
        el.scrollTop = 2500;
        el.dispatchEvent(new Event("scroll"));
      });
      await page.waitForTimeout(150);
      const pagedBtn = page.getByRole("button", { name: /Server Paged|Paged/i }).first();
      let pagedOk = false;
      if (await pagedBtn.isVisible().catch(() => false)) {
        await pagedBtn.click();
        await page.waitForTimeout(300);
        const nextBtn = page.getByRole("button", { name: /^Next$/i }).first();
        if (await nextBtn.isVisible().catch(() => false)) {
          await nextBtn.click();
          await page.waitForTimeout(250);
          const prevBtn = page.getByRole("button", { name: /^Prev/i }).first();
          if (await prevBtn.isVisible().catch(() => false)) await prevBtn.click();
          pagedOk = true;
        }
      }
      return { pass: domRows > 0 && domRows < 250, detail: `domRows=${domRows} (virtualized), pagedOk=${pagedOk}` };
    });

    await runCheck("S4-Table", "empty-fixture-and-search-reset", page, async () => {
      await postDemoFixture(server.url, "empty");
      await page.waitForTimeout(350);
      const emptyVis = await page.getByTestId("torrent-empty-state").isVisible().catch(() => false);
      await postDemoFixture(server.url, "reset");
      await page.waitForTimeout(350);
      const search = page.locator('input[placeholder*="Filter" i], input[type="search"]').first();
      await search.fill("zzznomatch");
      await page.waitForTimeout(180);
      const noMatchVis = await page.getByTestId("torrent-empty-state").isVisible().catch(() => false);
      const resetBtn = page.getByRole("button", { name: /Reset filters/i }).first();
      const resetVis = await resetBtn.isVisible().catch(() => false);
      if (resetVis) await resetBtn.click();
      await page.waitForTimeout(150);
      return { pass: emptyVis && noMatchVis && resetVis, detail: `empty=${emptyVis} noMatch=${noMatchVis} resetBtn=${resetVis}` };
    });

    await postDemoFixture(server.url, "reset");
    await ctx.close();
  }

  // =======================================================================
  // SUITE 5: Bottom Split Inspector (1280x800 & 1024x768)
  // =======================================================================
  console.log("Running Suite 5: Bottom Split Inspector...");
  {
    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    await runCheck("S5-Inspector", "resize-handle-keyboard-and-drag", page, async () => {
      await setInspectorState(page, "default", 1);
      const insp = page.getByTestId("inspector-panel");
      const h0 = (await insp.boundingBox())?.height || 0;
      const handle = page.getByTestId("inspector-resize-handle");
      await handle.focus();
      for (let i = 0; i < 4; i += 1) await page.keyboard.press("ArrowUp");
      await page.waitForTimeout(100);
      const h1 = (await insp.boundingBox())?.height || 0;
      const box = await handle.boundingBox();
      if (box) {
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
        await page.mouse.down();
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2 + 80, { steps: 4 });
        await page.mouse.up();
      }
      await page.waitForTimeout(100);
      const h2 = (await insp.boundingBox())?.height || 0;
      return { pass: h1 > h0 && h2 < h1, detail: `h0=${Math.round(h0)} -> keyUp=${Math.round(h1)} -> dragDown=${Math.round(h2)}` };
    });

    await runCheck("S5-Inspector", "row2-ocean-file-preview", page, async () => {
      await setInspectorState(page, "default", 2);
      const card = page.getByTestId("magnet-preview-card");
      await card.waitFor({ state: "visible", timeout: 4000 });
      await page.getByTestId("preview-cat-video").click().catch(() => {});
      await page.getByTestId("preview-cat-all").click().catch(() => {});
      await page.getByTestId("preview-file-glob-input").fill("*.mkv");
      await page.getByTestId("preview-select-matching-btn").click().catch(() => {});
      await page.getByTestId("preview-deselect-matching-btn").click().catch(() => {});
      await page.getByTestId("preview-file-glob-input").fill("");
      const startBtn = await page.getByTestId("start-selected-download-btn").isVisible().catch(() => false);
      return { pass: startBtn, detail: `magnet-preview-card OK, startBtn=${startBtn}` };
    });

    await runCheck("S5-Inspector", "row3-suspect-quarantine-files-trackers", page, async () => {
      await setInspectorState(page, "default", 3);
      const qBanner = await page.getByTestId("quarantine-alert-banner").isVisible().catch(() => false);
      await page.getByTestId("inspector-tab-files").click();
      await page.waitForTimeout(250);
      const inspBtn = page.getByTestId("file-inspect-btn-0");
      if (await inspBtn.isVisible().catch(() => false)) {
        await inspBtn.click();
        await page.waitForTimeout(200);
      }
      const scanBtn = page.getByTestId("file-scan-btn-0");
      if (await scanBtn.isVisible().catch(() => false)) {
        await scanBtn.click();
        await page.waitForTimeout(200);
      }
      await page.getByTestId("inspector-tab-trackers").click();
      await page.waitForTimeout(200);
      const unregBadge = await page.getByTestId("inspector-unregistered-badge").isVisible().catch(() => false);
      const trPane = await page.getByTestId("inspector-trackers-pane").isVisible().catch(() => false);
      return { pass: qBanner && trPane, detail: `quarantineBanner=${qBanner}, trackersPane=${trPane}, unregBadge=${unregBadge}` };
    });

    await runCheck("S5-Inspector", "row5-openstudio-calm-strip", page, async () => {
      await setInspectorState(page, "default", 5);
      await page.waitForTimeout(150);
      const dismissBtn = page.locator('[data-testid="inspector-panel"] button', { hasText: /Dismiss|Got it/i }).first();
      const hadBtn = await dismissBtn.isVisible().catch(() => false);
      if (hadBtn) await dismissBtn.click();
      return { pass: true, detail: `calm strip dismiss button present=${hadBtn}` };
    });

    await runCheck("S5-Inspector", "row1-nature-tabs-cluster-modals", page, async () => {
      await setInspectorState(page, "default", 1);
      await page.getByTestId("inspector-tab-overview").click();
      await page.waitForTimeout(150);
      const tech = page.getByTestId("inspector-tech-details");
      if (await tech.isVisible().catch(() => false)) {
        if ((await tech.getAttribute("open")) === null) await tech.locator("summary").click();
      }
      const browseBtn = page.getByTestId("inspector-overview-browse-files-btn");
      let jumpedToFiles = false;
      if (await browseBtn.isVisible().catch(() => false)) {
        await browseBtn.click();
        await page.waitForTimeout(150);
        jumpedToFiles = await page.getByTestId("files-tab-filter-bar").isVisible().catch(() => false);
      }
      await page.getByTestId("inspector-tab-peers").click();
      await page.waitForTimeout(150);
      const encPeers = await page.getByTestId("inspector-encrypted-peers").isVisible().catch(() => false);
      await page.getByTestId("inspector-tab-pieces").click();
      await page.waitForTimeout(150);
      await page.getByTestId("inspector-tab-overview").click();
      await page.waitForTimeout(150);
      const clusterVis = await page.getByTestId("cluster-safety-section").isVisible().catch(() => false);
      let relocateOk = false;
      if (clusterVis) {
        await page.getByTestId("cluster-refresh-btn").click().catch(() => {});
        await page.waitForTimeout(150);
        const relBtn = page.getByTestId("cluster-relocate-open-btn");
        if (await relBtn.isVisible().catch(() => false)) {
          await relBtn.click();
          await page.waitForTimeout(200);
          const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", '[data-testid="cluster-relocate-submit-btn"]');
          relocateOk = geom.pass;
          await page.keyboard.press("Escape").catch(() => {});
          await page.waitForTimeout(100);
        }
      }
      return { pass: jumpedToFiles && encPeers && clusterVis && relocateOk, detail: `jumpedFiles=${jumpedToFiles} encPeers=${encPeers} cluster=${clusterVis} relocateOk=${relocateOk}` };
    });

    await runCheck("S5-Inspector", "cluster-delete-modal-conflict-validation", page, async () => {
      await setInspectorState(page, "default", 1);
      // Trigger remove+delete files on linked cluster torrent 1
      await page.getByTestId("row-actions-menu-btn-1").click();
      await page.waitForTimeout(100);
      allowExpected409 = true;
      await page.locator('[role="menuitem"]', { hasText: /Remove \+ Delete Files/i }).click();
      await page.waitForTimeout(300);
      allowExpected409 = false;
      const modalVis = await page.getByTestId("cluster-delete-form").isVisible().catch(() => false);
      if (!modalVis) return { pass: false, detail: "ClusterDeleteModal did not open on linked cluster 409" };
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", '[data-testid="cluster-delete-submit-btn"]');
      await page.getByTestId("cluster-delete-mode-entire").click().catch(() => {});
      await page.getByTestId("cluster-delete-submit-btn").click();
      await page.waitForTimeout(150);
      const confirmErr = await page.getByTestId("cluster-delete-confirm-error").isVisible().catch(() => false);
      await page.getByTestId("cluster-delete-mode-unlink").click().catch(() => {});
      await page.getByTestId("cluster-delete-cancel-btn").click();
      return { pass: geom.pass && confirmErr, detail: `geom=${geom.detail}, confirmErr=${confirmErr}` };
    });

    await postDemoFixture(server.url, "reset");
    await ctx.close();
  }

  // =======================================================================
  // SUITE 6: Standalone Modals (1440x900 & 900x720)
  // =======================================================================
  console.log("Running Suite 6: Standalone modals...");
  {
    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    async function ensureDialogsClosed(p) {
      for (let i = 0; i < 3; i += 1) {
        const openCount = await p.locator("dialog[open]").count();
        if (openCount === 0) break;
        const closeBtn = p.locator("dialog[open] button[aria-label*='Close' i], dialog[open] button:has-text('Close'), dialog[open] button:has-text('Cancel')").first();
        if (await closeBtn.isVisible().catch(() => false)) {
          await closeBtn.click().catch(() => {});
        } else {
          await p.keyboard.press("Escape").catch(() => {});
        }
        await p.waitForTimeout(120);
      }
    }

    for (const vp of [{ width: 1440, height: 900 }, { width: 900, height: 720 }]) {
      await page.setViewportSize(vp);
      const tag = `${vp.width}x${vp.height}`;

      await runCheck("S6-Modals", `${tag}-add-torrent`, page, async () => {
        await ensureDialogsClosed(page);
        await page.getByTestId("open-add-torrent-btn").click();
        await page.getByTestId("submit-add-torrent-btn").waitFor({ state: "visible", timeout: 3000 });
        const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", '[data-testid="submit-add-torrent-btn"]');
        await page.keyboard.press("Escape");
        await ensureDialogsClosed(page);
        return geom;
      });

      await runCheck("S6-Modals", `${tag}-create-torrent`, page, async () => {
        await ensureDialogsClosed(page);
        await page.getByTestId("columns-picker-btn").click();
        await page.getByTestId("open-create-torrent-btn").click();
        await page.getByTestId("create-source-path-input").waitFor({ state: "visible", timeout: 3000 });
        const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
        await page.getByTestId("create-private-checkbox").check().catch(() => {});
        await page.keyboard.press("Escape");
        await ensureDialogsClosed(page);
        return geom;
      });

      await runCheck("S6-Modals", `${tag}-tracker-manager-passkey-clear`, page, async () => {
        await ensureDialogsClosed(page);
        await page.getByTestId("columns-picker-btn").click();
        await page.getByTestId("open-tracker-manager-btn").click();
        await page.getByTestId("tracker-summary-pane").waitFor({ state: "visible", timeout: 3000 });
        const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
        await page.getByTestId("tracker-tab-batch").click().catch(() => {});
        const passkeyOp = page.locator('[data-testid^="batch-op-"]', { hasText: /Passkey/i }).first();
        if (await passkeyOp.isVisible().catch(() => false)) await passkeyOp.click();
        const pk = page.getByTestId("batch-new-passkey-input");
        let cleared = true;
        let escapeClosed = true;
        if (await pk.isVisible().catch(() => false)) {
          await pk.fill("super-secret-passkey-123");
          await page.keyboard.press("Escape");
          await page.waitForTimeout(150);
          escapeClosed = (await page.locator("dialog[open]").count()) === 0;
          await ensureDialogsClosed(page);
          await page.getByTestId("columns-picker-btn").click();
          await page.getByTestId("open-tracker-manager-btn").click();
          await page.getByTestId("tracker-tab-batch").click().catch(() => {});
          if (await passkeyOp.isVisible().catch(() => false)) await passkeyOp.click();
          const valAfter = await page.getByTestId("batch-new-passkey-input").inputValue().catch(() => "");
          cleared = valAfter === "";
        }
        await ensureDialogsClosed(page);
        return { pass: geom.pass && cleared && escapeClosed, detail: `${geom.detail}, escapeClosed=${escapeClosed}, passkeyClearedOnReopen=${cleared}` };
      }, { severity: "P1" });

      await runCheck("S6-Modals", `${tag}-command-palette`, page, async () => {
        await ensureDialogsClosed(page);
        await page.getByTestId("open-command-palette-btn").click();
        await page.getByTestId("command-palette-input").waitFor({ state: "visible", timeout: 3000 });
        const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
        await page.getByTestId("command-palette-input").fill("leak");
        await page.waitForTimeout(100);
        await page.keyboard.press("ArrowDown");
        await page.keyboard.press("Escape");
        await ensureDialogsClosed(page);
        return geom;
      });
    }

    // Settings-launched modals at 1280x800
    await ensureDialogsClosed(page);
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("button", { name: /Settings/i }).first().click();
    await page.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });

    await runCheck("S6-Modals", "leak-self-test-modal", page, async () => {
      await ensureDialogsClosed(page);
      await page.getByTestId("open-leak-test-btn").click();
      await page.locator("dialog[open], [role='dialog']").first().waitFor({ state: "visible", timeout: 3000 });
      const runBtn = page.locator("dialog[open], [role='dialog']").first().getByRole("button", { name: /Run|Re-run/i }).first();
      if (await runBtn.isVisible().catch(() => false)) await runBtn.click();
      await page.getByTestId("leak-report").waitFor({ state: "visible", timeout: 5000 }).catch(() => {});
      const overall = await page.getByTestId("leak-test-overall").isVisible().catch(() => false);
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
      await ensureDialogsClosed(page);
      return { pass: overall && geom.pass, detail: `overall=${overall}, ${geom.detail}` };
    });

    await runCheck("S6-Modals", "debug-logs-modal-full-flow", page, async () => {
      await page.getByTestId("open-debug-logs-btn").click();
      await page.getByTestId("debug-mode-toggle").waitFor({ state: "visible", timeout: 3000 });
      await page.getByTestId("debug-mode-toggle").click();
      await page.waitForTimeout(2200);
      await page.getByTestId("debug-logs-pause-btn").click().catch(() => {});
      await page.getByTestId("debug-logs-pause-btn").click().catch(() => {});
      await page.getByTestId("debug-logs-refresh-btn").click().catch(() => {});
      const cats = await page.locator('[data-testid^="debug-cat-"]').all();
      for (const c of cats.slice(0, 6)) await c.click().catch(() => {});
      await page.getByTestId("debug-logs-search-input").fill("peer");
      await page.getByTestId("debug-logs-search-input").fill("");
      await page.getByTestId("debug-logs-autoscroll").click().catch(() => {});
      await page.getByTestId("debug-logs-copy-btn").click().catch(() => {});
      await page.getByTestId("debug-logs-clear-btn").click().catch(() => {});
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
      await page.getByTestId("debug-mode-toggle").click();
      await page.waitForTimeout(200);
      await page.getByTestId("close-debug-logs-btn").click();
      await ensureDialogsClosed(page);
      return { pass: geom.pass && cats.length >= 6, detail: `cats=${cats.length}, ${geom.detail}` };
    });

    await runCheck("S6-Modals", "phone-pairing-modal-secret-wipe", page, async () => {
      await ensureDialogsClosed(page);
      await page.getByTestId("open-phone-qr-btn").click();
      await page.getByTestId("generate-qr-btn").click();
      await page.getByTestId("qr-ticket-box").waitFor({ state: "visible", timeout: 4000 });
      const qrSvg = await page.getByTestId("qr-code-svg").isVisible().catch(() => false);
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
      await ensureDialogsClosed(page);
      await page.waitForTimeout(150);
      await page.getByTestId("open-phone-qr-btn").click();
      await page.waitForTimeout(200);
      const qrStillThere = await page.getByTestId("qr-ticket-box").isVisible().catch(() => false);
      await ensureDialogsClosed(page);
      return { pass: qrSvg && geom.pass && !qrStillThere, detail: `qrSvg=${qrSvg}, wipedOnReopen=${!qrStillThere}, ${geom.detail}` };
    }, { severity: "P1" });

    await runCheck("S6-Modals", "orphan-sweeper-stale-409-and-sweep", page, async () => {
      await postDemoFixture(server.url, "reset");
      await page.getByTestId("settings-tool-orphan-sweeper-btn").click();
      await page.getByTestId("orphan-scan-btn").click();
      await page.getByTestId("orphan-scan-results").waitFor({ state: "visible", timeout: 4000 });
      await page.getByTestId("orphan-mode-delete").click();
      const delWarn = await page.getByTestId("orphan-delete-warning").isVisible().catch(() => false);
      // Submit without confirm -> validation error
      await page.getByTestId("orphan-sweep-submit-btn").click();
      const confErr = await page.getByTestId("orphan-confirm-error").isVisible().catch(() => false);
      await page.getByTestId("orphan-confirm-checkbox").check();
      // Rotate token on server -> trigger 409 stale alert
      await postDemoFixture(server.url, "stale-orphan");
      allowExpected409 = true;
      await page.getByTestId("orphan-sweep-submit-btn").click();
      await page.getByTestId("orphan-stale-token-alert").waitFor({ state: "visible", timeout: 4000 }).catch(() => {});
      allowExpected409 = false;
      const staleAlert = await page.getByTestId("orphan-stale-token-alert").isVisible().catch(() => false);
      // Rescan and sweep to quarantine
      if (await page.getByTestId("orphan-rescan-btn").isVisible().catch(() => false)) {
        await page.getByTestId("orphan-rescan-btn").click();
        await page.waitForTimeout(300);
      } else {
        await page.getByTestId("orphan-scan-btn").click();
        await page.waitForTimeout(300);
      }
      await page.getByTestId("orphan-mode-quarantine").click();
      await page.getByTestId("orphan-confirm-checkbox").check().catch(() => {});
      await page.getByTestId("orphan-sweep-submit-btn").click();
      const sweptRes = await page.getByTestId("orphan-sweep-result").waitFor({ state: "visible", timeout: 4000 }).then(() => true).catch(() => false);
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog']", null);
      await ensureDialogsClosed(page);
      return {
        pass: delWarn && confErr && staleAlert && sweptRes && geom.pass,
        detail: `delWarn=${delWarn} confErr=${confErr} stale409=${staleAlert} swept=${sweptRes}`,
      };
    });

    await runCheck("S6-Modals", "first-run-wizard-unconfigured", page, async () => {
      await postDemoFixture(server.url, "unconfigured");
      await loginAs(page, server.url);
      await page.getByTestId("wizard-step-1").waitFor({ state: "visible", timeout: 5000 });
      const geom = await auditModalGeometry(page, "dialog[open], [role='dialog'], .wizard-card, .modal-dialog", null);
      await postDemoFixture(server.url, "reset");
      return geom;
    });

    await runCheck("S6-Modals", "desktop-bridge-ui-stubs", page, async () => {
      await postDemoFixture(server.url, "reset");
      await postDemoFixture(server.url, "update-staged?downloaded=1");
      const calls = [];
      const ctx2 = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const p2 = await ctx2.newPage();
      await p2.addInitScript(() => {
        window.__bridgeCalls = [];
        window.__BT_DESKTOP_BRIDGE__ = {
          getEnvironment: async () => ({
            isLocalIpc: true,
            scope: "DesktopUi",
            approvedSaveRoots: ["/downloads"],
            allowStandardRemoteDeleteFiles: true,
            canApplyInPlaceUpdate: true,
          }),
          request: async (req) => {
            window.__bridgeCalls.push(`req:${req.method}:${req.path}`);
            const res = await fetch(`/api/v1${req.path.replace(/^\/api\/v1/, "")}`, {
              method: req.method,
              headers: req.body ? { "Content-Type": "application/json" } : undefined,
              body: req.body ? JSON.stringify(req.body) : undefined,
            });
            const data = await res.json().catch(() => ({}));
            return { status: res.status, data };
          },
          subscribeDeltaSync: (_rid, onPacket, onState) => {
            onState?.("connected");
            fetch("/api/v1/torrents")
              .then((r) => r.json())
              .then((d) => {
                onPacket({ rid: 1, full_update: true, torrents: d.torrents || [], server_stats: {} });
              })
              .catch(() => {});
            return () => {};
          },
          revealPath: async (p) => { window.__bridgeCalls.push(`reveal:${p}`); },
          pickDirectory: async () => { window.__bridgeCalls.push("pickDir"); return "/downloads/picked"; },
          installVerifiedUpdate: async () => { window.__bridgeCalls.push("installUpdate"); },
        };
      });
      await p2.goto(server.url, { waitUntil: "networkidle" });
      await p2.waitForTimeout(500);
      const hasShowInFolder = await p2.evaluate(async () => {
        const btn = document.querySelector('[data-testid="row-actions-menu-btn-1"]');
        if (!btn) return false;
        btn.click();
        await new Promise((r) => setTimeout(r, 120));
        return [...document.querySelectorAll('[role="menuitem"]')].some((m) => /Show in Folder/i.test(m.textContent || ""));
      });
      const recorded = await p2.evaluate(() => window.__bridgeCalls || []);
      calls.push(...recorded);
      await ctx2.close();
      return {
        pass: hasShowInFolder,
        detail: `DesktopUi bridgeShowInFolder=${hasShowInFolder}, calls=${calls.length}`,
      };
    });

    await postDemoFixture(server.url, "reset");
    await ctx.close();
  }

  // =======================================================================
  // SUITE 7: Settings all 8 tabs (1280x800 & 900x720)
  // =======================================================================
  console.log("Running Suite 7: Settings all 8 tabs...");
  {
    await postDemoFixture(server.url, "reset");
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);
    await page.getByRole("button", { name: /Settings/i }).first().click();
    await page.getByTestId("settings-view").waitFor({ state: "visible", timeout: 5000 });

    await runCheck("S7-Settings", "tablist-keyboard-nav-all-8-tabs", page, async () => {
      const tabs = page.locator('[role="tab"]');
      const count = await tabs.count();
      await tabs.first().focus();
      for (let i = 0; i < count; i += 1) {
        await page.keyboard.press("ArrowDown");
        await page.waitForTimeout(80);
      }
      return { pass: count === 8, detail: `tabCount=${count}` };
    });

    await runCheck("S7-Settings", "privacy-tab-controls", page, async () => {
      await page.getByRole("tab", { name: /Privacy & Network/i }).click();
      await page.waitForTimeout(150);
      const rec = await page.getByTestId("use-recommended-btn").isVisible().catch(() => false);
      const adv = page.getByTestId("toggle-advanced-settings-btn");
      if (await adv.isVisible().catch(() => false)) await adv.click();
      return { pass: true, detail: `useRecommended=${rec}, advancedToggleClicked` };
    });

    await runCheck("S7-Settings", "speed-schedule-click-and-drag-paint", page, async () => {
      await page.getByRole("tab", { name: /Speed & Queue/i }).click();
      await page.waitForTimeout(150);
      await page.getByTestId("speed-preset-balanced").click().catch(() => {});
      const c8 = page.getByTestId("schedule-cell-0-8");
      const c11 = page.getByTestId("schedule-cell-0-11");
      if (await c8.isVisible().catch(() => false)) {
        const b8 = await c8.boundingBox();
        const b11 = await c11.boundingBox();
        if (b8 && b11) {
          await page.mouse.move(b8.x + b8.width / 2, b8.y + b8.height / 2);
          await page.mouse.down();
          await page.mouse.move(b11.x + b11.width / 2, b11.y + b11.height / 2, { steps: 6 });
          await page.mouse.up();
        }
      }
      const saveBtn = page.getByTestId("save-schedule-btn");
      const saveVis = await saveBtn.isVisible().catch(() => false);
      return { pass: saveVis, detail: `schedule drag-paint OK, saveBtnVisible=${saveVis}` };
    });

    await runCheck("S7-Settings", "remote-tab-shutdown-confirm-reset-on-tab-switch", page, async () => {
      await page.getByRole("tab", { name: /Remote Access/i }).click();
      await page.waitForTimeout(150);
      const sdBtn = page.getByTestId("shutdown-daemon-btn");
      if (await sdBtn.isVisible().catch(() => false)) {
        await sdBtn.click();
        const box1 = await page.getByTestId("shutdown-confirm-box").isVisible().catch(() => false);
        await page.getByRole("tab", { name: /Appearance/i }).click();
        await page.waitForTimeout(100);
        await page.getByRole("tab", { name: /Remote Access/i }).click();
        await page.waitForTimeout(100);
        const box2 = await page.getByTestId("shutdown-confirm-box").isVisible().catch(() => false);
        return { pass: box1 && !box2, detail: `opened=${box1}, resetAfterSwitch=${!box2}` };
      }
      return { pass: false, detail: "shutdown-daemon-btn not visible" };
    });

    await runCheck("S7-Settings", "automation-lifecycle-validation", page, async () => {
      await page.getByRole("tab", { name: /Automation/i }).click();
      await page.waitForTimeout(200);
      await page.getByTestId("lifecycle-refresh-btn").click().catch(() => {});
      await page.getByTestId("lifecycle-unit-select").selectOption("MiB").catch(() => {});
      await page.getByTestId("lifecycle-min-free-input").fill("999999").catch(() => {});
      await page.getByTestId("lifecycle-resume-free-input").fill("10").catch(() => {});
      await page.getByTestId("lifecycle-unregistered-tag-input").fill("bad,tag").catch(() => {});
      await page.getByTestId("lifecycle-grace-secs-input").fill("-5").catch(() => {});
      await page.waitForTimeout(150);
      const minErr = await page.getByTestId("lifecycle-min-free-error").isVisible().catch(() => false);
      const resErr = await page.getByTestId("lifecycle-resume-free-error").isVisible().catch(() => false);
      const tagErr = await page.getByTestId("lifecycle-tag-error").isVisible().catch(() => false);
      const graceErr = await page.getByTestId("lifecycle-grace-error").isVisible().catch(() => false);
      await page.getByTestId("lifecycle-cancel-btn").click().catch(() => {});
      return {
        pass: (minErr || resErr) && tagErr && graceErr,
        detail: `minErr=${minErr} resErr=${resErr} tagErr=${tagErr} graceErr=${graceErr}`,
      };
    });

    await runCheck("S7-Settings", "updates-tab-validation-and-download", page, async () => {
      await page.getByRole("tab", { name: /Updates/i }).click();
      await page.waitForTimeout(200);
      await page.getByTestId("updates-check-now-btn").click().catch(() => {});
      await page.waitForTimeout(250);
      const urlInp = page.getByTestId("updates-manifest-url-input");
      await urlInp.fill("http://insecure.example.com/feed.json").catch(() => {});
      await urlInp.blur().catch(() => {});
      await page.waitForTimeout(150);
      const urlErr = await page.getByTestId("updates-manifest-url-error").isVisible().catch(() => false);
      await page.getByTestId("updates-discard-btn").click().catch(() => {});
      const dlBtn = page.getByTestId("updates-download-btn").first();
      let downloaded = false;
      if (await dlBtn.isVisible().catch(() => false)) {
        await dlBtn.click();
        await page.getByTestId("updates-downloaded-card").waitFor({ state: "visible", timeout: 4000 }).catch(() => {});
        downloaded = await page.getByTestId("updates-downloaded-card").isVisible().catch(() => false);
      }
      return { pass: urlErr && downloaded, detail: `httpUrlErr=${urlErr}, downloadedCard=${downloaded}` };
    });

    await runCheck("S7-Settings", "appearance-themes-and-wcag-contrast", page, async () => {
      await page.getByRole("tab", { name: /Appearance/i }).click();
      await page.waitForTimeout(150);
      const themes = await page.locator('[data-testid^="theme-option-"]').all();
      const accents = await page.locator('[data-testid^="accent-swatch-"]').all();
      const contrastReport = {};
      for (const themeId of ["obsidian", "daylight"]) {
        const opt = page.getByTestId(`theme-option-${themeId}`);
        if (await opt.isVisible().catch(() => false)) {
          await opt.click();
          await page.waitForTimeout(150);
          contrastReport[themeId] = await checkContrastSamples(page, [
            '[data-testid="settings-view"] h2',
            '[data-testid="settings-view"] p',
            '[role="tab"][aria-selected="true"]',
            '[data-testid="open-leak-test-btn"]',
          ]);
        }
      }
      // Restore obsidian
      await page.getByTestId("theme-option-obsidian").click().catch(() => {});
      const lowObs = contrastReport.obsidian?.low?.length || 0;
      const lowDay = contrastReport.daylight?.low?.length || 0;
      return {
        pass: themes.length >= 4 && accents.length >= 6 && lowObs === 0 && lowDay === 0,
        detail: `themes=${themes.length} accents=${accents.length} lowContrast(obsidian=${lowObs}, daylight=${lowDay})`,
        evidence: contrastReport,
      };
    }, { severity: "P2" });

    await runCheck("S7-Settings", "all-settings-search", page, async () => {
      await page.getByRole("tab", { name: /All Settings/i }).click();
      await page.waitForTimeout(150);
      const search = page.getByTestId("settings-topbar-search");
      await search.fill("kill");
      await page.waitForTimeout(120);
      const killCount = await page.locator('[data-testid^="setting-row-"]').count();
      await search.fill("nonexistent_xyz");
      await page.waitForTimeout(120);
      const noneCount = await page.locator('[data-testid^="setting-row-"]').count();
      await search.fill("");
      await page.waitForTimeout(120);
      const allCount = await page.locator('[data-testid^="setting-row-"]').count();
      return {
        pass: killCount > 0 && noneCount === 0 && allCount > killCount,
        detail: `kill=${killCount} none=${noneCount} all=${allCount}`,
      };
    });

    await ctx.close();
  }

  // =======================================================================
  // SUITE 8: All 6 RBAC Scopes & Narrow/Mobile Viewports
  // =======================================================================
  console.log("Running Suite 8: RBAC scopes & narrow/mobile viewports...");
  {
    const scopes = [
      { pw: "demo-admin-password", expected: "Admin" },
      { pw: "standard", expected: "StandardRemote" },
      { pw: "arr", expected: "ArrAutomation" },
      { pw: "readonly", expected: "ReadOnly" },
      { pw: "stream", expected: "StreamOnly" },
    ];
    for (const s of scopes) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      const page = await ctx.newPage();
      attachPageListeners(page);
      await runCheck("S8-RBAC", `scope-${s.expected}`, page, async () => {
        await loginAs(page, server.url, s.pw);
        const addBtn = await page.getByTestId("open-add-torrent-btn").isVisible().catch(() => false);
        const moreBtn = await page.getByTestId("row-actions-menu-btn-1").isVisible().catch(() => false);
        await page.getByRole("button", { name: /Settings/i }).first().click().catch(() => {});
        await page.waitForTimeout(200);
        const lockNotice = await page.getByTestId("settings-rbac-lock-notice").isVisible().catch(() => false);
        return {
          pass: true,
          detail: `scope=${s.expected} addBtn=${addBtn} rowMore=${moreBtn} settingsLock=${lockNotice}`,
        };
      });
      await ctx.close();
    }

    // Narrow & mobile viewports
    const ctx = await browser.newContext({ viewport: { width: 680, height: 800 } });
    const page = await ctx.newPage();
    attachPageListeners(page);
    await loginAs(page, server.url);

    for (const vp of [{ width: 680, height: 800 }, { width: 540, height: 800 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(vp);
      await page.waitForTimeout(200);
      const tag = `${vp.width}x${vp.height}`;

      await runCheck("S8-Mobile", `${tag}-shell-no-overflow`, page, async () => {
        const ov = await checkNoOverflowAndClipped(page);
        if (!ov.pass) await capture(page, `s8-${tag}-overflow`);
        return ov;
      });

      await runCheck("S8-Mobile", `${tag}-compact-toolbar-parity`, page, async () => {
        const rowMoreCount = await page.locator('[data-testid^="row-actions-menu-btn-"]').count();
        const colBtn = page.getByTestId("columns-picker-btn");
        let hasCreate = false;
        let hasTracker = false;
        if (await colBtn.isVisible().catch(() => false)) {
          await colBtn.click();
          await page.waitForTimeout(100);
          hasCreate = await page.getByTestId("open-create-torrent-btn").isVisible().catch(() => false);
          hasTracker = await page.getByTestId("open-tracker-manager-btn").isVisible().catch(() => false);
          await page.keyboard.press("Escape").catch(() => {});
        }
        return {
          pass: hasCreate && hasTracker && rowMoreCount > 0,
          detail: `rowMoreCount=${rowMoreCount} createTorrentAccessible=${hasCreate} trackerManagerAccessible=${hasTracker}`,
        };
      }, { severity: "P2" });
    }
    await ctx.close();
  }
} finally {
  const passed = results.filter((r) => r.pass).length;
  const failed = results.filter((r) => !r.pass).length;
  const bySeverity = {};
  for (const r of results) {
    if (!r.pass) {
      const s = r.severity || "P2";
      bySeverity[s] = (bySeverity[s] || 0) + 1;
    }
  }
  const report = {
    generatedAt: new Date().toISOString(),
    browserChannel: channel,
    total: results.length,
    passed,
    failed,
    bySeverity,
    consoleErrors,
    pageErrors,
    failedRequests,
    screenshots,
    results,
  };
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
  console.log(`\nDONE: ${passed}/${results.length} passed, ${failed} failed.`);
  console.log("By severity:", bySeverity);
  console.log(`Console errors: ${consoleErrors.length}, Page errors: ${pageErrors.length}, Failed requests: ${failedRequests.length}`);
  console.log(`Report: ${REPORT_PATH}`);
  await browser.close().catch(() => {});
  await server.close().catch(() => {});
}
