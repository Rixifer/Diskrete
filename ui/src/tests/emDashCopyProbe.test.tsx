import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { PrivacyStatusPill } from "../components/PrivacyStatusPill";
import { SETTING_CATALOG, validateSettingsDraft } from "../state/settingsStore";
import { DEFAULT_APP_SETTINGS } from "../types/settings";
import { resolveDisplayState } from "../utils/format";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

describe("UI copy zero em-dash constraint (R2)", () => {
  it("contains zero prose em-dashes in settingsStore catalog and validation copy", () => {
    const offending: string[] = [];
    for (const desc of SETTING_CATALOG) {
      if (desc.label.includes("\u2014")) offending.push(`label:${desc.key}`);
      if (desc.description.includes("\u2014")) offending.push(`description:${desc.key}`);
      for (const opt of desc.options ?? []) {
        if (opt.label.includes("\u2014")) offending.push(`option:${desc.key}:${opt.value}`);
      }
    }
    const errs = validateSettingsDraft({
      ...DEFAULT_APP_SETTINGS,
      lanHttpsEnabled: true,
      lanBindIp: "0.0.0.0",
    });
    for (const err of errs) {
      if (err.includes("\u2014")) offending.push(`validation:${err}`);
    }
    expect(offending).toEqual([]);
  });

  it("contains zero prose em-dashes in PrivacyStatusPill, format helpers, and App tooltips", async () => {
    const offending: string[] = [];

    render(
      <PrivacyStatusPill
        settings={DEFAULT_APP_SETTINGS}
        wsState="connected"
        transportMode="ipc"
        scope="Admin"
        layout="bar"
        onOpenWizard={vi.fn()}
      />,
    );
    const pillAria = screen.getByTestId("privacy-pill-btn").getAttribute("aria-label") ?? "";
    if (pillAria.includes("\u2014")) {
      offending.push(`PrivacyStatusPill:${pillAria}`);
    }

    const stateInfo = resolveDisplayState(
      makeSyntheticTorrent(1, { awaiting_file_selection: true }),
    );
    if ((stateInfo.hint ?? "").includes("\u2014")) {
      offending.push(`resolveDisplayState:${stateInfo.hint}`);
    }

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [makeSyntheticTorrent(2, { download_rate_bps: 1024 })],
    });
    transport.getAutomationSchedule = vi.fn().mockResolvedValue({
      enabled: true,
      manual_override: true,
      normal_limits: { download_kib_s: 0, upload_kib_s: 0 },
      alt_limits: { download_kib_s: 512, upload_kib_s: 128 },
      hour_grid_utc: Array(168).fill(false),
      alt_active_now: true,
      effective_limits: { download_kib_s: 512, upload_kib_s: 128 },
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);
    const altBtn = await waitFor(() => screen.getByTestId("topbar-alt-speed-btn"));
    const altTitle = altBtn.getAttribute("title") ?? "";
    if (altTitle.includes("\u2014")) {
      offending.push(`App.altSpeed:${altTitle}`);
    }

    const speedBtn = screen.getByTitle(/Active transfers/);
    const speedTitle = speedBtn.getAttribute("title") ?? "";
    if (speedTitle.includes("\u2014")) {
      offending.push(`App.liveSpeed:${speedTitle}`);
    }

    expect(offending).toEqual([]);
  });
});
