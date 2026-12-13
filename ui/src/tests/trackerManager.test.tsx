import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { InspectorPanel } from "../components/InspectorPanel";
import { TrackerManagerModal } from "../components/TrackerManagerModal";
import { getRbacCapabilities } from "../security/rbac";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";
import type { RbacScope, TrackerBatchEditReport } from "../types/api";
import { App } from "../App";
import { DEFAULT_APP_SETTINGS } from "../types/settings";

const MASKED_PRIVATE_URL = "tracker.example/announce?passkey=<redacted>";
const MASKED_NEW_URL = "new.tracker.example/announce?passkey=<redacted>";

describe("Tracker & Passkey Manager + Inspector + Unregistered Filter", () => {
  it("renders masked tracker URLs and unregistered badge in InspectorPanel", async () => {
    const transport = new MockControlTransport({ scope: "DesktopUi" });
    transport.getTorrentTrackers = vi.fn(async (id: number) => ({
      torrent_id: id,
      primary_domain: "tracker.example",
      has_unregistered_tracker: true,
      trackers: [
        {
          url: MASKED_PRIVATE_URL,
          domain: "tracker.example",
          tier: 0,
          status: "not_working",
          error_class: "unregistered",
          fails: 3,
          message: "Unregistered torrent",
          is_session_public_tracker: false,
        },
      ],
    }));

    const torrent = makeSyntheticTorrent(42, {
      has_unregistered_tracker: true,
      primary_tracker_domain: "tracker.example",
    });

    render(
      <InspectorPanel
        torrent={torrent}
        transport={transport}
        capabilities={getRbacCapabilities("DesktopUi")}
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
      />,
    );

    const trackersTab = screen.getByRole("tab", { name: /Trackers/i });
    fireEvent.click(trackersTab);

    await waitFor(() => {
      expect(screen.getByTestId("inspector-unregistered-badge")).toBeTruthy();
    });
    expect(screen.getByTestId("inspector-tracker-url-0").textContent).toBe(MASKED_PRIVATE_URL);
    expect(screen.getByTestId("inspector-primary-tracker-domain").textContent).toBe("tracker.example");
  });

  it("supports dry-run preview, passkey show/hide toggle, and RBAC gating in TrackerManagerModal", async () => {
    const batchSpy = vi.fn(async () => ({
      dry_run: true,
      matched_torrents: 1,
      updated_torrents: 1,
      unchanged_torrents: 0,
      skipped_errors: 0,
      changes: [
        {
          torrent_id: 7,
          name: "Ubuntu-ISO",
          masked_before: [[MASKED_PRIVATE_URL]],
          masked_after: [[MASKED_NEW_URL]],
          changed: true,
        },
      ],
    }) satisfies TrackerBatchEditReport);

    const transport = new MockControlTransport({ scope: "Admin" });
    transport.getTrackerSummary = vi.fn(async () => ({
      domains: [
        {
          domain: "tracker.example",
          torrent_count: 1,
          working_count: 0,
          unregistered_count: 1,
          error_count: 1,
          policy: null,
        },
      ],
    }));
    transport.getTrackerPolicies = vi.fn(async () => ({
      policies: [],
      applied_torrents: 0,
    }));
    transport.batchEditTrackers = batchSpy;

    render(
      <TrackerManagerModal
        open={true}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("tracker-domain-row-tracker.example")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("tracker-tab-batch"));
    fireEvent.click(screen.getByTestId("batch-op-rotate_passkey"));

    const passkeyInput = screen.getByTestId("batch-new-passkey-input") as HTMLInputElement;
    expect(passkeyInput.type).toBe("password");
    const toggleBtn = screen.getByTestId("batch-toggle-passkey-btn");
    expect(toggleBtn.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(toggleBtn);
    expect(passkeyInput.type).toBe("text");
    expect(toggleBtn.getAttribute("aria-pressed")).toBe("true");

    fireEvent.change(screen.getByTestId("batch-passkey-domain-input"), {
      target: { value: "tracker.example" },
    });
    fireEvent.change(passkeyInput, {
      target: { value: "rotated_secret_token_999" },
    });
    fireEvent.click(screen.getByTestId("batch-preview-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("batch-preview-report")).toBeTruthy();
    });
    expect(batchSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("batch-change-row-7").textContent).toContain("<redacted>");

    // StandardRemote scope is read-only for batch tracker management.
    const readonlyTransport = new MockControlTransport({ scope: "StandardRemote" as RbacScope });
    readonlyTransport.getTrackerSummary = transport.getTrackerSummary;
    readonlyTransport.getTrackerPolicies = transport.getTrackerPolicies;
    render(
      <TrackerManagerModal
        open={true}
        transport={readonlyTransport}
        capabilities={getRbacCapabilities("StandardRemote")}
        onClose={vi.fn()}
      />,
    );
    const tabs = screen.getAllByTestId("tracker-tab-batch");
    fireEvent.click(tabs[1]!);
    expect(screen.getByTestId("tracker-rbac-readonly-note")).toBeTruthy();
  });

  it("filters unregistered torrents via the sidebar queue filter", async () => {
    const t1 = makeSyntheticTorrent(1, {
      name: "Healthy-Release.iso",
      has_unregistered_tracker: false,
    });
    const t2 = makeSyntheticTorrent(2, {
      name: "Nuked-Unregistered.iso",
      has_unregistered_tracker: true,
    });
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      torrents: [t1, t2],
    });

    render(
      <App
        transport={transport}
        initialSettings={DEFAULT_APP_SETTINGS}
        initialWizardOpen={false}
        initialView="torrents"
        isMobileLayoutOverride={false}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("Nuked-Unregistered.iso")).toBeTruthy();
    });
    expect(screen.getByText("Healthy-Release.iso")).toBeTruthy();

    fireEvent.click(screen.getByTestId("sidebar-filter-unregistered"));
    await waitFor(() => {
      expect(screen.queryByText("Healthy-Release.iso")).toBeNull();
    });
    expect(screen.getByText("Nuked-Unregistered.iso")).toBeTruthy();
    fireEvent.click(screen.getByTestId("columns-picker-btn"));
    expect(screen.getByTestId("open-tracker-manager-btn")).toBeTruthy();
  });
});
