import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import App from "../App";
import { DANGEROUS_EXTENSIONS, inspectFilenameSafety } from "../security/filenameSafety";
import type { WsConnectionState } from "../transport/ControlTransport";
import type {
  AdminNetworkResponse,
  PrivacyHealthView,
  StatusResponse,
  TorrentFilesResponse,
} from "../types/api";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

/** Transport whose live privacy health can change (or become unreachable) after sign-in. */
class LiveHealthTransport extends MockControlTransport {
  liveHealth: Partial<PrivacyHealthView> = {};
  failStatus = false;

  override async getStatus(): Promise<StatusResponse> {
    if (this.failStatus) {
      this.getStatusSpy();
      throw new Error("daemon unreachable");
    }
    const base = await super.getStatus();
    return { ...base, privacy_health: { ...base.privacy_health, ...this.liveHealth } as PrivacyHealthView };
  }
}

function previewFiles(id: number, name: string, relPaths: string[]): TorrentFilesResponse {
  return {
    id,
    name,
    total_size: relPaths.length * 1024,
    piece_length: 16384,
    num_pieces: 1,
    sequential: false,
    metadata_known: true,
    header_pieces: [0],
    files: relPaths.map((rel_path, file_index) => ({
      file_index,
      rel_path,
      start_offset: file_index * 1024,
      length: 1024,
      is_pad: false,
      stream_url: `/api/v1/torrents/${id}/stream/${file_index}`,
    })),
  };
}

async function openPreview(name: string) {
  const user = userEvent.setup();
  await waitFor(() => {
    expect(screen.getByText(name)).toBeInTheDocument();
  });
  await user.click(screen.getByText(name));
  await waitFor(() => {
    expect(screen.getByTestId("magnet-preview-card")).toBeInTheDocument();
  });
  return user;
}

/** Transport that keeps wsState connecting and rejects initial startup probes until daemon is ready. */
class DelayedStartupTransport extends MockControlTransport {
  booting = true;
  adminNetworkCalls = 0;
  private delayedStateListeners = new Set<(state: WsConnectionState) => void>();

  override subscribeDeltaSync(
    _sinceRid: number,
    onPacket: Parameters<MockControlTransport["subscribeDeltaSync"]>[1],
    onStateChange?: (state: WsConnectionState) => void,
  ): () => void {
    const unsub = super.subscribeDeltaSync(_sinceRid, onPacket, undefined);
    if (onStateChange) {
      this.delayedStateListeners.add(onStateChange);
      onStateChange("connecting");
    }
    return () => {
      unsub();
      if (onStateChange) {
        this.delayedStateListeners.delete(onStateChange);
      }
    };
  }

  override async getStatus(): Promise<StatusResponse> {
    if (this.booting) {
      this.getStatusSpy();
      throw new Error("daemon starting");
    }
    const base = await super.getStatus();
    return {
      ...base,
      compartment_policy: "clearnet",
      privacy_health: {
        ...base.privacy_health,
        compartment_mode: "clearnet",
        compartment_ready: true,
        bound_interface: null,
      } as PrivacyHealthView,
    };
  }

  async getAdminNetwork(): Promise<AdminNetworkResponse> {
    this.adminNetworkCalls += 1;
    if (this.booting) {
      throw new Error("daemon starting");
    }
    return {
      detected_interfaces: [
        {
          name: "eth0",
          ipv4_addrs: ["192.0.2.10"],
          ipv6_addrs: [],
          has_dns: true,
          likely_vpn: false,
        },
      ],
      live_compartment: "clearnet",
      live_compartment_ready: true,
      live_policy_details: {
        mode: "clearnet",
      },
    };
  }

  markConnected(): void {
    this.booting = false;
    for (const cb of this.delayedStateListeners) {
      cb("connected");
    }
  }
}

describe("Privacy watchdog updates live instead of freezing at sign-in", () => {
  it("shows a neutral Connecting state instead of fake VPN defaults during startup, then retries when connected", async () => {
    const transport = new DelayedStartupTransport({ scope: "Admin", authenticated: true });
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={0} />);

    const pill = () => screen.getByTestId("privacy-pill-btn");
    expect(pill().className).toContain("is-pending");
    expect(pill().className).not.toContain("is-protected");
    expect(pill()).toHaveTextContent(/Connecting\.\.\./i);
    expect(pill()).toHaveTextContent(/Detecting network settings/i);
    expect(pill()).not.toHaveTextContent(/wg0/i);

    transport.markConnected();

    await waitFor(() => {
      expect(pill()).toHaveTextContent(/Direct · Exposed/i);
      expect(pill()).toHaveTextContent(/Real IP visible/i);
      expect(pill().className).not.toContain("is-pending");
    });
    expect(transport.adminNetworkCalls).toBeGreaterThanOrEqual(2);
  });

  it("turns exposed when the tunnel drops mid-session and recovers when it returns", async () => {
    const transport = new LiveHealthTransport({ scope: "Admin", authenticated: true });
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={20} />);

    const pill = () => screen.getByTestId("privacy-pill-btn");
    await waitFor(() => {
      expect(screen.getByTestId("privacy-watchdog-row")).toBeInTheDocument();
    });
    expect(pill().className).toContain("is-protected");
    expect(screen.queryByTestId("watchdog-tunnel-down")).not.toBeInTheDocument();

    // The VPN adapter goes away after the UI has loaded.
    transport.liveHealth = { compartment_ready: false };
    await waitFor(() => {
      expect(pill().className).toContain("is-exposed");
    });
    expect(screen.getByTestId("watchdog-tunnel-down")).toBeInTheDocument();

    // An IPv6 route appears on another interface while the tunnel is back.
    transport.liveHealth = { compartment_ready: true, ipv6_leak_risk: true };
    await waitFor(() => {
      expect(screen.getByTestId("watchdog-ipv6-warn")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("watchdog-tunnel-down")).not.toBeInTheDocument();
    expect(pill().className).toContain("is-exposed");

    transport.liveHealth = {};
    await waitFor(() => {
      expect(pill().className).toContain("is-protected");
    });
    expect(transport.getStatusSpy.mock.calls.length).toBeGreaterThan(3);
  });

  it("does not keep showing a protected pill when live status can no longer be read", async () => {
    const transport = new LiveHealthTransport({ scope: "ReadOnly", authenticated: true });
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={20} />);

    const pill = () => screen.getByTestId("privacy-pill-btn");
    await waitFor(() => {
      expect(screen.getByTestId("privacy-watchdog-row")).toBeInTheDocument();
    });
    expect(pill().className).toContain("is-protected");

    transport.failStatus = true;
    await waitFor(() => {
      expect(screen.getByTestId("watchdog-stale-warn")).toBeInTheDocument();
    });
    expect(pill().className).toContain("is-exposed");

    transport.failStatus = false;
    await waitFor(() => {
      expect(screen.queryByTestId("watchdog-stale-warn")).not.toBeInTheDocument();
    });
    expect(pill().className).toContain("is-protected");
  });

  it("renders subtle IPv6 check unavailable chip when unknown and clarifies OS-level warning in HelpTip", async () => {
    const user = userEvent.setup();
    const transport = new LiveHealthTransport({ scope: "Admin", authenticated: true });
    transport.liveHealth = { ipv6_leak_risk: false, ipv6_leak_risk_unknown: true };
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={20} />);

    await waitFor(() => {
      expect(screen.getByTestId("watchdog-ipv6-unknown")).toBeInTheDocument();
    });
    expect(screen.getByTestId("watchdog-ipv6-unknown")).toHaveTextContent("IPv6 check unavailable");
    expect(screen.queryByTestId("watchdog-ipv6-warn")).not.toBeInTheDocument();

    transport.liveHealth = { ipv6_leak_risk: true, ipv6_leak_risk_unknown: false, blocked_internal_peers: 2 };
    await waitFor(() => {
      expect(screen.getByTestId("watchdog-ipv6-warn")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("watchdog-ipv6-unknown")).not.toBeInTheDocument();

    expect(screen.queryByTestId("help-tip-ipv6-leak")).not.toBeInTheDocument();
    expect(screen.queryByTestId("help-tip-watchdog-summary")).not.toBeInTheDocument();

    const blockedRow = screen.getByTestId("watchdog-row-blocked");
    await user.hover(blockedRow);
    const blockedTooltip = await screen.findByRole("tooltip");
    expect(blockedTooltip).toHaveTextContent("Blocked Local Peers (2)");
    expect(blockedTooltip).not.toHaveTextContent("2 local blocked");
    await user.click(blockedRow);
    await user.unhover(blockedRow);
    await waitFor(() => {
      expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    });

    const ipv6Row = screen.getByTestId("watchdog-row-ipv6");
    await user.hover(ipv6Row);
    const ipv6Tooltip = await screen.findByRole("tooltip");
    expect(ipv6Tooltip).toHaveTextContent(/Diskrete itself remains locked inside your VPN/i);
    expect(ipv6Tooltip).toHaveTextContent(/other apps/i);
    expect(ipv6Tooltip).not.toHaveTextContent(/Obfuscated/i);

    await user.unhover(ipv6Row);
    await waitFor(() => {
      expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    });

    const dnsRow = screen.getByTestId("watchdog-row-dns");
    await user.hover(dnsRow);
    const dnsTooltip = await screen.findByRole("tooltip");
    expect(dnsTooltip).toHaveTextContent(/Tracker lookups stay inside your protected route/i);

    await user.click(dnsRow);
    await user.unhover(dnsRow);
    await waitFor(() => {
      expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    });
    await user.click(ipv6Row);
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent(/Privacy & Network Setup/i);
    await user.click(screen.getByRole("button", { name: "Skip for Now" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });

  it("explains the privacy route indicator on hover without a duplicate nav shield button", async () => {
    const user = userEvent.setup();
    const transport = new LiveHealthTransport({ scope: "Admin", authenticated: true });
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={20} />);

    // No duplicate shield tab inside the navigation rail.
    expect(screen.queryByRole("button", { name: "Privacy & Network Setup" })).not.toBeInTheDocument();

    const pillBtn = screen.getByTestId("privacy-pill-btn");
    await user.hover(pillBtn);
    const tip = await screen.findByTestId("privacy-pill-tooltip");
    expect(tip).toHaveTextContent(/Privacy & Network Setup/i);
    expect(tip).toHaveTextContent(/does not turn off your kill-switch/i);

    await user.unhover(pillBtn);
    await waitFor(() => {
      expect(screen.queryByTestId("privacy-pill-tooltip")).not.toBeInTheDocument();
    });
  });

  it("does not leave the VPN hover tooltip open after clicking it and skipping setup", async () => {
    const user = userEvent.setup();
    const transport = new LiveHealthTransport({ scope: "Admin", authenticated: true });
    render(<App transport={transport} initialWizardOpen={false} privacyHealthPollMs={20} />);

    const pillBtn = screen.getByTestId("privacy-pill-btn");
    await user.click(pillBtn);
    expect(screen.getByTestId("first-run-wizard")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Skip for Now" }));
    expect(screen.queryByTestId("first-run-wizard")).not.toBeInTheDocument();
    expect(screen.queryByTestId("privacy-pill-tooltip")).not.toBeInTheDocument();
  });
});

describe("Quarantine release RBAC gating", () => {
  it("hides Release to Library from StandardRemote with an Admin note while showing it to Admin", async () => {
    const user = userEvent.setup();
    const quarantined = makeSyntheticTorrent(91, {
      name: "QuarantinedDrop",
      paused: false,
      is_finished: true,
      quarantine_reason: "script.bat: Executable file quarantined in staging",
    });

    const stdTransport = new MockControlTransport({
      scope: "StandardRemote",
      authenticated: true,
      torrents: [quarantined],
    });
    const { unmount } = render(<App transport={stdTransport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByText("QuarantinedDrop")).toBeInTheDocument();
    });
    await user.click(screen.getByText("QuarantinedDrop"));

    await waitFor(() => {
      expect(screen.getByTestId("quarantine-alert-banner")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("release-quarantine-btn")).not.toBeInTheDocument();
    expect(screen.getByTestId("quarantine-admin-required-note")).toHaveTextContent(
      "Admin sign-in required to release quarantined downloads.",
    );
    unmount();

    const adminTransport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [quarantined],
    });
    render(<App transport={adminTransport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByText("QuarantinedDrop")).toBeInTheDocument();
    });
    await user.click(screen.getByText("QuarantinedDrop"));

    await waitFor(() => {
      expect(screen.getByTestId("release-quarantine-btn")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("quarantine-admin-required-note")).not.toBeInTheDocument();
  });
});

describe("Select Safe Only and default file selection cannot be bypassed", () => {
  it("flags code-running formats that do not look like programs", () => {
    for (const name of [
      "Manual.chm",
      "Player.msix",
      "Player.appinstaller",
      "Codec.wsc",
      "Fix.diagcab",
      "Addin.xll",
      "Invoice.docm",
      "Budget.xlsm",
      "Slides.pptm",
      "Docs.library-ms",
      "Open.settingcontent-ms",
      "Tool.AppImage",
      // Windows strips trailing dots/spaces, so they must not hide the real extension.
      "Movie.2026.1080p.mkv.chm. ",
    ]) {
      expect(inspectFilenameSafety(name).isFlagged, name).toBe(true);
    }
    // The list is also applied to dotted release titles, so ordinary words must stay clean.
    for (const name of ["Chicken.Run", "Mission.Command", "Remote.Desktop", "Movie.2026.mkv", "Notes.docx"]) {
      expect(inspectFilenameSafety(name).isFlagged, name).toBe(false);
    }
    for (const ext of ["run", "command", "desktop", "zip", "docx", "pdf"]) {
      expect(DANGEROUS_EXTENSIONS.has(ext), ext).toBe(false);
    }
  });

  it("leaves a disguised help-file dropper unchecked by default and after 'Select Safe Only'", async () => {
    const torrent = makeSyntheticTorrent(81, {
      name: "Nature.2026.2160p",
      paused: true,
      metadata_known: true,
      awaiting_file_selection: true,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [torrent],
      filesByTorrent: {
        81: previewFiles(81, "Nature.2026.2160p", ["Nature.2026.mkv", "ReadMe.chm", "Player.msix"]),
      },
    });
    render(<App transport={transport} initialWizardOpen={false} />);
    const user = await openPreview("Nature.2026.2160p");

    const box = (idx: number) => screen.getByTestId(`preview-file-checkbox-${idx}`) as HTMLInputElement;
    expect(box(0).checked).toBe(true);
    expect(box(1).checked).toBe(false);
    expect(box(2).checked).toBe(false);

    await user.click(screen.getByRole("button", { name: "Select All" }));
    expect(box(1).checked).toBe(true);
    await user.click(screen.getByRole("button", { name: "Select Safe Only" }));
    expect(box(0).checked).toBe(true);
    expect(box(1).checked).toBe(false);
    expect(box(2).checked).toBe(false);

    await user.click(screen.getByTestId("start-selected-download-btn"));
    await waitFor(() => {
      expect(transport.selectTorrentFilesSpy).toHaveBeenCalledWith(81, {
        selected_indices: [0],
        resume: true,
      });
    });
  });

  it("pre-selects nothing when every file is risky, so a lone fake cannot start with one click", async () => {
    const torrent = makeSyntheticTorrent(82, {
      name: "Blockbuster.2026.1080p",
      paused: true,
      metadata_known: true,
      awaiting_file_selection: true,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [torrent],
      filesByTorrent: {
        82: previewFiles(82, "Blockbuster.2026.1080p", ["Blockbuster.2026.1080p.mkv.exe"]),
      },
    });
    render(<App transport={transport} initialWizardOpen={false} />);
    const user = await openPreview("Blockbuster.2026.1080p");

    const box = screen.getByTestId("preview-file-checkbox-0") as HTMLInputElement;
    const start = screen.getByTestId("start-selected-download-btn") as HTMLButtonElement;
    expect(box.checked).toBe(false);
    expect(start.disabled).toBe(true);
    expect(transport.selectTorrentFilesSpy).not.toHaveBeenCalled();

    // An explicit, deliberate choice still works.
    await user.click(box);
    expect(start.disabled).toBe(false);
  });
});
