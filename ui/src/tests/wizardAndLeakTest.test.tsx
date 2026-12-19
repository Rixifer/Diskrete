import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { InspectorPanel } from "../components/InspectorPanel";
import { getRbacCapabilities } from "../security/rbac";
import type { TorrentView } from "../types/api";
import { MockControlTransport } from "./mockTransport";

describe("Group 5: First-Run Privacy Wizard & One-Click Kill-Switch Leak Self-Test", () => {
  it("shows explicit Clearnet privacy warning, runs zero startup probes, and reports honest WARN for unverified live drop", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "vpn_interface",
      compartmentReady: true,
    });

    render(<App transport={transport} initialWizardOpen={true} />);

    // Only status fetch on mount; NO leak self-test or external probes until user triggers it.
    expect(screen.getByTestId("first-run-wizard")).toBeInTheDocument();

    // Selecting Direct Connection (Clearnet) expands its explicit Privacy Risk warning and collapses VPN fields.
    await user.click(screen.getByRole("radio", { name: /Direct Connection/i }));
    expect(screen.getByTestId("clearnet-risk-warning")).toHaveTextContent(/exposes your real public IP/i);
    expect(screen.queryByLabelText("VPN Interface Name")).not.toBeInTheDocument();

    // Switch back to Fail-Closed VPN Adapter.
    await user.click(screen.getByRole("radio", { name: /VPN Adapter/i }));
    expect(screen.queryByTestId("clearnet-risk-warning")).not.toBeInTheDocument();
    expect(screen.getByLabelText("VPN Interface Name")).toBeInTheDocument();

    // Step 2: Stealth & Isolation.
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByTestId("wizard-step-2")).toBeInTheDocument();

    // Step 3: Save Roots & Self-Test.
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByTestId("wizard-step-3")).toBeInTheDocument();

    await user.click(screen.getByTestId("wizard-run-leak-test-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("wizard-leak-result")).toHaveTextContent("WARN");
    });
    expect(screen.getByTestId("wizard-leak-result")).toHaveTextContent(
      /live VPN disconnect has not been tested automatically/i,
    );

    await user.click(screen.getByRole("button", { name: /Finish & Apply Setup/i }));
    await waitFor(() => {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalled();
    });
    expect(screen.queryByTestId("first-run-wizard")).not.toBeInTheDocument();

    // Leak Self-Test lives in Settings, not the Torrents sidebar.
    expect(screen.queryByTestId("open-leak-test-btn")).not.toBeInTheDocument();

    // Open dedicated Privacy & Kill-Switch Self-Test modal from Settings -> verify honest WARN (not fake PASS).
    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-leak-test-btn"));
    await user.click(screen.getByRole("button", { name: /Run Leak Self-Test/i }));

    await waitFor(() => {
      expect(screen.getByTestId("leak-test-overall")).toHaveTextContent("WARN: Live Drop Test Unverified");
    });
    expect(screen.getByTestId("leak-badge-bound-interface")).toHaveTextContent("PASS");
    expect(screen.getByTestId("leak-badge-dns-leak")).toHaveTextContent("WARN");
    expect(screen.getByTestId("leak-badge-simulated-drop")).toHaveTextContent("WARN");
    expect(screen.getByTestId("leak-step-simulated-drop")).toHaveTextContent(/disconnect your VPN/i);
    expect(screen.getByTestId("leak-report")).toHaveTextContent(/Not run \(status check only\)/i);
  });

  it("ignores client draft settings and reports FAIL when live daemon compartment is clearnet or unready", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "clearnet",
      compartmentReady: true,
    });

    render(<App transport={transport} initialWizardOpen={false} />);
    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-leak-test-btn"));
    await user.click(screen.getByRole("button", { name: /Run Leak Self-Test/i }));

    await waitFor(() => {
      expect(screen.getByTestId("leak-test-overall")).toHaveTextContent("FAIL: Leak Risk Detected");
    });
    expect(screen.getByTestId("leak-badge-bound-interface")).toHaveTextContent("FAIL");
    expect(screen.getByTestId("leak-step-bound-interface")).toHaveTextContent(/Live daemon policy is Clearnet/i);
  });

  it("reports FAIL badges and remediation guidance when simulated VPN drop or DNS leaks occur", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });

    render(
      <App
        transport={transport}
        initialWizardOpen={false}
        leakProbeOverride={{
          simulatedDropLeakedBytes: 256,
          killSwitchEngagedOnDrop: false,
          localDnsLeakDetected: true,
        }}
      />,
    );

    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-leak-test-btn"));
    await user.click(screen.getByRole("button", { name: /Run Leak Self-Test/i }));

    await waitFor(() => {
      expect(screen.getByTestId("leak-test-overall")).toHaveTextContent("FAIL: Leak Risk Detected");
    });
    expect(screen.getByTestId("leak-badge-dns-leak")).toHaveTextContent("FAIL");
    expect(screen.getByTestId("leak-badge-simulated-drop")).toHaveTextContent("FAIL");
    expect(screen.getByTestId("leak-step-simulated-drop")).toHaveTextContent(/256 clearnet bytes leaked/i);
    expect(screen.getByTestId("leak-report")).toHaveTextContent(/Measured clearnet bytes:/i);
    expect(screen.getByTestId("leak-step-simulated-drop")).toHaveTextContent(/How to fix:/i);
  });

  it("portals wizard HelpTip tooltips inside the enclosing dialog Top Layer rather than behind it", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });

    render(<App transport={transport} initialWizardOpen={true} />);

    const wizardDialog = screen.getByTestId("first-run-wizard");
    const helpBtn = wizardDialog.querySelector('button[aria-description="Explain VPN Kill-Switch"]');
    expect(helpBtn).not.toBeNull();
    await user.click(helpBtn as HTMLElement);

    const tooltip = screen.getByRole("tooltip");
    expect(tooltip).toHaveTextContent(/VPN Kill-Switch/i);
    expect(wizardDialog.contains(tooltip)).toBe(true);
  });

  it("renders confinement details disclosure closed by default when sandbox_tiers is present and expands on click", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "vpn_interface",
      compartmentReady: true,
      sandboxTiers: {
        engine: {
          tier: "full",
          landlock_abi: 4,
          seccomp_mode: "filter",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: false,
          seatbelt_applied: false,
          detail: "Engine confined with filesystem allowlist and outbound socket controls.",
        },
        parser_worker: {
          tier: "full",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: true,
          seatbelt_applied: false,
          detail: "Parser worker isolated without host network or filesystem write access.",
        },
        exec_launcher: {
          tier: "full",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: false,
          seatbelt_applied: false,
          detail: "Hook launcher confined with cleared environment.",
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-leak-test-btn"));
    await user.click(screen.getByRole("button", { name: /Run Leak Self-Test/i }));

    await waitFor(() => {
      expect(screen.getByTestId("leak-badge-process-confinement")).toHaveTextContent("PASS");
    });

    const details = screen.getByTestId("confinement-details") as HTMLDetailsElement;
    expect(details.open).toBe(false);

    await user.click(screen.getByText("Technical confinement details"));
    expect(details.open).toBe(true);
    expect(screen.getByTestId("confinement-role-engine")).toHaveTextContent(
      /Engine confined with filesystem allowlist/i,
    );
  });

  it("derives PrivacyStatusPill exposure and I2P placeholder status from live daemon telemetry", async () => {
    const clearnetLiveTransport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "clearnet",
      compartmentReady: true,
      privacyHealth: {
        compartment_mode: "clearnet",
        compartment_ready: true,
        bound_interface: null,
      },
    });

    const { unmount } = render(<App transport={clearnetLiveTransport} initialWizardOpen={false} />);
    await waitFor(() => {
      const pill = screen.getByTestId("privacy-pill-btn");
      expect(pill).toHaveTextContent(/Direct · Exposed/i);
      expect(pill).toHaveTextContent(/Real IP visible/i);
      expect(pill).toHaveClass("is-exposed", "is-danger");
    });
    unmount();

    const i2pLiveTransport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "i2p_sam",
      compartmentReady: false,
      privacyHealth: {
        compartment_mode: "i2p_sam",
        compartment_ready: false,
        bound_interface: null,
      },
    });

    render(<App transport={i2pLiveTransport} initialWizardOpen={false} />);
    await waitFor(() => {
      expect(screen.getByText(/I2P · Blocked \(placeholder\)/i)).toBeInTheDocument();
      expect(screen.getByText(/Unavailable in 0\.3\.x/i)).toBeInTheDocument();
    });
  });

  it("distinguishes staging quarantine from direct-save safety hold in InspectorPanel", () => {
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });
    const baseTorrent: TorrentView = {
      id: 42,
      generation: 1,
      name: "flagged-package",
      info_hash_v1: "01".repeat(20),
      save_path: "/downloads/flagged-package",
      ui_state: "paused",
      is_private: false,
      paused: true,
      metadata_known: true,
      is_finished: true,
      is_seeding: false,
      progress_ppm: 1_000_000,
      num_pieces: 8,
      num_have: 8,
      num_flushed: 8,
      total_size: 4096,
      left_bytes: 0,
      uploaded_delta: 0,
      downloaded_delta: 4096,
      connected_peers: 0,
      known_peers: 0,
      banned_peers: 0,
      quarantine_reason: "Executable payload detected",
    };

    const { rerender } = render(
      <InspectorPanel
        torrent={baseTorrent}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        stagingDir=""
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
        onReleaseQuarantine={vi.fn()}
      />,
    );

    expect(screen.getByText("Flagged by Safety Check (Paused)")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear Warning & Keep Files" })).toBeInTheDocument();

    rerender(
      <InspectorPanel
        torrent={{
          ...baseTorrent,
          save_path: "/var/lib/diskrete/staging/flagged-package",
        }}
        transport={transport}
        capabilities={getRbacCapabilities("Admin")}
        stagingDir="/var/lib/diskrete/staging"
        onPause={vi.fn()}
        onResume={vi.fn()}
        onRecheck={vi.fn()}
        onRemove={vi.fn()}
        onReleaseQuarantine={vi.fn()}
      />,
    );

    expect(screen.getByText("Quarantined in Staging Folder")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Release to Library" })).toBeInTheDocument();
  });

  it("hides i2p_sam placeholder in FirstRunWizard, omits approvedSaveRoots under DesktopUi, and wires native picker", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "DesktopUi",
      authenticated: true,
      liveCompartmentPolicy: "unconfigured",
      compartmentReady: false,
      privacyHealth: {
        compartment_mode: "unconfigured",
        compartment_ready: false,
        bound_interface: null,
      },
      pickDirectoryResult: "/home/alice/Downloads",
    });

    render(<App transport={transport} />);

    // Auto-opens wizard when live daemon reports "unconfigured", while pill shows Setup required.
    await waitFor(() => {
      expect(screen.getByTestId("first-run-wizard")).toBeInTheDocument();
      const pill = screen.getByTestId("privacy-pill-btn");
      expect(pill).toHaveTextContent(/Setup required/i);
      expect(pill).toHaveTextContent(/No route configured/i);
      expect(pill).toHaveClass("is-exposed", "is-danger");
    });

    // Casual FirstRunWizard hides unimplemented i2p_sam placeholder option.
    expect(screen.queryByRole("radio", { name: /I2P/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("radio", { name: /Direct Connection/i }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));

    // Native folder picker populates Default Download Folder; DesktopUi omits manual approvedSaveRoots editor.
    expect(screen.queryByLabelText("New Approved Download Folder")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("wizard-pick-folder-btn"));
    await waitFor(() => {
      expect((screen.getByLabelText("Default Download Folder") as HTMLInputElement).value).toBe(
        "/home/alice/Downloads",
      );
    });

    await user.click(screen.getByRole("button", { name: /Finish & Apply Setup/i }));
    await waitFor(() => {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalledTimes(1);
    });
    const sentPayload = transport.updateAdminNetworkSpy.mock.calls[0]?.[0] as Record<
      string,
      unknown
    >;
    expect(sentPayload).toBeDefined();
    expect(sentPayload.approvedSaveRoots).toBeUndefined();
    expect(sentPayload.compartmentMode).toBe("clearnet");
    expect(sentPayload.defaultSavePath).toBe("/home/alice/Downloads");
  });

  it("treats canonical enforced sandbox tiers as PASS and surfaces passive external_ip_warning", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      liveCompartmentPolicy: "vpn_interface",
      compartmentReady: true,
      privacyHealth: {
        compartment_mode: "vpn_interface",
        compartment_ready: true,
        bound_interface: "wg0",
        compartment_assurance: "degraded",
        external_ip_warning: "Passive peer/tracker/DHT consensus observed local non-tunnel address 192.168.1.50",
      },
      sandboxTiers: {
        engine: {
          tier: "enforced",
          landlock_abi: 4,
          seccomp_mode: "filter",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: false,
          seatbelt_applied: false,
          detail: "Enforced engine confinement.",
        },
        parser_worker: {
          tier: "enforced",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: true,
          seatbelt_applied: false,
          detail: "Enforced parser isolation.",
        },
        exec_launcher: {
          tier: "best_effort",
          job_object_applied: true,
          mitigations_applied: true,
          restricted_token_or_lpac: false,
          seatbelt_applied: false,
          detail: "Best-effort launcher isolation.",
        },
      },
    });

    render(<App transport={transport} initialWizardOpen={false} />);

    await waitFor(() => {
      expect(screen.getByTestId("watchdog-ext-ip-warn")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-leak-test-btn"));
    await user.click(screen.getByRole("button", { name: /Run Leak Self-Test/i }));

    await waitFor(() => {
      expect(screen.getByTestId("leak-badge-process-confinement")).toHaveTextContent("PASS");
      expect(screen.getByTestId("leak-badge-passive-exit-ip")).toHaveTextContent("WARN");
    });

    await user.click(screen.getByText("Technical confinement details"));
    expect(screen.getByTestId("confinement-role-engine")).toHaveTextContent(/Enforced isolation/i);
    expect(screen.getByTestId("confinement-role-exec_launcher")).toHaveTextContent(
      /Best-effort isolation/i,
    );
  });
});
