import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { parsePairingUrl } from "../security/pairing";
import { getRbacCapabilities } from "../security/rbac";
import { formatScopeLabel } from "../utils/format";
import { ApiTransportError, type BtDesktopBridge } from "../transport/ControlTransport";
import { createDefaultTransport } from "../transport";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

const SAMPLE_FP = "a1b2c3d4".repeat(8);

describe("Group 3: QR Pairing Intake, Fragment Scrub, Admin QR Generator & RBAC Gating", () => {
  it("parses valid HTTPS QR URL, scrubs #code from history, shows SPKI pin, and exchanges via POST /pair", async () => {
    const user = userEvent.setup();
    const pairUrl = `https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#SecretOneTimeCode99`;

    window.history.replaceState(null, "", `/pair?fp=${SAMPLE_FP}#SecretOneTimeCode99`);
    const replaceSpy = vi.spyOn(window.history, "replaceState");

    const transport = new MockControlTransport({
      authenticated: false,
      torrents: [makeSyntheticTorrent(1)],
    });

    render(<App transport={transport} initialLocationHref={pairUrl} />);

    // Fragment #code must be scrubbed immediately via replaceState.
    expect(replaceSpy).toHaveBeenCalled();
    expect(window.location.hash).toBe("");
    expect(screen.getByTestId("fragment-scrubbed-notice")).toBeInTheDocument();

    // Formatted SPKI fingerprint displayed for visual comparison.
    expect(screen.getByTestId("parsed-spki-fingerprint")).toHaveTextContent(
      "A1:B2:C3:D4",
    );

    // Submit POST /pair exchange.
    await user.click(screen.getByTestId("redeem-pair-btn"));
    await waitFor(() => {
      expect(transport.pairSpy).toHaveBeenCalledWith(
        { code: "SecretOneTimeCode99" },
        "https://192.168.1.50:8443/pair",
      );
    });

    // Transitions cleanly into authenticated workspace with StandardRemote scope.
    expect(screen.getByTestId("app-shell")).toBeInTheDocument();
    expect(screen.getByTestId("active-scope-badge")).toHaveTextContent("Standard Remote");

    replaceSpy.mockRestore();
  });

  it("rejects HTTP, malformed fp, missing code, and 401 expired pairing responses", async () => {
    const user = userEvent.setup();

    expect(parsePairingUrl(`http://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#abc`).ok).toBe(false);
    expect(parsePairingUrl("https://192.168.1.50:8443/pair?fp=badhex#abc").ok).toBe(false);
    expect(parsePairingUrl(`https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}`).ok).toBe(false);

    window.history.replaceState(null, "", "/");
    const transport = new MockControlTransport({ authenticated: false });
    transport.pair = vi.fn().mockRejectedValue(
      new ApiTransportError(401, {
        code: "pairing_invalid_or_expired",
        error: "pairing code expired or already consumed",
      }),
    );

    render(<App transport={transport} />);
    await user.click(screen.getByRole("button", { name: /QR Pairing URL/i }));
    const input = screen.getByLabelText(/QR Pairing URL/i);
    await user.type(input, `https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#ExpiredCode`);
    await user.click(screen.getByTestId("redeem-pair-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("pair-error-banner")).toHaveTextContent(/expired or already consumed/i);
    });
    expect(screen.queryByTestId("app-shell")).not.toBeInTheDocument();
  });

  it("renders local SVG QR ticket for Admin and locks Admin controls for StandardRemote & ReadOnly", async () => {
    const user = userEvent.setup();

    // 1. Admin can mint QR pairing ticket rendered via pure local SVG.
    const adminTransport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      statusCertSpki: SAMPLE_FP,
    });
    const { unmount } = render(<App transport={adminTransport} initialWizardOpen={false} />);

    expect(screen.queryByTestId("open-phone-qr-btn")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("open-phone-qr-btn"));
    await user.click(screen.getByTestId("generate-qr-btn"));

    await waitFor(() => {
      expect(adminTransport.createPairQrSpy).toHaveBeenCalledWith({ scope: "StandardRemote" });
    });
    expect(screen.getByTestId("qr-code-svg")).toBeInTheDocument();
    expect(screen.getByTestId("qr-countdown")).toHaveTextContent(/expires in \d+s/i);
    expect(screen.getByTestId("qr-spki-fingerprint")).toHaveTextContent("A1:B2:C3:D4");
    unmount();

    // 2. StandardRemote cannot access Phone QR, Admin Settings, or Shutdown.
    const stdTransport = new MockControlTransport({
      scope: "StandardRemote",
      authenticated: true,
      torrents: [makeSyntheticTorrent(1)],
    });
    const { unmount: unmountStd } = render(
      <App transport={stdTransport} initialWizardOpen={false} initialView="settings" />,
    );
    expect(screen.queryByTestId("open-phone-qr-btn")).not.toBeInTheDocument();
    expect(screen.getByTestId("settings-rbac-lock-notice")).toBeInTheDocument();
    expect(screen.getByLabelText("VPN Kill-Switch")).toBeDisabled();
    expect(screen.getByTestId("settings-apply-btn")).toBeDisabled();
    expect(screen.queryByTestId("admin-controls-panel")).not.toBeInTheDocument();
    unmountStd();

    // 3. ReadOnly hides Add Torrent and mutation buttons.
    const roTransport = new MockControlTransport({
      scope: "ReadOnly",
      authenticated: true,
      torrents: [makeSyntheticTorrent(1)],
    });
    render(<App transport={roTransport} initialWizardOpen={false} />);
    expect(screen.queryByTestId("open-add-torrent-btn")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Pause$/i })).not.toBeInTheDocument();
  });

  it("refuses to render a pairing QR with a different certificate fingerprint", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      statusCertSpki: SAMPLE_FP,
    });
    transport.createPairQr = vi.fn().mockResolvedValue({
      pairing_url: `https://192.168.1.50:8443/pair?fp=${"f".repeat(64)}#code`,
      scope: "StandardRemote",
      expires_at_ms: Date.now() + 120000,
    });
    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);
    await user.click(screen.getByTestId("open-phone-qr-btn"));
    await user.click(screen.getByTestId("generate-qr-btn"));
    await waitFor(() => expect(screen.queryByTestId("qr-code-svg")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toHaveTextContent(/fingerprint did not match/i);
  });

  it("auto-selects DesktopBridgeControlTransport when window.__BT_DESKTOP_BRIDGE__ is present", async () => {
    const reqMock = vi.fn().mockResolvedValue({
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
      },
    });
    const mockBridge: BtDesktopBridge = {
      request: reqMock,
      subscribeDeltaSync: vi.fn().mockReturnValue(() => undefined),
    };
    window.__BT_DESKTOP_BRIDGE__ = mockBridge;
    const transport = createDefaultTransport();
    expect(transport.mode).toBe("ipc");
    expect(transport.getSessionContext().isLocalIpc).toBe(true);
    expect(transport.getSessionContext().scope).toBe("Admin");
    await transport.getStatus();
    expect(reqMock).toHaveBeenCalledWith({ method: "GET", path: "/api/v1/status" });
    delete window.__BT_DESKTOP_BRIDGE__;
  });

  it("defaults to Password Login with visibility toggle and switches to QR Pairing URL and Bearer Token", async () => {
    const user = userEvent.setup();
    window.history.replaceState(null, "", "/");
    const transport = new MockControlTransport({ authenticated: false });

    render(<App transport={transport} />);
    const pwInput = screen.getByLabelText(/Remote Password/i) as HTMLInputElement;
    expect(pwInput.type).toBe("password");

    const toggleBtn = screen.getByRole("button", { name: /Show password/i });
    await user.click(toggleBtn);
    expect(pwInput.type).toBe("text");
    expect(screen.getByRole("button", { name: /Hide password/i })).toHaveAttribute(
      "aria-pressed",
      "true",
    );

    await user.click(screen.getByTestId("switch-auth-qr"));
    expect(screen.getByLabelText(/QR Pairing URL/i)).toBeInTheDocument();
    expect(screen.getByTestId("switch-auth-password")).toBeInTheDocument();
    expect(screen.getByTestId("switch-auth-token")).toBeInTheDocument();

    await user.click(screen.getByTestId("switch-auth-token"));
    expect(screen.getByLabelText(/Bearer Token/i)).toBeInTheDocument();
    expect(screen.getByTestId("switch-auth-password")).toBeInTheDocument();
    expect(screen.getByTestId("switch-auth-qr")).toBeInTheDocument();
  });

  it("exposes DesktopUi least-privilege capabilities while withholding Phone QR and Shutdown", () => {
    const caps = getRbacCapabilities("DesktopUi");
    expect(caps.canReadStatus).toBe(true);
    expect(caps.canAddTorrent).toBe(true);
    expect(caps.canDeleteFiles).toBe(true);
    expect(caps.canManageAdminSettings).toBe(true);
    expect(caps.canUseCustomSavePath).toBe(false);
    expect(caps.canManageTokensAndQr).toBe(false);
    expect(caps.canShutdownDaemon).toBe(false);
    expect(formatScopeLabel("DesktopUi")).toBe("Desktop UI");

    const desktopTransport = new MockControlTransport({
      scope: "DesktopUi",
      authenticated: true,
      torrents: [makeSyntheticTorrent(1)],
    });
    render(
      <App transport={desktopTransport} initialWizardOpen={false} initialView="settings" />,
    );
    expect(screen.getByTestId("active-scope-badge")).toHaveTextContent("Desktop UI");
    expect(screen.queryByTestId("open-phone-qr-btn")).not.toBeInTheDocument();
    expect(screen.queryByTestId("admin-controls-panel")).not.toBeInTheDocument();
  });

  it("switches Dual-QR between Local LAN and Tailscale overlay endpoints while preserving SPKI pin", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      statusCertSpki: SAMPLE_FP,
    });
    const lanUrl = `https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#OneTimeDualQrSecret`;
    const tsUrl = `https://nas.tailnet.ts.net:8443/pair?fp=${SAMPLE_FP}#OneTimeDualQrSecret`;
    transport.createPairQr = vi.fn().mockResolvedValue({
      ticket_id: "dual1",
      code: "OneTimeDualQrSecret",
      scope: "StandardRemote",
      expires_at_ms: Date.now() + 120_000,
      pairing_url: lanUrl,
      alternate_endpoints: [
        {
          label: "Tailscale",
          kind: "tailscale",
          authority: "nas.tailnet.ts.net:8443",
          pairing_url: tsUrl,
        },
      ],
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);
    await user.click(screen.getByTestId("open-phone-qr-btn"));
    await user.click(screen.getByTestId("generate-qr-btn"));

    expect(screen.getByTestId("qr-endpoint-tab-0")).toHaveTextContent("Local LAN");
    expect(screen.getByTestId("qr-endpoint-tab-1")).toHaveTextContent("Tailscale");
    expect(screen.getByTestId("qr-active-pairing-url")).toHaveTextContent(lanUrl);

    await user.click(screen.getByTestId("qr-endpoint-tab-1"));
    expect(screen.getByTestId("qr-active-pairing-url")).toHaveTextContent(tsUrl);
    expect(screen.getByTestId("qr-spki-fingerprint")).toHaveTextContent("A1:B2:C3:D4");
  });
});
