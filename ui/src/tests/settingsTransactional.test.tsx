import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import App from "../App";
import { MockControlTransport } from "./mockTransport";

describe("Group 4: Settings Progressive Disclosure & Transactional Apply / Cancel Integrity", () => {
  it("keeps edits local across Basic & All Settings, restores cleanly on Cancel with 0 API calls, and commits on Apply", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
    });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    // Edit in Basic tab: Privacy & Network.
    const vpnInput = screen.getByLabelText("VPN Interface Name") as HTMLInputElement;
    expect(vpnInput.value).toBe("wg-vpn0");
    await user.clear(vpnInput);
    await user.type(vpnInput, "tun_edited");
    expect(vpnInput.value).toBe("tun_edited");

    // Edit in Basic tab: Speed & Queue.
    await user.click(screen.getByRole("tab", { name: "Speed & Queue" }));
    const uploadInput = screen.getByLabelText(/Max Upload Rate/i) as HTMLInputElement;
    await user.clear(uploadInput);
    await user.type(uploadInput, "4500");
    expect(uploadInput.value).toBe("4500");

    // Switch to Searchable "All Settings" and verify same shared draft state is visible.
    await user.click(screen.getByRole("tab", { name: "All Settings" }));
    const searchBox = screen.getByLabelText("Search All Settings");
    await user.type(searchBox, "VPN Interface");
    const allVpnInput = screen.getByLabelText("VPN Interface Name") as HTMLInputElement;
    expect(allVpnInput.value).toBe("tun_edited");

    // Verify ZERO API calls were emitted during draft edits.
    expect(transport.updateAdminNetworkSpy).not.toHaveBeenCalled();
    expect(transport.updateAdminHooksSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("settings-dirty-count")).toHaveTextContent("2 unsaved changes");

    // Click Cancel -> ZERO API calls and exact value restoration across All Settings + Basic tabs.
    await user.click(screen.getByTestId("settings-cancel-btn"));
    expect(transport.updateAdminNetworkSpy).not.toHaveBeenCalled();
    expect(transport.updateAdminHooksSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("settings-dirty-count")).toHaveTextContent("No unsaved changes");
    expect((screen.getByLabelText("VPN Interface Name") as HTMLInputElement).value).toBe("wg-vpn0");

    await user.click(screen.getByRole("tab", { name: "Speed & Queue" }));
    expect((screen.getByLabelText(/Max Upload Rate/i) as HTMLInputElement).value).toBe("0");

    // Now make valid edits to both Network and Automation (Hooks) and click Apply.
    await user.click(screen.getByRole("tab", { name: "Privacy & Network" }));
    const vpnApplyInput = screen.getByLabelText("VPN Interface Name");
    await user.clear(vpnApplyInput);
    await user.type(vpnApplyInput, "wg-prod1");

    await user.click(screen.getByRole("tab", { name: "Automation" }));
    const hookInput = screen.getByLabelText(/On-Completion Program/i);
    await user.type(hookInput, "/usr/bin/notify-send");

    await user.click(screen.getByTestId("settings-apply-btn"));

    await waitFor(() => {
      expect(transport.updateAdminNetworkSpy).toHaveBeenCalledWith({
        vpnInterfaceName: "wg-prod1",
      });
      expect(transport.updateAdminHooksSpy).toHaveBeenCalledWith({
        externalHookProgram: "/usr/bin/notify-send",
      });
    });

    expect(screen.getByTestId("settings-dirty-count")).toHaveTextContent("No unsaved changes");
    expect(screen.getByTestId("settings-status-banner")).toHaveTextContent(/restart the background service/i);
  });

  it("rejects wildcard 0.0.0.0 LAN bind IP before emitting any API mutation", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    await user.click(screen.getByRole("tab", { name: "Remote Access & Pairing" }));
    await user.click(screen.getByLabelText(/Enable Local Network Remote Access/i));
    const bindInput = screen.getByLabelText("Local Network IP Address");
    await user.clear(bindInput);
    await user.type(bindInput, "0.0.0.0");

    await user.click(screen.getByTestId("settings-apply-btn"));

    expect(screen.getByTestId("settings-error-banner")).toHaveTextContent(/0\.0\.0\.0/);
    expect(transport.updateAdminNetworkSpy).not.toHaveBeenCalled();
  });

  it("supports topbar global settings search across tabs and renders the clean 2-column layout", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ scope: "Admin", authenticated: true });

    render(<App transport={transport} initialWizardOpen={false} initialView="settings" />);

    const topbarSearch = screen.getByTestId("settings-topbar-search");
    expect(topbarSearch).toBeInTheDocument();

    // Clean 2-column layout: right diagnostics column removed; VPN banner & shields live in primary col,
    // and diagnostic tools live quietly at the bottom of the left categories rail.
    expect(document.querySelector(".settings-diagnostics-col")).toBeNull();
    expect(screen.getByTestId("settings-auto-detect-card").closest(".settings-primary-col")).not.toBeNull();
    expect(screen.getByTestId("protection-defaults-bar").closest(".settings-primary-col")).not.toBeNull();
    expect(screen.getByTestId("open-leak-test-btn").closest(".settings-nav-rail")).not.toBeNull();
    expect(screen.getByTestId("open-phone-qr-btn").closest(".settings-nav-rail")).not.toBeNull();

    // Searching from Privacy & Network filters across all categories immediately.
    await user.type(topbarSearch, "Max Upload Rate");
    expect(screen.getByLabelText(/Max Upload Rate/i)).toBeInTheDocument();
    expect(screen.queryByTestId("settings-auto-detect-card")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear search" }));
    expect(screen.getByTestId("settings-auto-detect-card")).toBeInTheDocument();
  });
});
