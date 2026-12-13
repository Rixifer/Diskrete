import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { SwarmTelemetryCard } from "../components/SwarmTelemetryCard";

describe("SwarmTelemetryCard", () => {
  it("renders Orbital Gauge by default with Peak/Cap scaling and toggles to 60s Graph", async () => {
    const user = userEvent.setup();
    const { rerender } = render(
      <SwarmTelemetryCard
        downloadBps={4_200_000}
        uploadBps={635_000}
        totalDownloadedBytes={7_630_000_000}
        totalUploadedBytes={2_160_000_000}
        connectedPeers={22}
        downloadCapBps={0}
        uploadCapBps={0}
        altSpeedActive={false}
        wsState="connected"
      />,
    );

    const dial = screen.getByTestId("swarm-orbital-dial");
    expect(dial).toBeInTheDocument();
    expect(dial).toHaveTextContent(/Peak /);
    expect(screen.getByTestId("swarm-telemetry-card")).toHaveTextContent("22peers");

    // Switching to an active Alt-Speed cap reflects Alt Cap readout immediately.
    rerender(
      <SwarmTelemetryCard
        downloadBps={4_200_000}
        uploadBps={635_000}
        totalDownloadedBytes={7_630_000_000}
        totalUploadedBytes={2_160_000_000}
        connectedPeers={22}
        downloadCapBps={5_242_880}
        uploadCapBps={1_048_576}
        altSpeedActive={true}
        wsState="connected"
      />,
    );
    expect(screen.getByTestId("swarm-orbital-dial")).toHaveTextContent(/Alt Cap 5\.00 MB\/s/);

    // Click toggle switches to 60s Graph and back cleanly.
    await user.click(screen.getByTestId("telemetry-mode-toggle"));
    expect(screen.getByTestId("swarm-60s-graph")).toBeInTheDocument();
    expect(screen.queryByTestId("swarm-orbital-dial")).toBeNull();

    await user.click(screen.getByTestId("telemetry-mode-toggle"));
    expect(screen.getByTestId("swarm-orbital-dial")).toBeInTheDocument();
  });
});
