import React, { useId, useState } from "react";
import { runKillSwitchLeakSelfTest, type LeakProbeOverride } from "../state/leakSelfTest";
import type { ControlTransport } from "../transport/ControlTransport";
import type { RoleSandboxStatus, SandboxDiagnosticsView } from "../types/api";
import type { AppSettings, LeakSelfTestReport } from "../types/settings";
import { ModalDialog } from "./ModalDialog";

function formatRoleTierLabel(tier: string): string {
  switch (tier) {
    case "enforced":
      return "Enforced isolation";
    case "full":
      return "Full isolation";
    case "best_effort":
      return "Best-effort isolation";
    case "partial":
      return "Partial isolation";
    case "fallback":
      return "Fallback only";
    case "degraded":
      return "Degraded isolation";
    case "none":
      return "Unconfined";
    default:
      return tier;
  }
}

function listSandboxRoles(
  tiers: SandboxDiagnosticsView,
): Array<{ key: string; label: string; role: RoleSandboxStatus }> {
  const entries: Array<{ key: string; label: string; role: RoleSandboxStatus | undefined }> = [
    { key: "engine", label: "Torrent Engine", role: tiers.engine },
    { key: "parser_worker", label: "Metadata Parser", role: tiers.parser_worker },
    { key: "exec_launcher", label: "External Tool Launcher", role: tiers.exec_launcher },
    { key: "wfp_helper", label: "Windows Firewall Helper", role: tiers.wfp_helper },
  ];
  return entries.filter((entry): entry is { key: string; label: string; role: RoleSandboxStatus } =>
    Boolean(entry.role),
  );
}

export interface LeakSelfTestModalProps {
  open: boolean;
  settings: AppSettings;
  transport: ControlTransport;
  probeOverride?: LeakProbeOverride;
  onReportComplete?: (report: LeakSelfTestReport) => void;
  onClose: () => void;
}

export const LeakSelfTestModal: React.FC<LeakSelfTestModalProps> = ({
  open,
  settings,
  transport,
  probeOverride,
  onReportComplete,
  onClose,
}) => {
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<LeakSelfTestReport | null>(null);
  const titleId = useId();

  if (!open) {
    return null;
  }

  const handleRunTest = async () => {
    setRunning(true);
    try {
      const nextReport = await runKillSwitchLeakSelfTest(settings, transport, probeOverride);
      setReport(nextReport);
      onReportComplete?.(nextReport);
    } finally {
      setRunning(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardTestId="leak-self-test-modal"
    >
      <div className="modal-header">
        <div>
          <h2 id={titleId}>Privacy &amp; Kill-Switch Self-Test</h2>
          <p className="muted-text">
            Runs only when you click below — no automatic background checks.
          </p>
        </div>
        <button type="button" className="btn-xs btn-ghost" onClick={onClose} aria-label="Close">
          ✕
        </button>
      </div>

        <div className="modal-body">
          <div className="self-test-controls">
            <button
              type="button"
              className="btn-primary"
              disabled={running}
              onClick={() => void handleRunTest()}
            >
              {running ? "Running Privacy Checks..." : "Run Leak Self-Test"}
            </button>
            {report && (
              <span
                data-testid="leak-test-overall"
                className={`badge ${
                  report.overall === "pass"
                    ? "badge-pass"
                    : report.overall === "warn"
                      ? "badge-warn"
                      : "badge-danger"
                }`}
              >
                {report.overall === "pass"
                  ? "PASS — Route Protected"
                  : report.overall === "warn"
                    ? "WARN — Live Drop Test Unverified"
                    : "FAIL — Leak Risk Detected"}
              </span>
            )}
          </div>

          {!report && (
            <p className="muted-text">
              Checks your active network route, DNS protection, and kill-switch status against the
              running service.
            </p>
          )}

          {report && (
            <div className="leak-report" data-testid="leak-report">
              <div className="leak-summary-bar">
                <span>Active route: <strong>{report.egressSummary}</strong></span>
                {report.leakedClearnetBytes != null ? (
                  <span>Measured clearnet bytes: <strong>{report.leakedClearnetBytes}</strong></span>
                ) : (
                  <span>Live drop capture: <strong>Not run (status check only)</strong></span>
                )}
              </div>
              <ul className="leak-steps-list">
                {report.steps.map((step) => (
                  <li key={step.id} data-testid={`leak-step-${step.id}`} className="leak-step-card">
                    <div className="leak-step-top">
                      <strong>{step.title}</strong>
                      <span
                        data-testid={`leak-badge-${step.id}`}
                        className={`badge ${
                          step.status === "pass"
                            ? "badge-pass"
                            : step.status === "warn"
                              ? "badge-warn"
                              : "badge-danger"
                        }`}
                      >
                        {step.status.toUpperCase()}
                      </span>
                    </div>
                    <p className="leak-step-detail">{step.detail}</p>
                    {step.remediation && (
                      <p className="leak-step-remediation">
                        <strong>
                          {step.status === "warn" && step.id === "simulated-drop"
                            ? "How to verify:"
                            : "How to fix:"}
                        </strong>{" "}
                        {step.remediation}
                      </p>
                    )}
                  </li>
                ))}
              </ul>
              {report.sandboxTiers && listSandboxRoles(report.sandboxTiers).length > 0 && (
                <details className="confinement-details" data-testid="confinement-details">
                  <summary className="confinement-summary">Technical confinement details</summary>
                  <ul className="confinement-role-list">
                    {listSandboxRoles(report.sandboxTiers).map(({ key, label, role }) => (
                      <li key={key} data-testid={`confinement-role-${key}`} className="confinement-role-item">
                        <div className="confinement-role-head">
                          <strong>{label}</strong>
                          <span
                            className={`badge ${
                              role.tier === "enforced" || role.tier === "full"
                                ? "badge-pass"
                                : role.tier === "best_effort" ||
                                    role.tier === "partial" ||
                                    role.tier === "fallback"
                                  ? "badge-warn"
                                  : "badge-danger"
                            }`}
                          >
                            {formatRoleTierLabel(role.tier)}
                          </span>
                        </div>
                        <p className="confinement-role-detail">{role.detail}</p>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
          )}
      </div>
    </ModalDialog>
  );
};
