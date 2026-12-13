import React, { useId, useState } from "react";
import "../styles/leak-selftest.css";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import { runKillSwitchLeakSelfTest, type LeakProbeOverride } from "../state/leakSelfTest";
import type { ControlTransport } from "../transport/ControlTransport";
import type { RoleSandboxStatus, SandboxDiagnosticsView } from "../types/api";
import type { AppSettings, LeakCheckStep, LeakSelfTestReport } from "../types/settings";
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

function getRoleTierState(tier: string): "pass" | "warn" | "fail" {
  if (tier === "enforced" || tier === "full") {
    return "pass";
  }
  if (tier === "best_effort" || tier === "partial" || tier === "fallback") {
    return "warn";
  }
  return "fail";
}

function formatConfiguredPolicyLabel(mode: AppSettings["compartmentMode"]): string {
  switch (mode) {
    case "vpn_interface":
      return "VPN Adapter";
    case "socks5_proxy":
      return "SOCKS5 Proxy";
    case "i2p_sam":
      return "I2P Network";
    case "clearnet":
      return "Direct Connection";
    default:
      return mode;
  }
}

function formatProbeTime(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return "Just now";
  }
  return parsed.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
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

const StatusGlyph: React.FC<{ status: "pass" | "warn" | "fail"; size?: number }> = ({
  status,
  size = 13,
}) => {
  if (status === "pass") {
    return (
      <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.5" />
        <path
          d="M5.2 8.2L7.1 10.1L11 6.1"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  if (status === "warn") {
    return (
      <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path
          d="M8 2.1L14.2 13.1H1.8L8 2.1Z"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinejoin="round"
        />
        <path d="M8 6.1V9.3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        <circle cx="8" cy="11.3" r="0.85" fill="currentColor" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d="M5.3 2H10.7L14 5.3V10.7L10.7 14H5.3L2 10.7V5.3L5.3 2Z"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="M5.9 5.9L10.1 10.1M10.1 5.9L5.9 10.1"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
};

const ProbeDomainGlyph: React.FC<{ stepId: string }> = ({ stepId }) => {
  switch (stepId) {
    case "bound-interface":
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 1.8L13.2 4V7.8C13.2 11 11 13.4 8 14.4C5 13.4 2.8 11 2.8 7.8V4L8 1.8Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "dns-leak":
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M2.5 8H13.5M8 2.2C9.6 3.9 10.4 5.8 10.4 8C10.4 10.2 9.6 12.1 8 13.8M8 2.2C6.4 3.9 5.6 5.8 5.6 8C5.6 10.2 6.4 12.1 8 13.8"
            stroke="currentColor"
            strokeWidth="1.25"
          />
        </svg>
      );
    case "simulated-drop":
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2V7.2M4.4 4.1C3.2 5.1 2.5 6.6 2.5 8.2C2.5 11.2 5 13.7 8 13.7C11 13.7 13.5 11.2 13.5 8.2C13.5 6.6 12.8 5.1 11.6 4.1"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "passive-exit-ip":
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="2.1" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M4.2 4.2C2.2 6.3 2.2 9.7 4.2 11.8M11.8 4.2C13.8 6.3 13.8 9.7 11.8 11.8"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "process-confinement":
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2L13.5 5L8 8L2.5 5L8 2Z"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinejoin="round"
          />
          <path
            d="M2.5 8.2L8 11.2L13.5 8.2M2.5 11L8 14L13.5 11"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    default:
      return (
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect x="3.2" y="7" width="9.6" height="6.8" rx="1.6" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M5.4 7V5.1C5.4 3.7 6.6 2.5 8 2.5C9.4 2.5 10.6 3.7 10.6 5.1V7"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
  }
};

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
  const [probeDurationMs, setProbeDurationMs] = useState<number | null>(null);
  const titleId = useId();

  if (!open) {
    return null;
  }

  const handleRunTest = async () => {
    setRunning(true);
    const startedAt = typeof performance !== "undefined" ? performance.now() : Date.now();
    try {
      const nextReport = await runKillSwitchLeakSelfTest(settings, transport, probeOverride);
      const endedAt = typeof performance !== "undefined" ? performance.now() : Date.now();
      setProbeDurationMs(Math.max(1, Math.round(endedAt - startedAt)));
      setReport(nextReport);
      onReportComplete?.(nextReport);
    } finally {
      setRunning(false);
    }
  };

  const passCount = report ? report.steps.filter((s) => s.status === "pass").length : 0;
  const warnCount = report ? report.steps.filter((s) => s.status === "warn").length : 0;
  const failCount = report ? report.steps.filter((s) => s.status === "fail").length : 0;
  const sandboxRoles = report?.sandboxTiers ? listSandboxRoles(report.sandboxTiers) : [];

  const verdictLabel =
    report?.overall === "pass"
      ? "PASS: Route Protected"
      : report?.overall === "warn"
        ? "WARN \u2014 Live Drop Test Unverified"
        : "FAIL \u2014 Leak Risk Detected";

  const safeEgress = report ? revealAndEscapeBidi(report.egressSummary).safeDisplayName : "";

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card leak-self-test-dialog"
      cardTestId="leak-self-test-modal"
    >
      <div className="modal-header leak-modal-header">
        <div className="leak-header-copy">
          <p className="leak-eyebrow">Privacy &amp; Compartment Telemetry</p>
          <h2 id={titleId}>Privacy &amp; Kill-Switch Self-Test</h2>
          <p className="leak-modal-subtitle">
            Runs only when you trigger a probe. Zero automatic background checks.
          </p>
        </div>
        <button
          type="button"
          className="btn-xs btn-ghost modal-close-btn"
          onClick={onClose}
          aria-label="Close"
        >
          ✕
        </button>
      </div>

      <div className="modal-body leak-modal-scroll">
        {running && (
          <div className="leak-running-banner" role="status" aria-live="polite">
            <span className="leak-pulse-dot" aria-hidden="true" />
            <span>Probing live daemon compartment, DNS isolation, and drop posture...</span>
          </div>
        )}

        {!report && (
          <div className="leak-standby-card">
            <div className="leak-standby-head">
              <span className="leak-standby-status">
                <svg width="15" height="15" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.5" />
                  <path
                    d="M8 4.8V8.2L10.3 9.5"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                  />
                </svg>
                <span>STANDBY</span>
              </span>
              <span className="leak-telemetry-sub tabular-nums">0 startup probes</span>
            </div>
            <p className="leak-standby-copy">
              Verifies your active daemon network route, DNS confinement, IPv6 leak guard, and
              kill-switch posture against live service telemetry.
            </p>
            <div className="leak-telemetry-grid">
              <div className="leak-telemetry-well">
                <span className="leak-telemetry-label">Draft Policy</span>
                <span className="leak-telemetry-value">
                  {formatConfiguredPolicyLabel(settings.compartmentMode)}
                </span>
              </div>
              <div className="leak-telemetry-well">
                <span className="leak-telemetry-label">Kill-Switch</span>
                <span className="leak-telemetry-value">
                  {settings.compartmentMode === "clearnet"
                    ? "Not active"
                    : settings.strictKillSwitch
                      ? "Strict fail-closed"
                      : "Permissive"}
                </span>
              </div>
              <div className="leak-telemetry-well">
                <span className="leak-telemetry-label">IPv6 Guard</span>
                <span className="leak-telemetry-value">
                  {settings.suppressV6IfV4Only ? "Suppress IPv6" : "Dual-stack"}
                </span>
              </div>
            </div>
          </div>
        )}

        {report && (
          <div className="leak-report" data-testid="leak-report">
            <section
              className={`leak-verdict-card is-${report.overall}`}
              aria-label="Leak self-test verdict summary"
            >
              <div className="leak-verdict-top">
                <span
                  data-testid="leak-test-overall"
                  className={`leak-verdict-status is-${report.overall}`}
                >
                  <StatusGlyph status={report.overall} size={17} />
                  <span>{verdictLabel}</span>
                </span>
                <span className="leak-verdict-counts tabular-nums">
                  <span className="leak-count-pass">{passCount} pass</span>
                  {warnCount > 0 && <span className="leak-count-warn">{warnCount} warn</span>}
                  {failCount > 0 && <span className="leak-count-fail">{failCount} fail</span>}
                </span>
              </div>

              <div className="leak-telemetry-grid">
                <div className="leak-telemetry-well">
                  <span className="leak-telemetry-label">Compartment Route</span>
                  <span className="leak-telemetry-value tabular-nums">{safeEgress}</span>
                </div>
                <div className="leak-telemetry-well">
                  <span className="leak-telemetry-label">Drop Capture</span>
                  {report.leakedClearnetBytes != null ? (
                    <span className="leak-telemetry-value tabular-nums">
                      Measured clearnet bytes: {report.leakedClearnetBytes}
                    </span>
                  ) : (
                    <span className="leak-telemetry-value">Not run (status check only)</span>
                  )}
                </div>
                <div className="leak-telemetry-well">
                  <span className="leak-telemetry-label">Probe Timing</span>
                  <span className="leak-telemetry-value tabular-nums">
                    {formatProbeTime(report.timestampIso)}
                    {probeDurationMs !== null ? ` (${probeDurationMs} ms)` : ""}
                  </span>
                </div>
              </div>
            </section>

            <ul className="leak-steps-list">
              {report.steps.map((step: LeakCheckStep, idx: number) => {
                const safeDetail = revealAndEscapeBidi(step.detail).safeDisplayName;
                const safeRemediation = step.remediation
                  ? revealAndEscapeBidi(step.remediation).safeDisplayName
                  : null;
                const remediationHeading =
                  step.status === "warn" && step.id === "simulated-drop"
                    ? "How to verify:"
                    : "How to fix:";

                return (
                  <li
                    key={step.id}
                    data-testid={`leak-step-${step.id}`}
                    className={`leak-step-card is-${step.status}`}
                    style={{ "--step-index": idx } as React.CSSProperties}
                  >
                    <div className="leak-step-top">
                      <span className="leak-step-title-wrap">
                        <span className="leak-step-domain-icon">
                          <ProbeDomainGlyph stepId={step.id} />
                        </span>
                        <strong>{step.title}</strong>
                      </span>
                      <span
                        data-testid={`leak-badge-${step.id}`}
                        className={`leak-step-status is-${step.status}`}
                      >
                        <StatusGlyph status={step.status} size={13} />
                        <span>{step.status.toUpperCase()}</span>
                      </span>
                    </div>
                    <p className="leak-step-detail">{safeDetail}</p>
                    {safeRemediation && (
                      <div
                        className={`leak-remediation-card is-${
                          step.status === "fail" ? "fail" : "warn"
                        }`}
                      >
                        <span className="leak-remediation-icon">
                          <StatusGlyph
                            status={step.status === "fail" ? "fail" : "warn"}
                            size={13}
                          />
                        </span>
                        <p className="leak-remediation-text">
                          <strong>{remediationHeading}</strong> {safeRemediation}
                        </p>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>

            {sandboxRoles.length > 0 && (
              <details className="confinement-details" data-testid="confinement-details">
                <summary className="confinement-summary">
                  <span className="confinement-summary-title">Technical confinement details</span>
                  <span className="confinement-summary-meta tabular-nums">
                    {sandboxRoles.length} layers
                  </span>
                </summary>
                <ul className="confinement-role-list">
                  {sandboxRoles.map(({ key, label, role }) => {
                    const tierState = getRoleTierState(role.tier);
                    const safeRoleDetail = revealAndEscapeBidi(role.detail).safeDisplayName;
                    return (
                      <li
                        key={key}
                        data-testid={`confinement-role-${key}`}
                        className="confinement-role-item"
                      >
                        <div className="confinement-role-head">
                          <strong>{label}</strong>
                          <span className={`leak-step-status is-${tierState}`}>
                            <StatusGlyph status={tierState} size={12} />
                            <span>{formatRoleTierLabel(role.tier)}</span>
                          </span>
                        </div>
                        <p className="confinement-role-detail">{safeRoleDetail}</p>
                      </li>
                    );
                  })}
                </ul>
              </details>
            )}
          </div>
        )}
      </div>

      <div className="modal-footer leak-modal-footer">
        <span className="leak-footer-hint tabular-nums">
          {report
            ? `${report.steps.length} probes checked`
            : "Checks live daemon state on click"}
        </span>
        <div className="leak-footer-actions">
          <button
            type="button"
            className="btn-compact leak-footer-close"
            onClick={onClose}
          >
            Close
          </button>
          <button
            type="button"
            className="btn-primary leak-run-cta"
            disabled={running}
            onClick={() => void handleRunTest()}
          >
            {running
              ? "Running Privacy Checks..."
              : report
                ? "Re-run Probe"
                : "Run Leak Self-Test"}
          </button>
        </div>
      </div>
    </ModalDialog>
  );
};
