import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import type { WsConnectionState } from "../transport/ControlTransport";
import { formatBytes, formatSpeed } from "../utils/format";

export interface SwarmTelemetryCardProps {
  downloadBps: number;
  uploadBps: number;
  totalDownloadedBytes: number;
  totalUploadedBytes: number;
  connectedPeers: number;
  downloadCapBps: number;
  uploadCapBps: number;
  altSpeedActive: boolean;
  wsState: WsConnectionState;
}

type TelemetryViewMode = "dial" | "graph";

interface RateSample {
  dl: number;
  ul: number;
}

const HISTORY_LENGTH = 60;
const MIN_PEAK_DL_BPS = 1024 * 1024; // 1 MiB/s floor so idle speeds stay restrained
const MIN_PEAK_UL_BPS = 512 * 1024; // 512 KiB/s floor

const DIAL_CENTER = 74;
const OUTER_RADIUS = 63;
const INNER_RADIUS = 55.5;
const OUTER_CIRCUMFERENCE = 2 * Math.PI * OUTER_RADIUS;
const INNER_CIRCUMFERENCE = 2 * Math.PI * INNER_RADIUS;

const DEGREE_TICKS = Array.from({ length: 36 }, (_, i) => {
  const angle = (i * 10 * Math.PI) / 180;
  const isCardinal = i % 9 === 0;
  const isMajor = i % 3 === 0;
  const rInner = isCardinal ? 68 : isMajor ? 69.2 : 70.4;
  const rOuter = 73;
  return {
    key: i,
    x1: Number((DIAL_CENTER + Math.cos(angle) * rInner).toFixed(2)),
    y1: Number((DIAL_CENTER + Math.sin(angle) * rInner).toFixed(2)),
    x2: Number((DIAL_CENTER + Math.cos(angle) * rOuter).toFixed(2)),
    y2: Number((DIAL_CENTER + Math.sin(angle) * rOuter).toFixed(2)),
    isCardinal,
    isMajor,
  };
});

function buildSparkPath(
  samples: RateSample[],
  pick: (s: RateSample) => number,
  maxVal: number,
  width: number,
  height: number,
): { line: string; area: string; lastX: number; lastY: number } {
  const safeMax = Math.max(1, maxVal);
  const padY = 6;
  const plotH = Math.max(10, height - padY * 2);
  const count = Math.max(2, samples.length);
  const coords = samples.map((s, idx) => {
    const x = (idx / (count - 1)) * width;
    const ratio = Math.max(0, Math.min(1, pick(s) / safeMax));
    const y = padY + (1 - ratio) * plotH;
    return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)) };
  });
  const line = coords
    .map((pt, idx) => `${idx === 0 ? "M" : "L"} ${pt.x} ${pt.y}`)
    .join(" ");
  const last = coords[coords.length - 1] ?? { x: width, y: height - padY };
  const first = coords[0] ?? { x: 0, y: height - padY };
  const area = `${line} L ${last.x} ${height} L ${first.x} ${height} Z`;
  return { line, area, lastX: last.x, lastY: last.y };
}

export const SwarmTelemetryCard: React.FC<SwarmTelemetryCardProps> = ({
  downloadBps,
  uploadBps,
  totalDownloadedBytes,
  totalUploadedBytes,
  connectedPeers,
  downloadCapBps,
  uploadCapBps,
  altSpeedActive,
  wsState,
}) => {
  const [mode, setMode] = useState<TelemetryViewMode>("dial");
  const [history, setHistory] = useState<RateSample[]>(() =>
    Array.from({ length: HISTORY_LENGTH }, () => ({
      dl: Math.max(0, downloadBps),
      ul: Math.max(0, uploadBps),
    })),
  );
  const hasSeededLiveRef = useRef(downloadBps > 0 || uploadBps > 0);
  const latestRatesRef = useRef<RateSample>({
    dl: Math.max(0, downloadBps),
    ul: Math.max(0, uploadBps),
  });
  const uid = useId().replace(/:/g, "");

  useEffect(() => {
    const dl = Math.max(0, downloadBps);
    const ul = Math.max(0, uploadBps);
    latestRatesRef.current = { dl, ul };
    if (!hasSeededLiveRef.current && (dl > 0 || ul > 0)) {
      hasSeededLiveRef.current = true;
      setHistory(Array.from({ length: HISTORY_LENGTH }, () => ({ dl, ul })));
      return;
    }
    setHistory((prev) => [...prev.slice(1), { dl, ul }]);
  }, [downloadBps, uploadBps]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      const cur = latestRatesRef.current;
      setHistory((prev) => [...prev.slice(1), { dl: cur.dl, ul: cur.ul }]);
    }, 1_000);
    return () => window.clearInterval(timer);
  }, []);

  const { dlCeiling, ulCeiling, scaleLabel } = useMemo(() => {
    const rollingMaxDl = history.reduce((acc, s) => Math.max(acc, s.dl), downloadBps);
    const rollingMaxUl = history.reduce((acc, s) => Math.max(acc, s.ul), uploadBps);
    const hasDlCap = downloadCapBps > 0;
    const hasUlCap = uploadCapBps > 0;
    const computedDlCeiling = hasDlCap
      ? downloadCapBps
      : Math.max(MIN_PEAK_DL_BPS, rollingMaxDl * 1.15);
    const computedUlCeiling = hasUlCap
      ? uploadCapBps
      : Math.max(MIN_PEAK_UL_BPS, rollingMaxUl * 1.15);

    const capTag = hasDlCap
      ? `${altSpeedActive ? "Alt Cap" : "Cap"} ${formatSpeed(downloadCapBps)}`
      : hasUlCap
        ? `${altSpeedActive ? "Alt Up" : "Up Cap"} ${formatSpeed(uploadCapBps)}`
        : `Peak ${formatSpeed(Math.max(MIN_PEAK_DL_BPS, rollingMaxDl))}`;

    return {
      dlCeiling: computedDlCeiling,
      ulCeiling: computedUlCeiling,
      scaleLabel: capTag,
    };
  }, [history, downloadBps, uploadBps, downloadCapBps, uploadCapBps, altSpeedActive]);

  const dlRatio = Math.max(0, Math.min(1, downloadBps / Math.max(1, dlCeiling)));
  const ulRatio = Math.max(0, Math.min(1, uploadBps / Math.max(1, ulCeiling)));
  const dlOffset = OUTER_CIRCUMFERENCE * (1 - (downloadBps > 0 ? Math.max(0.03, dlRatio) : 0));
  const ulOffset = INNER_CIRCUMFERENCE * (1 - (uploadBps > 0 ? Math.max(0.03, ulRatio) : 0));

  const spark = useMemo(() => {
    const graphMax = Math.max(dlCeiling, ulCeiling, 1);
    const dlSeries = buildSparkPath(history, (s) => s.dl, graphMax, 232, 74);
    const ulSeries = buildSparkPath(history, (s) => s.ul, graphMax, 232, 74);
    return { dlSeries, ulSeries };
  }, [history, dlCeiling, ulCeiling]);

  const toggleMode = () => setMode((m) => (m === "dial" ? "graph" : "dial"));

  const goldGradId = `swarm-gold-arc-${uid}`;
  const slateGradId = `swarm-slate-arc-${uid}`;
  const areaGradId = `swarm-spark-area-${uid}`;

  return (
    <section
      className="swarm-telemetry-card glass-card"
      aria-label="Swarm Telemetry"
      data-testid="swarm-telemetry-card"
    >
      <div className="swarm-card-header">
        <span className="swarm-eyebrow">Swarm Telemetry</span>
        <div className="swarm-header-right">
          <button
            type="button"
            className="swarm-mode-toggle"
            data-testid="telemetry-mode-toggle"
            onClick={toggleMode}
            aria-label={mode === "dial" ? "Switch to 60 second throughput graph" : "Switch to orbital gauge"}
            title={mode === "dial" ? "Show 60s throughput graph" : "Show orbital gauge"}
          >
            <span className={`swarm-mode-seg ${mode === "dial" ? "is-active" : ""}`}>Dial</span>
            <span className={`swarm-mode-seg ${mode === "graph" ? "is-active" : ""}`}>60s</span>
          </button>
        </div>
      </div>

      <div className="swarm-stage">
        {mode === "dial" ? (
          <button
            type="button"
            className="swarm-dial-btn"
            onClick={toggleMode}
            data-testid="swarm-orbital-dial"
            aria-label={`Live throughput ${formatSpeed(downloadBps)} down, ${formatSpeed(uploadBps)} up, ${scaleLabel}. Click to view 60 second graph.`}
          >
            <div className="orbital-dial-wrap">
              <svg className="orbital-dial-svg" viewBox="0 0 148 148" aria-hidden="true">
                <defs>
                  <linearGradient id={goldGradId} x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#9f8040" />
                    <stop offset="55%" stopColor="#c8a862" />
                    <stop offset="100%" stopColor="#e5cb89" />
                  </linearGradient>
                  <linearGradient id={slateGradId} x1="0%" y1="100%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#3e5c70" />
                    <stop offset="100%" stopColor="#7fa7bf" />
                  </linearGradient>
                </defs>

                {/* Radial Astrolabe Degree Ticks */}
                <g className="orbital-dial-ring-hover">
                  {DEGREE_TICKS.map((t) => (
                    <line
                      key={t.key}
                      x1={t.x1}
                      y1={t.y1}
                      x2={t.x2}
                      y2={t.y2}
                      stroke={t.isCardinal ? "#c8a862" : "#98938a"}
                      strokeOpacity={t.isCardinal ? 0.52 : t.isMajor ? 0.28 : 0.14}
                      strokeWidth={t.isCardinal ? 1.25 : 0.8}
                      strokeLinecap="round"
                    />
                  ))}
                </g>

                {/* Track rings */}
                <circle
                  cx={DIAL_CENTER}
                  cy={DIAL_CENTER}
                  r={OUTER_RADIUS}
                  fill="none"
                  stroke="rgba(200, 168, 98, 0.14)"
                  strokeWidth="3.8"
                />
                <circle
                  cx={DIAL_CENTER}
                  cy={DIAL_CENTER}
                  r={INNER_RADIUS}
                  fill="none"
                  stroke="rgba(84, 122, 146, 0.18)"
                  strokeWidth="2.8"
                />

                {/* Outer Download Arc (Antique Gold) */}
                <circle
                  className="orbital-arc-dl"
                  cx={DIAL_CENTER}
                  cy={DIAL_CENTER}
                  r={OUTER_RADIUS}
                  fill="none"
                  stroke={`url(#${goldGradId})`}
                  strokeWidth="3.8"
                  strokeLinecap="round"
                  strokeDasharray={OUTER_CIRCUMFERENCE}
                  strokeDashoffset={dlOffset}
                  transform={`rotate(-90 ${DIAL_CENTER} ${DIAL_CENTER})`}
                />

                {/* Inner Upload Arc (Weathered Slate) */}
                <circle
                  className="orbital-arc-ul"
                  cx={DIAL_CENTER}
                  cy={DIAL_CENTER}
                  r={INNER_RADIUS}
                  fill="none"
                  stroke={`url(#${slateGradId})`}
                  strokeWidth="2.8"
                  strokeLinecap="round"
                  strokeDasharray={INNER_CIRCUMFERENCE}
                  strokeDashoffset={ulOffset}
                  transform={`rotate(-90 ${DIAL_CENTER} ${DIAL_CENTER})`}
                />
              </svg>

              <div className="orbital-center-readout tabular-nums">
                <span className="orbital-dl-speed">↓ {formatSpeed(downloadBps)}</span>
                <span className="orbital-ul-speed">↑ {formatSpeed(uploadBps)}</span>
                <span className="orbital-scale-label">{scaleLabel}</span>
              </div>
            </div>
          </button>
        ) : (
          <button
            type="button"
            className="swarm-dial-btn"
            onClick={toggleMode}
            data-testid="swarm-60s-graph"
            aria-label="60 second throughput graph. Click to switch back to orbital gauge."
          >
            <div className="swarm-graph-wrap">
              <div className="swarm-graph-readouts tabular-nums">
                <span className="swarm-graph-rates">
                  <span className="is-dl">↓ {formatSpeed(downloadBps)}</span>
                  <span className="is-ul">↑ {formatSpeed(uploadBps)}</span>
                </span>
                <span className="swarm-graph-scale">{scaleLabel}</span>
              </div>

              <svg className="swarm-spark-svg" viewBox="0 0 232 74" preserveAspectRatio="none" aria-hidden="true">
                <defs>
                  <linearGradient id={areaGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#c8a862" stopOpacity="0.28" />
                    <stop offset="100%" stopColor="#c8a862" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <line x1="0" y1="24" x2="232" y2="24" stroke="rgba(200, 168, 98, 0.08)" strokeDasharray="2 3" />
                <line x1="0" y1="50" x2="232" y2="50" stroke="rgba(200, 168, 98, 0.08)" strokeDasharray="2 3" />
                <path d={spark.dlSeries.area} fill={`url(#${areaGradId})`} />
                <path
                  d={spark.ulSeries.line}
                  fill="none"
                  stroke="#7fa7bf"
                  strokeWidth="1.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <path
                  d={spark.dlSeries.line}
                  fill="none"
                  stroke="#e5cb89"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <circle
                  className="swarm-spark-pulse"
                  cx={spark.dlSeries.lastX}
                  cy={spark.dlSeries.lastY}
                  r="4"
                  fill="rgba(229, 203, 137, 0.28)"
                />
                <circle
                  cx={spark.dlSeries.lastX}
                  cy={spark.dlSeries.lastY}
                  r="2.2"
                  fill="#ede5d4"
                  stroke="#c8a862"
                  strokeWidth="1"
                />
              </svg>
            </div>
          </button>
        )}
      </div>

      <div className="swarm-card-footer tabular-nums">
        <span className="swarm-footer-metric" title="Total session downloaded">
          <span className="lbl">↓</span>
          <span>{formatBytes(totalDownloadedBytes)}</span>
        </span>
        <span className="swarm-footer-metric" title="Total session uploaded">
          <span className="lbl">↑</span>
          <span>{formatBytes(totalUploadedBytes)}</span>
        </span>
        <span
          className="swarm-footer-metric"
          title={`Live stream: ${wsState}`}
        >
          <span>{connectedPeers}</span>
          <span className="lbl">peers</span>
        </span>
      </div>
    </section>
  );
};
