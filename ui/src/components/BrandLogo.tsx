import React, { useCallback, useEffect, useId, useRef, useState } from "react";

export interface BrandLogoProps {
  size?: number;
  className?: string;
  animating?: boolean;
  tight?: boolean;
  vaultMode?: boolean;
}

export interface BrandWordmarkProps {
  animating?: boolean;
  tailClassName?: string;
  className?: string;
}

const SPINE_PATH =
  "M6.2 3.8 H8.4 C9.06 3.8 9.6 4.34 9.6 5.0 V27.0 C9.6 27.66 9.06 28.2 8.4 28.2 H6.2 C5.54 28.2 5.0 27.66 5.0 27.0 V5.0 C5.0 4.34 5.54 3.8 6.2 3.8 Z";
const UPPER_BOWL_PATH =
  "M11.4 3.8 H15.6 C22.5 3.8 27.25 8.35 27.6 15.05 H22.55 C22.15 10.6 19.45 7.9 15.4 7.9 H11.4 Z";
const LOWER_BOWL_PATH =
  "M11.4 28.2 H15.6 C22.5 28.2 27.25 23.65 27.6 16.95 H22.55 C22.15 21.4 19.45 24.1 15.4 24.1 H11.4 Z";

// Continuous rounded vault perimeter starting at bottom-left, tracing smoothly clockwise around (55.35..75.65 x 11.95..26.45)
const LOCK_PERIMETER_PATH =
  "M 55.35 25.15 V 13.25 C 55.35 12.53 55.93 11.95 56.65 11.95 H 74.35 C 75.07 11.95 75.65 12.53 75.65 13.25 V 25.15 C 75.65 25.87 75.07 26.45 74.35 26.45 H 56.65 C 55.93 26.45 55.35 25.87 55.35 25.15 Z";

export function useBrandAnimationLatch(durationMs = 2390) {
  const [isAnimating, setIsAnimating] = useState(false);
  const animatingRef = useRef(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const triggerAnimation = useCallback(() => {
    if (animatingRef.current) return;
    animatingRef.current = true;
    setIsAnimating(true);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      animatingRef.current = false;
      setIsAnimating(false);
    }, durationMs);
  }, [durationMs]);

  return { isAnimating, triggerAnimation };
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  size = 24,
  className = "brand-mark",
  animating = false,
  tight = false,
  vaultMode = false,
}) => {
  const uid = useId().replace(/:/g, "");
  const clipId = `diskrete-pieces-clip-${uid}`;
  const lockClipId = `diskrete-lock-clip-${uid}`;
  const inkGradId = `diskrete-ink-grad-${uid}`;
  const steelGradId = `diskrete-steel-grad-${uid}`;
  const spineGoldGradId = `diskrete-spine-gold-grad-${uid}`;
  const lockGoldGradId = `diskrete-lock-gold-grad-${uid}`;
  const plateGradId = `diskrete-plate-grad-${uid}`;
  const sheenGradId = `diskrete-sheen-grad-${uid}`;
  const streakBlurId = `diskrete-streak-blur-${uid}`;
  const streakGoldLId = `diskrete-streak-gold-l-${uid}`;
  const streakGoldRId = `diskrete-streak-gold-r-${uid}`;
  const streakInkLId = `diskrete-streak-ink-l-${uid}`;
  const streakInkRId = `diskrete-streak-ink-r-${uid}`;
  const svgClassName = [
    className,
    vaultMode ? "is-vault-mode" : "",
    animating ? "is-animating" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <svg
      className={svgClassName}
      viewBox={tight ? "5.0 3.8 22.6 24.4" : "0 0 32 32"}
      {...(tight ? {} : { width: size, height: size })}
      fill="none"
      overflow="visible"
      aria-hidden="true"
    >
      <defs>
        <linearGradient
          id={spineGoldGradId}
          x1="5.0"
          y1="3.8"
          x2="9.6"
          y2="28.2"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" className="brand-stop-gold-bright" stopColor="#e5cb89" />
          <stop offset="52%" className="brand-stop-gold-mid" stopColor="#c8a862" />
          <stop offset="100%" className="brand-stop-gold-deep" stopColor="#7d622c" />
        </linearGradient>

        <linearGradient
          id={lockGoldGradId}
          x1="55.35"
          y1="11.95"
          x2="75.65"
          y2="26.45"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" className="brand-stop-gold-bright" stopColor="#e5cb89" />
          <stop offset="52%" className="brand-stop-gold-mid" stopColor="#c8a862" />
          <stop offset="100%" className="brand-stop-gold-deep" stopColor="#7d622c" />
        </linearGradient>

        <linearGradient
          id={inkGradId}
          x1="11.4"
          y1="3.8"
          x2="27.6"
          y2="28.2"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" className="brand-stop-ink-hi" stopColor="#fbf6ea" />
          <stop offset="62%" className="brand-stop-ink-base" stopColor="#ede5d4" />
          <stop offset="100%" className="brand-stop-ink-lo" stopColor="#c9beaa" />
        </linearGradient>

        {/* Brushed hardened-steel shackle finish — fades in ONLY during animation */}
        <linearGradient
          id={steelGradId}
          x1="11.4"
          y1="3.8"
          x2="27.6"
          y2="28.2"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" className="brand-stop-steel-hi" stopColor="#f4f7fb" />
          <stop offset="34%" className="brand-stop-steel-mid" stopColor="#c2cbd6" />
          <stop offset="68%" className="brand-stop-steel-lo" stopColor="#7c8795" />
          <stop offset="100%" className="brand-stop-steel-rim" stopColor="#dbe2ea" />
        </linearGradient>

        <radialGradient id={plateGradId} cx="50%" cy="42%" r="65%">
          <stop offset="0%" className="brand-stop-plate-center" stopColor="#161519" />
          <stop offset="100%" className="brand-stop-plate-edge" stopColor="#08080a" />
        </radialGradient>

        <linearGradient id={sheenGradId} x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" className="brand-stop-sheen-peak" stopColor="#fff9eb" stopOpacity="0" />
          <stop
            offset="50%"
            className="brand-stop-sheen-peak"
            stopColor="#fff9eb"
            stopOpacity="0.72"
          />
          <stop
            offset="100%"
            className="brand-stop-sheen-peak"
            stopColor="#fff9eb"
            stopOpacity="0"
          />
        </linearGradient>

        <clipPath id={clipId}>
          <path d={SPINE_PATH} />
          <path d={UPPER_BOWL_PATH} />
          <path d={LOWER_BOWL_PATH} />
        </clipPath>

        {vaultMode && (
          <>
            <clipPath id={lockClipId}>
              <rect x="53.6" y="10.2" width="23.8" height="18.0" rx="2.5" />
            </clipPath>

            <filter id={streakBlurId} x="-40%" y="-80%" width="180%" height="260%">
              <feGaussianBlur stdDeviation="2.6 0.35" />
            </filter>

            <linearGradient id={streakGoldLId} x1="0%" y1="50%" x2="100%" y2="50%">
              <stop offset="0%" className="brand-stop-gold-mid" stopColor="#c8a862" stopOpacity="0" />
              <stop
                offset="55%"
                className="brand-stop-gold-mid"
                stopColor="#c8a862"
                stopOpacity="0.85"
              />
              <stop
                offset="100%"
                className="brand-stop-gold-bright"
                stopColor="#e5cb89"
                stopOpacity="1"
              />
            </linearGradient>

            <linearGradient id={streakGoldRId} x1="100%" y1="50%" x2="0%" y2="50%">
              <stop offset="0%" className="brand-stop-gold-mid" stopColor="#c8a862" stopOpacity="0" />
              <stop
                offset="55%"
                className="brand-stop-gold-mid"
                stopColor="#c8a862"
                stopOpacity="0.85"
              />
              <stop
                offset="100%"
                className="brand-stop-gold-bright"
                stopColor="#e5cb89"
                stopOpacity="1"
              />
            </linearGradient>

            <linearGradient id={streakInkLId} x1="0%" y1="50%" x2="100%" y2="50%">
              <stop
                offset="0%"
                className="brand-stop-ink-base"
                stopColor="#ede5d4"
                stopOpacity="0"
              />
              <stop
                offset="60%"
                className="brand-stop-ink-base"
                stopColor="#ede5d4"
                stopOpacity="0.68"
              />
              <stop
                offset="100%"
                className="brand-stop-ink-hi"
                stopColor="#fbf6ea"
                stopOpacity="0.95"
              />
            </linearGradient>

            <linearGradient id={streakInkRId} x1="100%" y1="50%" x2="0%" y2="50%">
              <stop
                offset="0%"
                className="brand-stop-ink-base"
                stopColor="#ede5d4"
                stopOpacity="0"
              />
              <stop
                offset="60%"
                className="brand-stop-ink-base"
                stopColor="#ede5d4"
                stopOpacity="0.68"
              />
              <stop
                offset="100%"
                className="brand-stop-ink-hi"
                stopColor="#fbf6ea"
                stopOpacity="0.95"
              />
            </linearGradient>
          </>
        )}
      </defs>

      {vaultMode ? (
        <g className="brand-mark-stage">
          {/* Soft golden intake ember as light streaks rush inward */}
          <circle className="brand-vault-ember" cx="65.5" cy="19.2" r="8.2" />

          {/* Intake-only horizontally motion-blurred light streaks (silent on return) */}
          <g className="brand-vault-trails" filter={`url(#${streakBlurId})`} aria-hidden="true">
            <rect
              className="brand-vault-streak brand-vault-sl-1"
              x="0"
              y="13.4"
              width="28"
              height="2.2"
              rx="1.1"
              fill={`url(#${streakInkLId})`}
            />
            <rect
              className="brand-vault-streak brand-vault-sl-2"
              x="0"
              y="18.3"
              width="32"
              height="2.4"
              rx="1.2"
              fill={`url(#${streakGoldLId})`}
            />
            <rect
              className="brand-vault-streak brand-vault-sl-3"
              x="0"
              y="23.2"
              width="24"
              height="1.8"
              rx="0.9"
              fill={`url(#${streakInkLId})`}
            />
            <rect
              className="brand-vault-streak brand-vault-sr-1"
              x="0"
              y="13.4"
              width="28"
              height="2.2"
              rx="1.1"
              fill={`url(#${streakInkRId})`}
            />
            <rect
              className="brand-vault-streak brand-vault-sr-2"
              x="0"
              y="18.3"
              width="32"
              height="2.4"
              rx="1.2"
              fill={`url(#${streakGoldRId})`}
            />
            <rect
              className="brand-vault-streak brand-vault-sr-3"
              x="0"
              y="23.2"
              width="24"
              height="1.8"
              rx="0.9"
              fill={`url(#${streakInkRId})`}
            />
          </g>

          {/* Verification ripple ring centered dead-on full locked padlock silhouette (shackle crown to lock base) */}
          <circle className="brand-vault-seal-ring" cx="65.5" cy="14.8" r="13.8" />

          {/* Unified lock recoil assembly */}
          <g className="brand-vault-assembly">
            {/* Real D bowl arcs overhead & shifts into brushed hardened-steel Padlock Shackle */}
            <g className="brand-shackle-move">
              <g className="brand-shackle-rot">
                <path className="brand-shackle-upper" d={UPPER_BOWL_PATH} fill={`url(#${inkGradId})`} />
                <path className="brand-shackle-lower" d={LOWER_BOWL_PATH} fill={`url(#${inkGradId})`} />
                <g className="brand-shackle-silver">
                  <path
                    className="brand-shackle-upper"
                    d={UPPER_BOWL_PATH}
                    fill={`url(#${steelGradId})`}
                  />
                  <path
                    className="brand-shackle-lower"
                    d={LOWER_BOWL_PATH}
                    fill={`url(#${steelGradId})`}
                  />
                </g>
              </g>
            </g>

            {/* Opaque vault interior chamber */}
            <rect
              className="brand-vault-plate"
              x="55.3"
              y="12.0"
              width="20.4"
              height="14.4"
              rx="1.6"
              fill={`url(#${plateGradId})`}
            />

            {/* Real D spine glides into left wall, then extrudes the continuous gold vault perimeter */}
            <path className="brand-vault-spine" d={SPINE_PATH} fill={`url(#${spineGoldGradId})`} />
            <path
              className="brand-vault-perimeter"
              d={LOCK_PERIMETER_PATH}
              pathLength={100}
              stroke={`url(#${lockGoldGradId})`}
            />

            {/* Keyhole blooms dead-center before shackle clunks shut */}
            <circle
              className="brand-vault-keyhole-dot"
              cx="65.5"
              cy="17.5"
              r="1.95"
              fill={`url(#${lockGoldGradId})`}
            />
            <path
              className="brand-vault-keyhole-slot"
              d="M 64.55 18.6 L 66.45 18.6 L 67.0 22.5 C 67.05 22.9 66.75 23.2 66.35 23.2 H 64.65 C 64.25 23.2 63.95 22.9 64.0 22.5 Z"
              fill={`url(#${lockGoldGradId})`}
            />

            {/* Diagonal metallic sheen clipped cleanly to locked body */}
            <g clipPath={`url(#${lockClipId})`}>
              <rect
                className="brand-vault-sheen"
                x="42"
                y="8"
                width="12"
                height="26"
                transform="skewX(-22)"
                fill={`url(#${sheenGradId})`}
              />
            </g>
          </g>
        </g>
      ) : (
        <g className="brand-mark-stage">
          <path
            className="brand-piece brand-piece-p5"
            d={SPINE_PATH}
            fill={`url(#${spineGoldGradId})`}
          />
          <path
            className="brand-piece brand-piece-p3"
            d={UPPER_BOWL_PATH}
            fill={`url(#${inkGradId})`}
          />
          <path
            className="brand-piece brand-piece-p4"
            d={LOWER_BOWL_PATH}
            fill={`url(#${inkGradId})`}
          />
          <g clipPath={`url(#${clipId})`}>
            <rect
              className="brand-pieces-sheen"
              x="-24"
              y="0"
              width="26"
              height="32"
              transform="skewX(-18)"
              fill={`url(#${sheenGradId})`}
            />
          </g>
        </g>
      )}
    </svg>
  );
};

export const BrandWordmark: React.FC<BrandWordmarkProps> = ({
  animating = false,
  tailClassName = "brand-wordmark-tail",
  className = "",
}) => {
  const rootClassName = ["brand-wordmark-lockup", animating ? "is-animating" : "", className]
    .filter(Boolean)
    .join(" ");

  return (
    <span className={rootClassName}>
      <BrandLogo tight vaultMode animating={animating} />
      <span className={tailClassName} aria-hidden="true">
        iskrete
      </span>
    </span>
  );
};
