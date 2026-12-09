import React, { useCallback, useEffect, useId, useRef, useState } from "react";

export interface BrandLogoProps {
  size?: number;
  className?: string;
  animating?: boolean;
  tight?: boolean;
}

export function useBrandAnimationLatch(durationMs = 1580) {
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
}) => {
  const uid = useId().replace(/:/g, "");
  const clipId = `diskrete-pieces-clip-${uid}`;
  const svgClassName = animating ? `${className} is-animating` : className;

  return (
    <svg
      className={svgClassName}
      viewBox={tight ? "4.8 4.2 22.5 23.6" : "0 0 32 32"}
      {...(tight ? {} : { width: size, height: size })}
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <clipPath id={clipId}>
          <path d="M5 4.2 H15.4 A11.8 11.8 0 0 1 15.4 27.8 H5 Z" />
        </clipPath>
      </defs>

      {/* Top & bottom left spine pieces */}
      <rect
        className="brand-piece brand-piece-p1"
        x="5"
        y="4.2"
        width="5.2"
        height="9.2"
        rx="1.6"
        fill="var(--text, #eceff4)"
      />
      <rect
        className="brand-piece brand-piece-p2"
        x="5"
        y="18.6"
        width="5.2"
        height="9.2"
        rx="1.6"
        fill="var(--text, #eceff4)"
      />

      {/* Center locking keystone piece */}
      <rect
        className="brand-piece brand-piece-p5"
        x="5"
        y="14.2"
        width="6.2"
        height="3.6"
        rx="1.2"
        fill="currentColor"
      />

      {/* Upper & lower curved bowl pieces */}
      <path
        className="brand-piece brand-piece-p3"
        d="M11.6 4.2 H15.4 A11.8 11.8 0 0 1 27.1 15.1 H21.7 A6.4 6.4 0 0 0 15.4 9.5 H11.6 Z"
        fill="var(--text, #eceff4)"
      />
      <path
        className="brand-piece brand-piece-p4"
        d="M11.6 27.8 H15.4 A11.8 11.8 0 0 0 27.1 16.9 H21.7 A6.4 6.4 0 0 1 15.4 22.5 H11.6 Z"
        fill="var(--text, #eceff4)"
      />

      {/* Clipped 100% hash-verification sheen sweep */}
      <g clipPath={`url(#${clipId})`}>
        <polygon
          className="brand-pieces-sheen"
          points="0,0 7,0 -3,32 -10,32"
          fill="#ffffff"
          fillOpacity="0.34"
        />
      </g>
    </svg>
  );
};
