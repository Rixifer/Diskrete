import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import "../styles/helptip.css";

export interface HelpTipProps {
  topic: string;
  summary: string;
  whyItProtects?: string;
  recommended?: string;
  items?: Array<{ label: string; detail: string }>;
  align?: "left" | "right" | "side";
  testId?: string;
}

interface PopoverPos {
  top: number;
  left: number;
  maxWidth: number;
  placement: "below" | "above" | "side";
}

const POPOVER_MARGIN = 12;
const POPOVER_WIDTH = 276;
const POPOVER_GAP = 8;
const POPOVER_MIN_BELOW_SPACE = 190;

export const HelpTip: React.FC<HelpTipProps> = ({
  topic,
  summary,
  whyItProtects,
  recommended,
  items,
  align = "left",
  testId,
}) => {
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [pos, setPos] = useState<PopoverPos | null>(null);
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const tooltipId = useId();

  const isOpen = pinned || hovered || focused;

  const clearCloseTimer = useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  }, []);

  const scheduleHoverClose = useCallback(() => {
    clearCloseTimer();
    closeTimerRef.current = window.setTimeout(() => {
      setHovered(false);
      closeTimerRef.current = null;
    }, 90);
  }, [clearCloseTimer]);

  const openHover = useCallback(() => {
    clearCloseTimer();
    setHovered(true);
  }, [clearCloseTimer]);

  useEffect(() => clearCloseTimer, [clearCloseTimer]);

  const updatePosition = useCallback(() => {
    const btn = triggerRef.current;
    if (!btn || typeof window === "undefined") return;
    const rect = btn.getBoundingClientRect();
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const maxWidth = Math.min(POPOVER_WIDTH, Math.max(200, vw - POPOVER_MARGIN * 2));
    const measuredHeight = popoverRef.current?.getBoundingClientRect().height || 168;
    const commitPos = (next: {
      top: number;
      left: number;
      maxWidth: number;
      placement: "below" | "above" | "side";
    }) => {
      setPos((prev) =>
        prev &&
        prev.top === next.top &&
        prev.left === next.left &&
        prev.maxWidth === next.maxWidth &&
        prev.placement === next.placement
          ? prev
          : next
      );
    };
    if (align === "side" && rect.right + 12 + maxWidth + POPOVER_MARGIN <= vw) {
      const left = rect.right + 12;
      const preferredTop = rect.top - Math.round(measuredHeight * 0.25);
      const maxTop = Math.max(POPOVER_MARGIN, vh - measuredHeight - POPOVER_MARGIN);
      const top = Math.max(POPOVER_MARGIN, Math.min(maxTop, preferredTop));
      commitPos({ top, left, maxWidth, placement: "side" });
      return;
    }
    const maxLeft = Math.max(POPOVER_MARGIN, vw - maxWidth - POPOVER_MARGIN);
    const preferredLeft = align === "right" ? rect.right - maxWidth : rect.left;
    const left = Math.max(POPOVER_MARGIN, Math.min(maxLeft, preferredLeft));
    const spaceBelow = vh - rect.bottom - POPOVER_MARGIN;
    const spaceAbove = rect.top - POPOVER_MARGIN;
    const placement: "below" | "above" =
      spaceBelow < Math.min(POPOVER_MIN_BELOW_SPACE, measuredHeight + POPOVER_GAP) &&
      spaceAbove > spaceBelow
        ? "above"
        : "below";
    const rawTop = placement === "below" ? rect.bottom + POPOVER_GAP : rect.top - POPOVER_GAP;
    const minTop = placement === "below" ? POPOVER_MARGIN : POPOVER_MARGIN + measuredHeight;
    const maxTop =
      placement === "below"
        ? Math.max(POPOVER_MARGIN, vh - measuredHeight - POPOVER_MARGIN)
        : Math.max(POPOVER_MARGIN + measuredHeight, vh - POPOVER_MARGIN);
    const top = Math.max(minTop, Math.min(maxTop, rawTop));
    commitPos({ top, left, maxWidth, placement });
  }, [align]);

  useLayoutEffect(() => {
    if (!isOpen) {
      setPos((prev) => (prev === null ? prev : null));
      return;
    }
    const raf = window.requestAnimationFrame(() => updatePosition());
    updatePosition();
    const onScrollOrResize = () => updatePosition();
    window.addEventListener("scroll", onScrollOrResize, true);
    window.addEventListener("resize", onScrollOrResize);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("resize", onScrollOrResize);
    };
  }, [isOpen, updatePosition]);

  useEffect(() => {
    if (!isOpen) return;
    const onDocPointerDown = (e: PointerEvent) => {
      if (!pinned) return;
      const target = e.target as Node | null;
      const inWrap = wrapRef.current && target ? wrapRef.current.contains(target) : false;
      const inPopover = popoverRef.current && target ? popoverRef.current.contains(target) : false;
      if (!inWrap && !inPopover) {
        setPinned(false);
      }
    };
    const onDocKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setPinned(false);
        setHovered(false);
        setFocused(false);
      }
    };
    if (pinned) {
      document.addEventListener("pointerdown", onDocPointerDown);
    }
    document.addEventListener("keydown", onDocKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onDocPointerDown);
      document.removeEventListener("keydown", onDocKeyDown);
    };
  }, [isOpen, pinned]);

  const popoverStyle: React.CSSProperties | undefined = pos
    ? {
        position: "fixed",
        top: `${pos.top}px`,
        left: `${pos.left}px`,
        width: `${pos.maxWidth}px`,
        maxHeight: "calc(100dvh - 24px)",
        overflowY: "auto",
        zIndex: 80,
      }
    : undefined;

  const popoverNode = isOpen ? (
    <div
      ref={popoverRef}
      id={tooltipId}
      role="tooltip"
      data-placement={pos?.placement}
      style={popoverStyle}
      className={`help-tip-popover ${pos ? "is-portaled" : ""} ${align === "right" ? "is-align-right" : ""}`}
      onMouseEnter={openHover}
      onMouseLeave={scheduleHoverClose}
    >
      <div className="help-tip-title">{topic}</div>
      <p className="help-tip-body">{summary}</p>
      {items && items.length > 0 && (
        <dl className="help-tip-items help-tip-list">
          {items.map((item) => (
            <div key={item.label} className="help-tip-item help-tip-list-item">
              <dt>{item.label}</dt>
              <dd>{item.detail}</dd>
            </div>
          ))}
        </dl>
      )}
      {whyItProtects && (
        <p className="help-tip-why">
          <strong>How it protects you:</strong> {whyItProtects}
        </p>
      )}
      {recommended && <div className="help-tip-rec">{recommended}</div>}
    </div>
  ) : null;

  return (
    <span
      ref={wrapRef}
      className="help-tip-wrap"
      onMouseEnter={openHover}
      onMouseLeave={scheduleHoverClose}
    >
      <button
        ref={triggerRef}
        type="button"
        className={`help-tip-trigger ${isOpen ? "is-open" : ""}`}
        aria-label="Help information"
        aria-description={`Explain ${topic}`}
        data-testid={testId}
        aria-expanded={isOpen}
        aria-controls={isOpen ? tooltipId : undefined}
        aria-describedby={isOpen ? tooltipId : undefined}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setPinned((prev) => !prev);
        }}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            setPinned(false);
            setHovered(false);
            setFocused(false);
          }
        }}
      >
        ?
      </button>

      {popoverNode &&
        (typeof document !== "undefined"
          ? createPortal(
              popoverNode,
              wrapRef.current?.closest("dialog") ??
                triggerRef.current?.closest("dialog") ??
                document.body,
            )
          : popoverNode)}
    </span>
  );
};
