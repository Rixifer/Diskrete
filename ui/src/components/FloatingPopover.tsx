import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface FloatingPopoverProps {
  open: boolean;
  anchorRef: React.RefObject<HTMLElement | null>;
  onClose: () => void;
  align?: "start" | "end";
  preferredPlacement?: "below" | "above";
  role?: "menu" | "group";
  ariaLabel?: string;
  className?: string;
  testId?: string;
  enableMenuKeyboardNav?: boolean;
  children: React.ReactNode;
}

interface FloatingPopoverPosition {
  top: number;
  left: number;
  maxHeight: number;
  placement: "below" | "above";
}

const VIEWPORT_MARGIN = 10;
const ANCHOR_GAP = 6;
const MIN_POPOVER_HEIGHT = 110;
const FALLBACK_WIDTH = 184;
const FALLBACK_HEIGHT = 220;

export const FloatingPopover: React.FC<FloatingPopoverProps> = ({
  open,
  anchorRef,
  onClose,
  align = "end",
  preferredPlacement = "below",
  role = "group",
  ariaLabel,
  className = "",
  testId,
  enableMenuKeyboardNav = false,
  children,
}) => {
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState<FloatingPopoverPosition | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const updatePosition = useCallback(() => {
    const anchorEl = anchorRef.current;
    if (!anchorEl || typeof window === "undefined") return;
    const anchorRect = anchorEl.getBoundingClientRect();
    const popEl = popoverRef.current;
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;

    const width = popEl?.offsetWidth || FALLBACK_WIDTH;
    const naturalHeight = popEl?.scrollHeight || FALLBACK_HEIGHT;

    const spaceBelow = Math.max(0, vh - anchorRect.bottom - VIEWPORT_MARGIN - ANCHOR_GAP);
    const spaceAbove = Math.max(0, anchorRect.top - VIEWPORT_MARGIN - ANCHOR_GAP);

    const placement: "below" | "above" =
      preferredPlacement === "above"
        ? naturalHeight <= spaceAbove || spaceAbove >= spaceBelow
          ? "above"
          : "below"
        : naturalHeight <= spaceBelow || spaceBelow >= spaceAbove
          ? "below"
          : "above";

    const chosenSpace = placement === "below" ? spaceBelow : spaceAbove;
    const maxHeight = Math.max(
      MIN_POPOVER_HEIGHT,
      Math.min(vh - VIEWPORT_MARGIN * 2, Math.floor(chosenSpace)),
    );
    const renderedHeight = Math.min(naturalHeight, maxHeight);

    const rawTop =
      placement === "below"
        ? anchorRect.bottom + ANCHOR_GAP
        : anchorRect.top - ANCHOR_GAP - renderedHeight;
    const maxTop = Math.max(VIEWPORT_MARGIN, vh - renderedHeight - VIEWPORT_MARGIN);
    const top = Math.max(VIEWPORT_MARGIN, Math.min(maxTop, rawTop));

    const rawLeft = align === "end" ? anchorRect.right - width : anchorRect.left;
    const maxLeft = Math.max(VIEWPORT_MARGIN, vw - width - VIEWPORT_MARGIN);
    const left = Math.max(VIEWPORT_MARGIN, Math.min(maxLeft, rawLeft));

    const next: FloatingPopoverPosition = {
      top: Math.round(top),
      left: Math.round(left),
      maxHeight,
      placement,
    };

    setPos((prev) =>
      prev &&
      prev.top === next.top &&
      prev.left === next.left &&
      prev.maxHeight === next.maxHeight &&
      prev.placement === next.placement
        ? prev
        : next,
    );
  }, [align, anchorRef, preferredPlacement]);

  useLayoutEffect(() => {
    if (!open) {
      setPos((prev) => (prev === null ? prev : null));
      return;
    }
    updatePosition();
    const raf = window.requestAnimationFrame(() => updatePosition());
    const onResize = () => updatePosition();
    const onScroll = (e: Event) => {
      const target = e.target;
      if (target instanceof Node && popoverRef.current?.contains(target)) {
        return;
      }
      updatePosition();
    };
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      const inPopover = popoverRef.current && target ? popoverRef.current.contains(target) : false;
      const inAnchor = anchorRef.current && target ? anchorRef.current.contains(target) : false;
      if (!inPopover && !inAnchor) {
        onCloseRef.current();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        onCloseRef.current();
        anchorRef.current?.focus({ preventScroll: true });
      } else if (e.key === "Tab") {
        onCloseRef.current();
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [anchorRef, open]);

  if (!open || typeof document === "undefined") {
    return null;
  }

  const handleMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!enableMenuKeyboardNav) return;
    if (
      e.key !== "ArrowDown" &&
      e.key !== "ArrowUp" &&
      e.key !== "Home" &&
      e.key !== "End"
    ) {
      return;
    }
    const container = popoverRef.current;
    if (!container) return;
    const items = Array.from(
      container.querySelectorAll<HTMLButtonElement>(
        '[role="menuitem"]:not(:disabled), [role="menuitemradio"]:not(:disabled), [role="menuitemcheckbox"]:not(:disabled)',
      ),
    );
    if (items.length === 0) return;
    e.preventDefault();
    e.stopPropagation();
    const currentIdx = items.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "Home") {
      items[0]?.focus({ preventScroll: true });
    } else if (e.key === "End") {
      items[items.length - 1]?.focus({ preventScroll: true });
    } else if (e.key === "ArrowDown") {
      items[(currentIdx + 1) % items.length]?.focus({ preventScroll: true });
    } else {
      items[(currentIdx - 1 + items.length) % items.length]?.focus({ preventScroll: true });
    }
  };

  const placementClass = pos?.placement === "above" ? " is-upward" : "";
  const combinedClassName = `${className}${placementClass}`.trim();

  const style: React.CSSProperties = {
    position: "fixed",
    top: `${pos?.top ?? 0}px`,
    left: `${pos?.left ?? 0}px`,
    right: "auto",
    bottom: "auto",
    maxHeight: `${pos?.maxHeight ?? 480}px`,
    overflowY: "auto",
    overscrollBehavior: "contain",
    zIndex: 90,
  };

  const portalTarget = anchorRef.current?.closest("dialog") ?? document.body;

  return createPortal(
    <div
      ref={popoverRef}
      role={role}
      aria-label={ariaLabel}
      data-testid={testId}
      data-floating-popover-open="true"
      data-placement={pos?.placement ?? preferredPlacement}
      className={combinedClassName}
      style={style}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={handleMenuKeyDown}
    >
      {children}
    </div>,
    portalTarget,
  );
};
