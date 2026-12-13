import React, { useEffect, useRef } from "react";
import "../styles/modal-primitive.css";

export interface ModalDialogProps {
  open: boolean;
  labelledBy: string;
  onClose: () => void;
  closeOnBackdropClick?: boolean;
  cardClassName?: string;
  cardTestId?: string;
  children: React.ReactNode;
}

function isPointerOutsideDialog(e: PointerEvent, dialog: HTMLDialogElement): boolean {
  const rect = dialog.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) {
    return e.target === dialog;
  }
  return (
    e.clientX < rect.left ||
    e.clientX > rect.right ||
    e.clientY < rect.top ||
    e.clientY > rect.bottom
  );
}

export const ModalDialog: React.FC<ModalDialogProps> = ({
  open,
  labelledBy,
  onClose,
  closeOnBackdropClick = true,
  cardClassName = "modal-card",
  cardTestId,
  children,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const closeOnBackdropClickRef = useRef(closeOnBackdropClick);
  closeOnBackdropClickRef.current = closeOnBackdropClick;

  useEffect(() => {
    if (!open) return;
    const dialog = dialogRef.current;
    if (!dialog) return;

    const invoker =
      typeof document !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }

    const handleCancel = (e: Event) => {
      e.preventDefault();
      onCloseRef.current();
    };

    const handleNativeClose = () => {
      onCloseRef.current();
    };

    let pressedOutside = false;
    const needsBackdropFallback =
      typeof HTMLDialogElement !== "undefined" && !("closedBy" in HTMLDialogElement.prototype);

    const handlePointerDown = (e: PointerEvent) => {
      pressedOutside =
        closeOnBackdropClickRef.current && isPointerOutsideDialog(e, dialog);
    };

    const handlePointerUp = (e: PointerEvent) => {
      if (
        closeOnBackdropClickRef.current &&
        pressedOutside &&
        isPointerOutsideDialog(e, dialog)
      ) {
        onCloseRef.current();
      }
      pressedOutside = false;
    };

    dialog.addEventListener("cancel", handleCancel);
    dialog.addEventListener("close", handleNativeClose);
    if (needsBackdropFallback) {
      dialog.addEventListener("pointerdown", handlePointerDown);
      dialog.addEventListener("pointerup", handlePointerUp);
    }

    return () => {
      dialog.removeEventListener("cancel", handleCancel);
      dialog.removeEventListener("close", handleNativeClose);
      if (needsBackdropFallback) {
        dialog.removeEventListener("pointerdown", handlePointerDown);
        dialog.removeEventListener("pointerup", handlePointerUp);
      }
      if (dialog.open) {
        if (typeof dialog.close === "function") {
          dialog.close();
        } else {
          dialog.removeAttribute("open");
        }
      }
      if (invoker && invoker.isConnected && typeof invoker.focus === "function") {
        invoker.focus();
      }
    };
  }, [open]);

  if (!open) {
    return null;
  }

  return (
    <dialog
      ref={dialogRef}
      className={`modal-dialog ${cardClassName}`}
      aria-labelledby={labelledBy}
      data-testid={cardTestId}
      {...({
        closedby: closeOnBackdropClick ? "any" : "closerequest",
      } as Record<string, unknown>)}
    >
      {children}
    </dialog>
  );
};
