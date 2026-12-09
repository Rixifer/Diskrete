import { revealAndEscapeBidi } from "../security/filenameSafety";

export interface NotificationContent {
  title: string;
  body: string;
}

/**
 * Constructs completion notification copy, strictly masking torrent titles by default so
 * sensitive download names never appear on lock screens or OS notification history.
 */
export function buildCompletionNotificationContent(
  torrentName: string,
  maskTitles: boolean,
): NotificationContent {
  if (maskTitles) {
    return {
      title: "Diskrete",
      body: "A download has completed.",
    };
  }
  const safeName = revealAndEscapeBidi(torrentName).safeDisplayName.trim() || "Download";
  return {
    title: "Download Complete",
    body: safeName,
  };
}

export function canUseBrowserNotifications(): boolean {
  return typeof window !== "undefined" && typeof window.Notification === "function";
}

export async function requestOsNotificationPermission(): Promise<NotificationPermission | "unsupported"> {
  if (!canUseBrowserNotifications()) {
    return "unsupported";
  }
  if (window.Notification.permission === "granted" || window.Notification.permission === "denied") {
    return window.Notification.permission;
  }
  try {
    return await window.Notification.requestPermission();
  } catch {
    return window.Notification.permission;
  }
}

export function dispatchCompletionNotification(
  torrentName: string,
  options: { notifyOnComplete?: boolean; maskNotificationTitles?: boolean },
): boolean {
  if (options.notifyOnComplete === false) {
    return false;
  }
  if (!canUseBrowserNotifications() || window.Notification.permission !== "granted") {
    return false;
  }
  const content = buildCompletionNotificationContent(
    torrentName,
    options.maskNotificationTitles ?? true,
  );
  try {
    new window.Notification(content.title, {
      body: content.body,
      silent: false,
    });
    return true;
  } catch {
    return false;
  }
}
