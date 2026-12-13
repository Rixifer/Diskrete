export type AccentPaletteId = "gold" | "cyan" | "emerald" | "violet" | "amber" | "rose";

export type WorkspaceThemeId = "obsidian" | "graphite" | "midnight" | "daylight";

export type UiDensity = "comfortable" | "compact";

export type ProgressDisplayMode = "bar" | "ratio";

export type CompactColumnId =
  | "name"
  | "tracker"
  | "state"
  | "progress"
  | "size"
  | "speed"
  | "eta"
  | "peers"
  | "actions";

export const DEFAULT_COMPACT_COLUMN_WIDTHS: Record<CompactColumnId, number> = {
  name: 200,
  tracker: 82,
  state: 104,
  progress: 116,
  size: 80,
  speed: 90,
  eta: 64,
  peers: 58,
  actions: 128,
};

export const DEFAULT_HIDDEN_COMPACT_COLUMNS: CompactColumnId[] = ["tracker", "peers"];

export const DEFAULT_INSPECTOR_HEIGHT_PX = 340;
export const MIN_INSPECTOR_HEIGHT_PX = 260;
export const MAX_INSPECTOR_HEIGHT_PX = 520;

export interface UiPreferences {
  theme: WorkspaceThemeId;
  accent: AccentPaletteId;
  density: UiDensity;
  progressDisplay: ProgressDisplayMode;
  compactColumnWidths?: Partial<Record<CompactColumnId, number>>;
  hiddenCompactColumns?: CompactColumnId[];
  inspectorHeightPx?: number;
  closeToTray?: boolean;
  notifyOnComplete?: boolean;
  maskNotificationTitles?: boolean;
}

export interface WorkspaceThemeMeta {
  id: WorkspaceThemeId;
  label: string;
  subtitle: string;
  polarity: "dark" | "light";
  canvasHex: string;
  sidebarHex: string;
  surfaceHex: string;
  accentHex: string;
}

export const WORKSPACE_THEMES: WorkspaceThemeMeta[] = [
  {
    id: "obsidian",
    label: "Obsidian",
    subtitle: "Engraved OLED",
    polarity: "dark",
    canvasHex: "#050506",
    sidebarHex: "#08080a",
    surfaceHex: "#0b0b0d",
    accentHex: "#c8a862",
  },
  {
    id: "graphite",
    label: "Graphite",
    subtitle: "Warm charcoal",
    polarity: "dark",
    canvasHex: "#171615",
    sidebarHex: "#1c1a18",
    surfaceHex: "#211f1d",
    accentHex: "#fbbf24",
  },
  {
    id: "midnight",
    label: "Midnight",
    subtitle: "Nordic navy",
    polarity: "dark",
    canvasHex: "#0f1523",
    sidebarHex: "#121a2b",
    surfaceHex: "#162033",
    accentHex: "#a78bfa",
  },
  {
    id: "daylight",
    label: "Daylight",
    subtitle: "Crisp light",
    polarity: "light",
    canvasHex: "#f8f9fb",
    sidebarHex: "#f0f2f6",
    surfaceHex: "#ffffff",
    accentHex: "#0284c7",
  },
];

export const ACCENT_PALETTES: Array<{ id: AccentPaletteId; label: string; hex: string }> = [
  { id: "gold", label: "Antique Gold", hex: "#C8A862" },
  { id: "cyan", label: "Cyan", hex: "#38bdf8" },
  { id: "emerald", label: "Emerald", hex: "#34d399" },
  { id: "violet", label: "Violet", hex: "#a78bfa" },
  { id: "amber", label: "Amber", hex: "#fbbf24" },
  { id: "rose", label: "Rose", hex: "#fb7185" },
];

export const DEFAULT_UI_PREFERENCES: UiPreferences = {
  theme: "obsidian",
  accent: "gold",
  density: "compact",
  progressDisplay: "bar",
  closeToTray: false,
  notifyOnComplete: true,
  maskNotificationTitles: true,
};

const STORAGE_KEY = "diskrete.ui.prefs.v2";
const LEGACY_STORAGE_KEYS = [
  "kovlisse.ui.prefs.v2",
  "kovlisse.ui.prefs.v1",
  "anchorbit.ui_preferences.v1",
  "anchorbit.ui.prefs.v1",
];

function isTheme(v: unknown): v is WorkspaceThemeId {
  return v === "obsidian" || v === "graphite" || v === "midnight" || v === "daylight";
}

function isAccent(v: unknown): v is AccentPaletteId {
  return (
    v === "gold" ||
    v === "cyan" ||
    v === "emerald" ||
    v === "violet" ||
    v === "amber" ||
    v === "rose"
  );
}

function isDensity(v: unknown): v is UiDensity {
  return v === "comfortable" || v === "compact";
}

function isProgressDisplay(v: unknown): v is ProgressDisplayMode {
  return v === "bar" || v === "ratio";
}

const VALID_COMPACT_COLUMNS = new Set<CompactColumnId>([
  "name",
  "tracker",
  "state",
  "progress",
  "size",
  "speed",
  "eta",
  "peers",
  "actions",
]);

function sanitizeColumnWidths(
  raw: unknown,
): Partial<Record<CompactColumnId, number>> | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const out: Partial<Record<CompactColumnId, number>> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (VALID_COMPACT_COLUMNS.has(k as CompactColumnId) && typeof v === "number" && Number.isFinite(v) && v >= 52 && v <= 640) {
      out[k as CompactColumnId] = Math.round(v);
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function sanitizeHiddenColumns(raw: unknown): CompactColumnId[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const filtered = raw.filter(
    (c): c is CompactColumnId =>
      typeof c === "string" && VALID_COMPACT_COLUMNS.has(c as CompactColumnId) && c !== "name",
  );
  return [...new Set(filtered)];
}

export function sanitizeInspectorHeight(raw: unknown): number | undefined {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return undefined;
  return Math.max(MIN_INSPECTOR_HEIGHT_PX, Math.min(MAX_INSPECTOR_HEIGHT_PX, Math.round(raw)));
}

export function loadUiPreferences(): UiPreferences {
  try {
    if (typeof window === "undefined" || typeof window.localStorage === "undefined") {
      return DEFAULT_UI_PREFERENCES;
    }
    let raw = window.localStorage.getItem(STORAGE_KEY);
    let resetLegacyDensity = false;
    if (!raw) {
      for (const legacyKey of LEGACY_STORAGE_KEYS) {
        raw = window.localStorage.getItem(legacyKey);
        if (raw) {
          resetLegacyDensity = legacyKey.endsWith(".v1");
          break;
        }
      }
    }
    if (!raw) return DEFAULT_UI_PREFERENCES;
    const parsed = JSON.parse(raw) as Partial<UiPreferences>;
    return {
      theme: isTheme(parsed.theme) ? parsed.theme : DEFAULT_UI_PREFERENCES.theme,
      accent: isAccent(parsed.accent) ? parsed.accent : DEFAULT_UI_PREFERENCES.accent,
      density:
        !resetLegacyDensity && isDensity(parsed.density)
          ? parsed.density
          : DEFAULT_UI_PREFERENCES.density,
      progressDisplay: isProgressDisplay(parsed.progressDisplay)
        ? parsed.progressDisplay
        : DEFAULT_UI_PREFERENCES.progressDisplay,
      compactColumnWidths: sanitizeColumnWidths(parsed.compactColumnWidths),
      hiddenCompactColumns: sanitizeHiddenColumns(parsed.hiddenCompactColumns),
      inspectorHeightPx: sanitizeInspectorHeight(parsed.inspectorHeightPx),
      closeToTray:
        typeof parsed.closeToTray === "boolean"
          ? parsed.closeToTray
          : DEFAULT_UI_PREFERENCES.closeToTray,
      notifyOnComplete:
        typeof parsed.notifyOnComplete === "boolean"
          ? parsed.notifyOnComplete
          : DEFAULT_UI_PREFERENCES.notifyOnComplete,
      maskNotificationTitles:
        typeof parsed.maskNotificationTitles === "boolean"
          ? parsed.maskNotificationTitles
          : DEFAULT_UI_PREFERENCES.maskNotificationTitles,
    };
  } catch {
    return DEFAULT_UI_PREFERENCES;
  }
}

export function saveUiPreferences(prefs: UiPreferences): void {
  try {
    if (typeof window !== "undefined" && typeof window.localStorage !== "undefined") {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
    }
  } catch {
    // Ignore storage quota / restricted context errors.
  }
}
