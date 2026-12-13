import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import "../styles/command-palette.css";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { TorrentView } from "../types/api";
import { formatCompactBytes, formatProgressPercent, resolveDisplayState } from "../utils/format";
import { ModalDialog } from "./ModalDialog";

export interface CommandPaletteAction {
  id: string;
  label: string;
  description: string;
  keywords?: string;
  shortcut?: string;
  group: "Actions" | "Speed" | "Privacy & Diagnostics" | "Navigation";
  onSelect: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  actions: CommandPaletteAction[];
  torrents: TorrentView[];
  onSelectTorrent: (id: number) => void;
  onClose: () => void;
}

type ActionGroup = CommandPaletteAction["group"];
type PaletteGroupName = ActionGroup | "Jump to Torrent";

type PaletteEntry =
  | { kind: "action"; id: string; group: ActionGroup; item: CommandPaletteAction }
  | { kind: "torrent"; id: string; group: "Jump to Torrent"; torrent: TorrentView; displayName: string };

interface PaletteGroupSection {
  name: PaletteGroupName;
  items: Array<{ entry: PaletteEntry; index: number }>;
}

const ACTION_GROUP_ORDER: readonly ActionGroup[] = [
  "Navigation",
  "Actions",
  "Speed",
  "Privacy & Diagnostics",
];

function renderActionIcon(group: ActionGroup): React.ReactNode {
  switch (group) {
    case "Navigation":
      return (
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.6" stroke="currentColor" strokeWidth="1.45" />
          <path
            d="m10.3 5.7-1.4 3.5-3.2 1.1 1.4-3.5 3.2-1.1Z"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "Speed":
      return (
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true">
          <path
            d="M3.2 10.8a5.4 5.4 0 1 1 9.6 0M8 8.4l2.4-2.4"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="8" cy="8.6" r="1.1" fill="currentColor" />
        </svg>
      );
    case "Privacy & Diagnostics":
      return (
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true">
          <path
            d="M8 2.2 13 4.2v3.6c0 3-2 5.3-5 6.1-3-.8-5-3.1-5-6.1V4.2L8 2.2Z"
            stroke="currentColor"
            strokeWidth="1.45"
            strokeLinejoin="round"
          />
          <path
            d="m5.8 8.1 1.5 1.5 3-3.1"
            stroke="currentColor"
            strokeWidth="1.45"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "Actions":
    default:
      return (
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" aria-hidden="true">
          <path
            d="M8.8 2.2 4.2 8.8h3.6l-.6 5 4.6-6.6H8.2l.6-5Z"
            stroke="currentColor"
            strokeWidth="1.45"
            strokeLinejoin="round"
          />
        </svg>
      );
  }
}

function renderTorrentStateIcon(stateClassName: string): React.ReactNode {
  switch (stateClassName) {
    case "state-downloading":
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <path
            d="M8 2.6v8m0 0-2.8-2.8M8 10.6l2.8-2.8M3.6 13.2h8.8"
            stroke="currentColor"
            strokeWidth="1.55"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-seeding":
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <path
            d="M8 12.8v-8m0 0L5.2 7.6M8 4.8l2.8 2.8M3.6 2.8h8.8"
            stroke="currentColor"
            strokeWidth="1.55"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "state-quarantined":
    case "state-error":
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <path
            d="M8 2.2 13 4.3v3.5c0 3-2 5.4-5 6.2-3-.8-5-3.2-5-6.2V4.3L8 2.2Z"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path
            d="M8 5.6v3.1m0 2h.01"
            stroke="currentColor"
            strokeWidth="1.55"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-select-files":
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <rect
            x="2.6"
            y="2.8"
            width="10.8"
            height="10.4"
            rx="2.2"
            stroke="currentColor"
            strokeWidth="1.45"
          />
          <path
            d="M5.2 6.4h5.6M5.2 9.4h3.8"
            stroke="currentColor"
            strokeWidth="1.45"
            strokeLinecap="round"
          />
        </svg>
      );
    case "state-completed":
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.45" />
          <path
            d="m5.6 8.1 1.6 1.6 3.2-3.4"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 16 16" width="13.5" height="13.5" fill="none" aria-hidden="true">
          <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.45" />
          <path
            d="M6.4 5.8v4.4M9.6 5.8v4.4"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
        </svg>
      );
  }
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  actions,
  torrents,
  onSelectTorrent,
  onClose,
}) => {
  const titleId = useId();
  const inputId = useId();
  const listboxId = useId();
  const statusId = useId();

  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const optionRefs = useRef<Map<string, HTMLLIElement>>(new Map());

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
    }
  }, [open]);

  const { entries, sections } = useMemo(() => {
    const q = query.trim().toLowerCase();

    const matchedByGroup = new Map<ActionGroup, PaletteEntry[]>();
    for (const act of actions) {
      const matches =
        !q ||
        act.label.toLowerCase().includes(q) ||
        act.description.toLowerCase().includes(q) ||
        (act.keywords ?? "").toLowerCase().includes(q) ||
        act.group.toLowerCase().includes(q);
      if (!matches) continue;
      const list = matchedByGroup.get(act.group) ?? [];
      list.push({
        kind: "action",
        id: `cmd-opt-action-${act.id}`,
        group: act.group,
        item: act,
      });
      matchedByGroup.set(act.group, list);
    }

    const orderedGroups: PaletteGroupSection[] = [];
    const flatEntries: PaletteEntry[] = [];

    const appendGroup = (name: PaletteGroupName, groupEntries: PaletteEntry[]) => {
      if (groupEntries.length === 0) return;
      const items = groupEntries.map((entry) => {
        const index = flatEntries.length;
        flatEntries.push(entry);
        return { entry, index };
      });
      orderedGroups.push({ name, items });
    };

    for (const groupName of ACTION_GROUP_ORDER) {
      appendGroup(groupName, matchedByGroup.get(groupName) ?? []);
      matchedByGroup.delete(groupName);
    }
    for (const [extraGroup, groupEntries] of matchedByGroup.entries()) {
      appendGroup(extraGroup, groupEntries);
    }

    const maxTorrents = q ? 12 : 6;
    const matchedTorrents: PaletteEntry[] = [];
    for (const t of torrents) {
      if (matchedTorrents.length >= maxTorrents) break;
      const safe = revealAndEscapeBidi(t.name).safeDisplayName;
      if (
        !q ||
        safe.toLowerCase().includes(q) ||
        t.info_hash_v1.toLowerCase().includes(q) ||
        String(t.id) === q
      ) {
        matchedTorrents.push({
          kind: "torrent",
          id: `cmd-opt-torrent-${t.id}`,
          group: "Jump to Torrent",
          torrent: t,
          displayName: safe,
        });
      }
    }

    appendGroup("Jump to Torrent", matchedTorrents);

    return { entries: flatEntries, sections: orderedGroups };
  }, [actions, torrents, query]);

  useEffect(() => {
    if (activeIndex >= entries.length) {
      setActiveIndex(0);
    }
  }, [entries.length, activeIndex]);

  const activeEntry = entries[activeIndex] ?? null;

  useEffect(() => {
    if (!open || !activeEntry) return;
    optionRefs.current.get(activeEntry.id)?.scrollIntoView?.({ block: "nearest" });
  }, [open, activeEntry]);

  const executeEntry = (entry: PaletteEntry) => {
    onClose();
    if (entry.kind === "action") {
      entry.item.onSelect();
    } else {
      onSelectTorrent(entry.torrent.id);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
      return;
    }
    if (entries.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % entries.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + entries.length) % entries.length);
    } else if (e.key === "Home") {
      e.preventDefault();
      setActiveIndex(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setActiveIndex(entries.length - 1);
    } else if (e.key === "Enter" && activeEntry) {
      e.preventDefault();
      executeEntry(activeEntry);
    }
  };

  const setOptionRef = (id: string) => (el: HTMLLIElement | null) => {
    if (el) {
      optionRefs.current.set(id, el);
    } else {
      optionRefs.current.delete(id);
    }
  };

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-palette"
      cardTestId="command-palette-dialog"
    >
      <h1 id={titleId} className="visually-hidden">
        Command Palette
      </h1>

      <div className="palette-search-bar">
        <div className="palette-search-well">
          <span className="palette-search-icon" aria-hidden="true">
            <svg viewBox="0 0 16 16" width="16" height="16" fill="none">
              <circle cx="7.2" cy="7.2" r="4.6" stroke="currentColor" strokeWidth="1.55" />
              <path
                d="m10.7 10.7 2.8 2.8"
                stroke="currentColor"
                strokeWidth="1.55"
                strokeLinecap="round"
              />
            </svg>
          </span>

          <label htmlFor={inputId} className="visually-hidden">
            Search commands or downloads
          </label>
          <input
            ref={inputRef}
            id={inputId}
            type="search"
            autoFocus
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-autocomplete="list"
            aria-activedescendant={activeEntry ? activeEntry.id : undefined}
            aria-describedby={statusId}
            className="palette-search-input"
            placeholder="Search commands, settings, or jump to a torrent..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleKeyDown}
            data-testid="command-palette-input"
          />

          <button
            type="button"
            className="palette-esc-btn"
            onClick={onClose}
            aria-label="Close Command Palette"
          >
            Esc
          </button>
        </div>
      </div>

      <div id={statusId} aria-live="polite" className="visually-hidden">
        {entries.length === 0
          ? "No matching commands or downloads."
          : `${entries.length} result${entries.length === 1 ? "" : "s"} available.`}
      </div>

      <div className="palette-results-scroll">
        <ul
          id={listboxId}
          role="listbox"
          aria-label="Command palette results"
          className="palette-listbox"
          data-testid="command-palette-listbox"
        >
          {sections.map((section) => (
            <React.Fragment key={section.name}>
              <li role="presentation" className="palette-group-eyebrow">
                {section.name}
              </li>
              {section.items.map(({ entry, index }) => {
                const isSelected = index === activeIndex;
                if (entry.kind === "action") {
                  return (
                    <li
                      key={entry.id}
                      ref={setOptionRef(entry.id)}
                      id={entry.id}
                      role="option"
                      aria-selected={isSelected}
                      className={`palette-option ${isSelected ? "is-selected" : ""}`}
                      data-testid={`command-option-${entry.item.id}`}
                      onMouseEnter={() => setActiveIndex(index)}
                      onClick={() => executeEntry(entry)}
                    >
                      <div className="palette-option-lead">
                        <span className="palette-option-icon" aria-hidden="true">
                          {renderActionIcon(entry.item.group)}
                        </span>
                        <div className="palette-option-main">
                          <span className="palette-option-label">{entry.item.label}</span>
                          <span className="palette-option-desc">{entry.item.description}</span>
                        </div>
                      </div>
                      <div className="palette-option-meta">
                        {entry.item.shortcut && (
                          <kbd className="palette-shortcut">{entry.item.shortcut}</kbd>
                        )}
                        {isSelected && (
                          <span className="palette-enter-cue" aria-hidden="true">
                            ↵
                          </span>
                        )}
                      </div>
                    </li>
                  );
                }

                const displayState = resolveDisplayState(entry.torrent);
                const stateLabel =
                  entry.torrent.paused &&
                  !entry.torrent.quarantine_reason &&
                  !entry.torrent.awaiting_file_selection &&
                  !entry.torrent.is_finished
                    ? "Paused"
                    : displayState.label;
                const stateClass =
                  entry.torrent.paused &&
                  !entry.torrent.quarantine_reason &&
                  !entry.torrent.awaiting_file_selection &&
                  !entry.torrent.is_finished
                    ? "state-paused"
                    : displayState.className;
                const progressText = formatProgressPercent(entry.torrent.progress_ppm);
                const sizeText =
                  entry.torrent.total_size > 0
                    ? formatCompactBytes(entry.torrent.total_size)
                    : "Pending";

                return (
                  <li
                    key={entry.id}
                    ref={setOptionRef(entry.id)}
                    id={entry.id}
                    role="option"
                    aria-selected={isSelected}
                    className={`palette-option ${isSelected ? "is-selected" : ""}`}
                    data-testid={`command-torrent-${entry.torrent.id}`}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => executeEntry(entry)}
                  >
                    <div className="palette-option-lead">
                      <span
                        className={`palette-option-icon is-${stateClass}`}
                        aria-hidden="true"
                      >
                        {renderTorrentStateIcon(stateClass)}
                      </span>
                      <div className="palette-option-main">
                        <span className="palette-option-label" dir="ltr">
                          {entry.displayName}
                        </span>
                        <span className="palette-option-desc">
                          #{entry.torrent.id} · {stateLabel} · {sizeText}
                        </span>
                      </div>
                    </div>
                    <div className="palette-option-meta">
                      <span className="palette-torrent-progress">{progressText}</span>
                      {isSelected && (
                        <span className="palette-enter-cue" aria-hidden="true">
                          ↵
                        </span>
                      )}
                    </div>
                  </li>
                );
              })}
            </React.Fragment>
          ))}
        </ul>

        {entries.length === 0 && (
          <div className="palette-empty">
            <p className="palette-empty-title">No matching commands or downloads</p>
            <p className="palette-empty-hint">
              Try another command, category, torrent title, ID, or info hash.
            </p>
          </div>
        )}
      </div>

      <div className="palette-footer">
        <span className="palette-footer-hints">↑↓ Navigate · Enter Run · Esc Close</span>
        <span className="palette-footer-count">
          {entries.length} {entries.length === 1 ? "result" : "results"}
        </span>
      </div>
    </ModalDialog>
  );
};
