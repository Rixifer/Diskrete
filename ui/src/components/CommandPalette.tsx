import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { revealAndEscapeBidi } from "../security/filenameSafety";
import type { TorrentView } from "../types/api";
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

type PaletteEntry =
  | { kind: "action"; id: string; item: CommandPaletteAction }
  | { kind: "torrent"; id: string; torrent: TorrentView; displayName: string };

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

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
    }
  }, [open]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const q = query.trim().toLowerCase();
    const matchedActions: PaletteEntry[] = actions
      .filter((act) => {
        if (!q) return true;
        return (
          act.label.toLowerCase().includes(q) ||
          act.description.toLowerCase().includes(q) ||
          (act.keywords ?? "").toLowerCase().includes(q) ||
          act.group.toLowerCase().includes(q)
        );
      })
      .map((item) => ({ kind: "action", id: `cmd-opt-action-${item.id}`, item }));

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
          torrent: t,
          displayName: safe,
        });
      }
    }

    return [...matchedActions, ...matchedTorrents];
  }, [actions, torrents, query]);

  useEffect(() => {
    if (activeIndex >= entries.length) {
      setActiveIndex(0);
    }
  }, [entries.length, activeIndex]);

  const activeEntry = entries[activeIndex] ?? null;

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

  return (
    <ModalDialog
      open={open}
      labelledBy={titleId}
      onClose={onClose}
      cardClassName="modal-card modal-palette"
      cardTestId="command-palette-dialog"
    >
      <div className="palette-header">
        <h1 id={titleId} className="palette-title">
          Command Palette
        </h1>
        <button
          type="button"
          className="btn-xs btn-ghost"
          onClick={onClose}
          aria-label="Close Command Palette"
        >
          Esc
        </button>
      </div>

      <div className="palette-search-row">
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
          className="input-search palette-search-input"
          placeholder="Type a command or jump to a download..."
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActiveIndex(0);
          }}
          onKeyDown={handleKeyDown}
          data-testid="command-palette-input"
        />
      </div>

      <div id={statusId} aria-live="polite" className="palette-status-line">
        {entries.length === 0
          ? "No matching commands or downloads."
          : `${entries.length} result${entries.length === 1 ? "" : "s"} · ↑↓ to move, Enter to run`}
      </div>

      <ul
        id={listboxId}
        role="listbox"
        aria-label="Command palette results"
        className="palette-listbox"
        data-testid="command-palette-listbox"
      >
        {entries.map((entry, idx) => {
          const isSelected = idx === activeIndex;
          if (entry.kind === "action") {
            return (
              <li
                key={entry.id}
                id={entry.id}
                role="option"
                aria-selected={isSelected}
                className={`palette-option ${isSelected ? "is-selected" : ""}`}
                data-testid={`command-option-${entry.item.id}`}
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={() => executeEntry(entry)}
              >
                <div className="palette-option-main">
                  <span className="palette-option-group">{entry.item.group}</span>
                  <span className="palette-option-label">{entry.item.label}</span>
                  <span className="palette-option-desc">{entry.item.description}</span>
                </div>
                {entry.item.shortcut && (
                  <kbd className="palette-shortcut">{entry.item.shortcut}</kbd>
                )}
              </li>
            );
          }

          return (
            <li
              key={entry.id}
              id={entry.id}
              role="option"
              aria-selected={isSelected}
              className={`palette-option ${isSelected ? "is-selected" : ""}`}
              data-testid={`command-torrent-${entry.torrent.id}`}
              onMouseEnter={() => setActiveIndex(idx)}
              onClick={() => executeEntry(entry)}
            >
              <div className="palette-option-main">
                <span className="palette-option-group">Download #{entry.torrent.id}</span>
                <span className="palette-option-label" dir="ltr">
                  {entry.displayName}
                </span>
                <span className="palette-option-desc">
                  {entry.torrent.paused ? "Paused" : entry.torrent.ui_state} · Jump to inspector
                </span>
              </div>
              <kbd className="palette-shortcut">Open</kbd>
            </li>
          );
        })}
      </ul>
    </ModalDialog>
  );
};
