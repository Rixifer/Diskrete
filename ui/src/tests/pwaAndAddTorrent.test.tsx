import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { extractMagnetFromSearch } from "../components/AddTorrentSheet";
import { buildWebSocketUrl, joinBaseUrl, normalizeBaseUrl } from "../transport/baseUrl";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import { MockControlTransport } from "./mockTransport";

describe("Group 6: PWA Manifest, Service Worker No-API-Cache Guard, BASE_URL & Add Torrent", () => {
  it("ships valid standalone PWA manifest with local SVG icons and share_target", () => {
    const manifestPath = path.resolve(import.meta.dirname, "../../public/manifest.webmanifest");
    const raw = fs.readFileSync(manifestPath, "utf8");
    const manifest = JSON.parse(raw) as {
      display: string;
      icons: Array<{ src: string; type: string }>;
      share_target: { action: string; method: string; params: Record<string, string> };
    };

    expect(manifest.display).toBe("standalone");
    expect(manifest.share_target.method).toBe("GET");
    expect(manifest.share_target.params.url).toBe("magnet");
    expect(manifest.icons.length).toBeGreaterThanOrEqual(2);
    for (const icon of manifest.icons) {
      expect(icon.src).not.toMatch(/^https?:\/\//i);
      const iconFile = path.resolve(import.meta.dirname, "../../public", icon.src);
      expect(fs.existsSync(iconFile)).toBe(true);
    }
  });

  it("caches static shell assets in sw.js while strictly bypassing /api/, /pair, and auth requests", async () => {
    const swPath = path.resolve(import.meta.dirname, "../../public/sw.js");
    const swCode = fs.readFileSync(swPath, "utf8");

    const listeners: Record<string, (ev: unknown) => void> = {};
    const putSpy = vi.fn().mockResolvedValue(undefined);
    const matchSpy = vi.fn().mockResolvedValue(undefined);
    const networkFetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      type: "basic",
      clone() {
        return { cloned: true };
      },
    });

    const sandbox = {
      URL,
      self: {
        location: {
          origin: "https://192.168.1.50:8443",
          href: "https://192.168.1.50:8443/sw.js",
        },
        addEventListener: (type: string, fn: (ev: unknown) => void) => {
          listeners[type] = fn;
        },
        skipWaiting: vi.fn(),
        clients: { claim: vi.fn().mockResolvedValue(undefined) },
      },
      caches: {
        open: vi.fn().mockResolvedValue({
          addAll: vi.fn().mockResolvedValue(undefined),
          put: putSpy,
        }),
        match: matchSpy,
        keys: vi.fn().mockResolvedValue([]),
        delete: vi.fn().mockResolvedValue(true),
      },
      fetch: networkFetchSpy,
    };

    vm.runInNewContext(swCode, sandbox);
    expect(typeof listeners.fetch).toBe("function");

    const dispatchFetch = (url: string, method = "GET", hasAuth = false) => {
      let respondPromise: Promise<unknown> | null = null;
      const event = {
        request: {
          url,
          method,
          headers: {
            has: (name: string) => hasAuth && name.toLowerCase() === "authorization",
          },
        },
        respondWith: (p: Promise<unknown>) => {
          respondPromise = p;
        },
      };
      listeners.fetch!(event);
      return respondPromise;
    };

    // 1. /api/v1/* MUST bypass cache completely.
    expect(dispatchFetch("https://192.168.1.50:8443/api/v1/torrents")).toBeNull();
    expect(dispatchFetch("https://192.168.1.50:8443/bt/api/v1/status")).toBeNull();

    // 2. /pair & auth requests MUST bypass cache completely.
    expect(
      dispatchFetch("https://192.168.1.50:8443/pair?fp=aaaa", "GET"),
    ).toBeNull();
    expect(
      dispatchFetch("https://192.168.1.50:8443/pair", "POST"),
    ).toBeNull();
    expect(
      dispatchFetch("https://192.168.1.50:8443/index.html", "GET", true),
    ).toBeNull();

    // 3. Static shell asset MUST be intercepted and cached.
    const shellPromise = dispatchFetch("https://192.168.1.50:8443/index.html", "GET", false);
    expect(shellPromise).not.toBeNull();
    await shellPromise;
    expect(putSpy).toHaveBeenCalledTimes(1);
  });

  it("normalizes BASE_URL subpath prefixes consistently across HTTP & WebSocket URLs", async () => {
    const norm = normalizeBaseUrl("/bt/remote/");
    expect(norm.basePath).toBe("/bt/remote");
    expect(joinBaseUrl(norm, "/api/v1/status")).toBe("/bt/remote/api/v1/status");
    expect(
      buildWebSocketUrl(norm, 12, { protocol: "https:", host: "nas.local:8443" }),
    ).toBe("wss://nas.local:8443/bt/remote/api/v1/ws?since_rid=12");

    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ status: "ok", rid: 7 }),
    });
    const httpTransport = new HttpControlTransport({
      baseUrl: "/bt/",
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    await httpTransport.health();
    expect(fetchMock).toHaveBeenCalledWith(
      "/bt/api/v1/health",
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("prefills magnet from share_target, confines StandardRemote to approved save roots, and encodes .torrent files", async () => {
    const user = userEvent.setup();
    const sharedMagnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ubuntu";
    const transport = new MockControlTransport({
      scope: "StandardRemote",
      authenticated: true,
      approvedSaveRoots: ["/downloads", "/media/movies"],
    });

    render(
      <App
        transport={transport}
        initialWizardOpen={false}
        initialSearchQuery={`?magnet=${encodeURIComponent(sharedMagnet)}`}
      />,
    );

    // AddTorrentSheet auto-opens with shared magnet & approved save-root dropdown (no custom path).
    expect(screen.getByTestId("add-torrent-sheet")).toBeInTheDocument();
    expect((screen.getByLabelText("Magnet URI") as HTMLInputElement).value).toBe(sharedMagnet);
    expect(screen.queryByLabelText("Custom Save Path")).not.toBeInTheDocument();
    expect(screen.getByTestId("save-root-confinement-note")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Save Folder"), "/media/movies");
    await user.click(screen.getByTestId("submit-add-torrent-btn"));

    await waitFor(() => {
      expect(transport.addTorrentSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          magnet: sharedMagnet,
          save_path: "/media/movies",
        }),
      );
    });

    // Re-open and test .torrent file upload -> base64 encoding.
    await user.click(screen.getByTestId("open-add-torrent-btn"));
    await user.click(screen.getByRole("tab", { name: ".torrent File" }));
    const fileBytes = new Uint8Array([0x64, 0x34, 0x3a, 0x69, 0x6e, 0x66, 0x6f, 0x65]);
    const file = new File([fileBytes], "sample.torrent", { type: "application/x-bittorrent" });
    await user.upload(screen.getByLabelText("Torrent File"), file);

    await user.click(screen.getByTestId("submit-add-torrent-btn"));
    await waitFor(() => {
      expect(transport.addTorrentSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({
          torrent_base64: btoa("d4:infoe"),
          save_path: "/media/movies",
        }),
      );
    });
  });

  it("extracts magnet from Android share_target text param even when ?magnet= is empty", () => {
    const expected = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Ubuntu";
    const qs = `?title=Ubuntu&magnet=&text=${encodeURIComponent(`Download via ${expected}`)}`;
    expect(extractMagnetFromSearch(qs)).toBe(expected);
  });
});
