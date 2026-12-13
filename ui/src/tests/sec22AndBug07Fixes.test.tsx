import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { InspectorPanel } from "../components/InspectorPanel";
import { PairIntakeScreen } from "../components/PairIntakeScreen";
import { analyzeTorrentSafety, inspectFilenameSafety } from "../security/filenameSafety";
import { getRbacCapabilities } from "../security/rbac";
import { HttpControlTransport } from "../transport/HttpControlTransport";
import { makeSyntheticTorrent, MockControlTransport } from "./mockTransport";

const SAMPLE_FP = "a1b2c3d4".repeat(8);

describe("SEC-22 & BUG-07 UI hardening regressions", () => {
  it("calls logout() on Sign Out, prefers same-origin HttpOnly cookies in HttpControlTransport, and blocks cross-origin pair()", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({
      authenticated: true,
      scope: "Admin",
      torrents: [makeSyntheticTorrent(1)],
    });

    render(<App transport={transport} initialWizardOpen={false} />);
    await user.click(screen.getByRole("button", { name: /^Settings/i }));
    await user.click(screen.getByTestId("top-session-menu-btn"));
    await user.click(screen.getByRole("menuitem", { name: /Sign Out/i }));

    await waitFor(() => {
      expect(transport.logoutSpy).toHaveBeenCalledTimes(1);
    });
    expect(transport.getSessionContext().authenticated).toBe(false);

    // HttpControlTransport on same-origin prefers HttpOnly cookie auth (no bearer in JS memory)
    // and calls POST /api/v1/auth/logout on sign-out.
    const calls: Array<{ url: string; method: string; headers: Record<string, string> }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      calls.push({
        url,
        method: init?.method ?? "GET",
        headers: (init?.headers as Record<string, string>) ?? {},
      });
      if (url.endsWith("/api/v1/auth/login")) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              token_id: "tok_1",
              raw_token: "do-not-store-same-origin",
              cookie_value: "bt_session=opaque",
              scope: "Admin",
              expires_at_ms: null,
            }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ status: "ok", rid: 1, logged_out: true }),
      };
    });

    const http = new HttpControlTransport({
      baseUrl: "/",
      fetchFn: fetchMock as unknown as typeof fetch,
    });
    await http.login({ password: "pw" });
    await http.health();
    expect(calls[1]?.headers["Authorization"]).toBeUndefined();

    await expect(
      http.pair({ code: "1234" }, "https://attacker.example:8443/pair"),
    ).rejects.toThrow(/Cross-origin pairing/i);

    await http.logout();
    expect(calls.some((c) => c.method === "POST" && c.url === "/api/v1/auth/logout")).toBe(true);
    expect(http.getSessionContext().authenticated).toBe(false);
  });

  it("blocks cross-origin pairing links and scrubs #code from DOM input on PairIntakeScreen", async () => {
    const user = userEvent.setup();
    const transport = new MockControlTransport({ authenticated: false });

    render(
      <PairIntakeScreen
        transport={transport}
        initialLocationHref={`https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#SecretOneTimeCode99`}
        onAuthenticated={() => {}}
      />,
    );

    const input = screen.getByLabelText(/QR Pairing URL/i) as HTMLInputElement;
    expect(input.value).not.toContain("SecretOneTimeCode99");
    expect(input.value).not.toContain("#");

    await user.clear(input);
    await user.type(input, `https://evil.example:9443/pair?fp=${SAMPLE_FP}#StealCode`);
    await user.click(screen.getByTestId("redeem-pair-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("pair-error-banner")).toHaveTextContent(/Cross-origin pairing/i);
    });
    expect(transport.pairSpy).not.toHaveBeenCalled();
  });

  it("restricts sw.js static caching to exact scope paths and never caches Set-Cookie or no-store responses", async () => {
    const swPath = path.resolve(import.meta.dirname, "../../public/sw.js");
    const swCode = fs.readFileSync(swPath, "utf8");

    const listeners: Record<string, (ev: unknown) => void> = {};
    const putSpy = vi.fn().mockResolvedValue(undefined);
    let nextRespHeaders = new Map<string, string>();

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
        match: vi.fn().mockResolvedValue(undefined),
        keys: vi.fn().mockResolvedValue([]),
        delete: vi.fn().mockResolvedValue(true),
      },
      fetch: vi.fn().mockImplementation(async () => ({
        ok: true,
        type: "basic",
        headers: {
          has: (name: string) => nextRespHeaders.has(name.toLowerCase()),
          get: (name: string) => nextRespHeaders.get(name.toLowerCase()) ?? null,
        },
        clone() {
          return { cloned: true };
        },
      })),
    };

    vm.runInNewContext(swCode, sandbox);
    const dispatch = (url: string) => {
      let resp: Promise<unknown> | null = null;
      listeners.fetch!({
        request: { url, method: "GET", headers: { has: () => false } },
        respondWith: (p: Promise<unknown>) => {
          resp = p;
        },
      });
      return resp;
    };

    // Arbitrary trailing-slash paths must NOT be intercepted or cached.
    expect(dispatch("https://192.168.1.50:8443/downloads/")).toBeNull();
    expect(dispatch("https://192.168.1.50:8443/admin/secret/")).toBeNull();

    // Exact static asset with Set-Cookie or Cache-Control: no-store must NOT be stored in cache.
    nextRespHeaders = new Map([["set-cookie", "bt_session=abc; HttpOnly"]]);
    await dispatch("https://192.168.1.50:8443/index.html");
    expect(putSpy).not.toHaveBeenCalled();

    nextRespHeaders = new Map([["cache-control", "no-store"]]);
    await dispatch("https://192.168.1.50:8443/manifest.webmanifest");
    expect(putSpy).not.toHaveBeenCalled();

    nextRespHeaders = new Map();
    await dispatch("https://192.168.1.50:8443/index.html");
    expect(putSpy).toHaveBeenCalledTimes(1);
  });

  it("never downgrades payload risk via torrent name hints and escapes BiDi overrides in display sinks", () => {
    const exeRep = inspectFilenameSafety("Setup.exe");
    const summary = analyzeTorrentSafety(
      "Invoice.Setup.v1.0.Patch.Ubuntu",
      [exeRep],
      ["Invoice.pdf", "Setup.exe"],
    );
    expect(summary.profile).toBe("media");
    expect(summary.highRiskFiles).toHaveLength(1);
    expect(summary.routineSoftwareFiles).toHaveLength(0);

    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [
        makeSyntheticTorrent(7, {
          name: "Setup.exe",
          save_path: "/downloads/bad\u202Etxt",
          quarantine_reason: "Blocked\u202Ereason",
        }),
      ],
    });
    render(<App transport={transport} initialWizardOpen={false} />);
    const row = screen.getByTestId("torrent-row-7");
    expect(row).toHaveTextContent("RISK");
  });

  it("keeps InspectorPanel file selection checkboxes intact across 250ms torrent progress updates", async () => {
    const user = userEvent.setup();
    const baseTorrent = makeSyntheticTorrent(9, {
      awaiting_file_selection: true,
      metadata_known: true,
      paused: true,
      downloaded_delta: 0,
      progress_ppm: 0,
    });
    const transport = new MockControlTransport({
      scope: "Admin",
      authenticated: true,
      torrents: [baseTorrent],
      filesByTorrent: {
        9: {
          id: 9,
          name: baseTorrent.name,
          total_size: 4096,
          piece_length: 16384,
          num_pieces: 1,
          sequential: false,
          metadata_known: true,
          header_pieces: [],
          files: [
            {
              file_index: 0,
              rel_path: "video.mkv",
              start_offset: 0,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/9/stream/0",
            },
            {
              file_index: 1,
              rel_path: "notes.txt",
              start_offset: 2048,
              length: 2048,
              is_pad: false,
              stream_url: "/api/v1/torrents/9/stream/1",
            },
          ],
        },
      },
    });
    const capabilities = getRbacCapabilities(transport.getSessionContext().scope);

    const { rerender } = render(
      <InspectorPanel
        torrent={baseTorrent}
        transport={transport}
        capabilities={capabilities}
        localScannerName={null}
        onPause={() => {}}
        onResume={() => {}}
        onRecheck={() => {}}
        onRemove={() => {}}
        onClose={() => {}}
      />,
    );

    const cb0 = (await screen.findByTestId("preview-file-checkbox-0")) as HTMLInputElement;
    expect(cb0.checked).toBe(true);
    await user.click(cb0);
    expect(cb0.checked).toBe(false);
    const fetchesBefore = transport.getTorrentFilesSpy.mock.calls.length;

    // Simulate a 250ms WS delta update changing downloaded_delta & progress_ppm.
    act(() => {
      rerender(
        <InspectorPanel
          torrent={{ ...baseTorrent, downloaded_delta: 4096, progress_ppm: 125_000 }}
          transport={transport}
          capabilities={capabilities}
          localScannerName={null}
          onPause={() => {}}
          onResume={() => {}}
          onRecheck={() => {}}
          onRemove={() => {}}
          onClose={() => {}}
        />,
      );
    });

    expect((screen.getByTestId("preview-file-checkbox-0") as HTMLInputElement).checked).toBe(
      false,
    );
    expect(transport.getTorrentFilesSpy.mock.calls.length).toBe(fetchesBefore);
  });
});
