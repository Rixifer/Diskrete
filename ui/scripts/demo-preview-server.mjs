import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_DIST_DIR = path.resolve(import.meta.dirname, "..", "dist");
const SAMPLE_FP = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
};

function makeInitialTorrents() {
  return [
    {
      id: 1,
      generation: 1,
      name: "Nature.Documentary.2026.2160p.WEB-DL",
      info_hash_v1: "0123456789abcdef0123456789abcdef01234567",
      info_hash_v2: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      save_path: "/downloads/Nature",
      ui_state: "downloading",
      is_private: false,
      paused: false,
      metadata_known: true,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 642_000,
      num_pieces: 1200,
      num_have: 770,
      num_flushed: 765,
      total_size: 4_831_838_208,
      left_bytes: 1_729_798_078,
      uploaded_delta: 412_340_000,
      downloaded_delta: 3_102_040_130,
      connected_peers: 14,
      known_peers: 58,
      banned_peers: 1,
      encrypted_peers: 13,
      mse_fallback_peers: 1,
      blocked_internal_peers: 2,
      awaiting_file_selection: false,
      quarantine_reason: null,
      download_rate_bps: 4_200_000,
      upload_rate_bps: 635_000,
      eta_secs: 412,
    },
    {
      id: 2,
      generation: 1,
      name: "Ocean.Expedition.2026.1080p",
      info_hash_v1: "fedcba9876543210fedcba9876543210fedcba98",
      info_hash_v2: null,
      save_path: "/media/movies",
      ui_state: "paused",
      is_private: false,
      paused: true,
      metadata_known: true,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 0,
      num_pieces: 800,
      num_have: 0,
      num_flushed: 0,
      total_size: 2_147_483_648,
      left_bytes: 2_147_483_648,
      uploaded_delta: 0,
      downloaded_delta: 0,
      connected_peers: 0,
      known_peers: 18,
      banned_peers: 0,
      encrypted_peers: 0,
      awaiting_file_selection: true,
      quarantine_reason: null,
    },
    {
      id: 3,
      generation: 1,
      name: "Suspect.Bundle.2026",
      info_hash_v1: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
      info_hash_v2: null,
      save_path: "/downloads/staging",
      ui_state: "completed",
      is_private: false,
      paused: false,
      metadata_known: true,
      is_finished: true,
      is_seeding: false,
      progress_ppm: 1_000_000,
      num_pieces: 256,
      num_have: 256,
      num_flushed: 256,
      total_size: 524_288_000,
      left_bytes: 0,
      uploaded_delta: 20_000_000,
      downloaded_delta: 524_288_000,
      connected_peers: 2,
      known_peers: 10,
      banned_peers: 0,
      encrypted_peers: 2,
      awaiting_file_selection: false,
      quarantine_reason:
        "trailer.mp4: File header is a Windows program (MZ) disguised as .mp4",
    },
    {
      id: 4,
      generation: 1,
      name: "Ubuntu-26.04-Desktop-amd64.iso",
      info_hash_v1: "11223344556677889900aabbccddeeff00112233",
      info_hash_v2: "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
      save_path: "/downloads/ISO",
      ui_state: "seeding",
      is_private: true,
      paused: false,
      metadata_known: true,
      is_finished: true,
      is_seeding: true,
      progress_ppm: 1_000_000,
      num_pieces: 1024,
      num_have: 1024,
      num_flushed: 1024,
      total_size: 3_650_722_201,
      left_bytes: 0,
      uploaded_delta: 1_840_000_000,
      downloaded_delta: 3_650_722_201,
      connected_peers: 6,
      known_peers: 22,
      banned_peers: 0,
      encrypted_peers: 6,
      awaiting_file_selection: false,
      quarantine_reason: null,
      download_rate_bps: 0,
      upload_rate_bps: 1_850_000,
    },
    {
      id: 5,
      generation: 1,
      name: "OpenStudio.Suite.v4.2.Setup",
      info_hash_v1: "aaabbbcccdddeeefff0001112223334445556667",
      info_hash_v2: null,
      save_path: "/downloads/Software",
      ui_state: "completed",
      is_private: false,
      paused: true,
      metadata_known: true,
      is_finished: true,
      is_seeding: false,
      progress_ppm: 1_000_000,
      num_pieces: 400,
      num_have: 400,
      num_flushed: 400,
      total_size: 912_261_120,
      left_bytes: 0,
      uploaded_delta: 45_000_000,
      downloaded_delta: 912_261_120,
      connected_peers: 0,
      known_peers: 11,
      banned_peers: 0,
      encrypted_peers: 0,
      awaiting_file_selection: false,
      quarantine_reason: null,
    },
  ];
}

function makeStressTorrents() {
  return [
    ...makeInitialTorrents(),
    {
      id: 6,
      generation: 1,
      name: "Ultra.Long.Unbroken.Release.Name.2026.2160p.UHD.BluRay.REMUX.HEVC.DTS-HD.MA.TrueHD.7.1.Atmos-DISKRETE_STRESS_TEST_FILENAME_WITHOUT_SPACES_0123456789",
      info_hash_v1: "6666777788889999aaaabbbbccccddddeeeeffff",
      info_hash_v2: null,
      save_path: "/media/movies/4k-remux-archive-long-directory-path",
      ui_state: "downloading",
      is_private: true,
      paused: false,
      metadata_known: true,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 763_415,
      num_pieces: 19550,
      num_have: 14924,
      num_flushed: 14900,
      total_size: 82_000_000_000,
      left_bytes: 19_400_000_000,
      uploaded_delta: 9_120_000_000,
      downloaded_delta: 62_600_000_000,
      connected_peers: 84,
      known_peers: 312,
      banned_peers: 3,
      encrypted_peers: 84,
      awaiting_file_selection: false,
      quarantine_reason: null,
      download_rate_bps: 149_736_652,
      upload_rate_bps: 24_500_000,
      eta_secs: 130,
    },
    {
      id: 7,
      generation: 1,
      name: "Checking.Hash.Archive.2026",
      info_hash_v1: "777788889999aaaabbbbccccddddeeeeffff0000",
      info_hash_v2: null,
      save_path: "/downloads/Archives",
      ui_state: "checking",
      is_private: false,
      paused: false,
      metadata_known: true,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 485_000,
      num_pieces: 500,
      num_have: 242,
      num_flushed: 242,
      total_size: 4_000_000_000,
      left_bytes: 2_060_000_000,
      uploaded_delta: 0,
      downloaded_delta: 1_940_000_000,
      connected_peers: 0,
      known_peers: 14,
      banned_peers: 0,
      encrypted_peers: 0,
      awaiting_file_selection: false,
      quarantine_reason: null,
    },
    {
      id: 8,
      generation: 1,
      name: "Stalled.Metadata.Magnet.2026",
      info_hash_v1: "88889999aaaabbbbccccddddeeeeffff00001111",
      info_hash_v2: null,
      save_path: "/downloads",
      ui_state: "fetching_metadata",
      is_private: false,
      paused: false,
      metadata_known: false,
      is_finished: false,
      is_seeding: false,
      progress_ppm: 0,
      num_pieces: 0,
      num_have: 0,
      num_flushed: 0,
      total_size: 0,
      left_bytes: 0,
      uploaded_delta: 0,
      downloaded_delta: 0,
      connected_peers: 0,
      known_peers: 0,
      banned_peers: 0,
      encrypted_peers: 0,
      awaiting_file_selection: false,
      quarantine_reason: null,
    },
  ];
}

function makeScaleTorrents(count = 1000) {
  const base = makeInitialTorrents();
  const items = [...base];
  for (let i = base.length + 1; i <= count; i++) {
    const seeding = i % 3 === 0;
    const paused = !seeding && i % 5 === 0;
    items.push({
      id: i,
      generation: 1,
      name: `Archive.Dataset.${String(i).padStart(4, "0")}.2026.tar.zst`,
      info_hash_v1: String(i).padStart(40, "a"),
      info_hash_v2: null,
      save_path: "/downloads/datasets",
      ui_state: seeding ? "seeding" : paused ? "paused" : "downloading",
      is_private: i % 4 === 0,
      paused,
      metadata_known: true,
      is_finished: seeding,
      is_seeding: seeding,
      progress_ppm: seeding ? 1_000_000 : ((i * 37_000) % 980_000),
      num_pieces: 100,
      num_have: seeding ? 100 : (i * 7) % 95,
      num_flushed: seeding ? 100 : (i * 7) % 95,
      total_size: 1_073_741_824 + (i % 10) * 268_435_456,
      left_bytes: seeding ? 0 : 268_435_456,
      uploaded_delta: i * 1_048_576,
      downloaded_delta: i * 2_097_152,
      connected_peers: paused ? 0 : (i % 24) + 1,
      known_peers: 40,
      banned_peers: 0,
      encrypted_peers: paused ? 0 : (i % 24) + 1,
      awaiting_file_selection: false,
      quarantine_reason: null,
      download_rate_bps: paused || seeding ? 0 : ((i % 12) + 1) * 512_000,
      upload_rate_bps: paused ? 0 : ((i % 8) + 1) * 128_000,
      eta_secs: paused || seeding ? undefined : 120 + (i % 600),
    });
  }
  return items;
}

function makeInitialFiles() {
  return {
    1: {
      id: 1,
      name: "Nature.Documentary.2026.2160p.WEB-DL",
      total_size: 4_831_838_208,
      piece_length: 4_194_304,
      num_pieces: 1200,
      sequential: true,
      metadata_known: true,
      header_pieces: [0, 1],
      files: [
        {
          file_index: 0,
          rel_path: "Nature.Documentary.2026.2160p.mp4",
          start_offset: 0,
          length: 4_831_500_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/1/stream/0",
        },
        {
          file_index: 1,
          rel_path: "Subtitles/English.srt",
          start_offset: 4_831_500_000,
          length: 338_208,
          is_pad: false,
          stream_url: "/api/v1/torrents/1/stream/1",
        },
      ],
    },
    2: {
      id: 2,
      name: "Ocean.Expedition.2026.1080p",
      total_size: 2_147_483_648,
      piece_length: 2_097_152,
      num_pieces: 800,
      sequential: false,
      metadata_known: true,
      header_pieces: [0],
      files: [
        {
          file_index: 0,
          rel_path: "Ocean.Expedition.2026.mkv",
          start_offset: 0,
          length: 2_145_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/2/stream/0",
        },
        {
          file_index: 1,
          rel_path: "CodecInstaller.exe",
          start_offset: 2_145_000_000,
          length: 2_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/2/stream/1",
        },
        {
          file_index: 2,
          rel_path: "ReadMe.chm",
          start_offset: 2_147_000_000,
          length: 483_648,
          is_pad: false,
          stream_url: "/api/v1/torrents/2/stream/2",
        },
      ],
    },
    3: {
      id: 3,
      name: "Suspect.Bundle.2026",
      total_size: 524_288_000,
      piece_length: 2_048_000,
      num_pieces: 256,
      sequential: false,
      metadata_known: true,
      header_pieces: [0],
      files: [
        {
          file_index: 0,
          rel_path: "trailer.mp4",
          start_offset: 0,
          length: 120_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/3/stream/0",
        },
        {
          file_index: 1,
          rel_path: "Setup.exe",
          start_offset: 120_000_000,
          length: 200_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/3/stream/1",
        },
        {
          file_index: 2,
          rel_path: "invoice_\u202Ecod.exe",
          start_offset: 320_000_000,
          length: 4_288_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/3/stream/2",
        },
        {
          file_index: 3,
          rel_path: "report.pdf.exe",
          start_offset: 324_288_000,
          length: 200_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/3/stream/3",
        },
      ],
    },
    4: {
      id: 4,
      name: "Ubuntu-26.04-Desktop-amd64.iso",
      total_size: 3_650_722_201,
      piece_length: 4_194_304,
      num_pieces: 1024,
      sequential: false,
      metadata_known: true,
      header_pieces: [],
      files: [
        {
          file_index: 0,
          rel_path: "ubuntu-26.04-desktop-amd64.iso",
          start_offset: 0,
          length: 3_650_722_201,
          is_pad: false,
          stream_url: "/api/v1/torrents/4/stream/0",
        },
      ],
    },
    5: {
      id: 5,
      name: "OpenStudio.Suite.v4.2.Setup",
      total_size: 912_261_120,
      piece_length: 2_097_152,
      num_pieces: 400,
      sequential: false,
      metadata_known: true,
      header_pieces: [],
      files: [
        {
          file_index: 0,
          rel_path: "Setup.exe",
          start_offset: 0,
          length: 48_000_000,
          is_pad: false,
          stream_url: "/api/v1/torrents/5/stream/0",
        },
        {
          file_index: 1,
          rel_path: "data1.bin",
          start_offset: 48_000_000,
          length: 864_261_120,
          is_pad: false,
          stream_url: "/api/v1/torrents/5/stream/1",
        },
      ],
    },
  };
}

function makeInitialState() {
  return {
    rid: 1,
    torrents: makeInitialTorrents(),
    filesByTorrent: makeInitialFiles(),
    nextTorrentId: 9,
    networkSettings: {
      compartmentMode: "vpn_interface",
      vpnInterfaceName: "wg-vpn0",
      strictKillSwitch: true,
      suppressV6IfV4Only: true,
      addressFamily: "auto",
      dnsPolicy: "bound_doh",
      dohOrDotEndpoints: "https://1.1.1.1/dns-query",
      socks5Host: "127.0.0.1",
      socks5Port: 1080,
      socks5Username: "",
      socks5ProxyHostnames: true,
      socks5UdpAssociate: true,
      socks5BindInterface: "",
      i2pSamEndpoint: "127.0.0.1:7656",
      stealthMode: true,
      encryptionPolicy: "required",
      bep27PrivateLockdown: true,
      vpnNatPmpEnabled: true,
      vpnNatPmpGateway: "",
      defaultSavePath: "/downloads",
      stagingDir: "/downloads/.staging",
      approvedSaveRoots: ["/downloads", "/media/movies", "/media/tv"],
      preStartSpaceCheck: true,
      minFreeSpaceReserveMiB: 1024,
      allowStandardRemoteDeleteFiles: false,
      autoTmmEnabled: false,
      maxDownloadKiBps: 0,
      maxUploadKiBps: 0,
      maxActiveDownloads: 5,
      maxActiveSeeds: 100,
      preferLowSeedTorrents: true,
      maxShareRatio: 2,
      maxSeedMinutes: 0,
      dormantLightSeedSecs: 300,
      lanHttpsEnabled: false,
      lanBindIp: "192.168.1.50",
      lanBindPort: 8443,
      lanMdnsHostname: "diskrete.local",
      baseUrlSubpath: "",
      trustedProxyCidrs: "",
      watchFolders: "",
      rssPollIntervalSecs: 900,
      altSpeedScheduleEnabled: false,
      externalHookProgram: "",
      externalHookArgs: [],
    },
    tokens: [
      { token_id: "tok_phone_livingroom", scope: "StandardRemote", expires_at_ms: null, is_cookie_session: false },
      { token_id: "tok_cli_monitor", scope: "ReadOnly", expires_at_ms: null, is_cookie_session: false },
    ],
    ipv6LeakRisk: true,
  };
}

function makeWsTextFrame(str) {
  const payload = Buffer.from(str, "utf8");
  const len = payload.length;
  if (len < 126) {
    const frame = Buffer.allocUnsafe(2 + len);
    frame[0] = 0x81;
    frame[1] = len;
    payload.copy(frame, 2);
    return frame;
  }
  if (len < 65536) {
    const frame = Buffer.allocUnsafe(4 + len);
    frame[0] = 0x81;
    frame[1] = 126;
    frame.writeUInt16BE(len, 2);
    payload.copy(frame, 4);
    return frame;
  }
  const frame = Buffer.allocUnsafe(10 + len);
  frame[0] = 0x81;
  frame[1] = 127;
  frame.writeBigUInt64BE(BigInt(len), 2);
  payload.copy(frame, 10);
  return frame;
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

export async function startDemoServer({
  port = Number(process.env.PORT ?? 4175),
  host = "127.0.0.1",
  distDir = DEFAULT_DIST_DIR,
} = {}) {
  const state = makeInitialState();
  const wsClients = new Set();

  function computeStats() {
    return {
      rid: state.rid,
      total_torrents: state.torrents.length,
      active_torrents: state.torrents.filter((t) => !t.paused && !t.is_finished).length,
      paused_torrents: state.torrents.filter((t) => t.paused).length,
      seeding_torrents: state.torrents.filter((t) => t.is_seeding).length,
      connected_peers: state.torrents.reduce((acc, t) => acc + t.connected_peers, 0),
      total_uploaded: state.torrents.reduce((acc, t) => acc + t.uploaded_delta, 0),
      total_downloaded: state.torrents.reduce((acc, t) => acc + t.downloaded_delta, 0),
      encrypted_peers: state.torrents.reduce((acc, t) => acc + (t.encrypted_peers ?? 0), 0),
      mse_fallback_peers: state.torrents.reduce((acc, t) => acc + (t.mse_fallback_peers ?? 0), 0),
      blocked_internal_peers: state.torrents.reduce((acc, t) => acc + (t.blocked_internal_peers ?? 0), 0),
    };
  }

  function broadcastPacket(packet) {
    const frame = makeWsTextFrame(JSON.stringify(packet));
    for (const sock of wsClients) {
      if (!sock.destroyed) {
        sock.write(frame);
      }
    }
  }

  function broadcastFullSnapshot() {
    state.rid += 1;
    broadcastPacket({
      rid: state.rid,
      full_update: true,
      removed: [],
      torrents: state.torrents,
      server_stats: computeStats(),
    });
  }

  function getStatusPayload() {
    return {
      stats: computeStats(),
      client_ip: "10.66.0.14",
      lan_https_authority: "192.168.1.50:8443",
      cert_spki_sha256: SAMPLE_FP,
      compartment_policy: state.networkSettings.compartmentMode,
      compartment_ready: state.networkSettings.compartmentMode !== "clearnet",
      restart_required: false,
      privacy_health: {
        compartment_mode: state.networkSettings.compartmentMode,
        compartment_ready: state.networkSettings.compartmentMode !== "clearnet",
        bound_interface: state.networkSettings.vpnInterfaceName,
        dns_policy: state.networkSettings.dnsPolicy,
        ipv6_leak_risk: state.ipv6LeakRisk,
        ipv6_leak_risk_unknown: false,
        encrypted_peers: 14,
        total_peers: 15,
        mse_fallback_peers: 1,
        blocked_internal_peers: 2,
        vpn_nat_pmp_enabled: state.networkSettings.vpnNatPmpEnabled,
        mapped_external_port: 51413,
      },
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const boundAddr = server.address();
      const activePort = typeof boundAddr === "object" && boundAddr ? boundAddr.port : port;
      const reqUrl = new URL(req.url || "/", `http://${host}:${activePort}`);
      const pathname = reqUrl.pathname;
      const method = req.method || "GET";

      if (pathname === "/api/v1/health" && method === "GET") {
        return sendJson(res, 200, { status: "ok", rid: state.rid });
      }

      if (pathname === "/pair" && method === "POST") {
        const body = await readJsonBody(req);
        if (body.code === "expired") {
          return sendJson(res, 401, {
            code: "pairing_invalid_or_expired",
            error: "Pairing code expired or already used.",
          });
        }
        return sendJson(res, 200, {
          token_id: `tok_pair_${Date.now()}`,
          raw_token: "demo-paired-token",
          cookie_value: "demo",
          scope: "StandardRemote",
          expires_at_ms: null,
        });
      }

      if (pathname === "/api/v1/auth/login" && method === "POST") {
        const body = await readJsonBody(req);
        const pw = String(body.password || "").trim().toLowerCase();
        if (pw === "wrong" || !pw) {
          return sendJson(res, 401, {
            code: "invalid_credentials",
            error: "Incorrect remote password.",
          });
        }
        const scope =
          pw === "standard"
            ? "StandardRemote"
            : pw === "readonly"
              ? "ReadOnly"
              : pw === "stream"
                ? "StreamOnly"
                : "Admin";
        return sendJson(res, 200, {
          token_id: `tok_login_${scope.toLowerCase()}`,
          raw_token: `demo-token-${scope.toLowerCase()}`,
          cookie_value: "demo",
          scope,
          expires_at_ms: null,
        });
      }

      if (pathname === "/api/v1/auth/pair-qr" && method === "POST") {
        const body = await readJsonBody(req);
        const scope = body.scope || "StandardRemote";
        const code = crypto.randomBytes(8).toString("hex");
        return sendJson(res, 200, {
          ticket_id: `qr_${code}`,
          code,
          scope,
          expires_at_ms: Date.now() + 120_000,
          pairing_url: `https://192.168.1.50:8443/pair?fp=${SAMPLE_FP}#${code}`,
        });
      }

      if (pathname === "/api/v1/auth/tokens" && method === "GET") {
        return sendJson(res, 200, state.tokens);
      }

      if (pathname === "/api/v1/auth/tokens" && method === "POST") {
        const body = await readJsonBody(req);
        const id = `tok_${crypto.randomBytes(4).toString("hex")}`;
        const meta = {
          token_id: id,
          scope: body.scope || "StandardRemote",
          expires_at_ms: null,
          is_cookie_session: false,
        };
        state.tokens.unshift(meta);
        return sendJson(res, 200, {
          ...meta,
          raw_token: `kov_${crypto.randomBytes(16).toString("hex")}`,
          cookie_value: "demo",
        });
      }

      const deleteTokMatch = pathname.match(/^\/api\/v1\/auth\/tokens\/([^/]+)$/);
      if (deleteTokMatch && method === "DELETE") {
        const id = decodeURIComponent(deleteTokMatch[1]);
        state.tokens = state.tokens.filter((t) => t.token_id !== id);
        return sendJson(res, 200, { revoked: id });
      }

      if (pathname === "/api/v1/status" && method === "GET") {
        return sendJson(res, 200, getStatusPayload());
      }

      if (pathname === "/api/v1/torrents" && method === "GET") {
        const filter = reqUrl.searchParams.get("filter") || "all";
        const search = (reqUrl.searchParams.get("search") || "").trim().toLowerCase();
        const sort = reqUrl.searchParams.get("sort") || "id";
        const desc = reqUrl.searchParams.get("desc") === "true";
        const offset = Number(reqUrl.searchParams.get("offset") || "0");
        const limit = Number(reqUrl.searchParams.get("limit") || "100");
        let list = [...state.torrents];
        if (filter === "active") list = list.filter((t) => !t.paused && !t.is_finished);
        else if (filter === "downloading") {
          list = list.filter((t) => t.ui_state === "downloading" || t.ui_state === "fetching_metadata");
        } else if (filter === "seeding") list = list.filter((t) => t.ui_state === "seeding");
        else if (filter === "paused") list = list.filter((t) => t.paused);
        else if (filter === "completed") list = list.filter((t) => t.is_finished);
        if (search) {
          list = list.filter(
            (t) =>
              t.name.toLowerCase().includes(search) || t.info_hash_v1.toLowerCase().includes(search),
          );
        }
        list.sort((a, b) => {
          let cmp = 0;
          if (sort === "name") cmp = a.name.localeCompare(b.name);
          else if (sort === "size") cmp = a.total_size - b.total_size;
          else if (sort === "progress") cmp = a.progress_ppm - b.progress_ppm;
          else if (sort === "left_bytes") cmp = a.left_bytes - b.left_bytes;
          else if (sort === "downloaded") cmp = a.downloaded_delta - b.downloaded_delta;
          else if (sort === "uploaded") cmp = a.uploaded_delta - b.uploaded_delta;
          else if (sort === "peers") cmp = a.connected_peers - b.connected_peers;
          else cmp = a.id - b.id;
          return desc ? -cmp : cmp;
        });
        return sendJson(res, 200, {
          rid: state.rid,
          total_torrents: state.torrents.length,
          total_matching: list.length,
          offset,
          limit,
          items: list.slice(offset, offset + limit),
        });
      }

      if (pathname === "/api/v1/torrents" && method === "POST") {
        const body = await readJsonBody(req);
        const id = state.nextTorrentId++;
        let name = `Added-Torrent-${id}`;
        if (typeof body.magnet === "string") {
          const dnMatch = body.magnet.match(/[?&]dn=([^&]+)/i);
          if (dnMatch) {
            try {
              name = decodeURIComponent(dnMatch[1].replace(/\+/g, " "));
            } catch {}
          }
        }
        const newTorrent = {
          id,
          generation: 1,
          name,
          info_hash_v1: crypto.randomBytes(20).toString("hex"),
          info_hash_v2: null,
          save_path: body.save_path || "/downloads",
          ui_state: body.paused || body.pause_on_metadata ? "paused" : "downloading",
          is_private: false,
          paused: Boolean(body.paused || body.pause_on_metadata),
          metadata_known: true,
          is_finished: false,
          is_seeding: false,
          progress_ppm: 0,
          num_pieces: 100,
          num_have: 0,
          num_flushed: 0,
          total_size: 1_073_741_824,
          left_bytes: 1_073_741_824,
          uploaded_delta: 0,
          downloaded_delta: 0,
          connected_peers: body.paused ? 0 : 4,
          known_peers: 12,
          banned_peers: 0,
          encrypted_peers: body.paused ? 0 : 4,
          awaiting_file_selection: Boolean(body.pause_on_metadata),
          quarantine_reason: null,
        };
        state.torrents.push(newTorrent);
        state.filesByTorrent[id] = {
          id,
          name,
          total_size: 1_073_741_824,
          piece_length: 1_048_576,
          num_pieces: 100,
          sequential: Boolean(body.sequential),
          metadata_known: true,
          header_pieces: [0],
          files: [
            {
              file_index: 0,
              rel_path: `${name}.mkv`,
              start_offset: 0,
              length: 1_073_741_824,
              is_pad: false,
              stream_url: `/api/v1/torrents/${id}/stream/0`,
            },
          ],
        };
        broadcastFullSnapshot();
        return sendJson(res, 200, { id, rid: state.rid });
      }

      const filesMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/files$/);
      if (filesMatch && method === "GET") {
        const id = Number(filesMatch[1]);
        return sendJson(
          res,
          200,
          state.filesByTorrent[id] || {
            id,
            name: `Torrent-${id}`,
            total_size: 0,
            piece_length: 16384,
            num_pieces: 1,
            sequential: false,
            metadata_known: true,
            header_pieces: [],
            files: [],
          },
        );
      }

      const inspectMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/inspect\/(\d+)$/);
      if (inspectMatch && method === "POST") {
        const id = Number(inspectMatch[1]);
        const idx = Number(inspectMatch[2]);
        const entry = state.filesByTorrent[id]?.files?.[idx];
        if (id === 3 && idx === 0) {
          return sendJson(res, 200, {
            rel_path: entry?.rel_path || "trailer.mp4",
            exists: true,
            bytes_on_disk: 120_000_000,
            sha256_hex: "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
            magic_kind: "Windows PE Executable (MZ)",
            magic_mismatch_warning:
              "File extension says .mp4, but the file header is a Windows program (MZ).",
          });
        }
        return sendJson(res, 200, {
          rel_path: entry?.rel_path || "file.bin",
          exists: true,
          bytes_on_disk: entry?.length || 1024,
          sha256_hex: "4f2b8c9d0a1e2f3a4b5c6d7e8f901234567890abcdef1234567890abcdef4567",
          magic_kind: "ISO Base Media / MP4",
          magic_mismatch_warning: null,
        });
      }

      const scanMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/scan\/(\d+)$/);
      if (scanMatch && method === "POST") {
        const id = Number(scanMatch[1]);
        const idx = Number(scanMatch[2]);
        const entry = state.filesByTorrent[id]?.files?.[idx];
        if (id === 3 && idx === 1) {
          return sendJson(res, 200, {
            rel_path: entry?.rel_path || "Setup.exe",
            engine: "Windows Defender",
            bucket: "pua_or_crack",
            threat_name: "HackTool:Win32/Keygen",
            summary:
              "Flagged as a crack or hack tool (common in repacks). Left untouched; verify source before running.",
          });
        }
        if (id === 3 && idx >= 2) {
          return sendJson(res, 200, {
            rel_path: entry?.rel_path || "invoice.exe",
            engine: "Windows Defender",
            bucket: "malware",
            threat_name: "Trojan:Win32/AgentTesla",
            summary: "Malware detected (Trojan:Win32/AgentTesla). Do not open; delete this file.",
          });
        }
        return sendJson(res, 200, {
          rel_path: entry?.rel_path || "file.mp4",
          engine: "Windows Defender",
          bucket: "clean",
          threat_name: null,
          summary: "Windows Defender found no threats in this file.",
        });
      }

      const pauseMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/pause$/);
      if (pauseMatch && method === "POST") {
        const id = Number(pauseMatch[1]);
        const t = state.torrents.find((x) => x.id === id);
        if (t) {
          t.paused = true;
          t.ui_state = "paused";
          t.connected_peers = 0;
          broadcastFullSnapshot();
        }
        return sendJson(res, 200, { id, paused: true, rid: state.rid });
      }

      const resumeMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/resume$/);
      if (resumeMatch && method === "POST") {
        const id = Number(resumeMatch[1]);
        const t = state.torrents.find((x) => x.id === id);
        if (t) {
          t.paused = false;
          t.ui_state = t.is_finished ? "seeding" : "downloading";
          t.connected_peers = 8;
          broadcastFullSnapshot();
        }
        return sendJson(res, 200, { id, paused: false, rid: state.rid });
      }

      const recheckMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/recheck$/);
      if (recheckMatch && method === "POST") {
        const id = Number(recheckMatch[1]);
        state.rid += 1;
        return sendJson(res, 200, { id, rechecking: true, rid: state.rid });
      }

      const optsMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/options$/);
      if (optsMatch && method === "POST") {
        const id = Number(optsMatch[1]);
        const body = await readJsonBody(req);
        if (state.filesByTorrent[id] && typeof body.sequential === "boolean") {
          state.filesByTorrent[id].sequential = body.sequential;
        }
        state.rid += 1;
        return sendJson(res, 200, { id, rid: state.rid });
      }

      const selectFilesMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/files\/select$/);
      if (selectFilesMatch && method === "POST") {
        const id = Number(selectFilesMatch[1]);
        const body = await readJsonBody(req);
        const t = state.torrents.find((x) => x.id === id);
        if (t) {
          t.awaiting_file_selection = false;
          if (body.resume) {
            t.paused = false;
            t.ui_state = "downloading";
            t.connected_peers = 5;
          }
          broadcastFullSnapshot();
        }
        return sendJson(res, 200, { id, selected: true, rid: state.rid });
      }

      const releaseQMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/quarantine\/release$/);
      if (releaseQMatch && method === "POST") {
        const id = Number(releaseQMatch[1]);
        const t = state.torrents.find((x) => x.id === id);
        if (t) {
          t.quarantine_reason = null;
          t.save_path = "/downloads";
          broadcastFullSnapshot();
        }
        return sendJson(res, 200, { id, released: true, rid: state.rid });
      }

      const torrentIdMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)$/);
      if (torrentIdMatch && method === "DELETE") {
        const id = Number(torrentIdMatch[1]);
        state.torrents = state.torrents.filter((x) => x.id !== id);
        state.rid += 1;
        broadcastPacket({
          rid: state.rid,
          full_update: false,
          removed: [id],
          server_stats: computeStats(),
        });
        return sendJson(res, 200, { id, removed: true, rid: state.rid });
      }
      if (torrentIdMatch && method === "GET") {
        const id = Number(torrentIdMatch[1]);
        const t = state.torrents.find((x) => x.id === id);
        if (!t) return sendJson(res, 404, { code: "not_found", error: "Torrent not found" });
        return sendJson(res, 200, t);
      }

      const streamMatch = pathname.match(/^\/api\/v1\/torrents\/(\d+)\/stream\/(\d+)$/);
      if (streamMatch && method === "GET") {
        res.writeHead(200, {
          "Content-Type": "video/mp4",
          "Accept-Ranges": "bytes",
          "Content-Length": "0",
        });
        return res.end();
      }

      if (pathname === "/api/v1/admin/network" && method === "GET") {
        const ns = state.networkSettings;
        return sendJson(res, 200, {
          network: {
            staging_dir: ns.stagingDir,
            vpn_nat_pmp_enabled: ns.vpnNatPmpEnabled,
            vpn_nat_pmp_gateway: ns.vpnNatPmpGateway,
          },
          default_save_path: ns.defaultSavePath,
          approved_save_roots: ns.approvedSaveRoots,
          live_compartment: ns.compartmentMode,
          live_compartment_ready: ns.compartmentMode !== "clearnet",
          live_policy_details: {
            mode: ns.compartmentMode,
            vpn_interface_name: ns.vpnInterfaceName,
            strict_kill_switch: ns.strictKillSwitch,
            suppress_v6_if_v4_only: ns.suppressV6IfV4Only,
            address_family: ns.addressFamily,
            dns_policy: ns.dnsPolicy,
            doh_or_dot_endpoints: ns.dohOrDotEndpoints,
            socks5_host: ns.socks5Host,
            socks5_port: ns.socks5Port,
            socks5_proxy_hostnames: ns.socks5ProxyHostnames,
            socks5_udp_associate: ns.socks5UdpAssociate,
            socks5_bind_interface: ns.socks5BindInterface,
            i2p_sam_endpoint: ns.i2pSamEndpoint,
          },
          detected_interfaces: [
            {
              name: "wg-vpn0",
              ipv4_addrs: ["10.66.0.14"],
              ipv6_addrs: [],
              has_dns: true,
              likely_vpn: true,
            },
            {
              name: "Ethernet",
              ipv4_addrs: ["192.168.1.50"],
              ipv6_addrs: ["fe80::1"],
              has_dns: true,
              likely_vpn: false,
            },
          ],
          local_scanner: { available: true, engine_name: "Windows Defender" },
          restart_required: false,
        });
      }

      if (pathname === "/api/v1/admin/network" && method === "PUT") {
        const patch = await readJsonBody(req);
        Object.assign(state.networkSettings, patch);
        return sendJson(res, 200, {
          updated: "ok",
          applied: true,
          restart_required:
            "compartmentMode" in patch || "vpnInterfaceName" in patch || "dnsPolicy" in patch,
          live_compartment: state.networkSettings.compartmentMode,
          live_compartment_ready: state.networkSettings.compartmentMode !== "clearnet",
        });
      }

      if (pathname === "/api/v1/admin/hooks" && method === "PUT") {
        const patch = await readJsonBody(req);
        Object.assign(state.networkSettings, patch);
        return sendJson(res, 200, { updated: "ok" });
      }

      if (pathname === "/api/v1/admin/secrets" && method === "GET") {
        return sendJson(res, 200, {
          vault: "sealed (OS credential store)",
          entries: ["remote_password_hash", "lan_tls_key"],
        });
      }

      if (pathname === "/api/v1/admin/shutdown" && method === "POST") {
        return sendJson(res, 200, { shutting_down: true });
      }

      if (pathname === "/api/v1/demo/empty" && method === "POST") {
        const removed = state.torrents.map((t) => t.id);
        state.torrents = [];
        state.rid += 1;
        broadcastPacket({ rid: state.rid, full_update: false, removed, server_stats: computeStats() });
        return sendJson(res, 200, { ok: true, fixture: "empty", count: 0 });
      }

      if (pathname === "/api/v1/demo/reset" && method === "POST") {
        state.torrents = makeInitialTorrents();
        state.filesByTorrent = makeInitialFiles();
        broadcastFullSnapshot();
        return sendJson(res, 200, { ok: true, fixture: "reset", count: state.torrents.length });
      }

      if (pathname === "/api/v1/demo/stress" && method === "POST") {
        state.torrents = makeStressTorrents();
        state.filesByTorrent = makeInitialFiles();
        broadcastFullSnapshot();
        return sendJson(res, 200, { ok: true, fixture: "stress", count: state.torrents.length });
      }

      if (pathname === "/api/v1/demo/scale" && method === "POST") {
        state.torrents = makeScaleTorrents(1000);
        state.filesByTorrent = makeInitialFiles();
        broadcastFullSnapshot();
        return sendJson(res, 200, { ok: true, fixture: "scale", count: state.torrents.length });
      }

      // Serve static files from dist/
      const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      let fullPath = path.resolve(distDir, relPath);
      if (
        !fullPath.startsWith(path.resolve(distDir)) ||
        !fs.existsSync(fullPath) ||
        fs.statSync(fullPath).isDirectory()
      ) {
        fullPath = path.join(distDir, "index.html");
      }
      const ext = path.extname(fullPath).toLowerCase();
      const content = fs.readFileSync(fullPath);
      res.writeHead(200, {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      res.end(content);
    } catch (err) {
      sendJson(res, 500, {
        code: "internal_error",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (!key) {
      socket.destroy();
      return;
    }
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n"),
    );
    wsClients.add(socket);
    socket.on("close", () => wsClients.delete(socket));
    socket.on("error", () => wsClients.delete(socket));

    const initPkt = {
      rid: state.rid,
      full_update: true,
      removed: [],
      torrents: state.torrents,
      server_stats: computeStats(),
    };
    socket.write(makeWsTextFrame(JSON.stringify(initPkt)));
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const url = `http://${host}:${actualPort}`;

  return {
    server,
    port: actualPort,
    host,
    url,
    close: async () => {
      for (const sock of wsClients) {
        try {
          sock.destroy();
        } catch {}
      }
      wsClients.clear();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

const isCliEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isCliEntry) {
  const { url } = await startDemoServer();
  console.log(`Diskrete demo preview server listening on ${url}`);
}
