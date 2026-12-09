import { describe, expect, it } from "vitest";
import { analyzeTorrentSafety, inspectFilenameSafety } from "../security/filenameSafety";

function analyze(torrentName: string, relPaths: string[]) {
  const flagged = relPaths.map((p) => inspectFilenameSafety(p)).filter((r) => r.isFlagged);
  return analyzeTorrentSafety(torrentName, flagged, relPaths);
}

describe("Security audit: context-aware safety classifier cannot be talked into 'software'", () => {
  it("keeps scripts, shortcuts and spoofed names high-risk in every profile", () => {
    const softwareShaped = ["Setup.exe", "data1.bin", "data2.bin", "data3.bin"];
    for (const trojan of [
      "Install.lnk",
      "run.ps1",
      "readme.url",
      "desktop.scf",
      "crack.hta",
      "update.vbs",
      "launcher.bat",
      "screensaver.scr",
      "Manual.pdf.exe",
      "Readme‮fdp.exe",
    ]) {
      const summary = analyze("Great Game [Repack] v1.0 Setup", [...softwareShaped, trojan]);
      expect(summary.profile).toBe("software");
      expect(
        summary.highRiskFiles.some((f) => f.raw === trojan),
        `${trojan} must stay high-risk inside a software torrent`,
      ).toBe(true);
    }
  });

  it("does not let repack/setup/version keywords in the torrent name hide an exe next to a movie", () => {
    for (const name of [
      "Movie.2026.1080p.REPACK.x264",
      "Movie 2026 v1.0 Setup Installer Portable",
      "Windows.On.The.World.2026.1080p",
      "Linux.Documentary.2026.Patch",
    ]) {
      const summary = analyze(name, ["Movie.2026.1080p.mkv", "Movie.2026.1080p.exe"]);
      expect(summary.profile, name).toBe("media");
      expect(summary.highRiskFiles, name).toHaveLength(1);
      expect(summary.routineSoftwareFiles, name).toHaveLength(0);
    }
  });

  it("classifies by payload bytes so cheap extra executables or pad files cannot outvote the movie", () => {
    const GIB = 1024 ** 3;
    const MIB = 1024 ** 2;
    const cases: Array<[string, Array<[string, number]>]> = [
      // Before the byte-weighted guard these were "software"/"mixed" with 0 high-risk files.
      ["Movie.2026.1080p", [["Movie.2026.1080p.mkv", 2 * GIB], ["Play.exe", 5 * MIB], ["codec.dll", MIB]]],
      ["Movie.2026.1080p", [["Movie.2026.1080p.mkv", 2 * GIB], ["Play.exe", 5 * MIB], ["pad1.bin", 1], ["pad2.bin", 1]]],
      ["Movie.2026.1080p.REPACK", [["Movie.2026.1080p.mkv", 2 * GIB], ["Play.exe", 5 * MIB], ["codec.dll", MIB]]],
      ["Album 2026 FLAC", [["01.flac", 40 * MIB], ["02.flac", 40 * MIB], ["cover.jpg", MIB], ["Player.exe", MIB], ["a.dll", MIB], ["b.dll", MIB]]],
    ];
    for (const [name, files] of cases) {
      const paths = files.map(([p]) => p);
      const sizes = files.map(([, s]) => s);
      const flagged = paths.map((p) => inspectFilenameSafety(p)).filter((r) => r.isFlagged);
      const summary = analyzeTorrentSafety(name, flagged, paths, sizes);
      expect(summary.profile, JSON.stringify(paths)).toBe("media");
      expect(summary.routineSoftwareFiles, JSON.stringify(paths)).toHaveLength(0);
      expect(summary.highRiskFiles.length, JSON.stringify(paths)).toBe(flagged.length);
    }
  });

  it("stays calm for real software payloads that ship a few trailer/cutscene clips (no cry-wolf)", () => {
    const GIB = 1024 ** 3;
    const MIB = 1024 ** 2;
    const files: Array<[string, number]> = [
      ["Setup.exe", 60 * MIB],
      ["data-1.bin", 20 * GIB],
      ["data-2.bin", 20 * GIB],
      ["data-3.bin", 20 * GIB],
      ["extras/intro.mp4", 300 * MIB],
      ["readme.nfo", 4096],
    ];
    const paths = files.map(([p]) => p);
    const flagged = paths.map((p) => inspectFilenameSafety(p)).filter((r) => r.isFlagged);
    const summary = analyzeTorrentSafety(
      "Great Game [Repack]",
      flagged,
      paths,
      files.map(([, s]) => s),
    );
    expect(summary.profile).toBe("software");
    expect(summary.highRiskFiles).toHaveLength(0);
    expect(summary.routineSoftwareFiles).toHaveLength(1);
  });
});
