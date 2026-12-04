// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1, round 4: the truth harness. Three blind sets found upgrade_impact
 * answers asserting things the upstream data contradicts: an absence from a search that could not
 * establish it ("ships no changelog file", "no migration or upgrade guide", "has no 9.x release"),
 * a version that was never published ("no release notes were found for 5.0.0" of uuid), an inference
 * put in upstream's mouth. Each round's point fixes added new heuristics that stated new untrue things.
 *
 * This test runs the whole of upgrade_impact offline over worlds built from real upstream files (the
 * changelogs, READMEs, guides and release notes the blind sets saved) and the real registry version
 * lists (test-fixtures/a1201-truth/<id>/), and checks every answer against its world:
 *  - every absence the answer states ("no changelog file found", "none found", "none is tagged") is
 *    really absent from the place it names, judged by rules written here, independent of the code;
 *  - every version it names (sections, versions_between, notes, from_version) is a published one, or
 *    on a published major line; its "N major versions" counts the lines with a published release;
 *  - every guide it offers exists in the world; no retired wording (an absence or inference phrase
 *    the round-4 contract bans) appears anywhere in it.
 * An answer that asserts what its world contradicts fails. Nothing leaves the machine: fetch is
 * stubbed, and any URL the world does not serve fails the test.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { gzipSync, deflateRawSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { analyzeUpgradeImpact, type InstalledDep } from "../tools/upgrade-impact.js";
import { createUpgradeNet, versionOrder, type RegistryIndex, type UpgradeCache, type UpgradeEcosystem } from "../live/upgrade-sources.js";
import { resetGithubMemory, resetGithubShared } from "../live/github-client.js";
import { resetReleasePages } from "../live/github-releases.js";
import { normalizePypiName } from "../live/upgrade-pypi.js";

const DIR = path.join(process.cwd(), "test-fixtures", "a1201-truth");
const SHA = "f".repeat(40);

interface World {
  id: string;
  ecosystem: UpgradeEcosystem;
  package: string;
  from: string | null;
  to: string;
  oldModule?: string;
  archiveTooLarge?: boolean;
  archive?: Record<string, string>;
  repo: { owner: string; repo: string; files: Record<string, string>; releases: Array<{ tag: string; date: string; body?: string; bodyText?: string }> } | null;
  /** The world's answer is a refusal, and it must say this. */
  expectError?: string;
  installed?: Array<{ name: string; version: string; isDirect: boolean; dirs: string[] }>;
  project: Record<string, string>;
  /**
   * Facts of this world the answer must bear out (sixth blind set, H6): a JSON path into the answer
   * (dot-separated; `sections[version=7.0.0]` picks one) and what it must hold.
   */
  expect?: Array<{ path: string; contains?: string; notContains?: string; atLeast?: number; equals?: unknown; absent?: boolean }>;
}

/** The value at a dot path; `name[key=value]` picks the array element whose key is value; `length` of an array. */
function pick(o: unknown, p: string): unknown {
  let cur: unknown = o;
  for (const part of p.split(/\.(?![^[]*\])/)) {
    if (cur === undefined || cur === null) return undefined;
    const m = /^(\w+)\[(\w+)=(.+)\]$/.exec(part);
    if (m) cur = ((cur as Record<string, unknown[]>)[m[1]] ?? []).find((x) => String((x as Record<string, unknown>)[m[2]]) === m[3]);
    else cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

interface Registry {
  ecosystem: UpgradeEcosystem;
  name: string;
  repository: string | null;
  versions: Array<[string, string | null, boolean?]>;
}

const read = (id: string, file: string) => fs.readFileSync(path.join(DIR, id, file), "utf8");
const worlds: World[] = fs
  .readdirSync(DIR)
  .filter((d) => fs.existsSync(path.join(DIR, d, "world.json")))
  .map((d) => JSON.parse(read(d, "world.json")) as World);
const registries = (id: string): Registry[] =>
  fs.readdirSync(path.join(DIR, id)).filter((f) => f.startsWith("registry-")).map((f) => JSON.parse(read(id, f)) as Registry);

// ---------------------------------------------------------------- archives

function tarEntry(name: string, body: string): Buffer {
  const data = Buffer.from(body, "utf8");
  const h = Buffer.alloc(512);
  h.write(name, 0, "utf8");
  h.write(data.length.toString(8).padStart(11, "0") + "\0", 124, "ascii");
  h.write("0", 156, "ascii");
  h.write("ustar\0", 257, "ascii");
  h.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, "ascii");
  const padded = Buffer.alloc(Math.ceil(data.length / 512) * 512);
  data.copy(padded);
  return Buffer.concat([h, padded]);
}
const tgz = (files: Record<string, string>) => gzipSync(Buffer.concat([...Object.entries(files).map(([n, b]) => tarEntry(n, b)), Buffer.alloc(1024)]));
function zip(files: Record<string, string>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, body] of Object.entries(files)) {
    const raw = Buffer.from(body, "utf8");
    const data = deflateRawSync(raw);
    const n = Buffer.from(name, "utf8");
    const l = Buffer.alloc(30);
    l.writeUInt32LE(0x04034b50, 0); l.writeUInt16LE(20, 4); l.writeUInt16LE(8, 8); l.writeUInt32LE(data.length, 18); l.writeUInt32LE(raw.length, 22); l.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(8, 10); c.writeUInt32LE(data.length, 20); c.writeUInt32LE(raw.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(offset, 42);
    locals.push(l, n, data);
    centrals.push(c, n);
    offset += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(Object.keys(files).length, 8); e.writeUInt16LE(Object.keys(files).length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, e]);
}

// ---------------------------------------------------------------- the world as a network

const tarballOf = (w: World, name: string, v: string) =>
  w.ecosystem === "npm" ? `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${v}.tgz` : w.ecosystem === "PyPI" ? `https://files.pythonhosted.org/packages/source/${name[0]}/${name}/${name}-${v}.tar.gz` : undefined;

function archiveFiles(w: World): Record<string, string> {
  return Object.fromEntries(Object.entries(w.archive ?? {}).map(([p, f]) => [p, read(w.id, f)]));
}
function repoFiles(w: World): Record<string, string> {
  return Object.fromEntries(Object.entries(w.repo?.files ?? {}).map(([p, f]) => [p, read(w.id, f)]));
}

function router(w: World): (url: string) => Response {
  const regs = registries(w.id);
  const repoName = w.repo ? `${w.repo.owner}/${w.repo.repo}` : null;
  const releases = (w.repo?.releases ?? []).map((r) => ({ tag_name: r.tag, name: r.tag, body: r.bodyText ?? read(w.id, r.body!), draft: false, published_at: `${r.date}T00:00:00Z`, created_at: `${r.date}T00:00:00Z` }));
  const archive = archiveFiles(w);
  const repo = repoFiles(w);
  const MANIFESTS = ["package.json", "pyproject.toml", "setup.py", "Cargo.toml", "go.mod"];
  return (url: string): Response => {
    if (url === "https://api.osv.dev/v1/query") return Response.json({ vulns: [] });
    // Registry per-version documents (npm): the release's commit, so the repository is read there.
    let m = /^https:\/\/registry\.npmjs\.org\/([^/]+(?:%2F[^/]+)?)\/([^/]+)$/.exec(url);
    if (m && !url.endsWith(".tgz")) return Response.json({ name: decodeURIComponent(m[1]), version: decodeURIComponent(m[2]), gitHead: SHA, ...(repoName ? { repository: { url: `git+https://github.com/${repoName}.git` } } : {}) });
    // The target's archive.
    const prefix = w.ecosystem === "npm" ? "package/" : `${w.package.split("/").pop()}-${w.to}/`;
    if (url === tarballOf(w, w.package, w.to) || url === `https://static.crates.io/crates/${w.package}/${w.package}-${w.to}.crate`) {
      if (w.archiveTooLarge) return new Response("too large", { status: 404 });
      return new Response(new Uint8Array(tgz(Object.fromEntries(Object.entries({ ...archive, [w.ecosystem === "npm" ? "package.json" : "README.txt"]: "{}" }).map(([p, t]) => [p.startsWith(prefix) ? p : `${prefix}${p}`, t])))));
    }
    // Go module proxy.
    m = /^https:\/\/proxy\.golang\.org\/(.+?)\/@(v\/list|latest|v\/(.+)\.(info|mod|zip))$/.exec(url);
    if (m) {
      const reg = regs.find((r) => r.name.toLowerCase() === m![1]);
      if (!reg) return new Response("not found", { status: 404 });
      if (m[2] === "v/list") return new Response(reg.versions.map((v) => v[0]).join("\n"));
      const v = m[3] ?? reg.versions[reg.versions.length - 1][0];
      if (m[2] === "latest" || m[4] === "info") return Response.json({ Version: v, Time: "2024-01-01T00:00:00Z", Origin: { VCS: "git", URL: `https://github.com/${repoName}` } });
      if (m[4] === "mod") return new Response(`module ${reg.name}\n`);
      return new Response(new Uint8Array(zip(Object.fromEntries(Object.entries({ ...archive, "x.go": "package x" }).map(([p, t]) => [`${reg.name}@${v}/${p}`, t])))));
    }
    // GitHub.
    if (repoName) {
      const api = `https://api.github.com/repos/${repoName}/`;
      if (url.startsWith(`${api}releases?`)) return Response.json(/[?&]page=1(?:&|$)/.test(url) ? releases : []);
      if (url.startsWith(`${api}releases/tags/`)) {
        const r = releases.find((x) => x.tag_name === decodeURIComponent(url.slice(`${api}releases/tags/`.length)));
        return r ? Response.json(r) : Response.json({ message: "Not Found" }, { status: 404 });
      }
      if (url.startsWith(`${api}git/trees/`)) return Response.json({ tree: [...Object.keys(repo), ...MANIFESTS].map((p) => ({ path: p, type: "blob" })), truncated: false });
      const raw = `https://raw.githubusercontent.com/${repoName}/`;
      if (url.startsWith(raw)) {
        const rest = url.slice(raw.length).split("/").map(decodeURIComponent);
        const p = rest.slice(1).join("/");
        if (repo[p] !== undefined) return new Response(repo[p]);
        if (MANIFESTS.includes(p)) return new Response("x");
        return new Response("Not Found", { status: 404 });
      }
    }
    if (/^https:\/\/(?:api\.github\.com|raw\.githubusercontent\.com)\//.test(url)) return new Response("Not Found", { status: 404 });
    // Another package's registry document (a same-repository dependency looked up): not in this world.
    if (/^https:\/\/(?:registry\.npmjs\.org|crates\.io\/api|pypi\.org\/pypi|index\.crates\.io|proxy\.golang\.org|static\.crates\.io|files\.pythonhosted\.org)\//.test(url)) return new Response("not found", { status: 404 });
    throw new Error(`the world ${w.id} does not serve ${url}`);
  };
}

class MemCache implements UpgradeCache {
  store = new Map<string, unknown>();
  get<T>(key: string): T | null {
    return (this.store.get(key) as T) ?? null;
  }
  set(key: string, data: unknown): void {
    this.store.set(key, JSON.parse(JSON.stringify(data)));
  }
}

/** The registry indexes, seeded where getRegistryIndex keeps them: no registry document is fetched. */
function seeded(w: World): MemCache {
  const cache = new MemCache();
  for (const r of registries(w.id)) {
    const keyName = r.ecosystem === "crates.io" ? r.name.replace(/-/g, "_") : r.ecosystem === "PyPI" ? normalizePypiName(r.name) : r.name;
    const index: RegistryIndex = {
      name: r.name,
      ecosystem: r.ecosystem,
      versions: r.versions.map(([version, published, yanked]) => ({ version, published, ...(yanked ? { yanked: true } : {}), ...(tarballOf(w, r.name, version) ? { tarball: tarballOf(w, r.name, version) } : {}) })),
      repository: w.repo ? `https://github.com/${w.repo.owner}/${w.repo.repo}` : r.repository,
      heldSpecs: {},
    };
    cache.store.set(`upgrade-impact:index:v4:${r.ecosystem}:${keyName}`, index);
  }
  return cache;
}

// ---------------------------------------------------------------- truth, judged here

const CHANGELOG_FILE = /(?:^|\/)(?:changelog|changes|history|news|release[-_ ]?notes)[^/]*$|(?:^|\/)(?:changelogs?|releases?|release[-_]?notes|releasenotes)\/[^/]*\d+\.\d+[^/]*$/i;
const GUIDE_FILE = /migrat|upgrad|whats[-_]?new/i;
const UPGRADE_HEADING = /^#{1,6}\s*(?:upgrad|migrat)|^(?:upgrad|migrat)[^\n]*\n[=\-~^"']{3,}/im;

function lineOf(v: string): string {
  const m = /^v?(\d+)\.(\d+)/.exec(v);
  return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : v;
}

function truth(w: World) {
  const reg = registries(w.id).find((r) => r.name === w.package)!;
  const order = versionOrder(w.ecosystem);
  const old = w.oldModule ? registries(w.id).find((r) => r.name === w.oldModule) : undefined;
  const all = [...reg.versions.map((v) => v[0]), ...(old?.versions.map((v) => v[0]) ?? [])];
  const archive = archiveFiles(w);
  const repo = repoFiles(w);
  return {
    versions: new Set(all),
    lines: new Set(all.map(lineOf)),
    order,
    rangeLines: (from: string, to: string) =>
      new Set(all.filter((v) => (order(v, from) ?? 0) > 0 && (order(v, to) ?? 1) <= 0).map(lineOf).filter((l) => l !== lineOf(from))),
    archiveChangelog: Object.keys(archive).some((p) => CHANGELOG_FILE.test(p)),
    // The places the answer says it looked in: the root, documentation and release-notes folders, and the package's own directory.
    repoChangelog: Object.keys(repo).some((p) => CHANGELOG_FILE.test(p) && (!p.includes("/") || /^(?:docs?|documentation)\//i.test(p) || CHANGELOG_FILE.test(p.split("/").slice(-2).join("/")) || p.split("/").slice(-2, -1)[0] === w.package)),
    repoGuide: Object.entries(repo).some(([p, t]) => GUIDE_FILE.test(p) || (/readme/i.test(p) && UPGRADE_HEADING.test(t))),
    tagged: (from: string, to: string) => (w.repo?.releases ?? []).some((r) => (order(r.tag, from) ?? 0) > 0 && (order(r.tag, to) ?? 1) <= 0),
    paths: new Set([...Object.keys(archive).map((p) => p.replace(/^package\//, "")), ...Object.keys(repo)]),
  };
}

/** Wording the round-4 contract retires: an absence or an inference stated as fact. */
const BANNED = [
  /ships no/i,
  /there is no/i,
  /has no GitHub release/i,
  /no release notes were found/i,
  /has no changelog file/i,
  /no migration or upgrade guide/i,
  /likely (?:moved|removed|what)/i,
  /written under its name/i,
  /for the list of differences, so/i,
  /not the full list/i,
];

/** Upstream's own words in the answer (entries, guide sections, quoted lines): data, not this tool's statements. */
const UPSTREAM_KEYS = new Set(["text", "heading", "headings", "details", "under", "matched", "matched_symbols", "sections", "entries", "quote", "deprecated"]);

/** This tool's own sentences: every string outside the upstream-text fields. */
function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) strings(v, out);
  else if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) if (!UPSTREAM_KEYS.has(k)) strings(v, out);
  return out;
}

// ---------------------------------------------------------------- the runs

const roots: string[] = [];
afterAll(() => roots.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));
afterEach(() => {
  vi.unstubAllGlobals();
  resetGithubMemory();
  resetGithubShared();
  resetReleasePages();
});

beforeAll(() => {
  expect(worlds.length).toBeGreaterThanOrEqual(12);
});

describe("every statement an answer makes holds in its world", () => {
  it.each(worlds.map((w) => [w.id, w] as const))("%s", async (_id, w) => {
    const route = router(w);
    const called: string[] = [];
    const fetchFn = async (url: string) => {
      called.push(url);
      return route(url);
    };
    vi.stubGlobal("fetch", async (input: string | URL) => fetchFn(String(input)));
    const root = fs.mkdtempSync(path.join(os.tmpdir(), `a1201-truth-${w.id}-`));
    roots.push(root);
    for (const [rel, text] of Object.entries(w.project)) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.writeFileSync(path.join(root, rel), text);
    }
    const installed: InstalledDep[] = w.installed
      ? w.installed.map((d) => ({ name: d.name, version: d.version, ecosystem: w.ecosystem, isDirect: d.isDirect, sourceDirs: d.dirs.map((x) => path.join(root, x)) }))
      : [{ name: w.oldModule ?? w.package, version: w.from!, ecosystem: w.ecosystem, isDirect: true, sourceDirs: [root] }];
    const r = (await analyzeUpgradeImpact(
      { package: w.package, ecosystem: w.ecosystem, to_version: w.to },
      { net: createUpgradeNet(seeded(w), fetchFn), projectRoot: root, installed, offline: false, github: "anonymous" },
    )) as Record<string, any>;
    if (w.expectError) {
      expect(r.error).toContain(w.expectError);
      return;
    }
    expect(r.error, `${w.id} answered an error`).toBeUndefined();
    const t = truth(w);
    const problems: string[] = [];
    const say = (what: string) => problems.push(what);

    // Retired wording, anywhere in the answer.
    for (const s of strings(r)) for (const re of BANNED) if (re.test(s)) say(`retired wording ${re}: "${s.slice(0, 160)}"`);

    // Versions.
    if (!t.versions.has(r.from_version)) say(`from_version ${r.from_version} is not published`);
    for (const v of r.versions_between ?? []) if (!t.versions.has(v.version)) say(`versions_between names ${v.version}, not published`);
    for (const s of r.changelog?.sections ?? []) if (!t.lines.has(lineOf(s.version))) say(`a changelog section for ${s.version}, on a line with no published release`);
    for (const note of [r.changelog?.prerelease_note, ...(r.changelog_sources ?? []).map((x: { result: string }) => x.result)].filter(Boolean) as string[]) {
      for (const m of note.matchAll(/the notes read have no section for (v?\d+\.\d+\.\d+)/g)) {
        const v = m[1];
        if (!t.versions.has(v) && ![...t.versions].some((x) => x.startsWith(`${v}-`))) say(`names ${v} as a release, not published`);
      }
    }
    const majors = /: (\d+) major versions?,/.exec(r.summary)?.[1];
    if (majors !== undefined) {
      const lines = t.rangeLines(r.from_version, r.to_version);
      if (Number(majors) !== lines.size) say(`summary says ${majors} major versions; the registry has releases on ${lines.size} lines in range (${[...lines].join(", ")})`);
    }

    // Absences, each against the place it names.
    for (const src of (r.changelog_sources ?? []) as Array<{ source: string; status: string; result: string }>) {
      if (src.source === "archive" && /no changelog file found/.test(src.result) && t.archiveChangelog) say(`archive: "${src.result}" but the archive holds ${[...t.paths].filter((p) => CHANGELOG_FILE.test(p)).join(", ")}`);
      if (src.source === "repository file" && /no changelog file found/.test(src.result) && t.repoChangelog) say(`repository: "${src.result}" but the repository holds a changelog file`);
      if (src.source === "repository guides" && /none found/.test(src.result) && t.repoGuide) say(`repository guides: "${src.result}" but the repository holds upgrade advice`);
      if (src.source === "GitHub releases" && /none is tagged/.test(src.result) && t.tagged(r.from_version, r.to_version)) say(`GitHub releases: "${src.result}" but a release in range is tagged`);
    }
    if (r.changelog?.found === false && /archive .*no changelog file found/.test(r.changelog.reason ?? "") && t.archiveChangelog) say(`changelog.reason "${r.changelog.reason}" but the world holds a changelog`);

    // Retriever first: a changelog-like file of the world that names range versions is delivered, sectioned or raw.
    const order = versionOrder(w.ecosystem);
    const reg = registries(w.id).find((x) => x.name === w.package)!;
    const inRange = reg.versions.map((v) => v[0]).filter((v) => (order(v, r.from_version) ?? 0) > 0 && (order(v, r.to_version) ?? 1) <= 0);
    const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const files = { ...Object.fromEntries(Object.entries(archiveFiles(w)).map(([p, x]) => [p.replace(/^package\//, ""), x])), ...repoFiles(w) };
    for (const [p, text] of Object.entries(files)) {
      const named = inRange.filter((v) => new RegExp(`(?<![\\w.])v?${esc(v.replace(/^v/, ""))}(?![\\w]|\\.\\d)`).test(text));
      if (/readme|top_level/i.test(p) || named.length < 2) continue;
      const file = String(r.changelog?.file ?? "");
      const sectioned = Boolean(file) && (r.changelog?.sections?.length ?? 0) > 0 && (file === p || file.endsWith(`/${p}`) || p.endsWith(file));
      const raw = ((r.raw_documents ?? []) as Array<{ path: string; text: string }>).some((d) => (d.path === p || p.endsWith(d.path)) && named.some((v) => d.text.includes(v.replace(/^v/, ""))));
      const guide = ((r.migration_guides ?? []) as Array<{ path: string }>).some((g) => String(g.path).split("#")[0] === p);
      if (!sectioned && !raw && !guide) say(`${p} names ${named.slice(0, 3).join(", ")} (in range) but the answer neither sections it nor returns its text`);
    }

    // Project side: a zero is an absence claim too. Every world's project imports the package (H4: ruamel, gstreamer read 0).
    if (r.your_code?.total_files === 0) say(`your_code.total_files is 0, but the world's project imports ${w.package} (${Object.keys(w.project).join(", ")})`);

    // The world's own facts.
    for (const e of w.expect ?? []) {
      const val = pick(r, e.path);
      const text = typeof val === "string" ? val : JSON.stringify(val ?? null);
      if (e.absent && val !== undefined) say(`${e.path} should be absent, is ${text.slice(0, 160)}`);
      if (e.contains !== undefined && !text.includes(e.contains)) say(`${e.path} does not contain "${e.contains}": ${text.slice(0, 240)}`);
      if (e.notContains !== undefined && text.includes(e.notContains)) say(`${e.path} contains "${e.notContains}": ${text.slice(0, 240)}`);
      if (e.atLeast !== undefined && !(Number(val) >= e.atLeast)) say(`${e.path} is ${text}, expected at least ${e.atLeast}`);
      if (e.equals !== undefined && JSON.stringify(val) !== JSON.stringify(e.equals)) say(`${e.path} is ${text}, expected ${JSON.stringify(e.equals)}`);
    }

    // Guides offered exist.
    for (const g of r.migration_guides ?? []) if (!t.paths.has(String(g.path).split("#")[0])) say(`offers guide ${g.path}, not in the world`);

    // Offline: only the world was asked.
    const own = [`https://registry.npmjs.org/${w.package}`, `https://crates.io/api/v1/crates/${w.package}`, `https://pypi.org/pypi/${normalizePypiName(w.package)}/json`];
    expect(called.filter((u) => own.includes(u)), "the package's registry document comes from the seeded cache").toEqual([]);
    if (process.env.HARNESS_DUMP) fs.writeFileSync(path.join(process.env.HARNESS_DUMP, `${w.id}.json`), JSON.stringify(r, null, 1));
    if (process.env.HARNESS_PRINT) console.log(`${w.id}: ${r.summary}\n  sources: ${JSON.stringify(r.changelog_sources?.map((s: { source: string; status: string }) => `${s.source}=${s.status}`))}\n  raw: ${JSON.stringify((r.raw_documents ?? []).map((d: { path: string; versions_mentioned: string[] }) => [d.path, d.versions_mentioned.length]))}`);
    expect(problems, `${w.id}: ${r.summary}`).toEqual([]);
  });
});

// ---------------------------------------------------------------- property: heading styles

/**
 * One changelog, written in the heading styles real projects use (and some no parser here knows):
 * whatever the style, the text of every release in the range must reach the answer, split by version
 * or raw (retriever first). Each release carries a marker line; every in-range marker must appear.
 */
describe("whatever the heading style, the range's text is delivered", () => {
  const versions: Array<[string, string]> = [["1.0.0", "2023-01-01"], ["1.5.0", "2023-06-01"], ["2.0.0-rc.0", "2023-12-01"], ["2.0.0", "2024-01-10"], ["2.1.0", "2024-03-01"]];
  const releases = ["2.1.0", "2.0.0", "2.0.0-rc.0", "1.5.0", "1.0.0"];
  const marker = (v: string) => `marker_${v.replace(/\W/g, "_")}`;
  const rc = (v: string, style: (base: string, n: string) => string) => {
    const m = /^(.*)-rc\.(\d+)$/.exec(v);
    return m ? style(m[1], m[2]) : v;
  };
  const styles: Record<string, (v: string, date: string) => string> = {
    plain: (v) => `## ${v}`,
    brackets: (v, d) => `## [${v}] - ${d}`,
    vprefix: (v) => `## v${v}`,
    dateParen: (v, d) => `## ${v} (${d})`,
    versionWord: (v) => `Version ${v}\n${"=".repeat(8 + v.length)}`,
    bracketComma: (v, d) => `[${v}, ${d}]:`,
    spacedRc: (v, d) => `## [${rc(v, (b, n) => `${b} Rc${n}`)}] ${d}`,
    compactRc: (v) => `## ${rc(v, (b, n) => `${b}rc${n}`)}`,
    bareMajor: (v) => (/^\d+\.0\.0$/.test(v) ? `## ${v.split(".")[0]}` : `## ${v}`),
    releaseWord: (v) => `### Release ${v}`,
    equalsBanner: (v) => `== ${v} ==`,
    starred: (v) => `**${v}**`,
  };
  const body = (v: string, fenced: boolean) => {
    const lines = [`- ${marker(v)}: removed \`old_${v.replace(/\W/g, "_")}()\``, "- other change"];
    return fenced ? ["```", ...lines, "```"].join("\n") : lines.join("\n");
  };

  it.each(Object.keys(styles).flatMap((s) => [[s, false], [s, true]] as const))("%s (bodies in code fences: %s)", async (style, fenced) => {
    const text = ["# Changelog", "", ...releases.flatMap((v) => [styles[style](v, versions.find((x) => x[0] === v)![1]), "", body(v, fenced), ""])].join("\n");
    const w: World = { id: "mut", ecosystem: "npm", package: "zqmut", from: "1.0.0", to: "2.1.0", archive: { "package/CHANGELOG.md": "" }, repo: null, project: { "a.js": "const m = require('zqmut');\nm.run();\n" } };
    const fetchFn = async (url: string) => {
      if (url === "https://api.osv.dev/v1/query") return Response.json({ vulns: [] });
      if (url === "https://registry.npmjs.org/zqmut/-/zqmut-2.1.0.tgz") return new Response(new Uint8Array(tgz({ "package/CHANGELOG.md": text, "package/package.json": "{}" })));
      if (/^https:\/\/(?:registry\.npmjs\.org|api\.github\.com|raw\.githubusercontent\.com)\//.test(url)) return new Response("not found", { status: 404 });
      throw new Error(`unserved ${url}`);
    };
    vi.stubGlobal("fetch", async (input: string | URL) => fetchFn(String(input)));
    const cache = new MemCache();
    cache.store.set("upgrade-impact:index:v4:npm:zqmut", {
      name: "zqmut", ecosystem: "npm", repository: null, heldSpecs: {},
      versions: versions.map(([version, d]) => ({ version, published: `${d}T00:00:00Z`, tarball: `https://registry.npmjs.org/zqmut/-/zqmut-${version}.tgz` })),
    });
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-mut-"));
    roots.push(root);
    fs.writeFileSync(path.join(root, "a.js"), w.project["a.js"]);
    const r = (await analyzeUpgradeImpact(
      { package: "zqmut", ecosystem: "npm", from_version: "1.0.0", to_version: "2.1.0", response_format: "detailed" },
      { net: createUpgradeNet(cache, fetchFn), projectRoot: root, installed: [], offline: false, github: "off" },
    )) as Record<string, any>;
    const answer = JSON.stringify(r);
    const missing = ["1.5.0", "2.0.0-rc.0", "2.0.0", "2.1.0"].map(marker).filter((m) => !answer.includes(m));
    expect(missing, `${style}${fenced ? " fenced" : ""}: ${r.summary}`).toEqual([]);
    // Nothing in hand is called absent.
    expect(answer).not.toMatch(/no changelog file found|none is tagged/);
  });
});
