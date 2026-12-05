// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201 (lane u1): an offline world for upgrade_impact's sources. Registry documents,
 * archives (gzip tar and zip), GitHub's API (releases, trees) and raw.githubusercontent.com files
 * are routes; a GitHub URL with no route answers 404, any other unknown URL fails the test.
 */

import { deflateRawSync, gzipSync } from "node:zlib";
import type { FetchFn } from "../../live/package-archive.js";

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

/** A gzip tar of `files` (paths as stored, e.g. `package/CHANGELOG.md`). */
export function tgz(files: Record<string, string>): Buffer {
  return gzipSync(Buffer.concat([...Object.entries(files).map(([n, b]) => tarEntry(n, b)), Buffer.alloc(1024)]));
}

/** A zip with one deflated entry per file. */
export function zip(files: Record<string, string>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, body] of Object.entries(files)) {
    const raw = Buffer.from(body, "utf8");
    const data = deflateRawSync(raw);
    const nameBuf = Buffer.from(name, "utf8");
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt32LE(data.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt32LE(data.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    locals.push(lfh, nameBuf, data);
    centrals.push(cdh, nameBuf);
    offset += 30 + nameBuf.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(Object.keys(files).length, 8);
  eocd.writeUInt16LE(Object.keys(files).length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

export type Route = () => Response;

export interface World {
  routes: Record<string, Route>;
  calls: string[];
  headers: Array<Record<string, string>>;
  fetch: FetchFn;
  /** Requests to api.github.com (all count against GitHub's limit, 404s included). */
  api(): string[];
  raw(): string[];
}

const GITHUB = /^https:\/\/(?:api\.github\.com|raw\.githubusercontent\.com)\//;

export function world(routes: Record<string, Route> = {}): World {
  const calls: string[] = [];
  const headers: Array<Record<string, string>> = [];
  const fetch: FetchFn = async (url, init) => {
    calls.push(url);
    headers.push({ ...((init?.headers as Record<string, string>) ?? {}) });
    if (url === "https://api.osv.dev/v1/query") return Response.json({ vulns: [] });
    const route = routes[url];
    if (route) return route();
    if (GITHUB.test(url)) return Response.json({ message: "Not Found" }, { status: 404 });
    // A registry document that is not routed is a release the registry does not know.
    if (/^https:\/\/(?:registry\.npmjs\.org|crates\.io|pypi\.org|proxy\.golang\.org)\//.test(url)) return new Response("not found", { status: 404 });
    throw new Error(`unrecorded URL ${url}`);
  };
  return {
    routes,
    calls,
    headers,
    fetch,
    api: () => calls.filter((u) => u.startsWith("https://api.github.com/")),
    raw: () => calls.filter((u) => u.startsWith("https://raw.githubusercontent.com/")),
  };
}

/** An npm packument and its archives: `versions` maps version -> { date, files (tarball contents), deps, gitHead }. */
export function npmPackage(
  w: World,
  name: string,
  opts: {
    repository?: { url: string; directory?: string };
    versions: Record<string, { date: string; files?: Record<string, string>; deps?: Record<string, string>; gitHead?: string }>;
  },
): void {
  const enc = name.replaceAll("/", "%2F");
  const tarball = (v: string) => `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${v}.tgz`;
  const packument = {
    name,
    repository: opts.repository,
    time: Object.fromEntries(Object.entries(opts.versions).map(([v, m]) => [v, m.date])),
    versions: Object.fromEntries(Object.entries(opts.versions).map(([v, m]) => [v, { version: v, dist: { tarball: tarball(v) }, dependencies: m.deps ?? {} }])),
  };
  w.routes[`https://registry.npmjs.org/${enc}`] = () => Response.json(packument);
  for (const [v, m] of Object.entries(opts.versions)) {
    w.routes[tarball(v)] = () => new Response(new Uint8Array(tgz(m.files ?? { "package/package.json": "{}" })));
    w.routes[`https://registry.npmjs.org/${enc}/${encodeURIComponent(v)}`] = () =>
      Response.json({ name, version: v, repository: opts.repository, dependencies: m.deps ?? {}, ...(m.gitHead ? { gitHead: m.gitHead } : {}) });
  }
}

/** A GitHub release as the API returns it. */
export function release(tag: string, date: string, body: string): Record<string, unknown> {
  return { tag_name: tag, name: tag, body, draft: false, published_at: `${date}T00:00:00Z`, created_at: `${date}T00:00:00Z` };
}
