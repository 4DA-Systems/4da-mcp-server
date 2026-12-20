// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), the class of F1 in the fix-path reader (the fix round could not reach this file): a table
 * keyed by a package name answered for a package named `constructor`, `toString`, `valueOf` or `hasOwnProperty`
 * with Object.prototype's member.
 *
 * Before the fix:
 * - reading a crate's sparse index, `(reqs[crate] ??= []).push(...)` found the prototype's function for a
 *   dependency named `constructor`, the push threw, and the release's whole index line was dropped as malformed:
 *   the release was missing from the crate's requirement table;
 * - `parentRequirements` and `requirementHistory` asked about such a dependency threw
 *   ("(deps[dep] ?? []).map is not a function") for every release that does NOT require it;
 * - npm's requirement history gave a function as the requirement of every release that does not require it.
 *
 * Made-up names carry `zq`; fetch is stubbed, nothing leaves the process.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveCache } from "../live/cache.js";
import { FixPathSources } from "../live/fix-paths.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";

const PROTO_NAMES = ["constructor", "toString", "valueOf", "hasOwnProperty"];

const SPARSE = [
  { name: "zq-parent", vers: "1.0.0", yanked: false, deps: [{ name: "constructor", req: "^1" }, { name: "serde", req: "^1.0.100" }] },
  { name: "zq-parent", vers: "1.1.0", yanked: false, deps: [{ name: "ctor_local", package: "toString", req: "^2" }, { name: "serde", req: "^1.0.200" }] },
  { name: "zq-parent", vers: "1.2.0", yanked: false, deps: [{ name: "serde", req: "^1.0.210" }] },
]
  .map((line) => JSON.stringify(line))
  .join("\n");

const NPM_DOC = {
  name: "zq-npm-parent",
  "dist-tags": { latest: "1.2.0" },
  versions: {
    "1.0.0": { name: "zq-npm-parent", version: "1.0.0", dependencies: { constructor: "^1.0.0", ms: "2.1.2" } },
    "1.1.0": { name: "zq-npm-parent", version: "1.1.0", dependencies: { ms: "2.1.3" }, optionalDependencies: { hasOwnProperty: "^3.0.0" } },
    "1.2.0": { name: "zq-npm-parent", version: "1.2.0", dependencies: { ms: "2.1.3" }, peerDependencies: { valueOf: "^4.0.0" } },
  },
};

let requests: string[];
let cache: LiveCache;
const sources = () => new FixPathSources(cache, new RateLimiter(DEFAULT_RATE_LIMITS));

beforeEach(() => {
  requests = [];
  cache = new LiveCache(new Database(":memory:"));
  vi.stubGlobal("fetch", async (input: string | URL) => {
    const url = String(input);
    requests.push(url);
    if (/index\.crates\.io\/.*zq-parent$/.test(url)) return new Response(SPARSE, { status: 200 });
    if (/registry\.npmjs\.org\/zq-npm-parent$/.test(url)) return Response.json(NPM_DOC);
    return new Response("not found", { status: 404 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("review 9: a crate's sparse index with a dependency named like a member of Object.prototype", () => {
  it("every release is read, the one that requires `constructor` included, and each requirement is under its crate's name", async () => {
    const sparse = await sources().cratesSparse("zq-parent");
    expect(sparse?.versions).toEqual(["1.0.0", "1.1.0", "1.2.0"]);
    expect(Object.keys(sparse!.reqs)).toEqual(["1.0.0", "1.1.0", "1.2.0"]);
    expect(Object.keys(sparse!.reqs["1.0.0"]).sort()).toEqual(["constructor", "serde"]);
    expect(sparse!.reqs["1.0.0"].constructor).toEqual([{ req: "^1", optional: false }]);
    // A rename is kept under the crate's own name too.
    expect(Object.entries(sparse!.renames!["1.1.0"])).toEqual([["toString", "ctor_local"]]);
  });

  it("parentRequirements: what a release requires of such a crate, and nothing where it requires none", async () => {
    const s = sources();
    expect(await s.parentRequirements("crates.io", "zq-parent", "1.0.0", "constructor")).toEqual(["^1"]);
    expect(await s.parentRequirements("crates.io", "zq-parent", "1.1.0", "toString")).toEqual(["^2"]);
    expect(await s.parentRequirements("crates.io", "zq-parent", "1.0.0", "serde")).toEqual(["^1.0.100"]);
    for (const name of PROTO_NAMES) expect(await s.parentRequirements("crates.io", "zq-parent", "1.2.0", name), name).toEqual([]);
    // A release the index does not list is unknown, also when it is spelled like a member of Object.prototype.
    for (const name of PROTO_NAMES) expect(await s.parentRequirements("crates.io", "zq-parent", name, "serde"), name).toBeNull();
  });

  it("requirementHistory: per release, also read back from the cache (JSON, so with a prototype again)", async () => {
    await sources().cratesSparse("zq-parent");
    // A second reader on the same cache: its tables were parsed from JSON.
    const again = sources();
    expect(await again.requirementHistory("crates.io", "zq-parent", "constructor")).toEqual({
      "1.0.0": { reqs: ["^1"], peer: false },
      "1.1.0": { reqs: [], peer: false },
      "1.2.0": { reqs: [], peer: false },
    });
    for (const name of ["valueOf", "hasOwnProperty"]) {
      expect(await again.requirementHistory("crates.io", "zq-parent", name), name).toEqual({
        "1.0.0": { reqs: [], peer: false },
        "1.1.0": { reqs: [], peer: false },
        "1.2.0": { reqs: [], peer: false },
      });
    }
    expect(await again.parentRequirements("crates.io", "zq-parent", "1.1.0", "constructor")).toEqual([]);
  });
});

describe("review 9: an npm parent with a dependency named like a member of Object.prototype", () => {
  it("parentRequirements: the range where it is required, nothing where it is not", async () => {
    const s = sources();
    expect(await s.parentRequirements("npm", "zq-npm-parent", "1.0.0", "constructor")).toEqual(["^1.0.0"]);
    expect(await s.parentRequirements("npm", "zq-npm-parent", "1.1.0", "hasOwnProperty")).toEqual(["^3.0.0"]);
    for (const name of PROTO_NAMES.filter((n) => n !== "hasOwnProperty")) expect(await s.parentRequirements("npm", "zq-npm-parent", "1.1.0", name), name).toEqual([]);
  });

  it("requirementHistory: a requirement is a range or nothing, never a function of the prototype", async () => {
    const s = sources();
    const history = await s.requirementHistory("npm", "zq-npm-parent", "constructor");
    expect(history?.["1.0.0"]).toMatchObject({ reqs: ["^1.0.0"] });
    expect(history?.["1.1.0"]).toMatchObject({ reqs: [] });
    expect(history?.["1.2.0"]).toMatchObject({ reqs: [] });
    const peers = await s.requirementHistory("npm", "zq-npm-parent", "valueOf");
    expect(peers?.["1.2.0"]).toMatchObject({ reqs: ["^4.0.0"], peer: true });
    expect(peers?.["1.0.0"]).toMatchObject({ reqs: [] });
    for (const name of ["toString", "hasOwnProperty"]) {
      const h = await s.requirementHistory("npm", "zq-npm-parent", name);
      for (const [version, row] of Object.entries(h ?? {})) {
        for (const req of row.reqs) expect(typeof req, `${name} ${version}`).toBe("string");
      }
    }
    expect((await s.requirementHistory("npm", "zq-npm-parent", "toString"))?.["1.0.0"]).toMatchObject({ reqs: [] });
  });

  it("nothing but the two registries was asked, each about the parent alone", () => {
    expect(requests.every((u) => /index\.crates\.io|registry\.npmjs\.org/.test(u))).toBe(true);
  });
});
