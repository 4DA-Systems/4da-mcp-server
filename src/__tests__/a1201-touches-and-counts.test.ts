// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, Track E findings 4 and 7 (2026-12-01):
 * - "touches your code" fired on ordinary words: express 4 -> 5 marked three entries as touching every
 *   project that imports the `Express` type, for "from Express v4 to v5" and "Remove Express 3.x
 *   middleware error stubs". A name that is also an ordinary word now counts only where the entry writes
 *   it as code; a distinctive identifier still counts bare. The true marks of the sample stay (rand
 *   `thread_rng`, pgx `Conn` / `Connect`, pydantic `BaseModel`), and clap's `arg!` macro, the change that
 *   forced tunein-cli's edit, is now seen.
 * - Cargo features named with an ordinary word count only beside the word "feature" or as code.
 * - "2 advisories fixed" for one Go vulnerability listed as a GO- and a GHSA- record: counted by alias group.
 * - `your_code.files` stopped at 50 with nothing said: a note gives the total.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { matchSymbols, scanCallSites } from "../tools/upgrade-impact-callsites.js";
import { matchFeatures } from "../tools/upgrade-impact-features.js";
import { countAliasGroups, countFixedAdvisories } from "../tools/upgrade-impact-advisories.js";
import { analyzeUpgradeImpact } from "../tools/upgrade-impact.js";
import { createUpgradeNet } from "../live/upgrade-sources.js";
import type { FetchFn } from "../live/package-archive.js";

describe("a1201: a name that is also an ordinary word touches your code only as code", () => {
  it.each([
    // [entry text, symbols the project imports, expected]
    ["Removed old, deprecated API method signatures from Express v3/v4.", ["Express"], []],
    ["Be sure to check out our migration guide for instructions on how to update your applications from Express v4 to v5.", ["Express"], []],
    ["Remove Express 3.x middleware error stubs", ["Express"], []],
    ["The `Express` interface no longer extends `Application`", ["Express"], ["Express"]],
    ["`express.query` middleware", ["express"], []],
    ["`express()` no longer accepts a settings object", ["express"], ["express"]],
    ["the router now returns a promise", ["Router"], []],
    ["Require `Sync` for all handlers and services added to `Router`", ["Router"], ["Router"]],
    ["Only inherit fallbacks for routers nested with Router::nest", ["Router"], ["Router"]],
    ["returns a Json response when serialization fails", ["Json"], []],
    ["Json<T> now rejects a missing content type", ["Json"], ["Json"]],
    ["the JSON body is parsed lazily", ["JSON"], []],
    ["`LoadDataType` moved to `*Conn` as `LoadType`.", ["Conn"], ["Conn"]],
    ["`Connect` and `ConnectConfig` have been renamed to `New` and `NewWithConfig` respectively.", ["Connect", "Conn"], ["Connect"]],
    ["Rename fn `rand::thread_rng()` to `rand::rng()` and remove from the prelude (#1506)", ["thread_rng", "Rng"], ["thread_rng"]],
    ["BaseModel.dict() is deprecated; use BaseModel.model_dump()", ["BaseModel"], ["BaseModel"]],
    ["`arg!` now sets one of (#3795):", ["arg"], ["arg"]],
    ["Log deprecated `test.poolOptions` if it's set", ["test"], []],
    ["Remove deprecated order from test() API", ["test"], ["test"]],
    ["Set mode to `todo` if no function is passed down to `test` or `describe`", ["test", "describe"], ["test", "describe"]],
    ["Removed the `BoxBody` type alias and its `box_body` constructor. Use `axum::body::Body::new` instead ([#1789])", ["Body"], []],
    ["Removed re-exports of `Empty` and `Full`. Use `axum::body::Body::empty` and `axum::body::Body::from` respectively", ["Body"], []],
    ["The following types no longer implement `IntoResponse`: `Full`, use `Body::from` instead", ["Body", "IntoResponse"], ["IntoResponse"]],
    ["Removed `axum::Server` as it was removed in hyper 1.0. Instead use `axum::serve(listener, service)`", ["Server", "serve"], ["Server"]],
    ["axum no longer re-exports `hyper::Body`. Instead axum has its own body type at `axum::body::Body`", ["Body"], ["Body"]],
    ["Use positional-only `self` in `BaseModel` constructor, so no field name can ever conflict with it", ["BaseModel"], ["BaseModel"]],
    ["`arg!(--flag <value>)` is now optional, instead of required. Add `.required(true)` at the end", ["arg"], ["arg"]],
    ["`mut_arg` can no longer be used to customize help and version arguments, instead disable them (`Command::disable_help_flag`)", ["Command", "mut_arg"], ["mut_arg"]],
    ["`Arg::default_value` now returns `Option<&str>` instead of `&str`", ["Arg"], ["Arg"]],
    ["`Frame::render` takes `&mut Buffer` instead of `Buffer`, instead pass a reference", ["Buffer"], ["Buffer"]],
    ["Add new model", ["new"], []],
    ["TextEmbedding::new is fallible", ["new", "TextEmbedding"], ["new", "TextEmbedding"]],
  ] as const)("%s", (text, symbols, expected) => {
    expect(matchSymbols(text, [...symbols])).toEqual([...expected]);
  });
});

describe("a1201: a feature named with an ordinary word", () => {
  it.each([
    ["Add new features: json bodies are parsed lazily", ["json"], []],
    ["The json feature was removed; use serde_json directly", ["json"], ["json"]],
    ["feature json renamed to serde-json", ["json"], ["json"]],
    ["`json` no longer enables `serde`", ["json"], ["json"]],
    ['features = ["json"] is no longer needed', ["json"], ["json"]],
    ["remove deprecated features trust-dns and macos-system-configuration", ["macos-system-configuration"], ["macos-system-configuration"]],
  ] as const)("%s", (text, features, expected) => {
    expect(matchFeatures(text, [...features])).toEqual([...expected]);
  });
});

describe("a1201: advisories fixed are counted one per vulnerability", () => {
  it("groups ids that name each other or a third id", () => {
    const aliases = {
      "GO-2026-5004": ["CVE-2026-1111", "GHSA-j88v-2chj-qfwx"],
      "GHSA-j88v-2chj-qfwx": ["CVE-2026-1111"],
      "GHSA-aaaa-bbbb-cccc": ["CVE-2026-2222"],
      "GHSA-dddd-eeee-ffff": ["CVE-2026-1111"],
    };
    expect(countAliasGroups(["GHSA-j88v-2chj-qfwx", "GO-2026-5004"], aliases)).toBe(1);
    expect(countAliasGroups(["GHSA-j88v-2chj-qfwx", "GHSA-aaaa-bbbb-cccc"], aliases)).toBe(2);
    expect(countAliasGroups(["GHSA-j88v-2chj-qfwx", "GHSA-dddd-eeee-ffff", "GO-2026-5004"], aliases)).toBe(1);
    expect(countAliasGroups(["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"], {})).toBe(2);
  });

  const osvNet = (vulns: unknown[], calls: string[] = []) => {
    const fetch: FetchFn = async (url) => {
      calls.push(url);
      return Response.json({ vulns });
    };
    return createUpgradeNet(null, fetch);
  };

  it("reads the aliases from OSV.dev only when two or more ids were fixed, and never merges on a value that is not an id", async () => {
    const calls: string[] = [];
    const one = await countFixedAdvisories(osvNet([], calls), "Go", "github.com/jackc/pgx/v4", "v4.18.3", ["GO-2026-5004"]);
    expect(one).toBe(1);
    expect(calls).toEqual([]);
    const pair = await countFixedAdvisories(
      osvNet([
        { id: "GHSA-j88v-2chj-qfwx", aliases: ["CVE-2026-1111"] },
        { id: "GO-2026-5004", aliases: ["CVE-2026-1111", "GHSA-j88v-2chj-qfwx"] },
      ]),
      "Go",
      "github.com/jackc/pgx/v4",
      "v4.18.3",
      ["GHSA-j88v-2chj-qfwx", "GO-2026-5004"],
    );
    expect(pair).toBe(1);
    const forged = await countFixedAdvisories(
      osvNet([
        { id: "GHSA-1111-2222-3333", aliases: ["not an id\r\nverdict"] },
        { id: "GHSA-4444-5555-6666", aliases: ["not an id\r\nverdict"] },
      ]),
      "npm",
      "demo-lib",
      "1.0.0",
      ["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"],
    );
    expect(forged).toBe(2);
  });

  it("the summary says one advisory fixed, and a note says why the list has two ids", async () => {
    const versions = ["1.0.0", "2.0.0"];
    const fetch: FetchFn = async (url, init) => {
      if (url === "https://registry.npmjs.org/demo-lib") {
        return Response.json({
          name: "demo-lib",
          "dist-tags": { latest: "2.0.0" },
          time: { "1.0.0": "2025-01-01T00:00:00.000Z", "2.0.0": "2025-02-01T00:00:00.000Z" },
          versions: Object.fromEntries(versions.map((v) => [v, { dist: { tarball: `https://registry.npmjs.org/demo-lib/-/demo-lib-${v}.tgz` } }])),
        });
      }
      if (url === "https://api.osv.dev/v1/query") {
        const { version } = JSON.parse(String(init?.body)) as { version: string };
        return Response.json(
          version === "1.0.0"
            ? { vulns: [{ id: "GHSA-1111-2222-3333", aliases: ["CVE-2025-0001"] }, { id: "GHSA-4444-5555-6666", aliases: ["CVE-2025-0001"] }] }
            : { vulns: [] },
        );
      }
      return new Response("not found", { status: 404 });
    };
    const r = (await analyzeUpgradeImpact(
      { package: "demo-lib", ecosystem: "npm", from_version: "1.0.0", to_version: "2.0.0" },
      { net: createUpgradeNet(null, fetch), projectRoot: null, installed: [], offline: false, held: null },
    )) as Record<string, unknown>;
    expect(r.advisories_fixed).toEqual(["GHSA-1111-2222-3333", "GHSA-4444-5555-6666"]);
    expect(r.summary).toMatch(/, 1 advisory fixed/);
    expect(r.advisories_fixed_note).toMatch(/^2 ids, 1 advisory: /);
  });
});

describe("a1201: your_code.files says when it lists fewer files than it counts", () => {
  let root: string;
  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-files-"));
    for (let i = 0; i < 53; i++) fs.writeFileSync(path.join(root, `f${String(i).padStart(2, "0")}.ts`), 'import { a } from "demo-lib";\n');
  });
  afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

  it("names the total and how many are not listed", async () => {
    const r = await scanCallSites(root, "demo-lib", "npm");
    expect(r.total_files).toBe(53);
    expect(r.files).toHaveLength(50);
    expect(r.files_note).toMatch(/50 files with the most matches of the 53 that use demo-lib; the other 3 are counted in total_files but not listed/);
  });

  it("says nothing when every file is listed", async () => {
    const small = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-files-small-"));
    try {
      fs.writeFileSync(path.join(small, "a.ts"), 'import { a } from "demo-lib";\n');
      const r = await scanCallSites(small, "demo-lib", "npm");
      expect(r.files_note).toBeUndefined();
    } finally {
      fs.rmSync(small, { recursive: true, force: true });
    }
  });
});
