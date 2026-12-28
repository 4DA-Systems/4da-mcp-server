// SPDX-License-Identifier: Apache-2.0
/**
 * Twelfth pass of the hook's review, D2 (2026-12-28; in 6.7.2 too): a crate is published with build metadata in its
 * version (`zstd-sys` is `2.0.16+zstd.1.5.7`). Cargo passes over the label when it matches a requirement, and this
 * server drops it from what a caller asks, so the release asked for was looked up by a text the registry does not
 * list: the check of such a release by its version answered unknown, "not a published version on crates.io", however
 * it was written, and the bare requirement with it. The release asked for is the published one that is that version
 * before its label; where several differ in the label alone, the one cargo takes.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck, validateItem } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-28T00:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const N = "zq-sys";
const NOT_PUBLISHED = /is not a published version on crates\.io/;

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

/** The crate as the registry lists it: each version, oldest first, and whether it is yanked. */
const publish = (name: string, ...versions: Array<[version: string, yanked?: boolean]>) => {
  net.crates[name] = {
    versions: versions.map(([num, yanked], i) => ({ num, created_at: daysAgo(900 - i * 50), ...(yanked ? { yanked: true } : {}) })),
    sparse: versions.map(([vers, yanked]) => ({ name, vers, deps: [], cksum: "0", features: {}, yanked: yanked === true })),
  };
};
const check = async (to: string, name = N) => (await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: name, to }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];

describe("a crate published with build metadata in its version is checked by that version", () => {
  it.each(["=2.0.16+zq.1.5.7", "=2.0.16", "2.0.16+zq.1.5.7", "2.0.16", "=2.0.16+another.label", "v2.0.16"])("asked as %s: the published release is judged", async (to) => {
    publish(N, ["2.0.15+zq.1.5.6"], ["2.0.16+zq.1.5.7"]);
    const r = await check(to);
    expect(r.to).toBe("2.0.16+zq.1.5.7");
    expect(r.reason).not.toMatch(NOT_PUBLISHED);
    expect(r.verdict).toBe("proceed");
  });

  it("the older release likewise, and a pre-release with a label", async () => {
    publish("zq-pre", ["2.0.15+zq.1.5.6"], ["2.0.16+zq.1.5.7"], ["3.0.0-rc.1+zq.2"]);
    expect((await check("=2.0.15", "zq-pre")).to).toBe("2.0.15+zq.1.5.6");
    const pre = await check("=3.0.0-rc.1", "zq-pre");
    expect(pre.to).toBe("3.0.0-rc.1+zq.2");
    expect(pre.reason).not.toMatch(NOT_PUBLISHED);
  });

  it("a version that no release is stays unpublished: one that another begins with, one beside, one with a label alone", async () => {
    publish(N, ["2.0.15+zq.1.5.6"], ["2.0.16+zq.1.5.7"]);
    for (const to of ["=2.0.1", "=2.0.17", "=2.0.16-rc.1", "=2.0.1+zq.1.5.7"]) {
      const r = await check(to);
      expect([to, r.verdict], to).toEqual([to, "unknown"]);
      expect(r.reason, to).toMatch(NOT_PUBLISHED);
    }
  });

  it("a release published without a label is found as it always was, beside one of another version that has one", async () => {
    publish("zq-plain", ["1.0.0"], ["1.0.1+zq.3"]);
    const r = await check("=1.0.0", "zq-plain");
    expect([r.to, r.verdict]).toEqual(["1.0.0", "proceed"]);
  });

  it("several that differ in the label alone: the one cargo takes, which is not yanked and has the highest label", async () => {
    // Numbers by their value (10 above 9), a number below a word, the shorter label below the longer.
    const layouts: Array<[name: string, taken: string, versions: Array<[string, boolean?]>]> = [
      ["zq-m1", "1.0.0+zq.10", [["1.0.0+zq.9"], ["1.0.0+zq.10"], ["1.0.0+zq.20", true]]],
      ["zq-m2", "1.0.0+zq.10", [["1.0.0+zq.10"], ["1.0.0+zq.9"]]],
      ["zq-m3", "1.0.0+b", [["1.0.0+7"], ["1.0.0+b"]]],
      ["zq-m4", "1.0.0+b", [["1.0.0+b"], ["1.0.0+7"]]],
      ["zq-m5", "1.0.0+zq.1.2", [["1.0.0+zq.1.2"], ["1.0.0+zq.1"]]],
      ["zq-m6", "1.0.0+zq.1.2", [["1.0.0+zq.1"], ["1.0.0+zq.1.2"]]],
      ["zq-m7", "1.0.0+zq.b", [["1.0.0+zq.b"], ["1.0.0+zq.a"]]],
      ["zq-m8", "1.0.0+zq.b", [["1.0.0+zq.a"], ["1.0.0+zq.b"]]],
    ];
    for (const [name, taken, versions] of layouts) {
      publish(name, ...versions);
      expect([name, (await check("=1.0.0", name)).to]).toEqual([name, taken]);
    }
  });

  it("every one of them yanked: the release is named and judged as yanked, never as unpublished", async () => {
    publish("zq-gone", ["1.0.0+zq.1", true], ["1.0.1+zq.2"]);
    const r = await check("=1.0.0", "zq-gone");
    expect(r.to).toBe("1.0.0+zq.1");
    expect(r.reason).not.toMatch(NOT_PUBLISHED);
    expect(r.verdict).not.toBe("proceed");
  });

  it("the installed version likewise: the release it is, is what the new one is compared with", async () => {
    const dep = (name: string, req: string) => ({ name, req, features: [], optional: false, default_features: true, target: null, kind: "normal" });
    net.crates["zq-base"] = {
      versions: [{ num: "1.0.0+zq.1", created_at: daysAgo(900) }, { num: "1.1.0+zq.2", created_at: daysAgo(400) }],
      sparse: [
        { name: "zq-base", vers: "1.0.0+zq.1", deps: [], cksum: "0", features: {}, yanked: false },
        { name: "zq-base", vers: "1.1.0+zq.2", deps: [dep("zq-added", "^1")], cksum: "0", features: {}, yanked: false },
      ],
    };
    net.crates["zq-added"] = { versions: [{ num: "1.0.0", created_at: daysAgo(800) }], sparse: [{ name: "zq-added", vers: "1.0.0", deps: [], cksum: "0", features: {}, yanked: false }] };
    for (const from of ["1.0.0", "1.0.0+zq.1", "1.0.0+another.label"]) {
      const r = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "zq-base", from, to: "=1.1.0" }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];
      expect([from, r.from, r.to]).toEqual([from, "1.0.0+zq.1", "1.1.0+zq.2"]);
      expect(JSON.stringify(r.signals.find((s) => s.id === "new_dependencies")?.value), from).toContain("zq-added");
      expect(JSON.stringify(r), from).not.toContain("is not listed on the registry");
    }
    // For a range and for the newest release too: the baseline and what the new release adds are those of that release.
    for (const to of ["^1", "latest"]) {
      const r = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "zq-base", from: "1.0.0", to }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];
      expect([to, r.from, r.to]).toEqual([to, "1.0.0+zq.1", "1.1.0+zq.2"]);
      expect(JSON.stringify(r.signals.find((s) => s.id === "new_dependencies")?.value), to).toContain("zq-added");
    }
    // One that no release is, is still said not to be listed.
    const none = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "zq-base", from: "0.9.0", to: "=1.1.0" }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];
    expect(none.from).toBe("0.9.0");
  });

  it("the label a caller writes reaches neither the registry nor OSV.dev, and the registry's own does", async () => {
    publish(N, ["2.0.15+zq.1.5.6"], ["2.0.16+zq.1.5.7"]);
    await check("=2.0.16+zqprivate.build.9");
    expect(net.requests.filter((q) => q.includes("zqprivate"))).toEqual([]);
    expect(net.requests.some((q) => q.includes("2.0.16+zq.1.5.7"))).toBe(true);
  });

  // Thirteenth pass of the hook's review (2026-12-28), E2 and E7 (in 6.7.2 too): a label was dropped after a digit alone.
  it("a pre-release that ends in a letter: published with a label it is found, and a caller's label after the letter is sent nowhere", async () => {
    publish("zq-alpha", ["1.0.0-alpha+zq.1"]);
    const r = await check("=1.0.0-alpha+zqprivate.build", "zq-alpha");
    expect(r.to).toBe("1.0.0-alpha+zq.1");
    expect(r.reason).not.toMatch(NOT_PUBLISHED);
    expect(net.requests.filter((q) => q.includes("zqprivate"))).toEqual([]);
  });

  it("what an item is read as holds no label of the caller's: after a letter, on each bound of a range, with an underscore, in `from`", () => {
    const WRITTEN: Array<[string, string, string]> = [
      ["crates.io", "=1.0.0-alpha+zqlab.a1", "0.9.0-beta+zqlab.old"],
      ["crates.io", "1.0.0-alpha+zqlab.a1", "0.9.0+zqlab.old"],
      ["npm", "1.0.0-beta+zqlab.b1", "0.9.0-rc+zqlab.old"],
      ["npm", ">=1.0.0-rc+zqlab.1 <2.0.0+zqlab.2", "0.9.0+zqlab.old"],
      ["PyPI", "==1.0rc1+zqlab.c1", "0.9+zqlab.old"],
      ["PyPI", "==1.0.0+zqlab_tail9", "0.9+zqlab_old"],
      ["PyPI", "==1.0.0+zqlab-tail9", "0.9+zqlab-old"],
    ];
    for (const [ecosystem, to, from] of WRITTEN) {
      const read = validateItem({ ecosystem, package: "zqp", to, from }, 0);
      const sent = JSON.stringify([read.raw, read.target, read.from]);
      expect(sent, `${ecosystem} ${to}`).not.toContain("zqlab");
      // Nor a piece of it: `1.0.0+zqlab_tail9` was checked as `1.0.0_tail9`.
      expect(sent, `${ecosystem} ${to}`).not.toMatch(/tail9|old/);
      // The answer's note shows that a label was written, not the label.
      expect((read.notes ?? []).join(" "), `${ecosystem} ${to}`).not.toContain("zqlab");
    }
  });

  it("Go takes no text after a + but +incompatible: such an item is refused, its text unsaid, and nothing is sent", async () => {
    const item = (to: string, from?: string) => ({ ecosystem: "Go", package: "zq.example/p", to, ...(from === undefined ? {} : { from }) });
    for (const [to, from, field] of [["v1.0.0+zqlab.g1", undefined, "to"], ["v1.0.0", "v0.9.0+zqlab.g0", "from"], ["v2.0.0+incompatible.zqlab", undefined, "to"]] as const) {
      let said = "";
      try {
        validateItem(item(to, from), 0);
      } catch (error) {
        said = String(error);
      }
      expect(said, to).toContain(`items[0].${field}: a Go version takes no text after "+" but "+incompatible"`);
      expect(said, to).not.toContain("zqlab");
    }
    // Through the tool: the call is refused, as for every item that cannot be read, and no request is made for it.
    await expect(executeDependencyCheck(noDb, { items: [item("v1.0.0+zqlab.g1")] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).rejects.toThrow(/a Go version takes no text after/);
    expect(net.requests.filter((q) => q.includes("zqlab") || q.includes("zq.example"))).toEqual([]);
    // A release listed as +incompatible is read as it always was, in `to` and in `from`.
    const read = validateItem(item("v3.0.0+incompatible", "v2.0.0+incompatible"), 0);
    expect([read.target, read.from]).toEqual([{ kind: "exact", version: "v3.0.0+incompatible" }, "v2.0.0+incompatible"]);
  });

  // Fourteenth pass (F3, 2026-12-29; in 6.7.2 too): a pre-release may end in a hyphen, and of two labels only the first
  // was dropped, while the answer said that the metadata "was not sent".
  it.each([
    ["crates.io", "=1.0.0-alpha-+zqlab.1", undefined],
    ["crates.io", "1.0.0-alpha-+zqlab.1", undefined],
    ["crates.io", "=1.0.0", "1.0.0-alpha-+zqlab.1"],
    ["npm", "1.0.0-alpha-+zqlab.1", undefined],
    ["npm", "1.0.0", "1.0.0-alpha-+zqlab.1"],
    ["npm", "1.0.0+zqa+zqlab.1", undefined],
    ["npm", "1.0.0", "1.0.0+zqa+zqlab.1"],
    ["npm", "1.0.0++zqlab.1", undefined],
    ["PyPI", "1.0.0+zqa+zqlab.1", undefined],
    ["PyPI", "==1.0.0+zqa+zqlab.1", undefined],
  ] as const)("%s, to %s, from %s: no label is in any request, and none in the answer as what was checked", async (ecosystem, to, from) => {
    const name = "fixture-labels";
    publish(name, ["1.0.0-alpha-"], ["1.0.0"]);
    net.npm[name] = npmDoc(name, { "1.0.0-alpha-": { at: daysAgo(900) }, "1.0.0": { at: daysAgo(850) } });
    net.pypi[name] = { releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(850) }] } };
    const r = (await executeDependencyCheck(noDb, { items: [{ ecosystem, package: name, to, ...(from === undefined ? {} : { from }) }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];
    // (Something was asked, so that "nothing holds the label" says something.)
    expect(net.requests.some((q) => q.includes("querybatch") && q.includes(name))).toBe(true);
    expect(net.requests.filter((q) => /zq/.test(decodeURIComponent(q)))).toEqual([]);
    expect(r.to).toBe(to.includes("alpha") ? "1.0.0-alpha-" : "1.0.0");
    if (from !== undefined) expect(r.from).toBe(from.includes("alpha") ? "1.0.0-alpha-" : "1.0.0");
    if (to.includes("+")) expect(r.reason).toMatch(ecosystem === "PyPI" ? /checked 1\.0\.0, and the label was not sent/ : /checked =?1\.0\.0(-alpha-)?, and the metadata was not sent/);
    expect(JSON.stringify(r)).not.toMatch(/zq/);
  });

  // Fourteenth pass (F7): the refusal looked at the text after the first `+` alone, which in a range is the rest of the range.
  it("Go: each + is looked at: a range that names a +incompatible release is read, and a label anywhere is refused", async () => {
    const item = (to: string, from?: string) => ({ ecosystem: "Go", package: "zq.example/p", to, ...(from === undefined ? {} : { from }) });
    // As 644328a and the published 6.7.2 read them.
    for (const to of [">=v2.0.0+incompatible <v3", ">=v2.0.0+incompatible, <v3", ">=v2.0.0+incompatible,<v3.0.0+incompatible", "v2.0.0+incompatible || v3", "v2.0.0+incompatible - v3"]) {
      const read = validateItem(item(to), 0);
      expect([read.raw, read.target], to).toEqual([to, { kind: "range", range: to }]);
    }
    for (const version of ["v2.0.0+incompatible", "v0.0.0-20210101000000-abcdef123456", "v2.0.1-0.20210101000000-abcdef123456+incompatible"]) {
      expect(validateItem(item(version, version), 0)).toMatchObject({ target: { kind: "exact", version }, from: version });
    }
    for (const text of ["v2.0.0+corp+incompatible", "v2.0.0+incompatible.zq", "v2.0.0+incompatible+zq", "v2.0.0+zq.1", "v2.0.0+incompatible-zq", "v2.0.0+incompatible_zq", "v2.0.0+incompatiblezq", ">=v2.0.0+incompatible <v3.0.0+zq.1"]) {
      for (const [to, from, field] of [[text, undefined, "to"], ["v3.0.0", text, "from"]] as const) {
        await expect(executeDependencyCheck(noDb, { items: [item(to, from)] }, new LiveIntelligence(new Database(":memory:")), { now: NOW }), `${field} ${text}`).rejects.toThrow(`items[0].${field}: a Go version takes no text after "+" but "+incompatible"`);
      }
    }
    expect(net.requests).toEqual([]);
  });

  it("a release published as the version itself and as that version with a label: the one without is judged (cargo takes the other: a known limit)", async () => {
    publish("zq-both", ["1.0.0"], ["1.0.0+zq.1"], ["1.1.0"]);
    expect((await check("=1.0.0", "zq-both")).to).toBe("1.0.0");
    const r = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "zq-both", from: "1.0.0", to: "=1.1.0" }] }, new LiveIntelligence(new Database(":memory:")), { now: NOW })).results[0];
    expect([r.from, r.to]).toEqual(["1.0.0", "1.1.0"]);
  });
});
