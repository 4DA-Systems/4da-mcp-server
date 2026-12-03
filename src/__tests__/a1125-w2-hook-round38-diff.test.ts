// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (Part B): the differential harnesses, replayed without the real parsers. Each harness in
 * bench/hook-diff generated documents from a fixed seed, read them with the real parser (Python's
 * tomllib; pnpm's own YAML parser; `go mod edit -json` / `go work edit -json`) and wrote that parser's
 * answer per document, as a digest of its tree, into a fixture. Here the same documents are generated
 * again and the hook's reading of each is held to the recorded answer: wherever the hook reads a
 * document, it reads it as the parser does (zero disagreements); where it holds one the parser
 * reads, that is a hold, and the number of holds is pinned so a change in it is seen. package.json
 * (B3) needs no fixture: JSON.parse runs here.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { canonical, digest, hookTagged } from "../../bench/hook-diff/toml-compare.mjs";
import { tomlDocuments } from "../../bench/hook-diff/toml-gen.mjs";
import { yamlDigest, yamlDocForm } from "../../bench/hook-diff/yaml-compare.mjs";
import { yamlDocuments } from "../../bench/hook-diff/yaml-gen.mjs";
import { goDigest, goFormOfView } from "../../bench/hook-diff/go-compare.mjs";
import { goDocuments } from "../../bench/hook-diff/go-gen.mjs";
import { jsonDisagreements, jsonDocuments } from "../../bench/hook-diff/json-diff.mjs";
import * as hook from "../../plugin/hooks/manifest-edit.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => JSON.parse(readFileSync(join(HERE, "fixtures", name), "utf8")) as { seed: number; count: number; holds: number; bomHolds?: number; expected: string; bom?: Record<string, string> };
const mod = hook as unknown as {
  tomlView: (t: string, bom?: boolean) => unknown;
  pnpmPlainView: (t: string) => unknown;
  goView: (t: string) => unknown;
};

describe("B1: TOML, against tomllib", () => {
  const f = fixture("a1125-w2-hook-round38-toml.json");
  it("the fixture is the size the brief asks for", () => {
    expect(f.count).toBeGreaterThanOrEqual(20_000);
  });
  it("every document the hook reads, it reads as tomllib does; the holds are as recorded", () => {
    const docs = tomlDocuments(f.seed, f.count);
    const expected = f.expected.split(" ");
    expect(expected.length).toBe(docs.length);
    const bad: string[] = [];
    let holds = 0;
    let bomHolds = 0;
    const check = (doc: string, want: string, bom: boolean) => {
      const view = mod.tomlView(doc, bom);
      if (view === null) return want !== "R";
      if (want === "R" || digest(canonical(hookTagged(view))) !== want) bad.push(JSON.stringify(doc).slice(0, 200));
      return false;
    };
    docs.forEach((d, i) => {
      if (check(d, expected[i], false)) holds++;
    });
    for (const [i, want] of Object.entries(f.bom ?? {})) if (check(docs[Number(i)], want, true)) bomHolds++;
    expect(bad).toEqual([]);
    expect(holds).toBe(f.holds);
    expect(bomHolds).toBe(f.bomHolds);
  });
});

describe("B2: pnpm-workspace.yaml, against pnpm's own YAML parser", () => {
  const f = fixture("a1125-w2-hook-round38-yaml.json");
  it("the fixture is the size the brief asks for", () => {
    expect(f.count).toBeGreaterThanOrEqual(10_000);
  });
  it("every document the hook reads as plain, it reads as the parser does, or the parser refuses it; the holds are as recorded", () => {
    const docs = yamlDocuments(f.seed, f.count);
    const expected = f.expected.split(" ");
    const bad: string[] = [];
    let holds = 0;
    docs.forEach((d, i) => {
      const view = mod.pnpmPlainView(d);
      if (view === null) {
        if (expected[i] !== "R") holds++;
        return;
      }
      // A document pnpm's parser refuses is one pnpm does not install from.
      if (expected[i] === "R") return;
      if (view === "unmodeled" || yamlDigest(yamlDocForm(view)) !== expected[i]) bad.push(JSON.stringify(d).slice(0, 200));
    });
    expect(bad).toEqual([]);
    expect(holds).toBe(f.holds);
  });
});

describe("B3: package.json, against JSON.parse", () => {
  it("5,000 generated texts: each dependency section the hook reads is JSON.parse's, or the hook holds the text", () => {
    const docs = jsonDocuments(38, 5000);
    const bad = docs.flatMap((d) => jsonDisagreements(d).map((c) => `${c}: ${JSON.stringify(d).slice(0, 160)}`));
    expect(bad).toEqual([]);
  });
});

describe("B4: go.mod and go.work, against the go command", () => {
  const f = fixture("a1125-w2-hook-round38-go.json");
  it("the fixture is the size the brief asks for", () => {
    expect(f.count).toBeGreaterThanOrEqual(3000);
  });
  it("every file the hook reads, it reads as the go command does, or go refuses it; the holds are as recorded", () => {
    const docs = goDocuments(f.seed, f.count);
    const expected = f.expected.split(" ");
    const bad: string[] = [];
    let holds = 0;
    docs.forEach((d, i) => {
      const view = mod.goView(d.text) as Parameters<typeof goFormOfView>[0] | null;
      if (view === null) {
        if (expected[i] !== "R") holds++;
        return;
      }
      if (expected[i] === "R") return;
      if (goDigest(goFormOfView(view, d.work)) !== expected[i]) bad.push(JSON.stringify(d.text).slice(0, 200));
    });
    expect(bad).toEqual([]);
    expect(holds).toBe(f.holds);
  });
});
