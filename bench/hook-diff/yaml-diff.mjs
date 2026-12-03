// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B2): the pnpm-workspace.yaml / .yarnrc.yml differential harness. Generates documents
 * (yaml-gen.mjs), reads each with pnpm's own YAML parser (@zkochan/js-yaml, the one pnpm 10 bundles)
 * and with the hook (pnpmPlainView, configView), and counts the disagreements: a document the hook
 * reads as plain whose keys, nesting or version values the parser reads differently. The parsers
 * are not this package's dependencies: `--parsers <folder>` names a folder holding them
 * (`npm i --ignore-scripts @zkochan/js-yaml@0.0.11 yaml@2.6.1` in a scratch folder). `--fixture`
 * writes the replay fixture.
 *
 *   node bench/hook-diff/yaml-diff.mjs --parsers <folder> --seed 38 --count 10000 [--fixture <file>]
 */

import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

import { configView, pnpmPlainView } from "../../plugin/hooks/manifest-edit.mjs";
import { yamlDigest, yamlDocForm } from "./yaml-compare.mjs";
import { yamlDocuments } from "./yaml-gen.mjs";

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
};
const require = createRequire(join(arg("parsers", "."), "package.json"));
const pnpmYaml = require("@zkochan/js-yaml");
const eemeli = require("yaml");
const seed = Number(arg("seed", "38"));
const count = Number(arg("count", "10000"));
const fixture = arg("fixture", null);
const reportFile = arg("report", null);

const parse = (text) => {
  try {
    return { ok: true, doc: pnpmYaml.load(text) };
  } catch {
    return { ok: false };
  }
};
const docs = yamlDocuments(seed, count);
const classes = new Map();
const note = (cls, i, extra = {}) => {
  const c = classes.get(cls) ?? { count: 0, examples: [] };
  c.count++;
  if (c.examples.length < 5) c.examples.push({ index: i, doc: docs[i], ...extra });
  classes.set(cls, c);
};
const expected = [];
docs.forEach((text, i) => {
  const p = parse(text);
  const pForm = p.ok ? yamlDocForm(p.doc) : null;
  expected.push(p.ok ? yamlDigest(pForm) : "R");
  const view = pnpmPlainView(text);
  if (view === null) {
    if (p.ok) note("hold: the hook holds a document the parser reads", i);
  } else if (view === "unmodeled") {
    note(p.ok ? "DISAGREE: the hook reads as plain a document whose lines it cannot place" : "parser refuses, the hook reads as plain (pnpm fails to read it)", i);
  } else if (!p.ok) note("parser refuses, the hook reads as plain (pnpm fails to read it)", i);
  else {
    const hForm = yamlDocForm(view);
    if (hForm !== pForm) note("DISAGREE: keys, nesting or a version value differ", i, { parser: pForm, hook: hForm });
    // A second YAML reader, for the record (not the parser pnpm runs).
    try {
      const other = yamlDocForm(eemeli.parse(text));
      if (other !== pForm) note("info: the yaml package reads this document differently from pnpm's parser", i);
    } catch {
      note("info: the yaml package refuses a document pnpm's parser reads", i);
    }
  }
  // .yarnrc.yml: the same text as a Yarn configuration file: the keys the hook reads are the parser's.
  const keys = configView(".yarnrc.yml", text);
  if (keys !== null && p.ok) {
    const want = p.doc && typeof p.doc === "object" && !Array.isArray(p.doc) ? Object.keys(p.doc).map((k) => k.toLowerCase()).sort() : [];
    const got = Object.keys(keys).sort();
    if (JSON.stringify(want) !== JSON.stringify(got)) note("DISAGREE: .yarnrc.yml keys differ", i, { parser: want, hook: got });
  }
});
const summary = {
  seed,
  count,
  refusedByParser: expected.filter((x) => x === "R").length,
  classes: Object.fromEntries([...classes].map(([k, v]) => [k, v.count])),
  disagreements: [...classes].filter(([k]) => k.includes("DISAGREE")).reduce((n, [, v]) => n + v.count, 0),
};
console.log(JSON.stringify(summary, null, 2));
if (reportFile) writeFileSync(reportFile, JSON.stringify({ summary, classes: Object.fromEntries(classes) }, null, 2));
if (fixture) {
  const holds = classes.get("hold: the hook holds a document the parser reads")?.count ?? 0;
  writeFileSync(fixture, `${JSON.stringify({ about: "Round 38 (B2): pnpm's YAML parser (@zkochan/js-yaml 0.0.11) on yamlDocuments(seed, count) from bench/hook-diff/yaml-gen.mjs, per document R (refused) or the digest of its form (yaml-compare.mjs); written by bench/hook-diff/yaml-diff.mjs.", seed, count, holds, expected: expected.join(" ") })}\n`);
}
