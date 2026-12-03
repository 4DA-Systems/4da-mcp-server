// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B4): the go.mod / go.work differential harness. Generates files (go-gen.mjs), reads each
 * with the go command (`go mod edit -json` or `go work edit -json` in a folder of its own under
 * `--work`, GOTOOLCHAIN=local, GOPROXY=off, GOENV=off: it reads the one file and fetches nothing)
 * and with the hook (goView), and counts the disagreements: a file the hook reads whose
 * requirements, replacements, go and toolchain lines or exclude / tool / ignore lines the go
 * command reads differently. `--fixture` writes the replay fixture.
 *
 *   node bench/hook-diff/go-diff.mjs --work <scratch folder> --seed 38 --count 3000 [--fixture <file>]
 */

import { execFile } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { goView } from "../../plugin/hooks/manifest-edit.mjs";
import { goDigest, goFormOfJson, goFormOfView } from "./go-compare.mjs";
import { goDocuments } from "./go-gen.mjs";

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
};
const work = arg("work", null);
if (!work) throw new Error("--work <folder> is required (a scratch folder the files are written in)");
const seed = Number(arg("seed", "38"));
const count = Number(arg("count", "3000"));
const fixture = arg("fixture", null);
const reportFile = arg("report", null);

const env = { ...process.env, GOTOOLCHAIN: "local", GOPROXY: "off", GOENV: "off", GOFLAGS: "", GOWORK: "off", GOPATH: join(work, "gopath"), GOMODCACHE: join(work, "gopath", "mod"), GOCACHE: join(work, "gocache") };
const goRead = (doc, i) =>
  new Promise((done) => {
    const dir = join(work, `g${i}`);
    mkdirSync(dir, { recursive: true });
    const name = doc.work ? "go.work" : "go.mod";
    writeFileSync(join(dir, name), doc.text);
    const args = doc.work ? ["work", "edit", "-json"] : ["mod", "edit", "-json"];
    execFile("go", args, { cwd: dir, env: doc.work ? { ...env, GOWORK: join(dir, "go.work") } : env, encoding: "utf8", timeout: 30_000 }, (error, stdout) => {
      rmSync(dir, { recursive: true, force: true });
      if (error) return done(null);
      try {
        done(JSON.parse(stdout));
      } catch {
        done(null);
      }
    });
  });

const docs = goDocuments(seed, count);
const results = new Array(docs.length);
let next = 0;
await Promise.all(
  Array.from({ length: 8 }, async () => {
    while (next < docs.length) {
      const i = next++;
      results[i] = await goRead(docs[i], i);
    }
  }),
);
const classes = new Map();
const note = (cls, i, extra = {}) => {
  const c = classes.get(cls) ?? { count: 0, examples: [] };
  c.count++;
  if (c.examples.length < 5) c.examples.push({ index: i, doc: docs[i].text, ...extra });
  classes.set(cls, c);
};
const expected = docs.map((d, i) => {
  const j = results[i];
  const goForm = j ? goFormOfJson(j) : null;
  const view = goView(d.text);
  if (view === null) {
    if (j) note("hold: the hook holds a file the go command reads", i);
  } else if (!j) note("the go command refuses, the hook reads (go fails on it)", i);
  else {
    const hookForm = goFormOfView(view, d.work);
    if (hookForm !== goForm) note("DISAGREE: the go command reads it differently", i, { go: goForm, hook: hookForm });
  }
  return goForm === null ? "R" : goDigest(goForm);
});
const summary = {
  seed,
  count,
  refusedByGo: expected.filter((x) => x === "R").length,
  classes: Object.fromEntries([...classes].map(([k, v]) => [k, v.count])),
  disagreements: [...classes].filter(([k]) => k.includes("DISAGREE")).reduce((n, [, v]) => n + v.count, 0),
};
console.log(JSON.stringify(summary, null, 2));
if (reportFile) writeFileSync(reportFile, JSON.stringify({ summary, classes: Object.fromEntries(classes) }, null, 2));
if (fixture) {
  const holds = classes.get("hold: the hook holds a file the go command reads")?.count ?? 0;
  writeFileSync(fixture, `${JSON.stringify({ about: "Round 38 (B4): go mod edit -json / go work edit -json (go 1.24.4) on goDocuments(seed, count) from bench/hook-diff/go-gen.mjs, per file R (refused) or the digest of its form (go-compare.mjs); written by bench/hook-diff/go-diff.mjs.", seed, count, holds, expected: expected.join(" ") })}\n`);
}
