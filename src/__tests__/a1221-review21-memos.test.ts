// SPDX-License-Identifier: Apache-2.0
/**
 * Review 21 (of b9536ac), claim 5: the two read-once memos give the same answers as the reads they replace.
 * Real yarn.lock files when they are present on this machine (read only), made-up `zq` lockfiles otherwise. No network.
 */

import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { yarnClassicIndex, yarnClassicVersions } from "../tools/upgrade-plan-runnable.js";
import { declaredInstalled } from "../tools/upgrade-plan-peers.js";
import { runWithCallBudget } from "../call-budget.js";

/** 7559e59's yarnClassicVersions, verbatim but for readText. */
function oldYarnClassicVersions(lockfile: string, name: string): string[] | null {
  let content: string | null;
  try {
    content = fs.readFileSync(lockfile, "utf-8");
  } catch {
    content = null;
  }
  if (content === null || /^__metadata:/m.test(content)) return null;
  const out = new Set<string>();
  for (const block of content.split(/\r?\n(?=\S)/)) {
    const first = block.split(/\r?\n/, 1)[0] ?? "";
    if (first.startsWith("#") || !first.trimEnd().endsWith(":")) continue;
    const specs = yarnHeaderSpecs(first);
    if (specs.some((s) => s.startsWith(`${name}@npm:`) || /@npm:/.test(s.slice(name.length + 1)))) return null;
    if (!specs.some((s) => s.startsWith(`${name}@`))) continue;
    const v = yarnBlockVersion(block);
    if (!v) return null;
    out.add(v);
  }
  return [...out];
}

const REAL = ["C:/4da-wt/audit-1219/r6-impl/p3/formik/yarn.lock", "C:/4da-wt/audit-1219/r6-impl/p3/formik/website/yarn.lock", "C:/4da-wt/audit-1219/r16-plan/fx/yc1/yarn.lock"].filter((f) => fs.existsSync(f));

const SYNTH = [
  "# yarn lockfile v1",
  "",
  'zq-a@^1.0.0, zq-a@^1.2.0:\n  version "1.2.3"\n  resolved "x"',
  'zq-b@^2.0.0:\n  version "2.0.0"',
  'zq-b@^1.0.0:\n  resolved "y"',
  '"@zq/c@^3.0.0":\n  version "3.1.0"',
  '"zq-aliasname@npm:zq-real@^1.0.0":\n  version "1.0.0"',
  'zq-d@^1.0.0, zq-d-two@^1.0.0:\n  version "1.0.1"',
  "",
].join("\n");

describe("review 21: yarnClassicIndex + yarnClassicVersions equal the per-row read of 7559e59", () => {
  it("for every name of every real and made-up yarn.lock, and for absent names", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r21m-"));
    const synth = path.join(dir, "yarn.lock");
    fs.writeFileSync(synth, SYNTH);
    let compared = 0;
    const diffs: string[] = [];
    try {
      for (const file of [...REAL, synth]) {
        const content = fs.readFileSync(file, "utf-8");
        const names = new Set<string>(["zq-absent", "a", "@", "zq-a", "zq-b", "@zq/c", "zq-aliasname", "zq-real", "zq-d", "zq-d-two", "zq-"]);
        for (const block of content.split(/\r?\n(?=\S)/)) {
          for (const spec of yarnHeaderSpecs(block.split(/\r?\n/, 1)[0] ?? "")) {
            const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
            if (at > 0) {
              names.add(spec.slice(0, at));
              names.add(spec.slice(0, at - 1)); // a prefix of a real name
            }
          }
        }
        const index = yarnClassicIndex(file);
        names.delete(""); // no row names an empty package
        for (const n of names) {
          const a = oldYarnClassicVersions(file, n);
          const b = yarnClassicVersions(index, n);
          compared++;
          const norm = (x: string[] | null) => (x === null ? null : [...x].sort());
          if (JSON.stringify(norm(a)) !== JSON.stringify(norm(b))) diffs.push(`${path.basename(path.dirname(file))} ${n}: old ${JSON.stringify(a)} new ${JSON.stringify(b)}`);
        }
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    console.log(`review21 memo: compared ${compared} (file, name) pairs over ${REAL.length} real yarn.lock files + 1 made-up; differences ${diffs.length}`);
    expect(diffs).toEqual([]);
  });
});

/** 7559e59's declaredInstalled, through the module as it is now but outside a call (callMemo computes every time). */
function lockOf(dir: string, zqv: string) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "package-lock.json");
  fs.writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { "zq-p": "^1.0.0" } }, "node_modules/zq-p": { version: zqv } } }));
  return file;
}

describe("review 21: declaredInstalled read once per call", () => {
  it("two lockfiles of the same name in two directories, in one call, then a changed lockfile in the next call, and a call that throws midway", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r21d-"));
    try {
      const a = lockOf(path.join(root, "a"), "1.0.0");
      const b = lockOf(path.join(root, "b"), "1.5.0");
      const outside = [declaredInstalled(a, path.join(root, "a"), "zq-p"), declaredInstalled(b, path.join(root, "b"), "zq-p")];
      expect(outside).toEqual(["1.0.0", "1.5.0"]);
      const inCall = await runWithCallBudget(Date.now(), async () => [declaredInstalled(a, path.join(root, "a"), "zq-p"), declaredInstalled(b, path.join(root, "b"), "zq-p"), declaredInstalled(a, path.join(root, "a"), "zq-p")]);
      expect(inCall).toEqual(["1.0.0", "1.5.0", "1.0.0"]);
      // A call that throws after reading a.
      await expect(
        runWithCallBudget(Date.now(), async () => {
          declaredInstalled(a, path.join(root, "a"), "zq-p");
          throw new Error("midway");
        }),
      ).rejects.toThrow("midway");
      // The lockfile changes between calls: the next call reads the new one.
      lockOf(path.join(root, "a"), "1.9.9");
      const next = await runWithCallBudget(Date.now(), async () => declaredInstalled(a, path.join(root, "a"), "zq-p"));
      expect(next).toBe("1.9.9");
      // Within one call, a change after the first read is not seen (a snapshot per call, as documented).
      const within = await runWithCallBudget(Date.now(), async () => {
        const first = declaredInstalled(a, path.join(root, "a"), "zq-p");
        lockOf(path.join(root, "a"), "2.0.0");
        return [first, declaredInstalled(a, path.join(root, "a"), "zq-p")];
      });
      expect(within).toEqual(["1.9.9", "1.9.9"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
