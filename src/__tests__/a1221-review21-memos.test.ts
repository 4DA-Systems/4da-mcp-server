// SPDX-License-Identifier: Apache-2.0
/**
 * Review 21 (of b9536ac), claim 5: the two read-once memos give the same answers as the reads they replace. Hermetic (P7):
 * made-up `zq` lockfiles the test writes itself. The reviewer's comparison over the real formik and yc1 yarn.lock files
 * (5,015 pairs, no difference) is recorded evidence in its output, not a suite test.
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

/**
 * A made-up yarn.lock of a few hundred entries with the header shapes real files have: several specs on one header,
 * scoped names (quoted), unquoted and quoted headers, `npm:` aliases, a name that is a prefix of another, an entry that
 * names no version; written with LF and with CRLF.
 */
function synthetic(): string[] {
  const blocks: string[] = ["# yarn lockfile v1", ""];
  for (let i = 0; i < 120; i++) {
    const name = i % 3 === 0 ? `@zq/s${i}` : `zq-p${i}`;
    const specs = [`${name}@^${1 + (i % 4)}.0.0`, ...(i % 5 === 0 ? [`${name}@~${1 + (i % 4)}.1.0`] : [])];
    const header = specs.map((x) => (x.startsWith("@") || i % 2 === 0 ? `"${x}"` : x)).join(", ");
    blocks.push(i % 37 === 0 ? `${header}:\n  resolved "https://zq.invalid/${i}.tgz"` : `${header}:\n  version "${1 + (i % 4)}.${i % 7}.0"\n  resolved "https://zq.invalid/${i}.tgz"`);
    // A second line of the same name for some.
    if (i % 4 === 0) blocks.push(`"${name}@^9.0.0":\n  version "9.${i % 3}.0"`);
  }
  for (let i = 0; i < 30; i++) {
    // A name and a longer name it is a prefix of; an alias whose folder name starts like a real name.
    blocks.push(`zq-pre${i}@^1.0.0:\n  version "1.0.${i}"`, `zq-pre${i}-fix@^1.0.0:\n  version "1.1.${i}"`);
    if (i % 3 === 0) blocks.push(`"zq-pre${i}-cjs@npm:zq-pre${i}@^1.0.0":\n  version "1.0.${i}"`);
    if (i % 5 === 0) blocks.push(`"zq-al${i}@npm:zq-p${i}@^1.0.0", zq-al${i}@^2.0.0:\n  version "2.0.0"`);
  }
  blocks.push("");
  const lf = blocks.join("\n");
  return [lf, lf.replace(/\n/g, "\r\n")];
}

describe("review 21: yarnClassicIndex + yarnClassicVersions equal the per-row read of 7559e59", () => {
  it("for every name of a made-up yarn.lock (LF and CRLF), names that are prefixes of others, and absent names", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r21m-"));
    let compared = 0;
    let nulls = 0;
    const diffs: string[] = [];
    try {
      synthetic().forEach((text, k) => {
        const file = path.join(dir, `yarn-${k}.lock`);
        fs.writeFileSync(file, text);
        const names = new Set<string>(["zq-absent", "a", "@", "zq-", "zq-p", "@zq/s"]);
        for (const block of text.split(/\r?\n(?=\S)/)) {
          for (const spec of yarnHeaderSpecs(block.split(/\r?\n/, 1)[0] ?? "")) {
            const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
            if (at > 0) {
              names.add(spec.slice(0, at));
              names.add(spec.slice(0, at - 1)); // a prefix of a real name
            }
          }
        }
        names.delete("");
        const index = yarnClassicIndex(file);
        for (const n of names) {
          const a = oldYarnClassicVersions(file, n);
          const b = yarnClassicVersions(index, n);
          compared++;
          if (a === null) nulls++;
          const norm = (x: string[] | null) => (x === null ? null : [...x].sort());
          if (JSON.stringify(norm(a)) !== JSON.stringify(norm(b))) diffs.push(`${k} ${n}: old ${JSON.stringify(a)} new ${JSON.stringify(b)}`);
        }
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(diffs).toEqual([]);
    expect(compared).toBeGreaterThan(500);
    expect(nulls).toBeGreaterThan(20);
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
