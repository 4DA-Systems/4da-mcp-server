// SPDX-License-Identifier: Apache-2.0
/**
 * Round 36: the contract narrowed. What the hook promises is its reading of an edit of a manifest
 * whose kind is on PROMISED_MANIFESTS and of a configuration file on CONFIG_FILES, its verdict
 * rules, the ledger guard, the failure rule and the bounds. Its reading of a command and of a
 * requirements file is best effort (L3): six independent checks in a row each found a spelling a
 * package manager's own parser accepts and the hook read differently. This pins the list, the
 * labels of THE CONTRACT's sentences, one edit of each promised kind, and the README's paragraph.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const SOURCE = readFileSync(join(ROOT, "plugin", "hooks", "manifest-edit.mjs"), "utf8");
const README = readFileSync(join(ROOT, "README.md"), "utf8");
const mod = hook as unknown as Record<string, unknown>;
const PROMISED = mod.PROMISED_MANIFESTS as readonly string[];

/** THE CONTRACT's sentences, as a1125-w2-hook-contract reads them. */
const SENTENCES = SOURCE.slice(SOURCE.indexOf(" * THE CONTRACT\n"), SOURCE.indexOf(" * NOTES ON HOW IT READS\n"))
  .split("\n")
  .map((l) => l.replace(/^ \*\s?/, ""))
  .filter((l) => !/^[A-Z ]+$/.test(l.trim()))
  .join(" ")
  .replace(/\s+/g, " ")
  .trim()
  .split(/(?<=\])\.(?:\s+|$)/)
  .map((s) => s.trim())
  .filter(Boolean);
const starting = (re: RegExp) => SENTENCES.filter((s) => re.test(s));

describe("PROMISED_MANIFESTS: the manifest kinds whose reading in an edit is promised", () => {
  it("is MANIFESTS without the requirements kind, frozen, and each is the kind manifestKind gives its own name", () => {
    expect([...PROMISED].sort()).toEqual([...(mod.MANIFESTS as Set<string>)].filter((m) => m !== "requirements.txt").sort());
    expect(Object.isFrozen(PROMISED)).toBe(true);
    const kind = mod.manifestKind as (p: string) => string | null;
    for (const name of PROMISED) expect(kind(`/p/${name}`), name).toBe(name);
    expect(PROMISED).not.toContain(kind("/p/requirements-dev.txt"));
    // go.work is read with go.mod's reader, so its edits are of a promised kind.
    expect(PROMISED).toContain(kind("/p/go.work"));
  });
});

describe("THE CONTRACT's labels after the narrowing", () => {
  it("states the scope once, and the reading of commands and of requirements files as best effort", () => {
    const scope = SENTENCES.filter((s) => s.startsWith("What it promises, the P sentences,"));
    expect(scope).toHaveLength(1);
    expect(scope[0]).toContain("PROMISED_MANIFESTS");
    expect(scope[0]).toContain("CONFIG_FILES");
    expect(scope[0]).toContain("is best effort, the L3 sentences");
    for (const label of [/^L3 \(commands\): /, /^L3 \(requirements files\): /, /^L3 \(advice\): /]) {
      const found = starting(label);
      expect(found, String(label)).toHaveLength(1);
      expect(found[0]).toMatch(/best effort|promises no/);
    }
    expect(starting(/^L3 \(commands\): /)[0]).toContain("it promises none of this for a command that a shell or a manager reads differently from the hook");
    expect(starting(/^L3 \(requirements files\): /)[0]).toContain("it promises none of this where an installer reads such a file differently from the hook");
  });
  it("no promise sentence names a table of the command readers or of the requirements reader", () => {
    const commandTables = ["NAMED_OPTIONS", "NPM_OPTIONS", "MANAGER_GLOBAL_OPTIONS", "SUBCOMMAND_PATHS", "NO_PACKAGE_SUBCOMMANDS", "RUNNER_FETCH_FORMS", "RUNNER_OPTIONS", "CONFIG_WRITE_VERBS", "FETCH_VERBS", "CONFIG_SOURCE_OPTIONS", "DATA_SPECS", "SINK_SPECS", "BUILDS_COMMAND", "ADVICE_VERBS", "VERBS", "REQUIREMENTS_INERT_OPTIONS", "REQUIREMENTS_DEPTH", "REQUIREMENTS_FILES"];
    const promises = starting(/^P[1-6]\b/);
    expect(promises.length).toBeGreaterThanOrEqual(20);
    for (const s of promises) for (const t of commandTables) expect(new RegExp(`(?<![A-Z_])${t}(?![A-Z_])`).test(s), `${t} in: ${s.slice(0, 60)}`).toBe(false);
    expect(starting(/^P4\b/)).toHaveLength(0);
    // The sentences that left the contract stand in the notes, under the label each carried.
    const notes = SOURCE.slice(SOURCE.indexOf(" * NOTES ON HOW IT READS\n"), SOURCE.indexOf("\nimport "));
    expect(notes).toContain("COMMANDS AND REQUIREMENTS FILES: WHAT THE HOOK DOES, BEST EFFORT (round 36)");
    expect(notes.match(/^ \* - \(was [PL][1-6]\) /gm)).toHaveLength(22);
  });
});

describe("one edit of each promised kind: a release with an avoid on record is denied, one with no answer is denied, a proceed goes ahead", () => {
  let s: Sandbox;
  beforeEach(() => {
    s = sandbox();
  });
  afterEach(() => s.dispose());
  const rows: Array<{ kind: string; ecosystem: string; pkg: string; version: string; text: (v: string) => string }> = [
    { kind: "package.json", ecosystem: "npm", pkg: "lodash", version: "4.17.20", text: (v) => `{"name":"x","version":"1.0.0","dependencies":{"lodash":"${v}"}}\n` },
    { kind: "Cargo.toml", ecosystem: "crates.io", pkg: "regex", version: "1.5.4", text: (v) => `[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nregex = "=${v}"\n` },
    { kind: "pyproject.toml", ecosystem: "PyPI", pkg: "black", version: "24.1.0", text: (v) => `[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["black==${v}"]\n` },
    { kind: "go.mod", ecosystem: "Go", pkg: "golang.org/x/text", version: "v0.3.0", text: (v) => `module example.test/x\n\ngo 1.21\n\nrequire golang.org/x/text ${v}\n` },
    { kind: "pnpm-workspace.yaml", ecosystem: "npm", pkg: "lodash", version: "4.17.20", text: (v) => `packages:\n  - 'packages/*'\ncatalog:\n  lodash: ${v}\n` },
  ];
  it("the rows cover PROMISED_MANIFESTS", () => {
    expect(rows.map((r) => r.kind).sort()).toEqual([...PROMISED].sort());
  });
  it.each(rows)("$kind", ({ kind, ecosystem, pkg, version, text }) => {
    const path = join(s.project, kind);
    // No answer on record.
    const none = s.write(path, text(version));
    expect(none.decision, none.text).toBe("deny");
    s.ledger([{ ecosystem, package: pkg, version, verdict: "avoid", reason: "test avoid" }]);
    const avoid = s.write(path, text(version));
    expect(avoid.decision, avoid.text).toBe("deny");
    expect(avoid.text).toContain("avoid");
    s.ledger([{ ecosystem, package: pkg, version, verdict: "proceed" }]);
    const proceed = s.write(path, text(version));
    expect(proceed.decision, proceed.text).toBe("allow");
  });
});

describe("README, The guard hook: what is promised and what is best effort", () => {
  const section = README.slice(README.indexOf("## The guard hook"), README.indexOf("## Standalone vs. Full Mode"));
  const paragraph = section.split("\n").find((l) => l.startsWith("**What is promised, and what is best effort.**")) ?? "";
  it("names each promised manifest kind and each configuration file, and says commands and requirements files are best effort", () => {
    expect(paragraph).not.toBe("");
    for (const name of PROMISED) expect(paragraph, name).toContain(`\`${name}\``);
    expect(paragraph).toContain("`go.work`");
    for (const c of mod.CONFIG_FILES as Array<{ name: string; folder?: string }>) expect(paragraph, c.name).toContain(`\`${c.folder ? `${c.folder}/` : ""}${c.name}\``);
    expect(paragraph).toContain("Its reading of shell commands (`npm install x@1.2.3`, `pip install -r requirements.txt`) and of requirements files is best effort.");
    expect(paragraph).not.toContain("`requirements.txt`,");
    expect(section).toContain("its reading of both is best effort, as said at the top of this section");
  });
  it("the paragraph stands before the first rule of the section", () => {
    expect(section.indexOf("**What is promised, and what is best effort.**")).toBeGreaterThan(0);
    expect(section.indexOf("**What is promised, and what is best effort.**")).toBeLessThan(section.indexOf("**How a version is cleared.**"));
  });
});
