// SPDX-License-Identifier: Apache-2.0
/**
 * Repository gates. Run in CI and by `pnpm run check`.
 *
 * These came with the server from the 4DA monorepo, where they ran over its
 * `mcp-4da-server/` folder:
 *
 *   1. SPDX header. Every source file under src/, scripts/, plugin/ and bench/ declares
 *      Apache-2.0, the package's licence. The desktop app is FSL-1.1, so a file
 *      copied across without its header would carry the wrong terms.
 *   2. Retired claims (4DA AD-030). The product promise "gets sharper every
 *      day" and its family were retired as unmeasurable, and the mechanism
 *      behind "learns from your activity" no longer exists. None of them may
 *      reappear in shipped text. `retired-ok: <reason>` on the line or the one
 *      above allows quoting one as history.
 *   3. REMOVE BY markers. `REMOVE BY YYYY-MM-DD` puts an expiry on temporary
 *      code; a marker on or past its date fails.
 *   4. pnpm settings location. pnpm 11 stops reading the `pnpm` field of
 *      package.json and silently dropped every security override in it (the
 *      CI audit step, issue #9). Overrides and the build allowlist live in
 *      pnpm-workspace.yaml, which pnpm 10 and 11 both read; package.json must
 *      not carry a `pnpm` field, and the workspace file must hold overrides.
 *   5. No array spread into a call. `x.push(...items)`, `x.splice(i, n, ...items)`, `Math.max(...values)` and
 *      `String.fromCharCode(...codes)` put every element on the stack and throw
 *      "Maximum call stack size exceeded" past ~100,000 elements (a 150,000-entry
 *      pnpm lockfile did, pre-publish round 7). Server code uses pushAll / maxOf
 *      (src/array-utils.ts). Tests are exempt.
 *   6. Corpus-gated suites run where the corpus is. A test file that reads the
 *      conformance corpus skips without it, and only ci.yml's `conformance` job
 *      and release.yml's `verify` job fetch it: each such file must be named in
 *      the conformance job, and both jobs must require the corpus and check the
 *      report (scripts/ci-gates.mjs). Two corpus tests ran in no job until this.
 *   7. Mutants still apply. Each mutant in scripts/mutation/mutations.mjs names exact text in a
 *      source file; a change that moves or rewrites that text must update the mutant with it
 *      (the same check as `node scripts/mutation/run.mjs --check`; it reads files only).
 *   8. No raw control character. A source file or a top-level document holds no byte below
 *      U+0020 other than tab, line feed and carriage return, and no U+007F: write the escape
 *      (`\u0000`). A write that interpreted escapes put three NUL bytes in a template literal
 *      of `src/live/held-dependencies.ts` (6.5.1 candidate): the string was the same, but git
 *      and grep treat such a file as binary, so its diffs stop being reviewable.
 *   9. Dependencies are exact versions. What `npm install @4da/mcp-server` puts on a user's machine
 *      is resolved on that machine, from the ranges in package.json and in each dependency's own
 *      package.json, at install time. With caret ranges, a fresh install on 2026-12-19 took
 *      @modelcontextprotocol/server 2.6.0, core 2.6.0 and node 2.1.3, each 1.1 days old: releases
 *      this server's own dependency_check answers `wait` for, and that no run of the suite had
 *      seen (the lockfile held 2.5.0 and 2.1.2). Every production dependency is written as the
 *      exact version the lockfile resolves, and every package of the production tree is listed,
 *      the ones other dependencies bring included, so npm has no range left to resolve: the
 *      install smoke (scripts/smoke-installed.mjs) fails when the installed tree is anything else.
 *  10. The launcher starts this version. plugin/launch.mjs is what the plugin and the Gemini extension
 *      start the server with: every pin of the package in it is package.json's version.
 *      a1227-launcher.test.ts holds its whole text to src/launcher.ts.
 *
 * Exit 1 on any finding.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { corpusGatedTests, workflowGateFindings } from "./ci-gates.mjs";
import { listFindings } from "./mutation/lib.mjs";
import { mutations } from "./mutation/mutations.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const rel = (p) => relative(root, p).replaceAll("\\", "/");
const findings = [];

function walk(dir, keep) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "node_modules" || name === "dist" ? [] : walk(p, keep);
    return keep(p) ? [p] : [];
  });
}
const sources = [
  ...walk(join(root, "src"), (p) => /\.(ts|mts|js|mjs)$/.test(p)),
  ...walk(join(root, "scripts"), (p) => /\.(mjs|cjs|js)$/.test(p)),
  ...walk(join(root, "plugin"), (p) => /\.(mjs|cjs|js)$/.test(p)),
  // bench/*/tasks and runs are generated task projects and run copies, never committed.
  ...walk(join(root, "bench"), (p) => /\.(mjs|cjs|js)$/.test(p) && !/[\\/](tasks|runs)[\\/]/.test(p)),
];

// 1. SPDX header ---------------------------------------------------------------
for (const file of sources) {
  const head = readFileSync(file, "utf8").split("\n").slice(0, 3).join("\n");
  if (!head.includes("SPDX-License-Identifier: Apache-2.0")) {
    findings.push(`${rel(file)}: missing "// SPDX-License-Identifier: Apache-2.0" in its first lines`);
  }
}

// 2. Retired claims ------------------------------------------------------------
const RETIRED = [
  /gets?\s+sharper\s+every\s+day/i,
  /sharper\s+every\s+day/i,
  /learns?\s+from\s+how\s+you\s+engage/i,
  /compound\s+intelligence/i,
  /intelligence\s+(that\s+)?compounds/i,
  /behaviou?r(al)?\s+learning/i,
  /compounds?\s+over\s+time/i,
  /(scoring|model|system)\s+(gets|becomes)\s+(smarter|sharper|more\s+accurate)\s+(over\s+time|with\s+use|every)/i,
  /(learns?|learning)\s+from\s+your\s+(activity|activities|interactions?|behaviou?r)/i,
  /will\s+learn\s+from\s+your/i,
  /train(s|ing)?\s+the\s+system/i,
  /teach(es|ing)?\s+the\s+system/i,
  /system\s+(learns|is\s+learning)\s+from\s+you/i,
  /sharpen(s|ing)?\s+future\s+scoring/i,
  /helps?\s+4DA\s+learn\s+user\s+preferences/i,
  /learn(ed)?\s+preferences?\s+from\s+past\s+interactions/i,
  /learned\s+preferences?\s+from\s+user\s+behaviou?r/i,
];
const shipped = [
  join(root, "README.md"),
  join(root, "server.json"),
  join(root, "plugin", ".claude-plugin", "plugin.json"),
  join(root, "package.json"),
  ...walk(join(root, "src"), (p) => /\.ts$/.test(p) && !p.replaceAll("\\", "/").includes("/__tests__/")),
];
for (const file of shipped) {
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, i) => {
    if (/retired-ok:/.test(line) || (i > 0 && /retired-ok:/.test(lines[i - 1]))) return;
    const hit = RETIRED.find((re) => re.test(line));
    if (hit) findings.push(`${rel(file)}:${i + 1}: retired claim (AD-030) matches ${hit}`);
  });
}

// 3. REMOVE BY markers ---------------------------------------------------------
const today = process.env.REMOVE_BY_TODAY ?? new Date().toISOString().slice(0, 10);
for (const file of sources) {
  readFileSync(file, "utf8")
    .split("\n")
    .forEach((line, i) => {
      const m = line.match(/REMOVE BY (\d{4})[-/](\d{2})[-/](\d{2})/);
      if (m && `${m[1]}-${m[2]}-${m[3]}` <= today) {
        findings.push(`${rel(file)}:${i + 1}: REMOVE BY ${m[1]}-${m[2]}-${m[3]} has passed — delete the code or move the date with a reason`);
      }
    });
}

// 4. pnpm settings location -----------------------------------------------------
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const pnpmMajor = Number((pkg.packageManager ?? "").match(/^pnpm@(\d+)/)?.[1] ?? NaN);
if (!Number.isFinite(pnpmMajor)) {
  findings.push('package.json: "packageManager" must pin pnpm (CI and contributors install with it)');
}
if (pkg.pnpm !== undefined) {
  findings.push(
    'package.json: a "pnpm" field. pnpm 11 ignores it (dropping overrides and the build allowlist); put those settings in pnpm-workspace.yaml.',
  );
}
// 9. Dependencies are exact versions --------------------------------------------
for (const [name, spec] of Object.entries(pkg.dependencies ?? {})) {
  if (typeof spec !== "string" || !/^\d+\.\d+\.\d+$/.test(spec)) {
    findings.push(`package.json: dependency ${name} is "${spec}", not an exact version. A range is resolved on the user's machine at install time, to a release the suite never ran against; write the version the lockfile resolves.`);
  }
}
for (const field of ["optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"]) {
  if (pkg[field] !== undefined) findings.push(`package.json: a "${field}" field. The install smoke holds the installed tree to "dependencies"; a package installed any other way is not held to a version.`);
}
const workspace = readFileSync(join(root, "pnpm-workspace.yaml"), "utf8");
if (!/^overrides:[ \t]*\r?\n[ \t]+\S/m.test(workspace)) {
  findings.push("pnpm-workspace.yaml: no `overrides:` block. The security overrides must live there (pnpm 10 and 11 read it).");
}

// 5. No array spread into a call ---------------------------------------------
const SPREAD_CALL = /\.(push|unshift)\(\s*\.\.\.|\.splice\([^()]*,\s*\.\.\.|Math\.(max|min)\(\s*\.\.\.|String\.from(CharCode|CodePoint)\(\s*\.\.\./;
for (const file of walk(join(root, "src"), (p) => /\.ts$/.test(p) && !p.replaceAll("\\", "/").includes("/__tests__/"))) {
  readFileSync(file, "utf8")
    .split("\n")
    .forEach((line, i) => {
      if (/^\s*(\*|\/\/|\/\*)/.test(line)) return; // a comment naming the pattern
      if (SPREAD_CALL.test(line)) findings.push(`${rel(file)}:${i + 1}: array spread into a call overflows the stack on a large array; use pushAll / maxOf (src/array-utils.ts)`);
    });
}

// 6. Corpus-gated suites run where the corpus is --------------------------------
const gated = corpusGatedTests(root);
if (gated.length === 0) findings.push("src/__tests__: no test file reads the conformance corpus (FOURDA_CONFORMANCE_DIR), so gate 6 checks nothing");
findings.push(
  ...workflowGateFindings({
    ci: readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8"),
    release: readFileSync(join(root, ".github", "workflows", "release.yml"), "utf8"),
    gated,
  }),
);

// 7. Mutants still apply ---------------------------------------------------------
findings.push(...listFindings(mutations, root));

// 8. No raw control character ------------------------------------------------------
const isControl = (code) => (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f;
const firstControl = (line) => {
  for (let i = 0; i < line.length; i++) if (isControl(line.charCodeAt(i))) return i;
  return -1;
};
const documents = readdirSync(root).filter((name) => /\.(md|json|ya?ml)$/.test(name)).map((name) => join(root, name));
const readable = [...new Set([...sources, ...walk(join(root, "src"), (p) => /\.(ts|mts)$/.test(p)), ...documents])];
for (const file of readable) {
  readFileSync(file, "utf8")
    .split("\n")
    .forEach((line, i) => {
      const at = firstControl(line);
      if (at >= 0) {
        const code = line.charCodeAt(at).toString(16).padStart(4, "0");
        findings.push(`${rel(file)}:${i + 1}: raw control character U+${code.toUpperCase()} at column ${at + 1}; write it as an escape (\\u${code})`);
      }
    });
}

// 10. The launcher starts this version --------------------------------------------
const pins = [...readFileSync(join(root, "plugin", "launch.mjs"), "utf8").matchAll(/@4da\/mcp-server@([^\s"]+)/g)].map((m) => m[1]);
if (pins.length !== 1 || pins[0] !== pkg.version) {
  findings.push(`plugin/launch.mjs: it starts @4da/mcp-server@${pins.join(", ") || "(no version)"}, and package.json is ${pkg.version}`);
}

if (findings.length) {
  console.error(`check-repo: ${findings.length} finding(s)\n  ${findings.join("\n  ")}`);
  process.exit(1);
}
console.log(`check-repo: OK (${sources.length} source files, ${shipped.length} shipped text files, ${gated.length} corpus-gated test files, ${mutations.length} mutants that apply)`);
