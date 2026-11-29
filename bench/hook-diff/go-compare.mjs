// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B4): the one form both sides of the go.mod / go.work comparison are put in: the
 * requirements, the module versions replacements name, the replacements by a local folder (the
 * module and version they replace), the go and toolchain lines, and how many exclude, tool and
 * ignore lines there are, each list sorted.
 */

import { createHash } from "node:crypto";

const sorted = (list) => [...list].sort();

/** The form of `go mod edit -json` / `go work edit -json` output. */
export function goFormOfJson(j) {
  const requires = (j.Require ?? []).map((x) => `${x.Path} ${x.Version}`);
  const replaced = [];
  const local = [];
  for (const x of j.Replace ?? []) {
    if (x.New.Version) replaced.push(`${x.New.Path} ${x.New.Version}`);
    else local.push(`${x.Old.Path} ${x.Old.Version ?? "*"}`);
  }
  const runtime = [];
  if (j.Go) runtime.push(`go ${j.Go}`);
  if (j.Toolchain) runtime.push(`toolchain ${j.Toolchain}`);
  const unread = { exclude: (j.Exclude ?? []).length, tool: (j.Tool ?? []).length, ignore: (j.Ignore ?? []).length };
  return JSON.stringify({ requires: sorted(requires), replaced: sorted(replaced), local: sorted(local), runtime: sorted(runtime), unread });
}

/** The form of the hook's goView. */
export function goFormOfView(v, work = false) {
  const requires = v.requires.filter((r) => r.kind === "require").map((r) => `${r.name} ${r.spec}`);
  const replaced = v.requires.filter((r) => r.kind === "replace").map((r) => `${r.name} ${r.spec}`);
  const local = v.local.map((l) => `${l.name} ${l.version ?? "*"}`);
  // The go command keeps one of two same lines (a tool or exclude given twice).
  const count = (k) => new Set(v.unread.filter((l) => l.split(" ")[0] === k)).size;
  // `go work edit -json` (go 1.24.4) prints no toolchain line: a go.work's is compared on the go line only.
  const runtime = work ? v.runtime.filter((l) => !l.startsWith("toolchain ")) : v.runtime;
  return JSON.stringify({ requires: sorted(requires), replaced: sorted(replaced), local: sorted(local), runtime: sorted(runtime), unread: { exclude: count("exclude"), tool: count("tool"), ignore: count("ignore") } });
}

export function goDigest(text) {
  return createHash("sha256").update(text).digest("base64url").slice(0, 12);
}
