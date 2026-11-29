// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B4): a seeded generator of small go.mod and go.work files: line and block forms,
 * comments in every place, quoted and raw-string paths and versions, `// indirect`, upper-case
 * path elements, pseudo-versions and +incompatible, replacements by a folder and by a module
 * version, exclude, retract, tool, ignore, godebug and unknown directives, blank variants, CRLF.
 */

import { rng } from "./rng.mjs";

const PATHS = ["rsc.io/quote", "golang.org/x/text", "github.com/BurntSushi/toml", "github.com/Azure/go-autorest", "example.com/a", "example.com/a/v2", "gopkg.in/yaml.v3", "example.com/Upper/Case", "k8s.io/api", "example", "Example.com/x", "example.com/a b", "example.com/a//b"];
const VERSIONS = ["v1.5.2", "v0.14.0", "v1.3.2", "v14.2.0+incompatible", "v0.0.0-20240101120000-abcdef123456", "v2.0.0", "v3.0.1", "v1.0.0-rc.1", "latest", "master", "v1", "v1.2", "1.2.3", "v1.2.3//x", "v1.2.3 // indirect"];
const quote = (r, s) => (r.chance(0.1) ? `"${s}"` : r.chance(0.05) ? `\`${s}\`` : r.chance(0.02) ? `"${s.replace("/", "\\/")}"` : s);
const blank = (r) => r.pick([" ", " ", "\t", "  ", " \t"]);
const comment = (r) => (r.chance(0.2) ? `${blank(r)}${r.pick(["// indirect", "//indirect", "// c", "// indirect; x", "//", "// \"q"])}` : "");

const GOOD_VERSIONS = VERSIONS.slice(0, 8);
const GOOD_PATHS = PATHS.slice(0, 9);
function requirement(r) {
  return `${quote(r, r.chance(0.85) ? r.pick(GOOD_PATHS) : r.pick(PATHS))}${blank(r)}${quote(r, r.chance(0.8) ? r.pick(GOOD_VERSIONS) : r.pick(VERSIONS))}${comment(r)}`;
}
function replacement(r) {
  const old = `${quote(r, r.pick(PATHS))}${r.chance(0.3) ? `${blank(r)}${r.pick(VERSIONS)}` : ""}`;
  const target = r.chance(0.5) ? r.pick(["./local", "../fork", "/abs/x", "C:\\x", ".\\win", "../a b", "./", "x"]) : `${quote(r, r.pick(PATHS))}${blank(r)}${quote(r, r.pick(VERSIONS))}`;
  return `${old}${blank(r)}=>${blank(r)}${target}${comment(r)}`;
}
function block(r, verb, item) {
  const n = r.int(4);
  const lines = [];
  for (let i = 0; i < n; i++) lines.push(`${r.pick(["\t", "    ", "", " "])}${item(r)}`);
  if (r.chance(0.15)) lines.push(r.pick(["\t// a comment", "", "\t)", "\t("]));
  const open = r.pick([`${verb} (`, `${verb}(`, `${verb}  (`, `${verb} ( // c`]);
  return n === 0 && r.chance(0.5) ? `${verb} ()` : `${open}\n${lines.join("\n")}\n)`;
}
function directive(r, work) {
  const k = r.int(22);
  if (k < 4) return `require${blank(r)}${requirement(r)}`;
  if (k < 7) return block(r, "require", requirement);
  if (k < 9) return `replace${blank(r)}${replacement(r)}`;
  if (k < 10) return block(r, "replace", replacement);
  if (k < 11) return `go${blank(r)}${r.pick(["1.21", "1.22.3", "1.24", "1.24.4", "1.23rc1", "1.99", "1.21.0"])}${comment(r)}`;
  if (k < 12) return `toolchain${blank(r)}${r.pick(["go1.24.4", "go1.21.0", "default", "go1.99.0"])}`;
  if (k < 13) return `exclude${blank(r)}${requirement(r)}`;
  if (k < 14) return `retract${blank(r)}${r.pick(["v1.0.0", "[v1.0.0, v1.1.0]", "v0.1.0 // oops"])}`;
  if (k < 15) return `tool${blank(r)}${r.pick(PATHS)}`;
  if (k < 16) return `ignore${blank(r)}${r.pick(["./vendored", "x"])}`;
  if (k < 17) return `godebug${blank(r)}${r.pick(["default=go1.21", "panicnil=1"])}`;
  if (k < 18) return work ? `use${blank(r)}${r.pick(["./a", "../b", "."])}` : `// ${r.pick(["require x v1", "c"])}`;
  if (k < 19 && r.chance(0.3)) return r.pick(["unknown x", "Require rsc.io/quote v1.5.2", "rsc.io/quote v1.5.2", ")", "require", "require rsc.io/quote v1.5.2 extra", "module other.example/m"]);
  if (k < 20) return r.chance(0.5) ? "" : `require${blank(r)}${requirement(r)}`;
  if (k < 21) return block(r, "exclude", requirement);
  return block(r, r.pick(["tool", "retract", "godebug", "ignore"]), () => r.pick(["golang.org/x/tools/cmd/stringer", "v1.0.0", "panicnil=1", "./x"]));
}

export function goDocuments(seed, count) {
  const r = rng(seed);
  const docs = [];
  for (let i = 0; i < count; i++) {
    const work = r.chance(0.15);
    const lines = work ? [`go ${r.pick(["1.21", "1.24"])}`] : [`module${blank(r)}${r.pick(["example.com/m", "\"example.com/m\"", "m"])}`];
    if (!work && r.chance(0.7)) lines.push(`go ${r.pick(["1.21", "1.22", "1.24", "1.24.4"])}`);
    const n = 1 + r.int(5);
    for (let j = 0; j < n; j++) lines.push(directive(r, work));
    let doc = lines.join("\n") + (r.chance(0.8) ? "\n" : "");
    if (r.chance(0.15)) doc = doc.replace(/\n/g, "\r\n");
    docs.push({ work, text: doc });
  }
  return docs;
}
