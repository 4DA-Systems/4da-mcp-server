// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B2): a seeded generator of small pnpm-workspace.yaml (and .yarnrc.yml) documents made of
 * the lines the hook might read as plain: quoted and unquoted keys and values holding quotes, `''`,
 * backslashes, colons, hashes, leading and trailing blanks and tabs, YAML's indicator characters
 * first (& * ! | > % @ and the backtick), `? ` keys, `- ` items, flow and block forms, multi-line
 * plain scalars, indentation variants, comments, CRLF, a byte order mark, `---` and `...`.
 */

import { rng } from "./rng.mjs";

export function yamlDocuments(seed, count) {
  const r = rng(seed);
  const docs = [];
  for (let i = 0; i < count; i++) docs.push(yamlDocument(r));
  return docs;
}

const TOP = ["catalog", "catalogs", "overrides", "packages", "packageExtensions", "configDependencies", "onlyBuiltDependencies", "shamefullyHoist", "registry", "'catalog'", '"overrides"', "catalog ", "npmRegistryServer", "enableTelemetry", "nodeLinker"];
const NAMES = ["semver", "react", "'@types/node'", '"@types/node"', "lodash@<4.17.21", "a>b", "'a''b'", '"a\\"b"', "a b", "x:y", "x#y", "? semver", "&a semver", "*a", "!!str semver", "'semver'", '"semver"', "1.0", "true", "~", "null", "<<", "@scope/pkg", "semver ", " semver", "-x", "%x", "`x"];
const VALUES = ["7.6.3", "^7.6.3", "'7.6.3'", '"7.6.3"', "'7.6.3'' || 7.5.1'", '"7.6.\\x33"', "'7.6.3' x", '"7.6.3" # c', "7.6.3 # c", "7.6.3# c", "7.6.3 #", "npm:semver@7.6.3", "'npm:semver@7.6.3'", "1.0", "7", "7.6", "1e3", "010", "0x1F", "true", "false", "yes", "~", "null", "", "'a: b'", "a: b", "a :b", "a#b", "&a 7.6.3", "*a", "!!str 7.6.3", "|", ">", "|-", "[7.6.3]", "{a: 1}", "`7.6.3`", "@7.6.3", "%7.6.3", "- 7.6.3", "? 7.6.3", ">=1 <2", "7.6.3\t", "\t7.6.3", "'a\\b'", '"a\'b"', "'a\"b'", "2024-01-01", "1:30", ".inf", "-.5", "workspace:*", "latest", "'it''s'", "\"\"", "''"];

function line(r, indent) {
  const pad = " ".repeat(indent) + (r.chance(0.03) ? "\t" : "");
  const k = r.int(20);
  const trail = r.chance(0.1) ? r.pick([" ", "  ", "\t", " # note", "\t# note", " #"]) : "";
  if (k < 12) return `${pad}${r.pick(NAMES)}:${r.pick([" ", " ", "  ", "\t"])}${r.pick(VALUES)}${trail}`;
  if (k < 15) return `${pad}${r.pick(NAMES)}:${trail}`;
  if (k < 18) return `${pad}- ${r.pick(VALUES.filter((v) => v !== ""))}${trail}`;
  if (k < 19) return `${pad}${r.pick(["# c", "#", "  # c"])}`;
  return `${pad}${r.pick(["-", "? x", ": y", "|| 7.5.1", "  continued", "...", "---", "x", "'a'", "[a, b]", "{a: 1}"])}`;
}

function block(r, lines, indent, depth) {
  const n = 1 + r.int(depth === 0 ? 3 : 4);
  for (let i = 0; i < n; i++) {
    const l = line(r, indent);
    lines.push(l);
    if (/:\s*(?:#.*)?$/.test(l) && depth < 3 && r.chance(0.7)) {
      const step = r.pick([2, 2, 2, 4, 1, 3]);
      const childIndent = r.chance(0.12) ? indent : indent + step;
      block(r, lines, childIndent, depth + 1);
    }
  }
}

function yamlDocument(r) {
  const lines = [];
  if (r.chance(0.05)) lines.push(r.pick(["---", "--- # doc", "%YAML 1.2\n---"]));
  const n = 1 + r.int(3);
  for (let i = 0; i < n; i++) {
    const top = r.pick(TOP);
    const k = r.int(10);
    if (k < 7) {
      lines.push(`${top}:${r.chance(0.1) ? " # section" : ""}`);
      block(r, lines, r.pick([2, 2, 2, 4, 1]), 1);
    } else if (k < 9) lines.push(`${top}: ${r.pick(VALUES)}`);
    else lines.push(`packages: ${r.pick(["[]", "['p/*']", "['p/*', \"apps/*\"]", "['p/*',]", "[p/*]", "['a''b']"])}`);
    if (r.chance(0.08)) lines.push(r.pick(["", "   ", "# c", "...", "---"]));
  }
  const nl = r.chance(0.15) ? "\r\n" : "\n";
  let doc = lines.join(nl) + (r.chance(0.8) ? nl : "");
  if (r.chance(0.03)) doc = `﻿${doc}`;
  return doc;
}
