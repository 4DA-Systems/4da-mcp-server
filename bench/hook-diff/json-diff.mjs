// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B3): the package.json differential harness. Generates JSON texts (escaped and duplicate
 * keys, a byte order mark, unicode escapes, `__proto__` and `constructor` keys, numbers and nested
 * values in dependency positions) and compares the hook's reading of each dependency section
 * (npmView) with JSON.parse's: every entry the hook reads must be one JSON.parse gives, with the
 * same value, in the same section, and every registry-shaped entry JSON.parse gives must be read,
 * unless the hook holds the text. JSON.parse is what npm, pnpm and Yarn read package.json with.
 * Round 40 (F1): a generated class of texts that hold a key decoding to __proto__, constructor or
 * prototype at some depth, in plain and escaped spellings: pnpm puts a `__proto__` key on the
 * prototype (and installs what is under it) where JSON.parse reads an own key, so the two readers
 * disagree on every such text, and the hook must hold each one (PROTOTYPE_KEYS).
 *
 *   node bench/hook-diff/json-diff.mjs --seed 38 --count 5000
 */

import { npmView } from "../../plugin/hooks/manifest-edit.mjs";
import { rng } from "./rng.mjs";

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const KEYS = ["dependencies", "devDependencies", "depend\\u0065ncies", "dev\\u0044ependencies", "optionalDependencies", "peerDependencies", "__proto__", "constructor", "name", "version", "pnpm", "overrides", "toString", "hasOwnProperty"];
const NAMES = ["lodash", "\\u006codash", "@types/node", "@types\\/node", "semver", "__proto__", "constructor", "toString", "lo\\u0064ash", "a b", "", "LODASH", "lodash ", "\\ud83d\\ude00", "valueOf"];
const VALUES = ['"4.17.21"', '"^4.17.21"', '"4.17.\\u0032\\u0031"', '" 4.17.21 "', '"*"', '""', '"latest"', '"npm:lodash@4.17.21"', '"file:../x"', '"workspace:*"', "4", "4.17", "true", "null", "[]", "{}", '{"a":"1"}', '["4.17.21"]', '"~1.2"', '">=1 <2"', '"\\u003e=1"', '"next"', '"git+https://github.com/x/y.git"', "1e3", "-0"];

/** Round 40 (F1): the spellings of the three keys the class uses (escapes decode to the same key). */
const PROTOTYPE_SPELLINGS = ["__proto__", "__pro\\u0074o__", "\\u005f_proto__", "constructor", "construct\\u006fr", "prototype", "prot\\u006ftype"];
export function jsonDocuments(seed, count) {
  const r = rng(seed);
  const ws = () => r.pick(["", "", " ", "\n  ", "\t", "\r\n"]);
  const object = (keys, values, n) => {
    const items = [];
    for (let i = 0; i < n; i++) items.push(`${ws()}"${r.pick(keys)}"${ws()}:${ws()}${values()}`);
    return `{${items.join(",")}${ws()}}`;
  };
  const docs = [];
  for (let i = 0; i < count; i++) {
    const n = 1 + r.int(4);
    let doc = object(KEYS, () => (r.chance(0.8) ? object(NAMES, () => r.pick(VALUES), r.int(4)) : r.pick(VALUES)), n);
    if (r.chance(0.05)) doc = `﻿${doc}`;
    if (r.chance(0.03)) doc = doc.replace("}", ",}");
    // Round 40 (F1): the prototype class, at the top or one or two levels down.
    if (r.chance(0.2)) {
      const inner = object(SECTIONS, () => object(NAMES.slice(0, 3), () => r.pick(VALUES.slice(0, 3)), 1 + r.int(2)), 1);
      const key = r.pick(PROTOTYPE_SPELLINGS);
      const wrapped = r.pick([`"${key}":${inner}`, `"config":{"${key}":${inner}}`, `"dependencies":{"ms":"2.1.3","${key}":${inner}}`, `"a":[{"${key}":${inner}}]`]);
      doc = doc.replace(/^(\uFEFF?)\{/, `$1{${wrapped},`).replace(/,(\s*)\}$/, "$1}");
    }
    docs.push(doc);
  }
  return docs;
}

/** Round 40 (F1): whether a JSON text holds, at any depth, a key that decodes to one of the three names (JSON.parse makes each an own key). */
export function jsonHasPrototypeKey(text) {
  let doc;
  try {
    doc = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    return false;
  }
  const stack = [doc];
  while (stack.length > 0) {
    const v = stack.pop();
    if (v === null || typeof v !== "object") continue;
    for (const k of Object.keys(v)) {
      if (["__proto__", "constructor", "prototype"].includes(k) && !Array.isArray(v)) return true;
      stack.push(v[k]);
    }
  }
  return false;
}

/** The disagreements of one text, as class names (empty when none). */
export function jsonDisagreements(text) {
  let doc;
  try {
    doc = JSON.parse(text.replace(/^﻿/, ""));
  } catch {
    doc = undefined;
  }
  const view = npmView(text);
  if (view === null) return [];
  if (doc === undefined || doc === null || typeof doc !== "object" || Array.isArray(doc)) return view.length > 0 ? ["the hook reads entries from a text JSON.parse refuses or that is no object"] : [];
  // Round 40 (F1): pnpm reads such a text differently from JSON.parse: the hook must hold it.
  if (jsonHasPrototypeKey(text)) return ["the hook reads a text with a key a JavaScript reader takes as the prototype"];
  const out = [];
  for (const e of view) {
    if (!SECTIONS.includes(e.section)) continue;
    const sec = Object.hasOwn(doc, e.section) ? doc[e.section] : undefined;
    // (A value the hook reads as latest, "" or "*" among them, is compared by its section and name.)
    const same = (v) => (e.raw === "latest" ? true : v.trim() === String(e.raw).trim());
    const found = sec && typeof sec === "object" && Object.entries(sec).some(([k, v]) => typeof v === "string" && same(v) && (k === e.name || /^npm:/.test(v.trim())));
    if (!found) out.push("an entry the hook reads is not JSON.parse's (section, name or value)");
  }
  for (const s of SECTIONS) {
    const sec = Object.hasOwn(doc, s) ? doc[s] : undefined;
    if (!sec || typeof sec !== "object" || Array.isArray(sec)) continue;
    for (const [k, v] of Object.entries(sec)) {
      if (typeof v !== "string" || !/^\s*(?:[~^<>=v]|\d|\*|latest\s*$|npm:)/i.test(v)) continue;
      if (!view.some((e) => e.section === s && (e.name === k || /^npm:/.test(v.trim())))) out.push("a registry entry JSON.parse gives is not read");
    }
  }
  return out;
}

if (process.argv[1]?.endsWith("json-diff.mjs")) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(`--${name}`);
    return i >= 0 ? process.argv[i + 1] : fallback;
  };
  const docs = jsonDocuments(Number(arg("seed", "38")), Number(arg("count", "5000")));
  const classes = new Map();
  let held = 0;
  for (const d of docs) {
    if (npmView(d) === null) held++;
    for (const c of jsonDisagreements(d)) {
      const x = classes.get(c) ?? { count: 0, example: d };
      x.count++;
      classes.set(c, x);
    }
  }
  console.log(JSON.stringify({ count: docs.length, held, classes: Object.fromEntries(classes) }, null, 2));
}
