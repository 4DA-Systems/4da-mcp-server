// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B1): a seeded generator of small TOML documents built from the grammar's corners: bare,
 * basic-quoted and literal-quoted keys (dots, blanks, escapes, unicode, empty), dotted keys with
 * blanks around the dots, [table] and [[array of tables]] headers in every order, inline tables
 * nested three deep, arrays (multi-line, trailing commas, nested, mixed, comments inside), basic,
 * literal and multi-line strings with every escape and the line-ending backslash, numbers in and
 * out of TOML's grammar, booleans, dates and times, comments everywhere, CRLF and LF, a byte order
 * mark, duplicate and re-opened tables, and keys defined both as a table and as a value. A small
 * key vocabulary makes the table-definition rules collide often.
 */

import { rng } from "./rng.mjs";

export function tomlDocuments(seed, count) {
  const r = rng(seed);
  const docs = [];
  for (let i = 0; i < count; i++) docs.push(tomlDocument(r));
  return docs;
}

const BARE = ["a", "b", "c", "dependencies", "x-y", "_k", "1", "true", "inf", "0x1", "A1", "dev-dependencies", "version", "target", "uv", "tool"];
const QUOTED_INNER = ["a", "b", "x.y", "a b", "", "é", "dependencies", "cfg(target_feature = \"sse4.1\")", "six.path", "a\\tb", "a\\u00e9", "a\\U0001F600", "a\\\\b", "a\\\"b", "a\\x41", "a\\u12", "a\u0001b", "a\u007fb", "lint.extra", "tab\tin"];
const LITERAL_INNER = ["a", "x.y", "", "a\"b", "a\\b", "cfg(unix)", "c d", "é", "a\u0001b", "six.path"];

const QUOTED_OK = ["a", "b", "x.y", "a b", "", "é", "dependencies", "cfg(target_feature = \"sse4.1\")", "six.path", "a\\tb", "a\\u00e9", "lint.extra", "1", "true"];
const LITERAL_OK = ["a", "x.y", "", "a\"b", "a\\b", "cfg(unix)", "c d", "é", "six.path"];
function keyPart(r) {
  const k = r.int(40);
  if (k < 22) return r.pick(BARE);
  if (k < 33) return `"${r.chance(0.8) ? r.pick(QUOTED_OK) : r.pick(QUOTED_INNER)}"`;
  if (k < 39) return `'${r.chance(0.85) ? r.pick(LITERAL_OK) : r.pick(LITERAL_INNER)}'`;
  return r.pick(["a b", "é", "a.", ".a", "a..b", "-", "a$b", "''", '""', "'a", "\"a"]);
}
function key(r) {
  const n = r.chance(0.6) ? 1 : r.chance(0.7) ? 2 : 3;
  const parts = [];
  for (let i = 0; i < n; i++) parts.push(keyPart(r));
  const dot = () => r.pick([".", ".", ".", " . ", " .", ". ", "\t.\t"]);
  return parts.reduce((acc, p, i) => (i === 0 ? p : acc + dot() + p), "");
}

const ESC = ["\\b", "\\t", "\\n", "\\f", "\\r", '\\"', "\\\\", "\\u0041", "\\u00e9", "\\U0001F600", "\\uD800", "\\U00110000", "\\x41", "\\e", "\\a", "\\ ", "\\u004", "\\U0000004"];
const ESC_OK = ["\\b", "\\t", "\\n", "\\f", "\\r", '\\"', "\\\\", "\\u0041", "\\u00e9", "\\U0001F600"];
const RAW_OK = ["a", "b", "1.2.3", "^1.0", "x y", "é", "日本", "\t", "#", "'", "=", "[", "]", "{", "}", ",", ".", "😀", "\u0085", "\u2028"];
const RAW = ["a", "b", "1.2.3", "^1.0", "x y", "é", "日本", "\t", "#", "'", '"', "=", "[", "]", "{", "}", ",", ".", "\u0001", "\u007f", "\u0000", "\u001f", "\u0085", " ", "😀", "\\"];
function basicString(r) {
  let s = "";
  const n = r.int(4);
  for (let i = 0; i < n; i++) s += r.chance(0.3) ? (r.chance(0.85) ? r.pick(ESC_OK) : r.pick(ESC)) : r.chance(0.9) ? r.pick(RAW_OK) : r.pick(RAW);
  return `"${s.replace(/"/g, r.chance(0.9) ? '\\"' : '"')}"`;
}
function literalString(r) {
  let s = "";
  const n = r.int(4);
  for (let i = 0; i < n; i++) s += r.chance(0.9) ? r.pick(RAW_OK) : r.pick(RAW);
  return `'${r.chance(0.9) ? s.replace(/'/g, "") : s}'`;
}
function multilineBasic(r, nl) {
  const parts = [];
  const n = 1 + r.int(4);
  for (let i = 0; i < n; i++) {
    const k = r.int(10);
    if (k < 3) parts.push(r.pick(RAW).replace(/"/g, ""));
    else if (k < 5) parts.push(r.pick(ESC));
    else if (k < 7) parts.push(nl);
    else if (k < 8) parts.push(`\\${r.pick(["", " ", "  ", "\t"])}${nl}${r.pick(["", "  ", "\t", nl])}`);
    else if (k < 9) parts.push(r.pick(['"', '""', "'", "'''"]));
    else parts.push(r.pick(["a", "x = 1", "[t]", "# not a comment"]));
  }
  const open = r.chance(0.5) ? `"""${nl}` : '"""';
  const close = r.pick(['"""', '""""', '"""""', '""""""']);
  return `${open}${parts.join("")}${close}`;
}
function multilineLiteral(r, nl) {
  const parts = [];
  const n = 1 + r.int(4);
  for (let i = 0; i < n; i++) {
    const k = r.int(8);
    if (k < 3) parts.push(r.pick(RAW).replace(/'/g, ""));
    else if (k < 5) parts.push(nl);
    else if (k < 6) parts.push(r.pick(["'", "''", '"', "\\n"]));
    else parts.push(r.pick(["a", "b = 2", "\\", "# x"]));
  }
  const open = r.chance(0.5) ? `'''${nl}` : "'''";
  const close = r.pick(["'''", "''''", "'''''", "''''''"]);
  return `${open}${parts.join("")}${close}`;
}
const NUMBERS = ["0", "1", "-1", "+1", "42", "1_000", "1__0", "01", "00", "-0", "+0", "0x1F", "0xdead_beef", "0X1", "0o17", "0b101", "0b2", "0x", "+0x1", "1.5", "-1.5", "1.", ".5", "1e5", "1E-5", "1.5e+3", "1e", "1_0.5", "1.5_0", "1e1_0", "inf", "+inf", "-inf", "nan", "+nan", "-nan", "Inf", "NaN", "1.5.2", "9223372036854775808", "1e400", "-0.0", "0.1", "3.14159"];
const NUMBERS_OK = ["0", "1", "-1", "+1", "42", "1_000", "-0", "+0", "0x1F", "0xdead_beef", "0o17", "0b101", "1.5", "-1.5", "1e5", "1E-5", "1.5e+3", "1_0.5", "inf", "+inf", "-inf", "nan", "-nan", "1e400", "-0.0", "0.1", "3.14159", "9223372036854775808"];
const BOOLS = ["true", "false", "True", "FALSE", "tru", "falsey"];
const DATES = ["1979-05-27", "1979-05-27T07:32:00", "1979-05-27T07:32:00Z", "1979-05-27 07:32:00", "1979-05-27t07:32:00z", "1979-05-27T07:32:00.999999", "1979-05-27T07:32:00.5-07:00", "1979-05-27T07:32:00.1234567+05:30", "1979-05-27T00:32:00-00:00", "07:32:00", "07:32:00.25", "2021-02-29", "2020-02-29", "2021-02-30", "0000-01-01", "1979-13-01", "1979-05-27T24:00:00", "1979-05-27T07:32", "07:32", "1979-05-27  07:32:00", "1979-05-27T07:32:00+5:00", "1979-5-27"];
function scalar(r, nl) {
  const k = r.int(12);
  if (k < 3) return basicString(r);
  if (k < 5) return literalString(r);
  if (k < 6) return multilineBasic(r, nl);
  if (k < 7) return multilineLiteral(r, nl);
  if (k < 9) return r.chance(0.8) ? r.pick(NUMBERS_OK) : r.pick(NUMBERS);
  if (k < 10) return r.chance(0.9) ? r.pick(["true", "false"]) : r.pick(BOOLS);
  return r.chance(0.75) ? r.pick(DATES.slice(0, 12)) : r.pick(DATES);
}
function blank(r) {
  return r.pick(["", "", " ", "  ", "\t"]);
}
function comment(r) {
  return r.chance(0.9) ? r.pick(["# c", "#", "# x = 1", "# é", "#\t#", "# [t]"]) : r.pick(["#\u0001", "#\u007f", "#\u0000"]);
}
function arrayValue(r, depth, nl) {
  const n = r.int(4);
  const items = [];
  for (let i = 0; i < n; i++) items.push(value(r, depth + 1, nl));
  const multiline = r.chance(0.3);
  const sep = () => (multiline ? r.pick([`,${nl}  `, `, # c${nl}`, `,${nl}`, ", "]) : r.pick([", ", ",", " , "]));
  let body = items.reduce((acc, x, i) => (i === 0 ? x : acc + sep() + x), "");
  if (n > 0 && r.chance(0.25)) body += r.pick([",", ", ", `,${nl}`]);
  if (r.chance(0.05)) body += r.pick([",,", " x"]);
  return multiline ? `[${nl}  ${body}${nl}]` : `[${blank(r)}${body}${blank(r)}]`;
}
function inlineValue(r, depth, nl) {
  const n = r.int(4);
  const items = [];
  for (let i = 0; i < n; i++) items.push(`${key(r)}${r.pick([" = ", "=", " =", "= "])}${value(r, depth + 1, nl)}`);
  let body = items.join(r.pick([", ", ",", " , "]));
  if (n > 0 && r.chance(0.08)) body += ",";
  if (r.chance(0.04)) body = body.replace(", ", `,${nl}`);
  return `{${r.pick([" ", "", " "])}${body}${r.pick([" ", "", " "])}}`;
}
function value(r, depth, nl) {
  if (depth >= 3) return scalar(r, nl);
  const k = r.int(10);
  if (k < 6) return scalar(r, nl);
  if (k < 8) return arrayValue(r, depth, nl);
  return inlineValue(r, depth, nl);
}
function statement(r, nl) {
  const k = r.int(20);
  const tail = () => (r.chance(0.25) ? `${blank(r)} ${comment(r)}` : r.chance(0.1) ? blank(r) : "");
  if (k < 10) return `${blank(r)}${key(r)}${r.pick([" = ", "=", " =", "= ", "\t=\t"])}${value(r, 0, nl)}${tail()}`;
  if (k < 14) return `${blank(r)}[${r.pick(["", " "])}${key(r)}${r.pick(["", " "])}]${tail()}`;
  if (k < 17) return `${blank(r)}[[${r.pick(["", " "])}${key(r)}${r.pick(["", " "])}]]${tail()}`;
  if (k < 18) return comment(r);
  if (k < 19 || r.chance(0.6)) return blank(r);
  return r.pick(["[ [a]]", "[[a] ]", "[a", "a =", "= 1", "a = 1 b = 2", "[]", "[[]]", "a.b.c.d = 1", "key", "[a.b]\n[a]", "[a]\nb.c = 1\n[a.b]", "a = 1\n[a]"]);
}
function tomlDocument(r) {
  const crlf = r.chance(0.2);
  const nl = crlf ? "\r\n" : "\n";
  const n = 1 + r.int(6);
  const lines = [];
  for (let i = 0; i < n; i++) lines.push(statement(r, nl));
  let doc = lines.join(nl);
  if (r.chance(0.6)) doc += nl;
  if (r.chance(0.04)) doc = `﻿${doc}`;
  if (r.chance(0.02)) doc = doc.replace("\n", "\r");
  if (crlf) doc = doc.replace(/(?<!\r)\n/g, "\r\n");
  return doc;
}
