// SPDX-License-Identifier: Apache-2.0
/**
 * The readers of 6.7.2 for the settings files that are TOML, kept as a second lock: what they withhold stays withheld.
 *
 * They go line by line and take a broken line as it comes. The path reader that took their place (registry-spellings.ts) reads
 * what a file says as its tool does, which they did not; but a file with a slip in it says nothing to its tool, and there one
 * character could send a name that 6.7.2 had withheld. Rule after rule was written to see such a name in the text, and each
 * left a form out (four independent looks, 2026-12-30). These readers are not rules like it: they are the thing itself.
 *
 * They only ever withhold more: a package they find a source for is withheld in any file, a Pipfile's by its `[[source]]` too,
 * and an index or a scope they find in a file that is not TOML makes it a file that was not read. (In a pyproject.toml that
 * is TOML their indexes are not asked: there the path reader is right where the two differ.) Do not make them cleverer: they are to say what 6.7.2 said.
 */
import type { SettingsKind } from "./hidden-source.js";
import { isPublicFindLinks, privateDirectReference } from "./private-configs.js";
import { inlineBool, inlineKey, isPublicCratesSource, isPublicExtraPypiIndex, isPublicNpmRegistry, isPublicPypiIndex, sourceLabel, stripComment, tomlHeader, tomlKeyValue, tomlLines, tomlString, tomlStrings } from "./private-hosts.js";

/**
 * Whether a Poetry dependency's `source` is Poetry's own name for pypi.org, which it reads in any case and a file need not
 * declare. (Poetry takes no URL for that name; a file that gives it one says something else.) Called private, a public package
 * of a Poetry member with `source = "PyPI"` was NOT CHECKED (review of 2027-01-01, E1). `indexes`: URL by kind and name.
 */
export const isPoetryPypi = (kind: string, source: string, indexes: ReadonlyMap<string, string | null>): boolean =>
  kind === "poetry" && source.toLowerCase() === "pypi" && ![...indexes].some(([key, url]) => url && key.toLowerCase() === "poetry\0pypi");

/** Whether a table of a Cargo.toml holds dependencies: `[dependencies]` and its kin, `[patch.<registry or address>]`. */
function holdsCrates(table: string): boolean {
  if (/(?:^|\.)(?:dev-|build-)?dependencies$/.test(table)) return true;
  if (!table.startsWith("patch.")) return false;
  const of = table.slice("patch.".length);
  const address = of.indexOf("://", 1);
  return (of !== "" && !of.includes(".")) || (address > 0 && address + 3 < of.length);
}

/**
 * Each crate a Cargo.toml takes from a registry other than crates.io, from git or from a folder, read line by line: asked of a
 * file that is not TOML. The path reader dropped every name of such a file, and a crate its Cargo.lock did not hold yet was sent by
 * `dependency_health` with nobody asking: a private crate just added, and one slip on any line (review of 2027-01-01, H1).
 */
export function cargoByLines(content: string): Array<{ name: string; registry: string; path?: string }> {
  interface Entry {
    key: string;
    pkg: string | null;
    registry: string | null;
    git: string | null;
    local: string | null;
  }
  const out: Array<{ name: string; registry: string; path?: string }> = [];
  const give = (d: Entry) => {
    const other = d.registry && d.registry !== "crates-io" && !isPublicCratesSource(d.registry) ? d.registry : null;
    const from = d.git || (d.local ? `the local path ${d.local}` : other);
    // (A `package =` rename installs under its key: both names are the project's.)
    if (from) for (const name of new Set([d.key, d.pkg ?? d.key])) out.push({ name, registry: from, ...(!d.git && d.local ? { path: d.local } : {}) });
  };
  const set = (d: Entry, key: string, value: string) => {
    if (key === "registry" || key === "registry-index") d.registry = tomlString(value);
    else if (key === "git") d.git = tomlString(value);
    else if (key === "path") d.local = tomlString(value);
    else if (key === "package") d.pkg = tomlString(value);
  };
  const entry = (key: string): Entry => ({ key, pkg: null, registry: null, git: null, local: null });
  let table = "";
  let single: Entry | null = null;
  const dotted = new Map<string, Entry>();
  for (const line of tomlLines(content)) {
    const header = tomlHeader(line);
    if (header) {
      if (single) give(single);
      table = header.name;
      const dot = table.lastIndexOf(".");
      single = dot > 0 && dot + 1 < table.length && !header.array && holdsCrates(table.slice(0, dot)) ? entry(table.slice(dot + 1)) : null;
      continue;
    }
    // `"name".path = "..."`: a quoted crate name with a dotted key (tomlKeyValue reads no dot after a quote).
    const quoted = /^("[^"]+"|'[^']+')\s*\.\s*([A-Za-z0-9_-]+)\s*=/.exec(line);
    const kv = quoted ? { key: `${quoted[1]}.${quoted[2]}`, value: line.slice(quoted[0].length).trim() } : tomlKeyValue(line);
    if (!kv) continue;
    if (single) {
      set(single, kv.key, kv.value);
    }
    // (With its quotes gone, `[patch."https://github.com/a/b"]` reads as one crate's own table too: its lines are taken both ways.
    // 6.7.2 took them as that crate's alone, and sent the crates in it.)
    if (!holdsCrates(table)) continue;
    const parts = /^("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)\s*\.\s*([A-Za-z0-9_-]+)$/.exec(kv.key);
    if (parts) {
      const name = parts[1].replace(/^["']|["']$/g, "");
      const at = `${table}\0${name}`;
      const known = dotted.get(at) ?? entry(name);
      dotted.set(at, known);
      set(known, parts[2], kv.value);
    } else if (kv.value.startsWith("{")) {
      const of = (key: string) => inlineKey(kv.value, key);
      give({ key: kv.key, pkg: of("package"), registry: of("registry") ?? of("registry-index"), git: of("git"), local: of("path") });
    }
  }
  if (single) give(single);
  for (const d of dotted.values()) give(d);
  return out;
}

/** Each package a pyproject.toml takes from a place of its own, read line by line. */
export function pyprojectByLines(content: string): Array<{ name: string; registry: string; local?: true }> {
  const indexes = new Map<string, string>();
  const wanted: Array<{ name: string; index: string; kind: "uv" | "poetry" }> = [];
  const direct: Array<{ name: string; registry: string; local?: true }> = [];
  let table = "";
  let block: { kind: "uv" | "poetry"; name: string | null; url: string | null } | null = null;
  const endBlock = () => {
    if (block?.name) indexes.set(`${block.kind}\0${block.name}`, block.url ?? "");
    block = null;
  };
  const isPoetryDeps = (name: string) => /^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/.test(name);
  const directSource = (name: string, source: string) => {
    if (/(?:^|[{,\s])workspace\s*=\s*true\b/.test(source)) {
      direct.push({ name, registry: "a uv workspace member (local code)", local: true });
      return;
    }
    const location = inlineKey(source, "git") ?? inlineKey(source, "url") ?? inlineKey(source, "path") ?? inlineKey(source, "file");
    if (!location) return;
    const local = inlineKey(source, "path") !== null || inlineKey(source, "file") !== null;
    if (local || inlineKey(source, "git") !== null) direct.push({ name, registry: local ? `the local path ${location}` : `git (${sourceLabel(location.replace(/^git\+/i, ""))})`, local: true });
    else if (privateDirectReference(location)) direct.push({ name, registry: sourceLabel(location.replace(/^git\+/i, "")) });
  };
  for (const line of tomlLines(content)) {
    const header = tomlHeader(line);
    if (header) {
      endBlock();
      table = header.name;
      if (header.array && table === "tool.uv.index") block = { kind: "uv", name: null, url: null };
      if (header.array && table === "tool.poetry.source") block = { kind: "poetry", name: null, url: null };
      continue;
    }
    const kv = tomlKeyValue(line);
    if (!kv) continue;
    if (block) {
      if (kv.key === "name") block.name = tomlString(kv.value);
      if (kv.key === "url") block.url = tomlString(kv.value);
      continue;
    }
    if (table === "tool.uv.sources") {
      for (const m of kv.value.matchAll(/\bindex\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')/g)) {
        const index = tomlString(m[1]);
        if (index) wanted.push({ name: kv.key, index, kind: "uv" });
      }
      for (const m of kv.value.matchAll(/\{[^{}]*\}/g)) directSource(kv.key, m[0]);
    } else if (/^tool\.uv\.sources\.[^.]+$/.test(table)) {
      const name = table.slice("tool.uv.sources.".length);
      if (kv.key === "index") {
        const index = tomlString(kv.value);
        if (index) wanted.push({ name, index, kind: "uv" });
      } else if (["git", "url", "path", "workspace"].includes(kv.key)) directSource(name, `{ ${kv.key} = ${kv.value} }`);
    } else if (isPoetryDeps(table) && kv.value.startsWith("{")) {
      const source = inlineKey(kv.value, "source");
      if (source) wanted.push({ name: kv.key, index: source, kind: "poetry" });
      directSource(kv.key, kv.value);
    }
  }
  endBlock();
  const out: Array<{ name: string; registry: string; local?: true }> = [];
  for (const w of wanted) {
    const url = indexes.get(`${w.kind}\0${w.index}`);
    if ((url && isPublicPypiIndex(url)) || isPoetryPypi(w.kind, w.index, indexes)) continue;
    out.push({ name: w.name, registry: url ? sourceLabel(url) : `the "${w.index}" ${w.kind === "uv" ? "index" : "source"}` });
  }
  return [...out, ...direct];
}

/** Whether a pyproject.toml (`root` "tool.uv") or a uv.toml ("") names an index, a find-links location or `no-index` that is not public. */
function pythonIndex(lines: readonly string[], root: "tool.uv" | ""): boolean {
  const at = (name: string) => (root ? (name ? `${root}.${name}` : root) : name);
  let table = "";
  let array = false;
  let block: { kind: "uv" | "poetry" | "pdm"; url: string | null; explicit: boolean; isDefault: boolean } | null = null;
  let found = false;
  const judge = (url: string, replaces: boolean) => {
    if (replaces ? !isPublicPypiIndex(url) : !isPublicExtraPypiIndex(url)) found = true;
  };
  const endBlock = () => {
    if (block?.url && !block.explicit) judge(block.url, block.isDefault);
    block = null;
  };
  for (const line of lines) {
    const header = tomlHeader(line);
    if (header) {
      endBlock();
      table = header.name;
      array = header.array;
      if (array && table === at("index")) block = { kind: "uv", url: null, explicit: false, isDefault: false };
      if (root && array && table === "tool.poetry.source") block = { kind: "poetry", url: null, explicit: false, isDefault: true };
      if (root && array && table === "tool.pdm.source") block = { kind: "pdm", url: null, explicit: false, isDefault: true };
      continue;
    }
    const kv = tomlKeyValue(line);
    if (!kv) continue;
    const key = kv.key.toLowerCase();
    const full = `${array || !table ? "" : `${table.slice(0, 64)}.`}${key}`.toLowerCase().replaceAll("_", "-");
    if ((full === at("find-links") || full === at("pip.find-links")) && tomlStrings(kv.value).some((v) => v.trim() && !isPublicFindLinks(v))) found = true;
    if ((full === at("no-index") || full === at("pip.no-index")) && kv.value.startsWith("true")) found = true;
    if (block) {
      if (key === "url") block.url = tomlString(kv.value);
      if (block.kind === "uv" && key === "explicit") block.explicit = kv.value.startsWith("true");
      if (block.kind === "uv" && key === "default") block.isDefault = kv.value.startsWith("true");
      if (block.kind === "poetry" && key === "priority") block.explicit = tomlString(kv.value) === "explicit";
      if (block.kind === "poetry" && (key === "priority" ? /^(?:supplemental|secondary)$/.test(tomlString(kv.value) ?? "") : key === "secondary" && kv.value.startsWith("true"))) block.isDefault = false;
      continue;
    }
    if (table !== at("") && table !== at("pip")) continue;
    if (key === "index-url") for (const url of tomlStrings(kv.value)) judge(url, true);
    if (key === "extra-index-url") for (const url of tomlStrings(kv.value)) judge(url, false);
    if (key === "index") {
      for (const m of kv.value.matchAll(/\{[^{}]*\}/g)) {
        const url = inlineKey(m[0], "url");
        if (url && !inlineBool(m[0], "explicit")) judge(url, Boolean(inlineBool(m[0], "default")));
      }
    }
  }
  endBlock();
  return found;
}

/** A Pipfile's `[[source]]` addresses that are not public and, where there is one, the packages they serve, read line by line. */
export function pipfileByLines(content: string): { indexes: string[]; names: string[] } {
  const sources: Array<{ name: string | null; url: string | null }> = [];
  const declared: Array<{ name: string; index: string | null }> = [];
  let table = "";
  let block: { name: string | null; url: string | null } | null = null;
  for (const line of tomlLines(content)) {
    const header = tomlHeader(line);
    if (header) {
      table = header.name;
      block = header.array && table === "source" ? { name: null, url: null } : null;
      if (block) sources.push(block);
      continue;
    }
    const kv = tomlKeyValue(line);
    if (!kv) continue;
    if (block) {
      if (kv.key === "name") block.name = tomlString(kv.value);
      if (kv.key === "url") block.url = tomlString(kv.value);
    } else if (!["requires", "pipenv", "scripts", "source"].includes(table)) declared.push({ name: kv.key, index: kv.value.startsWith("{") ? inlineKey(kv.value, "index") : null });
  }
  const indexes = sources.flatMap((s, i) => (s.url && !(i === 0 ? isPublicPypiIndex(s.url) : isPublicExtraPypiIndex(s.url)) ? [s.url] : []));
  if (indexes.length === 0) return { indexes, names: [] };
  const open = new Set(sources.filter((s) => s.name && s.url && isPublicPypiIndex(s.url)).map((s) => s.name));
  return { indexes, names: declared.filter((d) => !(d.index && open.has(d.index))).map((d) => d.name) };
}

/** Whether a bunfig.toml has a registry or a scope that is not public. */
function bunRegistry(content: string): boolean {
  let section = "";
  for (const raw of content.split(/\r?\n/)) {
    const line = stripComment(raw).trim();
    const header = line.startsWith("[") && line.endsWith("]") && line.indexOf("]") === line.length - 1 ? line.slice(1, -1).trim() : "";
    if (header) {
      section = header;
      continue;
    }
    const kv = /^("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_@.-]+)\s*=\s*(?!\s)(.+)$/.exec(line);
    if (!kv) continue;
    const key = tomlString(kv[1]) ?? kv[1];
    const url = kv[2].startsWith("{") ? inlineKey(kv[2], "url") : tomlString(kv[2]);
    const asked = section === "install.scopes" || (/^install\.scopes\../.test(section) && key === "url") || (section === "install" && key === "registry");
    if (asked && url && !isPublicNpmRegistry(url)) return true;
  }
  return false;
}

/** Whether 6.7.2 found an index, a registry or a scope that is not public in this text, whichever file of its kind it is. */
export function sourceByLines(content: string, kind: SettingsKind): boolean {
  if (kind === "bun") return bunRegistry(content);
  if (kind === "cargo") return false;
  const lines = tomlLines(content);
  return pythonIndex(lines, "tool.uv") || pythonIndex(lines, "") || pipfileByLines(content).indexes.length > 0;
}
