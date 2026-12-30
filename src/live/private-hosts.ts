// SPDX-License-Identifier: Apache-2.0
/**
 * The public registries and indexes, and the small TOML reader the private-name rules share
 * (private-packages.ts, private-configs.ts). No dependency on either, so both can import it.
 */
import { withoutEnd } from "../text-runs.js";

const PUBLIC_NPM_HOSTS = new Set(["registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com", "registry.npmmirror.com"]);
const PUBLIC_PYPI_HOSTS = new Set(["pypi.org", "pypi.python.org", "files.pythonhosted.org", "test.pypi.org"]);
const PUBLIC_CRATES_SOURCES = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);
/** Public Go module proxies (the default, and the two public mirrors in wide use). */
const PUBLIC_GO_PROXY_HOSTS = new Set(["proxy.golang.org", "goproxy.io", "goproxy.cn"]);
/**
 * Public wheel indexes projects add as an EXTRA index beside pypi.org (PyTorch, NVIDIA, PyG). They
 * host only their own public builds, so a name is never private because of them; judging them
 * private made every pin of a project with `--extra-index-url https://download.pytorch.org/whl/cu121`
 * NOT CHECKED. Never a replacement for pypi.org: as `--index-url` they still replace it.
 */
const PUBLIC_EXTRA_PYPI_HOSTS = new Set(["download.pytorch.org", "pypi.nvidia.com", "pypi.ngc.nvidia.com", "data.pyg.org"]);
/**
 * Public wheel indexes on a host that other people's channels share: the Scientific Python project's nightly
 * wheels (SPEC 4: numpy, scipy, pandas, scikit-learn and the others upload there) and Apache Arrow's nightly
 * pyarrow. Each is known by its host AND the first part of its path, as written, and never by the host alone:
 * anyone can open a channel on pypi.anaconda.org or pypi.fury.io, a private one too, and a channel read with a
 * token (`/t/<token>/<channel>/`) is not one of these.
 * Without them every PyPI package of a project with no lockfile was NOT CHECKED when a CI tool's table of its
 * pyproject.toml (cibuildwheel's `environment`, tox's `set_env`, a pixi feature's `pypi-options`, a Hatch
 * environment) named the nightly index: fmriprep, qsim and skrub among 21 real repositories, where 6.7.2
 * checks them (the net that reads those tables is new in 6.7.3), and h5py's `[[tool.uv.index]]` in 6.7.2 too.
 */
const PUBLIC_EXTRA_PYPI_CHANNELS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["pypi.anaconda.org", new Set(["scientific-python-nightly-wheels"])],
  ["pypi.fury.io", new Set(["arrow-nightlies"])],
]);

/**
 * Whether a URL is one of the public channels above: its host, and the first part of its path exactly, as the URL
 * parser gives it (so a `..` is gone before it is compared). A text with a `%` or a backslash is none: an installer
 * and this parser need not read an encoded dot or slash alike, and no one writes these two that way.
 */
function isPublicPypiChannel(url: string): boolean {
  if (!hasScheme(url) || /[%\\]/.test(url)) return false;
  try {
    const u = new URL(url.trim().replace(/^["']|["']$/g, ""));
    return PUBLIC_EXTRA_PYPI_CHANNELS.get(u.hostname.toLowerCase())?.has(u.pathname.split("/")[1] ?? "") ?? false;
  } catch {
    return false;
  }
}
/** Code hosts: a repository or archive there is publicly addressable (its git or URL dependency is reported as not checkable). */
export const CODE_HOSTS = /^(?:github\.com|codeload\.github\.com|api\.github\.com|raw\.githubusercontent\.com|gitlab\.com|bitbucket\.org)$/i;

/**
 * Whether `text` starts with a URL scheme (a letter, then letters, digits, `+`, `.`, `-`, then `:`): with
 * none, the URL constructor always throws, and a thrown error costs about ten microseconds, which a requirements
 * line of a hundred thousand values (`-i -i -i ...`) turned into seconds (review 8, S2).
 */
export const hasScheme = (text: string): boolean => /^\s*["']?[A-Za-z][A-Za-z0-9+.-]*:/.test(text);

/** The lowercase host of a URL (quotes around it allowed), or null. */
export const hostOf = (url: string): string | null => {
  if (!hasScheme(url)) return null;
  try {
    return new URL(url.trim().replace(/^["']|["']$/g, "")).hostname.toLowerCase();
  } catch {
    return null;
  }
};

/** Whether `host` is one of the public npm registries. */
export const isPublicNpmHost = (host: string): boolean => PUBLIC_NPM_HOSTS.has(host.toLowerCase());

/** Whether an npm registry URL is the public registry (or a public mirror of it). */
export function isPublicNpmRegistry(url: string): boolean {
  const host = hostOf(url);
  return host !== null && PUBLIC_NPM_HOSTS.has(host);
}

/** Whether a Python index URL is pypi.org. */
export function isPublicPypiIndex(url: string): boolean {
  const host = hostOf(url);
  return host !== null && PUBLIC_PYPI_HOSTS.has(host);
}

/**
 * Apache Airflow's published constraints files: `/apache/airflow/constraints-<release>/constraints-<python>.txt`
 * (and its `no-providers` and `source-providers` lists) on raw.githubusercontent.com. Each is a generated list of
 * pins on a ref that only Airflow's committers can make, and holds no index option.
 */
const AIRFLOW_CONSTRAINTS_PATH = /^\/apache\/airflow\/constraints-[0-9A-Za-z][0-9A-Za-z._-]*\/constraints-(?:no-providers-|source-providers-)?[0-9][0-9.]*\.txt$/;

/**
 * Whether a URL that a requirements file gives as its constraints names a public file of pins alone, so that the
 * index the install uses is known though the file is never fetched. One kind: Apache Airflow's constraints.
 * Amazon MWAA requires `--constraint "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt"`
 * at the top of every requirements.txt (Airflow 2.7.2 and later), and Airflow's own install pages give the
 * same line. A URL include is not read, and pip applies the index options of every file it includes, so every
 * package of such a file was NOT CHECKED, where 6.7.2 checks them (the matrix of 2026-12-22, C22; new in 6.7.3).
 * Known by its scheme, its host and the whole shape of its path, with no query and no `%` or backslash in it.
 * Any other URL include stays unread and leaves the index unknown: a file on a public host can name a private index.
 */
export function isPublicPinsOnlyUrl(url: string): boolean {
  if (!hasScheme(url) || /[%\\]/.test(url)) return false;
  try {
    const u = new URL(url.trim());
    return u.protocol === "https:" && u.hostname.toLowerCase() === "raw.githubusercontent.com" && u.username === "" && u.password === "" && u.search === "" && u.hash === "" && AIRFLOW_CONSTRAINTS_PATH.test(u.pathname);
  } catch {
    return false;
  }
}

/** Whether an extra index (beside pypi.org) is pypi.org or a well-known public wheel index. */
export function isPublicExtraPypiIndex(url: string): boolean {
  const host = hostOf(url);
  return isPublicPypiIndex(url) || (host !== null && PUBLIC_EXTRA_PYPI_HOSTS.has(host)) || isPublicPypiChannel(url);
}

/** Whether a Cargo.lock `source` is crates.io. */
export function isPublicCratesSource(source: string): boolean {
  const bare = (s: string) => withoutEnd(s.trim(), "/").toLowerCase();
  return [...PUBLIC_CRATES_SOURCES].some((s) => bare(s) === bare(source));
}

/** Whether a GOPROXY entry's URL is a public module proxy. */
export function isPublicGoProxy(url: string): boolean {
  const host = hostOf(url);
  return host !== null && PUBLIC_GO_PROXY_HOSTS.has(host);
}

/**
 * A registry, index or git URL as it may be shown: no credentials, no query, no fragment
 * (a lockfile URL can carry a token: `https://user:token@npm.acme.dev/`).
 */
export function sourceLabel(source: string): string {
  const m = /^([a-z]+\+)?(.*)$/i.exec(source.trim());
  const prefix = m?.[1] ?? "";
  if (!hasScheme(m?.[2] ?? source)) return `${prefix}${UNREADABLE_URL}`;
  try {
    const u = new URL(m?.[2] ?? source);
    return withoutEnd(`${prefix}${u.protocol}//${u.host}${u.pathname}`, "/");
  } catch {
    return `${prefix}${UNREADABLE_URL}`;
  }
}

/** What sourceLabel gives for a value that is no URL (`${ZQ_INDEX}`, `host/simple`): nothing about it can be read. */
export const UNREADABLE_URL = "(unreadable URL)";

// ---------------------------------------------------------------------------------------------
// A small TOML reader: tables, arrays of tables, `key = value` lines, inline tables and arrays.
// ---------------------------------------------------------------------------------------------

/** A line without its `#` comment (a `#` inside quotes kept). */
export function stripComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
}

/** A TOML string value (`"x"` or `'x'`), or null. */
export const tomlString = (raw: string): string | null => {
  const m = /^\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)')/.exec(raw);
  return m ? (m[1] ?? m[2] ?? "") : null;
};

/**
 * A quoted string at `i` of `text` as the pattern `"((?:[^"\\]|\\.)*)"|'([^']*)'` reads one: its inner text
 * and end, or null when it does not close. `noBasic` / `noLiteral` record that a string of that kind did not
 * close once: none that opens later can (its text after the opening quote is read the same way), so the
 * search is not repeated and a run of unclosed quotes costs one pass (review 8, the MAJOR).
 */
function quotedAt(text: string, i: number, state: { noBasic: boolean; noLiteral: boolean }): { inner: string; end: number } | null {
  if (text[i] === '"') {
    if (state.noBasic) return null;
    for (let j = i + 1; j < text.length; j++) {
      if (text[j] === "\\") j++;
      else if (text[j] === '"') return { inner: text.slice(i + 1, j), end: j + 1 };
    }
    state.noBasic = true;
    return null;
  }
  if (state.noLiteral) return null;
  const close = text.indexOf("'", i + 1);
  if (close < 0) {
    state.noLiteral = true;
    return null;
  }
  return { inner: text.slice(i + 1, close), end: close + 1 };
}

/** Every string literal in a TOML value (an array `["a", 'b']`, or one string), as written. One pass. */
export const tomlStrings = (raw: string): string[] => {
  const out: string[] = [];
  const state = { noBasic: false, noLiteral: false };
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== '"' && raw[i] !== "'") continue;
    const s = quotedAt(raw, i, state);
    if (!s) continue;
    out.push(s.inner);
    i = s.end - 1;
  }
  return out;
};

/** As the pattern's `\s`: a no-break space, too (six ASCII blanks alone let a name go that 6.7.2 withheld, 2026-12-30). */
const isBlank = (c: string | undefined): boolean => c !== undefined && /\s/.test(c);

/**
 * A key of a TOML inline table (`{ url = "x", token = "y" }`), or null: the first `key = "..."` at the start
 * or after a `{` or `,`, as the pattern `(?:^|[{,])\s*key\s*=\s*(<string>)` found it, in one pass.
 */
export const inlineKey = (table: string, key: string): string | null => {
  const state = { noBasic: false, noLiteral: false };
  for (let at = 0; at < table.length; at++) {
    if (at > 0 && table[at - 1] !== "{" && table[at - 1] !== ",") continue;
    let i = at;
    while (isBlank(table[i])) i++;
    if (!table.startsWith(key, i)) continue;
    i += key.length;
    while (isBlank(table[i])) i++;
    if (table[i] !== "=") continue;
    i++;
    while (isBlank(table[i])) i++;
    if (table[i] !== '"' && table[i] !== "'") continue;
    const s = quotedAt(table, i, state);
    if (s) return tomlString(table.slice(i, s.end));
  }
  return null;
};

/** A boolean key of a TOML inline table, or null. */
export const inlineBool = (table: string, key: string): boolean | null => {
  const m = new RegExp(`(?:^|[{,])\\s*${key}\\s*=\\s*(true|false)\\b`).exec(table);
  return m ? m[1] === "true" : null;
};

/**
 * `[table]` or `[[array-of-tables]]` header name, or null. By position, as the pattern
 * `^\[(\[)?\s*([^\]]+?)\s*\]\]?\s*$` read it (that pattern was quadratic in a run of blanks inside the brackets).
 */
export const tomlHeader = (line: string): { name: string; array: boolean } | null => {
  if (line[0] !== "[") return null;
  const array = line[1] === "[";
  const close = line.indexOf("]", array ? 2 : 1);
  if (close < 0) return null;
  const name = line.slice(array ? 2 : 1, close).trim();
  if (!name) return null;
  let rest = close + 1;
  if (line[rest] === "]") rest++;
  if (line.slice(rest).trim() !== "") return null;
  // `\s*\.\s*` -> `.`, by position (a run of blanks is walked once).
  const parts = name.split(".").map((p, i, all) => (i === 0 ? p.trimEnd() : i === all.length - 1 ? p.trimStart() : p.trim()));
  return { name: parts.join(".").replace(/["']/g, ""), array };
};

/** `key = value` of one TOML line (comments stripped), or null. */
export const tomlKeyValue = (line: string): { key: string; value: string } | null => {
  const m = /^("(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_.-]+)\s*=\s*(?!\s)(.+)$/.exec(line);
  return m ? { key: tomlString(m[1]) ?? m[1], value: m[2].trim() } : null;
};

/**
 * The lines of a TOML file, comments stripped, blank ones dropped, and a value that spans lines
 * (an array or inline table left open) joined onto its key's line.
 */
export const tomlLines = (content: string): string[] => {
  const out: string[] = [];
  let open = 0;
  for (const raw of content.split(/\r?\n/)) {
    const line = stripComment(raw).trim();
    if (!line) continue;
    const depth = bracketDepth(line);
    // A table header ends any value left open (an unbalanced bracket in a multi-line string).
    if (open > 0 && plainHeaderLine(line)) open = 0;
    if (open > 0) {
      out[out.length - 1] += ` ${line}`;
      open += depth;
      continue;
    }
    out.push(line);
    // A header is balanced on its own line; only a value can stay open.
    if (!line.startsWith("[")) open = Math.max(0, depth);
  }
  return out;
};

/**
 * Whether a trimmed line is a table header of plain key characters (`[a.b]`, `[[a]]`), not one that starts
 * with a quote: `^\[\[?\s*[A-Za-z0-9_."' -]+?\s*\]\]?$` and not `^\[\s*["']`, by position.
 */
function plainHeaderLine(line: string): boolean {
  if (line[0] !== "[") return false;
  const open = line[1] === "[" ? 2 : 1;
  const close = line.indexOf("]", open);
  if (close < 0) return false;
  const end = line[close + 1] === "]" ? close + 2 : close + 1;
  if (end !== line.length) return false;
  const name = line.slice(open, close);
  const first = line.slice(1).trimStart()[0];
  if (!name.trim() || first === '"' || first === "'") return false;
  for (const c of name) if (!/[A-Za-z0-9_."' -]/.test(c) && !/\s/.test(c)) return false;
  return true;
}

/** Open minus closed brackets and braces outside quotes. */
function bracketDepth(line: string): number {
  let depth = 0;
  let quote: string | null = null;
  for (const c of line) {
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
  }
  return depth;
}
