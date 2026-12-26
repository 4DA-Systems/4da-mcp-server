// SPDX-License-Identifier: Apache-2.0
/**
 * Text a file wrote with a `${NAME}` in it, once the variables are read from this server's environment
 * (audit 2026-12-22, S4).
 *
 * The package managers expand such a reference when they read the file, so this server does too: to DECIDE
 * (is this registry public, is this host a declared mirror, which file does this include name). The file is
 * the repository's, and the repository chooses where the reference stands: `--extra-index-url
 * https://${DB_PASSWORD}.x.example/simple`, `registry=https://${DB_PASSWORD}.x.example/`, `-r /${DB_PASSWORD}`.
 * The 6.7.3 candidate showed "the host it puts the registry on" and the path a refused include resolved to,
 * which there IS the value: seven spellings printed a variable of the server's environment into five tools'
 * answers and the check ledger.
 *
 * The rule: nothing derived from an expanded value is shown or stored. Not the value, not a host or a path it
 * forms, not a part or a masked form of it. What an answer, a ledger line, a log line or a stored row carries of
 * such a setting is the text AS WRITTEN (`https://${DB_PASSWORD}.x.example/simple`) and the variable's name.
 *
 * EnvExpanded carries that rule in its type: it is not a string, so it cannot be passed where one is shown;
 * written into a template or JSON it gives the text as written; and the one way to the expanded text is
 * revealForDecision, whose every call site `a1222-env-values.test.ts` lists.
 *
 * Not this rule: a variable that itself IS a setting (NPM_CONFIG_REGISTRY, PIP_INDEX_URL, UV_INDEX_URL,
 * GOPROXY). That is the user's own setting, not repository text, and is shown by its host (envSetting).
 */

import { inspect } from "node:util";

/** Text read through `${NAME}` references to this server's environment: for deciding only, shown as written. */
export class EnvExpanded {
  readonly #value: string;
  /** The text as its file writes it, no variable expanded: what may be shown (through writtenLabel). */
  readonly written: string;
  /** The variables whose values it holds: names of this server's own environment. */
  readonly used: readonly string[];

  constructor(value: string, written: string, used: readonly string[]) {
    this.#value = value;
    this.written = written;
    this.used = [...new Set(used)];
  }

  /**
   * The expanded text, to DECIDE with: a yes or no, or a file to open. Never to show, store, log or build a
   * label, a host or a path from that is shown. Each call site is listed in a1222-env-values.test.ts.
   */
  revealForDecision(): string {
    return this.#value;
  }

  /** Another text made from this one the same way from what was expanded and from what was written. */
  derive(change: (text: string) => string): EnvExpanded {
    return new EnvExpanded(change(this.#value), change(this.written), this.used);
  }

  /** In a template or a concatenation: the text as written. */
  toString(): string {
    return this.written;
  }

  /** In JSON: the text as written. */
  toJSON(): string {
    return this.written;
  }

  [inspect.custom](): string {
    return `EnvExpanded(${this.written})`;
  }
}

/** A location (a URL, a path) a file gives: its own text, or text read through the environment. */
export type Located = string | EnvExpanded;

/** A yes-or-no question about a location, asked of what it reads as here. */
export function decide(location: Located, question: (text: string) => boolean): boolean {
  return question(typeof location === "string" ? location : location.revealForDecision()) === true;
}

/** A location changed the same way in what it reads as and in what was written (`derive`). */
export function derived(location: Located, change: (text: string) => string): Located {
  return typeof location === "string" ? change(location) : location.derive(change);
}

/** The texts some locations read as here, kept only to ask whether a text is one of them: never listed. */
export class ReadTexts {
  readonly #texts = new Set<string>();

  constructor(locations: Iterable<Located> = []) {
    for (const location of locations) this.add(location);
  }

  add(location: Located): void {
    this.#texts.add(typeof location === "string" ? location : location.revealForDecision());
  }

  has(text: string): boolean {
    return this.#texts.has(text);
  }
}

/** The longest variable name an answer shows whole. */
export const MAX_VARIABLE_NAME = 64;

/**
 * A variable's name as an answer may show it. The name is read from a file, so it is the repository's text:
 * kept only in a name's shape (letters, digits, `_`; anything else ends it), and cut at MAX_VARIABLE_NAME
 * characters, so it carries no sentence, no control character and no long payload.
 */
export function shownVariable(name: string): string {
  const shaped = /^[A-Za-z0-9_]*/.exec(name)?.[0] ?? "";
  if (shaped === "") return "(a variable)";
  return shaped.length > MAX_VARIABLE_NAME ? `${shaped.slice(0, MAX_VARIABLE_NAME)}...` : shaped;
}

/** Up to three variable names, each as shownVariable gives it. */
export function shownVariables(names: readonly string[], joiner = ", "): string {
  const unique = [...new Set(names.map(shownVariable))];
  return `${unique.slice(0, 3).join(joiner)}${unique.length > 3 ? `${joiner}...` : ""}`;
}

/** The longest text as written that an answer shows. */
export const MAX_WRITTEN = 200;

/**
 * A location as its file writes it, fit to show: nothing expanded, its credentials taken off (the userinfo
 * before an `@` of its host part, the query, the fragment, as sourceLabel takes them off a URL with no variable
 * in it), control characters as a space, and cut at MAX_WRITTEN characters.
 */
export function writtenLabel(written: string): string {
  // eslint-disable-next-line no-control-regex -- a control character in a file's text is never shown
  const text = written.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim().replace(/^["']|["']$/g, "").slice(0, 2048);
  // The part before the first `/`, `?` or `#` that follows `://` (the whole text when there is none): its userinfo goes.
  const scheme = /^[^/?#]*?:\/\//.exec(text)?.[0] ?? "";
  const rest = text.slice(scheme.length);
  // A `?` that closes a variable (`${NAME?}`, npm 11's optional form) starts no query.
  const queryAt = (s: string, i: number) => s[i] === "#" || (s[i] === "?" && s[i + 1] !== "}");
  let end = 0;
  while (end < rest.length && rest[end] !== "/" && !queryAt(rest, end)) end++;
  const authority = rest.slice(0, end);
  const at = authority.lastIndexOf("@");
  let tail = rest.slice(end);
  let cut = 0;
  while (cut < tail.length && !queryAt(tail, cut)) cut++;
  tail = tail.slice(0, cut);
  const bare = `${scheme}${at >= 0 ? authority.slice(at + 1) : authority}${tail}`.slice(0, MAX_WRITTEN);
  let stop = bare.length;
  while (stop > 0 && bare[stop - 1] === "/") stop--;
  return bare.slice(0, stop);
}
