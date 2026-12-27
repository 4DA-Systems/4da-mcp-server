// SPDX-License-Identifier: Apache-2.0
/**
 * The registry a dotenv file of the project sets for the package manager that loads the file.
 *
 * pipenv loads the `.env` beside the Pipfile over the environment, and Bun loads four files before `bun install`: a
 * registry written only there is where the packages come from, and neither lockfile need show it. The names of such a
 * project were sent (review of 2026-12-27, findings 1 and 3; in 6.7.2 too).
 *
 * This is no parser of either tool. A file that writes one of the names below must give it, each time and as written,
 * a public registry in plain text; anything else (another host, a `${NAME}`, an escape, a value over several lines)
 * may be a private one. A file that writes none of the names says nothing. The matcher takes more for an assignment
 * than any of the tools does: a name in the middle of a line, inside a quoted value, in any letter case (Windows
 * reads the environment that way). Only a line that is a comment, which none of them reads, is left out.
 */
import { isPublicExtraPypiIndex, isPublicNpmRegistry, isPublicPypiIndex } from "./private-hosts.js";
import { isPublicFindLinks } from "./private-configs.js";

/** Whether a value written in the file is a public registry for the variable. */
type Judge = (value: string) => boolean;

/** The names one tool takes a registry from: `names` matches them, `judge` gives a match's own. */
export interface DotenvNames {
  names: string;
  judge: (name: string) => Judge;
}

/**
 * pipenv 2026.17.4 (2021.5.29 took nothing from its `.env`): the mirror; a Pipfile and the files whose options pip reads,
 * which have sources of their own, so naming one is never a public registry; pip's extra index, find-links and
 * `pypi-url` (pip reads `-` and `_` alike). PIP_INDEX_URL, PIP_CONFIG_FILE and PIP_NO_INDEX moved nothing.
 */
export const PIPENV_DOTENV: DotenvNames = {
  names: "PIPENV_PYPI_MIRROR|PIPENV_PIPFILE|PIP_PYPI[_-]URL|PIP_EXTRA[_-]INDEX[_-]URL|PIP_FIND[_-]LINKS|PIP_CONSTRAINT|PIP_REQUIREMENT",
  judge: (name) => (/MIRROR$|PYPI.URL$/i.test(name) ? isPublicPypiIndex : /INDEX.URL$/i.test(name) ? isPublicExtraPypiIndex : /LINKS$/i.test(name) ? isPublicFindLinks : () => false),
};

/** Bun 1.3.14 took its default registry from these three; not from a scope's variable, nor from Yarn's. */
export const BUN_DOTENV: DotenvNames = { names: "BUN_CONFIG_REGISTRY|NPM_CONFIG_REGISTRY", judge: () => isPublicNpmRegistry };

/** The dotenv files `bun install` loaded, in the folder of the project or of its workspace root (`.env.development`, `.env.test` and their `.local` files: not). */
export const BUN_DOTENV_FILES: readonly string[] = [".env", ".env.local", ".env.production", ".env.production.local"];

/** The longest value read: a longer one is not a registry written plainly. */
const MAX_VALUE = 2_048;
const REST_OF_LINE = new RegExp(`[^\\r\\n]{0,${MAX_VALUE + 1}}`, "y");

/** The value `rest`, the text after the `=` to the end of its line, gives: in quotes or bare, with nothing but a comment after it; null for any other form. */
function plainValue(rest: string): string | null {
  if (rest.length > MAX_VALUE) return null;
  const text = rest.trim();
  const quoted = /^["'`]/.test(text);
  const end = quoted ? text.indexOf(text[0], 1) : text.search(/(?<=^|\s)#/);
  if (quoted && (end < 0 || !/^\s*(?:#|$)/.test(text.slice(end + 1)))) return null;
  const value = (quoted ? text.slice(1, end) : end < 0 ? text : text.slice(0, end)).trim();
  return /[$\\"'`#]/.test(value) ? null : value;
}

/**
 * The first name `text` writes whose value is not a public registry as written, or null: none is written, or each has
 * a public (or an empty) value. `isMirror`: a host the user declared a mirror of the public registry. One pass.
 */
export function dotenvRegistry(text: string, tool: DotenvNames, isMirror: Judge): string | null {
  const read = text.replace(/(^|[\r\n])[^\S\r\n]*#[^\r\n]*/g, "$1");
  // `NAME: value` is Bun's: the colon stands against the name with a blank after it, so `${NAME:-x}` is no assignment.
  const written = new RegExp(`(?<![\\w.-])(${tool.names})(?:["'\`]?[\\s\\x1c-\\x1f\\x85]*=|:(?=\\s))`, "gi");
  for (let m = written.exec(read); m; m = written.exec(read)) {
    const isPublic = tool.judge(m[1]);
    REST_OF_LINE.lastIndex = written.lastIndex;
    const rest = REST_OF_LINE.exec(read)?.[0] ?? "";
    const value = plainValue(rest);
    if (value === null || (value !== "" && !value.split(/\s+/).every((v) => isPublic(v) || isMirror(v)))) return m[1];
    // What follows on the line is a comment.
    written.lastIndex += rest.length;
  }
  return null;
}
