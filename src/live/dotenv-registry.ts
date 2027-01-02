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
 *
 * "No name, no cost" holds for a file this server cannot parse too. Any project may have one, whatever package manager
 * it uses: a `.env` encrypted by git-crypt, one only root may open, one with a key of 300 KB on a line. Each withheld
 * every package of the project that is not installed yet (review C2 of 2026-12-27, F2; not in 6.7.2, which read no
 * dotenv file). So (dotenvUnknown):
 * - a file the user this server runs as may not open says nothing. Bun 1.3.14 run by that user installs from the
 *   public registry, and pipenv 2026.17.4 stops there. A file behind a link this server does not follow (a network
 *   path, a device, /dev, /proc, /sys) is another matter: the tool follows the link, and both tools took a private
 *   registry through a `.env -> /dev/shm/env`. What such a file holds is not known, so the names stay private, as
 *   for every other settings file behind such a link;
 * - a file that was read and holds NUL characters, or a line past the bound, says nothing unless its bytes hold one of
 *   the names. Bun took the registry of a line that came after NUL bytes, and of one after a line of 300 KB, and
 *   pipenv the first of the two: then it is not known what the tool takes, and the names stay private;
 * - a file past the size bound of a configuration file (4 MB, MAX_CONFIG_BYTES) was not looked through, so it is not
 *   known what it holds: Bun took the registry of a line past 4 MB;
 * - a file in two encodings is not known either. One that begins in UTF-16 (a redirect in Windows PowerShell writes
 *   that) and goes on as plain text (a line some tool appended) is decoded as UTF-16 whole, its plain part reads as
 *   other characters, and no name is found there. Bun took the private registry of that part, and the name was sent
 *   (review E2 of 2026-12-27, F9). Such a file counts when the bytes of that part hold one of the names.
 */
import { isPublicExtraPypiIndex, isPublicNpmRegistry, isPublicPypiIndex } from "./private-hosts.js";
import { isPublicFindLinks } from "./private-configs.js";
import { configTextBound } from "./config-limits.js";
import type { RuleFileRead } from "./text-file.js";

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

/**
 * Why a dotenv file that is there leaves the tool's registry unknown, or null: it says nothing (the header), or its
 * text can be judged (dotenvRegistry). NUL characters are taken out before the names are looked for, so that a file in
 * UTF-16 whose encoding was not recognised is searched as well.
 */
export function dotenvUnknown(got: RuleFileRead, tool: DotenvNames): string | null {
  if (got.state === "absent") return null;
  if (got.state === "unreadable" && got.bytes === undefined) return got.unopened ? null : got.reason;
  const names = new RegExp(tool.names, "i");
  const why = got.state === "read" ? configTextBound(got.text) : got.reason;
  // Asked first, whatever the bounds say: a plain part of more than 256 K characters decodes, as UTF-16, to one line
  // over the line bound, and on that branch the names were looked for in the decoded text alone, where the plain part
  // spells none (review F2 of 2026-12-27, F2: Bun took the private registry in four such files, and the name was sent).
  if (got.state === "read" && hiddenByEncoding(got.text, names)) return TWO_ENCODINGS;
  if (why === null) return null;
  const held = got.state === "read" ? got.text : (got.bytes as Buffer).toString("latin1").replaceAll("\0", "");
  return names.test(held) ? why : null;
}

/** Why a file in two encodings leaves the registry unknown (dotenvUnknown). */
export const TWO_ENCODINGS = "is written in two encodings (it begins as UTF-16 and holds one of these settings as plain text after that), so it is not known what the tool takes from it";

/**
 * Whether a part of `text` that was plain text in the file, decoded with the rest as UTF-16, holds one of the names.
 * Two bytes of plain text became one character past Latin-1 each. Every character is looked at as the two bytes it
 * was, in either order (the file may have begun in either byte order): a character of the UTF-16 part gives a NUL
 * beside its byte, which no name holds, so only the plain part can spell one. A file that is one encoding throughout
 * has no such part: its names are in `text`, and judged there.
 */
function hiddenByEncoding(text: string, names: RegExp): boolean {
  // Plain text throughout holds no character past Latin-1: nothing to look through.
  if (!/[\u0100-\uffff]/.test(text)) return false;
  // The characters as the bytes they were (as one text of single bytes, which costs a large file little), then with
  // each pair turned round.
  const bytes = Buffer.from(text, "utf16le");
  return names.test(bytes.toString("latin1")) || names.test(bytes.swap16().toString("latin1"));
}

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
