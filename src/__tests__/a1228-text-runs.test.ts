// SPDX-License-Identifier: Apache-2.0
/**
 * The second round on long texts (2026-12-28). The first fixed what a sweep of made-up lines reached; this one what the
 * gate (a1228-regex-runs-gate.test.ts) finds by reading every expression of src/. Held here:
 *   - each expression that was changed answers as the one before it, on 20,000 texts made from the old one's own parts;
 *     where the two differ, every difference is of the kind named beside the pair, and the kinds are listed (DIFFERS);
 *   - each reader that is no expression any more (text-runs.ts and the ones beside their callers) answers as the
 *     expression it replaces;
 *   - each reads 100,000 and 300,000 characters inside a bound no reader in the square comes near.
 */
import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as path from "node:path";
import { isSemverRange } from "../live/npm-spec.js";
import { namesRequirements } from "../live/lockfile-parsers-pygo.js";
import { parseVersionHeading } from "../live/changelog.js";
import { goModModulePath, parseModuleDeprecation } from "../live/go-releases.js";
import { parseGithubRepo } from "../live/github-releases.js";
import { parseMarkdownSections } from "../live/upgrade-guides.js";
import { parseComposerVersion } from "../live/version-compare.js";
import { between, betweenAll, lastLineEndIn, withoutEnd, withoutTail } from "../text-runs.js";
import { _quotedReadForTests, quotedStrings } from "../live/private-packages.js";
import { credentialShape } from "../tools/briefing-task-screen.js";
import { baseName, forbiddenKey } from "../tools/briefing-confirm.js";
import { withoutClauses } from "../tools/upgrade-impact-check.js";
import { literalsIn } from "../tools/upgrade-impact-literals.js";
import { globMatches } from "../tools/upgrade-plan-nested-lockfiles.js";
import { sampler } from "./helpers/regex-sample.js";
import { expressionsOf, sourceFiles } from "./helpers/regex-sources.js";

const SRC = path.resolve(__dirname, "..");
const read = (literal: string): RegExp => new RegExp(literal.slice(1, literal.lastIndexOf("/")), literal.slice(literal.lastIndexOf("/") + 1));
type Match = Array<string | number | undefined>;
const matches = (re: RegExp, text: string): Match[] => (re.global ? [...text.matchAll(re)] : [re.exec(text)].filter((m) => m !== null)).map((m) => [m.index, ...m]);

/** What a difference may be, by name: each is asked of the text and of what the old expression found in it. */
const DIFFERS: Record<string, (text: string, old: Match[]) => boolean> = {
  // A value, name or heading of blanks only: the old expression gave one of the blanks as the value, the new one finds none.
  blank: (_t, old) => old.some((m) => m.slice(2).some((g) => typeof g === "string" && g !== "" && g.trim() === "")),
  // A lone line end inside what is read: `.` stopped at it, or a line was taken to begin after it, and now is not (or the other way about).
  "line end": (t) => /[\n\r\u2028\u2029]/.test(t),
  // An entry that begins in the same word another ended in (`a=falseb=false`): no TOML has one.
  after: (_t, old) => old.some((m, i) => i > 0 && m[0] === (old[i - 1][0] as number) + (old[i - 1][1] as string).length),
  // "remove fooand bar exports": "and" glued to the word before it was taken to join two names.
  word: (t) => /[\w$.-]and/i.test(t),
  // A version that holds a comma or ends in a bracket in a go.mod's `retract [low, high]`.
  comma: (_t, old) => old.some((m) => /,/.test(String(m[2])) || /[\],]/.test(String(m[3]))),
  // A link's target that holds a backtick, a title of blanks, or a role's blanks before its closing backtick (now taken off).
  link: (_t, old) => old.some((m) => /<[^>]*`[^>]*>/.test(String(m[1])) || m.slice(2).some((g) => typeof g === "string" && g !== g.trimEnd())),
  // An address whose path is slashes only: the old expression gave the last of them as the path.
  slashes: (_t, old) => old.some((m) => /^\/+$/.test(String(m[3]))),
  // `go get` of a word that begins with "@", which no module path does.
  at: (_t, old) => old.some((m) => String(m[1]).split(" ").some((w) => w.startsWith("@"))),
  // A name that holds "=" (`-r =x.txt`, `x===1`).
  equals: (_t, old) => old.some((m) => /[ \t=]=\S*\.txt/.test(String(m[1])) || String(m[2]).includes("=")),
};

/** Each expression changed: its file, as it was, as it is, how it is used when not for its match, and what may differ. */
const PAIRS: Array<[string, string, string, string?, string?]> = [
  ["db.ts", "/^\\.+|\\.+$/g", "/^\\.+|(?<!\\.)\\.+$/g"],
  ["live/fix-paths.ts", "/^[\"']+|[\"']+$/g", "/^[\"']+|(?<![\"'])[\"']+$/g"],
  ["live/fix-paths.ts", "/^\\s*\\[workspace\\]\\s*(?:#.*)?$/m", "/^[^\\S\\n\\r\\u2028\\u2029]*\\[workspace\\][^\\S\\n\\r\\u2028\\u2029]*(?:#.*)?$/m", "test"],
  ["tools/upgrade-impact-project.ts", "/^\\s*\\[workspace\\]/m", "/^[^\\S\\n\\r\\u2028\\u2029]*\\[workspace\\]/m", "test"],
  ["live/changelog-classify.ts", "/^\\W*(?:\\*\\*[^*]{1,40}\\*\\*:?\\s*)?remove[sd]?\\s+(?:the\\s+)?(?:\\x60[^\\x60]+\\x60|[\\w$.-]+)(?:\\s*(?:,|and)\\s*(?:\\x60[^\\x60]+\\x60|[\\w$.-]+))*\\s+(?:re-?)?exports?\\b/i", "/^\\W*(?:\\*\\*[^*]{1,40}\\*\\*:?\\s*)?remove[sd]?\\s+(?:the\\s+)?(?:\\x60[^\\x60]+\\x60|[\\w$.-]+)(?:(?:\\s*,\\s*|(?:\\s+|(?<=\\x60))and\\s*)(?:\\x60[^\\x60]+\\x60|[\\w$.-]+))*\\s+(?:re-?)?exports?\\b/i", "", "word"],
  ["live/changelog.ts", "/`([^`<]+?)\\s*<[^<>`]*>`_{1,2}/g", "/`([^`<]*[^`<\\s])\\s*<[^<>`]*>`_{1,2}/g", "", "blank"],
  ["live/changelog.ts", "/^\\[\\s*(v?\\d+\\.\\d+(?:\\.\\d+)?)\\s*,\\s*([^\\]]*)\\]/", "/^\\[\\s*(v?\\d+\\.\\d+(?:\\.\\d+)?)\\s*,\\s*(?!\\s)([^\\]]*)\\]/"],
  ["live/changelog.ts", "/^(\\s*)(?:[-*+•]|\\d+[.)])\\s+(.*)$/", "/^(\\s*)(?:[-*+•]|\\d+[.)])\\s+(?!\\s)(.*)$/"],
  ["live/go-path.ts", "/^\\s*module\\s+(\"?)([^\\s\"]+)\\1\\s*(?:\\/\\/.*)?$/m", "/^[^\\S\\n\\r\\u2028\\u2029]*module\\s+(\"?)([^\\s\"]+)\\1\\s*(?:\\/\\/.*)?$/m", "groups"],
  ["live/go-releases.ts", "/^\\s*\\[\\s*(v\\S+?)\\s*,\\s*(v\\S+?)\\s*\\]\\s*$/", "/^\\s*\\[\\s*(v[^\\s,]+)\\s*,\\s*(v[^\\s\\]]+)\\s*\\]\\s*$/", "", "comma"],
  ["live/go-releases.ts", "/^\\s*retract\\s+(.*)$/", "/^\\s*retract\\s+(?!\\s)(.*)$/"],
  ["live/go-releases.ts", "/^\\s*module(?=[\\s(\"`])\\s*(.*)$/", "/^\\s*module(?=[\\s(\"`])\\s*(?!\\s)(.*)$/"],
  ["live/go-releases.ts", "/^\\s*require\\b\\s*(.*)$/", "/^\\s*require\\b\\s*(?!\\s)(.*)$/"],
  ["live/go-releases.ts", "/^[A-Za-z0-9][A-Za-z0-9._~-]*\\.[A-Za-z0-9._~-]+(?:\\/[A-Za-z0-9._~-]+)*$/", "/^(?=[^./]+\\.[^/])[A-Za-z0-9][A-Za-z0-9._~-]*(?:\\/[A-Za-z0-9._~-]+)*$/"],
  ["live/js-lockfile-readers.ts", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):[ ]+(.+)$/", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):[ ]+(?! )(.+)$/", "", "blank"],
  ["live/js-lockfile-readers.ts", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):(?:\\s+(.*))?$/", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):(?:\\s+(?!\\s)(.*))?$/"],
  ["live/lockfile-parents.ts", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):\\s*(.+)$/", "/^(?:'([^']+)'|\"([^\"]+)\"|([^\\s:'\"]+)):\\s*(?!\\s)(.+)$/", "", "blank"],
  ["live/lockfile-parents.ts", "/^specifier:\\s*(.+)$/", "/^specifier:\\s*(?!\\s)(.+)$/", "", "blank"],
  ["live/lockfile-parents.ts", "/^version:\\s*(.+)$/", "/^version:\\s*(?!\\s)(.+)$/", "", "blank"],
  ["project-tree.ts", "/^\\s*name\\s*=\\s*\"([^\"]+)\"/m", "/^[^\\S\\n\\r\\u2028\\u2029]*name\\s*=\\s*\"([^\"\\n]+)\"/m", "groups", "line end"],
  ["live/lockfile-parsers-pygo.ts", "/^[ \\t]*(?:-r|--requirement)[ \\t=]+\\S+\\.txt[ \\t\\r]*$/m", "/^[ \\t]*(?:-r|--requirement)[ \\t=]+(?![ \\t=])\\S+\\.txt[ \\t\\r]*$/m", "", "equals"],
  ["live/lockfile-parsers-pygo.ts", "/^#\\s*via\\b\\s*(.*)$/", "/^#\\s*via\\b\\s*(?!\\s)(.*)$/"],
  ["live/lockfile-parsers-pygo.ts", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\s*\\[[^\\]]*\\])?\\s*(.*)$/", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\\s*\\[[^\\]]*\\])?\\s*(?!\\s)(.*)$/"],
  ["live/pygo-parents.ts", "/^\\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\s*\\[[^\\]]*\\])?\\s*(.*)$/", "/^\\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\\s*\\[[^\\]]*\\])?\\s*(?!\\s)(.*)$/"],
  ["live/lockfile-parsers-pygo.ts", "/^\\S+\\s+v\\d+\\.\\d+\\.\\d+\\S*\\s+h\\d+:[A-Za-z0-9+/=]+$/", "/^\\S+\\s+v\\d+\\.\\d+\\.\\d+(?!\\d)\\S*\\s+h\\d+:[A-Za-z0-9+/=]+$/"],
  ["live/lockfile-parsers.ts", "/(\\d+\\.\\d+\\.\\d+(?:-[\\w.]+)?)/", "/(?<!\\d)(\\d+\\.\\d+\\.\\d+(?:-[\\w.]+)?)/"],
  ["live/npm-spec.ts", "/^[^:@%/\\\\\\s.~-][^:@%/\\\\\\s]*\\/[^:@\\s/\\\\%]+(?:#.*)?$/", "/^[^:@%/\\\\\\s.~-][^:@%/\\\\\\s]*\\/[^:@\\s/\\\\%][^:@\\s/\\\\%#]*(?:#.*)?$/"],
  ["live/version-compare.ts", "/^v?(\\d+(?:\\.\\d+){0,3})(?:[._-]?(stable|beta|b|alpha|a|rc|patch|pl|p)((?:[.-]?\\d+)*))?(?:[.-]?(dev))?(?:\\+[0-9a-z.-]+)?$/i", "/^v?(\\d+(?:\\.\\d+){0,3})(?:[._-]?(stable|beta|b|alpha|a|rc|patch|pl|p)((?:[.-]\\d|\\d)*))?(?:[.-]?(dev))?(?:\\+[0-9a-z.-]+)?$/i"],
  ["live/private-hosts.ts", "/^(\"(?:[^\"\\\\]|\\\\.)*\"|'[^']*'|[A-Za-z0-9_.-]+)\\s*=\\s*(.+)$/", "/^(\"(?:[^\"\\\\]|\\\\.)*\"|'[^']*'|[A-Za-z0-9_.-]+)\\s*=\\s*(?!\\s)(.+)$/", "", "blank"],
  ["live/private-packages.ts", "/^(use|replace)\\s+(.+)$/", "/^(use|replace)\\s+(?!\\s)(.+)$/", "", "blank"],
  ["live/private-packages.ts", "/^\\s*([A-Z0-9_]+)\\s*=\\s*(.*)$/", "/^\\s*([A-Z0-9_]+)\\s*=\\s*(?!\\s)(.*)$/"],
  ["live/private-packages.ts", "/^([\\w.-]+)\\s*[=:]\\s*(.*)$/", "/^([\\w.-]+)\\s*[=:]\\s*(?!\\s)(.*)$/"],
  ["live/private-packages.ts", "/^([A-Za-z-]+)\\s*=\\s*(.*)$/", "/^([A-Za-z-]+)\\s*=\\s*(?!\\s)(.*)$/"],
  ["live/private-packages.ts", "/^\\s*\\[workspace\\]/m", "/^[^\\S\\n\\r\\u2028\\u2029]*\\[workspace\\]/m", "test"],
  ["live/project-python.ts", "/^[ \\t]*(\\[\\[?)[ \\t]*([A-Za-z0-9_.\\-\" ]+?)[ \\t]*\\]\\]?[ \\t]*(?:#.*)?$/gm", "/^[ \\t]*(\\[\\[?)[ \\t]*([A-Za-z0-9_.\\-\"](?:[A-Za-z0-9_.\\-\" ]*[A-Za-z0-9_.\\-\"])?)[ \\t]*\\]\\]?[ \\t]*(?:#.*)?$/gm", "", "blank"],
  ["live/range-satisfies.ts", "/^(\\^|~>?|>=|<=|>|<|=)?\\s*(.*)$/", "/^(\\^|~>?|>=|<=|>|<|=)?\\s*(?!\\s)(.*)$/"],
  ["live/release-age.ts", "/^([A-Za-z0-9._-]+)(\\[\\])?\\s*=\\s*(.*)$/", "/^([A-Za-z0-9._-]+)(\\[\\])?\\s*=\\s*(?!\\s)(.*)$/"],
  ["live/release-age.ts", "/^([A-Za-z0-9_.\"-]+)\\s*=\\s*(.+)$/", "/^([A-Za-z0-9_.\"-]+)\\s*=\\s*(?!\\s)(.+)$/", "", "blank"],
  ["live/release-age.ts", "/^(\\d*\\.?\\d+)\\s*(ms|s|m|h|d|w)$/", "/^(\\d+(?:\\.\\d+)?|\\.\\d+)\\s*(ms|s|m|h|d|w)$/"],
  ["live/release-age.ts", "/([A-Za-z0-9._-]+)\\s*=\\s*(false|\"[^\"]*\")/g", "/(?<![A-Za-z0-9._-])([A-Za-z0-9._-]+)\\s*=\\s*(false|\"[^\"]*\")/g", "", "after"],
  ["live/upgrade-guides.ts", "/(?:^|[^a-z0-9.])v?(\\d{1,3})(?:\\.(?:\\d{1,3}|x))*\\s*(?:[-_ ]+to[-_ ]+|\\s*(?:->|=>|\\u2192)\\s*)v?(\\d{1,3})(?:\\.(\\d{1,3}|x))?/", "/(?:^|[^a-z0-9.])v?(\\d{1,3})(?:\\.(?:\\d{1,3}|x))*(?:\\s*(?:[-_][-_ ]*|(?<= ))to[-_ ]+|\\s*(?:->|=>|\\u2192)\\s*)v?(\\d{1,3})(?:\\.(\\d{1,3}|x))?/"],
  ["live/upgrade-guides.ts", "/:[\\w.:+-]+:`(~?)\\.?(?:_[A-Za-z]+\\.)?([^`<]+?)(?:\\s*<[^>]*>)?`/g", "/:[\\w.:+-]{1,200}:`(~?)\\.?(?:_[A-Za-z]+\\.)?([^`<]*[^`<\\s])\\s*(?:<[^>`]*>)?`/g", "", "link"],
  ["live/upgrade-guides.ts", "/`([^`<]+?)\\s*<[^>]+>`__?/g", "/`([^`<]*[^`<\\s])\\s*<[^>`]+>`__?/g", "", "link"],
  ["live/upgrade-guides.ts", "/^(\\s*)\\.\\.\\s+([\\w:-]+)::(.*)$/", "/^(\\s*)\\.\\.\\s+([\\w:-]{1,200})::(.*)$/"],
  ["live/upgrade-related.ts", "/^\\s*([^\\s/]+\\.[^\\s]+)\\s+(v\\d[^\\s]*)/", "/^\\s*([^\\s/][^\\s/.]*\\.[^\\s]+)\\s+(v\\d[^\\s]*)/"],
  ["project-manifests.ts", "/^\\s*[A-Za-z0-9_.-]+\\s*=/gm", "/^[^\\S\\n\\r\\u2028\\u2029]*[A-Za-z0-9_.-]+\\s*=/gm", "count"],
  ["project-manifests.ts", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-]*[\\\\/])/", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._\\\\/-])/"],
  ["project-scanner.ts", "/^(dependencies|dev-dependencies|build-dependencies)(?:\\s*\\.\\s*(.+))?$/", "/^(dependencies|dev-dependencies|build-dependencies)(?:\\s*\\.\\s*(?!\\s)(.+))?$/", "", "blank"],
  ["tools/what-should-i-know.ts", "/^[^/]*\\.[^/]+\\//", "/^[^/.]*\\.[^/]+\\//"],
  ["tools/briefing-command-check.ts", "/(?<![\\w@\\/.-])([a-z0-9.-]+\\.[a-z]{2,}\\/[^\\s@`'\"]+)@(v[^\\s,;`'\")\\]]+)/gi", "/(?<![\\w@\\/.-])([a-z0-9.-]+\\.[a-z]{2,}\\/[^\\s@`'\"]{1,300})@(v[^\\s,;`'\")\\]]+)/gi"],
  ["tools/briefing-names.ts", "/(?<![\\w/.-])((?:[<>=~^]=?)?v?\\d+\\.\\d[\\w.+-]*)[ \\t]*\\/[ \\t]*(?=@?[A-Za-z])/g", "/(?<![\\w/.-])((?:[<>=~^]=?)?v?\\d+\\.\\d[\\w.+-]{0,300})[ \\t]*\\/[ \\t]*(?=@?[A-Za-z])/g"],
  ["tools/briefing-names.ts", "/\\s*\\|\\|\\s*/g", "/(?<!\\s)\\s*\\|\\|\\s*|\\|\\|\\s*/g"],
  ["tools/briefing-names.ts", "/\\s*,\\s*/g", "/(?<!\\s)\\s*,\\s*|,\\s*/g"],
  ["tools/briefing-snippets.ts", "/^\\[\\s*([^[\\]]+?)\\s*\\]$/", "/^\\[\\s*([^[\\]\\s](?:[^[\\]]*[^[\\]\\s])?)\\s*\\]$/", "", "blank"],
  ["tools/briefing-snippets.ts", "/^(\"?)([A-Za-z0-9][\\w.-]*)\\1\\s*=\\s*(.*)$/", "/^(\"?)([A-Za-z0-9][\\w.-]*)\\1\\s*=\\s*(?!\\s)(.*)$/"],
  ["tools/briefing-snippets.ts", "/\\brequire\\s+([a-z0-9.-]+\\.[a-z]{2,}\\/[^\\s]+?)\\s+(v[\\w.+-]+?)(?=[.,;:!?)]*(?:\\s|$))/gi", "/\\brequire\\s+([a-z0-9.-]+\\.[a-z]{2,}\\/[^\\s]+?)\\s+(v[\\w.+-]{1,300}?)(?=[.,;:!?)]{0,300}(?:\\s|$))/gi"],
  ["tools/briefing-snippets.ts", "/([\\w-]+)\\s*=\\s*(\"[^\"]*\"|'[^']*'|true|false|\\[[^\\]]*\\])\\s*,?/g", "/(?<![\\w-])([\\w-]+)\\s*=\\s*(\"[^\"]*\"|'[^']*'|true|false|\\[[^\\]]{0,900}\\])\\s*,?/g", "", "after"],
  ["tools/briefing-stored-advisories.ts", "/^Affected: (\\S+) \\(([^)\\n]+)\\)[ \\t\\r]*$/gm", "/^Affected: (\\S+) \\(([^)\\n\\r\\u2028\\u2029]+)\\)[ \\t\\r]*$/gm", "", "line end"],
  ["tools/dependency-check-rust-version.ts", "/[.\\s]+$/", "/(?<![.\\s])[.\\s]+$/"],
  ["untrusted-text.ts", "/[\\s,;:.]+$/", "/(?<![\\s,;:.])[\\s,;:.]+$/"],
  ["tools/project-scope.ts", "/^[\\\\/]{2}(?:wsl\\$|wsl\\.localhost)[\\\\/]+[^\\\\/]+(?:[\\\\/]+(.*))?$/i", "/^[\\\\/]{2}(?:wsl\\$|wsl\\.localhost)[\\\\/]+[^\\\\/]+(?:[\\\\/]+(?![\\\\/])(.*))?$/i"],
  ["tools/upgrade-impact-callsites.ts", "/\\s+as\\s+/", "/(?<!\\s)\\s+as\\s+/", "split"],
  ["tools/upgrade-impact-changelog.ts", "/^(v?\\d+(?:\\.\\d+)*).*$/", "/^(v?\\d+(?:\\.\\d+)*)[^]*$/", "", "line end"],
  ["tools/upgrade-impact-changelog.ts", "/^\\/+|\\/+$/g", "/^\\/+|(?<!\\/)\\/+$/g"],
  ["tools/upgrade-impact-report.ts", "/`+([^`\\n]{1,120})`+/g", "/(?<!`)`+([^`\\n]{1,120})`+/g"],
  ["tools/upgrade-impact-report.ts", "/\\s+by @[\\w.-]+(?:\\[bot\\])?\\s+in\\s+https?:\\/\\/\\S+/g", "/(?<!\\s)\\s+by @[\\w.-]+(?:\\[bot\\])?\\s+in\\s+https?:\\/\\/\\S+/g"],
  ["tools/upgrade-plan-introduced.ts", "/^ {2}(\\S[^\\n]*?):\\s*$/gm", "/^ {2}(\\S[^\\n\\r\\u2028\\u2029]*?):\\s*$/gm", "", "line end"],
  ["tools/upgrade-plan-sequence.ts", "/^go get (\\S+@\\S+(?: \\S+@\\S+)*)$/", "/^go get ([^\\s@]+@\\S+(?: [^\\s@]+@\\S+)*)$/", "", "at"],
  ["tools/upgrade-plan-sequence.ts", "/\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?/", "/(?<!\\d)\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?/"],
  ["tools/upgrade-plan-peers.ts", "/\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.]+)?/g", "/(?<!\\d)\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.]+)?/g"],
  ["tools/upgrade-plan-peers.ts", "/^ {6}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(.+)$/", "/^ {6}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(?!\\s)(.+)$/", "", "blank"],
  ["tools/upgrade-plan-peers.ts", "/^ {4}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(.+)$/", "/^ {4}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(?!\\s)(.+)$/", "", "blank"],
  ["tools/upgrade-plan-peers.ts", "/^ {8}version:\\s*(.+)$/", "/^ {8}version:\\s*(?!\\s)(.+)$/", "", "blank"],
  ["tools/upgrade-plan-peers.ts", "/^ {6}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(.*)$/", "/^ {6}('[^']+'|\"[^\"]+\"|[^\\s:]+):\\s*(?!\\s)(.*)$/"],
  ["tools/upgrade-plan-py-joint.ts", "/\\s*\\\\$/", "/(?<!\\s)\\s*\\\\$/"],
  ["tools/upgrade-plan-py-joint.ts", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^\\]]*\\])?==([^\\s;\\\\]+)/gm", "/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^\\]\\n\\r\\u2028\\u2029]*\\])?==([^\\s;\\\\]+)/gm", "", "line end"],
  ["tools/upgrade-plan-runnable.ts", "/^uv lock --upgrade-package (\\S+)==(\\S+)$/", "/^uv lock --upgrade-package ([^\\s=]+)==(\\S+)$/", "", "equals"],
  ["tools/upgrade-plan-runnable.ts", "/\\s+or\\s+/", "/(?<!\\s)\\s+or\\s+/", "split"],
  ["tools/upgrade-plan-runnable.ts", "/\\s+and\\s+/", "/(?<!\\s)\\s+and\\s+/", "split"],
  ["tools/upgrade-planner-lever-holds.ts", "/\\s*\\(`[^`]*`\\)/g", "/(?<!\\s)\\s*\\(`[^`]*`\\)/g"],
  ["live/private-guard.ts", "/^[a-z][a-z0-9+.-]*:\\/\\/(?:[^@/]*@)?([^/:@]+)(?::\\d*)?\\/+(.+)$/i", "/^[a-z][a-z0-9+.-]*:\\/\\/(?:[^@/]*@)?([^/:@]+)(?::\\d*)?\\/+(?!\\/)(.+)$/i", "", "slashes"],
  ["project-scanner.ts", "/^(['\"])(.*?)\\1\\s*\\.(.*)$/", "/^(['\"])(.*?)\\1\\s*\\.([^]*)$/", "", "line end"],
  ["tools/knowledge-gap-grading.ts", "/\\bv?\\d+\\.\\d+(?:\\.\\d+)?(?:[-+][0-9A-Za-z.-]+)?\\b/g", "/\\bv?\\d+\\.\\d+(?:\\.\\d+)?(?:[-+][0-9A-Za-z.-]{1,300})?\\b/g"],
];

describe("an expression that was changed answers as the one before it", () => {
  it.each(PAIRS)("%s: %s", (file, before, after, use = "", differs = "") => {
    const now = expressionsOf(path.join(SRC, file)).map((e) => `/${e.source}/${e.flags}`);
    expect(now, "the pair is not what the code holds").toContain(after);
    expect(now, "the old expression is back").not.toContain(before);
    const [old, fresh, next] = [read(before), read(after), sampler(before)];
    const answer = (re: RegExp, text: string): unknown => (use === "test" ? re.test(text) : use === "split" ? text.trim().split(re) : use === "groups" ? re.exec(text)?.slice(1) : use === "count" ? matches(re, text).length : matches(re, text));
    let met = 0;
    for (let i = 0; i < 20_000; i++) {
      const text = next();
      const was = answer(old, text);
      if (Array.isArray(was) ? was.length > 0 : was) met++;
      const is = answer(fresh, text);
      if (JSON.stringify(is) === JSON.stringify(was)) continue;
      if (differs !== "" && DIFFERS[differs](text, matches(old, text))) continue;
      expect(is, JSON.stringify(text)).toEqual(was);
    }
    expect(met).toBeGreaterThan(1_000);
  }, 60_000);
});

let seed = 20261228;
const rnd = () => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed / 4294967296;
};
const pick = <T,>(of: readonly T[]): T => of[Math.floor(rnd() * of.length)];
const made = (parts: readonly string[], most: number): string => Array.from({ length: Math.floor(rnd() * most) }, () => pick(parts)).join("");
/** Holds `now` to `old` on `n` texts made of `parts`. */
const same = (n: number, parts: readonly string[], most: number, now: (t: string) => unknown, old: (t: string) => unknown): void => {
  for (let i = 0; i < n; i++) {
    const text = made(parts, most);
    expect(now(text), JSON.stringify(text)).toEqual(old(text));
  }
};
const quoted = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

describe("a reader that is no expression any more answers as the expression it replaces", () => {
  /** Every `withoutTail(..., /start/g)` and every `withoutEnd(..., "chars")` of src/, by reading it. */
  const texts = sourceFiles(SRC).filter((f) => !f.endsWith("text-runs.ts")).map((f) => fs.readFileSync(f, "utf8")).join("\n");
  const starts = [...new Set([...texts.matchAll(/, (\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[\n])+\/gi?)\)/g)].map((m) => m[1]))].filter((s) => texts.includes(`, ${s})`) && /withoutTail\(/.test(texts));
  const ends = [...new Set([...texts.matchAll(/withoutEnd\([^\n]*?, ("(?:[^"\\]|\\.)*")\)/g)].map((m) => JSON.parse(m[1]) as string))];

  it("the call sites are found", () => {
    expect(starts).toEqual(expect.arrayContaining(["/\\s#/g", "/(^|\\s)#/g", "/\\/\\//g", "/@/g", "/\\.git(?=@|$)/gi"]));
    expect(ends).toEqual(expect.arrayContaining(["/", ".", ".,;:)"]));
  });

  it("withoutTail, for each start a caller gives it", () => {
    for (const s of starts) {
      const start = read(s);
      const old = new RegExp(`${start.source}.*$`, start.flags.replace("g", ""));
      const parts = ["a", " ", " ", "#", "//", "/", "@", "[", "(", "=", "==", "<", "~", "^", ">", "!", "?", ":", "-", "+", ".", "_", ".git", "/@v", "/@latest", "\n", "\r", "\u2028", "\t"];
      // (`(?=...|$)`: the end of the text, which nothing follows.)
      same(6_000, parts, 9, (t) => withoutTail(t, start), (t) => t.replace(old, ""));
    }
  }, 60_000);

  it("withoutEnd, for each set of characters a caller gives it", () => {
    for (const chars of ends) same(4_000, [...chars, "a", " ", "\n", chars], 9, (t) => withoutEnd(t, chars), (t) => t.replace(new RegExp(`[${chars.replace(/[\]\\^-]/g, "\\$&")}]+$`), ""));
  }, 60_000);

  it("the quoted strings of a text that is no valid JSON", () => {
    const old = (text: string) => [...text.matchAll(/"((?:[^"\\\r\n]|\\.)*)"/g)].map((m) => m[1]);
    same(60_000, ['"', '"', '\\"', "\\\\", "\\", "a", "b:", " ", "\n", "\r", "\u2028", "/", "https://zq.example/x"], 14, (t) => [...quotedStrings(t)], old);
    expect([...quotedStrings('{"a": "b\\"c", "d": "e')]).toEqual(["a", 'b\\"c', "d"]);
    // A line of escaped quotes that nothing closes is read once: begun again at each, it was read in the square.
    const line = `"${'\\"'.repeat(20_000)}`;
    const before = _quotedReadForTests();
    expect([...quotedStrings(`${line}\n"x"`)]).toEqual(["x"]);
    expect(_quotedReadForTests() - before).toBeLessThan(2 * line.length);
  });

  it("between and betweenAll", () => {
    const parts = ["a = [", "a = [", "]", "]", "x", "\n", " ", "[", "] ", "\r"];
    same(30_000, parts, 9, (t) => between(t, /^a = \[/m, /\]/g), (t) => /^a = \[([\s\S]*?)\]/m.exec(t)?.[1]);
    same(30_000, parts, 9, (t) => between(t, /^a = \[/m, /^\]/gm), (t) => /^a = \[([\s\S]*?)^\]/m.exec(t)?.[1]);
    same(30_000, parts, 12, (t) => [...betweenAll(t, /^a = \[/gm, /\][ \t\r]*$/gm)], (t) => [...t.matchAll(/^a = \[([\s\S]*?)\][ \t\r]*$/gm)].map((m) => m[1]));
    same(30_000, parts, 14, (t) => [...betweenAll(t, /a = \[/g, /\]/g, 4)], (t) => [...t.matchAll(/a = \[([\s\S]{0,4}?)\]/g)].map((m) => m[1]));
    expect(lastLineEndIn("a\nb\u2028c")).toBe(3);
  });

  // Counted, not timed: a search for one character is so quick that a thousand of them too many pass any bound on some machine.
  it("betweenAll looks for a tail once for each it takes, and once when there is none", () => {
    class Counted extends RegExp {
      calls = 0;
      override exec(text: string): RegExpExecArray | null {
        this.calls++;
        return super.exec(text);
      }
    }
    const none = new Counted("\\]", "g");
    expect([...betweenAll("a = [".repeat(1_000), /a = \[/g, none)]).toEqual([]);
    expect(none.calls).toBe(1);
    const far = new Counted("\\]", "g");
    expect([...betweenAll(`${"a = [".repeat(1_000)}]`, /a = \[/g, far, 20)]).toHaveLength(1);
    expect(far.calls).toBe(1);
  });

  it("a set of semver ranges", () => {
    const XR = "(?:0|[1-9]\\d*|[xX*])", IDS = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
    const partial = `v?${XR}(?:\\.${XR}(?:\\.${XR}(?:-${IDS})?(?:\\+${IDS})?)?)?`;
    const comparator = `(?:<=|>=|<|>|=|~>?|\\^)?\\s*${partial}`;
    const range = `(?:${partial}\\s+-\\s+${partial}|${comparator}(?:\\s+${comparator})*)`;
    const old = new RegExp(`^\\s*(?:${range})?\\s*(?:\\|\\|\\s*(?:${range})?\\s*)*$`);
    let ranges = 0;
    same(60_000, ["1", "1.2.3", "x", "*", "v1.0.0-rc.1+b", " ", " ", "  ", "||", " || ", "|", ">=", "^", "~>", " - ", "-", "\t", "a"], 8, (t) => { const is = isSemverRange(t); if (is) ranges++; return is; }, (t) => old.test(t));
    expect(ranges).toBeGreaterThan(10_000);
  });

  it("a workspace glob", () => {
    const old = (glob: string, rel: string) => new RegExp(`^${withoutEnd(glob.replace(/^\.\//, ""), "/").split("/").map((s) => (s === "**" ? ".*" : quoted(s).replace(/\\\*/g, "[^/]*"))).join("/")}$`).test(rel);
    let hit = 0;
    for (let i = 0; i < 60_000; i++) {
      const [glob, rel] = [made(["a", "b", "/", "/", "*", "**", "**/", "./", ".", "ab"], 7), made(["a", "b", "/", "/", ".", "ab", "\n"], 7)];
      const was = old(glob, rel);
      if (was) hit++;
      expect(globMatches(glob, rel), JSON.stringify([glob, rel])).toBe(was);
    }
    expect(hit).toBeGreaterThan(3_000);
  });

  it("the names of requirement files, the string literals of a source file, the clauses a summary drops, a key", () => {
    same(40_000, ["requirements", "Requirements", ".txt", ".TXT", "-dev", "/", " ", "a", "."], 6, namesRequirements, (t) => /requirements[\w.-]*\.txt$/i.test(t));
    same(40_000, ['"', "'", "`", "\\", '\\"', "a", "\n", "b c", "\\\n", "\r"], 12, (t) => [...literalsIn(t)].map((l) => [l.index, l.text]), (t) => [...t.matchAll(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g)].map((m) => [m.index, m[0]]));
    same(40_000, ["see it", " see it", ";", "; ", ".", ",", "a", " ", "it"], 10, (t) => withoutClauses(t, /\bsee it\b/), (t) => t.replace(/[;,]?[^;]*\bsee it\b[^;.]*/g, ""));
    same(40_000, ["a", "/", "/v2", "/v10", "v", "b.c", "!"], 7, forbiddenKey, (t) => baseName(t).replace(/!/g, "").replace(/^(.+\/.+)\/v\d+$/, "$1").replace(/[-_.]+/g, "-"));
  });

  it("a token of three parts, wherever it stands in a word", () => {
    const old = /eyJ[\w-]{8,}\.[\w-]{8,}/;
    let tokens = 0;
    for (let i = 0; i < 40_000; i++) {
      const text = made(["eyJ", "eyJ", "abcd", "eyJ12345678", "12345678", "12345678", ".", ".", ".", "-", "/"], 9);
      if (/^[0-9a-f]{12,}$/i.test(text.trim())) continue;
      const was = old.test(text);
      if (was) tokens++;
      expect(credentialShape(text), text).toBe(was);
    }
    expect(tokens).toBeGreaterThan(1_000);
  });

  it("the brackets of a heading and of a guide's prose, a repository's address, and the comment after a module line", () => {
    const rest = (t: string) => t.replace(/\]?\([^)]*\)/g, " ").replace(/\[[^\]]*\]/g, " ").replace(/[-–—/:,.*_#()[\]<>|]/g, " ").trim();
    for (let i = 0; i < 30_000; i++) {
      const tail = made(["(", ")", "[", "]", " ", "a", "zq ", "](", "b"], 9);
      const heading = parseVersionHeading(`1.2.3 ${tail}`);
      expect(heading !== null, JSON.stringify(tail)).toBe(rest(` ${tail.trimEnd()}`).split(/\s+/).filter(Boolean).length <= 2);
    }
    const inline = (t: string) => t.replace(/!\[[^\]]*\]\([^)]*\)/g, "").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/\{\/\*.*?\*\/\}/g, "").replace(/[ \t]+/g, " ").trim();
    same(30_000, ["![", "[", "](", "]", "(", ")", "a", " ", "{/*", "*/}", "b"], 10, (t) => parseMarkdownSections(`x ${t}`).map((s) => s.prose).join("\n"), (t) => inline(`x ${t}`));
    const repo = (raw: string) => /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(raw) ?? /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$/i.exec(raw);
    same(30_000, ["github.com/", "github.com:", "zq", "/", ".git", "#a", "?b", "\n", "\r", "zq-b", "https://"], 7, (t) => parseGithubRepo(t) !== null, (t) => { const m = repo(t.trim()); return t !== "" && m !== null && /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(m[1]) && m[2].replace(/\.git$/, "") !== ""; });
    expect(parseModuleDeprecation("module zq.example/m // Deprecated: use zq.example/n // now")).toBe("use zq.example/n // now");
    expect(goModModulePath("module   zq.example/m // why")).toBe("zq.example/m");
  });
});

describe("a long text is read in a time no reader in the square comes near", () => {
  /** A reader was too slow for the shorter text: the longer one, minutes for a reader in the square, is not tried. */
  let tooSlow = false;
  describe.each([[100_000, 2_500], [300_000, 5_000]])("%i characters, under %i ms", (N, bound) => {
    const quick = (name: string, run: () => void) => {
      if (tooSlow) throw new Error("a shorter text was read too slowly already");
      const started = performance.now();
      run();
      const took = performance.now() - started;
      if (took >= bound) tooSlow = true;
      expect(took, name).toBeLessThan(bound);
    };
    it("a trailing run, a comment, what stands between a head and a tail", () => {
      quick("withoutEnd", () => expect(withoutEnd(`${"/".repeat(N)}x`, "/")).toHaveLength(N + 1));
      quick("withoutTail", () => expect(withoutTail(`${" #".repeat(N)}\rx`, /(^|\s)#/g)).toHaveLength(2 * N + 2));
      quick("between", () => expect(between("a = [\n".repeat(N / 2), /^a = \[/m, /^\]/gm)).toBeUndefined());
      quick("betweenAll", () => expect([...betweenAll("a = [".repeat(N), /a = \[/g, /\]/g)]).toEqual([]));
      quick("betweenAll, far tail", () => expect([...betweenAll(`${"a = [".repeat(N)}]`, /a = \[/g, /\]/g, 20)]).toHaveLength(1));
    }, 60_000);
    it("short texts that took minutes", () => {
      quick("a set of ranges", () => expect(isSemverRange(`${" || ".repeat(20)}!`)).toBe(false));
      quick("a Composer version", () => expect(parseComposerVersion(`1.0-beta${"1".repeat(30)}!`)).toBeNull());
      quick("a workspace glob", () => expect(globMatches(`${"**/".repeat(9)}b`, "a/".repeat(60))).toBe(false));
    }, 60_000);
    it("a word like a token, a source file's quotes, a summary's clauses, brackets", () => {
      quick("token", () => expect(credentialShape("eyJ".repeat(N / 3))).toBe(false));
      quick("literals", () => expect([...literalsIn(`"${'\\"'.repeat(N)}`)]).toEqual([]));
      quick("clauses", () => expect(withoutClauses(`${"a ".repeat(N / 2)}. see it`, /\bsee that\b/)).toHaveLength(N + 8));
      quick("guide", () => expect(parseMarkdownSections(`${"![".repeat(N / 4)}${"[a](".repeat(N / 4)}`)).toHaveLength(1));
      quick("requirement name", () => expect(namesRequirements(`${"requirements".repeat(N / 12)} .txt`)).toBe(false));
    }, 60_000);
  });
});
