// SPDX-License-Identifier: Apache-2.0
/**
 * The gate for long texts (second round on long lines, 2026-12-28). A regular expression that can be made to come back
 * over a long text takes the square of its length or worse, and holds the server while it does: `\/+$` on a run of slashes
 * in a Cargo.lock 18 s, an `npm:` alias of some 85 characters 116 s. The sweeps found what their shapes reached; this
 * reads EVERY expression of src/ (tests excluded) and judges it by its text (helpers/regex-runs.ts):
 *   - run: the search starts in every copy of a repeated text and reads on over the rest of them;
 *   - neighbours: two loops one after the other can both take the same text;
 *   - split: one loop can take the same text in two ways;
 *   - nested: a repeated group that holds a repetition, whether or not a text can be split two ways;
 *   - large: too many ways to judge.
 * Each must be gone from the code (a lookbehind, a bound, text-runs.ts) or be listed below with what bounds the text it
 * is applied to and where, or, for `nested` alone, why no text can be split two ways. A new one fails here on the day
 * it is written; a listed one that is gone fails too. "Unlikely" and "trusted input" are no reasons: every text comes
 * from a repository's files, a registry's answer or a tool's arguments.
 *
 * It is no proof. A class is tried on a sample of characters, a counted repetition under 1,000 is taken as short, a
 * lookaround longer than one character is not used to acquit, and a part of an expression that only a run knows is read
 * as a word (OPEN names each, with what it is). An expression built elsewhere and handed over is judged where it is
 * written. Nothing here judges a loop in code.
 */
import * as path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { judge } from "./helpers/regex-runs.js";
import { expressionsOf, sourceFiles } from "./helpers/regex-sources.js";

const SRC = path.resolve(__dirname, "..");

const DOTTED = "A repetition begins with a separator (a dot, a dash) that the digits or words before it do not take, or that ends the word before it";
const SLASHED = "A repetition begins with a slash, which no segment takes";
const BLANK = "A repetition begins with a blank, which no word takes";
const QUOTED = "Always matches: the closing quote is optional, so what one start read is taken and not read again; an escape is two characters and a plain one is no backslash";
const COMMAND = "The text is a command this server wrote: no word is longer than a name (214 characters, isShellSafeName) with a version (128, isShellSafeVersion; live/shell-safe.ts), no loop crosses a blank but over options, and no name begins with \"-\"";
const NAME_TOKEN = "The last alternative takes the whole run the others looked through, so it is not read again; a run of one or two characters is all that is left; a repetition begins with a slash";
const CLASSIFIED = "Asked only of classificationText's answer, which reads MAX_CLASSIFIED_CHARS (4,096 characters, live/changelog-classify.ts); a repetition begins with a comma or \"and\"";
const CHANGELOG_LINE = "Every line is cut to MAX_LINE (4,096 characters) before any expression sees it (parseChangelogWithin, live/changelog.ts)";
const SNIPPET_LINE = "the line is refused above MAX_READ_LINE (2,000 characters, tools/briefing-snippets.ts)";
const ENTRY = "An entry's text is cut to MAX_ENTRY_CHARS (400 characters, sanitizeEntry in live/changelog-classify.ts), and the heading it stands under is of a line cut to 4,096 (MAX_LINE, live/changelog.ts)";
const GITDIR = "The .git file is read to 4,096 bytes (readRuleFile's bound in live/cargo-platform.ts)";
const CARGO_ROUND = "NOT FIXED HERE: this file's readers are in another round (2026-12-28); a line is at most MAX_CONFIG_LINE (256 K characters, live/config-limits.ts), which does not make it quick";
const SHAPES = "Read for its text only: output-screen.ts splits it into its alternatives and credentialSpans reads those by position; the test by word is OTHER_SECRETS, which is judged by itself, and holdsJwt (tools/briefing-task-screen.ts)";

/** The judged expressions that stay, by file, kind and text: each with its reason. */
const LISTED: Array<[string, string]> = [
  ["cargo-pkgid.ts [nested] /(\\bcargo update(?: (?:-p|--package) [^\\s`\"'@:]+(?:[@:][^\\s`\"'@:]+)?)* (?:-p|--package) [A-Za-z0-9_-... (112)", BLANK],
  ["live/cargo-platform.ts [neighbours] /^gitdir:[ \\t]*(.+?)\\s*$/m", GITDIR],
  ["live/changelog-classify.ts [nested] /^\\W*(?:\\*\\*[^*]{1,40}\\*\\*:?\\s*)?remove[sd]?\\s+(?:the\\s+)?(?:\\x60[^\\x60]+\\x60|[\\w$.-]+)(?:(?:\\s*,\\s*... (180)", CLASSIFIED],
  ["live/changelog-classify.ts [run] /\\bno longer (?:accepts?|returns?|supports?|exports?|exported|exposed|re-?exports?|available|provide... (1695)", CLASSIFIED],
  ["live/changelog-classify.ts [run] /\\b(?:unused|unneeded|unnecessary|internal(?:ly)?|dead code|tests?|ci|lint(?:ing)?|typos?|comments?|... (422)", CLASSIFIED],
  ["live/changelog.ts [neighbours] /^\\[?(?:(version|release)\\s+|([A-Za-z@][\\w@/.-]*)(?:\\s+|@))?\\[?v?(\\d+\\.\\d+(?:\\.\\d+)?(?:(?:a|b|rc)\\d+... (150)", CHANGELOG_LINE],
  ["live/changelog.ts [neighbours] /^\\s*(?:\\*{0,2}(?:released|release date|date)\\*{0,2}(?:\\s+on)?\\s*:?\\s*(.*)|unreleased|\\(unreleased\\))\\s*$/i", CHANGELOG_LINE],
  ["live/changelog.ts [nested] /^\\s*(?:[-=*_]\\s*){3,}$/", `Each repetition begins with one of "-=*_", which its blanks cannot take; ${CHANGELOG_LINE}`],
  ["live/changelog.ts [neighbours] /^\\W*([A-Za-z][\\w -]{0,30}?)\\W*:\\W*$/", "The bullet is at most MAX_LABEL (120) characters: asked after that test in the same condition (live/changelog.ts)"],
  ["live/fix-paths.ts [nested] /^\\d+\\.\\d+\\.\\d+-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*$/", DOTTED],
  ["live/github-releases.ts [nested neighbours] /^(.*?)(\\d+\\.\\d+(?:\\.\\d+)*(?:[-.+]?[0-9A-Za-z][0-9A-Za-z.+-]*)?)$/", "The tag is refused over 256 characters two lines before (versionFromTag, live/github-releases.ts); its dotted parts begin with a dot no digit run takes"],
  ["live/github-releases.ts [neighbours] /^\\W*[A-Za-z][\\w -]{0,30}?\\W*:\\W*$/", "The text is the `\\S.{0,200}` of the line above it: at most 201 characters (listItems, live/github-releases.ts)"],
  ["live/go-releases.ts [nested] /^(?=[^./]+\\.[^/])[A-Za-z0-9][A-Za-z0-9._~-]*(?:\\/[A-Za-z0-9._~-]+)*$/", SLASHED],
  ["live/held-dependencies.ts [nested] /^=?\\s*v?(\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?)(?:\\+[0-9A-Za-z.-]+)?$/", DOTTED],
  ["live/lockfile-parsers-pygo.ts [run] /\"((?:[^\"\\\\]|\\\\.)*)(\"?)/g", QUOTED],
  ["live/lockfile-parsers-pygo.ts [run neighbours] /\\s#\\s*via\\s+(.+)$/", "The line is passed over above MAX_REQUIREMENT_LINE (4,096 characters) at the top of the loop (viaAnnotations, live/lockfile-parsers-pygo.ts)"],
  ["live/lockfile-parsers.ts [run] /(?:^|\\.)(?:dev-|build-)?dependencies(?:\\.(.+))?$/", "The line is passed over above MAX_LOCKFILE_LINE (4,096 characters) at the top of the loop (live/lockfile-parsers.ts)"],
  ["live/lockfile-parsers.ts [nested] /^\\s*(?:[A-Za-z0-9_-]+|\"(?:[^\"\\\\]|\\\\.)*\"|'[^']*')(?:\\s*\\.\\s*(?:[A-Za-z0-9_-]+|\"(?:[^\"\\\\]|\\\\.)*\"|'[^'... (111)", "Each repetition begins with a dot outside quotes, which no bare key takes, and a quoted key ends at its own quote; an escape is taken as two characters, and a plain one is no backslash"],
  ["live/lockfile-parsers.ts [nested] /^\\s*\\[\\[?\\s*(?:[A-Za-z0-9_-]+|\"(?:[^\"\\\\]|\\\\.)*\"|'[^']*')(?:\\s*\\.\\s*(?:[A-Za-z0-9_-]+|\"(?:[^\"\\\\]|\\\\.... (135)", "Each repetition begins with a dot outside quotes, which no bare key takes, and a quoted key ends at its own quote; an escape is taken as two characters, and a plain one is no backslash"],
  ["live/npm-spec.ts [nested] /[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*/", `${DOTTED}; between two comparators stands a blank, which no comparator takes at its end`],
  ["live/npm-spec.ts [nested] /^(?:(?:v?(?:0|[1-9]\\d*|[xX*])(?:\\.(?:0|[1-9]\\d*|[xX*])(?:\\.(?:0|[1-9]\\d*|[xX*])(?:-[0-9A-Za-z-]+(?:... (709)", `${DOTTED}; between two comparators stands a blank, which no comparator takes at its end`],
  ["live/npm-spec.ts [nested] /^v?(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?(?:\\+[0-9A-... (131)", `${DOTTED}; between two comparators stands a blank, which no comparator takes at its end`],
  ["live/osv-ranges.ts [neighbours] /^(v?)(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?(?:([-+])?([0-9A-Za-z][0-9A-Za-z.+-]*))?$/", "The bound is not read over MAX_VERSION_LENGTH (256 characters) on the line itself (coerceBound, live/osv-ranges.ts)"],
  ["live/osv-ranges.ts [nested] /^v?(\\d+(?:\\.\\d+)*)/", DOTTED],
  ["live/private-guard.ts [run] /(?:%[0-9a-f]{2})+/gi", "Always matches at a %xx and takes the whole run of them, so nothing it read is read again; a repetition is three characters that begin with %"],
  ["live/private-guard.ts [run neighbours] /[-_]v?\\d+\\.\\d+[\\w.+!-]*$/", "The text is cut to its last run of `[\\w.+!-]` in the lines before, so the last class always reaches the end and the first try decides (withoutFileVersion, live/private-guard.ts)"],
  ["live/private-guard.ts [nested run] /@[a-z0-9][\\w.-]*\\/[a-z0-9][\\w.-]*|[a-z0-9][\\w.-]*(?:\\/[\\w.-]+)+|@?[a-z0-9][\\w.-]{2,}/gi", NAME_TOKEN],
  ["live/private-packages.ts [nested] /^(?:[&!]\\S*(?:\\s+|$))+/", "Each repetition begins with & or ! and ends in the blanks no `\\S*` takes"],
  ["live/private-packages.ts [neighbours] /^\\s*([A-Z0-9_]+)\\s*=\\s*(.*)$/", CARGO_ROUND],
  ["live/private-packages.ts [neighbours] /^([\\w.-]+)\\s*[=:]\\s*(.*)$/", CARGO_ROUND],
  ["live/private-packages.ts [run] /\"((?:[^\"\\\\\\r\\n]|\\\\.)*)\"/g", CARGO_ROUND],
  ["live/private-packages.ts [run] /[:@].*$/", CARGO_ROUND],
  ["live/private-packages.ts [run] /^\\s*\\[workspace\\]/m", CARGO_ROUND],
  ["live/private-packages.ts [neighbours] /^([A-Za-z-]+)\\s*=\\s*(.*)$/", CARGO_ROUND],
  ["live/pygo-parents.ts [nested] /^\\s*(>=|>|~=|==)\\s*(\\d+(?:\\.\\d+)*)(\\.\\*)?\\s*$/", DOTTED],
  ["live/pypi-advice.ts [nested] /^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/", SLASHED],
  ["live/range-satisfies.ts [nested] /^(\\d+|[xX*])(?:\\.(\\d+|[xX*]))?(?:\\.(\\d+|[xX*]))?(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?$/", DOTTED],
  ["live/raw-retrieval.ts [nested] /^(\\d+(?:\\.\\d+)*)[-.]?(a|b|rc|alpha|beta|pre|dev)\\.?(\\d+)$/i", DOTTED],
  ["live/release-age.ts [run] /\"?((?:@[^/\\s\"@]+\\/)?[^@\\s\"-][^@\\s\"]*)@([=^~]?)([^\"\\s]+)\"?/g", COMMAND],
  ["live/release-age.ts [nested] /^pnpm update (?:-r )?((?:(?!--)\\S+)(?: (?!--)\\S+)*)(?: --depth Infinity)?(?: --no-save)?$/", BLANK],
  ["live/required-targets.ts [run] /'s own (?:go\\.mod requires|requirements bring in) .*is NOT a clean fix/", "The reasons of one row: the phrase is written once for each required target, at most MAX_REQUIRED_TARGETS (10, live/required-targets.ts), so at most ten starts"],
  ["live/semver-precedence.ts [nested] /^(\\d+)\\.(\\d+)\\.(\\d+)(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$/", DOTTED],
  ["live/shell-safe.ts [nested] /^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\\/[A-Za-z0-9._~-]+)*$/", SLASHED],
  ["live/upgrade-go.ts [nested] /^[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}(?:\\/[A-Za-z0-9._~+-]+)+$|^[a-z0-9][a-z0-9.-]*\\.[a-z]{2,}$/", SLASHED],
  ["live/upgrade-guides.ts [neighbours] /^(#{1,6})\\s+(.*?)\\s*#*\\s*$/", "The line is cut to 2,000 characters in the call itself (parseMarkdownSections, live/upgrade-guides.ts)"],
  ["live/upgrade-related.ts [nested] /^[\\w.@+-]+(?:\\/[\\w.@+-]+)*$/", SLASHED],
  ["live/upgrade-related.ts [run] /(?:^|[\\s,|])(?:\\^|~=?|>=|==|=)?\\s*v?(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?/", "The requirement is cut to 80 characters where it is read (`.slice(0, 80)`, live/upgrade-related.ts)"],
  ["live/upgrade-related.ts [nested] /^===?\\s*\\d+(?:\\.\\d+)*$/", DOTTED],
  ["live/upgrade-sources.ts [nested] /^v?\\d+(?:\\.\\d+)+\\b/", DOTTED],
  ["live/upgrade-sources.ts [nested] /^\\s*=+(?:\\s+=+)+\\s*$/", "A repetition is blanks and then `=`: neither takes the other"],
  ["live/upgrade-sources.ts [nested] /^(?:[\\w.@+-]+(?:\\/[\\w.@+-]+)*)?$/", SLASHED],
  ["live/version-compare.ts [nested] /^v?(?:(\\d+)!)?(\\d+(?:\\.\\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\\d*))?(?:(?:[-_.]?(?:... (197)", DOTTED],
  ["live/version-compare.ts [nested] /^[0-9]+(?:\\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?$/", DOTTED],
  ["project-manifests.ts [run] /\"((?:[^\"\\\\]|\\\\.)*)(\"?)|'([^']*)('?)/g", QUOTED],
  ["tools/briefing-canonical.ts [nested run] /(?<=^(?:pip|pip3))(?:\\.\\d+)+$/", "The lookbehind holds the start of the text, so there is one place to begin; a repetition begins with a dot no digit run takes"],
  ["tools/briefing-command-check.ts [nested] /^v?\\d+(?:\\.\\d+)*$/", DOTTED],
  ["tools/briefing-command-check.ts [nested] /^v?\\d+(?:\\.\\d+)+[-+][0-9a-z.-]+$/", DOTTED],
  ["tools/briefing-command-check.ts [nested] /(?<![\\w@\\/.-])([A-Za-z0-9][\\w.-]*)(?:\\[[\\w,.-]*\\])?((?:===?|~=|!=|>=|<=|<(?=\\s*\\d)|>(?=\\s*\\d))\\s*[\\... (160)", "A repetition begins with a comma, which neither a version nor the blanks around it take"],
  ["tools/briefing-command-check.ts [nested] /(?<![\\w@\\/.-])([A-Za-z0-9][\\w.-]*)(\\s*\\[[\\w,. -]{0,80}\\])?(\\s*)((?:===?|~=|!=|>=|<=|<|>)\\s*\\d[\\w.*+... (158)", "A repetition begins with a comma, which neither a version nor the blanks around it take"],
  ["tools/briefing-command-check.ts [nested] /^[ \\t]*(?:(?:[-*+]|\\d{1,3}[.)]|>|PS>|PS [^>\\n]{0,80}>|\\$|%)[ \\t]+)+/", "A repetition is a prompt or bullet of a few characters and then blanks: no prompt begins with a blank, and `PS [^>\\n]{0,80}>` ends at its `>`"],
  ["tools/briefing-command-check.ts [run neighbours] /--registry\\b|--config\\.registry=|--userconfig\\b|(?:^|[\\s\"'`])registry\\s*=|:registry\\b|--index-url\\b... (439)", "The one loop that is long is `[^)]{0,2000}`: 2,000 characters a start, over a task of at most MAX_TEXT_ARG_LENGTH (200,000, tool-args.ts), and a start needs `replace (` and a line end"],
  ["tools/briefing-confirm.ts [run] /\\s*\\(got [\\s\\S]*\\)\\s*$/", "The message quotes one version argument, refused above MAX_VERSION_ARG_LENGTH (256 characters, tool-args.ts) with a message that does not repeat it"],
  ["tools/briefing-names.ts [nested] /^(?:={1,3}|~=|!=|[~^]|[<>]=?)?v?\\d+(?:\\.(?:\\d+|x|\\*))*(?:-[\\w.-]+)?(?:\\+[\\w.-]+)?$/i", DOTTED],
  ["tools/briefing-new-packages.ts [nested] /^v?\\d+(?:\\.(?:\\d+|x|\\*))*(?:[-+][\\w.]+)?$/i", DOTTED],
  ["tools/briefing-private.ts [nested run] /(@[a-z0-9][\\w.-]*\\/[a-z0-9][\\w.-]*|[a-z0-9][\\w.-]*(?:\\/[\\w.-]+)+|[a-z0-9][\\w.-]{2,})/gi", NAME_TOKEN],
  ["tools/briefing-requested-versions.ts [nested] /^[a-z][\\w-]*(?:\\.[\\w-]+)*\\.[a-z]{2,}$/i", DOTTED],
  ["tools/briefing-snippets.ts [nested] /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\\[[A-Za-z0-9._-]+(?:,[A-Za-z0-9._-]+)*\\])?(\\()?((?:... (184)", `A repetition begins with a comma, which no version or extra takes; ${SNIPPET_LINE}`],
  ["tools/briefing-snippets.ts [nested run] /(?: --hash[= ][^ ]+)+ ?$/", `A repetition begins with a blank, which no hash takes; ${SNIPPET_LINE}`],
  ["tools/briefing-snippets.ts [run] /[.,;!]+ ?$/", "The tail of the line is matched as `\\S.{0,300}` four lines before: at most 301 characters (tools/briefing-snippets.ts)"],
  ["tools/briefing-snippets.ts [run] /\\s*,\\s+(?=[A-Za-z])|\\s+and\\s+/", "The tail of the line is matched as `\\S.{0,300}` four lines before: at most 301 characters (tools/briefing-snippets.ts)"],
  ["tools/briefing-task-scope.ts [nested] /^v?\\d+(?:\\.(?:\\d+|x|\\*))*(?:\\.\\d+)?(?:-[\\w.]+)?$/i", DOTTED],
  ["tools/briefing-task-screen.ts [nested] /^[\\w.-]+@[\\w-]+(?:\\.[\\w-]+)+:/", DOTTED],
  ["tools/briefing-task-screen.ts [run] /(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\\w{22,}|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9... (491)", SHAPES],
  ["tools/briefing-task-screen.ts [nested] /^(?:[=~<>!^]|v?\\d+(?:\\.(?:\\d+|x|\\*))+(?:[-+][\\w.]+)?[,;)]?$|\\*$|latest$)/i", DOTTED],
  ["tools/dependency-check-screen.ts [nested] /^[v=^~<>!]*\\d+(?:\\.\\d+)*/", DOTTED],
  ["tools/dependency-check-versions.ts [nested] /^v?(\\d+(?:\\.\\d+)*)\\.[xX*]$/", DOTTED],
  ["tools/dependency-check.ts [neighbours] /^==\\s*[^,*=\\s][^,*\\s]*\\+[^,*\\s]+$/", "`to` is refused above MAX_VERSION_ARG_LENGTH (256 characters, tool-args.ts) by lengthProblem earlier in validateItem (tools/dependency-check.ts)"],
  ["tools/upgrade-impact-callsites.ts [run] /(?:(?:const|let|var)\\s+(\\{[^}]{0,4000}\\}|[A-Za-z_$][\\w$]*)\\s*=\\s*)?\\brequire\\s*\\(\\s*['\"]zq(?:/[^'\"`... (117)", "The one loop that is long is bounded by MAX_IMPORT_CLAUSE: 4,000 characters a start, in a file of at most MAX_FILE_BYTES (1 MB, tools/upgrade-impact-callsites.ts)"],
  ["tools/upgrade-impact-callsites.ts [run] /\\buse\\s+(?:::)?zq::([^;]{1,4000});/g", "The one loop that is long is bounded by MAX_IMPORT_CLAUSE: 4,000 characters a start, in a file of at most MAX_FILE_BYTES (1 MB, tools/upgrade-impact-callsites.ts)"],
  ["tools/upgrade-impact-callsites.ts [nested] /(?<![\\w:])zq::((?:[A-Za-z_]\\w*::)*[A-Za-z_]\\w*)/g", "A repetition is a word and `::`, which no word takes"],
  ["tools/upgrade-impact-callsites.ts [run neighbours] /[,;]\\s*(?:use|instead use)\\s+[^.;]*?\\binstead\\b/gi", ENTRY],
  ["tools/upgrade-impact-changelog.ts [nested] /^(v?\\d+(?:\\.\\d+)*)[^]*$/", DOTTED],
  ["tools/upgrade-impact-check.ts [run] /(?:\\.0)+$/", "A version this answer names: read from a changelog line cut to MAX_LINE (4,096 characters, live/changelog.ts) or an argument of at most 256 (tool-args.ts)"],
  ["tools/upgrade-impact-check.ts [nested] /^v?\\d+(?:\\.\\d+)*$/", DOTTED],
  ["tools/upgrade-impact-features.ts [run] /^[ \\t]*\"?zq\"?[ \\t]*(?:=[ \\t]*\\{[^}]{0,4000}(?<![\\w-])workspace\\s*=\\s*true|\\.workspace\\s*=\\s*true)/m", "The loop is `[^}]{0,4000}`: 4,000 characters a start, in a manifest of at most MAX_MANIFEST_BYTES (512 KB, tools/upgrade-impact-features.ts)"],
  ["tools/upgrade-impact-guides.ts [nested] /^(?:[A-Za-z_][\\w]*(?:\\.|::))*([A-Za-z_]\\w{2,40})\\(\\s*\\)$/", "A repetition is a word and then `.` or `::`, which no word takes"],
  ["tools/upgrade-impact-guides.ts [nested] /^(?:([A-Za-z_][\\w]*)(?:\\.|::))+[A-Za-z_]\\w*\\(\\s*\\)$/", "A repetition is a word and then `.` or `::`, which no word takes"],
  ["tools/upgrade-impact-imports.ts [run] /^[ \\t]*from[ \\t]+([\\w.]+)[ \\t]+import[ \\t]+(\\([^)]{0,4000}\\)|[^\\n#]+)/gm", "The one loop that is long is `[^)]{0,4000}`: 4,000 characters a start, in a file of at most MAX_FILE_BYTES (1 MB, tools/upgrade-impact-callsites.ts)"],
  ["tools/upgrade-impact-project.ts [nested] /^\\[(?:[\\w.-]+\\.)?(?:dev-|build-)?dependencies\\.([A-Za-z0-9_-]+)\\]\\s*\\n((?:(?!\\[)[^\\n]*\\n?)*)/gm", "The repetition takes what is left of a line and its line end, may be empty, and always matches: nothing makes the engine come back"],
  ["tools/upgrade-impact-related.ts [nested] /^(v?\\d+(?:\\.\\d+)*)[^]*$/", DOTTED],
  ["tools/upgrade-impact-report.ts [neighbours] /([A-Za-z_]\\w{3,40})\\s*(?:\\(\\s*\\))?\\s*$/", "The span is `[^`\\n]{1,120}`: at most 120 characters (codeFormattedNames, tools/upgrade-impact-report.ts)"],
  ["tools/upgrade-impact-report.ts [neighbours] /^\\W*(?:thanks?\\b|thank you\\b|new contributors?\\b|.*\\bmade their first contribution\\b|kudos\\b|shout-?out\\b)/i", ENTRY],
  ["tools/upgrade-impact.ts [nested] /^[\\w.@+-]+(?:\\/[\\w.@+-]+)*$/", SLASHED],
  ["tools/upgrade-impact.ts [nested] /^(v?\\d+(?:\\.\\d+)*)[^]*$/", DOTTED],
  ["tools/upgrade-impact.ts [nested] /\\b(?:remov\\w*|drop\\w*|delet\\w*)\\s+(?:all\\s+|the\\s+|of\\s+|support\\s+for\\s+)*(?:previously\\s+|long[-\\... (125)", "The repeated words are four fixed ones and none is a beginning of another; the blanks after one belong to it"],
  ["tools/upgrade-plan-introduced.ts [nested] /^(?:npm install|pnpm up|pnpm add(?: -[DO])?|yarn (?:upgrade|up|add)|yarn workspace \\S+ add)((?: \"?(... (159)", BLANK],
  ["tools/upgrade-plan-introduced.ts [run] /\"?((?:@[^/\\s\"@]+\\/)?[^@\\s\"]+)@([=^~]?)([^\"\\s]+)\"?/g", COMMAND],
  ["tools/upgrade-plan-introduced.ts [nested] /^(?:npm update|pnpm update|yarn up|yarn upgrade)((?: \\S+)+)$/", BLANK],
  ["tools/upgrade-plan-peers.ts [nested] /^ {2}peerDependencies:\\r?\\n((?: {4}.*\\r?\\n)*(?: {4}.*)?)/m", "Each repetition is one whole line: `.` takes no line end, and the line end closes it"],
  ["tools/upgrade-plan-protocol.ts [nested] /^npm pkg set \"[^\"=]+=[^\"]*\"(?: && npm pkg set \"[^\"=]+=[^\"]*\")* && (npm|pnpm|yarn|bun) install(?: --... (120)", "A repetition begins with ` && npm pkg set`, and its quoted part ends at the quote no class takes"],
  ["tools/upgrade-plan-runnable.ts [nested run] /@[=^~]?(\\d[^\\s\"]*)\"?(?: --\\S+)*$/", COMMAND],
  ["tools/upgrade-plan-sequence.ts [nested] /^npm pkg set \"resolutions\\.[^\"=]+=[^\"]+\"(?: && npm pkg set \"resolutions\\.[^\"=]+=[^\"]+\")* && yarn install$/", "A repetition begins with ` && npm pkg set`, and its quoted part ends at the quote no class takes"],
  ["tools/upgrade-plan-sequence.ts [nested] /^cargo update((?: -p \\S+)+)$/", BLANK],
  ["tools/upgrade-plan-sequence.ts [nested] /^go get ([^\\s@]+@\\S+(?: [^\\s@]+@\\S+)*)$/", BLANK],
  ["tools/upgrade-plan-sequence.ts [nested] /^((?:uv pip compile \\S+ -o \\S+)|(?:pip-compile \\S+ --output-file \\S+))((?: --upgrade-package \"[^\"=<... (123)", "A repetition begins with a blank and `--upgrade-package`, and its quoted part ends at the quote no class takes"],
  ["tools/upgrade-plan-sequence.ts [run] /\"?((?:@[^/\\s\"@]+\\/)?[^@\\s\"-][^@\\s\"]*)@([=^~]?)v?([0-9][^\"\\s]*)\"?/g", COMMAND],
  ["tools/upgrade-plan-sequence.ts [nested neighbours] /^(.*?) (\"?(?:@[^/\\s\"@]+\\/)?[^@\\s\"]+@[^\"\\s]+\"?)((?: -\\S+)*)$/", COMMAND],
  ["tools/upgrade-plan-yarn-version.ts [nested neighbours] /^__metadata:\\s*\\r?\\n(?:[ \\t].*\\r?\\n)*?[ \\t]+version:\\s*[\"']?(\\d+)/m", "The head of yarn.lock is read to 2,048 bytes (projectReadHead in berryDir, tools/upgrade-plan-yarn-version.ts); each repetition is one whole line"],
  ["tools/upgrade-planner-cargo-steps.ts [nested] /^cargo update((?: -p \\S+)+)$/", BLANK],
  ["tools/upgrade-planner-shared-copy.ts [nested] /^(?:npm update|pnpm update(?: -r)?|yarn up -R|yarn upgrade)(?: \\S+)* zq(?:\\s|$)/", BLANK],
  ["tools/what-should-i-know.ts [nested] /^[a-z0-9-]+(?:\\.[a-z0-9-]+)+\\/$/i", DOTTED],
];

/** The parts only a run knows, by file, read as the word `zq`. */
const ESCAPED = "a name with every special character escaped: one fixed word";
const KEY = "a word its callers write out: no text from outside";
const OPEN: Array<[string, string]> = [
  ["live/cvss4.ts: metric", KEY],
  ["live/dotenv-registry.ts: tool.names", KEY],
  ["live/lockfile-parsers-pygo.ts: key", KEY],
  ["live/lockfile-parsers.ts: key", KEY],
  ["live/notes-pointer.ts: owner.replace(/[.]/g, \"\\\\.\")", ESCAPED],
  ["live/notes-pointer.ts: repo.replace(/[.]/g, \"\\\\.\")", ESCAPED],
  ["live/private-hosts.ts: key", KEY],
  ["live/private-packages.ts: file.replace(/[.*+?^${}()|[\\]\\\\]/g, \"\\\\$&\")", ESCAPED],
  ["live/private-packages.ts: m.replace(/[.*+?^${}()|[\\]\\\\]/g, \"\\\\$&\")", ESCAPED],
  ["live/pygo-parents.ts: key", KEY],
  ["live/pypi-direct.ts: header.replace(/\\./g, \"\\\\.\")", ESCAPED],
  ["live/pyproject-requirements.ts: ARRAY_KEY.flags", "the flags of a constant expression, which is judged where it is written"],
  ["output-screen.ts: ALTS.filter((a) => !TWO_SEGMENT.test(a)).join(\"|\")", "the alternatives of CREDENTIAL_SHAPES, split at the top level: judged where they are written"],
  ["project-manifests.ts: key", KEY],
  ["project-manifests.ts: name.replace(/[.*+?^${}()|[\\]\\\\]/g, \"\\\\$&\")", ESCAPED],
  ["tools/briefing-task-scope.ts: p.name.replace(/[.*+?^${}()|[\\]\\\\]/g, \"\\\\$&\")", ESCAPED],
  ["tools/knowledge-gap-grading.ts: escapeRegExp(pkg)", ESCAPED],
  ["tools/knowledge-gap-grading.ts: escapeRegExp(term)", ESCAPED],
  ["tools/technology-names.ts: escapeRe(form)", ESCAPED],
  ["tools/technology-names.ts: escapeRe(name)", ESCAPED],
  ["tools/technology-names.ts: escapeRe(name[0].toUpperCase() + name.slice(1))", ESCAPED],
  ["tools/technology-names.ts: escapeRe(token)", ESCAPED],
  ["tools/technology-names.ts: single ? \"\" : \"|v?\\\\d+\\\\b\"", "one of two constants of technology-names.ts and an escaped name, none with a loop but `\\d+` before `\\b`"],
  ["tools/technology-names.ts: single ? \"\" : CLAUSE_END", "one of two constants of technology-names.ts and an escaped name, none with a loop but `\\d+` before `\\b`"],
  ["tools/technology-names.ts: single ? `(?<!\\\\b(?:${LABELS})\\\\s)` : \"\"", "one of two constants of technology-names.ts and an escaped name, none with a loop but `\\d+` before `\\b`"],
  ["tools/technology-names.ts: single ? capital : `(?:${capital}|${escapeRe(name)}|${escapeRe(name.toUpperCase())})`", ESCAPED],
  ["tools/upgrade-impact-callsites.ts: escapeRegex(crateName.replace(/-/g, \"_\"))", ESCAPED],
  ["tools/upgrade-impact-callsites.ts: escapeRegex(pkg)", ESCAPED],
  ["tools/upgrade-impact-callsites.ts: escapeRegex(s)", ESCAPED],
  ["tools/upgrade-impact-check.ts: escapeVersion(ver)", ESCAPED],
  ["tools/upgrade-impact-check.ts: re", "one of the POINTERS of the same file, each judged where it is written"],
  ["tools/upgrade-impact-features.ts: escapeRegex(f)", ESCAPED],
  ["tools/upgrade-impact-features.ts: name", ESCAPED],
  ["tools/upgrade-impact-features.ts: name.replace(/[-_]/g, \"[-_]\")", ESCAPED],
  ["tools/upgrade-impact-guides.ts: (pkg ?? \"\").split(\"/\").filter((s) => !/^v\\d+$/.test(s)).pop()?.toLowerCase().replace(/[^a-z0-9]+/g, \"[-_ ]?\") ?? \"\"", "the letters and digits of a name with `[-_ ]?` between them: no loop"],
  ["tools/upgrade-impact-guides.ts: m.replace(/[.*+?^${}()|[\\]\\\\]/g, \"\\\\$&\")", ESCAPED],
  ["tools/upgrade-impact-imports.ts: binding.replace(/\\./g, \"\\\\.\")", ESCAPED],
  ["tools/upgrade-impact-imports.ts: s.alias ?? goPackageName(s.path)", "a Go identifier: letters, digits and _"],
  ["tools/upgrade-impact-literals.ts: pattern", "a fragment of at most 40 characters escaped, its words made placeholders of at most 201 characters (oldSyntaxShapes)"],
  ["tools/upgrade-impact-project.ts: esc", ESCAPED],
  ["tools/upgrade-impact-report.ts: e", ESCAPED],
  ["tools/upgrade-planner-shared-copy.ts: esc(name)", ESCAPED],
  ["tools/upgrade-planner-shared-copy.ts: esc(version)", ESCAPED],
];

interface Judged {
  key: string;
  open: string[];
}
const keyOf = (file: string, kinds: string, source: string, flags: string): string => {
  const re = `/${source}/${flags}`;
  return `${file} [${kinds}] ${re.length > 110 ? `${re.slice(0, 100)}... (${re.length})` : re}`;
};
const judgedIn = (file: string, text?: string): Judged[] =>
  expressionsOf(file, text).map((e) => ({ key: keyOf(path.relative(SRC, file).replace(/\\/g, "/"), judge(e.source, e.flags).join(" "), e.source, e.flags), open: e.open.map((o) => `${path.relative(SRC, file).replace(/\\/g, "/")}: ${o}`) }));

describe("no regular expression of src/ can be made to come back over a long text, but the listed ones", () => {
  let all: Judged[] = [];
  beforeAll(() => {
    all = sourceFiles(SRC).flatMap((f) => judgedIn(f));
  }, 300_000);

  it("every expression is read", () => {
    expect(all.length).toBeGreaterThan(2_500);
  });
  it("each one flagged is listed with its reason", () => {
    const listed = new Set(LISTED.map(([k]) => k));
    expect(all.map((j) => j.key).filter((k) => !k.includes(" [] ") && !listed.has(k))).toEqual([]);
  });
  it("each one listed is still there", () => {
    const there = new Set(all.map((j) => j.key));
    expect(LISTED.map(([k]) => k).filter((k) => !there.has(k))).toEqual([]);
    expect(LISTED.filter(([, why]) => why.length < 40)).toEqual([]);
  });
  it("each part that only a run knows is named", () => {
    expect([...new Set(all.flatMap((j) => j.open))].sort()).toEqual(OPEN.map(([o]) => o).sort());
  });
});

describe("the judge itself", () => {
  const FLAGGED: Array<[RegExp, string]> = [
    [/\/+$/, "run"],
    [/\s+$/, "run"],
    [/[. ]+$/, "run"],
    [/x{2,}$/, "run"],
    [/\s+#.*$/, "run"],
    [/(^|\s)#.*$/, "run"],
    [/\/\/.*$/, "run"],
    [/<[^>]+>/, "run"],
    [/\s*,\s*/, "run"],
    [/^\s*x/m, "run"],
    [/^(?=[A-Z][^=\n]*=)/m, "run"],
    [/\{\s*name\s*=\s*"([^"]+)"([^}]*)\}/g, "run"],
    [/^\s*[^:]*:/, "neighbours"],
    [/^.*?\s*$/, "neighbours"],
    [/^x[ \t]+.*$/, "neighbours"],
    [/^k\s*=\s*(.*)$/, "neighbours"],
    [/^(?:\/[^\s"]+)*$/, "nested split"],
    [/^(a+)+$/, "nested split"],
    [/^(?:a|a)*$/, "split"],
    [/^__metadata:\n(?:[ \t]+.*\r?\n)*?[ \t]+version:/, "nested split"],
    [/^(?:\|\|\s*(?:x)?\s*)*$/, "nested split"],
    [/^(?:[a-z]+\.)*[a-z]+$/, "nested"],
  ];
  it.each(FLAGGED)("%s is flagged: %s", (re, kinds) => expect(judge(re.source, re.flags).join(" ")).toBe(kinds));

  const PASSED: RegExp[] = [/\s+/, /(?<!\/)\/+$/, /(?<!\s)\s+(?=[<>])/, /^\s*(.*)/, /^[ \t]*\w+\s*:/, /^k\s*=\s*(?!\s)(.*)$/, /\bversion\s*=\s*"([^"]*)"/, /"[^"]*"/, /^.*$/m, /\b[a-z]+:/, /[0-9]{1,8}$/, /#[^\n]*/, /^a+$/, /x+$/y, /"((?:x|\\x)*)("?)/, /\d+(?:\.\d+)?/];
  it.each(PASSED)("%s is not", (re) => expect(judge(re.source, re.flags)).toEqual([]));

  it("an expression put together from strings and constants is read as one, and what is not known is named", () => {
    const code = [
      String.raw`const END = "\\s+$";`,
      'const WHOLE = `x${END}`;',
      'const list = [new RegExp(WHOLE, "m"), RegExp("a" + END), new RegExp(`${/b+/.source}${name}`), new RegExp(["p", "q"].join("|"), "g"), new RegExp(String.raw`\/+${END}`), /c+/y];',
    ].join("\n");
    expect(expressionsOf("code.ts", code).map((e) => [e.source, e.flags, e.open])).toEqual([
      ["x\\s+$", "m", []],
      ["a\\s+$", "", []],
      ["b+zq", "", ["name"]],
      ["b+", "", []],
      ["p|q", "g", []],
      ["/+\\s+$", "", []],
      ["c+", "y", []],
    ]);
  });
});
