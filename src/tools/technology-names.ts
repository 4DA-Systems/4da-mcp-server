// SPDX-License-Identifier: Apache-2.0
/**
 * Technology names that word matching alone cannot read (audit 2026-12-14, M3).
 *
 * recall.ts dropped every token shorter than three characters before it looked at its aliases, so
 * a name of one or two characters had no term at all: check_decision_alignment answered "No
 * existing decisions found" for Go, R, C, D, Qt, pg, JS and TS beside a recorded decision that
 * rejects them, and "golang" and "k8s" had no alias that reaches "Go" and "Kubernetes".
 *
 * A short name cannot be matched like a long one: "go" is a verb, "C" is the third option of a
 * plan and a letter of every other word. So:
 * - a short name is matched as a whole word, never inside one;
 * - a short name that is also an English word or a single letter (isAmbiguousShort) names a
 *   technology only where the text says so: alone as an item of a list ("Go", "C / C++",
 *   "Go 1.22", "the R language": namesInField), or in prose with its capital mid-sentence
 *   ("rewrite the service in Go"), before a noun of the trade ("C code", "go modules"), after
 *   "in" or "using" ("in C", "in go") or after a verb of porting ("port the job to R"):
 *   namesInProse. "Go ahead and refactor", "go through the logs", "plan C" and "column D" name none.
 *
 * taskNamesTechnology reads a task's prose for a rejected alternative as a decision wrote it. It
 * is best effort, and it leans to silence: a conflict it raises stops a task for a person.
 */

/** The fold recall.ts compares texts in: lower case, letters, digits, "+" and "#", one space between words. */
export function foldText(input: unknown): string {
  if (input === null || input === undefined) return "";
  const text = Array.isArray(input) ? input.join(" ") : String(input);
  return text
    .toLowerCase()
    .replace(/[^a-z0-9+#]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** English words of two letters: as a token of a text, none of them is a name by itself. */
const ENGLISH_TWO = new Set(["am", "an", "as", "at", "be", "by", "do", "go", "he", "hi", "if", "in", "is", "it", "me", "my", "no", "of", "oh", "on", "or", "so", "to", "up", "us", "we"]);

/** A folded token of one or two characters that is also a letter of a list or an English word ("c", "r", "d", "go"). */
export function isAmbiguousShort(token: string): boolean {
  return /^[a-z]$/.test(token) || ENGLISH_TWO.has(token);
}

/**
 * Names of technologies that are also English words, as a decision may write them in lower case
 * ("express", "make", "node"): in a task's prose they are read like "go", by their capital or
 * their context, never as a bare word. Best effort: a name missing here is matched as a word.
 */
const ENGLISH_NAMES = new Set(
  (
    "express make node next react swift spring echo rails just task tape lit nest salt chef puppet ant buck pants gin fiber phoenix spark storm hive pig jest tap " +
    "ember backbone remix crystal black poetry compose flux vault harness garden tilt drone shadow glue beam unity parcel meteor composer hatch nose behave helm " +
    "tempo sentry lambda yarn click requests arrow pillow fabric bottle tornado falcon pyramid twisted ray prefect oak dash flash fly render cloud edge core base"
  ).split(" "),
);

/** Whether a folded token is one of those names. */
export function isEnglishName(token: string): boolean {
  return ENGLISH_NAMES.has(token);
}

const escapeRe = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Not glued to a word, a path, a scope or another name on its left ("Objective-C", "src/go", "R&D"). */
const LEFT = "(?<![\\w+#.\\-/&@$\\\\])";
/** Not glued to anything on its right: "C++", "C#", "C:\\", "C/C++", "D.C.", "Go-live", "R&D". */
const RIGHT = "(?![\\w+#&\\\\/:'-]|\\.\\w)";
/** Nouns that follow a technology's name in any case ("go modules", "C code"). */
const NOUNS = "lang|language|code|codebase|module|modules|toolchain|runtime|compiler|binary|binaries|microservice|microservices|backend|generics|struct|structs|sdk|bindings|library|libraries";
/** Nouns that follow it when it is written with its capital ("Go service", "R script", "Express app"). */
const CAPITAL_NOUNS =
  "service|services|api|extension|extensions|header|headers|program|programs|script|scripts|package|packages|markdown|version|rewrite|port|implementation|project|app|server|client|worker|framework|component|components|hook|hooks|router|middleware|plugin|plugins|cli|config|test|tests|template|templates|route|routes";
/** The clause ends after the name, or goes on with a word that follows a noun ("in go.", "in go and ship it"). */
const CLAUSE_END = "(?=\\s*(?:$|[.,;:!?)\\n]|\\s(?:for|and|or|instead|as|on|with|so|because|then|rather|but|using|by)\\b))";
const eitherCase = (word: string) => `[${word[0].toUpperCase()}${word[0]}]${word.slice(1)}`;
/** Nouns a single letter labels: "plan C", "column D", "option R" name that plan, column or option. */
const LABELS = "plan option column section appendix phase step part tier zone group class grade team series figure table row item type vitamin drive variant case scenario level exhibit schedule annex block unit point panel model revision rev release branch bucket cluster region stage slot track tab sheet cell key note chord"
  .split(" ")
  .map(eitherCase)
  .join("|");
const PORTING = ["port", "ported", "porting", "rewrite", "rewritten", "rewriting", "translate", "translated", "translating", "convert", "converted", "converting", "migrate", "migrated", "migrating", "reimplement", "reimplemented"]
  .map(eitherCase)
  .join("|");

/** Most words of the text start with a capital (a title): a capital then says nothing about a word. */
function titleCased(text: string): boolean {
  const words = text.match(/[A-Za-z][A-Za-z'-]*/g) ?? [];
  if (words.length < 3) return false;
  return words.filter((word) => /^[A-Z]/.test(word)).length / words.length > 0.6;
}

/** After a name and a hyphen, these still speak of the name itself: "a React-based app", "Kubernetes-native". */
const NAME_SUFFIXES = "based|native|powered|driven|style|like|compatible|specific|only|first|flavou?red";
const aloneTests = new Map<string, RegExp>();

/**
 * Whether a text holds the folded name `form` ("dart", "react", "node") as a word of its own, not
 * as a part of another name: "dart-sass", "react-router", "node-fetch", "@types/node" and
 * "System.Net" name a package or a namespace, not Dart, React, Node or .NET (review 2026-12-15,
 * R10: "Add dart-sass to the build" conflicted with a decision that rejected Dart). "Vue.js",
 * "React Native", "Go/Rust" and "a React-based app" still hold the name.
 */
export function standsAlone(text: string, form: string): boolean {
  if (!text || !form) return false;
  let test = aloneTests.get(form);
  if (!test) {
    test = new RegExp(`(?<![\\w+#-]|\\w\\.|@[\\w.-]{0,80}/)${escapeRe(form)}(?![\\w+#]|-(?!(?:${NAME_SUFFIXES})\\b)\\w)`, "i");
    aloneTests.set(form, test);
  }
  return test.test(text);
}

/**
 * A name a decision wrote with a leading dot (".NET"), in a text: with its dot, or spelt "dotnet" /
 * "dot net". The bare word is another word ("the net effect", Go's net package).
 */
export function dotNameIn(text: string, token: string): boolean {
  return new RegExp(`(?<![\\w.])\\.${escapeRe(token)}(?![\\w+#])|\\bdot[\\s-]?${escapeRe(token)}\\b`, "i").test(text);
}

const proseTests = new Map<string, RegExp[]>();

/**
 * Whether prose uses `name` (folded: "go", "c", "express") as the name of a technology. Written for
 * names that are also words or letters, so it asks for more than the word being there.
 */
export function namesInProse(text: string, name: string): boolean {
  if (!text || !name) return false;
  const single = name.length === 1;
  const capital = escapeRe(name[0].toUpperCase() + name.slice(1));
  let tests = proseTests.get(name);
  if (!tests) {
    // A letter after the noun it labels ("plan C", "column D") is that plan or column, whatever follows.
    const label = single ? `(?<!\\b(?:${LABELS})\\s)` : "";
    const anyCase = `${label}${single ? capital : `(?:${capital}|${escapeRe(name)}|${escapeRe(name.toUpperCase())})`}`;
    const withCapital = `${label}${capital}`;
    tests = [
      // Before a noun of the trade: "C code", "go modules".
      new RegExp(`${LEFT}${anyCase}\\s+(?:${NOUNS})\\b`),
      // With its capital, before a wider noun or a version: "Go service", "R script", "Go 1.22".
      new RegExp(`${LEFT}${withCapital}\\s+(?:(?:${CAPITAL_NOUNS})\\b|v?\\d+\\.\\d${single ? "" : "|v?\\d+\\b"})`),
      // After "in" or "using": "in C", "using R" (never "in C minor"); a word in lower case only where the clause ends there ("in go").
      single
        ? new RegExp(`\\b(?:[Ii]n|[Uu]sing)\\s+${withCapital}${RIGHT}(?!\\s+(?:minor|major|flat|sharp)\\b)`)
        : new RegExp(`\\b(?:[Ii]n|[Uu]sing|[Uu]se[sd]?|[Aa]dopt|[Ww]ith|[Ii]nstall)\\s+${escapeRe(name)}${RIGHT}${CLAUSE_END}`),
      // After a verb of porting, with no other lone capital letter between them ("migrate from B to C" is no language).
      new RegExp(`\\b(?:${PORTING})\\b(?:(?!\\b[A-Z]\\b)[^.;!?\\n]){0,80}?\\b(?:to|into|in)\\s+${anyCase}${RIGHT}${single ? "" : CLAUSE_END}`),
    ];
    // With its capital, before a suffix that still speaks of it: "a React-based dashboard", "Go-only".
    if (!single) tests.push(new RegExp(`${LEFT}${withCapital}-(?:${NAME_SUFFIXES})\\b`));
    // "Go is what we should use": the sentence's subject, before a verb no imperative "go" takes ("Go ahead", "Go to the settings" name nothing).
    if (name === "go") tests.push(/(?:^|[.!?;:]\s+|\n[^\S\n]*)Go\s+(?:is|isn't|was|wasn't|has|would|should|could|might|may|can|cannot|can't|offers|gives|fits|suits|seems|looks|compiles|handles|makes|does|doesn't)\b/);
    // "Use R for the statistics": a letter after "use", where the clause ends or goes on like one about a tool.
    if (single) tests.push(new RegExp(`\\b(?:[Uu]se[sd]?|[Aa]dopt)\\s+${withCapital}${RIGHT}${CLAUSE_END}`));
    proseTests.set(name, tests);
  }
  if (tests.some((test) => test.test(text))) return true;
  // A word's capital in the middle of a sentence: "rewrite the billing service in Go". Not a letter's
  // ("plan C"), not in a title, not "No Go", and not the first word of a quoted sentence.
  if (single || titleCased(text)) return false;
  return new RegExp(`(?<=[A-Za-z0-9,]\\s)(?<!\\b[Nn]o\\s)${capital}${RIGHT}`).test(text);
}

const ITEM_SPLIT = /[,;|/()[\]{}"\n]|\s(?:or|and|vs\.?|versus|&|\+)\s/i;

/**
 * Whether a field of a decision (a rejected alternative, a tag, a subject) holds `name` as an item
 * of its own: "Go", "go", "C / C++", "Go (gin)", "Go 1.22", "the R language". "Go back to monthly
 * releases" holds none.
 */
export function namesInField(text: string, name: string): boolean {
  if (!text || !name) return false;
  const item = new RegExp(`^(?:the\\s+)?${escapeRe(name)}(?:\\s+lang(?:uage)?|\\s+programming\\s+language)?(?:\\s+v?\\d[\\w.]*)?$`, "i");
  return text.split(ITEM_SPLIT).some((part) => item.test(part.trim()));
}

const SHORT_WORD = new RegExp(`${LEFT}[A-Za-z0-9+#]{1,2}${RIGHT}`, "g");

/**
 * The words of one or two characters a text holds on their own, folded ("go", "c", "qt", "c#"): never
 * part of a word, a path, a dotted name ("index.ts", "Node.js") or a glued one ("R&D", "pg-pool").
 * One pass, so a long text is read once for every short name asked of it.
 */
export function shortWordsOf(text: string): Set<string> {
  const found = new Set<string>();
  for (const match of text.matchAll(SHORT_WORD)) found.add(match[0].toLowerCase());
  return found;
}

/**
 * Whether a text names the technology `name` (folded, one or two characters). A name that is no
 * word or letter ("qt", "pg", "js") is there as a word of its own or as an item of a list; one that
 * is ("go", "c") only where the text says so (namesInField, namesInProse).
 */
export function shortNameIn(text: string, name: string, words: Set<string> = shortWordsOf(text)): boolean {
  if (!isAmbiguousShort(name) && words.has(name)) return true;
  if (namesInField(text, name)) return true;
  return isAmbiguousShort(name) && words.has(name) && namesInProse(text, name);
}

/** A task's text, folded once for every name asked of it. */
export interface TaskText {
  text: string;
  folded: string;
  /** The folded words of the task: a name of one word is looked up here, never searched for. */
  words: Set<string>;
  /** What namesInProse answered for a name, kept for the next decision that asks. */
  prose: Map<string, boolean>;
}

export function taskText(task: string): TaskText {
  const folded = foldText(task);
  return { text: task, folded: ` ${folded} `, words: new Set(folded.split(" ")), prose: new Map() };
}

/**
 * Whether a task's prose names the technology a decision wrote as `written` (a rejected alternative:
 * "Go", "Vue", "AWS", "Node.js", "PostgreSQL"). `aliasesOf` gives the other spellings of a folded
 * name (golang for go). A text of more than three words is a sentence, not a name: never matched.
 */
export function taskNamesTechnology(task: TaskText, written: string, aliasesOf: (token: string) => string[]): boolean {
  const name = written.trim();
  const folded = foldText(name);
  const tokens = folded ? folded.split(" ") : [];
  if (tokens.length === 0 || tokens.length > 3 || name.length > 40) return false;
  if (tokens.length > 1) {
    if (task.words.has(tokens[0]) && task.folded.includes(` ${folded} `)) return true;
    // "Node.js", "Vue.js": also "nodejs", and the name before the ".js".
    return tokens.length === 2 && tokens[1] === "js" ? task.words.has(tokens.join("")) || taskNamesTechnology(task, name.split(/[.\s]/)[0], aliasesOf) : false;
  }
  const token = tokens[0];
  if (!/[a-z]/.test(token)) return false;
  if (name.startsWith(".")) return dotNameIn(task.text, token);
  // Nothing in the spelling sets it apart from a word ("Go", "Express", "make"): AWS, SQLite, DB2 and C++ are no words.
  const plainWord = /^[A-Z]?[a-z]+$/.test(name);
  for (const form of new Set([token, ...aliasesOf(token)])) {
    if (!task.words.has(form)) continue;
    // Only as a part of another name ("dart-sass", "@types/node"): not this one.
    if (form.length >= 3 && !standsAlone(task.text, form)) continue;
    if (!isAmbiguousShort(form) && !(form === token && plainWord && ENGLISH_NAMES.has(form))) return true;
    let named = task.prose.get(form);
    if (named === undefined) {
      named = namesInProse(task.text, form);
      task.prose.set(form, named);
    }
    if (named) return true;
  }
  return false;
}
