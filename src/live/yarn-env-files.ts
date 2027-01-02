// SPDX-License-Identifier: Apache-2.0
/**
 * The environment files Yarn 4 loads before it expands the variables in its settings.
 *
 * Yarn 4 (4.5.3 and 4.19.0 run; 3.8.7 has none of this) reads `.env.yarn` in the folder it is run in, or the files
 * `injectEnvironmentFiles` names, and lays their variables OVER the environment. `npmRegistryServer:
 * "${CORP_NPM:-https://registry.npmjs.org}"` with CORP_NPM set only there installs from the company's registry, and
 * was read as the public one: the private names of such a project were sent (conformance check of 2026-12-27; the
 * default-registry form in 6.7.2 too).
 *
 * The file is read as Yarn reads it (the `dotenv` package's grammar): `NAME=value`, `NAME: value`, `export` before it,
 * quotes of three kinds, a value in quotes over several lines, `#` comments. The dotenv pattern is one regular
 * expression that backtracks; this is a walk by position, one pass. Where the two could differ (a quote that does not
 * close, text after the closing one) nothing is guessed: the file is not understood, and the caller fails closed.
 */

const NAME = /(?:export\s+)?([\w.-]+)/y;
const isSpace = (c: string | undefined): boolean => c !== undefined && /\s/.test(c);

/**
 * The variables of one environment file, in the order Yarn takes them, as written (no `${NAME}` expanded); null
 * when it was not understood.
 *
 * dotenv hands Yarn an object, and Yarn expands each value against the environment and the values before it in that
 * object's order (4.19.0: `for (const [name, value] of Object.entries(parsed)) env[name] = expand(value, {env})`).
 * So a name set twice has its LAST value in its FIRST place, a name that is a whole number comes before every other,
 * and `__proto__` sets nothing. Read line by line, `CORP=<public>`, `REG=${CORP}`, `CORP=<private>` gave REG the
 * public registry where Yarn 4.5.3 and 4.19.0 asked the private one (second conformance check of 2026-12-27; in 6.7.2
 * the file was not read at all).
 */
export function envFileVariables(content: string): Array<[string, string]> | null {
  const text = content.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const out: Array<[string, string]> = [];
  const lineEnd = (at: number) => {
    const end = text.indexOf("\n", at);
    return end < 0 ? text.length : end;
  };
  let i = 0;
  while (i < text.length) {
    if (isSpace(text[i])) {
      i++;
      continue;
    }
    const end = lineEnd(i);
    NAME.lastIndex = i;
    const m = NAME.exec(text);
    let at = m ? NAME.lastIndex : i;
    while (m && isSpace(text[at])) at++;
    const colon = text[at] === ":" && at === NAME.lastIndex && isSpace(text[at + 1]);
    if (!m || (text[at] !== "=" && !colon)) {
      // A comment, or a line that sets nothing.
      i = end;
      continue;
    }
    at++;
    // dotenv lets the `=`, and the value after a `:`, stand on a later line: nobody writes that, and it is not guessed at.
    if (at > end || (colon && text.slice(at, end).trim() === "")) return null;
    let from = at;
    while (isSpace(text[from])) from++;
    const quote = text[from];
    if (quote === '"' || quote === "'" || quote === "`") {
      let close = from + 1;
      while (close < text.length && text[close] !== quote) close += text[close] === "\\" && text[close + 1] === quote ? 2 : 1;
      const after = lineEnd(close);
      if (close >= text.length || !/^\s*(?:#|$)/.test(text.slice(close + 1, after))) return null;
      const inner = text.slice(from + 1, close);
      out.push([m[1], quote === '"' ? inner.replace(/\\n/g, "\n").replace(/\\r/g, "\r") : inner]);
      i = after;
      continue;
    }
    out.push([m[1], text.slice(at, end).split("#", 1)[0].trim()]);
    i = end;
  }
  const parsed: Record<string, string> = Object.create(null);
  for (const [name, value] of out) if (name !== "__proto__") parsed[name] = value;
  return Object.entries(parsed);
}
