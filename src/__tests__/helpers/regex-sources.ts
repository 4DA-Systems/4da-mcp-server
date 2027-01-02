// SPDX-License-Identifier: Apache-2.0
/**
 * Every regular expression a source file holds, by reading its syntax: literals, and `new RegExp(...)` / `RegExp(...)`
 * whose text is put together from strings, templates, `String.raw`, `+`, another expression's `.source`, and constants of
 * the same file or of a file of src/ it imports. A part only a run knows (a package's name) is read as the word `zq`, and
 * is named in `open`.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import ts from "typescript";

export interface FoundExpression {
  source: string;
  flags: string;
  line: number;
  /** The parts that only a run knows, as written. */
  open: string[];
}

type Value = { text: string; open: string[]; flags?: string } | { list: Value[] };

const parsed = new Map<string, ts.SourceFile>();
const fileOf = (file: string, text?: string): ts.SourceFile => {
  let sf = parsed.get(file);
  if (!sf || text !== undefined) parsed.set(file, (sf = ts.createSourceFile(file, text ?? fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)));
  return sf;
};

/** What a constant of `sf` is set to: declared once in the file, or imported from a file beside it. */
function constantOf(name: string, sf: ts.SourceFile): { value: ts.Expression; in: ts.SourceFile } | null {
  const found: ts.Expression[] = [];
  let imported: { value: ts.Expression; in: ts.SourceFile } | null = null;
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === name && n.initializer && (ts.getCombinedNodeFlags(n) & ts.NodeFlags.Const) !== 0) found.push(n.initializer);
    if ((ts.isParameter(n) || ts.isBindingElement(n)) && ts.isIdentifier(n.name) && n.name.text === name) found.push(ts.factory.createNull(), ts.factory.createNull());
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.moduleSpecifier.text.startsWith(".")) {
      const named = n.importClause?.namedBindings;
      const one = named && ts.isNamedImports(named) ? named.elements.find((e) => e.name.text === name) : undefined;
      const at = path.join(path.dirname(sf.fileName), n.moduleSpecifier.text.replace(/\.js$/, ".ts"));
      if (one && fs.existsSync(at)) imported = constantOf((one.propertyName ?? one.name).text, fileOf(at));
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return found.length === 1 ? { value: found[0], in: sf } : found.length === 0 ? imported : null;
}

function valueOf(e: ts.Expression, sf: ts.SourceFile, depth = 0): Value {
  const unknown = (): Value => ({ text: "zq", open: [e.getText(sf).replace(/\s+/g, " ").slice(0, 120)] });
  if (depth > 12) return unknown();
  const text = (x: ts.Expression): { text: string; open: string[]; flags?: string } => {
    const v = valueOf(x, sf, depth + 1);
    return "list" in v ? { text: "zq", open: [x.getText(sf).slice(0, 120)] } : v;
  };
  const glue = (parts: Array<{ text: string; open: string[] }>): Value => ({ text: parts.map((p) => p.text).join(""), open: parts.flatMap((p) => p.open) });
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e)) return valueOf(e.expression, sf, depth + 1);
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return { text: e.text, open: [] };
  if (ts.isNumericLiteral(e)) return { text: String(Number(e.text.replace(/_/g, ""))), open: [] };
  if (ts.isRegularExpressionLiteral(e)) {
    const end = e.text.lastIndexOf("/");
    return { text: e.text.slice(1, end), open: [], flags: e.text.slice(end + 1) };
  }
  if (ts.isTemplateExpression(e)) return glue([{ text: e.head.text, open: [] }, ...e.templateSpans.flatMap((s) => [text(s.expression), { text: s.literal.text, open: [] }])]);
  if (ts.isTaggedTemplateExpression(e) && e.tag.getText(sf) === "String.raw") {
    const raw = (n: ts.TemplateLiteralLikeNode) => ({ text: n.rawText ?? n.text, open: [] });
    return ts.isNoSubstitutionTemplateLiteral(e.template) ? glue([raw(e.template)]) : glue([raw(e.template.head), ...e.template.templateSpans.flatMap((s) => [text(s.expression), raw(s.literal)])]);
  }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const [l, r] = [text(e.left), text(e.right)];
    return /^\d+$/.test(l.text) && /^\d+$/.test(r.text) ? { text: String(Number(l.text) + Number(r.text)), open: [] } : glue([l, r]);
  }
  if (ts.isArrayLiteralExpression(e)) return { list: e.elements.flatMap((x) => (ts.isSpreadElement(x) ? ((v) => ("list" in v ? v.list : [v]))(valueOf(x.expression, sf, depth + 1)) : [valueOf(x, sf, depth + 1)])) };
  if (ts.isNewExpression(e) && /^(?:Set|RegExp)$/.test(e.expression.getText(sf)) && e.arguments?.length) return valueOf(e.arguments[0], sf, depth + 1);
  if (ts.isPropertyAccessExpression(e) && e.name.text === "source") return text(e.expression);
  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
    const on = valueOf(e.expression.expression, sf, depth + 1);
    if (e.expression.name.text === "join" && "list" in on) {
      const by = e.arguments[0] ? text(e.arguments[0]) : { text: ",", open: [] };
      return glue(on.list.flatMap((v, i) => [...(i ? [by] : []), "list" in v ? { text: "zq", open: [] } : v]));
    }
    if (e.expression.name.text === "sort" && "list" in on) return on;
    // `names.map((n) => <escaped n>)`: the names, each a word.
    if (e.expression.name.text === "map" && "list" in on) {
      const f = e.arguments[0];
      if (f && ts.isArrowFunction(f) && !ts.isBlock(f.body) && ts.isTemplateExpression(f.body) && ts.isIdentifier(f.parameters[0].name)) {
        const name = f.parameters[0].name.text;
        const body = f.body;
        return { list: on.list.map((v) => glue([{ text: body.head.text, open: [] }, ...body.templateSpans.flatMap((s) => [ts.isIdentifier(s.expression) && s.expression.text === name && !("list" in v) ? v : text(s.expression), { text: s.literal.text, open: [] }])])) };
      }
      return { list: on.list.map((v) => ("list" in v ? v : { text: "zq", open: [] })) };
    }
  }
  if (ts.isIdentifier(e)) {
    const c = constantOf(e.text, sf);
    if (c) return valueOf(c.value, c.in, depth + 1);
  }
  return unknown();
}

export function expressionsOf(file: string, given?: string): FoundExpression[] {
  const sf = fileOf(file, given);
  const out: FoundExpression[] = [];
  const add = (n: ts.Node, source: string, flags: string, open: string[]) => out.push({ source, flags, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, open });
  const visit = (n: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(n)) {
      const end = n.text.lastIndexOf("/");
      add(n, n.text.slice(1, end), n.text.slice(end + 1), []);
    } else if ((ts.isNewExpression(n) || ts.isCallExpression(n)) && /^(?:globalThis\.)?RegExp$/.test(n.expression.getText(sf))) {
      const [what, how] = n.arguments ?? [];
      const v = what ? valueOf(what, sf) : { text: "", open: [] };
      const f = how ? valueOf(how, sf) : null;
      if ("list" in v) add(n, "zq", "", [what.getText(sf)]);
      else add(n, v.text, f && !("list" in f) && f.open.length === 0 ? f.text : (v.flags ?? ""), [...v.open, ...(f && !("list" in f) ? f.open : [])]);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** The `.ts` files of src/ that are not tests, by their path from the repository. */
export function sourceFiles(src: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const at = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name !== "__tests__") walk(at);
      } else if (e.name.endsWith(".ts") && !/\.(?:test|d)\.ts$/.test(e.name) && e.name !== "test-setup.ts") out.push(at);
    }
  };
  walk(src);
  return out.sort();
}
