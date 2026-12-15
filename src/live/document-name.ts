// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a registry's answer is the document of the package that was asked for.
 *
 * Every registry document this server reads says which package it is: an npm packument or version
 * document carries `name`, a PyPI project or release document `info.name`, a crates.io crate
 * document `crate.name` (its version objects `crate`, its sparse-index lines `name`), and a Go
 * release's go.mod its `module` directive. Up to 6.7.1 none of them was compared with the name
 * asked for, so a registry, mirror or proxy that answered with another package's document was
 * believed: with every npm registry read answered by is-odd's packument, lodash 4.17.20 and express
 * 4.17.1, both published, were said to be "not a published version on npm", and the summary had no
 * NOT CHECKED lead (audit 2026-12-14, O1). A document that names another package is no answer about
 * the one asked for: the read counts as failed, and nothing is kept from it.
 *
 * Names are compared as each registry compares them, so its own answer under another spelling is
 * never refused:
 * - npm: exactly, scope included (npm names are case-sensitive: `JSONStream` is not `jsonstream`).
 * - PyPI: PEP 503, lower case with runs of `-`, `_` and `.` read as one `-` (`zope.interface`
 *   answers for `Zope_Interface`).
 * - crates.io: lower case with `_` read as `-` (`serde_json` answers for `Serde-Json`).
 * - Go: without regard to letter case. The proxy escapes capitals in the URL (`!burnt!sushi`), and
 *   it serves releases whose go.mod spells the module path in another case: `github.com/Sirupsen/logrus`
 *   v1.9.3 declares `github.com/sirupsen/logrus` (read from proxy.golang.org on 2026-12-14). That
 *   spelling is go-path.ts's to judge (checkGoModulePath, which holds a path to the exact spelling
 *   of the go.mod it reads, at an exact version or @latest); here only another module is refused.
 * A document that names no package is not compared: no name, one that is not text, or text that is
 * not a name its registry could have (a sparse-index line whose `name` holds line breaks and a
 * sentence names no other crate; what such a document says is held to its own shapes where it is read).
 */

import { isNpmPackageName } from "../untrusted-text.js";

export type NamedRegistry = "npm" | "PyPI" | "crates.io" | "Go";

const FOLD: Record<NamedRegistry, (name: string) => string> = {
  npm: (name) => name,
  PyPI: (name) => name.toLowerCase().replace(/[-_.]+/g, "-"),
  "crates.io": (name) => name.toLowerCase().replace(/_/g, "-"),
  Go: (name) => name.toLowerCase(),
};

/** A name the registry could have given a package: its own shape, as the readers already hold names to. */
const IS_NAME: Record<NamedRegistry, (name: string) => boolean> = {
  npm: isNpmPackageName,
  PyPI: (name) => /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$/.test(name),
  "crates.io": (name) => /^[A-Za-z0-9_-]{1,64}$/.test(name),
  // A module path: no spaces or control characters (go-releases.ts goModModulePath reads it from the go.mod).
  // eslint-disable-next-line no-control-regex
  Go: (name) => name.length <= 255 && /^[^\s\u0000-\u001f\u007f]+$/.test(name),
};

/** Whether `named`, the name a registry document gives for itself, is another package than the one `asked` for. */
export function namesAnotherPackage(registry: NamedRegistry, asked: string, named: unknown): boolean {
  if (typeof named !== "string" || !IS_NAME[registry](named)) return false;
  return FOLD[registry](named) !== FOLD[registry](asked);
}

/** How a read that was answered with another package's document is said, after the registry's name. */
export const ANOTHER_PACKAGE = "answered with a document for another package";

/**
 * Whether the detail of a failed read says the registry did answer, with another package's
 * document, go.mod or download count. Such a registry was reached: an answer that calls it
 * unreachable sends the reader to their network, when the thing to look at is what a mirror or
 * proxy serves for the name (review 2026-12-15, R11).
 */
export function answeredAboutAnother(detail: string): boolean {
  return /answered with (?:a document for another package|the go\.mod of another module|the downloads of another package)/.test(detail);
}
