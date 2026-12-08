// SPDX-License-Identifier: Apache-2.0
/**
 * The spelling of a versioned crate in the `cargo update` commands the server writes.
 *
 * Cargo reads a package id with a version as `name@version` since 1.62 (June 2022) and as
 * `name:version` in every release, 1.62 and later included. The planner writes `-p name@version`,
 * and on a project whose toolchain is older (helix 22.08 pins 1.61.0) every step of run_order
 * stopped with "invalid character `@` in pkgid" (audit 2026-12-08, finding 5; measured: cargo 1.61.0
 * refuses `@` and accepts `:`, cargo 1.97.0 and 1.99.1 accept both).
 *
 * The plan is built, ordered and checked with `name@version` inside, where a step's command is also
 * its key. The spelling every cargo reads is written once, as the answer leaves the server
 * (tool-dispatch.ts), in every string of it: commands, run_order and the sentences that quote them.
 * `cargo add name@version` is left as it is: cargo add itself arrived in 1.62.
 */

/** A `cargo update` command up to and including one `-p name@`, whose `@` is followed by a version. */
const VERSIONED_SPEC = /(\bcargo update(?: (?:-p|--package) [^\s`"'@:]+(?:[@:][^\s`"'@:]+)?)* (?:-p|--package) [A-Za-z0-9_-]+)@(?=\d)/g;

/** `text` with every `cargo update -p name@version` written `-p name:version`. */
export function portableCargoSpecs(text: string): string {
  if (!text.includes("cargo update")) return text;
  // One pass rewrites the first unwritten spec of each command; a command names at most a few.
  let out = text;
  for (let i = 0; i < 64; i++) {
    const next = out.replace(VERSIONED_SPEC, "$1:");
    if (next === out) break;
    out = next;
  }
  return out;
}

/** Deep copy of a JSON-like value with portableCargoSpecs applied to every string. */
export function withPortableCargoSpecs<T>(value: T): T {
  if (typeof value === "string") return portableCargoSpecs(value) as T;
  if (Array.isArray(value)) return value.map((v) => withPortableCargoSpecs(v)) as T;
  if (value && typeof value === "object" && (value as object).constructor === Object) {
    const out: Record<string, unknown> = {};
    // defineProperty: an own "__proto__" key stays a key, never the prototype (as tool-args.ts cleanStrings).
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      Object.defineProperty(out, k, { value: withPortableCargoSpecs(v), enumerable: true, writable: true, configurable: true });
    }
    return out as T;
  }
  return value;
}

/** The tools whose answers carry `cargo update` commands the server wrote. */
export const WRITES_CARGO_COMMANDS: ReadonlySet<string> = new Set(["upgrade_planner", "vulnerability_scan"]);
