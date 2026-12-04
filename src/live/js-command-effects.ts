// SPDX-License-Identifier: Apache-2.0
/**
 * What the JavaScript package managers' commands do to locked copies, as measured on small fixtures of
 * public packages (fix round a1201, lane p1, round 2; npm 10.9.9, pnpm 8.15.9 and 9.15.9, Yarn 1.22.22,
 * Yarn 3.4.1 and 4.5.3; the table is src/__tests__/fixtures/a1201-js-command-effects.json and
 * a1201-js-command-effects.test.ts holds these rules to it). upgrade_planner's accounting reads these
 * rules, so a row is counted fixed by a step only where the table says the step moves the copy.
 *
 * - A version-setting command on a declared package (`npm install x@v`, `pnpm up`, `yarn upgrade x@v`,
 *   `yarn up x@v`) and another package holding the same copy through a range that admits the target:
 *   npm and pnpm outside a workspace give that holder the new copy; Yarn classic and Yarn Berry keep
 *   the holder's entry on the old copy (pnpm at a workspace root keeps it too: measured on vue core).
 * - The same, with a holder whose range excludes the target: npm installs the newest release that range
 *   admits for it; pnpm and both Yarns keep the locked copy.
 * - The in-range refresh of a copy nothing declares: `npm update x`; pnpm at a workspace root
 *   `pnpm update -r x --depth Infinity --no-save` (`-r` outside a workspace changed nothing, and without
 *   `--no-save` it rewrote every member manifest that declares x); pnpm in a project that is no workspace
 *   `pnpm update x --depth Infinity --no-save`; Yarn Berry `yarn up -R x`. Yarn classic has none: `yarn
 *   upgrade x` changed nothing; deleting x's entries and running `yarn install` moved them.
 * - A copy a dependent pins exactly: no refresh moves it; an override or resolution forces it.
 * - An override or resolution written in a workspace member's package.json: ignored by every manager.
 *   Written at the lockfile's root: it moves every copy, except that npm refuses one for a package the
 *   root declares itself at another spec (EOVERRIDE), Yarn classic leaves the root's own declaration
 *   where it is, and npm leaves a workspace member's own exact declaration where it is.
 * - npm workspaces (fix round a1201, lane R3B; npm 10.9.9 and 11.21.3, fixtures "wsm" and "lit", the latter
 *   lit 3.0.0 itself): a copy a member declares, hoisted to the root lockfile or nested under the member,
 *   moves by `npm update x` or `npm install x@v` in the member's directory, by `-w <member>` at the root,
 *   or by `npm update x` at the root. A member that keeps its OWN package-lock.json: every plain form there
 *   acts on the root lockfile and leaves the member's one as it was; with `--workspaces=false` (or
 *   `--prefix .`) it acts on the member's own lockfile (upgrade-plan-nested-lockfiles.ts).
 * - npm 10.9.9, not 11.21.3: once the root package.json has any `overrides` entry (written by `npm pkg
 *   set`, installed or not), `npm update x` leaves a hoisted copy of x where it is; so on npm every
 *   refresh and version-setting step runs before the plan's overrides on that lockfile (upgrade-plan-sequence.ts).
 */

export type JsManager = "npm" | "pnpm" | "yarn-classic" | "yarn-berry";

/** After a version-setting command on a declared package, whether another holder whose range admits the target keeps the old copy. */
export function keepsOtherRanges(manager: JsManager, workspaceRoot: boolean): boolean {
  return manager === "yarn-classic" || manager === "yarn-berry" || (manager === "pnpm" && workspaceRoot);
}

/** After a version-setting command, whether a holder whose range excludes the target keeps the old copy (npm installs the newest release that range admits instead). */
export function keepsOutsideRange(manager: JsManager): boolean {
  return manager !== "npm";
}

/** The in-range refresh of a copy no importer declares, or null when the manager has no command for it (Yarn classic). */
export function refreshForm(manager: JsManager, name: string, workspaceRoot: boolean): string | null {
  switch (manager) {
    case "npm":
      return `npm update ${name}`;
    case "pnpm":
      return `pnpm update ${workspaceRoot ? "-r " : ""}${name} --depth Infinity --no-save`;
    case "yarn-berry":
      return `yarn up -R ${name}`;
    case "yarn-classic":
      return null;
  }
}

/** What an override or resolution at the lockfile's root does to the root's own declaration of the package at another spec. */
export function rootOverrideOfDeclared(manager: JsManager): "refused" | "kept" | "moved" {
  return manager === "npm" ? "refused" : manager === "yarn-classic" ? "kept" : "moved";
}

/** Whether an override or resolution written in a workspace member's package.json (not the lockfile's root) has any effect. */
export function memberOverrideApplies(_manager: JsManager): boolean {
  return false;
}
