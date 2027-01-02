// SPDX-License-Identifier: Apache-2.0
/**
 * A live layer is in one of three states: not yet read, read, or FAILED (LiveIntelligence.initFailure).
 * It is FAILED when reading the project into it threw, at any step: the walk, a lockfile read or parsed, the
 * versions resolved, the private names classified, the dependency set built (the registry configuration's
 * readers never throw: each one that fails makes its own ecosystems private, PrivatePackageRules).
 * While FAILED every name of every ecosystem is withheld and every tool answers NOT CHECKED with the reason
 * this module words; each later call reads the whole project again (LiveIntelligence.retryInit), and only an
 * init that finishes leaves FAILED.
 *
 * Review 9 (2026-12-21), F1: the failed init left rules for the start folder only; the next call's refresh read
 * them again as stale, succeeded, and from then on a name the lockfile installs from a company host, a
 * sub-project's `--index-url` and a workspace member's `.npmrc` scope were sent, until a restart.
 */

/** A step of reading the project, named in the reason a FAILED layer gives. */
export type InitStep =
  | "walking the project tree"
  | "reading a lockfile"
  | "parsing a lockfile"
  | "resolving versions"
  | "classifying private names"
  | "building the dependency set";

/**
 * The kind of a thrown error, never its message: a message can quote the file it failed on. An Error's class
 * name when it is a plain word (TypeError, RangeError, SyntaxError), else "an error".
 */
export function errorKind(error: unknown): string {
  return error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : "an error";
}

/** The project's folder was not there any more at the end of its first reading. */
export class ProjectFolderAway extends Error {
  override name = "ProjectFolderAway";
}

/** Every reason a FAILED layer gives starts so (a test and the answers find it by this). */
export const INIT_FAILED_START = "this project could not be read";

/**
 * The reason once a retry found no manifest or lockfile where the project was (its folder moved or removed, or an empty
 * one in its place): the layer stays FAILED and reads that folder again on every call, which finds nothing until the
 * project is back. Telling the user to report it sent someone whose project had moved to the maintainers (review 15, F5).
 */
export function noProjectReason(step: InitStep, kind: string, folder: string): string {
  return (
    `${INIT_FAILED_START}: ${step} stopped with ${kind}, and when it was read again no manifest or lockfile was found in ${folder}. ` +
    "Until it can be read, no package of any ecosystem is treated as public: nothing about any of them is sent and nothing is checked. " +
    `The server reads ${folder} again on every call. If the project was moved or removed, restart the server in the project's folder`
  );
}

/**
 * Why every name is withheld while the layer is FAILED: the step and the kind of error, and what happens next.
 * `link`: for a walk stopped at a link, the link as it may be named (from the project's folder, a name a shell would read
 * escaped). The sentence told a user to remove "the link" and not which; since a ring of links stops the walk too
 * (2026-12-29), more projects meet it.
 */
export function initFailureReason(step: InitStep, kind: string, link: string | null = null): string {
  const named = link === null ? "" : `: ${link}`;
  // Audit 2026-12-22, S6: the walk stopped at a link it does not follow (project-tree.ts, LinkNotFollowedError). Not
  // an error to report: the project holds it, and it is said as what it is.
  if (kind === "LinkNotFollowed") {
    return (
      `${INIT_FAILED_START}: a folder of it (or one above it, up to the repository's root) holds a link (a junction or symbolic link${named}) ` +
      "whose target is a network path on another machine or a Windows device path. Following it " +
      "would make Windows connect to that machine and sign in with your Windows credentials, so it is not followed and the project is " +
      "not read: no package of any ecosystem is treated as public, nothing about any of them is sent and nothing is checked. Remove " +
      "the link (or point it at a folder on this machine); the server reads the project again on every call"
    );
  }
  if (kind === "ProjectFolderAway") {
    return (
      `${INIT_FAILED_START}: its folder went away while it was being read. Until it is back, no package of any ecosystem is treated as ` +
      "public: nothing about any of them is sent and nothing is checked. The server reads the project again on every call. If the project " +
      "was moved or removed, restart the server in the project's folder"
    );
  }
  // The lead's probe of 2026-12-28: the judge gave up on the link (path-links.ts: it could not be read, or it leads through
  // more links, readings or names than are walked). Said as that: the sentence above told a user whose repository holds
  // a long chain of links that a network path was the matter.
  if (kind === "LinkNotJudged") {
    return (
      `${INIT_FAILED_START}: a folder of it (or one above it, up to the repository's root) holds a link (a junction or symbolic link${named}) ` +
      "that this server could not judge: it could not be read, or it leads through more links, or more names, than this server walks. " +
      "Where it leads is therefore not known, so it is not followed and the project is not read: no package of any ecosystem is " +
      "treated as public, nothing about any of them is sent and nothing is checked. Remove the link (or point it at a folder on this " +
      "machine); the server reads the project again on every call"
    );
  }
  return (
    `${INIT_FAILED_START}: ${step} stopped with ${kind}. Until it can be read, no package of any ecosystem is treated as public: ` +
    "nothing about any of them is sent and nothing is checked. The server reads the project again on every call; if this persists, " +
    "report the step and the error to the 4DA MCP server's maintainers"
  );
}
