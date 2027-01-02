// SPDX-License-Identifier: Apache-2.0
/**
 * A counting seam over node's own `fs` (audit 2026-12-22): while installed, every filesystem call
 * whose path a test refuses is RECORDED and NOT performed (it throws ENOENT, as a missing path
 * does), for every module of the process (node's fs object is patched and its ES exports
 * re-synchronised, then restored). A test asserts that the count is zero: no wall clock is read,
 * and a broken guard is caught without the 24 s an SMB connection to a non-routable address takes.
 *
 * `refused(path, fn)` sees the path argument as text and the function's name (`lstatSync`,
 * `promises.readFile`, `realpathSync.native`, ...). `following(fn)` says whether the call would
 * follow a link at the path's last component (lstat and readlink do not).
 */
import fsModule from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const SYNC = ["statSync", "lstatSync", "existsSync", "readFileSync", "readdirSync", "openSync", "opendirSync", "accessSync", "realpathSync", "readlinkSync", "watch", "watchFile", "createReadStream", "mkdirSync", "writeFileSync", "appendFileSync", "rmSync", "renameSync", "copyFileSync"] as const;
const ASYNC = ["stat", "lstat", "readFile", "readdir", "open", "opendir", "access", "realpath", "readlink", "exists", "writeFile", "appendFile", "mkdir", "rename"] as const;
const PROMISES = ["stat", "lstat", "readFile", "readdir", "open", "opendir", "access", "realpath", "readlink", "writeFile", "appendFile", "mkdir", "rename"] as const;

const NON_FOLLOWING = new Set(["lstatSync", "lstat", "promises.lstat", "readlinkSync", "readlink", "promises.readlink"]);

/** True for a call that follows a link at the path's last component (every call but lstat and readlink). */
export const following = (fn: string): boolean => !NON_FOLLOWING.has(fn);

export interface FsCall {
  fn: string;
  path: string;
}

export interface FsSeam {
  /** Every refused call, in order. */
  calls: FsCall[];
  restore(): void;
}

const text = (p: unknown): string => (Buffer.isBuffer(p) ? p.toString() : p instanceof URL ? p.href : String(p));

function enoent(fn: string, p: string): Error {
  return Object.assign(new Error(`ENOENT: no such file or directory (refused by the test seam), ${fn} '${p}'`), { code: "ENOENT", syscall: fn, path: p });
}

/** Install the seam; `restore()` it in a finally. */
export function installFsSeam(refused: (path: string, fn: string) => boolean): FsSeam {
  const calls: FsCall[] = [];
  const restores: Array<() => void> = [];
  const fsAny = fsModule as unknown as Record<string, unknown>;
  const wrap = (name: string, original: (...args: unknown[]) => unknown, async: "callback" | "promise" | "sync") =>
    function (this: unknown, p: unknown, ...rest: unknown[]) {
      const shown = text(p);
      if (p !== undefined && p !== null && typeof p !== "number" && refused(shown, name)) {
        calls.push({ fn: name, path: shown });
        const error = enoent(name, shown);
        if (name === "existsSync") return false;
        if (async === "promise") return Promise.reject(error);
        if (async === "callback") {
          const cb = rest.reverse().find((r) => typeof r === "function") as ((e: Error) => void) | undefined;
          if (cb) queueMicrotask(() => cb(error));
          return undefined;
        }
        throw error;
      }
      return original.call(this, p, ...rest);
    };
  for (const name of SYNC) {
    const original = fsAny[name] as ((...args: unknown[]) => unknown) | undefined;
    if (typeof original !== "function") continue;
    const wrapped = wrap(name, original, "sync") as unknown as Record<string, unknown>;
    if (name === "realpathSync") {
      const native = (original as unknown as { native: (...args: unknown[]) => unknown }).native;
      wrapped.native = wrap("realpathSync.native", native, "sync");
    }
    fsAny[name] = wrapped;
    restores.push(() => {
      fsAny[name] = original;
    });
  }
  for (const name of ASYNC) {
    const original = fsAny[name] as ((...args: unknown[]) => unknown) | undefined;
    if (typeof original !== "function") continue;
    const wrapped = wrap(name, original, "callback") as unknown as Record<string, unknown>;
    if (name === "realpath") wrapped.native = wrap("realpath.native", (original as unknown as { native: (...args: unknown[]) => unknown }).native, "callback");
    fsAny[name] = wrapped;
    restores.push(() => {
      fsAny[name] = original;
    });
  }
  const promises = fsModule.promises as unknown as Record<string, unknown>;
  for (const name of PROMISES) {
    const original = promises[name] as ((...args: unknown[]) => unknown) | undefined;
    if (typeof original !== "function") continue;
    promises[name] = wrap(`promises.${name}`, original, "promise");
    restores.push(() => {
      promises[name] = original;
    });
  }
  syncBuiltinESMExports();
  return {
    calls,
    restore() {
      for (const r of restores.reverse()) r();
      syncBuiltinESMExports();
    },
  };
}

/** Lower-case, forward slashes, no trailing slash: for comparing a call's path with a link's on any platform. */
export const folded = (p: string): string => p.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();

/** True when `p` is `link` or below it (compared folded). */
export const through = (p: string, link: string): boolean => {
  const a = folded(p);
  const b = folded(link);
  return a === b || a.startsWith(`${b}/`);
};
