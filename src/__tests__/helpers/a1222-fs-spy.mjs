// SPDX-License-Identifier: Apache-2.0
// Test preload for the guard hook (a1222-hook-paths.test.ts), loaded with `node --import`; worker threads
// inherit it. Every path the process gives a synchronous fs call is appended to FS_SPY_LOG as
// "<call>\t<path>" (one line each), so a test counts the calls made on a path the hook must not open.
// Two lies, for the guards behind the first check: FS_SPY_SIZE="<path>|<bytes>" makes statSync report that
// file's size as <bytes> (a file that grows past what it reports, as a device or a /proc file does), and
// FS_SPY_AS_FILE=<path> makes statSync report what is at <path> as a regular file (a FIFO swapped in after the
// check), so only the check on what was opened (fstat) and the read's own bound stand. FS_SPY_CLOCK_JUMP=<path>
// moves the clock (performance.now) a minute ahead from the moment <path> is opened, so a reading loop that
// checks its time budget stops right there, and one that does not runs to its end. FS_SPY_LOG also records
// the flags each openSync is given ("openSync\t<path>\t<flags>").
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { performance } from "node:perf_hooks";

const log = process.env.FS_SPY_LOG;
const [sizePath, sizeBytes] = (process.env.FS_SPY_SIZE ?? "").split("|");
const asFile = process.env.FS_SPY_AS_FILE ?? "";

const note = (name, p) => {
  if (!log || typeof p === "number") return;
  try {
    fs.appendFileSync(log, `${name}\t${String(p)}\n`);
  } catch {
    // the log is the test's; a failure to write it is the test's to see
  }
};
const wrap = (name, orig) =>
  function (p, ...rest) {
    note(name, p);
    return orig.call(this, p, ...rest);
  };
const same = (p, q) => q !== "" && String(p).toLowerCase() === q.toLowerCase();

const clockJump = process.env.FS_SPY_CLOCK_JUMP ?? "";
let jumped = false;
if (clockJump) {
  const now = performance.now.bind(performance);
  performance.now = () => now() + (jumped ? 60_000 : 0);
}
for (const name of ["lstatSync", "readFileSync", "existsSync", "readdirSync", "readlinkSync", "accessSync"]) fs[name] = wrap(name, fs[name]);
const realOpen = fs.openSync;
fs.openSync = function (p, flags, ...rest) {
  if (log && typeof p !== "number") {
    try {
      fs.appendFileSync(log, `openSync\t${String(p)}\t${String(flags)}\n`);
    } catch {
      // the log is the test's
    }
  }
  if (same(p, clockJump)) jumped = true;
  return realOpen.call(this, p, flags, ...rest);
};
const realStat = fs.statSync;
fs.statSync = function (p, ...rest) {
  note("statSync", p);
  const st = realStat.call(this, p, ...rest);
  if (!st || (!same(p, sizePath) && !same(p, asFile))) return st;
  const lie = Object.create(Object.getPrototypeOf(st), Object.getOwnPropertyDescriptors(st));
  if (same(p, sizePath)) lie.size = Number(sizeBytes);
  if (same(p, asFile)) {
    lie.isFile = () => true;
    lie.isFIFO = () => false;
  }
  return lie;
};
const realpath = fs.realpathSync;
const realpathNative = fs.realpathSync.native;
fs.realpathSync = wrap("realpathSync", realpath);
fs.realpathSync.native = wrap("realpathSync.native", realpathNative);
syncBuiltinESMExports();
