// SPDX-License-Identifier: Apache-2.0
/**
 * Cost limits that hold on a slow or loaded machine. The cost tests (a hook run, a briefing on a 199 KB task, a parser on
 * a pathological input) guard against super-linear blow-ups: the quadratic versions they caught took 5x to 100x their
 * limits. Written as absolute milliseconds, the limits failed on slow hosted runners and loaded machines for reasons
 * unrelated to the change under test (2026-12-04: a briefing at 1,610 ms of child CPU against 1,500 on Windows CI, the
 * hook's 100 ms budget at 108-232 ms beside a loaded suite, children over their wall timeout on macOS).
 *
 * The pattern of hostile-repository.test.ts (PR #127) measures the same operation on a small input in the same process.
 * Where a test has no small input of its own, the baseline here is a fixed calibration workload (string building,
 * regular expressions, JSON, sorting: the kind of work the measured code does) timed on the same machine, in the same
 * process, at the moment of the assertion. A limit is the limit written in the test (what a fast unloaded machine
 * needs, with the test's own margin) times how much slower this machine runs the calibration than the reference
 * machine, never less than 1x and at most MAX_FACTOR, so a planted quadratic still fails and a hang is still caught.
 */
import { expect } from "vitest";

/**
 * One calibration run's wall time on the reference machine, the one most of these limits were written on (a 16-thread
 * Windows desktop, Node 22.16; 2026-12-04, blocks of 8 runs: 21.6-25.6 ms at moderate load, 32-41 ms at 82% load). On a
 * --cpus 0.5 container on the same machine it read 40-58 ms. A machine as fast gets the written limits, a slower or
 * busier one proportionally more.
 */
export const REFERENCE_MS = 24;
/** The largest slowdown a limit is scaled by: beyond it, a cost is a blow-up or a hang, whatever the machine. */
export const MAX_FACTOR = 8;

let sink = 0;

/** The calibration workload: a fixed amount of string, regular-expression, JSON and array work. */
export function calibrationWork(): void {
  let acc = 0;
  for (let round = 0; round < 6; round++) {
    const lines: string[] = [];
    for (let i = 0; i < 2000; i++) lines.push(`pkg-${i}@${i % 7}.${i % 13}.${i % 3} "dep-${(i * 7919) % 1000}": "^${i % 9}.0.0"`);
    const text = lines.join("\n");
    for (const m of text.matchAll(/"([a-z]+-\d+)": "\^(\d+)\.0\.0"/g)) acc += m[1].length + Number(m[2]);
    const parsed = JSON.parse(JSON.stringify(lines.map((l, i) => ({ l, i, s: l.split("@") }))));
    acc += parsed.length;
    acc += lines.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).length;
    acc += text.replace(/\d+/g, "#").length;
  }
  sink += acc;
}

/**
 * Wall time of one calibration run, in ms: `runs` runs back to back, timed together. Together, not one by one: a
 * container limited to half a CPU (`docker run --cpus 0.5`) runs a single 20 ms run at full speed inside one scheduler
 * period and throttles only longer work (measured 2026-12-04: single runs read 20-26 ms there, as on the unlimited
 * host), so only a block longer than a few periods sees the limit the measured work sees.
 */
export function calibrationMs(runs = 8): number {
  calibrationWork(); // warm: the first run includes the compile
  const t0 = performance.now();
  for (let i = 0; i < runs; i++) calibrationWork();
  return (performance.now() - t0) / runs;
}

/** How much slower this machine is now than the reference: at least 1, at most MAX_FACTOR. */
export function speedFactor(): number {
  const factor = calibrationMs() / REFERENCE_MS;
  return Math.min(MAX_FACTOR, Math.max(1, factor));
}

/** `limitMs` for this machine now (see the module comment). */
export function scaledLimit(limitMs: number): { limit: number; factor: number } {
  const factor = speedFactor();
  return { limit: limitMs * factor, factor };
}

/**
 * Asserts `measuredMs` is under `limitMs` scaled to this machine. The calibration runs right after the measurement,
 * so both see the same load. The message names the measured cost, the written limit, the factor and the hang guard.
 */
export function expectUnderScaled(measuredMs: number, limitMs: number, what = "cost"): void {
  const { limit, factor } = scaledLimit(limitMs);
  expect(
    measuredMs,
    `${what}: ${measuredMs.toFixed(0)} ms against ${limitMs} ms x ${factor.toFixed(2)} (this machine against the reference, calibrated now; never more than ${limitMs * MAX_FACTOR} ms)`,
  ).toBeLessThan(limit);
}

/** Keeps the calibration's result observable, so it is not optimised away. */
export const _sink = (): number => sink;
