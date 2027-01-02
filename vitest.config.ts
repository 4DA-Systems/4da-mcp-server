import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    include: ["src/**/*.{test,spec}.{ts,tsx}"],
    exclude: ["node_modules", "dist"],
    setupFiles: ["./src/test-setup.ts"],
    // Prints a visible warning when the conformance corpus is missing (its suites then skip).
    globalSetup: ["./src/__tests__/helpers/global-setup.ts"],
    // Several suites write SQLite files and lockfile trees to disk, and one
    // runs `cargo tree`. Each takes 0.1-0.6 s alone; on a machine compiling
    // Rust in parallel (15 cargo/rustc processes, 2026-10-02) the same tests
    // took 5-9 s and tripped the 5 s default. Contention, not a hang.
    // 20 s was too near as well: rows of 4 to 6 s took 20 to 25 s beside other builds (2027-01-02). What a bound of
    // the server's own guards is measured in its test, by CPU time or by a limit of its own, never by this.
    testTimeout: 60_000,
    // A hook that deletes a file's thousands of small folders took more than the default 10 s on a macOS runner (2026-12-29).
    hookTimeout: 60_000,
  },
});
