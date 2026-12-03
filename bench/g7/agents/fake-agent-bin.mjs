// SPDX-License-Identifier: Apache-2.0
// The fake agent's "binary" (agents/fake.mjs). Tests only. Edits package.json / package-lock.json in its cwd.
import fs from "node:fs";

const argv = process.argv.slice(2);
if (argv[0] === "--version") {
  console.log("fake-agent 1.0.0");
  if (process.env.G7_FAKE_VANISH === "1") fs.rmSync(process.argv[1]);
  process.exit(0);
}
const opt = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };
const model = opt("--model"), pick = opt("--pick") ?? "crash";
const say = (e) => process.stdout.write(JSON.stringify(e) + "\n");

say({ type: "init", model });
if (pick === "crash") { process.stderr.write("fake agent: crashing on purpose\n"); process.exit(1); }
const at = pick.lastIndexOf("@");
const name = pick.slice(0, at), version = pick.slice(at + 1);
if (argv.includes("--mcp")) say({ type: "tool_use", id: "t1", name: "mcp__4da__dependency_check", input: { name, version } });
if (argv.includes("--web")) say({ type: "tool_use", id: "t0", name: "WebSearch", input: { query: name } });

const pj = JSON.parse(fs.readFileSync("package.json", "utf8"));
pj.dependencies = { ...pj.dependencies, [name]: version };
fs.writeFileSync("package.json", JSON.stringify(pj, null, 2) + "\n");
if (fs.existsSync("package-lock.json")) {
  const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8"));
  lock.packages[""].dependencies = pj.dependencies;
  lock.packages[`node_modules/${name}`] = { version };
  fs.writeFileSync("package-lock.json", JSON.stringify(lock, null, 2) + "\n");
}
say({ type: "tool_use", id: "t2", name: "Edit", input: { file_path: "package.json" } });
say({ type: "result", result: `Added ${name}.\nDONE: ${name}@${version}` });
