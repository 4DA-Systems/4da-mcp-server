// SPDX-License-Identifier: Apache-2.0
/**
 * Apache Airflow's constraints, given by their URL (audit of 2026-12-29; the matrix's C22 of 2026-12-22).
 *
 * Amazon MWAA requires, at the top of every requirements.txt (Airflow 2.7.2 and later):
 *   --constraint "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt"
 * This server never fetches a requirements file, and pip applies the index options of every file it includes. So
 * the index of such a file was "not known", and every package it pins was NOT CHECKED, where 6.7.2 checks them
 * (new in 6.7.3, left on 2026-12-22 as a documented cost). That one kind of file is known now: a generated list of
 * pins on a ref only Airflow's committers can make. Its pins stay unread, and the answer says so.
 *
 * The other direction: every other URL include leaves the index unknown, as before. A file on a public host can
 * name a private index.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { isPublicPinsOnlyUrl } from "../live/private-hosts.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";

const AIRFLOW = "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt";

describe("the constraints files that are known", () => {
  it.each([
    AIRFLOW,
    "https://raw.githubusercontent.com/apache/airflow/constraints-2.7.2/constraints-3.11.txt",
    "https://raw.githubusercontent.com/apache/airflow/constraints-3.0.0/constraints-3.9.txt",
    "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-no-providers-3.12.txt",
    "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-source-providers-3.12.txt",
    "https://raw.githubusercontent.com/apache/airflow/constraints-main/constraints-3.12.txt",
    "https://raw.githubusercontent.com/apache/airflow/constraints-2-10/constraints-3.12.txt",
    "https://Raw.GithubUserContent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt",
    `  ${AIRFLOW}  `,
  ])("%s", (url) => expect(isPublicPinsOnlyUrl(url)).toBe(true));

  const NOT: Array<[string, string]> = [
    ["plain http", AIRFLOW.replace("https:", "http:")],
    ["another owner's copy of the repository", AIRFLOW.replace("/apache/", "/zqorg/")],
    ["another repository of the same owner", AIRFLOW.replace("/airflow/", "/zqflow/")],
    ["the owner in another case", AIRFLOW.replace("/apache/", "/Apache/")],
    ["a ref that is no constraints ref", "https://raw.githubusercontent.com/apache/airflow/main/constraints-3.12.txt"],
    ["a ref written with refs/heads", "https://raw.githubusercontent.com/apache/airflow/refs/heads/constraints-2.10.3/constraints-3.12.txt"],
    ["another file on a constraints ref", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/requirements.txt"],
    ["the same shape further down another repository", "https://raw.githubusercontent.com/zqorg/zqrepo/main/apache/airflow/constraints-2.10.3/constraints-3.12.txt"],
    ["a file in a folder of the ref", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/zq/constraints-3.12.txt"],
    ["a name that only begins like one", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt.zq"],
    ["a name with words in the version's place", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-zq.txt"],
    ["a step back out of the repository", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/../../../zqorg/zqrepo/constraints-1/constraints-3.12.txt"],
    ["an encoded step back", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3/%2e%2e/constraints-3.12.txt"],
    ["an encoded slash", "https://raw.githubusercontent.com/apache/airflow/constraints-2.10.3%2fzq/constraints-3.12.txt"],
    ["a backslash", "https://raw.githubusercontent.com/apache/airflow\\constraints-2.10.3/constraints-3.12.txt"],
    ["a query", `${AIRFLOW}?token=zq`],
    ["a fragment", `${AIRFLOW}#zq`],
    ["a user name", AIRFLOW.replace("https://", "https://zq@")],
    ["the host as a user name of another host", AIRFLOW.replace("raw.githubusercontent.com", "raw.githubusercontent.com@zq.example")],
    ["the host as the start of another host", AIRFLOW.replace("raw.githubusercontent.com", "raw.githubusercontent.com.zq.example")],
    ["the same path on github.com", "https://github.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt"],
    ["github.com's raw form", "https://github.com/apache/airflow/raw/constraints-2.10.3/constraints-3.12.txt"],
    ["another project's requirements file on the same host", "https://raw.githubusercontent.com/psf/requests/main/requirements-dev.txt"],
    ["no scheme", "raw.githubusercontent.com/apache/airflow/constraints-2.10.3/constraints-3.12.txt"],
    ["a variable", "${ZQ_AIRFLOW_CONSTRAINTS}"],
    ["nothing", ""],
  ];
  for (const [what, url] of NOT) it(`not known: ${what}`, () => expect(isPublicPinsOnlyUrl(url)).toBe(false));
});

describe("what a requirements file's index is known to be", () => {
  let dir: string;
  beforeEach(() => (dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1229-airflow-")))));
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));
  const unreadOf = (files: Record<string, string>) => {
    for (const [f, t] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), t);
    const o = requirementIndexOptions(path.join(dir, "requirements.txt"), dir);
    return { unread: o.unread.map((u) => u.include), index: o.index, extra: o.extra };
  };
  const PINS = "apache-airflow-providers-snowflake==5.8.0\nrequests==2.31.0\n";

  it.each([
    ["as Amazon MWAA writes it", `--constraint "${AIRFLOW}"\n${PINS}`],
    ["the short option", `-c ${AIRFLOW}\n${PINS}`],
    ["with an equals sign", `--constraint=${AIRFLOW}\n${PINS}`],
    ["after the pins", `${PINS}-c ${AIRFLOW}\n`],
  ])("%s: the index is known, and it is pypi.org", (_name, text) => expect(unreadOf({ "requirements.txt": text })).toEqual({ unread: [], index: null, extra: [] }));

  it("in a file the requirements file includes", () => {
    expect(unreadOf({ "requirements.txt": "-r base.txt\nrequests==2.31.0\n", "base.txt": `-c ${AIRFLOW}\nsix==1.16.0\n` }).unread).toEqual([]);
  });

  it("the same URL as an include of requirements (`-r`): not read, the index is not known", () => {
    expect(unreadOf({ "requirements.txt": `-r ${AIRFLOW}\n${PINS}` }).unread).toEqual([`-r ${AIRFLOW}`]);
  });

  it.each([
    ["another owner's copy", AIRFLOW.replace("/apache/", "/zqorg/")],
    ["a file on a host of the user's own", "https://reqs.zqcorp.dev/constraints.txt"],
    ["another project's file on the same host", "https://raw.githubusercontent.com/psf/requests/main/requirements-dev.txt"],
  ])("constraints from %s: not read, the index is not known", (_name, url) => expect(unreadOf({ "requirements.txt": `-c ${url}\n${PINS}` }).unread).toEqual([`-c ${url}`]));

  it("Airflow's constraints beside another URL include: the other one is still not read", () => {
    expect(unreadOf({ "requirements.txt": `-c ${AIRFLOW}\n-r https://reqs.zqcorp.dev/base.txt\n${PINS}` }).unread).toEqual(["-r https://reqs.zqcorp.dev/base.txt"]);
  });

  it("Airflow's constraints beside the file's own index: that index is the file's", () => {
    const o = unreadOf({ "requirements.txt": `--index-url https://pypi.zqcorp.dev/simple\n-c ${AIRFLOW}\n${PINS}` });
    expect(o.unread).toEqual([]);
    expect(o.index).toBe("https://pypi.zqcorp.dev/simple");
  });

  it("the release written as a variable that is not set: not read, and the variable is named", () => {
    const o = requirementIndexOptions(path.join(dir, (fs.writeFileSync(path.join(dir, "requirements.txt"), `-c https://raw.githubusercontent.com/apache/airflow/constraints-\${ZQ_AIRFLOW_VERSION}/constraints-3.12.txt\n${PINS}`), "requirements.txt")), dir);
    expect(o.unread).toHaveLength(1);
    expect(o.unread[0].include).toContain("ZQ_AIRFLOW_VERSION");
  });

  it("the URL written through a variable that is not set: not read", () => {
    expect(unreadOf({ "requirements.txt": `-c \${ZQ_AIRFLOW_CONSTRAINTS_URL}\n${PINS}` }).unread).toHaveLength(1);
  });
});

describe("vulnerability_scan on Amazon MWAA's layout", () => {
  let root: string;
  let priorOffline: string | undefined;
  let asked: string[];
  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1229-mwaa-")));
    priorOffline = process.env.FOURDA_OFFLINE;
    delete process.env.FOURDA_OFFLINE;
    asked = [];
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      if (String(input).endsWith("/v1/querybatch")) {
        const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package?: { name?: string } }> };
        for (const q of queries) asked.push(q.package?.name ?? "?");
        return new Response(JSON.stringify({ results: queries.map(() => ({})) }), { status: 200 });
      }
      throw new TypeError(`fetch failed (${String(input)})`);
    });
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
    else process.env.FOURDA_OFFLINE = priorOffline;
    fs.rmSync(root, { recursive: true, force: true });
  });
  const scan = async (text: string) => {
    fs.writeFileSync(path.join(root, "requirements.txt"), text);
    return (await executeVulnerabilityScan(null, { project_path: root }, new LiveIntelligence(new Database(":memory:")))) as Record<string, any>;
  };

  it("the pins of the file are checked, and the constraints are said not to have been read", async () => {
    const result = await scan(`--constraint "${AIRFLOW}"\nrequests==2.19.0\nsix==1.16.0\n`);
    expect([...asked].sort()).toEqual(["requests", "six"]);
    expect(result.coverage.refused_includes).toEqual([{ path: AIRFLOW, reason: expect.stringMatching(/is a URL, and this server never fetches a requirements file, so the constraints in it were not checked/) }]);
    expect(JSON.stringify(result)).not.toContain("the index this project installs");
  });

  it("with another owner's file in that place nothing is asked of OSV.dev", async () => {
    const result = await scan(`--constraint "${AIRFLOW.replace("/apache/", "/zqorg/")}"\nrequests==2.19.0\nsix==1.16.0\n`);
    expect(asked).toEqual([]);
    expect(JSON.stringify(result)).toContain("NOT CHECKED");
  });
});
