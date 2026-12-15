// SPDX-License-Identifier: Apache-2.0
/**
 * Round 14, X5: the emitted text constants of what_should_i_know, each with the levels at which it may appear. The
 * vendored runners (a1137-review12-runner.ts) apply TEXT_RULES to every answer they get: a text said where its rule
 * does not hold fails the run. Adding a text constant means adding its rule here.
 */
import { STAYS_REVIEW } from "../../tools/briefing-command-check.js";
import { BEST_EFFORT_READING, DECLARE_REASON, NO_DECISION_CONFLICT, OUTSIDE_COVERAGE, RESTS_ON_DECLARATION, SCAN_STILL_READS, SOURCE_HELD } from "../../tools/briefing-confirm.js";

import { SENTENCES, sentencePattern, type SentenceRule } from "./a1140-sentence-table.js";

type Answer = Record<string, any>;
type Args = Record<string, any>;
export interface TextRule {
  /** The constant (or text family) as the code names it. */
  constant: string;
  /** Where in the answer it is looked for. */
  found: (r: Answer) => boolean;
  /** When it may be said. */
  holds: (r: Answer, args: Args) => boolean;
  /** The rule, in words (THE CONTRACT names this table). */
  when: string;
}
const reason = (r: Answer) => String(r?.delegation_assessment?.reason ?? "");
const level = (r: Answer) => String(r?.delegation_assessment?.level ?? "");
const declared = (a: Args) => Array.isArray(a.packages) && a.packages.length > 0;

export const TEXT_RULES: readonly TextRule[] = [
  { constant: "RESTS_ON_DECLARATION", found: (r) => reason(r).includes(RESTS_ON_DECLARATION), holds: (r) => level(r) === "safe_to_delegate" && reason(r).endsWith(RESTS_ON_DECLARATION), when: "safe_to_delegate only, as the reason's last sentence" },
  {
    constant: "nothing version-confirmed (no project findings)",
    found: (r) => /nothing version-confirmed, no major-version jump/.test(reason(r)),
    holds: (r) => !(r?.advisories ?? []).some((a: Answer) => a.scope === "project" && a.version_confirmed === true && a.signal_type === "security_alert" && !String(a.title).includes("the installed")),
    when: "only when no project-wide finding is listed",
  },
  { constant: "OUTSIDE_COVERAGE", found: (r) => reason(r).includes(OUTSIDE_COVERAGE), holds: (r) => level(r) === "safe_to_delegate", when: "safe_to_delegate, before its last sentence" },
  { constant: "BEST_EFFORT_READING", found: (r) => reason(r).includes(BEST_EFFORT_READING), holds: (r, a) => level(r) === "safe_to_delegate" && declared(a), when: "safe_to_delegate in a call that declared at least one package" },
  { constant: "STAYS_REVIEW", found: (r) => reason(r).includes(STAYS_REVIEW), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  { constant: "DISMISSED_READ", found: (r) => /\byou said \S+ is not a package; (?:it stands|the task writes a version)/i.test(reason(r)), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  { constant: "DISMISSED_INSTEAD", found: (r) => /\byou said \S+ is not a package and declared \S+ instead/i.test(reason(r)), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  { constant: "CREDENTIAL_REFUSAL", found: (r) => JSON.stringify(r?.task_packages?.not_read ?? []).includes("a value of a credential's shape is not a"), holds: (r) => level(r) !== "safe_to_delegate", when: "a refused argument: any level but safe_to_delegate" },
  { constant: "INSTALLED_MALWARE", found: (r) => /installed, which (?:is|are) recorded as malware: a person must deal with that before any task is delegated/.test(reason(r)), holds: (r) => level(r) === "human_only", when: "human_only only: an installed copy whose installed version is malware" },
  { constant: "INSTALLED_PLACEHOLDER", found: (r) => /installed, npm's placeholders? for (?:a name|names) taken down as malware: a person must remove/.test(reason(r)), holds: (r) => level(r) === "human_only", when: "human_only only: an installed npm security placeholder" },
  {
    constant: "PROJECT_FINDINGS_LISTED",
    found: (r) => /nothing version-confirmed for the packages this task touches; \d+ project-wide finding/.test(reason(r)),
    holds: (r) => level(r) === "safe_to_delegate" && (r?.advisories ?? []).some((a: Answer) => a.scope === "project" && a.version_confirmed === true),
    when: "safe_to_delegate, with a version-confirmed project-wide row in advisories",
  },
  { constant: "NO_DECISION_CONFLICT", found: (r) => reason(r).includes(NO_DECISION_CONFLICT), holds: (r) => Array.isArray(r?.decision_conflicts) && r.decision_conflicts.length === 0, when: "only when decisionConflictsFor found none over the declared, read and installed names and the rejected alternatives the task's prose names (decision_conflicts empty)" },
  { constant: "SOURCE_HELD", found: (r) => JSON.stringify(r?.task_packages?.not_read ?? []).includes(SOURCE_HELD), holds: (r) => level(r) !== "safe_to_delegate", when: "a name was held (not looked up): any level but safe_to_delegate" },
  { constant: "unreadableReason", found: (r) => /this briefing could not read whole|This task holds a line longer|This task holds a command this briefing does not read/.test(reason(r)), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  { constant: "split the task (call-budget cut texts)", found: (r) => /split the task and ask for each part/.test(reason(r)), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  { constant: "DECLARE_REASON", found: (r) => reason(r).startsWith(DECLARE_REASON), holds: (r, a) => level(r) === "confirmation_needed" && a.packages === undefined, when: "confirmation_needed, in a call without packages" },
  { constant: "SCAN_STILL_READS", found: (r) => reason(r).includes(SCAN_STILL_READS.replace(/\.$/, "")), holds: (r) => level(r) !== "safe_to_delegate", when: "any level but safe_to_delegate" },
  ...sentenceRules(),
];

/** The answer's JSON as its sentences are searched (the echoed task left out: it is the caller's own text). */
const said = (r: Answer) => JSON.stringify({ ...r, task: undefined });
const fold = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");
/** Names the call declared, the briefing read (to_confirm, checked) or names in the reason as touched. */
const callNames = (r: Answer, a: Args) =>
  new Set(
    [
      ...(Array.isArray(a.packages) ? a.packages.map((p: Answer) => String(p?.name ?? "")) : []),
      ...((r?.task_packages?.to_confirm ?? []) as Answer[]).map((w) => String(w.name)),
      ...((r?.task_packages?.checked ?? []) as Answer[]).map((w) => String(w.name)),
    ].map(fold),
  );
/** Round 17, C3: the level rules of the sentence table (helpers/a1140-sentence-table.ts), applied to every answer. */
function sentenceRules(): TextRule[] {
  const HOLDS: Partial<Record<SentenceRule, [(r: Answer, a: Args) => boolean, string]>> = {
    safe: [(r) => level(r) === "safe_to_delegate", "safe_to_delegate only"],
    "not-safe": [(r) => level(r) !== "safe_to_delegate", "any level but safe_to_delegate"],
    human: [(r) => level(r) === "human_only", "human_only only"],
    confirmation: [(r) => level(r) === "confirmation_needed", "confirmation_needed only"],
    "safe-nothing-confirmed": [(r) => level(r) === "safe_to_delegate" && !(r?.advisories ?? []).some((x: Answer) => x.scope === "project" && x.version_confirmed === true && !String(x.title).includes("the installed")), "safe_to_delegate with no project-wide finding listed"],
    "safe-project-listed": [(r) => level(r) === "safe_to_delegate" && (r?.advisories ?? []).some((x: Answer) => x.scope === "project" && x.version_confirmed === true), "safe_to_delegate with a project-wide row listed"],
    "no-decision-conflict": [(r) => Array.isArray(r?.decision_conflicts) && r.decision_conflicts.length === 0, "decision_conflicts empty"],
    "not-about-task": [
      (r, a) => {
        const names = callNames(r, a);
        return ((r?.advisories ?? []) as Answer[]).filter((x) => /^Not about this task/.test(String(x.action))).every((x) => [...String(x.action).matchAll(/((?:@[\w.-]+\/)?[\w.-]+)@[^\s,)]+/g)].every((m) => !names.has(fold(m[1]))));
      },
      "none of the packages it names is declared, waiting in to_confirm or checked",
    ],
    "drift-not-malware": [
      (r) => {
        const malware = new Set([...String(r?.delegation_assessment?.reason ?? "").matchAll(/([^\s,]+@[^\s,]+) \(in node_modules/g)].map((m) => m[1]));
        const drift = ((r?.advisories ?? []) as Answer[]).map((x) => /^(.+?): the installed (\S+) in node_modules/.exec(String(x.title))).filter((m): m is RegExpExecArray => m !== null).map((m) => `${m[1]}@${m[2]}`);
        return drift.some((d) => !malware.has(d));
      },
      "some copy on disk is a vulnerable copy that is not malware",
    ],
  };
  const malwareCopies = (r: Answer) => new Set([...String(r?.delegation_assessment?.reason ?? "").matchAll(/This project has (.+?) installed, which (?:is|are) recorded as malware/g)].flatMap((m) => m[1].split(/, | and /)).map((x) => x.replace(/ \(in .*$/, "").replace(/@.*$/, "")));
  HOLDS["not-human"] = [(r) => level(r) !== "human_only", "any level but human_only"];
  HOLDS["no-malware-copy"] = [
    (r) => ((r?.advisories ?? []) as Answer[]).filter((x) => /the reinstall is the whole fix/.test(String(x.action))).every((x) => !malwareCopies(r).has(String(x.title).split(":")[0])),
    "not about a copy INSTALLED_MALWARE names",
  ];
  HOLDS["human-real-vuln"] = [
    (r) => level(r) === "human_only" && ((r?.task_dependencies ?? []) as Answer[]).some((d) => (d.vulnerabilities ?? []).some((v: Answer) => /critical|high/.test(String(v.severity)) && !v.fixed_version && !/^MAL-/i.test(String(v.id)))),
    "human_only, with a high or critical task vulnerability without a fix that is no malicious-package record",
  ];
  HOLDS["withheld-said"] = [(r) => ((r?.task_packages?.not_read ?? []) as Answer[]).length > 0, "a word of the task was withheld (task_packages.not_read); its own standing sentence holds the level"];
  HOLDS["unlisted-folders"] = [(r) => Number(r?.folders_not_listed ?? 0) > 0, "folders_not_listed above 0"];
  HOLDS["scan-private"] = [(r) => level(r) !== "safe_to_delegate" && Number(r?.private_installed ?? 0) > 0, "not safe_to_delegate, with private_installed above 0"];
  HOLDS["private-installed"] = [(r) => Number(r?.private_installed ?? 0) > 0, "private_installed above 0"];
  HOLDS["not-scanned"] = [(r) => Number(r?.lockfiles_not_scanned ?? 0) > 0, "lockfiles_not_scanned above 0"];
  const extra: TextRule[] = [
    {
      constant: "Vulnerability scan ready (private installed said)",
      found: (r) => /^Vulnerability scan ready/.test(reason(r)) && Number(r?.private_installed ?? 0) > 0,
      holds: (r) => /private by the project's configuration and/.test(reason(r)),
      when: "where private_installed is above 0, a safe reason says so",
    },
    { constant: "Delegate, then review", found: (r) => /Delegate, then review: /.test(reason(r)), holds: (r) => level(r) !== "human_only" && level(r) !== "safe_to_delegate", when: "not with human_only or safe_to_delegate" },
    {
      constant: "Vulnerability scan ready (unread lockfiles said)",
      found: (r) => /^Vulnerability scan ready/.test(reason(r)) && Number(r?.lockfiles_not_scanned ?? 0) > 0,
      holds: (r) => /lockfiles? (?:was|were) found and not read|lockfiles? under ignored, excluded or test-fixture folders (?:was|were) not read/.test(reason(r)),
      when: "where lockfiles_not_scanned is above 0, the reason says so",
    },
  ];
  return [...extra, ...SENTENCES.flatMap(([text, rule]) => {
    const h = HOLDS[rule];
    if (!h) return [];
    const re = sentencePattern(text);
    return [{ constant: `sentence: ${text.slice(0, 60)}`, found: (r: Answer) => re.test(said(r)), holds: h[0], when: h[1] }];
  })];
}

/** The rules a given answer breaks (empty: every text it says is true at its level). */
export function brokenTextRules(r: Answer, args: Args): string[] {
  return TEXT_RULES.filter((t) => t.found(r) && !t.holds(r, args)).map((t) => `${t.constant} (${t.when})`);
}
