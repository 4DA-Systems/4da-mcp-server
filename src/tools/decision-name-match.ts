// SPDX-License-Identifier: Apache-2.0
/**
 * Whether what a caller asks about is the thing a decision rejected, where word matching says yes
 * for the wrong reason (review 2026-12-15, R10).
 *
 * check_decision_alignment finds a rejected alternative by the words the two texts share
 * (recall.ts). That reaches "React Native" from "React" and "postgres" from "PostgreSQL", and it
 * also made a conflict of:
 * - a part of another name: "react-router" and "dart-sass" against a decision that rejected React
 *   or Dart (the fold splits a name at its hyphen);
 * - a dotted name without its dot: "net" against ".NET";
 * - a verb of a sentence: the pattern "express the schema as SDL" against Express, "make the
 *   queries faster" against Make.
 *
 * A match is kept unless it rests only on one of those. The rule is about whole names and leans to
 * keeping a match: a rejected alternative of more than one word, a short name (technology-names.ts
 * has its own rules for those) and a match that rests on any other shared word are not touched.
 */

import { matchesRecallQuery, termAliases } from "./recall.js";
import { dotNameIn, foldText, isEnglishName, namesInProse, standsAlone } from "./technology-names.js";

/** A text of this many words or more is read as a sentence: a name that is also an English word must be used as a name in it. */
const PROSE_WORDS = 4;

/** Whether the only thing `asked` shares with the one-word name `written` is a part of another name, a dotless ".NET", or a verb. */
function restsOnAnotherWord(asked: string, written: string): boolean {
  const name = written.trim();
  const tokens = foldText(name).split(" ");
  if (tokens.length !== 1 || tokens[0].length < 3) return false;
  const token = tokens[0];
  const askedTokens = foldText(asked).split(" ");
  const forms = [token, ...termAliases(token)].filter((form) => askedTokens.includes(form));
  // Shared through something else (a longer word that holds it): left as it was.
  if (forms.length === 0) return false;
  let reason = false;
  if (name.startsWith(".")) reason = !dotNameIn(asked, token);
  else if (!forms.some((form) => standsAlone(asked, form))) reason = true;
  else if (askedTokens.length >= PROSE_WORDS && /^[A-Z]?[a-z]+$/.test(name) && isEnglishName(token)) reason = !forms.some((form) => namesInProse(asked, form));
  if (!reason) return false;
  // Another word of the text may still reach it.
  const rest = askedTokens.filter((t) => !forms.includes(t)).join(" ");
  return !(rest && matchesRecallQuery(written, rest));
}

/** Whether `asked` (a technology or a pattern, as the caller wrote it) is what the rejected alternative `alternative` names. */
export function rejectsAsked(alternative: string, asked: string): boolean {
  return matchesRecallQuery(alternative, asked) && !restsOnAnotherWord(asked, alternative);
}
