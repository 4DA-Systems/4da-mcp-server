// SPDX-License-Identifier: Apache-2.0
/**
 * Decisions that supersede each other, already in the store.
 *
 * decision_memory refuses a supersede that would close a ring (a decision by itself, two by each
 * other, a longer loop). Up to 6.7.1 it did not, and the 4DA app writes the same table, so a store
 * can hold one: every decision in it has status superseded, none is in force, and the tools that
 * read active decisions find nothing. A check of Kafka against two decisions that superseded each
 * other answered "No existing decisions found for 'Kafka'" (review 2026-12-15, R9): true of the
 * active ones, and silent on why a recorded decision about Kafka no longer counts.
 *
 * Here the rings are found, so `list` and the alignment check can say that no decision in the ring
 * is in force and how to repair it: set the one that should stand to active (which clears what it
 * was superseded by). Nothing is repaired here: which decision stands is the user's to say.
 */

import type { FourDADatabase } from "../db.js";

type RawDb = ReturnType<FourDADatabase["getRawDb"]>;

export interface SupersedeRing {
  /** The decisions of the ring, each superseded by the next and the last by the first. */
  decision_ids: number[];
  /** That none of them is in force, and how to repair it. */
  note: string;
}

/** Rows read looking for rings: more superseded decisions than this and the rest are not walked. */
const RING_ROWS_MAX = 5_000;

const list = (ids: number[]) => (ids.length <= 1 ? ids.join("") : `${ids.slice(0, -1).join(", ")} and ${ids[ids.length - 1]}`);

/** What an answer says of one ring. Ids only: no stored text is repeated. */
export function ringNote(ids: number[]): string {
  const repair = (which: string, id: string) => `To repair it, ${which}: action "update", id ${id}, new_status "active" (this clears what it was superseded by).`;
  if (ids.length === 1) {
    return `Decision ${ids[0]} is recorded as superseded by itself, so it is not in force and no decision replaces it. ${repair("set it active if it should stand", String(ids[0]))}`;
  }
  const how = ids.length === 2 ? "are each recorded as superseded by the other" : `are recorded as superseded in a ring (${ids.map((id, i) => `${id} by ${ids[(i + 1) % ids.length]}`).join(", ")})`;
  return `Decisions ${list(ids)} ${how}, so ${ids.length === 2 ? "neither" : "none"} of them is in force. ${repair("set the one that should stand to active", ids.join(" or "))}`;
}

/**
 * The rings among stored decisions in which no decision is active, smallest id first. A ring with
 * an active member is not one: that decision is in force (a version that set a decision active
 * without clearing `superseded_by` left such rows).
 */
export function supersedeRings(rawDb: RawDb): SupersedeRing[] {
  let rows: Array<{ id: number; status: string; superseded_by: number | null }>;
  try {
    rows = rawDb.prepare(`SELECT id, status, superseded_by FROM developer_decisions WHERE superseded_by IS NOT NULL ORDER BY id LIMIT ?`).all(RING_ROWS_MAX) as typeof rows;
  } catch {
    // No decisions table, or one without the column: no ring to report.
    return [];
  }
  const next = new Map(rows.map((r) => [r.id, r]));
  const settled = new Set<number>();
  const rings: SupersedeRing[] = [];
  for (const start of rows) {
    if (settled.has(start.id)) continue;
    const path: number[] = [];
    const at = new Map<number, number>();
    let id: number | null = start.id;
    while (id !== null && next.has(id) && !settled.has(id) && !at.has(id)) {
      at.set(id, path.length);
      path.push(id);
      id = next.get(id)!.superseded_by;
    }
    if (id !== null && at.has(id)) {
      const ring = path.slice(at.get(id)!);
      if (ring.every((member) => next.get(member)!.status !== "active")) {
        const from = ring.indexOf(ring.reduce((least, member) => (member < least ? member : least), ring[0]));
        const ids = [...ring.slice(from), ...ring.slice(0, from)];
        rings.push({ decision_ids: ids, note: ringNote(ids) });
      }
    }
    for (const seen of path) settled.add(seen);
  }
  return rings.sort((a, b) => a.decision_ids[0] - b.decision_ids[0]);
}
