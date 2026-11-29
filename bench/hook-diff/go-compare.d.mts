// SPDX-License-Identifier: Apache-2.0
// Types for go-compare.mjs.

export interface GoView {
  requires: Array<{ name: string; spec: string; kind: string }>;
  local: Array<{ name: string; version: string | null }>;
  runtime: string[];
  unread: string[];
}
export function goFormOfJson(j: Record<string, unknown>): string;
export function goFormOfView(v: GoView, work?: boolean): string;
export function goDigest(text: string): string;
