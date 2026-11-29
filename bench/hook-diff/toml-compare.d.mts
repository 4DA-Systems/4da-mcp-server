// SPDX-License-Identifier: Apache-2.0
// Types for toml-compare.mjs, so the replay test that imports it is type-checked.

export type Tagged = ["S", string] | ["L", string, string] | ["A", Tagged[]] | ["T", Record<string, Tagged>];
export function hookTagged(v: unknown): Tagged;
export function canonical(node: Tagged): string;
export function digest(text: string): string;
