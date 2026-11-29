// SPDX-License-Identifier: Apache-2.0
// Types for go-order.mjs.

export function goVersionPairs(seed: number, count: number): Array<[string, string]>;
export function hookOrder(pair: [string, string]): string;
