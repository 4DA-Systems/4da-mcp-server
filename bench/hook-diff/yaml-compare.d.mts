// SPDX-License-Identifier: Apache-2.0
// Types for yaml-compare.mjs.

export const VERSION_SECTIONS: ReadonlySet<string>;
export function yamlForm(node: unknown, inVersions?: boolean): string;
export function yamlDocForm(doc: unknown): string;
export function yamlDigest(text: string): string;
