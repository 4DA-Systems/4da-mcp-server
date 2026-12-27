// SPDX-License-Identifier: Apache-2.0
/**
 * Appending to the list a map holds under a key, in place.
 *
 * `map.set(key, [...(map.get(key) ?? []), value])` copies the whole list for each value it adds: n values under one
 * key cost n squared, and what stands under one key (the versions of one package a lockfile holds, the packages
 * that require one name) is a file's to say. A Cargo.lock written to hold 120,000 versions of one crate kept the
 * server from answering anything for 59 s at its first call that way (30,000: 3.4 s; measured 2026-12-27, in 6.7.2
 * too). Thirty-one places built their lists so; they call these, and a test fails when the copying form comes back
 * (a1227-append-in-place).
 */

/** Adds `value` to the list under `key`, making the list when there is none. */
export function pushTo<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

/** Adds each of `values` to the list under `key`. The key gets a list also when `values` is empty, as the copying form gave it one. */
export function pushAllTo<K, V>(map: Map<K, V[]>, key: K, values: Iterable<V>): void {
  let list = map.get(key);
  if (!list) {
    list = [];
    map.set(key, list);
  }
  for (const value of values) list.push(value);
}
