# SPDX-License-Identifier: Apache-2.0
"""Round 38 (B1): tomllib's reading of each document in a JSON list, as tagged trees (None: refused).

Run with `py -3 -I bench/hook-diff/toml_oracle.py in.json out.json` (Python 3.11 or later; it
imports nothing outside the standard library). Tags: ["T", {key: node}] a table, ["A", [node]] an
array, ["S", text] a string, ["L", type, text] any other value (bool, int, float, datetime, date,
time), each in the form the hook's tomlDocument gives it.
"""

import datetime
import json
import math
import sys
import tomllib


def tag(v):
    if isinstance(v, dict):
        return ["T", {k: tag(x) for k, x in v.items()}]
    if isinstance(v, list):
        return ["A", [tag(x) for x in v]]
    if isinstance(v, str):
        return ["S", v]
    if isinstance(v, bool):
        return ["L", "bool", "true" if v else "false"]
    if isinstance(v, int):
        return ["L", "int", str(v)]
    if isinstance(v, float):
        if math.isnan(v):
            return ["L", "float", "nan"]
        if math.isinf(v):
            return ["L", "float", "inf" if v > 0 else "-inf"]
        return ["L", "float", repr(v)]
    if isinstance(v, datetime.datetime):
        return ["L", "datetime", v.isoformat()]
    if isinstance(v, datetime.date):
        return ["L", "date", v.isoformat()]
    if isinstance(v, datetime.time):
        return ["L", "time", v.isoformat()]
    raise TypeError(type(v))


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        docs = json.load(f)
    out = []
    for d in docs:
        try:
            out.append(tag(tomllib.loads(d)))
        except Exception:  # noqa: BLE001 - any refusal (TOMLDecodeError, RecursionError) is a refusal
            out.append(None)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(out, f)


main()
