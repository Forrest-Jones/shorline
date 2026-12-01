#!/usr/bin/env python3
"""Validate shorline output against the official CycloneDX 1.6 and SARIF 2.1.0 JSON schemas.

Usage: validate_reports.py <report-dir> [<report-dir> ...]
"""
import json
import pathlib
import sys

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent.parent / "testdata" / "schema"


def load(name):
    return json.loads((SCHEMA_DIR / name).read_text())


def cdx_validator():
    bom = load("bom-1.6.schema.json")
    reg = Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        s = load(name)
        res = Resource.from_contents(s, default_specification=DRAFT7)
        reg = reg.with_resource(name, res)
        if "$id" in s:
            reg = reg.with_resource(s["$id"], res)
    return Draft7Validator(bom, registry=reg)


def main(dirs):
    cdx = cdx_validator()
    sarif = Draft7Validator(load("sarif-2.1.0.json"))
    bad = 0
    for d in dirs:
        d = pathlib.Path(d)
        for path, v in ((d / "cbom.cdx.json", cdx), (d / "shorline.sarif", sarif)):
            if not path.exists():
                continue
            errs = sorted(v.iter_errors(json.loads(path.read_text())), key=lambda e: list(e.path))
            for e in errs[:10]:
                print(f"{path}: {'/'.join(map(str, e.path))}: {e.message[:200]}")
            bad += len(errs)
            print(f"{path}: {'OK' if not errs else str(len(errs)) + ' errors'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
