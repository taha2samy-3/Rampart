#!/usr/bin/env python3
"""Fails when a CustomResourceDefinition refuses what an earlier version of it accepted (docs/04 section 7, docs/16 D245).

    python3 hack/crds-compat.py <git ref> [--all]

It compares deploy/crds with the same folder at the ref, for each version that both serve: a kind, a version or a field that is
gone, another type, a new required field, a value taken out of an enum, a limit that is tighter, a new pattern or a new
validation rule. By default it looks at the versions that promise this (v1beta1 and later); --all also looks at v1alpha1.
A version that is no longer served is found in both: objects may be stored in it, and manifests name it."""
import pathlib
import re
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def at_ref(ref):
    names = subprocess.run(["git", "ls-tree", "--name-only", ref, "deploy/crds/"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    return {n: yaml.safe_load(subprocess.run(["git", "show", f"{ref}:{n}"], cwd=ROOT, check=True, capture_output=True, text=True).stdout) for n in names}


def compare(old, new, path, out):
    """Adds to out what new refuses of what old accepted. The status is the operator's to write, so it is not looked at."""
    if old.get("type") != new.get("type"):
        out.append(f"{path}: the type was {old.get('type')} and is {new.get('type')}")
        return
    if old.get("x-kubernetes-preserve-unknown-fields") and not new.get("x-kubernetes-preserve-unknown-fields"):
        out.append(f"{path}: fields it does not know were kept, and are dropped")
    for f in sorted(set(new.get("required", [])) - set(old.get("required", []))):
        out.append(f"{path}.{f}: is now required")
    if "enum" in new:
        gone = [v for v in old.get("enum", ["any value"]) if v not in new["enum"]]
        if gone:
            out.append(f"{path}: no longer accepts {', '.join(map(str, gone))}")
    for key, tighter in (("minimum", 1), ("minLength", 1), ("minItems", 1), ("minProperties", 1), ("maximum", -1), ("maxLength", -1), ("maxItems", -1), ("maxProperties", -1)):
        if key in new and (key not in old or (new[key] - old[key]) * tighter > 0):
            out.append(f"{path}: {key} was {old.get(key, 'not set')} and is {new[key]}")
    if "pattern" in new and new["pattern"] != old.get("pattern"):
        out.append(f"{path}: the pattern changed")
    rules = {r["rule"] for r in old.get("x-kubernetes-validations", [])}
    for r in new.get("x-kubernetes-validations", []):
        if r["rule"] not in rules:
            out.append(f"{path}: a new rule: {r['rule']}")
    props, had = new.get("properties", {}), old.get("properties", {})
    for name, sub in had.items():
        if name in props:
            compare(sub, props[name], f"{path}.{name}", out)
        elif not new.get("x-kubernetes-preserve-unknown-fields"):
            out.append(f"{path}.{name}: is gone")
    for key in ("items", "additionalProperties"):
        if isinstance(old.get(key), dict):
            if isinstance(new.get(key), dict):
                compare(old[key], new[key], f"{path}[]", out)
            else:
                out.append(f"{path}: {key} is gone")


def spec_of(version):
    return version["schema"]["openAPIV3Schema"]["properties"].get("spec", {"type": "object"})


def check(old_files, new_files, everything):
    out = []
    new_kinds = {c["spec"]["names"]["kind"]: c for c in new_files.values()}
    for old in old_files.values():
        kind = old["spec"]["names"]["kind"]
        new = new_kinds.get(kind)
        had = {v["name"]: v for v in old["spec"]["versions"] if v["served"]}
        if new is None:
            if everything or any(not re.search("alpha", v) for v in had):
                out.append(f"{kind}: the kind is gone")
            continue
        has = {v["name"]: v for v in new["spec"]["versions"] if v["served"]}
        for name, version in had.items():
            if name not in has:
                out.append(f"{kind} {name}: the version is gone")
            elif everything or "alpha" not in name:
                compare(spec_of(version), spec_of(has[name]), f"{kind} {name} spec", out)
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "--all"]
    if len(args) != 1:
        sys.exit(__doc__)
    new = {str(p.relative_to(ROOT)): yaml.safe_load(p.read_text()) for p in sorted((ROOT / "deploy/crds").glob("*.yaml"))}
    old = at_ref(args[0])
    problems = check(old, new, "--all" in sys.argv)
    for p in problems:
        print(p)
    if problems:
        sys.exit(1)
    print(f"crds-compat.py: {len(old)} kinds of {args[0]} are accepted as before")


if __name__ == "__main__":
    main()
