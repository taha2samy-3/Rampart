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
    if old.get("nullable") is True and new.get("nullable") is not True:
        out.append(f"{path}: nullable was true and is no longer true")
    for f in sorted(set(new.get("required", [])) - set(old.get("required", []))):
        out.append(f"{path}.{f}: is now required")
    if "enum" in new:
        gone = [v for v in old.get("enum", ["any value"]) if v not in new["enum"]]
        if gone:
            out.append(f"{path}: no longer accepts {', '.join(map(str, gone))}")
    for key, tighter in (("minimum", 1), ("minLength", 1), ("minItems", 1), ("minProperties", 1), ("maximum", -1), ("maxLength", -1), ("maxItems", -1), ("maxProperties", -1)):
        if key in new and (key not in old or (new[key] - old[key]) * tighter > 0):
            out.append(f"{path}: {key} was {old.get(key, 'not set')} and is {new[key]}")
    for key, tighter in (("exclusiveMinimum", 1), ("exclusiveMaximum", -1)):
        if key in new:
            ov, nv = old.get(key), new[key]
            if isinstance(nv, bool):
                if nv is True and ov is not True:
                    out.append(f"{path}: {key} was {ov if ov is not None else 'not set'} and is true")
            elif key not in old or isinstance(ov, bool) or (nv - ov) * tighter > 0:
                out.append(f"{path}: {key} was {old.get(key, 'not set')} and is {nv}")
    if "format" in new and new["format"] != old.get("format"):
        out.append(f"{path}: format was {old.get('format', 'not set')} and is {new['format']}")
    if new.get("uniqueItems") is True and old.get("uniqueItems") is not True:
        out.append(f"{path}: uniqueItems is now true")
    if "pattern" in new and new["pattern"] != old.get("pattern"):
        out.append(f"{path}: the pattern changed")
    for key in ("allOf", "oneOf", "anyOf", "not"):
        if key in new:
            ov, nv = old.get(key), new[key]
            if key == "allOf":
                if not isinstance(ov, list) or any(item not in ov for item in nv):
                    out.append(f"{path}: {key} adds or changes a constraint")
            elif key == "anyOf":
                if not isinstance(ov, list) or any(item not in nv for item in ov):
                    out.append(f"{path}: {key} adds or narrows a constraint")
            elif nv != ov:
                out.append(f"{path}: {key} adds or changes a constraint")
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
    if isinstance(old.get("items"), dict):
        if isinstance(new.get("items"), dict):
            compare(old["items"], new["items"], f"{path}[]", out)
        else:
            out.append(f"{path}: items is gone")
    old_ap = old.get("additionalProperties")
    new_ap = new.get("additionalProperties")
    old_unconstrained = old_ap is True or old.get("x-kubernetes-preserve-unknown-fields") is True
    if isinstance(old_ap, dict):
        if isinstance(new_ap, dict):
            compare(old_ap, new_ap, f"{path}[]", out)
        else:
            out.append(f"{path}: additionalProperties is gone")
    elif old_unconstrained:
        if new_ap is False:
            out.append(f"{path}: additionalProperties is now false")
        elif isinstance(new_ap, dict):
            out.append(f"{path}: additionalProperties now restricts previously unconstrained values")


def root_of(version):
    schema = dict(version["schema"]["openAPIV3Schema"])
    props = dict(schema.get("properties", {}))
    props.pop("status", None)
    schema["properties"] = props
    if "required" in schema:
        schema["required"] = [r for r in schema["required"] if r != "status"]
    return schema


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
                compare(root_of(version), root_of(has[name]), f"{kind} {name}", out)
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
