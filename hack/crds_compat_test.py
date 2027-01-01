#!/usr/bin/env python3
"""Tests hack/crds-compat.py: what it must find, and what it must let through."""
import copy
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("crds_compat", pathlib.Path(__file__).with_name("crds-compat.py"))
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)

SPEC = {
    "type": "object",
    "required": ["name"],
    "x-kubernetes-validations": [{"rule": "self.a < self.b"}],
    "properties": {
        "name": {"type": "string", "maxLength": 10, "pattern": "^a"},
        "size": {"type": "integer", "minimum": 1},
        "kind": {"type": "string", "enum": ["a", "b"]},
        "free": {"type": "object", "x-kubernetes-preserve-unknown-fields": True},
        "list": {"type": "array", "items": {"type": "object", "properties": {"x": {"type": "string"}}}},
    },
}


def crd(versions, kind="Thing"):
    return {"t": {"spec": {"names": {"kind": kind}, "versions": [
        {"name": n, "served": True, "schema": {"openAPIV3Schema": {"type": "object", "properties": {"spec": s}}}} for n, s in versions.items()]}}}


def changed(edit):
    s = copy.deepcopy(SPEC)
    edit(s)
    return s


class Compat(unittest.TestCase):
    def found(self, edit, version="v1beta1", everything=False):
        return compat.check(crd({version: SPEC}), crd({version: changed(edit)}), everything)

    def test_what_breaks_is_found(self):
        p = lambda s: s["properties"]
        for says, edit in {
            "spec.size: is gone": lambda s: p(s).pop("size"),
            "spec.list[].x: is gone": lambda s: p(s)["list"]["items"]["properties"].pop("x"),
            "the type was integer and is string": lambda s: p(s)["size"].update(type="string"),
            "spec.size: is now required": lambda s: s["required"].append("size"),
            "no longer accepts b": lambda s: p(s)["kind"].update(enum=["a"]),
            "no longer accepts any value": lambda s: p(s)["name"].update(enum=["a"]),
            "minimum was 1 and is 2": lambda s: p(s)["size"].update(minimum=2),
            "maximum was not set and is 5": lambda s: p(s)["size"].update(maximum=5),
            "maxLength was 10 and is 9": lambda s: p(s)["name"].update(maxLength=9),
            "the pattern changed": lambda s: p(s)["name"].update(pattern="^b"),
            "a new rule: self.a > 0": lambda s: s["x-kubernetes-validations"].append({"rule": "self.a > 0"}),
            "are dropped": lambda s: p(s)["free"].pop("x-kubernetes-preserve-unknown-fields"),
            "additionalProperties now restricts previously unconstrained values": lambda s: p(s)["free"].update(additionalProperties={"type": "string"}),
            "additionalProperties is now false": lambda s: p(s)["free"].update(additionalProperties=False),
            "format was not set and is uri": lambda s: p(s)["name"].update(format="uri"),
            "uniqueItems is now true": lambda s: p(s)["list"].update(uniqueItems=True),
            "exclusiveMinimum was not set and is 0": lambda s: p(s)["size"].update(exclusiveMinimum=0),
            "exclusiveMaximum was not set and is 10": lambda s: p(s)["size"].update(exclusiveMaximum=10),
            "allOf adds or changes a constraint": lambda s: p(s)["name"].update(allOf=[{"minLength": 2}]),
            "oneOf adds or changes a constraint": lambda s: p(s)["name"].update(oneOf=[{"pattern": "^a"}]),
            "anyOf adds or narrows a constraint": lambda s: p(s)["name"].update(anyOf=[{"minLength": 2}]),
            "not adds or changes a constraint": lambda s: p(s)["name"].update({"not": {"enum": ["admin"]}}),
        }.items():
            with self.subTest(says):
                out = self.found(edit)
                self.assertEqual(len(out), 1, out)
                self.assertIn(says, out[0])

    def test_nullable_and_root_rules(self):
        old_null = copy.deepcopy(SPEC)
        old_null["properties"]["name"]["nullable"] = True
        new_null = copy.deepcopy(old_null)
        new_null["properties"]["name"].pop("nullable")
        out = compat.check(crd({"v1beta1": old_null}), crd({"v1beta1": new_null}), False)
        self.assertEqual(len(out), 1, out)
        self.assertIn("nullable was true", out[0])

        old_root = crd({"v1beta1": SPEC})
        new_root = crd({"v1beta1": SPEC})
        new_root["t"]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["x-kubernetes-validations"] = [
            {"rule": "has(self.spec.name)"}
        ]
        out = compat.check(old_root, new_root, False)
        self.assertEqual(len(out), 1, out)
        self.assertIn("a new rule: has(self.spec.name)", out[0])

        # Status changes remain excluded.
        new_status = crd({"v1beta1": SPEC})
        new_status["t"]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["status"] = {
            "type": "object", "required": ["phase"]
        }
        self.assertEqual(compat.check(old_root, new_status, False), [])

        # additionalProperties: true -> false is caught.
        old_map = copy.deepcopy(SPEC)
        old_map["properties"]["m"] = {"type": "object", "additionalProperties": True}
        new_map = copy.deepcopy(old_map)
        new_map["properties"]["m"]["additionalProperties"] = False
        out = compat.check(crd({"v1beta1": old_map}), crd({"v1beta1": new_map}), False)
        self.assertEqual(len(out), 1, out)
        self.assertIn("additionalProperties is now false", out[0])

    def test_what_adds_is_let_through(self):
        p = lambda s: s["properties"]
        for name, edit in {
            "nothing": lambda s: None,
            "a field": lambda s: p(s).update(new={"type": "string"}),
            "a value": lambda s: p(s)["kind"].update(enum=["a", "b", "c"]),
            "a wider limit": lambda s: (p(s)["name"].update(maxLength=20), p(s)["size"].update(minimum=0)),
            "no limit": lambda s: (p(s)["name"].pop("pattern"), p(s)["kind"].pop("enum")),
            "less required": lambda s: s.pop("required"),
            "a rule less": lambda s: s.pop("x-kubernetes-validations"),
        }.items():
            with self.subTest(name):
                self.assertEqual(self.found(edit), [])

    def test_alpha_promises_nothing(self):
        drop = lambda s: s["properties"].pop("size")
        self.assertEqual(self.found(drop, "v1alpha1"), [])
        self.assertEqual(len(self.found(drop, "v1alpha1", everything=True)), 1)

    def test_versions_and_kinds_that_go(self):
        both, alpha = {"v1alpha1": SPEC, "v1beta1": SPEC}, {"v1alpha1": SPEC}
        self.assertEqual(compat.check(crd(both), crd(alpha), False), ["Thing v1beta1: the version is gone"])
        self.assertEqual(compat.check(crd(alpha), crd({"v1beta1": SPEC}), False), ["Thing v1alpha1: the version is gone"])
        self.assertEqual(compat.check(crd(alpha), crd(both), False), [])
        self.assertEqual(compat.check(crd(both), {}, False), ["Thing: the kind is gone"])
        self.assertEqual(compat.check(crd(alpha), {}, False), [])


if __name__ == "__main__":
    unittest.main()
