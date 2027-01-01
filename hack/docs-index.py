#!/usr/bin/env python3
"""Keeps the reference documents complete.

docs/11 gets a table of every route of /api/v1, written from internal/query/openapi.json (which a test holds against the
server). docs/12 has to name every migration, and docs/04 every kind of resource: those two are written by hand, and what is
missing in them is listed.

  hack/docs-index.py           write the table, and say what is missing
  hack/docs-index.py --check   change nothing; exit 1 when something is missing or the table is old
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
API, SCHEMA, CRDS = (ROOT / "docs" / n for n in ("11-api-design.md", "12-database-schema.md", "04-crds.md"))
BEGIN, END = "<!-- routes: written by hack/docs-index.py -->", "<!-- /routes -->"


def routes():
    spec = json.loads((ROOT / "internal/query/openapi.json").read_text())
    rows = ["| Route | What it does |", "|---|---|"]
    for path, item in sorted(spec["paths"].items()):
        for method, op in sorted(item.items()):
            text = " ".join(op.get("summary", "").split()).rstrip(".").replace("|", "\\|")
            if len(text) < 12:
                sys.exit(f"{method.upper()} {path} has no summary in openapi.json that says what it does")
            rows.append(f"| `{method.upper()} {path.removeprefix('/api/v1')}` | {text} |")
    return "\n".join(rows)


def missing():
    # A migration is named by its number: "(68)", "(25, 41)" or "(46); ... (47)". The older ones are described without one.
    text = SCHEMA.read_text()
    named = {int(n) for group in re.findall(r"\((\d{1,3}(?:, \d{1,3})*)\)", text) for n in group.split(", ")}
    for f in sorted((ROOT / "internal/store/migrations").glob("*.sql")):
        number = int(f.name[:5])
        if number >= 20 and number not in named:
            yield f"{SCHEMA.name} does not name migration {number} ({f.name})"
    text = CRDS.read_text()
    kinds = {k for f in (ROOT / "deploy/crds").glob("*.yaml") for k in re.findall(r"^    kind: (\w+)$", f.read_text(), re.M)}
    if len(kinds) < 40:
        sys.exit(f"only {len(kinds)} kinds found in deploy/crds: this script reads them wrongly")
    for kind in sorted(kinds):
        if not re.search(rf"\b{kind}\b", text):
            yield f"{CRDS.name} does not name the kind {kind}"


def main():
    check = sys.argv[1:] == ["--check"]
    old = API.read_text()
    head, _, rest = old.partition(BEGIN)
    _, _, tail = rest.partition(END)
    if not tail:
        sys.exit(f"{API} has no place for the table: {BEGIN} ... {END}")
    new = f"{head}{BEGIN}\n{routes()}\n{END}{tail}"
    problems = list(missing())
    if new != old:
        if check:
            problems.append(f"the routes in {API.name} are old: run hack/docs-index.py")
        else:
            API.write_text(new)
    for p in problems:
        print(p, file=sys.stderr)
    sys.exit(1 if problems else 0)


main()
