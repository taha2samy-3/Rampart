#!/usr/bin/env python3
"""Add every registered /api/v1 route that internal/query/openapi.json does not document (G6, D182).

It reads the registrations (`HandleFunc("METHOD /api/v1/...", ...)`) and each route's handler: the comment above it,
the query parameters it reads, whether it decodes a JSON body, and the HTTP statuses it writes. Existing entries are
never changed: they are hand-written and carry real schemas. A generated entry says so in `x-generated`, so a person
who writes the real response schema can drop the marker.

    python3 hack/openapi-routes.py          # write the missing entries
    python3 hack/openapi-routes.py --check  # exit 1 if a route is missing (CI runs the Go test instead)
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "internal/query/openapi.json"
REG = re.compile(r'Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE) (/api/v1/[^"]*)",\s*(.*)\)\s*(?://.*)?$')
STATUS = {
    "OK": 200, "Created": 201, "Accepted": 202, "NoContent": 204, "BadRequest": 400, "Unauthorized": 401,
    "Forbidden": 403, "NotFound": 404, "MethodNotAllowed": 405, "Conflict": 409, "Gone": 410,
    "PreconditionFailed": 412, "RequestEntityTooLarge": 413, "UnsupportedMediaType": 415,
    "UnprocessableEntity": 422, "TooManyRequests": 429, "InternalServerError": 500, "BadGateway": 502,
    "ServiceUnavailable": 503, "GatewayTimeout": 504, "Found": 302, "SeeOther": 303, "NotModified": 304,
}
# Where the handler's comment does not say what the route does in one line.
OVERRIDES = {
    "GET /api/v1/applications/{id}/sbom/graph": "The dependency graph of the application's latest SBOM",
    "GET /api/v1/applications/{id}/sbom/path": "The dependency paths from the application to one package",
    "GET /api/v1/assets/{id}/sbom": "The latest SBOM of an asset, as CycloneDX or SPDX",
    "GET /api/v1/assets/{id}/sbom/graph": "The dependency graph of the asset's latest SBOM",
    "GET /api/v1/assets/{id}/sbom/path": "The dependency paths from the asset to one package",
    "GET /api/v1/applications/{id}/vex": "The current VEX decisions on the application's vulnerabilities",
    "GET /api/v1/assets/{id}/vex": "The current VEX decisions on the asset's vulnerabilities",
    "GET /api/v1/applications/{id}/freshness": "When the application's data was last synchronised and analysed, read only",
    "POST /api/v1/inventory/components/scan": "Not implemented: answers 501 and names the analyze routes to use instead",
    "GET /api/v1/me": "The signed-in caller: identity, tenant and role",
    "GET /api/v1/me/permissions": "What the caller may do in the current tenant",
    "GET /api/v1/me/tenants": "The tenants the caller belongs to",
    "GET /api/v1/ui-config": "Public UI configuration: the sign-in methods offered",
    "GET /api/v1/scoring": "The risk and SLA policies in force, and the environments and application types an application may declare",
    "GET /api/v1/stream": "Live updates as Server-Sent Events (the live_event table)",
    "GET /api/v1/settings": "The tenant's workflow settings",
    "PATCH /api/v1/settings": "Change the tenant's workflow settings (administrator)",
    "GET /api/v1/connectors": "The tenant's connectors and their state",
    "GET /api/v1/metrics/trend": "Open findings per day for the tenant",
    "POST /api/v1/feeds/sync": "Start a sync of the vulnerability feeds (administrator)",
    "GET /api/v1/feeds/test-connection": "Test that the server reaches the feed sources (platform administrator)",
    "POST /api/v1/feeds/test-connection": "Test that the server reaches the feed sources (platform administrator)",
    "POST /api/v1/feeds/{name}": "A feed plugin posts the vulnerability database it fetched",
    "POST /api/v1/attestation-tickets/{id}/retry": "Put a renewal ticket that gave up back in the outbox",
    "PATCH /api/v1/applications/{id}": "Change what the score knows about an application (409 when an Application resource manages it)",
    "GET /api/v1/applications/{id}/compliance": "What the application meets today: every framework that reads it, with its controls",
    "GET /api/v1/applications/{id}/components": "The packages of the latest SBOM of the application's assets, with their open vulnerabilities",
    "GET /api/v1/applications/{id}/sbom": "One SBOM merging the latest SBOM of every asset of the application, as CycloneDX or SPDX",
    "POST /api/v1/tickets/{id}/retry": "Put a failed ticket outbox entry back to reserved (administrator)",
    "GET /api/v1/trackers/events": "What happened to one tracker container",
    "POST /api/v1/trackers/test": "Probe a tracker's health and metadata without secrets (administrator)",
    "POST /api/v1/connectors/validate": "Validate a Connector resource given in YAML or JSON",
    "GET /api/v1/feeds": "The vulnerability feeds and their sync state",
}

QUERY_GET = re.compile(r'(?:Query\(\)|\bq|\bqs|\bquery|\bparams|\bvals|\bv)\.Get\("([A-Za-z_][\w.\-\[\]]*)"\)')
DECODES = re.compile(r'json\.NewDecoder\(\s*(?:http\.MaxBytesReader\([^)]*\)|r\.Body|io\.LimitReader\(r\.Body[^)]*\)|body)\s*\)|decodeJSON\(|readJSON\(|json\.Unmarshal\(')


def go_files():
    for p in sorted((ROOT / "internal").rglob("*.go")):
        if not p.name.endswith("_test.go"):
            yield p
    for p in sorted((ROOT / "cmd").rglob("*.go")):
        if not p.name.endswith("_test.go"):
            yield p


def norm(path):
    return re.sub(r"\{(\w+)\.\.\.\}", r"{\1}", path)


def main():
    check = "--check" in sys.argv
    sources = {p: p.read_text() for p in go_files()}
    funcs = {}
    for p, src in sources.items():
        for m in re.finditer(r"^(?:// .*\n)*func (?:\([^)]*\) )?(\w+)\(", src, re.M):
            start = m.start()
            nxt = re.search(r"^func ", src[m.end():], re.M)
            body = src[m.end(): m.end() + nxt.start()] if nxt else src[m.end():]
            comment = " ".join(l[3:] for l in src[start:m.start(1)].splitlines() if l.startswith("// "))
            funcs.setdefault(m.group(1), (comment, body, p))
    routes = {}
    for p, src in sources.items():
        for line in src.splitlines():
            m = REG.search(line)
            if m:
                handler = re.findall(r"\b(handle\w+|serve\w+|\w+Handler)\b", m.group(3)) or re.findall(r"\.(\w+)\)*\s*$", m.group(3))
                routes[(m.group(1), norm(m.group(2)))] = handler[-1] if handler else None

    spec = json.loads(SPEC.read_text())
    paths = spec["paths"]
    missing = [(m, p) for (m, p) in sorted(routes, key=lambda r: (r[1], r[0])) if m.lower() not in paths.get(p, {})]
    if check:
        for m, p in missing:
            print(f"not documented: {m} {p}")
        sys.exit(1 if missing else 0)

    for method, path in missing:
        name = routes[(method, path)]
        comment, body, src = funcs.get(name, ("", "", None))
        text = comment.strip()
        if name and text.startswith(name):
            text = text[len(name):].strip()
        # Drop the words that only repeat the route: "answers GET /api/v1/x: ", "Handles GET /api/v1/x.", "(D126): ".
        text = re.sub(r"^(?:is|serves|returns|answers,?|handles|and)?\s*(?:(?:GET|POST|PUT|PATCH|DELETE)\s+)?(?:/\S+?)?[.:]?\s+"
                      r"(?:\([^)]*\)\s*)?(?:\([^)]*\):\s*)?", "", text, flags=re.I).strip()
        text = re.sub(r"^\([^)]*\):?\s*", "", text)
        summary = OVERRIDES.get(f"{method} {path}") or text.split(". ")[0].strip().rstrip(".")
        summary = summary[:1].upper() + summary[1:]
        if not summary:
            words = re.sub(r"([A-Z])", r" \1", re.sub(r"^handle", "", name or "route")).strip().lower()
            summary = words[:1].upper() + words[1:]
        op = {
            "summary": summary[:200],
            "tags": [path.split("/")[3]],
            "x-generated": f"from {name} in {src.relative_to(ROOT) if src else '?'}; the response schema is not written yet",
        }
        params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                  for n in re.findall(r"\{(\w+)\}", path)]
        for q in sorted(set(QUERY_GET.findall(body))):
            if q not in {p["name"] for p in params}:
                params.append({"name": q, "in": "query", "required": False, "schema": {"type": "string"}})
        if params:
            op["parameters"] = params
        if method in ("POST", "PUT", "PATCH") and DECODES.search(body):
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}}
        codes = sorted({STATUS[s] for s in re.findall(r"http\.Status(\w+)", body) if s in STATUS})
        ok = [c for c in codes if c < 400] or [200]
        responses = {}
        for c in ok:
            if c == 204 or 300 <= c < 400:
                responses[str(c)] = {"description": "No body" if c == 204 else "Redirect"}
            elif path.endswith("/stream") or path.endswith("/events") and method == "GET" and "text/event-stream" in body:
                responses[str(c)] = {"description": "Server-Sent Events", "content": {"text/event-stream": {"schema": {"type": "string"}}}}
            else:
                responses[str(c)] = {"description": "Success", "content": {"application/json": {"schema": {"type": "object"}}}}
        for c in codes:
            if c >= 400:
                responses[str(c)] = {"description": "Problem (RFC 9457)", "content": {"application/problem+json": {"schema": {"type": "object"}}}}
        op["responses"] = responses
        paths.setdefault(path, {})[method.lower()] = op

    SPEC.write_text(json.dumps(spec, indent=2, ensure_ascii=False) + "\n")
    print(f"added {len(missing)} operations")


if __name__ == "__main__":
    main()
