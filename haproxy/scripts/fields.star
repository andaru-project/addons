# fields.star renders the manifest's condition properties from the catalog, for the checks in check.sh: the HTTP rules'
# as http.json and the TCP rules' as tcp.json. It is no entry point of the add-on.

load("conditions.star", "CATALOG", "HTTP", "TCP", "condition_fields", "load_catalog", "parse_dump")

def render(ctx):
    # A catalog that no longer matches the dump has offered entries without their fetch: name them instead.
    dump, err = parse_dump(data("fetches.txt"))
    errs = [err] if err else load_catalog(data("conditions.json"), dump)[1]
    if errs:
        fail("the catalog does not match HAProxy's dump:\n" + "\n".join(errs))
    return {"files": {kind + ".json": json.indent(json.encode(condition_fields(CATALOG, kind))) + "\n" for kind in [HTTP, TCP]}}
