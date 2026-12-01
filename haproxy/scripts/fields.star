# fields.star renders the manifest's condition properties from the catalog, for the checks in check.sh: the HTTP rules'
# as http.json, the TCP rules' as tcp.json, and the English of their i18n keys as en.json. It is no entry point of the
# add-on.

load("conditions.star", "CATALOG", "HTTP", "TCP", "condition_fields", "load_catalog", "parse_dump")

def render(ctx):
    # A catalog that no longer matches the dump has offered entries without their fetch: name them instead.
    errs = load_catalog(data("conditions.json"), parse_dump(data("fetches.txt"))[0])[1]
    if errs:
        fail("the catalog does not match HAProxy's dump:\n" + "\n".join(errs))
    files, texts = {}, {}
    for kind in [HTTP, TCP]:
        fields, t = condition_fields(CATALOG, kind)
        files[kind + ".json"] = json.indent(json.encode(fields)) + "\n"
        texts.update(t)
    files["en.json"] = json.indent(json.encode(texts)) + "\n"
    return {"files": files}
