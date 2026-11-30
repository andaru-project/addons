# fields.star renders the manifest's condition properties from the catalog, for the checks in check.sh: the HTTP rules'
# as http.json and the TCP rules' as tcp.json. It is no entry point of the add-on.

load("conditions.star", "CATALOG", "HTTP", "TCP", "condition_fields")

def render(ctx):
    return {"files": {kind + ".json": json.indent(json.encode(condition_fields(CATALOG, kind))) + "\n" for kind in [HTTP, TCP]}}
