# The catalog of the sample fetches a rule condition may use (data/conditions.json), checked against HAProxy's own
# keyword dump (data/fetches.txt, `haproxy -dKsmp -q -c -f /dev/null` from the add-on's image), and the criterion of
# an HAProxy acl line written from a condition.

load("values.star", "DIGITS", "HEX", "LOWER", "UPPER", "is_name", "network", "only", "q", "quote")

# Columns of the dump's context flags.
COL_TCP_CONTENT = 2  # frontend tcp-request content rule
COL_HTTP_REQUEST = 3  # frontend http-request header rule
DUMP_COLUMNS = 22

HTTP = "http"
TCP = "tcp"
CUSTOM_FETCH = "custom"

# Categories group the offered fetches in the UI, in this order.
CATEGORIES = [
    ("connection", "Connection"),
    ("http", "HTTP request"),
    ("tls", "TLS terminated here"),
    ("tls-hello", "TLS passed through"),
    ("state", "Backends"),
    ("variables", "Variables"),
    ("time", "Time"),
    ("other", "Other"),
]

EXCLUSIONS = ["alias", "internal", "statistics", "context", "setup", "type"]

TOKEN = LOWER + UPPER + DIGITS + "!%&*+.^_|~-"

# MEANINGS are what an argument holds: its title, its pattern (for the manifest) and the check of a value.
MEANINGS = {
    "header": {"title": "Header name", "pattern": "^[A-Za-z0-9!%&*+.^_|~-]{1,64}$"},
    "occurrence": {"title": "Occurrence", "pattern": "^-?[0-9]{1,3}$", "integer": True, "minimum": -10, "maximum": 999},
    "cookie": {"title": "Cookie name", "pattern": "^[A-Za-z0-9!%&*+.^_|~-]{1,64}$"},
    "param": {"title": "URL parameter", "pattern": "^[A-Za-z0-9._~*-]{1,64}$"},
    "delimiter": {"title": "Parameter delimiter", "options": ["&", ";"]},
    "variable": {"title": "Variable name", "pattern": "^(proc|sess|txn|req|res)\\.[A-Za-z0-9_.]{1,64}$"},
    "unit": {"title": "Unit", "options": ["ms", "us"]},
    "backend": {"title": "Backend", "pattern": "^[a-z][a-z0-9-]{0,31}$", "backend": True},
    "tlv": {"title": "TLV", "pattern": "^([0-9]{1,3}|0x[0-9A-Fa-f]{1,2}|[A-Z_]{1,32})$"},
}

def valid_arg(meaning, v):
    """valid_arg checks a value against its meaning's pattern, spelled out."""
    if meaning == "header" or meaning == "cookie":
        return only(v, TOKEN)
    if meaning == "occurrence":
        # HAProxy keeps the last 10 occurrences of a header (MAX_HDR_HISTORY): -11 is refused.
        return only(v.removeprefix("-"), DIGITS, 1, 3) and int(v) >= -10
    if meaning == "param":
        return only(v, LOWER + UPPER + DIGITS + "._~*-")
    if meaning == "variable":
        scope, _, name = v.partition(".")
        return scope in ["proc", "sess", "txn", "req", "res"] and only(name, LOWER + UPPER + DIGITS + "_.")
    if meaning == "backend":
        return is_name(v)
    if meaning == "tlv":
        if v.startswith("0x"):
            return only(v[2:], HEX, 1, 2)
        return only(v, DIGITS, 1, 3) or only(v, UPPER + "_", 1, 32)
    return v in MEANINGS[meaning]["options"]

# Match methods per value kind; the first is the default.
STRING_MATCHES = ["str", "beg", "end", "sub", "dir", "dom", "reg", "len"]
INTEGER_MATCHES = ["eq", "ge", "gt", "le", "lt"]
METHODS = ["GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"]

# INTEGER_VALUE is an integer, or with eq a range such as 1000:2000, as a condition's value. Values are whole numbers:
# HAProxy reads a leading - as the start of a range, so -5 would mean up to 5.
INTEGER_VALUE = "^[0-9]{1,18}(:[0-9]{1,18})?$"

def value_kind(out):
    """value_kind is the kind of values a fetch's output is matched against, or "" when no condition value can match
    it. A variable's stored type is unknown, so it is matched as text."""
    if out in ["addr", "ipv4", "ipv6"]:
        return "addr"
    if out == "sint":
        return "int"
    if out in ["str", "any"]:
        return "str"
    if out in ["bool", "meth"]:
        return out
    return ""

def parse_dump(text):
    """parse_dump reads `haproxy -dKsmp` output: (fetches by name, error)."""
    out = {}
    for line in text.split("\n"):
        if not line.startswith("["):
            continue
        n = 2 * DUMP_COLUMNS
        flags = line[2:2 + n]
        rest = line[n + 4:]
        sig, sep, result = rest.rpartition(": ")
        ok = line.startswith("[ ") and line[n + 2:n + 4] == "] " and sep != "" and result != "" and " " not in result
        if ok:
            for i in range(DUMP_COLUMNS):
                ok = ok and flags[2 * i] in "Y." and flags[2 * i + 1] == " "
        name, paren, args = sig.partition("(")
        if not ok or name == "" or " " in name or ":" in name or (paren != "" and not args.endswith(")")):
            return None, "unreadable dump line %s" % q(line)
        f = {"name": name, "contexts": flags.replace(" ", ""), "args": [], "required": 0, "out": result}
        if paren != "":
            req, _, opt = args.removesuffix(")").partition("[")
            f["args"] = [a for a in req.split(",") if a != ""]
            f["required"] = len(f["args"])
            f["args"] += [a for a in opt.rstrip("]").split(",") if a != ""]
        out[name] = f
    return out, None

def in_rule_context(f):
    return f["contexts"][COL_TCP_CONTENT] == "Y" or f["contexts"][COL_HTTP_REQUEST] == "Y"

def kinds(e):
    """kinds are the rule kinds an offered fetch fits: the dump's contexts, less HTTP fetches in TCP rules (HAProxy
    allows them there only for HTTP frontends) and the TLS ClientHello fetches in HTTP rules (they read raw TLS)."""
    out = []
    if e["fetch"]["contexts"][COL_HTTP_REQUEST] == "Y" and e.get("tls") != "clienthello":
        out.append(HTTP)
    if e["fetch"]["contexts"][COL_TCP_CONTENT] == "Y" and e.get("category") != "http":
        out.append(TCP)
    return out

def entry_kind(e):
    return value_kind(e["fetch"]["out"])

def load_catalog(raw, dump):
    """load_catalog joins the catalog's entries to the dump and checks one against the other: (catalog, errors). A
    catalog has its entries in order and each offered one by name; each entry the dump has carries its fetch."""
    entries = json.decode(raw)["fetches"]
    by_name, offered, errs = {}, {}, []
    known = ["name", "title", "description", "category", "args", "match", "tls", "deprecated", "excluded", "note", "of"]
    for e in entries:
        if e["name"] in by_name:
            errs.append("%s: listed twice" % e["name"])
        by_name[e["name"]] = e
        for k in e:
            if k not in known:
                errs.append("%s: unknown field %s" % (e["name"], q(k)))
        f = dump.get(e["name"])
        if f == None:
            errs.append("%s: HAProxy has no such fetch" % e["name"])
            continue
        if not in_rule_context(f):
            errs.append("%s: HAProxy no longer allows it in a frontend rule" % e["name"])
        e["fetch"] = f
        if "excluded" not in e:
            offered[e["name"]] = e
    for name in dump:
        if in_rule_context(dump[name]) and name not in by_name:
            errs.append("%s: missing from the catalog; offer or exclude it" % name)
    cat = {"entries": entries, "offered": offered}
    for e in entries:
        if "fetch" in e:
            errs.extend(check_entry(cat, e))
    return cat, sorted(errs)

def check_entry(cat, e):
    errs = []
    name = e["name"]
    if "excluded" in e:
        if e["excluded"] not in EXCLUSIONS:
            errs.append("%s: unknown exclusion %s" % (name, q(e["excluded"])))
        if not e.get("note"):
            errs.append("%s: an excluded fetch needs a note" % name)
        for k in ["title", "description", "category", "args", "match", "tls", "deprecated"]:
            if k in e:
                errs.append("%s: an excluded fetch has no offer fields" % name)
                break
        if e.get("of") and e["of"] not in cat["offered"]:
            errs.append("%s: alias of %s, which is not offered" % (name, q(e["of"])))
        return errs
    if not e.get("title") or not e.get("description"):
        errs.append("%s: an offered fetch needs a title and a description" % name)
    if e.get("category") not in [c[0] for c in CATEGORIES]:
        errs.append("%s: unknown category %s" % (name, q(e.get("category"))))
    f = e["fetch"]
    kind = value_kind(f["out"])
    if kind == "":
        errs.append("%s: output type %s cannot be matched" % (name, f["out"]))
    args = e.get("args", [])
    if len(args) < f["required"] or len(args) > len(f["args"]):
        errs.append("%s: %d argument meanings for %d to %d arguments" % (name, len(args), f["required"], len(f["args"])))
    for a in args:
        if a not in MEANINGS:
            errs.append("%s: unknown argument meaning %s" % (name, q(a)))
    match = e.get("match", "")
    if kind == "str":
        if match not in STRING_MATCHES:
            errs.append("%s: match %s is not a string method" % (name, q(match)))
    elif kind == "int":
        if match not in INTEGER_MATCHES:
            errs.append("%s: match %s is not an integer method" % (name, q(match)))
    elif match != "":
        errs.append("%s: no match method applies to %s" % (name, f["out"]))
    if e.get("tls", "terminated") not in ["terminated", "clienthello"]:
        errs.append("%s: unknown tls %s" % (name, q(e["tls"])))
    d = e.get("deprecated")
    if d != None and d.get("replacement") not in cat["offered"]:
        errs.append("%s: replacement %s is not offered" % (name, q(d.get("replacement"))))
    if len(kinds(e)) == 0:
        errs.append("%s: fits neither HTTP nor TCP rules" % name)
    return errs

def choice(v):
    """choice is an enum setting with one option. Andaru stores an enum's selection as an array of option strings, so
    a choice arrives as an array of at most one; an empty one is no choice."""
    return v[0] if v else ""

def condition_arg(c, meaning):
    v = c.get(meaning)
    if meaning == "occurrence":
        return "" if v == None else str(v)
    if meaning in ["delimiter", "unit"]:
        return choice(v)
    return v or ""

def criterion(cat, c, where):
    """criterion is the acl line's criterion for condition c: the fetch, its flags and its values, each value quoted or
    written to a list file. where holds the rule kind, the frontend type, the backends' modes by name, and list, which
    returns the path of the list file holding some lines. It returns (criterion, error) and refuses what it cannot
    write safely."""
    fetch = choice(c.get("fetch"))
    if fetch == CUSTOM_FETCH:
        custom = c.get("custom", "")
        if custom == "" or "\r" in custom or "\n" in custom or "\0" in custom:
            return None, "custom: one line of text is required"
        return custom, None
    e = cat["offered"].get(fetch)
    if e == None:
        return None, "fetch: %s is not offered" % q(fetch)
    if where["kind"] not in kinds(e):
        return None, "fetch: %s does not work in %s rules" % (fetch, where["kind"].upper())
    ftype = where["frontend_type"]
    if e.get("tls") == "terminated" and ftype not in ["https", "tcp-tls"]:
        return None, "fetch: %s needs TLS terminated here, and a %s frontend does not terminate it" % (fetch, ftype)
    if e.get("tls") == "clienthello" and ftype != "tcp":
        return None, "fetch: %s reads TLS passed through, which only a tcp frontend does" % fetch

    args = []
    missing = -1
    for i, meaning in enumerate(e.get("args", [])):
        v = condition_arg(c, meaning)
        if v == "":
            if i < e["fetch"]["required"]:
                return None, "%s: required by %s" % (meaning, fetch)
            if missing < 0:
                missing = i
            continue
        if missing >= 0:
            return None, "%s: needs %s too" % (meaning, e["args"][missing])
        m = MEANINGS[meaning]
        if not valid_arg(meaning, v):
            return None, "%s: %s is not a valid %s" % (meaning, q(v), m["title"].lower())
        if m.get("backend") and where["backends"].get(v) != where["kind"]:
            return None, "%s: no %s backend %s" % (meaning, where["kind"], q(v))
        args.append(v)
    expr = fetch
    if args:
        expr += "(" + ",".join(args) + ")"

    strings, integers = c.get("strings", []), c.get("integers", [])
    networks, methods = c.get("networks", []), c.get("methods", [])
    kind = entry_kind(e)
    if kind == "bool":
        if len(strings) + len(integers) + len(networks) + len(methods) > 0:
            return None, "fetch: %s takes no values" % fetch
        return expr, None
    if kind == "addr":
        if not networks:
            return None, "networks: at least one is required"
        lines = []
        for i, s in enumerate(networks):
            n = network(s)
            if n == None:
                return None, "networks/%d: %s is not an address or network" % (i, q(s))
            lines.append(n)
        return expr + " -n -f " + where["list"](lines), None
    if kind == "int":
        match = choice(c.get("integerMatch")) or e["match"]
        if match not in INTEGER_MATCHES:
            return None, "integerMatch: %s is not one of %s" % (q(match), ", ".join(INTEGER_MATCHES))
        err = check_integers(integers, match == "eq")
        if err != None:
            return None, err

        # -m int: an ACL keyword of the same name may parse its values otherwise (req.ssl_ver reads 3.1).
        if match != "eq":
            return expr + " -m int " + match + " " + integers[0], None
        return expr + " -m int -- " + " ".join(integers), None
    if kind == "meth":
        if not methods:
            return None, "methods: at least one is required"
        for m in methods:
            if m not in METHODS:
                return None, "methods: %s is not one of %s" % (q(m), ", ".join(METHODS))
        return expr + " -- " + " ".join(methods), None

    # A string.
    match = choice(c.get("stringMatch")) or e["match"]
    if match not in STRING_MATCHES:
        return None, "stringMatch: %s is not one of %s" % (q(match), ", ".join(STRING_MATCHES))
    if not strings:
        return None, "strings: at least one is required"
    flags = " -m " + match
    if c.get("ignoreCase"):
        flags = " -i" + flags
    values = []
    for i, s in enumerate(strings):
        if match == "len":
            if not only(s, DIGITS, 1, 18) or int(s) > 65535:
                return None, "strings/%d: a length must be a whole number" % i
            values.append(s)
            continue
        word, err = quote(s)
        if err != None:
            return None, "strings/%d: %s" % (i, err)
        values.append(word)
    return expr + flags + " -- " + " ".join(values), None

def check_integers(values, ranges):
    if ranges and not values:
        return "integers: at least one is required"
    if not ranges and len(values) != 1:
        return "integers: exactly one is required with ge, gt, le or lt"
    for i, s in enumerate(values):
        parts = s.split(":") if ranges else [s]
        if len(parts) > 2 or not all([only(p, DIGITS, 1, 18) for p in parts]):
            if ranges:
                return "integers/%d: %s is not a whole number or a range such as 1000:2000" % (i, q(s))
            return "integers/%d: %s is not a whole number" % (i, q(s))
        if len(parts) == 2 and int(parts[0]) > int(parts[1]):
            return "integers/%d: %s starts above its end" % (i, q(s))
    return None

def category_title(name):
    return dict(CATEGORIES).get(name, name)

def enum_options(values):
    return [{"value": v, "title": v} for v in values]

def condition_fields(cat, kind):
    """condition_fields are the manifest's properties of a condition of an HTTP or TCP rule: a name, the fetch enum,
    one field per argument meaning, and the match and value fields, each shown only for the fetches that take it. An
    enum with one choice has maxItems 1, since Andaru stores every enum's selection as an array."""
    offered = [e for e in cat["entries"] if "excluded" not in e and kind in kinds(e)]

    # Current options first, by category, then the deprecated ones.
    rank = {c[0]: i for i, c in enumerate(CATEGORIES)}
    offered = sorted(offered, key = lambda e: rank[e["category"]] + (len(CATEGORIES) if "deprecated" in e else 0))

    options = []
    takes = {}  # field name: fetches showing it
    for e in offered:
        o = {"value": e["name"], "title": e["title"], "description": e["description"], "group": category_title(e["category"])}
        if e.get("tls") == "terminated":
            o["description"] = e["description"] + " Only on https and tcp-tls frontends, which terminate TLS."
        elif e.get("tls") == "clienthello":
            o["description"] = e["description"] + " Only on tcp frontends, which pass TLS through."
        if "deprecated" in e:
            o["deprecated"] = {"note": e["deprecated"]["note"], "replacement": e["deprecated"]["replacement"]}
        options.append(o)
        values = {"str": "stringMatch", "int": "integerMatch", "addr": "networks", "meth": "methods"}.get(entry_kind(e))
        for a in e.get("args", []) + ([values] if values else []):
            takes.setdefault(a, []).append(e["name"])
    options.append({"value": CUSTOM_FETCH, "title": "Custom criterion", "group": "Custom",
                    "description": "An ACL criterion written as given, such as req.hdr(host) -m end .example.com."})

    def when(name):
        return {"property": "fetch", "in": takes[name]}

    fields = [
        {"name": "name", "type": "string", "title": "Name", "required": True, "pattern": "^[a-z][a-z0-9-]{0,31}$"},
        {"name": "fetch", "type": "enum", "title": "Condition", "required": True, "minItems": 1, "maxItems": 1, "options": options},
        {"name": "negate", "type": "boolean", "title": "Negate", "default": False},
    ]
    for a in MEANINGS:
        if a not in takes:
            continue
        m = MEANINGS[a]
        f = {"name": a, "title": m["title"], "visibleWhen": when(a)}
        if m.get("backend"):
            f.update(type = "reference", list = "/backends", where = {"property": "mode", "in": [kind]})
        elif m.get("integer"):
            f.update(type = "integer", minimum = m["minimum"], maximum = m["maximum"])
        elif "options" in m:
            f.update(type = "enum", options = enum_options(m["options"]), maxItems = 1)
        else:
            f.update(type = "string", pattern = m["pattern"])
        fields.append(f)
    if "stringMatch" in takes:
        fields.append({"name": "stringMatch", "type": "enum", "title": "Match", "maxItems": 1, "options": enum_options(STRING_MATCHES), "visibleWhen": when("stringMatch")})
        fields.append({"name": "ignoreCase", "type": "boolean", "title": "Ignore case", "default": False, "visibleWhen": when("stringMatch")})
        fields.append({"name": "strings", "type": "string-list", "title": "Values", "visibleWhen": when("stringMatch")})
    if "integerMatch" in takes:
        fields.append({"name": "integerMatch", "type": "enum", "title": "Comparison", "maxItems": 1, "options": enum_options(INTEGER_MATCHES), "visibleWhen": when("integerMatch")})
        fields.append({"name": "integers", "type": "string-list", "title": "Values", "pattern": INTEGER_VALUE, "visibleWhen": when("integerMatch")})
    if "networks" in takes:
        fields.append({"name": "networks", "type": "string-list", "title": "Networks", "visibleWhen": when("networks")})
    if "methods" in takes:
        fields.append({"name": "methods", "type": "enum", "title": "Methods", "options": enum_options(METHODS), "visibleWhen": when("methods")})
    fields.append({"name": "custom", "type": "string", "title": "Criterion", "advanced": True,
                   "visibleWhen": {"property": "fetch", "in": [CUSTOM_FETCH]}})
    return fields

def _catalog():
    dump, err = parse_dump(data("fetches.txt"))
    if err != None:
        fail(err)
    return load_catalog(data("conditions.json"), dump)[0]

# CATALOG is the shipped catalog. The tests check it against the dump; render only reads it.
CATALOG = _catalog()
