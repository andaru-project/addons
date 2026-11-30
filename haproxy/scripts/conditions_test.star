load("conditions.star", "CATALOG", "CUSTOM_FETCH", "HTTP", "TCP", "category_title", "condition_fields", "criterion", "kinds", "load_catalog", "parse_dump")

def dump():
    d, err = parse_dump(data("fetches.txt"))
    if err != None:
        fail(err)
    return d

def test_catalog_matches_dump():
    cat, errs = load_catalog(data("conditions.json"), dump())
    if errs:
        fail("the catalog does not match HAProxy's dump:\n" + "\n".join(errs))
    offered = [e for e in cat["entries"] if "excluded" not in e]
    if len(offered) != 87 or len(cat["entries"]) - len(offered) != 366:
        fail("%d offered and %d excluded, want 87 and 366" % (len(offered), len(cat["entries"]) - len(offered)))

def test_drift_is_caught():
    d = dump()
    new = dict(d["src"])
    new["name"] = "src_new"
    d["src_new"] = new
    d.pop("dst")
    _, errs = load_catalog(data("conditions.json"), d)
    for want in ["src_new: missing from the catalog", "dst: HAProxy has no such fetch"]:
        if not [e for e in errs if e.startswith(want)]:
            fail("errors %r, want %r" % (errs, want))

def test_parse_dump():
    d, err = parse_dump("[ . . Y Y Y Y Y Y Y Y Y . . . . . . . . . . . ] url_param([string,string,string]): str\n" +
                        "[ Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y . Y ] payload_lv(integer,integer[,string]): bin\n" +
                        "[ Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y ] act_conn: sint\n")
    if err != None:
        fail(err)
    f = d["url_param"]
    if f["required"] != 0 or len(f["args"]) != 3 or f["out"] != "str" or f["contexts"] != "..YYYYYYYYY...........":
        fail("url_param = %r" % f)
    f = d["payload_lv"]
    if f["required"] != 2 or len(f["args"]) != 3:
        fail("payload_lv = %r" % f)
    f = d["act_conn"]
    if len(f["args"]) != 0 or f["contexts"][0] != "Y":
        fail("act_conn = %r" % f)
    if parse_dump("[ Y ] broken: str")[1] == None:
        fail("a malformed line was accepted")

def where(kind, ftype, lists = None):
    def list_file(lines):
        if lists != None:
            lists.append(lines)
        return "/run/andaru/settings/list-1.lst"

    return {"kind": kind, "frontend_type": ftype, "backends": {"web": "http", "ssh": "tcp"}, "list": list_file}

def test_criterion():
    lists = []
    http = where(HTTP, "https", lists)
    tcp = where(TCP, "tcp", lists)
    for name, cond, w, want in [
        ("default match", {"fetch": ["path"], "strings": ["/api/"]}, http, "path -m beg -- '/api/'"),
        ("header with occurrence", {"fetch": ["req.hdr"], "header": "host", "occurrence": -1, "stringMatch": ["end"], "ignoreCase": True,
                                    "strings": [".example.com"]}, http, "req.hdr(host,-1) -i -m end -- '.example.com'"),
        ("addresses go to a list", {"fetch": ["src"], "networks": ["10.0.0.1/8", "2001:db8::1"]}, http, "src -n -f /run/andaru/settings/list-1.lst"),
        ("header address", {"fetch": ["req.hdr_ip"], "header": "X-Forwarded-For", "networks": ["192.0.2.0/24"]}, http,
         "req.hdr_ip(X-Forwarded-For) -n -f /run/andaru/settings/list-1.lst"),
        ("integers and ranges", {"fetch": ["dst_port"], "integers": ["80", "8000:8080"]}, http, "dst_port -m int -- 80 8000:8080"),
        ("comparison", {"fetch": ["nbsrv"], "backend": "web", "integers": ["1"]}, http, "nbsrv(web) -m int lt 1"),
        # HAProxy's req.ssl_ver ACL keyword parses dotted versions unless the integer match is named.
        ("record version", {"fetch": ["req.ssl_ver"], "integers": ["196609"]}, tcp, "req.ssl_ver -m int -- 196609"),
        ("deprecated record version", {"fetch": ["req_ssl_ver"], "integerMatch": ["ge"], "integers": ["196611"]}, tcp, "req_ssl_ver -m int ge 196611"),
        ("boolean", {"fetch": ["ssl_fc"]}, http, "ssl_fc"),
        ("methods", {"fetch": ["method"], "methods": ["GET", "HEAD"]}, http, "method -- GET HEAD"),
        ("length", {"fetch": ["path"], "stringMatch": ["len"], "strings": ["1"]}, http, "path -m len -- 1"),
        ("length with leading zeros", {"fetch": ["path"], "stringMatch": ["len"], "strings": ["000005"]}, http, "path -m len -- 000005"),
        ("oldest header occurrence", {"fetch": ["req.hdr"], "header": "x", "occurrence": -10, "strings": ["a"]}, http, "req.hdr(x,-10) -m str -- 'a'"),
        ("url parameter", {"fetch": ["url_param"], "param": "id", "delimiter": [";"], "strings": ["7"]}, http, "url_param(id,;) -m str -- '7'"),
        ("sni passthrough", {"fetch": ["req.ssl_sni"], "strings": ["a.example", "b.example"]}, tcp, "req.ssl_sni -m str -- 'a.example' 'b.example'"),
        ("deprecated still works", {"fetch": ["req_ssl_sni"], "strings": ["a.example"]}, tcp, "req_ssl_sni -m str -- 'a.example'"),
        ("custom verbatim", {"fetch": [CUSTOM_FETCH], "custom": "req.hdr(x) -m reg ^a\"b'$"}, http, "req.hdr(x) -m reg ^a\"b'$"),
        # Hostile values stay one quoted word: no flag, comment, environment variable or line break escapes.
        ("leading dash is a value", {"fetch": ["path"], "strings": ["-f", "/etc/passwd"]}, http, "path -m beg -- '-f' '/etc/passwd'"),
        ("single quote", {"fetch": ["path"], "strings": ["/it's \"$HOME\" \\x"]}, http, "path -m beg -- \"/it's \\\"\\$HOME\\\" \\\\x\""),
        ("hash and spaces", {"fetch": ["path"], "strings": ["/a # b"]}, http, "path -m beg -- '/a # b'"),
    ]:
        got, err = criterion(CATALOG, cond, w)
        if err != None or got != want:
            fail("%s: got %r, %r; want %r" % (name, got, err, want))
    if len(lists) != 2 or lists[0] != ["10.0.0.0/8", "2001:db8::1"]:
        fail("lists = %r" % lists)

def test_criterion_refuses():
    for name, cond, w, want in [
        ("unknown fetch", {"fetch": ["nope"]}, where(HTTP, "http"), "not offered"),
        ("excluded fetch", {"fetch": ["env"]}, where(HTTP, "http"), "not offered"),
        ("HTTP fetch in TCP rule", {"fetch": ["path"], "strings": ["/"]}, where(TCP, "tcp"), "does not work in TCP rules"),
        ("TLS terminated on plain http", {"fetch": ["ssl_fc_sni"], "strings": ["a"]}, where(HTTP, "http"), "needs TLS terminated"),
        ("TLS terminated on passthrough", {"fetch": ["ssl_fc"]}, where(TCP, "tcp"), "needs TLS terminated"),
        ("ClientHello on tcp-tls", {"fetch": ["req.ssl_sni"], "strings": ["a"]}, where(TCP, "tcp-tls"), "passed through"),
        ("header breaks the argument list", {"fetch": ["req.hdr"], "header": "a),b", "strings": ["x"]}, where(HTTP, "http"), "not a valid header name"),
        ("header starts a comment", {"fetch": ["req.hdr"], "header": "a#b", "strings": ["x"]}, where(HTTP, "http"), "not a valid header name"),
        ("later argument without earlier", {"fetch": ["req.hdr"], "occurrence": 1, "strings": ["x"]}, where(HTTP, "http"), "needs header"),
        ("required argument", {"fetch": ["fc_pp_tlv"], "strings": ["x"]}, where(HTTP, "https"), "required"),
        ("unknown backend", {"fetch": ["nbsrv"], "backend": "db", "integers": ["1"]}, where(HTTP, "http"), "no http backend \"db\""),
        ("newline in value", {"fetch": ["path"], "strings": ["/a\nfrontend x"]}, where(HTTP, "http"), "control character"),
        ("no values", {"fetch": ["path"]}, where(HTTP, "http"), "at least one"),
        # HAProxy reads a leading - as a range: -5 would be :5.
        ("negative value", {"fetch": ["req.hdr_val"], "header": "x", "integers": ["-5"]}, where(HTTP, "http"), "not a whole number"),
        ("negative threshold", {"fetch": ["req.hdr_val"], "header": "x", "integerMatch": ["ge"], "integers": ["-5"]}, where(HTTP, "http"), "not a whole number"),
        ("negative range", {"fetch": ["req.hdr_val"], "header": "x", "integers": ["-5:5"]}, where(HTTP, "http"), "not a whole number"),
        ("backend of the other kind", {"fetch": ["nbsrv"], "backend": "ssh", "integers": ["1"]}, where(HTTP, "http"), "no http backend \"ssh\""),
        ("empty value", {"fetch": ["path"], "strings": ["", "/admin"]}, where(HTTP, "http"), "empty value"),
        ("bad network", {"fetch": ["src"], "networks": ["example.com"]}, where(HTTP, "http"), "not an address"),
        ("zoned address", {"fetch": ["src"], "networks": ["fe80::1%eth0"]}, where(HTTP, "http"), "not an address"),
        ("bad integer", {"fetch": ["dst_port"], "integers": ["80 || 1"]}, where(HTTP, "http"), "not a whole number"),
        ("range with comparison", {"fetch": ["dst_port"], "integerMatch": ["ge"], "integers": ["1:2"]}, where(HTTP, "http"), "not a whole number"),
        ("two values with comparison", {"fetch": ["dst_port"], "integerMatch": ["ge"], "integers": ["1", "2"]}, where(HTTP, "http"), "exactly one"),
        ("bad match", {"fetch": ["path"], "stringMatch": ["found"], "strings": ["/"]}, where(HTTP, "http"), "not one of"),
        ("bad length", {"fetch": ["path"], "stringMatch": ["len"], "strings": ["a"]}, where(HTTP, "http"), "whole number"),
        ("occurrence beyond the header history", {"fetch": ["req.hdr"], "header": "x", "occurrence": -11, "strings": ["a"]}, where(HTTP, "http"), "not a valid occurrence"),
        ("length too long", {"fetch": ["path"], "stringMatch": ["len"], "strings": ["70000"]}, where(HTTP, "http"), "whole number"),
        ("reversed range", {"fetch": ["dst_port"], "integers": ["8080:80"]}, where(HTTP, "http"), "starts above its end"),
        ("bad method", {"fetch": ["method"], "methods": ["GET POST"]}, where(HTTP, "http"), "not one of"),
        ("values on a boolean", {"fetch": ["ssl_fc"], "strings": ["1"]}, where(HTTP, "https"), "takes no values"),
        ("custom with a newline", {"fetch": [CUSTOM_FETCH], "custom": "src 1.2.3.4\nbackend x"}, where(HTTP, "http"), "one line"),
    ]:
        got, err = criterion(CATALOG, cond, w)
        if err == None or want not in err:
            fail("%s: got %r, %r; want an error with %r" % (name, got, err, want))

def test_condition_fields():
    for kind in [HTTP, TCP]:
        by_name = {f["name"]: f for f in condition_fields(CATALOG, kind)}
        offered = {o["value"]: o for o in by_name["fetch"]["options"]}
        for e in CATALOG["entries"]:
            fits = "excluded" not in e and kind in kinds(e)
            o = offered.get(e["name"])
            if fits != (o != None):
                fail("%s %s: offered %r, want %r" % (kind, e["name"], o != None, fits))
            if o == None:
                continue
            if o["group"] != category_title(e["category"]) or o["title"] != e["title"]:
                fail("%s %s: option %r" % (kind, e["name"], o))
            if ("deprecated" in e) != ("deprecated" in o):
                fail("%s %s: deprecated %r" % (kind, e["name"], o.get("deprecated")))
            for a in e.get("args", []):
                if e["name"] not in by_name[a]["visibleWhen"]["in"]:
                    fail("%s %s: field %s is not shown for it" % (kind, e["name"], a))
        if by_name["fetch"]["maxItems"] != 1 or by_name["stringMatch"]["maxItems"] != 1:
            fail("%s: a single choice needs maxItems 1" % kind)
        if kind == TCP and "header" in by_name:
            fail("TCP rules offer a header field, but no TCP fetch takes one")
        if by_name["backend"]["where"]["in"] != [kind]:
            fail("%s: backend reference %r" % (kind, by_name["backend"]))
