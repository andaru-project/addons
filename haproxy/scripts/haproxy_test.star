load("haproxy.star", "on_event", "reload", "render")

def joined(files):
    """joined is the rendered files as one text, by name, as the golden files hold them."""
    return "".join(["==> %s <==\n%s" % (name, files[name]) for name in sorted(files)])

def golden(name):
    answer = render(json.decode(data("test-%s.json" % name)))
    if answer.get("errors"):
        fail("%s: %r" % (name, answer["errors"]))
    got = joined(answer["files"])
    if got != data("test-%s.golden" % name):
        # Printed whole, so a deliberate change can be copied into the golden file.
        print(got)
        fail("the rendered files differ from data/test-%s.golden; they are printed above" % name)
    return answer["files"]

def test_golden_http():
    golden("http")

def test_golden_tcp():
    golden("tcp")

def test_lists_are_written_once_and_without_dns():
    files = golden("http")
    lists = [name for name in files if name.startswith("list-")]

    # admin-lan and office use the same networks: one file.
    if lists != ["list-1.lst"]:
        fail("list files %r, want one" % lists)
    cfg = files["haproxy.cfg"]
    if cfg.count("-f /run/andaru/settings/list-1.lst") != 2:
        fail("list-1.lst is not loaded twice")
    for l in cfg.split("\n"):
        if " -f " in l and " -n -f " not in l:
            fail("a list loaded without -n: " + l)
    for word in ["nbthread", "dh-param"]:
        if word in cfg:
            fail("configuration has " + word)

def base():
    """base is the context of a small configuration, which each test changes."""
    return {
        "settings": {
            "frontends": [
                {"name": "site", "type": ["https"], "binds": [{"port": "https"}], "defaultBackend": "app",
                 "certificates": [{"name": "c", "certificate": "c"}]},
                {"name": "raw", "type": ["tcp"], "binds": [{"port": "ssh"}], "defaultBackend": "ssh"},
            ],
            "httpRules": [{"name": "r", "frontend": "site", "action": ["deny"]}],
            "backends": [
                {"name": "app", "mode": ["http"], "servers": [{"name": "s", "address": "192.0.2.1", "port": 80}]},
                {"name": "ssh", "mode": ["tcp"], "servers": [{"name": "s", "address": "192.0.2.2", "port": 22}]},
            ],
        },
        "ports": [
            {"name": "https", "protocol": "tcp", "port": 443, "listen": ["wan"], "fd": "fd@3"},
            {"name": "ssh", "protocol": "tcp", "port": 22, "listen": ["lan"], "fd": "fd@4"},
            {"name": "quic", "protocol": "udp", "port": 443, "listen": ["wan"], "fd": "fd@5"},
        ],
        "certificates": [{"id": "c", "files": {"cert-c.crt": "/run/andaru/certs/cert-c.crt", "cert-c.key": "/run/andaru/certs/cert-c.key",
                                                "cert-c.pem": "/run/andaru/certs/cert-c.pem"}}],
        "addon": {"id": "org.andaru.haproxy", "slug": "haproxy", "version": "0"},
    }

def config(ctx):
    answer = render(ctx)
    if answer.get("errors"):
        fail("errors: %r" % answer["errors"])
    return answer["files"]

def test_custom_text_is_written_as_given():
    ctx = base()
    s = ctx["settings"]
    s["customGlobal"] = "tune.ssl.cachesize 1000\n"
    s["customDefaults"] = "  option redispatch"
    site = s["frontends"][0]
    site["custom"] = "http-request set-var(txn.a) str('x y')\n# backend is a word here"
    site["bindOptions"] = "tfo '# quoted'"
    site["tlsOptions"] = "allow-0rtt"
    site["binds"][0]["custom"] = "name main"
    site["certificates"][0]["custom"] = "[ocsp-update on] *.example.com"
    s["httpRules"][0] = {"name": "r", "frontend": "site", "action": ["custom"], "custom": "http-request return status 200 content-type text/plain string \"ok\""}
    app = s["backends"][0]
    app["custom"] = "retries 5"
    app["serverOptions"] = "inter 3s"
    app["servers"][0]["custom"] = "maxconn 10"
    files = config(ctx)
    cfg = files["haproxy.cfg"]
    for want in [
        "\ttune.ssl.cachesize 1000\n",
        "\t  option redispatch\n",
        "\thttp-request set-var(txn.a) str('x y')\n\t# backend is a word here\n",
        "tfo '# quoted' name main\n",
        " allow-0rtt tfo",
        "\thttp-request return status 200 content-type text/plain string \"ok\"\n",
        "\tretries 5\n",
        "server s 192.0.2.1:80 inter 3s maxconn 10\n",
    ]:
        if want not in cfg:
            fail("configuration lacks %r:\n%s" % (want, cfg))
    if files["crt-site.lst"] != "/run/andaru/certs/cert-c.pem [ocsp-update on] *.example.com\n":
        fail("crt-list = %r" % files["crt-site.lst"])

def frontend(name, ftype, **kw):
    f = {"name": name, "type": [ftype]}
    f.update(kw)
    return f

def set_rule(rule):
    def change(s):
        s["httpRules"][0] = rule

    return change

def set_field(path, value):
    """set_field returns a change that sets the field at path, a list of keys and indexes below the settings."""

    def change(s):
        v = s
        for k in path[:-1]:
            v = v[k]
        v[path[-1]] = value

    return change

def add_frontends(*fronts):
    def change(s):
        s["frontends"].extend(fronts)

    return change

def add_condition(c):
    def change(s):
        s["httpRules"][0]["conditions"] = [c]

    return change

REFUSED = [
    # A section keyword in section text would open a section of its own.
    ("global text", set_field(["customGlobal"], "maxconn 1\nfrontend evil"), "/customGlobal", "line 2 starts a frontend section"),
    ("defaults text", set_field(["customDefaults"], "  backend x"), "/customDefaults", "line 1 starts a backend section"),
    ("frontend text", set_field(["frontends", 0, "custom"], "\tlisten x"), "/frontends/0/custom", "line 1 starts a listen section"),
    ("quoted keyword", set_field(["frontends", 0, "custom"], "\"glo\"'bal'"), "/frontends/0/custom", "starts a global section"),
    ("backend text", set_field(["backends", 0, "custom"], "retries 1\nuserlist u"), "/backends/0/custom", "line 2 starts a userlist section"),
    ("newer section", set_field(["backends", 0, "custom"], "crt-store x"), "/backends/0/custom", "starts a crt-store section"),
    ("carriage return", set_field(["backends", 0, "custom"], "retries 1\rfrontend x"), "/backends/0/custom", "carriage returns"),
    ("custom action keyword", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "frontend x"}), "/httpRules/0/custom", "starts a frontend section"),
    ("escaped keyword", set_field(["frontends", 0, "custom"], "\\x62ackend evil"), "/frontends/0/custom", "starts a backend section"),
    ("NUL ends the keyword", set_field(["frontends", 0, "custom"], "\"backend\\x00x\" evil"), "/frontends/0/custom", "starts a backend section"),
    ("hash ends the keyword", set_field(["frontends", 0, "custom"], "global#x"), "/frontends/0/custom", "starts a global section"),
    ("vertical tab", set_field(["frontends", 0, "custom"], "\vbackend evil"), "/frontends/0/custom", "vertical tabs"),
    ("form feed in an action", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "\fbackend x"}), "/httpRules/0/custom", "vertical tabs"),
    ("variable", set_field(["customDefaults"], "\"${S}\" evil"), "/customDefaults", "may not start with a variable"),
    ("conditional block", set_field(["frontends", 0, "custom"], ".if 0"), "/frontends/0/custom", "may not start with a variable or a conditional block"),
    # Options on one line may not break it.
    ("bind options", set_field(["frontends", 0, "bindOptions"], "tfo\nfrontend x"), "/frontends/0/bindOptions", "must be one line"),
    ("tls options", set_field(["frontends", 0, "tlsOptions"], "a\nb"), "/frontends/0/tlsOptions", "must be one line"),
    ("bind custom", set_field(["frontends", 0, "binds", 0, "custom"], "a\r"), "/frontends/0/binds/0/custom", "must be one line"),
    ("certificate custom", set_field(["frontends", 0, "certificates", 0, "custom"], "a\nb"), "/frontends/0/certificates/0/custom", "must be one line"),
    ("server options", set_field(["backends", 0, "serverOptions"], "a\nb"), "/backends/0/serverOptions", "must be one line"),
    ("server custom", set_field(["backends", 0, "servers", 0, "custom"], "a\nb"), "/backends/0/servers/0/custom", "must be one line"),
    ("action custom", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "a\nb"}), "/httpRules/0/custom", "must be one line"),
    ("condition custom", add_condition({"name": "c", "fetch": ["custom"], "custom": "src 1.2.3.4\nbackend x"}), "/httpRules/0/conditions/0", "custom: one line"),
    # Names and addresses.
    ("frontend name", set_field(["frontends", 0, "name"], "site x"), "/frontends/0/name", "not a valid name"),
    ("backend name", set_field(["backends", 0, "name"], "App"), "/backends/0/name", "not a valid name"),
    ("rule name twice", lambda s: s["httpRules"].append({"name": "r", "frontend": "site", "action": ["deny"]}), "/httpRules/1/name", "unique"),
    ("server address", set_field(["backends", 0, "servers", 0, "address"], "a b"), "/backends/0/servers/0/address", "not an IP address"),
    ("zoned server address", set_field(["backends", 0, "servers", 0, "address"], "fe80::1%eth0"), "/backends/0/servers/0/address", "not an IP address"),
    ("legacy IPv4 form", set_field(["backends", 0, "servers", 0, "address"], "010.0.0.1"), "/backends/0/servers/0/address", "not an IP address"),
    ("verify without a name", set_field(["backends", 0, "servers", 0, "tls"], ["verify"]), "/backends/0/servers/0/tls", "verify needs the server's host name"),
    ("server port", set_field(["backends", 0, "servers", 0, "port"], 70000), "/backends/0/servers/0/port", "1 to 65535"),
    ("HSTS without a max age", set_field(["frontends", 0, "hsts"], True), "/frontends/0/hstsMaxAge", "at least 1 second"),
    ("deny status HAProxy has no page for", set_field(["httpRules", 0, "status"], ["299"]), "/httpRules/0/status", "is not one of"),
    ("certificate the add-on is not given", set_field(["frontends", 0, "certificates", 0, "certificate"], "other"), "/frontends/0/certificates/0/certificate", "not available"),
    ("header name", set_rule({"name": "r", "frontend": "site", "action": ["setHeader"], "headerName": "X a", "headerValue": "v"}), "/httpRules/0/headerName", "not a valid header name"),
    ("header value break", set_rule({"name": "r", "frontend": "site", "action": ["setHeader"], "headerName": "X", "headerValue": "v\nfrontend x"}), "/httpRules/0/headerValue", "control character"),
    # A comment would hide what follows on the line: later options, or a rule's conditions.
    ("comment in bind options", set_field(["frontends", 0, "bindOptions"], "tfo # x"), "/frontends/0/bindOptions", "comment out"),
    ("comment in tls options", set_field(["frontends", 0, "tlsOptions"], "allow-0rtt #x"), "/frontends/0/tlsOptions", "comment out"),
    ("comment in server options", set_field(["backends", 0, "serverOptions"], "inter 3s # x"), "/backends/0/serverOptions", "comment out"),
    ("comment before conditions", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "http-request deny # admin",
                                             "conditions": [{"name": "a", "fetch": ["path"], "strings": ["/admin"]}]}), "/httpRules/0/custom", "conditions"),
    ("vertical tab in options", set_field(["frontends", 0, "bindOptions"], "a\vb"), "/frontends/0/bindOptions", "vertical tabs"),
    ("redirect code with no redirect", set_rule({"name": "r", "frontend": "site", "action": ["redirect"], "location": "/", "code": ["304"]}), "/httpRules/0/code", "is not 301"),
    ("certificate bundle elsewhere", lambda s: s["frontends"][0]["certificates"].append({"name": "d", "certificate": "d"}), "/frontends/0/certificates/1/certificate", "not available"),
    # Ports.
    ("unknown port", set_field(["frontends", 0, "binds", 0, "port"], "nope"), "/frontends/0/binds/0/port", "no port \"nope\""),
    ("same port twice", set_field(["frontends", 1, "binds", 0, "port"], "https"), "/frontends/1/binds/0/port", "already bound by site"),
    ("same port twice in a frontend", set_field(["frontends", 0, "binds"], [{"port": "https"}, {"port": "https"}]), "/frontends/0/binds/1/port", "bound twice by this frontend"),
    ("UDP port on tcp", set_field(["frontends", 1, "binds"], [{"port": "quic"}]), "/frontends/1/binds/0/port", "only on an https frontend"),
    ("no binds", set_field(["frontends", 1, "binds"], []), "/frontends/1/binds", "at least one bind"),
    # Kinds must match.
    ("rule on wrong kind", set_field(["tcpRules"], [{"name": "t", "frontend": "site", "action": ["deny"]}]), "/tcpRules/0/frontend", "\"site\" is a https frontend"),
    ("backend of wrong kind", set_rule({"name": "r", "frontend": "site", "action": ["useBackend"], "backend": "ssh"}), "/httpRules/0/backend", "no http backend"),
    ("default backend of wrong kind", set_field(["frontends", 1, "defaultBackend"], "app"), "/frontends/1/defaultBackend", "no tcp backend"),
    ("redirect in TCP", set_field(["tcpRules"], [{"name": "t", "frontend": "raw", "action": ["redirect"]}]), "/tcpRules/0/action", "is not useBackend, deny, allow or custom"),
    ("certificate on plain frontend", set_field(["frontends", 1, "certificates"], [{"name": "c", "certificate": "c"}]), "/frontends/1/certificates", "does not terminate TLS"),
    ("https without certificate", set_field(["frontends", 0, "certificates"], []), "/frontends/0/certificates", "needs a certificate"),
    # Shared frontends.
    ("shared with HTTP options", add_frontends(frontend("b", "https", shared = True, primary = "site", hsts = True)), "/frontends/2", "a shared frontend takes"),
    ("shared with binds", add_frontends(frontend("b", "https", shared = True, primary = "site", binds = [{"port": "ssh"}])), "/frontends/2", "a shared frontend takes"),
    ("shared of other type", add_frontends(frontend("b", "tcp", shared = True, primary = "site")), "/frontends/2/primary", "is https, not tcp"),
    ("shared of shared", add_frontends(frontend("b", "https", shared = True, primary = "site"), frontend("c", "https", shared = True, primary = "b")), "/frontends/3/primary", "\"b\" is shared itself"),
    ("shared of nothing", add_frontends(frontend("b", "https", shared = True, primary = "none")), "/frontends/2/primary", "no frontend \"none\""),
]

def test_refused():
    for name, change, path, want in REFUSED:
        ctx = base()
        change(ctx["settings"])
        answer = render(ctx)
        errors = answer.get("errors", [])
        if not [e for e in errors if e["path"] == path and want in e["message"]]:
            fail("%s: errors %r, want %r at %s" % (name, errors, want, path))
        if answer["files"]:
            fail("%s: files written beside errors" % name)

def test_ports():
    ctx = base()
    ctx["ports"][0]["fd"] = "fd@3,fd@4"
    ctx["ports"][1]["fd"] = "fd@5"
    ctx["ports"][2]["fd"] = "fd@6,fd@7"
    ctx["settings"]["frontends"][0]["binds"].append({"port": "quic"})
    cfg = config(ctx)["haproxy.cfg"]
    for want in [
        # A port on several places is one bind line, a UDP one a QUIC listener with the same certificates.
        "\tbind fd@3,fd@4 ssl crt-list /run/andaru/settings/crt-site.lst alpn http/1.1\n",
        "\tbind quic+fd@6,quic+fd@7 ssl crt-list /run/andaru/settings/crt-site.lst alpn h3\n",
        "\thttp-response set-header alt-svc 'h3=\":443\"; ma=86400'\n",
        "\tbind fd@5\n",
    ]:
        if want not in cfg:
            fail("configuration lacks %r:\n%s" % (want, cfg))
    # A UDP port that does not listen everywhere the frontend's TCP ports do still serves HTTP/3, but alt-svc would
    # send clients to an address where it does not listen: it is not advertised.
    elsewhere = base()
    elsewhere["ports"][2]["listen"] = ["lan"]
    elsewhere["settings"]["frontends"][0]["binds"].append({"port": "quic"})
    cfg = config(elsewhere)["haproxy.cfg"]
    if "quic+fd@5" not in cfg or "alt-svc" in cfg:
        fail("a UDP port listening elsewhere:\n" + cfg)
    elsewhere["ports"][2]["listen"] = ["lan", "wan"]
    if "alt-svc 'h3=\":443\"" not in config(elsewhere)["haproxy.cfg"]:
        fail("a UDP port listening on more places is not advertised")

    # UDP ports of one number that together listen everywhere the TCP ports do are advertised.
    split = base()
    split["ports"][0]["listen"] = ["lan", "wan"]
    split["ports"][2]["listen"] = ["wan"]
    split["ports"].append({"name": "quic_lan", "protocol": "udp", "port": 443, "listen": ["lan"], "fd": "fd@9"})
    split["settings"]["frontends"][0]["binds"] += [{"port": "quic"}, {"port": "quic_lan"}]
    if "alt-svc 'h3=\":443\"; ma=86400'\n" not in config(split)["haproxy.cfg"]:
        fail("UDP ports covering the TCP places together are not advertised")

    # Two UDP ports of one number are one alt-svc entry.
    ctx["ports"].append({"name": "quic2", "protocol": "udp", "port": 443, "listen": ["lan"], "fd": "fd@8"})
    ctx["settings"]["frontends"][0]["binds"].append({"port": "quic2"})
    if config(ctx)["haproxy.cfg"].count("h3=") != 1:
        fail("alt-svc repeats a port")
    for fd in ["", "3", "fd@3,", "fd@x"]:
        ctx = base()
        ctx["ports"][0]["fd"] = fd
        errors = render(ctx).get("errors", [])
        if [e["path"] for e in errors] != ["/frontends/0/binds/0/port"]:
            fail("descriptor %r: errors %r" % (fd, errors))

def test_server_lines():
    for name, server, check, want in [
        # A host name is resolved again while HAProxy runs, so a name that failed at start comes back.
        ("host name", {"name": "s", "address": "app.example.com", "port": 80}, "", "server s app.example.com:80 resolvers default\n"),
        ("address", {"name": "s", "address": "192.0.2.1", "port": 80}, "", "server s 192.0.2.1:80\n"),
        ("verify", {"name": "s", "address": "app.example.com", "port": 443, "tls": ["verify"]}, "tcp",
         "server s app.example.com:443 resolvers default check ssl verify required ca-file @system-ca sni str(app.example.com) verifyhost app.example.com check-sni app.example.com\n"),
        ("no-verify keeps the name", {"name": "s", "address": "app.example.com", "port": 443, "tls": ["no-verify"]}, "tcp",
         "server s app.example.com:443 resolvers default check ssl verify none sni str(app.example.com) check-sni app.example.com\n"),
        ("no-verify by address", {"name": "s", "address": "192.0.2.1", "port": 443, "tls": ["no-verify"]}, "", "server s 192.0.2.1:443 ssl verify none\n"),
    ]:
        ctx = base()
        ctx["settings"]["backends"][0]["servers"] = [server]
        ctx["settings"]["backends"][0]["healthCheck"] = [check] if check else []
        cfg = config(ctx)["haproxy.cfg"]
        if "\t" + want not in cfg:
            fail("%s: configuration lacks %r:\n%s" % (name, want, cfg))

def test_allow_waits_for_the_client_hello():
    """An allow rule ends inspection: on a frontend that routes by the ClientHello, it waits for it, or a rule that
    matched before the ClientHello arrived would leave the SNI routes unmatched."""
    ctx = base()
    s = ctx["settings"]
    s["tcpRules"] = [
        {"name": "lan", "frontend": "raw", "conditions": [{"name": "src", "fetch": ["src"], "networks": ["10.0.0.0/8"]}], "action": ["allow"]},
        {"name": "open", "frontend": "raw", "action": ["allow"]},
        {"name": "sni", "frontend": "raw", "conditions": [{"name": "sni", "fetch": ["req.ssl_sni"], "strings": ["a.example"]}], "action": ["useBackend"], "backend": "ssh"},
    ]
    s["tcpRules"].insert(2, {"name": "own", "frontend": "raw", "action": ["custom"], "custom": "tcp-request content accept if { src 10.0.0.1 }"})
    s["tcpRules"].append({"name": "rest", "frontend": "raw", "action": ["deny"]})
    cfg = config(ctx)["haproxy.cfg"]
    for want in [
        # Traffic that is not TLS, such as SSH, or sends nothing, is still allowed, before the rules that follow.
        "\ttcp-request content accept if { req.ssl_hello_type 1 } lan-0\n\ttcp-request content accept if !{ req.ssl_hello_type 1 } lan-0\n",
        "\ttcp-request content accept if { req.ssl_hello_type 1 }\n\ttcp-request content accept if !{ req.ssl_hello_type 1 }\n",
        # A custom line is written as given.
        "\ttcp-request content accept if { src 10.0.0.1 }\n",
    ]:
        if want not in cfg:
            fail("configuration lacks %r:\n%s" % (want, cfg))
    if cfg.index("!{ req.ssl_hello_type 1 }\n") > cfg.index("tcp-request content reject\n"):
        fail("the allow rules come after a later deny:\n" + cfg)

def test_reload():
    if reload(base()) != [socket("master", "reload\n"), expect(contains = "Success=1\n--")]:
        fail("reload = %r" % reload(base()))

def test_on_event():
    ctx = base()
    renewed = {"type": "certificate.renewed.v1", "data": {"certificateId": "c", "name": "site"}}
    want = [log("Certificate c was renewed: reloading HAProxy."), socket("master", "reload\n"), expect(contains = "Success=1\n--")]
    if on_event(ctx, "certificate/renewed", renewed) != want:
        fail("on_event = %r" % on_event(ctx, "certificate/renewed", renewed))

    # A certificate the settings do not name, or another event, changes nothing.
    other = {"type": "certificate.renewed.v1", "data": {"certificateId": "other"}}
    for topic, event in [("certificate/renewed", other), ("other/topic", renewed), ("certificate/renewed", None)]:
        if on_event(ctx, topic, event) != []:
            fail("on_event(%r, %r) = %r" % (topic, event, on_event(ctx, topic, event)))
