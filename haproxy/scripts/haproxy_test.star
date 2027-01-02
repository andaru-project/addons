load("haproxy.star", "on_event", "reload", "render")
load("values.star", "msg")

def matches(m, want):
    """matches reports whether message m has want's key and at least its arguments."""
    args = m.get("args", {}) if type(m) == "dict" else {}
    return type(m) == "dict" and m["i18n"] == want["i18n"] and all([args.get(k) == v for k, v in want.get("args", {}).items()])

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

CERT = "crt_00000000-0000-4000-8000-000000000001"

def base():
    """base is the context of a small configuration, which each test changes."""
    return {
        "settings": {
            "frontends": [
                {"name": "site", "type": ["https"], "binds": [{"port": "https"}], "defaultBackend": "app",
                 "certificates": [{"name": "c", "certificate": CERT}]},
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
        "certificates": [{"id": CERT, "files": {"cert-%s.%s" % (CERT, x): "/run/andaru/certs/cert-%s.%s" % (CERT, x) for x in ["crt", "key", "pem"]}}],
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
    if files["crt-site.lst"] != "/run/andaru/certs/cert-%s.pem [ocsp-update on] *.example.com\n" % CERT:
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
    ("global text", set_field(["customGlobal"], "maxconn 1\nfrontend evil"), "/customGlobal", msg("sectionStart", line = 2, section = "frontend")),
    ("defaults text", set_field(["customDefaults"], "  backend x"), "/customDefaults", msg("sectionStart", line = 1, section = "backend")),
    ("frontend text", set_field(["frontends", 0, "custom"], "\tlisten x"), "/frontends/0/custom", msg("sectionStart", line = 1, section = "listen")),
    ("quoted keyword", set_field(["frontends", 0, "custom"], "\"glo\"'bal'"), "/frontends/0/custom", msg("sectionStart", section = "global")),
    ("backend text", set_field(["backends", 0, "custom"], "retries 1\nuserlist u"), "/backends/0/custom", msg("sectionStart", line = 2, section = "userlist")),
    ("newer section", set_field(["backends", 0, "custom"], "crt-store x"), "/backends/0/custom", msg("sectionStart", section = "crt-store")),
    ("carriage return", set_field(["backends", 0, "custom"], "retries 1\rfrontend x"), "/backends/0/custom", msg("textControlCharacters")),
    ("custom action keyword", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "frontend x"}), "/httpRules/0/custom", msg("sectionStart", section = "frontend")),
    ("escaped keyword", set_field(["frontends", 0, "custom"], "\\x62ackend evil"), "/frontends/0/custom", msg("sectionStart", section = "backend")),
    ("NUL ends the keyword", set_field(["frontends", 0, "custom"], "\"backend\\x00x\" evil"), "/frontends/0/custom", msg("sectionStart", section = "backend")),
    ("hash ends the keyword", set_field(["frontends", 0, "custom"], "global#x"), "/frontends/0/custom", msg("sectionStart", section = "global")),
    ("vertical tab", set_field(["frontends", 0, "custom"], "\vbackend evil"), "/frontends/0/custom", msg("textControlCharacters")),
    ("form feed in an action", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "\fbackend x"}), "/httpRules/0/custom", msg("textControlCharacters")),
    ("variable", set_field(["customDefaults"], "\"${S}\" evil"), "/customDefaults", msg("variableOrConditional", word = repr("${S}"))),
    ("conditional block", set_field(["frontends", 0, "custom"], ".if 0"), "/frontends/0/custom", msg("variableOrConditional", word = repr(".if"))),
    # Names and addresses.
    ("server address", set_field(["backends", 0, "servers", 0, "address"], "a b"), "/backends/0/servers/0/address", msg("serverAddress")),
    ("zoned server address", set_field(["backends", 0, "servers", 0, "address"], "fe80::1%eth0"), "/backends/0/servers/0/address", msg("serverAddress")),
    ("legacy IPv4 form", set_field(["backends", 0, "servers", 0, "address"], "010.0.0.1"), "/backends/0/servers/0/address", msg("serverAddress")),
    ("verify without a name", set_field(["backends", 0, "servers", 0, "tls"], ["verify"]), "/backends/0/servers/0/tls", msg("verifyNeedsHostName")),
    # A comment would hide what follows on the line: later options, or a rule's conditions.
    ("comment in bind options", set_field(["frontends", 0, "bindOptions"], "tfo # x"), "/frontends/0/bindOptions", msg("commentHidesLine")),
    ("comment in tls options", set_field(["frontends", 0, "tlsOptions"], "allow-0rtt #x"), "/frontends/0/tlsOptions", msg("commentHidesLine")),
    ("comment in server options", set_field(["backends", 0, "serverOptions"], "inter 3s # x"), "/backends/0/serverOptions", msg("commentHidesLine")),
    ("comment before conditions", set_rule({"name": "r", "frontend": "site", "action": ["custom"], "custom": "http-request deny # admin",
                                             "conditions": [{"name": "a", "fetch": ["path"], "strings": ["/admin"]}]}), "/httpRules/0/custom", msg("commentHidesConditions")),
    ("tab in a header value", set_rule({"name": "r", "frontend": "site", "action": ["setHeader"], "headerName": "X", "headerValue": "a\tb"}), "/httpRules/0/headerValue", msg("controlCharacter", character = repr("\t"))),
    # Rules across fields the manifest cannot express.
    ("HTTP health check on a TCP backend", set_field(["backends", 1, "healthCheck"], ["http"]), "/backends/1/healthCheck", msg("healthCheckNeedsHttp")),
    ("cookie stickiness on a TCP backend", set_field(["backends", 1, "stickiness"], ["cookie"]), "/backends/1/stickiness", msg("cookieNeedsHttp")),
    # Context and rules across fields: a certificate Andaru could not place (its key is not resolved yet), and a TLS
    # frontend whose primary and shared rows together list no certificate.
    ("TLS without a certificate", set_field(["frontends", 0, "certificates"], []), "/frontends/0/certificates", msg("certificateNeeded", type = "https")),
    # Ports.
    ("unknown port", set_field(["frontends", 0, "binds", 0, "port"], "nope"), "/frontends/0/binds/0/port", msg("portUnknown", port = repr("nope"))),
    ("same port twice", set_field(["frontends", 1, "binds", 0, "port"], "https"), "/frontends/1/binds/0/port", msg("portAlreadyBound", port = repr("https"), frontend = "site")),
    ("UDP port on tcp", set_field(["frontends", 1, "binds"], [{"port": "quic"}]), "/frontends/1/binds/0/port", msg("portUdp", port = repr("quic"))),
    # Kinds must match.
    ("default backend of wrong kind", set_field(["frontends", 1, "defaultBackend"], "app"), "/frontends/1/defaultBackend", msg("defaultBackendKind", kind = "tcp", backend = repr("app"))),
    # Shared frontends.
    ("shared of other type", add_frontends(frontend("b", "tcp", shared = True, primary = "site")), "/frontends/2/primary", msg("primaryOtherType", primary = repr("site"), primaryType = "https", type = "tcp")),
    ("shared of shared", add_frontends(frontend("b", "https", shared = True, primary = "site"), frontend("c", "https", shared = True, primary = "b")), "/frontends/3/primary", msg("primaryShared", primary = repr("b"))),
]

def test_refused():
    for name, change, path, want in REFUSED:
        ctx = base()
        change(ctx["settings"])
        answer = render(ctx)
        errors = answer.get("errors", [])
        if not [e for e in errors if e["path"] == path and matches(e["message"], want)]:
            fail("%s: errors %r, want %r at %s" % (name, errors, want, path))
        if answer["files"]:
            fail("%s: files written beside errors" % name)

def test_certificates_of_shared_frontends():
    """A primary and its shared frontends pool their certificates: either may bring them all."""
    ctx = base()
    site = ctx["settings"]["frontends"][0]
    shared = {"name": "b", "type": ["https"], "shared": True, "primary": "site", "certificates": site["certificates"]}
    site["certificates"] = []
    ctx["settings"]["frontends"].append(shared)
    if config(ctx)["crt-site.lst"] != "/run/andaru/certs/cert-%s.pem\n" % CERT:
        fail("the shared frontend's certificate is not in the primary's crt-list")

    # And a shared frontend may bring none, adding rules only.
    site["certificates"], shared["certificates"] = shared["certificates"], []
    config(ctx)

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
        ctx["settings"]["backends"][0]["healthCheck"] = [check or "none"]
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
    renewed = {"type": "certificate.renewed.v1", "data": {"certificateId": CERT, "name": "site"}}
    want = [log("Certificate %s was renewed: reloading HAProxy." % CERT), socket("master", "reload\n"), expect(contains = "Success=1\n--")]
    if on_event(ctx, "certificate/renewed", renewed) != want:
        fail("on_event = %r" % on_event(ctx, "certificate/renewed", renewed))

    # A certificate the settings do not name, or another event, changes nothing.
    other = {"type": "certificate.renewed.v1", "data": {"certificateId": "other"}}
    for topic, event in [("certificate/renewed", other), ("other/topic", renewed), ("certificate/renewed", None)]:
        if on_event(ctx, topic, event) != []:
            fail("on_event(%r, %r) = %r" % (topic, event, on_event(ctx, topic, event)))

def test_pfblockerng():
    ctx = base()
    site, raw = ctx["settings"]["frontends"]
    plain = config(ctx)
    if "pfblockerng" in plain["haproxy.cfg"] or "pfblockerng.spoe" in plain:
        fail("pfBlockerNG is asked though no frontend says so:\n%s" % plain["haproxy.cfg"])

    # A TCP frontend has no such switch: one left from when it was an HTTP frontend does nothing.
    raw["pfblockerng"] = True
    if config(ctx) != plain:
        fail("a TCP frontend asks pfBlockerNG")

    site["pfblockerng"] = True
    files = config(ctx)
    cfg = files["haproxy.cfg"]
    asks = "\tfilter spoe engine pfblockerng config /run/andaru/settings/pfblockerng.spoe\n" + \
           "\thttp-request send-spoe-group pfblockerng check\n" + \
           "\thttp-request deny deny_status 403 if { var(txn.pfb.remediation) -m found } !{ var(txn.pfb.remediation) -m str allow }\n"
    for want in [
        asks,
        # The folder Andaru mounts for an add-on with pfblockerngAccess.
        "\nbackend _pfblockerng\n\tmode spop\n\toption spop-check\n\ttimeout connect 1s\n\ttimeout server 35s\n" +
        "\tserver core unix@/run/andaru/pfblockerng-spoa/spoa.sock check\n",
    ]:
        if want not in cfg:
            fail("configuration lacks %r:\n%s" % (want, cfg))

    # pfBlockerNG decides before the administrator's rules, of which an allow rule would end the evaluation.
    if cfg.index(asks) > cfg.index("\thttp-request deny deny_status 403\n"):
        fail("the administrator's rule comes before pfBlockerNG's answer:\n%s" % cfg)

    # No request waits long for an answer, and none is refused for a missing one: with no "txn.pfb.error" rule, a request
    # passes while pfBlockerNG does not answer.
    if "pfb.error" in cfg:
        fail("a request is refused while pfBlockerNG does not answer:\n%s" % cfg)
    want = "[pfblockerng]\nspoe-agent pfblockerng\n\tgroups check\n\toption var-prefix pfb\n\toption set-on-error error\n" + \
           "\ttimeout processing 100ms\n\tuse-backend _pfblockerng\n" + \
           "\nspoe-group check\n\tmessages check\n\nspoe-message check\n\targs src-ip=src\n"
    if files["pfblockerng.spoe"] != want:
        fail("pfblockerng.spoe is %r" % files["pfblockerng.spoe"])

    # Two frontends that ask share the agent's backend.
    ctx["settings"]["frontends"].append({"name": "web", "type": ["http"], "binds": [{"port": "http"}], "defaultBackend": "app", "pfblockerng": True})
    ctx["ports"].append({"name": "http", "protocol": "tcp", "fd": "fd@9"})
    cfg = config(ctx)["haproxy.cfg"]
    if cfg.count("\nbackend _pfblockerng\n") != 1 or cfg.count(asks) != 2:
        fail("two frontends that ask:\n%s" % cfg)

    # A shared frontend is part of its primary, whose switch counts: one left on the shared frontend does nothing.
    ctx = base()
    site = ctx["settings"]["frontends"][0]
    ctx["settings"]["frontends"].append({"name": "b", "type": site["type"], "shared": True, "primary": site["name"], "pfblockerng": True})
    if "pfblockerng" in config(ctx)["haproxy.cfg"]:
        fail("a shared frontend's switch asks pfBlockerNG:\n%s" % config(ctx)["haproxy.cfg"])

def test_pfblockerng_appsec_and_captcha():
    ctx = base()
    ctx["settings"]["frontends"][0]["pfblockerng"] = True
    ctx["settings"]["customGlobal"] = "tune.bufsize 32768"
    ctx["pfblockerng"] = {
        "pages": "/run/andaru/pfblockerng-pages",
        "appsec": True,
        "captcha": True,
        "denyOnError": True,
        "processingMillis": 4000,
    }
    files = config(ctx)
    cfg = files["haproxy.cfg"]
    for want in [
        "tune.bufsize 65536",
        "option http-buffer-request",
        "send-spoe-group pfblockerng check-body if { req.body_size -m int le 51200 } || !{ req.body_size -m found }",
        "send-spoe-group pfblockerng check if { req.body_size -m int gt 51200 }",
        "if { var(txn.pfb.error) -m found }",
        "redirect code 302 location %[var(txn.pfb.redirect)]",
        "lf-file /run/andaru/pfblockerng-pages/ban.html",
        "lf-file /run/andaru/pfblockerng-pages/captcha.html",
        "Set-Cookie %[var(txn.pfb.captcha_cookie)]",
        "!{ var(txn.pfb.remediation) -m str allow } || { var(txn.pfb.redirect) -m found }",
    ]:
        if want not in cfg:
            fail("configuration lacks %r:\n%s" % (want, cfg))
    if cfg.index("tune.bufsize 65536") < cfg.index("tune.bufsize 32768"):
        fail("the custom buffer size overrides the minimum required for AppSec")
    if cfg.index("redirect code 302 location %[var(txn.pfb.redirect)]") > cfg.index("lf-file /run/andaru/pfblockerng-pages/ban.html"):
        fail("Core's redirect must be obeyed before evaluating its remediation")
    spoe = files["pfblockerng.spoe"]
    for want in [
        "timeout processing 4000ms",
        "args src-ip=src method=method url=url version=req.ver headers=req.hdrs ssl=ssl_fc body=req.body",
    ]:
        if want not in spoe:
            fail("SPOE lacks %r:\n%s" % (want, spoe))

    ctx["settings"]["customGlobal"] = 'tune.bufsize 32768\n"tune.bufsize" "131072" # inherited limit'
    cfg = config(ctx)["haproxy.cfg"]
    if "tune.bufsize 65536" in cfg or '"tune.bufsize" "131072"' not in cfg:
        fail("AppSec replaced a larger custom buffer")
    ctx["settings"]["customGlobal"] += "\ntune.bufsize 32768"
    cfg = config(ctx)["haproxy.cfg"]
    if "tune.bufsize 65536" not in cfg:
        fail("AppSec did not raise the last custom buffer setting to its minimum")

    for size in ["32768", "131072"]:
        ctx["settings"]["customGlobal"] = 'tune.bufsize 131072\nsetenv PFB_BUFSIZE %s\ntune.bufsize "$PFB_BUFSIZE"' % size
        errors = render(ctx).get("errors", [])
        if len(errors) != 1 or errors[0]["path"] != "/customGlobal" or not matches(errors[0]["message"], msg("pfblockerngBufferSize")):
            fail("indirect buffer size %s: expected one customGlobal finding, got %r" % (size, errors))
    ctx["settings"]["customGlobal"] += "\ntune.bufsize 65536"
    if config(ctx)["haproxy.cfg"].count("tune.bufsize 65536") != 1:
        fail("an explicit final buffer at the minimum was not kept")

    ctx["pfblockerng"]["denyOnError"] = False
    ctx["pfblockerng"]["captcha"] = False
    cfg = config(ctx)["haproxy.cfg"]
    for unwanted in ["txn.pfb.error", "captcha.html", "txn.pfb.captcha_cookie"]:
        if unwanted in cfg:
            fail("configuration has %r with the option off:\n%s" % (unwanted, cfg))

    ctx["pfblockerng"]["appsec"] = False
    ctx["settings"]["customGlobal"] = 'setenv PFB_BUFSIZE 32768\ntune.bufsize "$PFB_BUFSIZE"'
    if "tune.bufsize 65536" in config(ctx)["haproxy.cfg"]:
        fail("inactive integration changed the custom buffer")
