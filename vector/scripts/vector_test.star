load("vector.star", "render")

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

def test_golden_all():
    golden("all")

def test_golden_minimal():
    golden("minimal")

# CA is a trusted CA's ID, and TOKEN a row secret's stored name, which base places as Andaru would.
CA = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
CA_FILE = "/run/andaru/certs/cert-%s.crt" % CA
TOKEN = {"secret": "credential_0123456789ab"}
TOKEN_SECRET = "SECRET[andaru.andaru-addon-vector-item-credential_0123456789ab.secret]"

def base(**destination):
    """base is the context of one destination, which each test changes."""
    d = {"name": "dest", "type": ["http"], "address": "https://logs.example.com/in"}
    d.update(destination)
    return {
        "addon": {"id": "org.andaru.vector", "slug": "vector", "version": "0.1.5"},
        "certificates": [{"id": CA, "files": {"cert-%s.crt" % CA: CA_FILE}}],
        "secrets": [{"secret": TOKEN["secret"], "file": "/run/andaru/secrets/andaru-addon-vector-item-%s.secret" % TOKEN["secret"]}],
        "settings": {"sources": ["dns"], "destinations": [d]},
    }

def files_of(ctx):
    answer = render(ctx)
    if answer.get("errors"):
        fail("errors: %r" % answer["errors"])
    return answer["files"]

def sink(ctx):
    """sink is the rendered sink of the destination named dest."""
    cfg = files_of(ctx)["vector.yaml"]
    start = cfg.index("  to_dest_")
    return cfg[start:]

def refused(ctx, path, key, **args):
    """refused checks that render refuses ctx with message key at path, with at least args, and writes no file."""
    answer = render(ctx)
    if answer["files"]:
        fail("files written despite errors: %r" % answer["files"].keys())
    for e in answer.get("errors", []):
        m = e["message"]
        if e["path"] == path and m["i18n"] == "messages." + key and all([m.get("args", {}).get(k) == v for k, v in args.items()]):
            return
    fail("want %s at %s with %r, got %r" % (key, path, args, answer.get("errors")))

def has(text, want):
    if want not in text:
        fail("%r not in:\n%s" % (want, text))

def lacks(text, unwanted):
    if unwanted in text:
        fail("%r in:\n%s" % (unwanted, text))

def test_each_type_writes_its_sink():
    for kind, address, want in [
        ("vector", "logs.example.com:6000", 'type: vector\n    inputs: [andaru_logs]\n    address: "logs.example.com:6000"'),
        ("loki", "https://loki.example.com", 'type: loki\n    inputs: [andaru_logs]\n    endpoint: "https://loki.example.com"'),
        ("elasticsearch", "https://es.example.com:9200", 'type: elasticsearch\n    inputs: [andaru_logs]\n    endpoints: ["https://es.example.com:9200"]'),
        ("http", "https://hook.example.com/x", 'type: http\n    inputs: [andaru_logs]\n    uri: "https://hook.example.com/x"'),
        ("otlp", "https://otel.example.com/v1/logs", 'type: opentelemetry\n    inputs: [andaru_otlp]\n    protocol:\n      type: http\n      uri: "https://otel.example.com/v1/logs"\n      encoding:\n        codec: otlp'),
    ]:
        has(sink(base(type = [kind], address = address)), want)

def test_otlp_transform_only_with_an_otlp_destination():
    lacks(files_of(base())["vector.yaml"], "andaru_otlp")
    has(files_of(base(type = ["otlp"], address = "https://o.example.com/v1/logs"))["vector.yaml"], "  andaru_otlp:\n    type: remap\n    inputs: [andaru_logs]")

def test_vector_tls_on_and_off():
    has(sink(base(type = ["vector"], address = "a.example.com:6000", tls = True)), "    tls:\n      enabled: true\n")
    plain = sink(base(type = ["vector"], address = "a.example.com:6000", tls = False))
    lacks(plain, "tls:")
    has(plain, '    address: "http://a.example.com:6000"\n')
    has(sink(base(type = ["vector"], address = "a.example.com:6000", tls = True)), '    address: "a.example.com:6000"\n')

    # Without tls in its settings, a Vector destination uses TLS, as the manifest's default does.
    has(sink(base(type = ["vector"], address = "a.example.com:6000")), "enabled: true")

def test_ca_is_the_placed_certificate():
    for kind, address, indent in [("http", "https://h.example.com", "    "), ("otlp", "https://o.example.com/v1/logs", "      "), ("vector", "v.example.com:6000", "    ")]:
        has(sink(base(type = [kind], address = address, ca = CA)), indent + "tls:\n" + indent + ("  enabled: true\n" + indent if kind == "vector" else "") + '  ca_file: "%s"\n' % CA_FILE)

def test_https_without_ca_writes_no_tls_section():
    lacks(sink(base()), "tls:")
    if sorted(files_of(base())) != ["custom.yaml", "vector.yaml"]:
        fail("files besides vector.yaml and custom.yaml")

def test_auth_basic_and_bearer():
    basic = sink(base(authentication = ["basic"], user = "u$er", credential = TOKEN))
    has(basic, '    auth:\n      strategy: basic\n      user: "u$er"\n      password: "%s"\n' % TOKEN_SECRET)
    bearer = sink(base(type = ["loki"], authentication = ["bearer"], credential = TOKEN))
    has(bearer, '    auth:\n      strategy: bearer\n      token: "%s"\n' % TOKEN_SECRET)
    otlp = sink(base(type = ["otlp"], address = "https://o.example.com/v1/logs", authentication = ["bearer"], credential = TOKEN))
    has(otlp, '      auth:\n        strategy: bearer\n')
    cfg = files_of(base(authentication = ["bearer"], credential = TOKEN))["vector.yaml"]
    has(cfg, "secret:\n  andaru:\n    type: directory\n    path: /run/andaru/secrets\nsources:")

    # Andaru writes a secret as stored: Vector reads it unchanged, trailing whitespace included.
    lacks(cfg, "remove_trailing_whitespace")

def test_no_auth_no_secret_backend():
    cfg = files_of(base())["vector.yaml"]
    lacks(cfg, "auth:")
    lacks(cfg, "secret:")

    # A credential chosen while authentication is off is not used.
    lacks(files_of(base(credential = TOKEN))["vector.yaml"], "SECRET[")

def test_buffer_on_and_off():
    has(sink(base(bufferSize = 512)), "    buffer:\n      type: disk\n      max_size: 536870912\n      when_full: block\n")
    has(sink(base()), "    buffer:\n      type: memory\n      max_events: 500\n      when_full: block\n")

def test_several_destinations_drop_when_full():
    ctx = base(bufferSize = 512)
    ctx["settings"]["destinations"].append({"name": "other", "type": ["http"], "address": "https://o.example.com"})
    cfg = files_of(ctx)["vector.yaml"]
    has(cfg, "      type: disk\n      max_size: 536870912\n      when_full: drop_newest\n")
    has(cfg, "      type: memory\n      max_events: 500\n      when_full: drop_newest\n")
    lacks(cfg, "block")

def test_journal_read_across_boots():
    has(files_of(base())["vector.yaml"], "    type: journald\n    since_now: true\n    extra_args: [--merge]\n")

def test_sources_select_their_entries():
    for sources, want, unwanted in [
        (["firewall"], ['{ "firewall" } else { abort }', "journal_namespace: firewall", "inputs: [journal, andaru_firewall_journal]"], ["dhcp", "addons ="]),
        (["dhcp", "dns"], ['if includes(units, "kea-dhcp4.service") || includes(units, "kea-dhcp6.service") { "dhcp" } else if includes(units, "unbound.service") { "dns" } else { abort }'], ["firewall", "addons ="]),
        (["andaru"], ['"andaru-update-trial"], .SYSLOG_IDENTIFIER)', '"pfblockerng-outpost"], .SYSLOG_IDENTIFIER)', '{ "andaru" } else { abort }', "inputs: [journal]"], ["addons =", "andaru_firewall_journal"]),
        (["addons"], ['n != "andaru-addon-vector.service"', 'if length(addons) > 0 { "addons" } else { abort }'], ["firewall"]),
    ]:
        ctx = base()
        ctx["settings"]["sources"] = sources
        cfg = files_of(ctx)["vector.yaml"]
        for w in want:
            has(cfg, w)
        for u in unwanted:
            lacks(cfg.split("sinks:")[0], u)

def test_custom_config_is_its_own_file():
    ctx = base()
    if files_of(ctx)["custom.yaml"] != "":
        fail("custom.yaml is not empty without custom configuration")
    ctx["settings"]["customConfig"] = "sinks:\n  more:\n    type: blackhole\n    inputs: [andaru_logs]\n"
    files = files_of(ctx)
    if files["custom.yaml"] != ctx["settings"]["customConfig"]:
        fail("custom.yaml: %r" % files["custom.yaml"])
    lacks(files["vector.yaml"], "blackhole")

def test_no_destinations():
    ctx = base()
    ctx["settings"].pop("destinations")
    cfg = files_of(ctx)["vector.yaml"]
    if not cfg.endswith("    address: 127.0.0.1:9598\n"):
        fail("a sink besides the metrics:\n" + cfg)

def test_strings_are_quoted():
    has(sink(base(authentication = ["basic"], user = 'a"b\\c: #d', credential = TOKEN)), 'user: "a\\"b\\\\c: #d"')

def test_refuses_bad_addresses():
    for kind, address in [
        ("vector", "https://v.example.com:6000"),
        ("vector", "v.example.com"),
        ("vector", "v.example.com:0"),
        ("vector", "v.example.com:65536"),
        ("vector", "v.example.com:x"),
        ("vector", ":6000"),
        ("vector", "2001:db8::1:6000"),
        ("vector", "[]:6000"),
        ("vector", "user@v.example.com:6000"),
        ("vector", "v.example.com/x:6000"),
    ]:
        refused(base(type = [kind], address = address), "/destinations/0/address", "addressHostPort", address = address)
    for kind in ["loki", "elasticsearch", "http", "otlp"]:
        for address in ["loki.example.com:3100", "ftp://x.example.com", "https://", "https:///path", "https://x.example.com/{{ host }}",
                        "https://x.example.com/a b", 'https://x.example.com/"', "https://x.example.com/a\\b", "https://x.example.com/\u2028",
                        "https://h\u00e9.example.com", "https://user@loki.example.com", "https://u:p@loki.example.com/x", "https://@x.example.com",
                        "https://:443", "http://:8080/x", "https://[]:443", "https://[::1", "https://?a=b"]:
            refused(base(type = [kind], address = address), "/destinations/0/address", "addressUrl", address = address)

def test_accepts_good_addresses():
    for kind, address in [("vector", "192.0.2.1:6000"), ("vector", "[2001:db8::1]:6000"), ("http", "http://[2001:db8::1]:8080/x?a=b"), ("loki", "https://loki.example.com/a@b?c=@#@"), ("http", "https://h.example.com?u=a@b"), ("otlp", "https://[::1]:4318/v1/logs"), ("http", "http://h.example.com:8080")]:
        files_of(base(type = [kind], address = address))

def test_refuses_ca_without_tls_or_placed():
    refused(base(address = "http://h.example.com", ca = CA), "/destinations/0/ca", "caNeedsTls")
    refused(base(type = ["vector"], address = "v.example.com:6000", tls = False, ca = CA), "/destinations/0/ca", "caNeedsTls")
    ctx = base(ca = CA)
    ctx["certificates"] = []
    refused(ctx, "/destinations/0/ca", "caUnavailable")

def test_refuses_bad_authentication():
    refused(base(type = ["vector"], address = "v.example.com:6000", authentication = ["basic"], user = "u", credential = TOKEN), "/destinations/0/authentication", "authNotSupported")
    refused(base(type = ["elasticsearch"], authentication = ["bearer"], credential = TOKEN), "/destinations/0/authentication", "bearerNotSupported")
    refused(base(authentication = ["bearer"]), "/destinations/0/credential", "credentialRequired")
    refused(base(authentication = ["bearer"], credential = {"secret": "credential_ba9876543210"}), "/destinations/0/credential", "credentialUnset")
    refused(base(authentication = ["basic"], credential = TOKEN), "/destinations/0/user", "userRequired")
    refused(base(authentication = ["basic"], user = "", credential = TOKEN), "/destinations/0/user", "userRequired")

def test_refuses_authentication_without_tls():
    for kind, address in [("http", "http://h.example.com/x"), ("loki", "http://loki.example.com"), ("otlp", "http://o.example.com/v1/logs")]:
        refused(base(type = [kind], address = address, authentication = ["bearer"], credential = TOKEN), "/destinations/0/authentication", "authNeedsTls")
    refused(base(type = ["elasticsearch"], address = "http://es.example.com:9200", authentication = ["basic"], user = "u", credential = TOKEN), "/destinations/0/authentication", "authNeedsTls")

    # Without authentication, plain HTTP stays possible.
    has(sink(base(address = "http://h.example.com/x")), 'uri: "http://h.example.com/x"')

def sink_name(**destination):
    """sink_name is the sink ID render writes for the destination named dest."""
    s = sink(base(**destination))
    return s[2:s.index(":")]

def test_sink_follows_the_recipient():
    """A destination's sink, and so its disk buffer, changes with its recipient, not with its host's case, a default
    port or an empty path."""
    first = sink_name(address = "https://logs.example.com/in")
    if not first.startswith("to_dest_") or len(first) != len("to_dest_") + 16:
        fail("sink %r is not to_dest_ and 16 hex digits" % first)
    for same in ["https://LOGS.Example.com/in", "https://logs.example.com:443/in"]:
        if sink_name(address = same) != first:
            fail("%s changed the sink" % same)
    if sink_name(address = "http://h.example.com:80") != sink_name(address = "http://h.example.com/"):
        fail("http's default port changed the sink")
    if sink_name(address = "https://h.example.com?tenant=a") != sink_name(address = "https://h.example.com/?tenant=a"):
        fail("an empty path before a query changed the sink")

    # Starlark's hash, Java's String.hashCode, gives these two paths the same value.
    if sink_name(address = "https://logs.example.com/Aa") == sink_name(address = "https://logs.example.com/BB"):
        fail("two paths share a sink")
    for d in [{"address": "https://logs.example.com/other"}, {"address": "https://logs.example.com:8443/in"}, {"address": "http://logs.example.com/in"}, {"type": ["loki"]}]:
        if sink_name(**d) == first:
            fail("%r kept the sink %s" % (d, first))
    if sink_name(address = "https://h.example.com?q=A") == sink_name(address = "https://h.example.com?q=a"):
        fail("a query's case is the recipient's, yet kept the sink")
    if sink_name(address = "https://logs.example.com/IN") == first:
        fail("a path's case is the recipient's, yet kept the sink")
    vector = sink_name(type = ["vector"], address = "v.example.com:6000")
    if sink_name(type = ["vector"], address = "v.example.com:6000", tls = False) == vector:
        fail("turning TLS off kept the sink")
    if sink_name(type = ["vector"], address = "V.example.com:6000") != vector:
        fail("a host's case changed the sink")

def test_errors_of_every_destination():
    ctx = base(address = "nope")
    ctx["settings"]["destinations"].append({"name": "other", "type": ["vector"], "address": "nope"})
    answer = render(ctx)
    if [e["path"] for e in answer["errors"]] != ["/destinations/0/address", "/destinations/1/address"]:
        fail("errors: %r" % answer["errors"])
