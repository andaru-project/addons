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

def base(**destination):
    """base is the context of one destination, which each test changes."""
    d = {"name": "dest", "type": ["http"], "address": "https://logs.example.com/in"}
    d.update(destination)
    return {
        "addon": {"id": "org.andaru.vector", "slug": "vector", "version": "0.1.0"},
        "settings": {"sources": ["dns"], "destinations": [d], "credential1": {"secret": "token"}},
    }

def files_of(ctx):
    answer = render(ctx)
    if answer.get("errors"):
        fail("errors: %r" % answer["errors"])
    return answer["files"]

def sink(ctx):
    """sink is the rendered sink of the destination named dest."""
    cfg = files_of(ctx)["vector.yaml"]
    start = cfg.index("  to_dest:\n")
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

def test_ca_is_written_and_named():
    ca = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
    for kind, address, indent in [("http", "https://h.example.com", "    "), ("otlp", "https://o.example.com/v1/logs", "      "), ("vector", "v.example.com:6000", "    ")]:
        files = files_of(base(type = [kind], address = address, ca = ca + "\n\n"))
        if files["ca-dest.pem"] != ca + "\n":
            fail("ca-dest.pem: %r" % files["ca-dest.pem"])
        has(sink(base(type = [kind], address = address, ca = ca)), indent + "tls:\n" + indent + ("  enabled: true\n" + indent if kind == "vector" else "") + '  ca_file: "/run/andaru/settings/ca-dest.pem"\n')

def test_https_without_ca_writes_no_tls_section():
    lacks(sink(base()), "tls:")
    if [f for f in files_of(base()) if f.startswith("ca-")]:
        fail("a CA file without a CA")

def test_auth_basic_and_bearer():
    basic = sink(base(authentication = ["basic"], user = "u$er", credential = ["credential1"]))
    has(basic, '    auth:\n      strategy: basic\n      user: "u$er"\n      password: "SECRET[andaru.andaru-addon-vector-credential1.secret]"\n')
    bearer = sink(base(type = ["loki"], authentication = ["bearer"], credential = ["credential1"]))
    has(bearer, '    auth:\n      strategy: bearer\n      token: "SECRET[andaru.andaru-addon-vector-credential1.secret]"\n')
    otlp = sink(base(type = ["otlp"], address = "https://o.example.com/v1/logs", authentication = ["bearer"], credential = ["credential1"]))
    has(otlp, '      auth:\n        strategy: bearer\n')
    cfg = files_of(base(authentication = ["bearer"], credential = ["credential1"]))["vector.yaml"]
    has(cfg, "secret:\n  andaru:\n    type: directory\n    path: /run/andaru/secrets\nsources:")

    # Andaru writes a secret as stored: Vector reads it unchanged, trailing whitespace included.
    lacks(cfg, "remove_trailing_whitespace")

def test_no_auth_no_secret_backend():
    cfg = files_of(base())["vector.yaml"]
    lacks(cfg, "auth:")
    lacks(cfg, "secret:")

    # A credential chosen while authentication is off is not used.
    lacks(files_of(base(credential = ["credential1"]))["vector.yaml"], "SECRET[")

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

def test_acknowledgements_when_no_memory_buffer_is_shared():
    acks = "    acknowledgements:\n      enabled: true\n"
    has(sink(base()), acks)
    ctx = base(bufferSize = 512)
    has(sink(ctx), acks)
    ctx["settings"]["destinations"].append({"name": "other", "type": ["http"], "address": "https://o.example.com", "bufferSize": 512})
    cfg = files_of(ctx)["vector.yaml"]
    if cfg.count(acks) != 2:
        fail("want acknowledgements on both destinations:\n" + cfg)
    ctx["settings"]["destinations"][1].pop("bufferSize")
    lacks(files_of(ctx)["vector.yaml"], "acknowledgements")
    ctx["settings"]["destinations"] = ctx["settings"]["destinations"][::-1]
    lacks(files_of(ctx)["vector.yaml"], "acknowledgements")
    # The OpenTelemetry sink takes them under protocol, before the buffer.
    has(sink(base(type = ["otlp"])), "        codec: otlp\n      acknowledgements:\n        enabled: true\n    buffer:\n")

def test_journal_read_across_boots():
    has(files_of(base())["vector.yaml"], "    type: journald\n    since_now: true\n    extra_args: [--merge]\n")

def test_sources_select_their_entries():
    for sources, want, unwanted in [
        (["firewall"], ['{ "firewall" } else { abort }'], ["dhcp", "addons ="]),
        (["dhcp", "dns"], ['if includes(units, "kea-dhcp4.service") || includes(units, "kea-dhcp6.service") { "dhcp" } else if includes(units, "unbound.service") { "dns" } else { abort }'], ["firewall", "addons ="]),
        (["andaru"], ['includes(["andaru","andaru-engine","andaru-web","andaru-outbound","andaru-metrics","andaru-update-check"], .SYSLOG_IDENTIFIER) { "andaru" }'], ["addons ="]),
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
    has(sink(base(authentication = ["basic"], user = 'a"b\\c: #d', credential = ["credential1"])), 'user: "a\\"b\\\\c: #d"')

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

def test_refuses_ca_without_tls_or_pem():
    ca = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    refused(base(address = "http://h.example.com", ca = ca), "/destinations/0/ca", "caNeedsTls")
    refused(base(type = ["vector"], address = "v.example.com:6000", tls = False, ca = ca), "/destinations/0/ca", "caNeedsTls")
    refused(base(ca = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), "/destinations/0/ca", "caNotPem")
    refused(base(ca = "-----BEGIN CERTIFICATE-----\nAAAA\n"), "/destinations/0/ca", "caNotPem")

def test_refuses_bad_authentication():
    refused(base(type = ["vector"], address = "v.example.com:6000", authentication = ["basic"], user = "u", credential = ["credential1"]), "/destinations/0/authentication", "authNotSupported")
    refused(base(type = ["elasticsearch"], authentication = ["bearer"], credential = ["credential1"]), "/destinations/0/authentication", "bearerNotSupported")
    refused(base(authentication = ["bearer"]), "/destinations/0/credential", "credentialRequired")
    refused(base(authentication = ["bearer"], credential = ["credential2"]), "/destinations/0/credential", "credentialUnset", number = 2)
    refused(base(authentication = ["basic"], credential = ["credential1"]), "/destinations/0/user", "userRequired")
    refused(base(authentication = ["basic"], user = "", credential = ["credential1"]), "/destinations/0/user", "userRequired")

def test_errors_of_every_destination():
    ctx = base(address = "nope")
    ctx["settings"]["destinations"].append({"name": "other", "type": ["vector"], "address": "nope"})
    answer = render(ctx)
    if [e["path"] for e in answer["errors"]] != ["/destinations/0/address", "/destinations/1/address"]:
        fail("errors: %r" % answer["errors"])
