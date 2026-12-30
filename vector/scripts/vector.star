# The Vector add-on's render script: it writes vector.yaml, which reads the box's journal and sends the selected logs
# to each destination, and custom.yaml, the administrator's own Vector YAML, which Vector loads beside it.

# Andaru validates the settings against the manifest before render runs: names, enums, ranges and required fields are
# as the manifest declares them, and a string holds no line break. Render checks only what the manifest cannot say:
# addresses and rules across fields.

# Paths inside the container. A destination's secret lands in the secrets directory, and the storage at its mount path.
SECRETS_DIR = "/run/andaru/secrets"
DATA_DIR = "/var/lib/vector"

# METRICS is where Vector serves its own metrics, which the manifest's endpoint names.
METRICS = "127.0.0.1:9598"

# FIREWALL_JOURNAL is the Vector source, and so the checkpoint's directory in DATA_DIR, that reads the packets firewall
# rules log: Andaru keeps them in a journal of their own, the namespace firewall. The manifest's command deletes the
# checkpoint, when Vector starts, once vector.yaml has no such source: selected again, it starts from then on.
FIREWALL_JOURNAL = "andaru_firewall_journal"

# The Logs screen's sources (logSources in Andaru's internal/engine/logs_api.go), as the remote syslog forwarding
# matches them (syslogSources, AndaruRootIdentifiers and AndaruServices in internal/render/syslog.go): each is a VRL
# condition on a journal entry, where units holds the units the entry is about, as journalctl --unit counts them. Any
# program can claim an identifier: Andaru's entries come from root, or from the service of that name.
ANDARU_ROOT_IDENTIFIERS = ["andaru", "andaru-engine", "andaru-update-check", "andaru-update-state", "andaru-update-trial"]
ANDARU_SERVICES = ["andaru-firewall-log", "andaru-metrics", "andaru-netplane", "andaru-outbound", "andaru-web", "pfblockerng-core", "pfblockerng-outpost"]
SOURCES = [
    ("firewall", '._NAMESPACE == "firewall" && includes(units, "andaru-firewall-log.service")'),
    ("dhcp", 'includes(units, "kea-dhcp4.service") || includes(units, "kea-dhcp6.service")'),
    ("dns", 'includes(units, "unbound.service")'),
    ("andaru", '(._UID == "0" && includes(%s, .SYSLOG_IDENTIFIER)) || (includes(%s, .SYSLOG_IDENTIFIER) && ._SYSTEMD_UNIT == (string(.SYSLOG_IDENTIFIER) ?? "") + ".service")' % (
        json.encode(ANDARU_ROOT_IDENTIFIERS),
        json.encode(ANDARU_SERVICES),
    )),
    ("addons", "length(addons) > 0"),
]

# COREDUMP is systemd-coredump's message ID: its entry is about the unit that crashed.
COREDUMP = "fc2e22bc6ee647b6b90729ab34a250b1"

# OWN_UNIT is the add-on's service, as Andaru names it for this slug, and SECRET how Vector reads a file of the secrets
# directory.
OWN_UNIT = "andaru-addon-vector.service"
SECRET = "SECRET[andaru.%s]"

# MIB is a disk buffer's size unit in the settings.
MIB = 1048576

def msg(key, **args):
    """msg is a translatable message for errors: its key in i18n/en.json, below messages., and its placeholders' values."""
    m = {"i18n": "messages." + key}
    if args:
        m["args"] = args
    return m

def choice(v):
    """choice is a single-valued enum's value, or "" when it has none."""
    return v[0] if v else ""

def s(v):
    """s writes a string as a YAML scalar: JSON's quoting, which YAML reads the same."""
    return json.encode(v)

def render(ctx):
    """render turns the settings into vector.yaml and custom.yaml."""
    settings = ctx["settings"]
    # The files Andaru places for the settings. A trust reference places the CA, or a certificate and its chain, as
    # cert-<id>.crt alone; Vector names a file of the secrets directory by its base name.
    placed = {
        "ca_files": {c["id"]: c["files"].get("cert-%s.crt" % c["id"]) for c in ctx["certificates"]},
        "secret_files": {x["secret"]: x["file"].rpartition("/")[2] for x in ctx["secrets"]},
    }
    errors = []
    files = {"custom.yaml": settings.get("customConfig", "")}
    sinks = []
    destinations = settings.get("destinations", [])

    # Vector sends each entry to every sink: a sink whose buffer is full and blocks holds the journal back for all of
    # them. With one destination that loses nothing while Vector runs, as the journal keeps the entries; with more, a
    # full buffer drops its destination's newest entries, so the others keep receiving.
    when_full = "block" if len(destinations) == 1 else "drop_newest"
    for i, d in enumerate(destinations):
        sink, errs = destination(placed, d, "/destinations/%d" % i, when_full)
        errors.extend(errs)
        if sink != None:
            sinks.append(sink)
    otlp = any([choice(d["type"]) == "otlp" for d in destinations])
    secrets = any([choice(d.get("authentication")) for d in destinations])
    if errors:
        return {"files": {}, "errors": errors}

    out = ["# Written by the Vector add-on's render script from its settings.\n", "data_dir: %s\n" % DATA_DIR]
    if secrets:
        # Each credential is a file named after its stored name: Vector reads the ones the sinks name when it loads.
        # Andaru writes the value as stored, so it is read as it is: trailing whitespace may be part of a password.
        out.append("secret:\n  andaru:\n    type: directory\n    path: %s\n" % SECRETS_DIR)

    # Without a checkpoint (the first start) Vector reads from now on, as the syslog forwarding does; after
    # that it resumes from its checkpoint, in an earlier boot too, so entries written while it was stopped are sent.
    # Vector 0.63 refuses current_boot_only: false with the image's journalctl (systemd 257), whose --follow reads the
    # current boot only unless --merge is given (systemd#27696); --merge also reads the journals of other machine IDs
    # an old installation may have left, but only from the checkpoint, or the first start, on. With systemd 258 or later
    # in the image, current_boot_only: false replaces it.
    # The checkpoint moves as entries are read: a disk buffer keeps those not yet sent when Vector stops, a memory
    # buffer loses them. Acknowledgements would hold the checkpoint until the destinations have the entries, but while
    # a destination with a memory buffer is down, Vector's ordered finalizer keeps every later batch pending, even
    # batches select drops entirely, with no bound on memory; with disk buffers they would gain little.
    journald = "  %s:\n    type: journald\n    since_now: true\n    extra_args: [--merge]\n"
    journals = ["journal"]
    out.append("sources:\n" + journald % "journal")
    if "firewall" in settings["sources"]:
        # Its folder must exist when Vector starts: journalctl never sees one made later. Andaru makes it before.
        journals.append(FIREWALL_JOURNAL)
        out.append(journald % FIREWALL_JOURNAL + "    journal_namespace: firewall\n")
    out.append("  vector_metrics:\n    type: internal_metrics\n")
    out.append("transforms:\n  andaru_logs:\n    type: remap\n    inputs: [%s]\n    source: |\n" % ", ".join(journals))
    out.extend(["      %s\n" % l for l in select(settings["sources"])])
    if otlp:
        out.append("  andaru_otlp:\n    type: remap\n    inputs: [andaru_logs]\n    source: |\n")
        out.extend(["      %s\n" % l for l in OTLP_RECORD])
    out.append("sinks:\n  metrics:\n    type: prometheus_exporter\n    inputs: [vector_metrics]\n    address: %s\n" % METRICS)
    out.extend(sinks)
    files["vector.yaml"] = "".join(out)
    return {"files": files}

def select(sources):
    """select is the VRL that keeps the entries of the selected sources, each marked with its source in
    andaru_source, and drops the others. The add-ons source leaves out OWN_UNIT: Vector's own log, sent on, would grow
    with each entry it fails to send."""
    lines = [
        "units = [._SYSTEMD_UNIT]",
        'if ._PID == "1" { units = push(units, .UNIT) }',
        'if ._UID == "0" {',
        "  units = push(units, .OBJECT_SYSTEMD_UNIT)",
        '  if .MESSAGE_ID == "%s" { units = push(units, .COREDUMP_UNIT) }' % COREDUMP,
        "}",
        "units = compact(units)",
    ]
    if "addons" in sources:
        lines.append('addons = filter(units) -> |_i, u| { n = string(u) ?? ""; starts_with(n, "andaru-addon-") && ends_with(n, ".service") && n != %s }' % s(OWN_UNIT))
    branches = ["if %s { %s }" % (cond, s(name)) for name, cond in SOURCES if name in sources]
    lines.append(".andaru_source = " + " else ".join(branches) + " else { abort }")
    return lines

# OTLP_RECORD turns an entry into an OTLP log record, which the opentelemetry sink's otlp codec sends: the message as
# its body, the journal's priority as its severity, and the source, identifier and unit as attributes.
OTLP_RECORD = [
    'time = to_unix_timestamp(timestamp(.timestamp) ?? now(), unit: "nanoseconds") ?? 0',
    "priority = to_int(.PRIORITY) ?? 6",
    "severity = 9",
    "if priority <= 2 { severity = 21 } else if priority == 3 { severity = 17 } else if priority == 4 { severity = 13 } else if priority == 7 { severity = 5 }",
    'attributes = [{"key": "andaru.source", "value": {"stringValue": .andaru_source}}]',
    'if is_string(.SYSLOG_IDENTIFIER) { attributes = push(attributes, {"key": "syslog.identifier", "value": {"stringValue": .SYSLOG_IDENTIFIER}}) }',
    'if is_string(._SYSTEMD_UNIT) { attributes = push(attributes, {"key": "systemd.unit", "value": {"stringValue": ._SYSTEMD_UNIT}}) }',
    '. = {"resourceLogs": [{',
    '  "resource": {"attributes": [{"key": "host.name", "value": {"stringValue": string(.host) ?? ""}}]},',
    '  "scopeLogs": [{"scope": {"name": "andaru"}, "logRecords": [{',
    '    "timeUnixNano": time, "severityNumber": severity, "body": {"stringValue": string(.message) ?? ""}, "attributes": attributes',
    "  }]}]",
    "}]}",
]

def is_port(v):
    return v.isdigit() and len(v) <= 5 and 1 <= int(v) and int(v) <= 65535

def bad_char(v):
    """bad_char reports a character no address holds: anything but printable ASCII (a host name is written in its
    ASCII form), a quote or backslash, or a brace, which Vector would read as a template."""
    for c in v.elems():
        if ord(c) <= 32 or ord(c) >= 127 or c in "\"'{}\\":
            return True
    return False

def host_port(v):
    """host_port reports whether v is a host and port: a name or IPv4 address, or an IPv6 address in brackets."""
    host, sep, port = v.rpartition(":")
    if not sep or not host or not is_port(port) or bad_char(host) or "/" in host or "@" in host:
        return False
    if host.startswith("["):
        return host.endswith("]") and len(host) > 2
    return ":" not in host and "[" not in host and "]" not in host

def url_authority(rest):
    """url_authority is the host and port that start rest, a URL after its scheme."""
    return rest.split("/")[0].split("?")[0].split("#")[0]

def is_url(v):
    """is_url reports whether v is an http or https URL with a host and no user in it: credentials belong in the
    secret store, not in plain settings."""
    for scheme in ["http://", "https://"]:
        if v.startswith(scheme):
            authority = url_authority(v[len(scheme):])
            if authority.startswith("["):
                host = authority[:authority.find("]") + 1]
            else:
                host = authority.split(":")[0]
            return host not in ["", "[]"] and "@" not in authority and not bad_char(v)
    return False

def sink_id(name, kind, address, tls):
    """sink_id is the destination's sink, and so its disk buffer's directory, buffer/v2/<id> in DATA_DIR: its name and
    a hash of its recipient, the type, TLS and address with the host in lowercase, no default port and / for no path. A
    changed recipient starts a new, empty buffer instead of sending the logs queued for the old one; the manifest's
    command deletes, when Vector starts, the buffers whose ID neither vector.yaml nor custom.yaml mentions as a word."""
    if kind == "vector":
        recipient = address.lower()
    else:
        # is_url accepted the address, so its scheme is http:// or https:// in lowercase.
        scheme, _, rest = address.partition("://")
        authority = url_authority(rest)
        host = authority.lower().removesuffix({"http": ":80", "https": ":443"}[scheme])
        path = rest[len(authority):]
        if not path.startswith("/"):
            path = "/" + path  # no path before a query or fragment is /, as RFC 3986 section 6.2.3 normalizes
        recipient = scheme + "://" + host + path
    return "to_%s_%s" % (name, fnv1a64("%s %s %s" % (kind, tls, recipient)))

def fnv1a64(v):
    """fnv1a64 is the 64-bit FNV-1a hash of v's bytes in 16 hex digits: unlike Starlark's hash, a 32-bit polynomial,
    similar addresses do not collide."""
    h = 0xcbf29ce484222325
    for c in v.elems():
        h = ((h ^ ord(c)) * 0x100000001b3) & 0xffffffffffffffff
    x = "%x" % h
    return "0" * (16 - len(x)) + x

def destination(placed, d, p, when_full):
    """destination is the sink of destination d, at settings path p, and its errors. placed holds the CA files and
    secret file names Andaru places. when_full is what its buffer does when it is full."""
    errors = []

    def bad(field, key, **args):
        errors.append({"path": p + field, "message": msg(key, **args)})

    kind = choice(d["type"])
    name = d["name"]
    address = d["address"]
    if kind == "vector":
        if not host_port(address):
            bad("/address", "addressHostPort", address = address)
        tls = d.get("tls", True)
    else:
        if not is_url(address):
            bad("/address", "addressUrl", address = address)
        tls = address.startswith("https://")

    tls_lines = ["enabled: true"] if kind == "vector" and tls else []
    ca = d.get("ca")
    if ca:
        ca_file = placed["ca_files"].get(ca)
        if not tls:
            bad("/ca", "caNeedsTls")
        elif not ca_file:
            bad("/ca", "caUnavailable")
        else:
            tls_lines.append("ca_file: %s" % s(ca_file))

    auth_lines = []
    auth = choice(d.get("authentication"))
    if auth:
        # The row's own secret, by the stored name it holds: Andaru places none for one unset or unresolved.
        credential = (d.get("credential") or {}).get("secret", "")
        if kind == "vector":
            bad("/authentication", "authNotSupported")
        elif not tls:
            # Basic and bearer credentials are sent as they are: only TLS keeps them, and the logs, off the wire
            # (RFC 7617 section 4, RFC 6750 section 5.3).
            bad("/authentication", "authNeedsTls")
        elif auth == "bearer" and kind == "elasticsearch":
            bad("/authentication", "bearerNotSupported")
        elif not credential:
            bad("/credential", "credentialRequired")
        elif credential not in placed["secret_files"]:
            bad("/credential", "credentialUnset")
        elif auth == "basic" and not d.get("user"):
            bad("/user", "userRequired")
        else:
            secret = s(SECRET % placed["secret_files"][credential])
            if auth == "basic":
                auth_lines = ["strategy: basic", "user: %s" % s(d["user"]), "password: %s" % secret]
            else:
                auth_lines = ["strategy: bearer", "token: %s" % secret]
    if errors:
        return None, errors

    out = ["  %s:\n" % sink_id(name, kind, address, tls), "    type: %s\n" % ("opentelemetry" if kind == "otlp" else kind)]
    out.append("    inputs: [%s]\n" % ("andaru_otlp" if kind == "otlp" else "andaru_logs"))

    # The OpenTelemetry sink takes its address, authentication and TLS under protocol.
    indent = "    "
    if kind == "otlp":
        out.append("    protocol:\n      type: http\n      uri: %s\n      encoding:\n        codec: otlp\n" % s(address))
        indent = "      "
    elif kind == "vector":
        # Vector 0.63 reads a bare host:port as https: a plain one names its scheme.
        out.append("    address: %s\n" % s(address if tls else "http://" + address))
    elif kind == "elasticsearch":
        out.append("    endpoints: [%s]\n    api_version: auto\n" % s(address))
    elif kind == "loki":
        out.append("    endpoint: %s\n    encoding:\n      codec: json\n" % s(address))
        out.append('    labels:\n      source: "{{ andaru_source }}"\n      host: "{{ host }}"\n')
    else:
        out.append("    uri: %s\n    encoding:\n      codec: json\n" % s(address))
    for section, lines in [("auth", auth_lines), ("tls", tls_lines)]:
        if lines:
            out.append(indent + section + ":\n")
            out.extend([indent + "  " + l + "\n" for l in lines])
    if d.get("bufferSize"):
        out.append("    buffer:\n      type: disk\n      max_size: %d\n      when_full: %s\n" % (d["bufferSize"] * MIB, when_full))
    else:
        out.append("    buffer:\n      type: memory\n      max_events: 500\n      when_full: %s\n" % when_full)
    return "".join(out), []
