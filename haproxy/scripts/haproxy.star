# The HAProxy add-on's scripts: render writes haproxy.cfg and the files it reads from the add-on's settings, reload
# has HAProxy's master load them, and on_event reloads it when a certificate it serves is renewed.

load("conditions.star", "CATALOG", "HTTP", "TCP", "choice", "criterion")
load("values.star", "check_text", "has_comment", "log_format", "only", "q", "quote", "server_address")

# Andaru validates the settings against the manifest before render runs: names, enums, ranges, required fields, keys
# and references are as the manifest declares them, and a string holds no line break. Render checks only what the
# manifest cannot say: HAProxy's own rules, rules across fields, the ports and certificates in the context, and what
# could break out of its place in the configuration.

# Paths inside the container. Render's files land in the settings directory.
SETTINGS_DIR = "/run/andaru/settings/"
CONFIG = "haproxy.cfg"

# HEALTH is the health check's address, which the manifest's endpoint names.
HEALTH = "127.0.0.1:8405"

# Mozilla's server-side TLS guideline 5.7, ECDHE only: no DH parameters are needed, and none are written. The profiles
# differ only in their lowest TLS version.
TLS_CURVES = "X25519:prime256v1:secp384r1"
TLS_CIPHERS = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
TLS_CIPHERSUITES = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
TLS_MIN_VERSION = {"intermediate": "TLSv1.2", "modern": "TLSv1.3"}

# RELOADED starts the master's answer to a reload that succeeded; HAProxy's messages, which may quote settings, follow.
RELOADED = "Success=1\n--"

def reload(ctx):
    """reload has HAProxy's master load the new configuration. The master holds the inherited sockets, so it checks
    and loads it; on failure it keeps the old workers and answers Success=0 with HAProxy's messages."""
    return [socket("master", "reload\n"), expect(contains = RELOADED)]

def on_event(ctx, topic, event):
    """on_event reloads HAProxy when a certificate its settings name is renewed: the new workers read the renewed
    files, and open connections finish on the old ones."""
    if topic != "certificate/renewed" or type(event) != "dict" or type(event.get("data")) != "dict":
        return []
    cert = event["data"].get("certificateId")
    if cert not in [c["id"] for c in ctx["certificates"]]:
        return []
    return [log("Certificate %s was renewed: reloading HAProxy." % cert)] + reload(ctx)

def render(ctx):
    """render turns the settings into haproxy.cfg and the list and crt-list files it reads."""
    g = {
        "s": ctx["settings"],
        "ports": {p["name"]: p for p in ctx["ports"]},
        "certs": {c["id"]: c["files"] for c in ctx["certificates"]},
        "out": [],
        "files": {},
        "lists": {},
        "errors": [],
        "backends": {},
    }
    generate(g)
    if g["errors"]:
        return {"files": {}, "errors": g["errors"]}
    g["files"][CONFIG] = "".join(g["out"])
    return {"files": g["files"]}

def bad(g, path, message):
    g["errors"].append({"path": path, "message": message})

def line(g, text):
    g["out"].append("\t" + text + "\n")

def optional(s):
    return " " + s if s else ""

def options(g, path, s):
    """options checks options written before more text on their line: a # would comment out what follows."""
    if s and has_comment(s):
        bad(g, path, "a # here would comment out what follows on the line")

def text(g, path, s):
    """text writes custom section text as given, refusing only a line that would open another section."""
    if not s:
        return
    err = check_text(s)
    if err != None:
        bad(g, path, err)
        return
    for l in s.rstrip("\n").split("\n"):
        line(g, l)

def write_list(g, lines):
    """write_list writes a list file once per distinct content and returns its path."""
    content = "\n".join(lines) + "\n"
    if content not in g["lists"]:
        g["lists"][content] = "list-%d.lst" % (len(g["lists"]) + 1)
        g["files"][g["lists"][content]] = content
    return SETTINGS_DIR + g["lists"][content]

def generate(g):
    s = g["s"]
    log_level = choice(s.get("logLevel")) or "info"
    tls_profile = choice(s.get("tlsProfile")) or "intermediate"
    max_connections = s.get("maxConnections", 0)

    g["out"].append("# Written by the HAProxy add-on's render script from its settings.\nglobal\n")
    line(g, "log stdout format raw local0 %s" % log_level)
    if max_connections > 0:
        line(g, "maxconn %d" % max_connections)

    # An unprivileged HAProxy shares each inherited UDP socket among its connections.
    line(g, "tune.quic.socket-owner listener")
    line(g, "ssl-default-bind-curves %s" % TLS_CURVES)
    line(g, "ssl-default-bind-ciphers %s" % TLS_CIPHERS)
    line(g, "ssl-default-bind-ciphersuites %s" % TLS_CIPHERSUITES)
    line(g, "ssl-default-bind-options prefer-client-ciphers no-tls-tickets ssl-min-ver %s" % TLS_MIN_VERSION[tls_profile])
    text(g, "/customGlobal", s.get("customGlobal"))
    g["out"].append("\ndefaults\n")
    line(g, "log global")
    line(g, "option dontlognull")

    # A server whose name does not resolve at start is down, rather than keeping HAProxy from starting.
    line(g, "default-server init-addr libc,none")
    line(g, "timeout connect %ds" % s.get("timeoutConnect", 5))
    line(g, "timeout client %ds" % s.get("timeoutClient", 30))
    line(g, "timeout server %ds" % s.get("timeoutServer", 30))
    text(g, "/customDefaults", s.get("customDefaults"))

    # The health check Andaru polls: answered by HAProxy itself, and not logged.
    g["out"].append("\nfrontend _health\n")
    line(g, "mode http")
    line(g, "no log")
    line(g, "bind %s" % HEALTH)
    line(g, "http-request return status 200")

    g["backends"] = {b["name"]: choice(b["mode"]) for b in s.get("backends", [])}
    frontends(g)
    for i, b in enumerate(s.get("backends", [])):
        backend(g, "/backends/%d" % i, b)

def kind_of(frontend_type):
    """kind_of is the rule and backend kind of a frontend type."""
    return HTTP if frontend_type in ["http", "https"] else TCP

def terminates_tls(frontend_type):
    return frontend_type in ["https", "tcp-tls"]

def frontends(g):
    fronts = g["s"].get("frontends", [])
    by_name = {f["name"]: i for i, f in enumerate(fronts)}

    # A shared frontend joins its primary: one HAProxy frontend each.
    members = {}
    listeners = {}
    for i, f in enumerate(fronts):
        p = "/frontends/%d" % i
        if not f.get("shared"):
            members[f["name"]] = [i] + members.get(f["name"], [])

            # Two frontends on one port would be two HAProxy frontends on one socket.
            for j, b in enumerate(f.get("binds", [])):
                other = listeners.get(b["port"])
                if other != None:
                    bad(g, "%s/binds/%d/port" % (p, j), "port %s is already bound by %s; make one frontend shared" % (q(b["port"]), other))
                listeners[b["port"]] = f["name"]
            continue
        primary = fronts[by_name[f["primary"]]]
        if primary.get("shared"):
            bad(g, p + "/primary", "%s is shared itself" % q(f["primary"]))
        elif primary["type"] != f["type"]:
            bad(g, p + "/primary", "%s is %s, not %s" % (q(f["primary"]), choice(primary["type"]), choice(f["type"])))
        else:
            members[f["primary"]] = members.get(f["primary"], []) + [i]
    for f in fronts:
        if not f.get("shared"):
            frontend(g, members[f["name"]])

def frontend(g, members):
    """frontend writes a primary frontend, merged with its shared ones (members, primary first)."""
    fronts = g["s"]["frontends"]
    pi = members[0]
    f = fronts[pi]
    p = "/frontends/%d" % pi
    ftype = choice(f.get("type"))
    kind = kind_of(ftype)
    g["out"].append("\nfrontend %s\n" % f.get("name"))
    line(g, "mode %s" % kind)
    line(g, "option %slog" % kind)

    tls = ""
    crt_list = ""
    if terminates_tls(ftype):
        lines, unplaced = [], False
        for mi in members:
            for j, c in enumerate(fronts[mi].get("certificates", [])):
                # Each certificate's bundle (certificate, chain and key), as Andaru places a listed certificate. One
                # whose key is not resolved yet is not placed, and Andaru reports it.
                cid = c["certificate"]
                if cid not in g["certs"]:
                    bad(g, "/frontends/%d/certificates/%d/certificate" % (mi, j), "certificate %s is not available yet" % q(cid))
                    unplaced = True
                    continue
                l = g["certs"][cid]["cert-%s.pem" % cid] + optional(c.get("custom"))
                if l not in lines:
                    lines.append(l)

        # The primary's and its shared frontends' certificates together: a shared frontend may bring none.
        if not lines and not unplaced:
            bad(g, p + "/certificates", "a %s frontend needs a certificate, on it or a shared frontend" % ftype)
        name = "crt-%s.lst" % f.get("name")
        g["files"][name] = "\n".join(lines) + "\n"
        crt_list = " ssl crt-list " + SETTINGS_DIR + name
        profile = choice(f.get("tlsProfile"))
        if profile:
            tls += " ssl-min-ver " + TLS_MIN_VERSION[profile]
        options(g, p + "/tlsOptions", f.get("tlsOptions"))
        tls += optional(f.get("tlsOptions"))
    options(g, p + "/bindOptions", f.get("bindOptions"))
    quic, tcp_places = [], {}
    for j, b in enumerate(f.get("binds", [])):
        bp = "%s/binds/%d" % (p, j)
        port = g["ports"].get(b["port"])
        if port == None:
            bad(g, bp + "/port", "no port %s; add it to the add-on's ports" % q(b.get("port")))
            continue
        fds = port.get("fd", "").split(",")
        if not all([fd.startswith("fd@") and only(fd[3:], "0123456789", 1, 5) for fd in fds]):
            bad(g, bp + "/port", "port %s has no listening socket; choose where it listens" % q(b["port"]))
            continue
        if port["protocol"] == "udp":
            # QUIC: HTTP/3 on the UDP port, with the same certificates.
            if ftype != "https":
                bad(g, bp + "/port", "%s is a UDP port, which serves HTTP/3 and only on an https frontend" % q(b["port"]))
                continue
            address = ",".join(["quic+" + fd for fd in fds])
            bind_options = crt_list + " alpn h3" + tls
            quic.append(port)
        else:
            for place in port.get("listen", []):
                tcp_places[place] = True
            address = ",".join(fds)
            bind_options = crt_list
            if ftype == "https":
                bind_options += " alpn h2,http/1.1" if f.get("http2") else " alpn http/1.1"
            bind_options += tls
        line(g, "bind %s%s%s%s" % (address, bind_options, optional(f.get("bindOptions")), optional(b.get("custom"))))
    if f.get("timeoutClient"):
        line(g, "timeout client %ds" % f["timeoutClient"])
    if kind == HTTP and f.get("forwardedFor"):
        line(g, "option forwardfor")
    if ftype == "https" and f.get("hsts"):
        line(g, "http-response set-header Strict-Transport-Security \"max-age=%d\"" % f["hstsMaxAge"])
    # Browsers move to HTTP/3 on a UDP port number that listens everywhere the TCP ports do: alt-svc names a port on
    # the address the client already reached. Any port of a range serves it, so its first is enough; a range's other
    # numbers are not merged with another port's (shortcut: a missed advertisement, never a wrong one).
    udp_places = {}
    for port in quic:
        udp_places.setdefault(port["port"], []).extend(port.get("listen", []))
    alt_svc = ['h3=":%d"; ma=86400' % n for n in udp_places if all([place in udp_places[n] for place in tcp_places])]
    if alt_svc:
        line(g, "http-response set-header alt-svc '%s'" % ", ".join(alt_svc))

    # Rules: the primary's, then each shared frontend's, in list order.
    list_name = "httpRules" if kind == HTTP else "tcpRules"
    rules = g["s"].get(list_name, [])
    acls, actions, use_backends, allows = [], [], [], []
    client_hello = False
    where = {"frontend_type": ftype, "list": lambda lines: write_list(g, lines)}
    for mi in members:
        for i, r in enumerate(rules):
            if r.get("frontend") != fronts[mi].get("name"):
                continue
            rp = "/%s/%d" % (list_name, i)
            cond = []
            for j, c in enumerate(r.get("conditions", [])):
                crit, err = criterion(CATALOG, c, where)
                if err != None:
                    bad(g, "%s/conditions/%d" % (rp, j), err)
                    continue
                e = CATALOG["offered"].get(choice(c.get("fetch")))
                if e != None and e.get("tls") == "clienthello":
                    client_hello = True
                name = "%s-%d" % (r.get("name"), j)
                acls.append("acl " + name + " " + crit)
                cond.append("!" + name if c.get("negate") else name)
            act = action(g, rp, kind, r)
            if act == None:
                continue
            a = choice(r.get("action"))
            if kind == TCP and a == "allow":
                # Kept apart: accepting ends inspection, which the ClientHello routes may still need.
                allows.append(len(actions))
            if cond:
                act += " if " + " ".join(cond)

            # HAProxy runs use_backend lines after the request rules.
            if a == "useBackend":
                use_backends.append(act)
            else:
                actions.append(act)
    if client_hello:
        # The ClientHello must be read before a rule can match it.
        line(g, "tcp-request inspect-delay 5s")
    for l in acls:
        line(g, l)
    accept = "tcp-request content accept"
    for i, l in enumerate(actions):
        if client_hello and i in allows:
            # An allow rule waits for the ClientHello the routes read. Traffic that is not TLS (such as SSH) fails the
            # ClientHello check at once, and a client that sends nothing fails it once inspection ends: both are
            # allowed then.
            cond = l[len(accept + " if"):]
            line(g, accept + " if { req.ssl_hello_type 1 }" + cond)
            line(g, accept + " if !{ req.ssl_hello_type 1 }" + cond)
            continue
        line(g, l)
    if client_hello:
        line(g, "tcp-request content accept if { req.ssl_hello_type 1 }")
    if ftype == "http" and f.get("redirectToHttps"):
        line(g, "http-request redirect scheme https code 301")
    for l in use_backends:
        line(g, l)
    default = f.get("defaultBackend")
    if default:
        # The manifest cannot tie the backend's mode to the frontend's type.
        if g["backends"][default] != kind:
            bad(g, p + "/defaultBackend", "no %s backend %s" % (kind, q(default)))
        line(g, "default_backend %s" % default)
    for mi in members:
        text(g, "/frontends/%d/custom" % mi, fronts[mi].get("custom"))

def action(g, p, kind, r):
    """action is a rule's action line, or None on an error, which it reports."""
    a = choice(r["action"])
    if a == "useBackend":
        return "use_backend " + r["backend"]
    if a == "custom":
        custom = r["custom"]

        # The conditions follow as its if: a comment would drop them, and the rule would apply to everything.
        err = check_text(custom)
        if err == None and r.get("conditions") and has_comment(custom):
            err = "a # would comment out the rule's conditions"
        if err != None:
            bad(g, p + "/custom", err)
            return None
        return custom
    if kind == TCP:
        return "tcp-request content " + {"deny": "reject", "allow": "accept"}[a]
    if a == "deny":
        return "http-request deny deny_status " + (choice(r.get("status")) or "403")
    if a == "allow":
        return "http-request allow"
    value, field = (r["location"], "location") if a == "redirect" else (r.get("headerValue", ""), "headerValue")
    word, err = log_format(value)
    if err != None:
        bad(g, p + "/" + field, err)
        return None
    if a == "redirect":
        return "http-request redirect location %s code %s" % (word, choice(r.get("code")) or "302")
    return "http-request set-header " + r["headerName"] + " " + word

def backend(g, p, b):
    mode = choice(b.get("mode"))
    g["out"].append("\nbackend %s\n" % b.get("name"))
    line(g, "mode %s" % mode)
    line(g, "balance %s" % (choice(b.get("balance")) or "roundrobin"))
    check = ""
    health = choice(b.get("healthCheck"))
    if health == "tcp":
        check = " check"
    elif health == "http":
        if mode != HTTP:
            bad(g, p + "/healthCheck", "an HTTP health check needs an http backend")
        word, err = quote(b.get("checkPath") or "/")
        if err != None:
            bad(g, p + "/checkPath", err)
        line(g, "option httpchk")
        line(g, "http-check send meth GET uri %s" % word)
        line(g, "http-check expect status %d" % (b.get("expectStatus") or 200))
        check = " check"
    stickiness = choice(b.get("stickiness"))
    if stickiness == "cookie":
        if mode != HTTP:
            bad(g, p + "/stickiness", "cookie stickiness needs an http backend")
        line(g, "cookie SERVERID insert indirect nocache")
    elif stickiness == "source":
        line(g, "stick-table type ipv6 size 1m expire 30m")
        line(g, "stick on src")
    options(g, p + "/serverOptions", b.get("serverOptions"))
    for i, s in enumerate(b.get("servers", [])):
        sp = "%s/servers/%d" % (p, i)
        addr, host, err = server_address(s["address"])
        if err != None:
            bad(g, sp + "/address", err)
            continue
        l = "server %s %s:%d" % (s["name"], addr, s["port"])
        if host:
            # Resolved again while HAProxy runs: a name that did not resolve at start comes back.
            l += " resolvers default"
        l += check
        if "weight" in s:
            l += " weight %d" % s["weight"]
        if s.get("backup"):
            l += " backup"
        if stickiness == "cookie":
            l += " cookie " + s["name"]
        if s.get("sendProxy"):
            l += " send-proxy-v2"
        tls = choice(s.get("tls"))
        if tls == "verify":
            # Without a name, HAProxy would accept any certificate a trusted CA signed.
            if not host:
                bad(g, sp + "/tls", "verify needs the server's host name, to check its certificate against")
            l += " ssl verify required ca-file @system-ca sni str(%s) verifyhost %s" % (addr, addr)
        elif tls == "no-verify":
            l += " ssl verify none"
            if host:
                l += " sni str(%s)" % addr

        # Health checks do not use sni.
        if tls != "" and host and check != "":
            l += " check-sni " + addr
        line(g, l + optional(b.get("serverOptions")) + optional(s.get("custom")))
    text(g, p + "/custom", b.get("custom"))
