# The HAProxy add-on's scripts: render writes haproxy.cfg and the files it reads from the add-on's settings, reload
# has HAProxy's master load them, and on_event reloads it when a certificate it serves is renewed.

load("conditions.star", "CATALOG", "HTTP", "TCP", "choice", "criterion")
load("values.star", "check_options", "check_text", "has_comment", "is_name", "log_format", "one_line", "only", "q", "quote", "server_address")

# Paths inside the container. Render's files land in the settings directory.
SETTINGS_DIR = "/run/andaru/settings/"
CERT_DIR = "/run/andaru/certs/"
CONFIG = "haproxy.cfg"

# HEALTH is the health check's address, which the manifest's endpoint names.
HEALTH = "127.0.0.1:8405"

# Mozilla's server-side TLS guideline 5.7, ECDHE only: no DH parameters are needed, and none are written. The profiles
# differ only in their lowest TLS version.
TLS_CURVES = "X25519:prime256v1:secp384r1"
TLS_CIPHERS = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
TLS_CIPHERSUITES = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
TLS_MIN_VERSION = {"intermediate": "TLSv1.2", "modern": "TLSv1.3"}

LOG_LEVELS = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
REDIRECT_CODES = [301, 302, 303, 307, 308]

# HAProxy 3.2's http_err_codes: the statuses it has a default error page for.
DENY_STATUSES = [200, 400, 401, 403, 404, 405, 407, 408, 410, 413, 414, 421, 422, 425, 429, 431, 500, 501, 502, 503, 504]

FRONTEND_TYPES = ["http", "https", "tcp", "tcp-tls"]
RULE_LISTS = [("httpRules", HTTP), ("tcpRules", TCP)]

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

def single_line(g, path, s, check = one_line):
    err = check(s)
    if err != None:
        bad(g, path, err)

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

def seconds(g, path, value, default):
    v = value or default
    if v < 1 or v > 86400:
        bad(g, path, "must be 1 to 86400 seconds")
    return v

def generate(g):
    s = g["s"]
    timeout_connect = seconds(g, "/timeoutConnect", s.get("timeoutConnect"), 5)
    timeout_client = seconds(g, "/timeoutClient", s.get("timeoutClient"), 30)
    timeout_server = seconds(g, "/timeoutServer", s.get("timeoutServer"), 30)
    log_level = choice(s.get("logLevel")) or "info"
    tls_profile = choice(s.get("tlsProfile")) or "intermediate"
    max_connections = s.get("maxConnections", 0)
    if log_level not in LOG_LEVELS:
        bad(g, "/logLevel", "%s is not a log level" % q(log_level))
    if tls_profile not in TLS_MIN_VERSION:
        bad(g, "/tlsProfile", "%s is not intermediate or modern" % q(tls_profile))
        tls_profile = "intermediate"
    if max_connections < 0:
        bad(g, "/maxConnections", "must not be negative")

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
    line(g, "timeout connect %ds" % timeout_connect)
    line(g, "timeout client %ds" % timeout_client)
    line(g, "timeout server %ds" % timeout_server)
    text(g, "/customDefaults", s.get("customDefaults"))

    # The health check Andaru polls: answered by HAProxy itself, and not logged.
    g["out"].append("\nfrontend _health\n")
    line(g, "mode http")
    line(g, "no log")
    line(g, "bind %s" % HEALTH)
    line(g, "http-request return status 200")

    for i, b in enumerate(s.get("backends", [])):
        p = "/backends/%d" % i
        mode = choice(b.get("mode"))
        if not is_name(b.get("name")):
            bad(g, p + "/name", "%s is not a valid name" % q(b.get("name")))
        elif b["name"] in g["backends"]:
            bad(g, p + "/name", "%s is used twice" % q(b["name"]))
        if mode not in [HTTP, TCP]:
            bad(g, p + "/mode", "%s is not http or tcp" % q(mode))
        g["backends"][b.get("name")] = mode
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
    by_name = {}
    for i, f in enumerate(fronts):
        p = "/frontends/%d" % i
        if not is_name(f.get("name")):
            bad(g, p + "/name", "%s is not a valid name" % q(f.get("name")))
        elif f["name"] in by_name:
            bad(g, p + "/name", "%s is used twice" % q(f["name"]))
        by_name[f.get("name")] = i
        if choice(f.get("type")) not in FRONTEND_TYPES:
            bad(g, p + "/type", "%s is not http, https, tcp or tcp-tls" % q(choice(f.get("type"))))

    # A shared frontend joins its primary: one HAProxy frontend each.
    members = {}
    listeners = {}
    for i, f in enumerate(fronts):
        p = "/frontends/%d" % i
        ftype = choice(f.get("type"))
        if not f.get("shared"):
            members[f.get("name")] = [i] + members.get(f.get("name"), [])
            for j, b in enumerate(f.get("binds", [])):
                other = listeners.get(b.get("port"))
                if other == f.get("name"):
                    bad(g, "%s/binds/%d/port" % (p, j), "port %s is bound twice by this frontend" % q(b.get("port")))
                elif other != None:
                    bad(g, "%s/binds/%d/port" % (p, j), "port %s is already bound by %s; make one frontend shared" % (q(b.get("port")), other))
                listeners[b.get("port")] = f.get("name")
            continue
        pi = by_name.get(f.get("primary"))
        if pi == None:
            bad(g, p + "/primary", "no frontend %s" % q(f.get("primary")))
            continue
        primary = fronts[pi]
        if primary.get("shared"):
            bad(g, p + "/primary", "%s is shared itself" % q(f["primary"]))
        elif choice(primary.get("type")) != ftype:
            bad(g, p + "/primary", "%s is %s, not %s" % (q(f["primary"]), choice(primary.get("type")), ftype))
        elif any([f.get(k) for k in ["binds", "tlsProfile", "timeoutClient", "defaultBackend", "bindOptions", "tlsOptions", "hsts", "hstsMaxAge", "http2", "forwardedFor", "redirectToHttps"]]):
            bad(g, p, "a shared frontend takes its binds, TLS and HTTP options, timeouts and default backend from its primary")
        else:
            members[f["primary"]] = members.get(f["primary"], []) + [i]
    for list_name, kind in RULE_LISTS:
        names = {}
        for i, r in enumerate(g["s"].get(list_name, [])):
            # Rule names name the ACLs, and HAProxy joins ACLs of the same name.
            if not is_name(r.get("name")) or r["name"] in names:
                bad(g, "/%s/%d/name" % (list_name, i), "%s is not a valid, unique name" % q(r.get("name")))
            names[r.get("name")] = True
            fi = by_name.get(r.get("frontend"))
            if fi == None:
                bad(g, "/%s/%d/frontend" % (list_name, i), "no frontend %s" % q(r.get("frontend")))
            elif kind_of(choice(fronts[fi].get("type"))) != kind:
                bad(g, "/%s/%d/frontend" % (list_name, i), "%s is a %s frontend" % (q(r["frontend"]), choice(fronts[fi].get("type"))))
    for f in fronts:
        if not f.get("shared") and choice(f.get("type")) in FRONTEND_TYPES:
            frontend(g, members[f.get("name")])

def certificate_bundle(g, path, c):
    """certificate_bundle is the path of a certificate's bundle (certificate, chain and key), as Andaru places it."""
    cid = c.get("certificate")
    files = g["certs"].get(cid)
    if files == None:
        bad(g, path, "certificate %s is not available" % q(cid))
        return None
    name = "cert-%s.pem" % cid
    bundle = files.get(name, "")
    if bundle != CERT_DIR + name or not only(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", 1, 255):
        bad(g, path, "bundle %s is not a file in %s" % (q(bundle), CERT_DIR))
        return None
    return bundle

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
        lines = []
        for mi in members:
            for j, c in enumerate(fronts[mi].get("certificates", [])):
                cp = "/frontends/%d/certificates/%d" % (mi, j)
                bundle = certificate_bundle(g, cp + "/certificate", c)
                single_line(g, cp + "/custom", c.get("custom", ""))
                l = (bundle or "") + optional(c.get("custom"))
                if bundle and l not in lines:
                    lines.append(l)
        if not lines:
            bad(g, p + "/certificates", "a %s frontend needs a certificate" % ftype)
        name = "crt-%s.lst" % f.get("name")
        g["files"][name] = "\n".join(lines) + "\n"
        crt_list = " ssl crt-list " + SETTINGS_DIR + name
        profile = choice(f.get("tlsProfile"))
        if profile:
            if profile not in TLS_MIN_VERSION:
                bad(g, p + "/tlsProfile", "%s is not intermediate or modern" % q(profile))
            else:
                tls += " ssl-min-ver " + TLS_MIN_VERSION[profile]
        single_line(g, p + "/tlsOptions", f.get("tlsOptions", ""), check_options)
        tls += optional(f.get("tlsOptions"))
    else:
        for mi in members:
            if fronts[mi].get("certificates"):
                bad(g, "/frontends/%d/certificates" % mi, "a %s frontend does not terminate TLS" % ftype)
    if not f.get("binds"):
        bad(g, p + "/binds", "at least one bind is required")
    single_line(g, p + "/bindOptions", f.get("bindOptions", ""), check_options)
    quic, tcp_places = [], {}
    for j, b in enumerate(f.get("binds", [])):
        bp = "%s/binds/%d" % (p, j)
        port = g["ports"].get(b.get("port"))
        single_line(g, bp + "/custom", b.get("custom", ""))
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
            options = crt_list + " alpn h3" + tls
            quic.append(port)
        else:
            for place in port.get("listen", []):
                tcp_places[place] = True
            address = ",".join(fds)
            options = crt_list
            if ftype == "https":
                options += " alpn h2,http/1.1" if f.get("http2") else " alpn http/1.1"
            options += tls
        line(g, "bind %s%s%s%s" % (address, options, optional(f.get("bindOptions")), optional(b.get("custom"))))
    if f.get("timeoutClient"):
        line(g, "timeout client %ds" % seconds(g, p + "/timeoutClient", f["timeoutClient"], 0))
    if kind == HTTP and f.get("forwardedFor"):
        line(g, "option forwardfor")
    if ftype == "https" and f.get("hsts"):
        # max-age=0 would tell browsers to forget HSTS.
        if f.get("hstsMaxAge", 0) < 1:
            bad(g, p + "/hstsMaxAge", "must be at least 1 second")
        line(g, "http-response set-header Strict-Transport-Security \"max-age=%d\"" % f.get("hstsMaxAge", 0))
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
    where = {"kind": kind, "frontend_type": ftype, "backends": g["backends"], "list": lambda lines: write_list(g, lines)}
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
        if g["backends"].get(default) != kind:
            bad(g, p + "/defaultBackend", "no %s backend %s" % (kind, q(default)))
        line(g, "default_backend %s" % default)
    for mi in members:
        text(g, "/frontends/%d/custom" % mi, fronts[mi].get("custom"))

def action(g, p, kind, r):
    """action is a rule's action line, or None on an error, which it reports."""
    a = choice(r.get("action"))
    if a == "useBackend":
        if g["backends"].get(r.get("backend")) != kind:
            bad(g, p + "/backend", "no %s backend %s" % (kind, q(r.get("backend"))))
            return None
        return "use_backend " + r["backend"]
    if a == "custom":
        custom = r.get("custom", "")
        err = "a custom action needs its line" if custom == "" else one_line(custom) or check_text(custom)

        # The conditions follow as its if: a comment would drop them, and the rule would apply to everything.
        if err == None and r.get("conditions") and has_comment(custom):
            err = "a # would comment out the rule's conditions"
        if err != None:
            bad(g, p + "/custom", err)
            return None
        return custom
    if kind == TCP:
        if a == "deny":
            return "tcp-request content reject"
        if a == "allow":
            return "tcp-request content accept"
        bad(g, p + "/action", "%s is not useBackend, deny, allow or custom" % q(a))
        return None
    if a == "deny":
        status = choice(r.get("status")) or "403"
        if status not in [str(s) for s in DENY_STATUSES]:
            bad(g, p + "/status", "%s is not one of %s" % (q(status), ", ".join([str(s) for s in DENY_STATUSES])))
            return None
        return "http-request deny deny_status " + status
    if a == "allow":
        return "http-request allow"
    if a == "redirect":
        code = choice(r.get("code")) or "302"
        if code not in [str(c) for c in REDIRECT_CODES]:
            bad(g, p + "/code", "%s is not 301, 302, 303, 307 or 308" % q(code))
            return None
        if not r.get("location"):
            bad(g, p + "/location", "a redirect needs a location")
            return None
        loc, err = log_format(r["location"])
        if err != None:
            bad(g, p + "/location", err)
            return None
        return "http-request redirect location %s code %s" % (loc, code)
    if a == "setHeader":
        name = r.get("headerName", "")
        if not only(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!%&*+.^_|~-"):
            bad(g, p + "/headerName", "%s is not a valid header name" % q(name))
            return None
        v, err = log_format(r.get("headerValue", ""))
        if err != None:
            bad(g, p + "/headerValue", err)
            return None
        return "http-request set-header " + name + " " + v
    bad(g, p + "/action", "%s is not useBackend, deny, redirect, setHeader, allow or custom" % q(a))
    return None

def backend(g, p, b):
    mode = choice(b.get("mode"))
    g["out"].append("\nbackend %s\n" % b.get("name"))
    line(g, "mode %s" % mode)
    balance = choice(b.get("balance")) or "roundrobin"
    if balance not in ["roundrobin", "leastconn", "source"]:
        bad(g, p + "/balance", "%s is not roundrobin, leastconn or source" % q(balance))
    line(g, "balance %s" % balance)
    check = ""
    health = choice(b.get("healthCheck"))
    if health == "tcp":
        check = " check"
    elif health == "http":
        if mode != HTTP:
            bad(g, p + "/healthCheck", "an HTTP health check needs an http backend")
        path = b.get("checkPath") or "/"
        word, err = quote(path)
        if not path.startswith("/"):
            bad(g, p + "/checkPath", "must start with /")
        elif err != None:
            bad(g, p + "/checkPath", err)
        status = b.get("expectStatus") or 200
        if status < 100 or status > 599:
            bad(g, p + "/expectStatus", "must be 100 to 599")
        line(g, "option httpchk")
        line(g, "http-check send meth GET uri %s" % word)
        line(g, "http-check expect status %d" % status)
        check = " check"
    elif health not in ["", "none"]:
        bad(g, p + "/healthCheck", "%s is not none, tcp or http" % q(health))
    stickiness = choice(b.get("stickiness"))
    if stickiness == "cookie":
        if mode != HTTP:
            bad(g, p + "/stickiness", "cookie stickiness needs an http backend")
        line(g, "cookie SERVERID insert indirect nocache")
    elif stickiness == "source":
        line(g, "stick-table type ipv6 size 1m expire 30m")
        line(g, "stick on src")
    elif stickiness not in ["", "none"]:
        bad(g, p + "/stickiness", "%s is not none, cookie or source" % q(stickiness))
    single_line(g, p + "/serverOptions", b.get("serverOptions", ""), check_options)
    seen = {}
    for i, s in enumerate(b.get("servers", [])):
        sp = "%s/servers/%d" % (p, i)
        if not is_name(s.get("name")) or s["name"] in seen:
            bad(g, sp + "/name", "%s is not a valid, unique name" % q(s.get("name")))
        seen[s.get("name")] = True
        addr, host, err = server_address(s.get("address"))
        if err != None:
            bad(g, sp + "/address", err)
            continue
        port = s.get("port", 0)
        if port < 1 or port > 65535:
            bad(g, sp + "/port", "must be 1 to 65535")
        l = "server %s %s:%d" % (s["name"], addr, port)
        if host:
            # Resolved again while HAProxy runs: a name that did not resolve at start comes back.
            l += " resolvers default"
        l += check
        if "weight" in s:
            if s["weight"] < 0 or s["weight"] > 256:
                bad(g, sp + "/weight", "must be 0 to 256")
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
        elif tls != "":
            bad(g, sp + "/tls", "%s is not verify or no-verify" % q(tls))

        # Health checks do not use sni.
        if tls != "" and host and check != "":
            l += " check-sni " + addr
        single_line(g, sp + "/custom", s.get("custom", ""))
        line(g, l + optional(b.get("serverOptions")) + optional(s.get("custom")))
    text(g, p + "/custom", b.get("custom"))
