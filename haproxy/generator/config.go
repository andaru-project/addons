package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/addons/haproxy/acl"
)

// Paths inside the container. /tmp is the container's only writable place.
const (
	ConfigPath    = "/tmp/haproxy.cfg"
	RuntimeSocket = "/tmp/haproxy.sock"
	listDir       = "/tmp/lists/"
	crtListDir    = "/tmp/crt-lists/"
	certDir       = "/run/andaru/certs/"
)

// Mozilla's server-side TLS guideline 5.7, ECDHE only: no DH parameters are needed, and none are written. The
// profiles differ only in their lowest TLS version.
const (
	tlsCurves       = "X25519:prime256v1:secp384r1"
	tlsCiphers      = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
	tlsCiphersuites = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
)

var tlsMinVersion = map[acl.Choice]string{"intermediate": "TLSv1.2", "modern": "TLSv1.3"}

// sectionKeywords are HAProxy 3.2's section keywords: REGISTER_CONFIG_SECTION and cfg_register_section in its
// sources. Custom text may not start a line with one, so it cannot open a section of its own.
var sectionKeywords = []string{
	"acme", "backend", "cache", "crt-store", "defaults", "fcgi-app", "frontend", "global", "http-errors", "listen",
	"log-forward", "log-profile", "mailers", "namespace_list", "peers", "program", "resolvers", "ring", "traces",
	"userlist", "spoe-agent", "spoe-group", "spoe-message",
}

var (
	namePattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	hostnamePattern = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	headerPattern   = regexp.MustCompile(acl.Meanings["header"].Pattern)
	numericLabel    = regexp.MustCompile(`(^|\.)[0-9]+$`)
	certPattern     = regexp.MustCompile(`^` + regexp.QuoteMeta(certDir) + `[A-Za-z0-9._-]+$`)
	logLevels       = []acl.Choice{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	redirectCodes   = []int{301, 302, 303, 307, 308}
	// HAProxy 3.2's http_err_codes: the statuses it has a default error page for.
	denyStatuses = []int{200, 400, 401, 403, 404, 405, 407, 408, 410, 413, 414, 421, 422, 425, 429, 431, 500, 501, 502, 503, 504}
)

// Generate turns settings into HAProxy's configuration and the files it reads, by path.
func Generate(s Settings) (map[string]string, error) {
	g := &gen{s: s, files: map[string]string{}, backends: map[string]string{}}
	if err := g.run(); err != nil {
		return nil, err
	}
	g.files[ConfigPath] = g.b.String()
	return g.files, nil
}

type gen struct {
	s        Settings
	b        strings.Builder
	files    map[string]string
	backends map[string]string // name: mode
	cat      *acl.Catalog
}

type pathError struct {
	path string
	err  error
}

func (e *pathError) Error() string { return e.path + ": " + e.err.Error() }

func errAt(path string, format string, a ...any) error {
	return &pathError{path, fmt.Errorf(format, a...)}
}

func (g *gen) line(format string, a ...any) { fmt.Fprintf(&g.b, "\t"+format+"\n", a...) }

func (g *gen) run() error {
	var err error
	if g.cat, err = acl.Load(); err != nil {
		return err
	}
	general := g.s.General
	general.TimeoutConnect = cmp.Or(general.TimeoutConnect, 5)
	general.TimeoutClient = cmp.Or(general.TimeoutClient, 30)
	general.TimeoutServer = cmp.Or(general.TimeoutServer, 30)
	general.LogLevel = cmp.Or(general.LogLevel, "info")
	general.TLSProfile = cmp.Or(general.TLSProfile, "intermediate")
	if !slices.Contains(logLevels, general.LogLevel) {
		return errAt("/general/logLevel", "%q is not a log level", general.LogLevel)
	}
	if tlsMinVersion[general.TLSProfile] == "" {
		return errAt("/general/tlsProfile", "%q is not intermediate or modern", general.TLSProfile)
	}
	for _, t := range []struct {
		name  string
		value int
	}{{"timeoutConnect", general.TimeoutConnect}, {"timeoutClient", general.TimeoutClient}, {"timeoutServer", general.TimeoutServer}} {
		if t.value < 1 || t.value > 86400 {
			return errAt("/general/"+t.name, "must be 1 to 86400 seconds")
		}
	}
	if general.MaxConnections < 0 {
		return errAt("/general/maxConnections", "must not be negative")
	}

	g.b.WriteString("# Written by andaru-haproxy from the add-on's settings.\n")
	g.b.WriteString("global\n")
	g.line("log stdout format raw local0 %s", general.LogLevel)
	g.line("stats socket %s mode 600 level admin", RuntimeSocket)
	if general.MaxConnections > 0 {
		g.line("maxconn %d", general.MaxConnections)
	}
	g.line("ssl-default-bind-curves %s", tlsCurves)
	g.line("ssl-default-bind-ciphers %s", tlsCiphers)
	g.line("ssl-default-bind-ciphersuites %s", tlsCiphersuites)
	g.line("ssl-default-bind-options prefer-client-ciphers no-tls-tickets ssl-min-ver %s", tlsMinVersion[general.TLSProfile])
	if err := g.text("/general/customGlobal", general.CustomGlobal); err != nil {
		return err
	}
	g.b.WriteString("\ndefaults\n")
	g.line("log global")
	g.line("option dontlognull")
	// A server whose name does not resolve at start is down, rather than keeping HAProxy from starting.
	g.line("default-server init-addr libc,none")
	g.line("timeout connect %ds", general.TimeoutConnect)
	g.line("timeout client %ds", general.TimeoutClient)
	g.line("timeout server %ds", general.TimeoutServer)
	if err := g.text("/general/customDefaults", general.CustomDefaults); err != nil {
		return err
	}

	for i, b := range g.s.Backends {
		if !namePattern.MatchString(b.Name) {
			return errAt(fmt.Sprintf("/backends/%d/name", i), "%q is not a valid name", b.Name)
		}
		if g.backends[b.Name] != "" {
			return errAt(fmt.Sprintf("/backends/%d/name", i), "%q is used twice", b.Name)
		}
		if b.Mode != acl.HTTP && b.Mode != acl.TCP {
			return errAt(fmt.Sprintf("/backends/%d/mode", i), "%q is not http or tcp", b.Mode)
		}
		g.backends[b.Name] = string(b.Mode)
	}
	if err := g.frontends(); err != nil {
		return err
	}
	for i, b := range g.s.Backends {
		if err := g.backend(fmt.Sprintf("/backends/%d", i), b); err != nil {
			return err
		}
	}
	return nil
}

// kindOf is the rule and backend kind of a frontend type.
func kindOf(frontendType acl.Choice) string {
	if frontendType == "http" || frontendType == "https" {
		return acl.HTTP
	}
	return acl.TCP
}

func terminatesTLS(frontendType acl.Choice) bool {
	return frontendType == "https" || frontendType == "tcp-tls"
}

func (g *gen) frontends() error {
	byName := map[string]int{}
	for i, f := range g.s.Frontends {
		p := fmt.Sprintf("/frontends/%d", i)
		if !namePattern.MatchString(f.Name) {
			return errAt(p+"/name", "%q is not a valid name", f.Name)
		}
		if _, dup := byName[f.Name]; dup {
			return errAt(p+"/name", "%q is used twice", f.Name)
		}
		byName[f.Name] = i
		switch f.Type {
		case "http", "https", "tcp", "tcp-tls":
		default:
			return errAt(p+"/type", "%q is not http, https, tcp or tcp-tls", f.Type)
		}
	}
	// A shared frontend joins its primary: one HAProxy frontend each.
	members := map[string][]int{}
	listeners := map[string]string{}
	for i, f := range g.s.Frontends {
		p := fmt.Sprintf("/frontends/%d", i)
		if !f.Shared {
			members[f.Name] = append([]int{i}, members[f.Name]...)
			for j, b := range f.Binds {
				host, suffix, err := bindAddress(b.Address)
				if err != nil {
					return errAt(fmt.Sprintf("%s/binds/%d/address", p, j), "%v", err)
				}
				for _, k := range listenKeys(host, suffix) {
					key := k + " " + strconv.Itoa(b.Port)
					if other := listeners[key]; other == f.Name {
						return errAt(fmt.Sprintf("%s/binds/%d", p, j), "%s port %d overlaps another bind of this frontend", b.Address, b.Port)
					} else if other != "" {
						return errAt(fmt.Sprintf("%s/binds/%d", p, j), "%s port %d is already bound by %s; make one frontend shared", b.Address, b.Port, other)
					}
					listeners[key] = f.Name
				}
			}
			continue
		}
		pi, ok := byName[f.Primary]
		switch {
		case !ok:
			return errAt(p+"/primary", "no frontend %q", f.Primary)
		case g.s.Frontends[pi].Shared:
			return errAt(p+"/primary", "%q is shared itself", f.Primary)
		case g.s.Frontends[pi].Type != f.Type:
			return errAt(p+"/primary", "%q is %s, not %s", f.Primary, g.s.Frontends[pi].Type, f.Type)
		case len(f.Binds) > 0 || f.TLSProfile != "" || f.TimeoutClient != 0 || f.DefaultBackend != "" || f.BindOptions != "" ||
			f.TLSOptions != "" || f.HSTS || f.HSTSMaxAge != 0 || f.HTTP2 || f.ForwardedFor || f.RedirectToHTTPS:
			return errAt(p, "a shared frontend takes its binds, TLS and HTTP options, timeouts and default backend from its primary")
		}
		members[f.Primary] = append(members[f.Primary], i)
	}
	for _, l := range g.ruleLists() {
		list, rules := l.path, l.rules
		names := map[string]bool{}
		for i, r := range rules {
			// Rule names name the ACLs, and HAProxy joins ACLs of the same name.
			if !namePattern.MatchString(r.Name) || names[r.Name] {
				return errAt(fmt.Sprintf("/%s/%d/name", list, i), "%q is not a valid, unique name", r.Name)
			}
			names[r.Name] = true
			fi, ok := byName[r.Frontend]
			if !ok {
				return errAt(fmt.Sprintf("/%s/%d/frontend", list, i), "no frontend %q", r.Frontend)
			}
			if kindOf(g.s.Frontends[fi].Type) != l.kind {
				return errAt(fmt.Sprintf("/%s/%d/frontend", list, i), "%q is a %s frontend", r.Frontend, g.s.Frontends[fi].Type)
			}
		}
	}
	for _, f := range g.s.Frontends {
		if !f.Shared {
			if err := g.frontend(members[f.Name]); err != nil {
				return err
			}
		}
	}
	return nil
}

type ruleList struct {
	path, kind string
	rules      []Rule
}

func (g *gen) ruleLists() []ruleList {
	return []ruleList{{"httpRules", acl.HTTP, g.s.HTTPRules}, {"tcpRules", acl.TCP, g.s.TCPRules}}
}

// frontend writes a primary frontend, merged with its shared ones (members, primary first).
func (g *gen) frontend(members []int) error {
	pi := members[0]
	f := g.s.Frontends[pi]
	p := fmt.Sprintf("/frontends/%d", pi)
	kind := kindOf(f.Type)
	fmt.Fprintf(&g.b, "\nfrontend %s\n", f.Name)
	g.line("mode %s", kind)
	g.line("option %slog", kind)

	var tlsBind string
	if terminatesTLS(f.Type) {
		var lines []string
		for _, mi := range members {
			for j, c := range g.s.Frontends[mi].Certificates {
				cp := fmt.Sprintf("/frontends/%d/certificates/%d", mi, j)
				if !certPattern.MatchString(c.Certificate.Bundle) {
					return errAt(cp+"/certificate", "bundle %q is not a file in %s", c.Certificate.Bundle, certDir)
				}
				if err := oneLine(cp+"/custom", c.Custom); err != nil {
					return err
				}
				l := strings.TrimSpace(c.Certificate.Bundle + " " + c.Custom)
				if !slices.Contains(lines, l) {
					lines = append(lines, l)
				}
			}
		}
		if len(lines) == 0 {
			return errAt(p+"/certificates", "a %s frontend needs a certificate", f.Type)
		}
		crtList := crtListDir + f.Name + ".lst"
		g.files[crtList] = strings.Join(lines, "\n") + "\n"
		tlsBind = " ssl crt-list " + crtList
		if f.Type == "https" {
			if f.HTTP2 {
				tlsBind += " alpn h2,http/1.1"
			} else {
				tlsBind += " alpn http/1.1"
			}
		}
		if f.TLSProfile != "" {
			if tlsMinVersion[f.TLSProfile] == "" {
				return errAt(p+"/tlsProfile", "%q is not intermediate or modern", f.TLSProfile)
			}
			tlsBind += " ssl-min-ver " + tlsMinVersion[f.TLSProfile]
		}
		if err := oneLine(p+"/tlsOptions", f.TLSOptions); err != nil {
			return err
		}
		tlsBind += optional(f.TLSOptions)
	} else {
		for _, mi := range members {
			if len(g.s.Frontends[mi].Certificates) > 0 {
				return errAt(fmt.Sprintf("/frontends/%d/certificates", mi), "a %s frontend does not terminate TLS", f.Type)
			}
		}
	}
	if len(f.Binds) == 0 {
		return errAt(p+"/binds", "at least one bind is required")
	}
	if err := oneLine(p+"/bindOptions", f.BindOptions); err != nil {
		return err
	}
	for j, b := range f.Binds {
		bp := fmt.Sprintf("%s/binds/%d", p, j)
		host, suffix, err := bindAddress(b.Address)
		if err != nil {
			return errAt(bp+"/address", "%v", err)
		}
		if b.Port < 1 || b.Port > 65535 {
			return errAt(bp+"/port", "must be 1 to 65535")
		}
		if err := oneLine(bp+"/custom", b.Custom); err != nil {
			return err
		}
		g.line("bind %s:%d%s%s%s%s", host, b.Port, suffix, tlsBind, optional(f.BindOptions), optional(b.Custom))
	}
	if f.TimeoutClient != 0 {
		if f.TimeoutClient < 1 || f.TimeoutClient > 86400 {
			return errAt(p+"/timeoutClient", "must be 1 to 86400 seconds")
		}
		g.line("timeout client %ds", f.TimeoutClient)
	}
	if kind == acl.HTTP && f.ForwardedFor {
		g.line("option forwardfor")
	}
	if f.Type == "https" && f.HSTS {
		// max-age=0 would tell browsers to forget HSTS.
		if f.HSTSMaxAge < 1 {
			return errAt(p+"/hstsMaxAge", "must be at least 1 second")
		}
		g.line(`http-response set-header Strict-Transport-Security "max-age=%d"`, f.HSTSMaxAge)
	}

	// Rules: the primary's, then each shared frontend's, in list order.
	l := g.ruleLists()[0]
	if kind == acl.TCP {
		l = g.ruleLists()[1]
	}
	rules, list := l.rules, l.path
	var acls, actions, useBackends []string
	clientHello := false
	for _, mi := range members {
		for i, r := range rules {
			if r.Frontend != g.s.Frontends[mi].Name {
				continue
			}
			rp := fmt.Sprintf("/%s/%d", list, i)
			var cond []string
			for j, c := range r.Conditions {
				cp := fmt.Sprintf("%s/conditions/%d", rp, j)
				criterion, err := g.cat.Criterion(c, acl.Where{Kind: kind, FrontendType: string(f.Type), Backends: g.backends, List: g.list})
				if err != nil {
					return &pathError{cp, err}
				}
				if e := g.cat.Offered(string(c.Fetch)); e != nil && e.TLS == "clienthello" {
					clientHello = true
				}
				name := fmt.Sprintf("%s-%d", r.Name, j)
				acls = append(acls, "acl "+name+" "+criterion)
				if c.Negate {
					name = "!" + name
				}
				cond = append(cond, name)
			}
			action, useBackend, err := g.action(rp, kind, r)
			if err != nil {
				return err
			}
			if len(cond) > 0 {
				action += " if " + strings.Join(cond, " ")
			}
			if useBackend {
				useBackends = append(useBackends, action)
			} else {
				actions = append(actions, action)
			}
		}
	}
	if clientHello {
		// The ClientHello must be read before a rule can match it.
		g.line("tcp-request inspect-delay 5s")
	}
	for _, l := range acls {
		g.line("%s", l)
	}
	for _, l := range actions {
		g.line("%s", l)
	}
	if clientHello {
		g.line("tcp-request content accept if { req.ssl_hello_type 1 }")
	}
	if f.Type == "http" && f.RedirectToHTTPS {
		g.line("http-request redirect scheme https code 301")
	}
	for _, l := range useBackends {
		g.line("%s", l)
	}
	if f.DefaultBackend != "" {
		if mode, ok := g.backends[f.DefaultBackend]; !ok || mode != kind {
			return errAt(p+"/defaultBackend", "no %s backend %q", kind, f.DefaultBackend)
		}
		g.line("default_backend %s", f.DefaultBackend)
	}
	for _, mi := range members {
		if err := g.text(fmt.Sprintf("/frontends/%d/custom", mi), g.s.Frontends[mi].Custom); err != nil {
			return err
		}
	}
	return nil
}

// action is a rule's action line, and whether it is a use_backend line, which HAProxy runs after the request rules.
func (g *gen) action(p, kind string, r Rule) (string, bool, error) {
	switch r.Action {
	case "useBackend":
		if mode, ok := g.backends[r.Backend]; !ok || mode != kind {
			return "", false, errAt(p+"/backend", "no %s backend %q", kind, r.Backend)
		}
		return "use_backend " + r.Backend, true, nil
	case "custom":
		if r.Custom == "" {
			return "", false, errAt(p+"/custom", "a custom action needs its line")
		}
		if err := oneLine(p+"/custom", r.Custom); err != nil {
			return "", false, err
		}
		if err := g.noSection(p+"/custom", r.Custom); err != nil {
			return "", false, err
		}
		return r.Custom, false, nil
	}
	if kind == acl.TCP {
		switch r.Action {
		case "deny":
			return "tcp-request content reject", false, nil
		case "allow":
			return "tcp-request content accept", false, nil
		}
		return "", false, errAt(p+"/action", "%q is not useBackend, deny, allow or custom", r.Action)
	}
	switch r.Action {
	case "deny":
		status := cmp.Or(r.Status, 403)
		if !slices.Contains(denyStatuses, status) {
			return "", false, errAt(p+"/status", "%d is not one of %v", status, denyStatuses)
		}
		return fmt.Sprintf("http-request deny deny_status %d", status), false, nil
	case "allow":
		return "http-request allow", false, nil
	case "redirect":
		code := cmp.Or(r.Code, 302)
		if !slices.Contains(redirectCodes, code) {
			return "", false, errAt(p+"/code", "%d is not 301, 302, 303, 307 or 308", code)
		}
		if r.Location == "" {
			return "", false, errAt(p+"/location", "a redirect needs a location")
		}
		loc, err := logFormat(r.Location)
		if err != nil {
			return "", false, errAt(p+"/location", "%v", err)
		}
		return fmt.Sprintf("http-request redirect location %s code %d", loc, code), false, nil
	case "setHeader":
		if !headerPattern.MatchString(r.HeaderName) {
			return "", false, errAt(p+"/headerName", "%q is not a valid header name", r.HeaderName)
		}
		v, err := logFormat(r.HeaderValue)
		if err != nil {
			return "", false, errAt(p+"/headerValue", "%v", err)
		}
		return "http-request set-header " + r.HeaderName + " " + v, false, nil
	}
	return "", false, errAt(p+"/action", "%q is not useBackend, deny, redirect, setHeader, allow or custom", r.Action)
}

// logFormat quotes a literal for an argument HAProxy reads as a log-format string, where % starts a sample.
func logFormat(s string) (string, error) {
	return acl.Quote(strings.ReplaceAll(s, "%", "%%"))
}

func (g *gen) backend(p string, b Backend) error {
	fmt.Fprintf(&g.b, "\nbackend %s\n", b.Name)
	g.line("mode %s", b.Mode)
	switch b.Balance {
	case "", "roundrobin", "leastconn", "source":
		g.line("balance %s", cmp.Or(b.Balance, "roundrobin"))
	default:
		return errAt(p+"/balance", "%q is not roundrobin, leastconn or source", b.Balance)
	}
	check := ""
	switch b.HealthCheck {
	case "", "none":
	case "tcp":
		check = " check"
	case "http":
		if b.Mode != acl.HTTP {
			return errAt(p+"/healthCheck", "an HTTP health check needs an http backend")
		}
		path := cmp.Or(b.CheckPath, "/")
		if !strings.HasPrefix(path, "/") {
			return errAt(p+"/checkPath", "must start with /")
		}
		q, err := acl.Quote(path)
		if err != nil {
			return errAt(p+"/checkPath", "%v", err)
		}
		status := cmp.Or(b.ExpectStatus, 200)
		if status < 100 || status > 599 {
			return errAt(p+"/expectStatus", "must be 100 to 599")
		}
		g.line("option httpchk")
		g.line("http-check send meth GET uri %s", q)
		g.line("http-check expect status %d", status)
		check = " check"
	default:
		return errAt(p+"/healthCheck", "%q is not none, tcp or http", b.HealthCheck)
	}
	switch b.Stickiness {
	case "", "none":
	case "cookie":
		if b.Mode != acl.HTTP {
			return errAt(p+"/stickiness", "cookie stickiness needs an http backend")
		}
		g.line("cookie SERVERID insert indirect nocache")
	case "source":
		g.line("stick-table type ipv6 size 1m expire 30m")
		g.line("stick on src")
	default:
		return errAt(p+"/stickiness", "%q is not none, cookie or source", b.Stickiness)
	}
	if err := oneLine(p+"/serverOptions", b.ServerOptions); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, s := range b.Servers {
		sp := fmt.Sprintf("%s/servers/%d", p, i)
		if !namePattern.MatchString(s.Name) || seen[s.Name] {
			return errAt(sp+"/name", "%q is not a valid, unique name", s.Name)
		}
		seen[s.Name] = true
		addr, host, err := serverAddress(s.Address)
		if err != nil {
			return errAt(sp+"/address", "%v", err)
		}
		if s.Port < 1 || s.Port > 65535 {
			return errAt(sp+"/port", "must be 1 to 65535")
		}
		l := fmt.Sprintf("server %s %s:%d", s.Name, addr, s.Port)
		if host {
			// Resolved again while HAProxy runs: a name that did not resolve at start comes back.
			l += " resolvers default"
		}
		l += check
		if s.Weight != nil {
			if *s.Weight < 0 || *s.Weight > 256 {
				return errAt(sp+"/weight", "must be 0 to 256")
			}
			l += fmt.Sprintf(" weight %d", *s.Weight)
		}
		if s.Backup {
			l += " backup"
		}
		if b.Stickiness == "cookie" {
			l += " cookie " + s.Name
		}
		if s.SendProxy {
			l += " send-proxy-v2"
		}
		switch s.TLS {
		case "":
		case "verify":
			// Without a name, HAProxy would accept any certificate a trusted CA signed.
			if !host {
				return errAt(sp+"/tls", "verify needs the server's host name, to check its certificate against")
			}
			l += " ssl verify required ca-file @system-ca sni str(" + s.Address + ") verifyhost " + s.Address
		case "no-verify":
			l += " ssl verify none"
			if host {
				l += " sni str(" + s.Address + ")"
			}
		default:
			return errAt(sp+"/tls", "%q is not verify or no-verify", s.TLS)
		}
		// Health checks do not use sni.
		if s.TLS != "" && host && check != "" {
			l += " check-sni " + s.Address
		}
		if err := oneLine(sp+"/custom", s.Custom); err != nil {
			return err
		}
		g.line("%s%s%s", l, optional(b.ServerOptions), optional(s.Custom))
	}
	return g.text(p+"/custom", b.Custom)
}

// bindAddress is a bind's address as HAProxy reads it, and the option it needs: "*" is any address of both
// families, 0.0.0.0 any IPv4 address and :: any IPv6 one.
func bindAddress(s string) (host, suffix string, err error) {
	if s == "*" {
		return "[::]", " v4v6", nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", "", fmt.Errorf("%q is not * or an IP address", s)
	}
	if a.Is6() && !a.Is4In6() && a.IsUnspecified() {
		return "[::]", " v6only", nil
	}
	return ipLiteral(a), "", nil
}

// listenKeys are the addresses a bind takes, as keys for finding two binds on the same address and port.
func listenKeys(host, suffix string) []string {
	if suffix == " v4v6" {
		return []string{"0.0.0.0", "[::]"}
	}
	return []string{host}
}

func serverAddress(s string) (addr string, host bool, err error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return ipLiteral(a), false, nil
	}
	// A last label of digits only is a mistyped address, which libc would read its own way (010.0.0.1 is 8.0.0.1).
	if len(s) <= 253 && hostnamePattern.MatchString(s) && !numericLabel.MatchString(s) {
		return s, true, nil
	}
	return "", false, fmt.Errorf("%q is not an IP address or host name", s)
}

func ipLiteral(a netip.Addr) string {
	if a.Is4In6() {
		return a.Unmap().String()
	}
	if a.Is6() {
		return "[" + a.String() + "]"
	}
	return a.String()
}

// list writes a list file once per distinct content and returns its path.
func (g *gen) list(lines []string) string {
	content := strings.Join(lines, "\n") + "\n"
	sum := sha256.Sum256([]byte(content))
	path := listDir + hex.EncodeToString(sum[:8]) + ".lst"
	g.files[path] = content
	return path
}

func optional(s string) string {
	if s == "" {
		return ""
	}
	return " " + s
}

// oneLine refuses a line break in options written on one generated line.
func oneLine(path, s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return errAt(path, "must be one line")
	}
	if strings.ContainsAny(s, "\v\f") {
		return errAt(path, "vertical tabs and form feeds are not allowed")
	}
	return nil
}

// text writes custom section text as given, refusing only a line that would open another section.
func (g *gen) text(path, s string) error {
	if s == "" {
		return nil
	}
	// HAProxy also splits words at vertical tabs and form feeds, which would hide a keyword from noSection.
	if strings.ContainsAny(s, "\r\v\f\x00") {
		return errAt(path, "carriage returns, vertical tabs, form feeds and NUL bytes are not allowed")
	}
	if err := g.noSection(path, s); err != nil {
		return err
	}
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		g.line("%s", l)
	}
	return nil
}

func (g *gen) noSection(path, s string) error {
	for i, l := range strings.Split(s, "\n") {
		word := firstWord(l)
		if slices.Contains(sectionKeywords, word) {
			return errAt(path, "line %d starts a %s section; custom text stays within its own section", i+1, word)
		}
		// An environment variable could hold a section keyword, and a conditional block (.if) could hide the
		// generated lines that follow.
		if strings.Contains(word, "$") || strings.HasPrefix(word, ".") {
			return errAt(path, "line %d starts with %q; a line may not start with a variable or a conditional block", i+1, word)
		}
	}
	return nil
}

// firstWord is close to a line's first word as HAProxy's parser reads it: quotes removed, backslash escapes
// decoded (none within single quotes), and ended by a space, a tab, an unquoted # or a NUL. Where it differs (\$
// outside quotes, a malformed \x), it refuses more than HAProxy, or HAProxy refuses the line itself.
func firstWord(l string) string {
	l = strings.TrimLeft(l, " \t")
	var w strings.Builder
	var quote byte
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case quote == '\'' && c != '\'':
			w.WriteByte(c)
		case c == '\'' || c == '"':
			if quote == 0 {
				quote = c
			} else if quote == c {
				quote = 0
			} else {
				w.WriteByte(c)
			}
		case quote == 0 && (c == ' ' || c == '\t' || c == '#'):
			return w.String()
		case c == '\\' && i+3 < len(l) && l[i+1] == 'x':
			if n, err := strconv.ParseUint(l[i+2:i+4], 16, 8); err == nil {
				// HAProxy compares the word as a C string: a NUL ends it.
				if n == 0 {
					return w.String()
				}
				w.WriteByte(byte(n))
				i += 3
			} else {
				w.WriteByte(c)
			}
		case c == '\\' && i+1 < len(l):
			i++
			switch e := l[i]; e {
			case 't':
				w.WriteByte('\t')
			case 'n':
				w.WriteByte('\n')
			case 'r':
				w.WriteByte('\r')
			case '\\', ' ', '#', '\'', '"', '$':
				w.WriteByte(e)
			default:
				w.WriteByte('\\')
				w.WriteByte(e)
			}
		default:
			w.WriteByte(c)
		}
	}
	return w.String()
}
