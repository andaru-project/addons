package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/addons/haproxy/acl"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// render joins generated files into one text, by path.
func render(files map[string]string) string {
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var b strings.Builder
	for _, p := range paths {
		b.WriteString("==> " + p + " <==\n" + files[p])
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	for _, name := range []string{"http", "tcp"} {
		t.Run(name, func(t *testing.T) {
			s, err := LoadSettings(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			files, err := Generate(s)
			if err != nil {
				t.Fatal(err)
			}
			got, golden := render(files), filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("generated files differ from %s (go test -update rewrites it):\n%s", golden, got)
			}
		})
	}
}

func TestListsAreWrittenOnceAndWithoutDNS(t *testing.T) {
	s, err := LoadSettings("testdata/http")
	if err != nil {
		t.Fatal(err)
	}
	files, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	var lists []string
	for p := range files {
		if strings.HasPrefix(p, listDir) {
			lists = append(lists, p)
		}
	}
	// admin-lan and office use the same networks: one file.
	if len(lists) != 1 {
		t.Fatalf("list files %q, want one", lists)
	}
	cfg := files[ConfigPath]
	if n := strings.Count(cfg, "-f "+lists[0]); n != 2 {
		t.Errorf("%s is loaded %d times, want 2", lists[0], n)
	}
	for _, l := range strings.Split(cfg, "\n") {
		if strings.Contains(l, " -f ") && !strings.Contains(l, " -n -f ") {
			t.Errorf("a list loaded without -n: %s", l)
		}
	}
	for _, bad := range []string{"nbthread", "dh-param"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("configuration has %s", bad)
		}
	}
}

func base() Settings {
	return Settings{
		Frontends: []Frontend{
			{Name: "site", Type: "https", Binds: []Bind{{Address: "*", Port: 443}}, DefaultBackend: "app",
				Certificates: []Certificate{{Certificate: CertificateRef{ID: "c", Bundle: "/run/andaru/certs/c.pem"}}}},
			{Name: "raw", Type: "tcp", Binds: []Bind{{Address: "*", Port: 22}}, DefaultBackend: "ssh"},
		},
		HTTPRules: []Rule{{Name: "r", Frontend: "site", Action: "deny"}},
		Backends: []Backend{
			{Name: "app", Mode: "http", Servers: []Server{{Name: "s", Address: "192.0.2.1", Port: 80}}},
			{Name: "ssh", Mode: "tcp", Servers: []Server{{Name: "s", Address: "192.0.2.2", Port: 22}}},
		},
	}
}

func TestCustomTextIsWrittenAsGiven(t *testing.T) {
	s := base()
	s.General.CustomGlobal = "tune.ssl.cachesize 1000\n"
	s.General.CustomDefaults = "  option redispatch"
	s.Frontends[0].Custom = "http-request set-var(txn.a) str('x y')\n# backend is a word here"
	s.Frontends[0].BindOptions = "tfo # a comment"
	s.Frontends[0].TLSOptions = "allow-0rtt"
	s.Frontends[0].Binds[0].Custom = "name main"
	s.Frontends[0].Certificates[0].Custom = "[ocsp-update on] *.example.com"
	s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "custom", Custom: `http-request return status 200 content-type text/plain string "ok"`,
		Conditions: nil}
	s.Backends[0].Custom = "retries 5"
	s.Backends[0].ServerOptions = "inter 3s"
	s.Backends[0].Servers[0].Custom = "maxconn 10"
	files, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	cfg := files[ConfigPath]
	for _, want := range []string{
		"\ttune.ssl.cachesize 1000\n",
		"\t  option redispatch\n",
		"\thttp-request set-var(txn.a) str('x y')\n\t# backend is a word here\n",
		"tfo # a comment name main\n",
		" allow-0rtt tfo",
		"\thttp-request return status 200 content-type text/plain string \"ok\"\n",
		"\tretries 5\n",
		"server s 192.0.2.1:80 inter 3s maxconn 10\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("configuration lacks %q:\n%s", want, cfg)
		}
	}
	if got := files[crtListDir+"site.lst"]; got != "/run/andaru/certs/c.pem [ocsp-update on] *.example.com\n" {
		t.Errorf("crt-list = %q", got)
	}
}

func TestRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(s *Settings)
		want   string
	}{
		// A section keyword in section text would open a section of its own.
		{"global text", func(s *Settings) { s.General.CustomGlobal = "maxconn 1\nfrontend evil" }, "/general/customGlobal: line 2 starts a frontend section"},
		{"defaults text", func(s *Settings) { s.General.CustomDefaults = "  backend x" }, "/general/customDefaults: line 1 starts a backend section"},
		{"frontend text", func(s *Settings) { s.Frontends[0].Custom = "\tlisten x" }, "/frontends/0/custom: line 1 starts a listen section"},
		{"quoted keyword", func(s *Settings) { s.Frontends[0].Custom = `"glo"'bal'` }, "starts a global section"},
		{"backend text", func(s *Settings) { s.Backends[0].Custom = "retries 1\nuserlist u" }, "/backends/0/custom: line 2 starts a userlist section"},
		{"newer section", func(s *Settings) { s.Backends[0].Custom = "crt-store x" }, "starts a crt-store section"},
		{"carriage return", func(s *Settings) { s.Backends[0].Custom = "retries 1\rfrontend x" }, "carriage returns"},
		{"custom action keyword", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "custom", Custom: "frontend x"}
		}, "starts a frontend section"},
		{"escaped keyword", func(s *Settings) { s.Frontends[0].Custom = `\x62ackend evil` }, "starts a backend section"},
		{"NUL ends the keyword", func(s *Settings) { s.Frontends[0].Custom = `"backend\x00x" evil` }, "starts a backend section"},
		{"bound twice", func(s *Settings) { s.Frontends[0].Binds = append(s.Frontends[0].Binds, Bind{Address: "::", Port: 443}) }, "port 443 overlaps another bind of this frontend"},
		{"hash ends the keyword", func(s *Settings) { s.Frontends[0].Custom = "global#x" }, "starts a global section"},
		{"vertical tab", func(s *Settings) { s.Frontends[0].Custom = "\vbackend evil" }, "vertical tabs"},
		{"form feed in an action", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "custom", Custom: "\fbackend x"}
		}, "vertical tabs"},
		{"variable", func(s *Settings) { s.General.CustomDefaults = `"${S}" evil` }, "may not start with a variable"},
		{"conditional block", func(s *Settings) { s.Frontends[0].Custom = ".if 0" }, "may not start with a variable or a conditional block"},
		// Options on one line may not break it.
		{"bind options", func(s *Settings) { s.Frontends[0].BindOptions = "tfo\nfrontend x" }, "/frontends/0/bindOptions: must be one line"},
		{"tls options", func(s *Settings) { s.Frontends[0].TLSOptions = "a\nb" }, "/frontends/0/tlsOptions: must be one line"},
		{"bind custom", func(s *Settings) { s.Frontends[0].Binds[0].Custom = "a\r" }, "/frontends/0/binds/0/custom: must be one line"},
		{"certificate custom", func(s *Settings) { s.Frontends[0].Certificates[0].Custom = "a\nb" }, "/frontends/0/certificates/0/custom: must be one line"},
		{"server options", func(s *Settings) { s.Backends[0].ServerOptions = "a\nb" }, "/backends/0/serverOptions: must be one line"},
		{"server custom", func(s *Settings) { s.Backends[0].Servers[0].Custom = "a\nb" }, "/backends/0/servers/0/custom: must be one line"},
		{"action custom", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "custom", Custom: "a\nb"}
		}, "/httpRules/0/custom: must be one line"},
		{"condition custom", func(s *Settings) {
			s.HTTPRules[0].Conditions = append(s.HTTPRules[0].Conditions, conditionCustom("src 1.2.3.4\nbackend x"))
		}, "/httpRules/0/conditions/0: custom: one line"},
		// Names and addresses.
		{"frontend name", func(s *Settings) { s.Frontends[0].Name = "site x" }, "/frontends/0/name"},
		{"backend name", func(s *Settings) { s.Backends[0].Name = "App" }, "/backends/0/name"},
		{"rule name twice", func(s *Settings) { s.HTTPRules = append(s.HTTPRules, s.HTTPRules[0]) }, "/httpRules/1/name"},
		{"bind address", func(s *Settings) { s.Frontends[0].Binds[0].Address = "0.0.0.0:80 ssl" }, "/frontends/0/binds/0/address"},
		{"bind port", func(s *Settings) { s.Frontends[0].Binds[0].Port = 70000 }, "/frontends/0/binds/0/port"},
		{"same listener twice", func(s *Settings) { s.Frontends[1].Binds[0].Port = 443 }, "/frontends/1/binds/0: * port 443 is already bound by site"},
		{"server address", func(s *Settings) { s.Backends[0].Servers[0].Address = "a b" }, "/backends/0/servers/0/address"},
		{"zoned server address", func(s *Settings) { s.Backends[0].Servers[0].Address = "fe80::1%eth0" }, "/backends/0/servers/0/address"},
		{"legacy IPv4 form", func(s *Settings) { s.Backends[0].Servers[0].Address = "010.0.0.1" }, "/backends/0/servers/0/address"},
		{"verify without a name", func(s *Settings) { s.Backends[0].Servers[0].TLS = "verify" }, "/backends/0/servers/0/tls: verify needs the server's host name"},
		{"same listener spelled otherwise", func(s *Settings) {
			s.Frontends[0].Binds[0] = Bind{Address: "::1", Port: 22}
			s.Frontends[1].Binds[0] = Bind{Address: "0:0::1", Port: 22}
		}, "already bound by site"},
		{"wildcard spelled otherwise", func(s *Settings) { s.Frontends[1].Binds[0] = Bind{Address: "0.0.0.0", Port: 443} }, "already bound by site"},
		{"IPv6 wildcard under *", func(s *Settings) { s.Frontends[1].Binds[0] = Bind{Address: "::", Port: 443} }, "already bound by site"},
		{"HSTS without a max age", func(s *Settings) { s.Frontends[0].HSTS = true }, "/frontends/0/hstsMaxAge"},
		{"deny status HAProxy has no page for", func(s *Settings) { s.HTTPRules[0].Status = 299 }, "/httpRules/0/status"},
		{"shared with HTTP options", func(s *Settings) {
			s.Frontends = append(s.Frontends, Frontend{Name: "b", Type: "https", Shared: true, Primary: "site", HSTS: true})
		}, "a shared frontend takes"},
		{"certificate outside the certs directory", func(s *Settings) {
			s.Frontends[0].Certificates[0].Certificate.Bundle = "/run/andaru/certs/../secrets/x"
		}, "/frontends/0/certificates/0/certificate"},
		{"header name", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "setHeader", HeaderName: "X a", HeaderValue: "v"}
		}, "/httpRules/0/headerName"},
		{"header value break", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "setHeader", HeaderName: "X", HeaderValue: "v\nfrontend x"}
		}, "/httpRules/0/headerValue"},
		// Kinds must match.
		{"rule on wrong kind", func(s *Settings) { s.TCPRules = []Rule{{Name: "t", Frontend: "site", Action: "deny"}} }, `/tcpRules/0/frontend: "site" is a https frontend`},
		{"backend of wrong kind", func(s *Settings) {
			s.HTTPRules[0] = Rule{Name: "r", Frontend: "site", Action: "useBackend", Backend: "ssh"}
		}, "no http backend"},
		{"default backend of wrong kind", func(s *Settings) { s.Frontends[1].DefaultBackend = "app" }, "/frontends/1/defaultBackend"},
		{"redirect in TCP", func(s *Settings) { s.TCPRules = []Rule{{Name: "t", Frontend: "raw", Action: "redirect"}} }, "/tcpRules/0/action"},
		{"certificate on plain frontend", func(s *Settings) { s.Frontends[1].Certificates = s.Frontends[0].Certificates }, "does not terminate TLS"},
		{"https without certificate", func(s *Settings) { s.Frontends[0].Certificates = nil }, "needs a certificate"},
		// Shared frontends.
		{"shared with binds", func(s *Settings) {
			s.Frontends = append(s.Frontends, Frontend{Name: "b", Type: "https", Shared: true, Primary: "site", Binds: []Bind{{Address: "*", Port: 1}}})
		}, "a shared frontend takes"},
		{"shared of other type", func(s *Settings) {
			s.Frontends = append(s.Frontends, Frontend{Name: "b", Type: "tcp", Shared: true, Primary: "site"})
		}, "is https, not tcp"},
		{"shared of shared", func(s *Settings) {
			s.Frontends = append(s.Frontends, Frontend{Name: "b", Type: "https", Shared: true, Primary: "site"},
				Frontend{Name: "c", Type: "https", Shared: true, Primary: "b"})
		}, `"b" is shared itself`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.change(&s)
			_, err := Generate(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBindAddresses(t *testing.T) {
	for in, want := range map[string]string{"*": "[::] v4v6", "0.0.0.0": "0.0.0.0", "::": "[::] v6only", "::ffff:192.0.2.1": "192.0.2.1", "2001:db8::1": "[2001:db8::1]"} {
		host, suffix, err := bindAddress(in)
		if err != nil || host+suffix != want {
			t.Errorf("bindAddress(%q) = %q, %v; want %q", in, host+suffix, err, want)
		}
	}
	// IPv4 and IPv6 wildcards on one port are separate listeners.
	s := base()
	s.Frontends[0].Binds = []Bind{{Address: "0.0.0.0", Port: 443}, {Address: "::", Port: 443}}
	if _, err := Generate(s); err != nil {
		t.Error(err)
	}
}

func TestTrailingSettingsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "general.json"), []byte(`{"timeoutClient": 10} {"timeoutClient": 60}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(dir); err == nil || !strings.Contains(err.Error(), "general.json") {
		t.Errorf("error %v, want the trailing value refused", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "general.json"), []byte(`{"timeoutClient": 10}`+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(dir); err != nil {
		t.Errorf("trailing whitespace refused: %v", err)
	}
}

func TestServerLines(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server Server
		check  string
		want   string
	}{
		// A host name is resolved again while HAProxy runs, so a name that failed at start comes back.
		{"host name", Server{Name: "s", Address: "app.example.com", Port: 80}, "", "server s app.example.com:80 resolvers default\n"},
		{"address", Server{Name: "s", Address: "192.0.2.1", Port: 80}, "", "server s 192.0.2.1:80\n"},
		{"verify", Server{Name: "s", Address: "app.example.com", Port: 443, TLS: "verify"}, "tcp",
			"server s app.example.com:443 resolvers default check ssl verify required ca-file @system-ca sni str(app.example.com) verifyhost app.example.com check-sni app.example.com\n"},
		{"no-verify keeps the name", Server{Name: "s", Address: "app.example.com", Port: 443, TLS: "no-verify"}, "tcp",
			"server s app.example.com:443 resolvers default check ssl verify none sni str(app.example.com) check-sni app.example.com\n"},
		{"no-verify by address", Server{Name: "s", Address: "192.0.2.1", Port: 443, TLS: "no-verify"}, "", "server s 192.0.2.1:443 ssl verify none\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			s.Backends[0].Servers = []Server{tc.server}
			s.Backends[0].HealthCheck = acl.Choice(tc.check)
			files, err := Generate(s)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(files[ConfigPath], "\t"+tc.want) {
				t.Errorf("configuration lacks %q:\n%s", tc.want, files[ConfigPath])
			}
		})
	}
}

func TestStrictSettings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "frontends.json"), []byte(`[{"name": "a", "type": ["http"], "port": 1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSettings(dir); err == nil || !strings.Contains(err.Error(), `unknown field "port"`) {
		t.Errorf("error %v, want the unknown field refused", err)
	}
}

func conditionCustom(s string) acl.Condition { return acl.Condition{Fetch: acl.CustomFetch, Custom: s} }
