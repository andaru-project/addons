package acl

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatalf("the catalog does not match HAProxy's dump:\n%v", err)
	}
	return c
}

func TestCatalogMatchesDump(t *testing.T) { load(t) }

func TestDriftIsCaught(t *testing.T) {
	dump, err := ParseDump(dumpText)
	if err != nil {
		t.Fatal(err)
	}
	newFetch := dump["src"]
	newFetch.Name = "src_new"
	dump["src_new"] = newFetch
	delete(dump, "dst")
	_, err = parse(catalogJSON, dump)
	for _, want := range []string{"src_new: missing from the catalog", "dst: HAProxy has no such fetch"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}

func TestParseDump(t *testing.T) {
	d, err := ParseDump("[ . . Y Y Y Y Y Y Y Y Y . . . . . . . . . . . ] url_param([string,string,string]): str\n" +
		"[ Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y . Y ] payload_lv(integer,integer[,string]): bin\n" +
		"[ Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y Y ] act_conn: sint\n")
	if err != nil {
		t.Fatal(err)
	}
	if f := d["url_param"]; f.Required != 0 || len(f.Args) != 3 || f.Out != "str" || f.Contexts != "..YYYYYYYYY..........." {
		t.Errorf("url_param = %+v", f)
	}
	if f := d["payload_lv"]; f.Required != 2 || len(f.Args) != 3 {
		t.Errorf("payload_lv = %+v", f)
	}
	if f := d["act_conn"]; len(f.Args) != 0 || f.Contexts[0] != 'Y' {
		t.Errorf("act_conn = %+v", f)
	}
	if _, err := ParseDump("[ Y ] broken: str"); err == nil {
		t.Error("a malformed line was accepted")
	}
}

func intp(i int) *int { return &i }

func TestCriterion(t *testing.T) {
	c := load(t)
	var lists [][]string
	http := Where{Kind: HTTP, FrontendType: "https", Backends: map[string]string{"web": "http"},
		List: func(l []string) string { lists = append(lists, l); return "/tmp/lists/x.lst" }}
	tcp := http
	tcp.Kind, tcp.FrontendType = TCP, "tcp"
	for _, tc := range []struct {
		name string
		cond Condition
		w    Where
		want string
	}{
		{"default match", Condition{Fetch: "path", Strings: []string{"/api/"}}, http, `path -m beg -- '/api/'`},
		{"header with occurrence", Condition{Fetch: "req.hdr", Header: "host", Occurrence: intp(-1), StringMatch: "end", IgnoreCase: true,
			Strings: []string{".example.com"}}, http, `req.hdr(host,-1) -i -m end -- '.example.com'`},
		{"addresses go to a list", Condition{Fetch: "src", Networks: []string{"10.0.0.1/8", "2001:db8::1"}}, http, `src -n -f /tmp/lists/x.lst`},
		{"header address", Condition{Fetch: "req.hdr_ip", Header: "X-Forwarded-For", Networks: []string{"192.0.2.0/24"}}, http,
			`req.hdr_ip(X-Forwarded-For) -n -f /tmp/lists/x.lst`},
		{"integers and ranges", Condition{Fetch: "dst_port", Integers: []string{"80", "8000:8080"}}, http, `dst_port -m int -- 80 8000:8080`},
		{"comparison", Condition{Fetch: "nbsrv", Backend: "web", Integers: []string{"1"}}, http, `nbsrv(web) -m int lt 1`},
		// HAProxy's req.ssl_ver ACL keyword parses dotted versions unless the integer match is named.
		{"record version", Condition{Fetch: "req.ssl_ver", Integers: []string{"196609"}}, tcp, `req.ssl_ver -m int -- 196609`},
		{"deprecated record version", Condition{Fetch: "req_ssl_ver", IntegerMatch: "ge", Integers: []string{"196611"}}, tcp, `req_ssl_ver -m int ge 196611`},
		{"boolean", Condition{Fetch: "ssl_fc"}, http, `ssl_fc`},
		{"methods", Condition{Fetch: "method", Methods: []string{"GET", "HEAD"}}, http, `method -- GET HEAD`},
		{"length", Condition{Fetch: "path", StringMatch: "len", Strings: []string{"1"}}, http, `path -m len -- 1`},
		{"url parameter", Condition{Fetch: "url_param", Param: "id", Delimiter: ";", Strings: []string{"7"}}, http, `url_param(id,;) -m str -- '7'`},
		{"sni passthrough", Condition{Fetch: "req.ssl_sni", Strings: []string{"a.example", "b.example"}}, tcp, `req.ssl_sni -m str -- 'a.example' 'b.example'`},
		{"deprecated still works", Condition{Fetch: "req_ssl_sni", Strings: []string{"a.example"}}, tcp, `req_ssl_sni -m str -- 'a.example'`},
		{"custom verbatim", Condition{Fetch: CustomFetch, Custom: `req.hdr(x) -m reg ^a"b'$`}, http, `req.hdr(x) -m reg ^a"b'$`},
		// Hostile values stay one quoted word: no flag, comment, environment variable or line break escapes.
		{"leading dash is a value", Condition{Fetch: "path", Strings: []string{"-f", "/etc/passwd"}}, http, `path -m beg -- '-f' '/etc/passwd'`},
		{"single quote", Condition{Fetch: "path", Strings: []string{`/it's "$HOME" \x`}}, http, `path -m beg -- "/it's \"\$HOME\" \\x"`},
		{"hash and spaces", Condition{Fetch: "path", Strings: []string{"/a # b"}}, http, `path -m beg -- '/a # b'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.Criterion(tc.cond, tc.w)
			if err != nil || got != tc.want {
				t.Errorf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if len(lists) != 2 || strings.Join(lists[0], " ") != "10.0.0.0/8 2001:db8::1" {
		t.Errorf("lists = %q", lists)
	}
}

func TestCriterionRefuses(t *testing.T) {
	c := load(t)
	where := func(kind, typ string) Where {
		return Where{Kind: kind, FrontendType: typ, Backends: map[string]string{"web": "http", "ssh": "tcp"}, List: func([]string) string { return "x" }}
	}
	for _, tc := range []struct {
		name string
		cond Condition
		w    Where
		want string
	}{
		{"unknown fetch", Condition{Fetch: "nope"}, where(HTTP, "http"), "not offered"},
		{"excluded fetch", Condition{Fetch: "env"}, where(HTTP, "http"), "not offered"},
		{"HTTP fetch in TCP rule", Condition{Fetch: "path", Strings: []string{"/"}}, where(TCP, "tcp"), "does not work in TCP rules"},
		{"TLS terminated on plain http", Condition{Fetch: "ssl_fc_sni", Strings: []string{"a"}}, where(HTTP, "http"), "needs TLS terminated"},
		{"TLS terminated on passthrough", Condition{Fetch: "ssl_fc"}, where(TCP, "tcp"), "needs TLS terminated"},
		{"ClientHello on tcp-tls", Condition{Fetch: "req.ssl_sni", Strings: []string{"a"}}, where(TCP, "tcp-tls"), "passed through"},
		{"header breaks the argument list", Condition{Fetch: "req.hdr", Header: "a),b", Strings: []string{"x"}}, where(HTTP, "http"), "not a valid header name"},
		{"header starts a comment", Condition{Fetch: "req.hdr", Header: "a#b", Strings: []string{"x"}}, where(HTTP, "http"), "not a valid header name"},
		{"later argument without earlier", Condition{Fetch: "req.hdr", Occurrence: intp(1), Strings: []string{"x"}}, where(HTTP, "http"), "needs header"},
		{"required argument", Condition{Fetch: "fc_pp_tlv", Strings: []string{"x"}}, where(HTTP, "https"), "required"},
		{"unknown backend", Condition{Fetch: "nbsrv", Backend: "db", Integers: []string{"1"}}, where(HTTP, "http"), `no http backend "db"`},
		{"newline in value", Condition{Fetch: "path", Strings: []string{"/a\nfrontend x"}}, where(HTTP, "http"), "control character"},
		{"no values", Condition{Fetch: "path"}, where(HTTP, "http"), "at least one"},
		// HAProxy reads a leading - as a range: -5 would be :5.
		{"negative value", Condition{Fetch: "req.hdr_val", Header: "x", Integers: []string{"-5"}}, where(HTTP, "http"), "not a whole number"},
		{"negative threshold", Condition{Fetch: "req.hdr_val", Header: "x", IntegerMatch: "ge", Integers: []string{"-5"}}, where(HTTP, "http"), "not a whole number"},
		{"negative range", Condition{Fetch: "req.hdr_val", Header: "x", Integers: []string{"-5:5"}}, where(HTTP, "http"), "not a whole number"},
		{"backend of the other kind", Condition{Fetch: "nbsrv", Backend: "ssh", Integers: []string{"1"}}, where(HTTP, "http"), `no http backend "ssh"`},
		{"empty value", Condition{Fetch: "path", Strings: []string{"", "/admin"}}, where(HTTP, "http"), "empty value"},
		{"bad network", Condition{Fetch: "src", Networks: []string{"example.com"}}, where(HTTP, "http"), "not an address"},
		{"zoned address", Condition{Fetch: "src", Networks: []string{"fe80::1%eth0"}}, where(HTTP, "http"), "not an address"},
		{"bad integer", Condition{Fetch: "dst_port", Integers: []string{"80 || 1"}}, where(HTTP, "http"), "not a whole number"},
		{"range with comparison", Condition{Fetch: "dst_port", IntegerMatch: "ge", Integers: []string{"1:2"}}, where(HTTP, "http"), "not a whole number"},
		{"two values with comparison", Condition{Fetch: "dst_port", IntegerMatch: "ge", Integers: []string{"1", "2"}}, where(HTTP, "http"), "exactly one"},
		{"bad match", Condition{Fetch: "path", StringMatch: "found", Strings: []string{"/"}}, where(HTTP, "http"), "not one of"},
		{"bad length", Condition{Fetch: "path", StringMatch: "len", Strings: []string{"a"}}, where(HTTP, "http"), "whole number"},
		{"bad method", Condition{Fetch: "method", Methods: []string{"GET POST"}}, where(HTTP, "http"), "not one of"},
		{"values on a boolean", Condition{Fetch: "ssl_fc", Strings: []string{"1"}}, where(HTTP, "https"), "takes no values"},
		{"custom with a newline", Condition{Fetch: CustomFetch, Custom: "src 1.2.3.4\nbackend x"}, where(HTTP, "http"), "one line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.Criterion(tc.cond, tc.w)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %q, %v; want an error with %q", got, err, tc.want)
			}
		})
	}
}

func TestConditionFields(t *testing.T) {
	c := load(t)
	for _, kind := range []string{HTTP, TCP} {
		fields := c.ConditionFields(kind)
		byName := map[string]Field{}
		for _, f := range fields {
			byName[f["name"].(string)] = f
		}
		offered := map[string]Field{}
		for _, o := range byName["fetch"]["options"].([]Field) {
			offered[o["value"].(string)] = o
		}
		for i := range c.Entries {
			e := &c.Entries[i]
			fits := e.Excluded == "" && slices.Contains(e.Kinds(), kind)
			o, ok := offered[e.Name]
			if fits != ok {
				t.Errorf("%s %s: offered %v, want %v", kind, e.Name, ok, fits)
				continue
			}
			if !ok {
				continue
			}
			if o["group"] != categoryTitle(e.Category) || o["title"] != e.Title {
				t.Errorf("%s %s: option %v", kind, e.Name, o)
			}
			if (e.Deprecated != nil) != (o["deprecated"] != nil) {
				t.Errorf("%s %s: deprecated %v", kind, e.Name, o["deprecated"])
			}
			for _, a := range e.Args {
				if !slices.Contains(byName[a]["visibleWhen"].(Field)["in"].([]string), e.Name) {
					t.Errorf("%s %s: field %s is not shown for it", kind, e.Name, a)
				}
			}
		}
		if byName["fetch"]["maxItems"] != 1 || byName["stringMatch"]["maxItems"] != 1 {
			t.Errorf("%s: a single choice needs maxItems 1", kind)
		}
		if kind == TCP && byName["header"] != nil {
			t.Error("TCP rules offer a header field, but no TCP fetch takes one")
		}
		if b := byName["backend"]; b["where"].(Field)["in"].([]string)[0] != kind {
			t.Errorf("%s: backend reference %v", kind, b)
		}
	}
}

func TestChoice(t *testing.T) {
	var c struct {
		A, B Choice
	}
	if err := json.Unmarshal([]byte(`{"A": ["https"], "B": []}`), &c); err != nil || c.A != "https" || c.B != "" {
		t.Errorf("got %+v, %v", c, err)
	}
	for _, bad := range []string{`{"A": "https"}`, `{"A": ["a", "b"]}`, `{"A": null}`, `{"A": [null]}`} {
		if err := json.Unmarshal([]byte(bad), &c); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
