// Package acl holds the catalog of the sample fetches a rule condition may use, checked against HAProxy's own
// keyword dump, and turns a condition into the criterion of an HAProxy acl line.
package acl

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// fetches.txt is `haproxy -dKsmp -q -c -f /dev/null` from the image's HAProxy. The image build fails when it
// differs from what that HAProxy prints.
//
//go:embed fetches.txt
var dumpText string

//go:embed catalog.json
var catalogJSON []byte

// Columns of the dump's context flags.
const (
	colTCPContent  = 2 // frontend tcp-request content rule
	colHTTPRequest = 3 // frontend http-request header rule
)

// Fetch is one line of the dump.
type Fetch struct {
	Name     string
	Contexts string   // one 'Y' or '.' per column
	Args     []string // argument types
	Required int      // arguments before the first optional one
	Out      string   // output type
}

func (f Fetch) inRuleContext() bool {
	return f.Contexts[colTCPContent] == 'Y' || f.Contexts[colHTTPRequest] == 'Y'
}

var dumpLine = regexp.MustCompile(`^\[ ((?:[Y.] ){22})\] ([^(:\s]+)(?:\(([^)]*)\))?: (\S+)$`)

// ParseDump reads `haproxy -dKsmp` output.
func ParseDump(text string) (map[string]Fetch, error) {
	out := map[string]Fetch{}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "[") {
			continue
		}
		m := dumpLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("unreadable dump line %q", line)
		}
		f := Fetch{Name: m[2], Contexts: strings.ReplaceAll(m[1], " ", ""), Out: m[4]}
		if sig := m[3]; sig != "" {
			req, opt, _ := strings.Cut(sig, "[")
			for _, a := range strings.Split(req, ",") {
				if a != "" {
					f.Args = append(f.Args, a)
				}
			}
			f.Required = len(f.Args)
			for _, a := range strings.Split(strings.TrimRight(opt, "]"), ",") {
				if a != "" {
					f.Args = append(f.Args, a)
				}
			}
		}
		out[f.Name] = f
	}
	return out, nil
}

// Entry is one fetch of the catalog: offered, with the texts the settings UI shows, or excluded, with the reason.
type Entry struct {
	Name        string      `json:"name"`
	Title       string      `json:"title,omitempty"`
	Description string      `json:"description,omitempty"`
	Category    string      `json:"category,omitempty"`
	Args        []string    `json:"args,omitempty"`  // the meaning of each argument given, in order
	Match       string      `json:"match,omitempty"` // default match method
	TLS         string      `json:"tls,omitempty"`   // "terminated": needs TLS terminated here; "clienthello": needs it passed through
	Deprecated  *Deprecated `json:"deprecated,omitempty"`
	Excluded    string      `json:"excluded,omitempty"`
	Note        string      `json:"note,omitempty"`
	Of          string      `json:"of,omitempty"` // for an alias, the fetch it duplicates
	fetch       Fetch
}

type Deprecated struct {
	Note        string `json:"note,omitempty"`
	Replacement string `json:"replacement,omitempty"`
}

// Categories group the offered fetches in the UI, in this order.
var Categories = []struct{ Name, Title string }{
	{"connection", "Connection"},
	{"http", "HTTP request"},
	{"tls", "TLS terminated here"},
	{"tls-hello", "TLS passed through"},
	{"state", "Backends"},
	{"variables", "Variables"},
	{"time", "Time"},
	{"other", "Other"},
}

var exclusions = []string{"alias", "internal", "statistics", "context", "setup", "type"}

// Meaning is what an argument holds, and how a value of it is checked.
type Meaning struct {
	Title   string
	Pattern string   // the value must match it
	Options []string // or be one of these
	Integer bool
	Backend bool // names a backend
}

var Meanings = map[string]Meaning{
	"header":     {Title: "Header name", Pattern: `^[A-Za-z0-9!%&*+.^_|~-]{1,64}$`},
	"occurrence": {Title: "Occurrence", Pattern: `^-?[0-9]{1,3}$`, Integer: true},
	"cookie":     {Title: "Cookie name", Pattern: `^[A-Za-z0-9!%&*+.^_|~-]{1,64}$`},
	"param":      {Title: "URL parameter", Pattern: `^[A-Za-z0-9._~*-]{1,64}$`},
	"delimiter":  {Title: "Parameter delimiter", Options: []string{"&", ";"}},
	"variable":   {Title: "Variable name", Pattern: `^(proc|sess|txn|req|res)\.[A-Za-z0-9_.]{1,64}$`},
	"unit":       {Title: "Unit", Options: []string{"ms", "us"}},
	"backend":    {Title: "Backend", Pattern: `^[a-z][a-z0-9-]{0,31}$`, Backend: true},
	"tlv":        {Title: "TLV", Pattern: `^([0-9]{1,3}|0x[0-9A-Fa-f]{1,2}|[A-Z_]{1,32})$`},
}

var meaningPatterns = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for name, m := range Meanings {
		if m.Pattern != "" {
			out[name] = regexp.MustCompile(m.Pattern)
		}
	}
	return out
}()

// Value kinds a condition matches, from the fetch's output type.
const (
	KindAddr = "addr"
	KindInt  = "int"
	KindStr  = "str"
	KindBool = "bool"
	KindMeth = "meth"
)

// ValueKind is the kind of values a fetch's output is matched against, or "" when no condition value can match it.
// A variable's stored type is unknown, so it is matched as text.
func ValueKind(out string) string {
	switch out {
	case "addr", "ipv4", "ipv6":
		return KindAddr
	case "sint":
		return KindInt
	case "str", "any":
		return KindStr
	case "bool":
		return KindBool
	case "meth":
		return KindMeth
	}
	return ""
}

// Match methods per value kind; the first is the default.
var (
	StringMatches  = []string{"str", "beg", "end", "sub", "dir", "dom", "reg", "len"}
	IntegerMatches = []string{"eq", "ge", "gt", "le", "lt"}
	Methods        = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}
)

// Rule kinds.
const (
	HTTP = "http"
	TCP  = "tcp"
)

// Catalog is the checked catalog.
type Catalog struct {
	Entries []Entry
	byName  map[string]*Entry
}

// Load parses the embedded catalog and dump and checks one against the other.
var Load = sync.OnceValues(func() (*Catalog, error) {
	dump, err := ParseDump(dumpText)
	if err != nil {
		return nil, err
	}
	return parse(catalogJSON, dump)
})

func parse(raw []byte, dump map[string]Fetch) (*Catalog, error) {
	var doc struct {
		Fetches []Entry `json:"fetches"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	c := &Catalog{Entries: doc.Fetches, byName: map[string]*Entry{}}
	var errs []error
	for i := range c.Entries {
		e := &c.Entries[i]
		if c.byName[e.Name] != nil {
			errs = append(errs, fmt.Errorf("%s: listed twice", e.Name))
		}
		c.byName[e.Name] = e
		f, ok := dump[e.Name]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("%s: HAProxy has no such fetch", e.Name))
			continue
		case !f.inRuleContext():
			errs = append(errs, fmt.Errorf("%s: HAProxy no longer allows it in a frontend rule", e.Name))
		}
		e.fetch = f
	}
	for name, f := range dump {
		if f.inRuleContext() && c.byName[name] == nil {
			errs = append(errs, fmt.Errorf("%s: missing from the catalog; offer or exclude it", name))
		}
	}
	for i := range c.Entries {
		if e := &c.Entries[i]; e.fetch.Name != "" {
			errs = append(errs, c.checkEntry(e)...)
		}
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return c, errors.Join(errs...)
}

func (c *Catalog) checkEntry(e *Entry) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(e.Name+": "+format, a...)) }
	if e.Excluded != "" {
		if !slices.Contains(exclusions, e.Excluded) {
			bad("unknown exclusion %q", e.Excluded)
		}
		if e.Note == "" {
			bad("an excluded fetch needs a note")
		}
		if e.Title != "" || e.Description != "" || e.Category != "" || e.Args != nil || e.Match != "" || e.TLS != "" || e.Deprecated != nil {
			bad("an excluded fetch has no offer fields")
		}
		if e.Of != "" && c.Offered(e.Of) == nil {
			bad("alias of %q, which is not offered", e.Of)
		}
		return errs
	}
	if e.Title == "" || e.Description == "" {
		bad("an offered fetch needs a title and a description")
	}
	if !slices.ContainsFunc(Categories, func(c struct{ Name, Title string }) bool { return c.Name == e.Category }) {
		bad("unknown category %q", e.Category)
	}
	kind := ValueKind(e.fetch.Out)
	if kind == "" {
		bad("output type %s cannot be matched", e.fetch.Out)
	}
	if len(e.Args) < e.fetch.Required || len(e.Args) > len(e.fetch.Args) {
		bad("%d argument meanings for %d to %d arguments", len(e.Args), e.fetch.Required, len(e.fetch.Args))
	}
	for _, a := range e.Args {
		if _, ok := Meanings[a]; !ok {
			bad("unknown argument meaning %q", a)
		}
	}
	switch kind {
	case KindStr:
		if !slices.Contains(StringMatches, e.Match) {
			bad("match %q is not a string method", e.Match)
		}
	case KindInt:
		if !slices.Contains(IntegerMatches, e.Match) {
			bad("match %q is not an integer method", e.Match)
		}
	default:
		if e.Match != "" {
			bad("no match method applies to %s", e.fetch.Out)
		}
	}
	if e.TLS != "" && e.TLS != "terminated" && e.TLS != "clienthello" {
		bad("unknown tls %q", e.TLS)
	}
	if d := e.Deprecated; d != nil && c.Offered(d.Replacement) == nil {
		bad("replacement %q is not offered", d.Replacement)
	}
	if len(e.Kinds()) == 0 {
		bad("fits neither HTTP nor TCP rules")
	}
	return errs
}

// Kinds are the rule kinds an offered fetch fits: the dump's contexts, less HTTP fetches in TCP rules (HAProxy
// allows them there only for HTTP frontends) and the TLS ClientHello fetches in HTTP rules (they read raw TLS).
func (e *Entry) Kinds() []string {
	var kinds []string
	if e.fetch.Contexts[colHTTPRequest] == 'Y' && e.TLS != "clienthello" {
		kinds = append(kinds, HTTP)
	}
	if e.fetch.Contexts[colTCPContent] == 'Y' && e.Category != "http" {
		kinds = append(kinds, TCP)
	}
	return kinds
}

// Kind is the kind of values the fetch is matched against.
func (e *Entry) Kind() string { return ValueKind(e.fetch.Out) }

// Offered returns the offered entry for name, or nil.
func (c *Catalog) Offered(name string) *Entry {
	if e := c.byName[name]; e != nil && e.Excluded == "" {
		return e
	}
	return nil
}

// Choice is an enum setting with one option. Andaru stores an enum's selection as an array of option strings, so
// a choice arrives as an array of at most one; an empty one is no choice.
type Choice string

func (c *Choice) UnmarshalJSON(b []byte) error {
	var v []*string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	if v == nil || slices.Contains(v, nil) {
		return errors.New("an enum selection is an array of option strings, not null")
	}
	if len(v) > 1 {
		return fmt.Errorf("one option expected, got %d", len(v))
	}
	*c = ""
	if len(v) == 1 {
		*c = Choice(*v[0])
	}
	return nil
}

// Condition is one condition of a rule, as the settings hold it. The argument fields are named after their meaning.
type Condition struct {
	Fetch        Choice   `json:"fetch"`
	Negate       bool     `json:"negate,omitempty"`
	Header       string   `json:"header,omitempty"`
	Occurrence   *int     `json:"occurrence,omitempty"`
	Cookie       string   `json:"cookie,omitempty"`
	Param        string   `json:"param,omitempty"`
	Delimiter    Choice   `json:"delimiter,omitempty"`
	Variable     string   `json:"variable,omitempty"`
	Unit         Choice   `json:"unit,omitempty"`
	Backend      string   `json:"backend,omitempty"`
	TLV          string   `json:"tlv,omitempty"`
	StringMatch  Choice   `json:"stringMatch,omitempty"`
	IgnoreCase   bool     `json:"ignoreCase,omitempty"`
	IntegerMatch Choice   `json:"integerMatch,omitempty"`
	Strings      []string `json:"strings,omitempty"`
	Integers     []string `json:"integers,omitempty"`
	Networks     []string `json:"networks,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	Custom       string   `json:"custom,omitempty"`
}

// CustomFetch is the fetch value of a condition written as given.
const CustomFetch = "custom"

func (c Condition) arg(meaning string) string {
	switch meaning {
	case "header":
		return c.Header
	case "occurrence":
		if c.Occurrence != nil {
			return strconv.Itoa(*c.Occurrence)
		}
		return ""
	case "cookie":
		return c.Cookie
	case "param":
		return c.Param
	case "delimiter":
		return string(c.Delimiter)
	case "variable":
		return c.Variable
	case "unit":
		return string(c.Unit)
	case "backend":
		return c.Backend
	case "tlv":
		return c.TLV
	}
	return ""
}

// Where a condition is used.
type Where struct {
	Kind         string // HTTP or TCP
	FrontendType string // http, https, tcp or tcp-tls
	Backends     map[string]string
	// List returns the path of the list file holding lines; the caller writes each distinct list once.
	List func(lines []string) string
}

// Criterion is the acl line's criterion for c: the fetch, its flags and its values, each value quoted or written to
// a list file. It refuses what it cannot write safely.
func (cat *Catalog) Criterion(c Condition, w Where) (string, error) {
	if c.Fetch == CustomFetch {
		if c.Custom == "" || strings.ContainsAny(c.Custom, "\r\n\x00") {
			return "", errors.New("custom: one line of text is required")
		}
		return c.Custom, nil
	}
	e := cat.Offered(string(c.Fetch))
	if e == nil {
		return "", fmt.Errorf("fetch: %q is not offered", c.Fetch)
	}
	if !slices.Contains(e.Kinds(), w.Kind) {
		return "", fmt.Errorf("fetch: %s does not work in %s rules", c.Fetch, strings.ToUpper(w.Kind))
	}
	switch {
	case e.TLS == "terminated" && w.FrontendType != "https" && w.FrontendType != "tcp-tls":
		return "", fmt.Errorf("fetch: %s needs TLS terminated here, and a %s frontend does not terminate it", c.Fetch, w.FrontendType)
	case e.TLS == "clienthello" && w.FrontendType != "tcp":
		return "", fmt.Errorf("fetch: %s reads TLS passed through, which only a tcp frontend does", c.Fetch)
	}

	var args []string
	missing := -1
	for i, meaning := range e.Args {
		v := c.arg(meaning)
		if v == "" {
			if i < e.fetch.Required {
				return "", fmt.Errorf("%s: required by %s", meaning, c.Fetch)
			}
			if missing < 0 {
				missing = i
			}
			continue
		}
		if missing >= 0 {
			return "", fmt.Errorf("%s: needs %s too", meaning, e.Args[missing])
		}
		if err := checkArg(meaning, v, w); err != nil {
			return "", err
		}
		args = append(args, v)
	}
	expr := string(c.Fetch)
	if len(args) > 0 {
		expr += "(" + strings.Join(args, ",") + ")"
	}

	switch e.Kind() {
	case KindBool:
		if len(c.Strings)+len(c.Integers)+len(c.Networks)+len(c.Methods) > 0 {
			return "", fmt.Errorf("fetch: %s takes no values", c.Fetch)
		}
		return expr, nil
	case KindAddr:
		lines, err := networks(c.Networks)
		if err != nil {
			return "", err
		}
		return expr + " -n -f " + w.List(lines), nil
	case KindInt:
		match := cmp.Or(string(c.IntegerMatch), e.Match)
		if !slices.Contains(IntegerMatches, match) {
			return "", fmt.Errorf("integerMatch: %q is not one of %s", match, strings.Join(IntegerMatches, ", "))
		}
		if err := integers(c.Integers, match == "eq"); err != nil {
			return "", err
		}
		// -m int: an ACL keyword of the same name may parse its values otherwise (req.ssl_ver reads 3.1).
		if match != "eq" {
			return expr + " -m int " + match + " " + c.Integers[0], nil
		}
		return expr + " -m int -- " + strings.Join(c.Integers, " "), nil
	case KindMeth:
		if len(c.Methods) == 0 {
			return "", errors.New("methods: at least one is required")
		}
		for _, m := range c.Methods {
			if !slices.Contains(Methods, m) {
				return "", fmt.Errorf("methods: %q is not one of %s", m, strings.Join(Methods, ", "))
			}
		}
		return expr + " -- " + strings.Join(c.Methods, " "), nil
	}
	// KindStr
	match := cmp.Or(string(c.StringMatch), e.Match)
	if !slices.Contains(StringMatches, match) {
		return "", fmt.Errorf("stringMatch: %q is not one of %s", match, strings.Join(StringMatches, ", "))
	}
	if len(c.Strings) == 0 {
		return "", errors.New("strings: at least one is required")
	}
	flags := " -m " + match
	if c.IgnoreCase {
		flags = " -i" + flags
	}
	var values []string
	for i, s := range c.Strings {
		if match == "len" {
			if _, err := strconv.ParseUint(s, 10, 16); err != nil {
				return "", fmt.Errorf("strings/%d: a length must be a whole number", i)
			}
			values = append(values, s)
			continue
		}
		q, err := Quote(s)
		if err != nil {
			return "", fmt.Errorf("strings/%d: %w", i, err)
		}
		values = append(values, q)
	}
	return expr + flags + " -- " + strings.Join(values, " "), nil
}

func checkArg(meaning, v string, w Where) error {
	m := Meanings[meaning]
	if re := meaningPatterns[meaning]; m.Options != nil && !slices.Contains(m.Options, v) || re != nil && !re.MatchString(v) {
		return fmt.Errorf("%s: %q is not a valid %s", meaning, v, strings.ToLower(m.Title))
	}
	if m.Backend && w.Backends[v] != w.Kind {
		return fmt.Errorf("%s: no %s backend %q", meaning, w.Kind, v)
	}
	return nil
}

func networks(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("networks: at least one is required")
	}
	out := make([]string, 0, len(in))
	for i, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked().String())
		} else if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			out = append(out, a.String())
		} else {
			return nil, fmt.Errorf("networks/%d: %q is not an address or network", i, s)
		}
	}
	return out, nil
}

// IntegerValue is an integer, or with eq a range such as 1000:2000, as a condition's value.
// Values are whole numbers: HAProxy reads a leading - as the start of a range, so -5 would mean up to 5.
const IntegerValue = `^[0-9]{1,18}(:[0-9]{1,18})?$`

var (
	integerValue = regexp.MustCompile(`^[0-9]{1,18}$`)
	integerRange = regexp.MustCompile(IntegerValue)
)

func integers(in []string, ranges bool) error {
	if ranges && len(in) == 0 {
		return errors.New("integers: at least one is required")
	}
	if !ranges && len(in) != 1 {
		return errors.New("integers: exactly one is required with ge, gt, le or lt")
	}
	for i, s := range in {
		if ranges && !integerRange.MatchString(s) {
			return fmt.Errorf("integers/%d: %q is not a whole number or a range such as 1000:2000", i, s)
		}
		if !ranges && !integerValue.MatchString(s) {
			return fmt.Errorf("integers/%d: %q is not a whole number", i, s)
		}
	}
	return nil
}

// Quote writes s as one HAProxy configuration word: strongly quoted, or weakly quoted with escapes when it holds a
// single quote. Control characters and the empty string have no safe form and are refused.
func Quote(s string) (string, error) {
	// HAProxy reads an empty word as the end of the arguments, dropping the values after it.
	if s == "" {
		return "", errors.New("an empty value has no safe form")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("control character %q", r)
		}
	}
	if !strings.Contains(s, "'") {
		return "'" + s + "'", nil
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(s) + `"`, nil
}
