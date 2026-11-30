package acl

import "slices"

// Field is one property of the manifest's condition items. An enum with one choice has maxItems 1, since Andaru
// stores every enum's selection as an array.
type Field map[string]any

// ConditionFields are the manifest's properties of a condition of an HTTP or TCP rule: the fetch enum, one field per
// argument meaning, and the match and value fields, each shown only for the fetches that take it.
func (c *Catalog) ConditionFields(kind string) []Field {
	var offered []*Entry
	for i := range c.Entries {
		if e := &c.Entries[i]; e.Excluded == "" && slices.Contains(e.Kinds(), kind) {
			offered = append(offered, e)
		}
	}
	// Current options first, by category, then the deprecated ones.
	rank := func(e *Entry) int {
		r := slices.IndexFunc(Categories, func(c struct{ Name, Title string }) bool { return c.Name == e.Category })
		if e.Deprecated != nil {
			r += len(Categories)
		}
		return r
	}
	slices.SortStableFunc(offered, func(a, b *Entry) int { return rank(a) - rank(b) })

	var options []Field
	takes := map[string][]string{} // field name: fetches showing it
	for _, e := range offered {
		o := Field{"value": e.Name, "title": e.Title, "description": e.Description, "group": categoryTitle(e.Category)}
		switch e.TLS {
		case "terminated":
			o["description"] = e.Description + " Only on https and tcp-tls frontends, which terminate TLS."
		case "clienthello":
			o["description"] = e.Description + " Only on tcp frontends, which pass TLS through."
		}
		if e.Deprecated != nil {
			o["deprecated"] = Field{"note": e.Deprecated.Note, "replacement": e.Deprecated.Replacement}
		}
		options = append(options, o)
		for _, a := range e.Args {
			takes[a] = append(takes[a], e.Name)
		}
		switch e.Kind() {
		case KindStr:
			takes["stringMatch"] = append(takes["stringMatch"], e.Name)
		case KindInt:
			takes["integerMatch"] = append(takes["integerMatch"], e.Name)
		case KindAddr:
			takes["networks"] = append(takes["networks"], e.Name)
		case KindMeth:
			takes["methods"] = append(takes["methods"], e.Name)
		}
	}
	options = append(options, Field{"value": CustomFetch, "title": "Custom criterion", "group": "Custom",
		"description": "An ACL criterion written as given, such as req.hdr(host) -m end .example.com."})

	when := func(name string) Field { return Field{"property": "fetch", "in": takes[name]} }
	fields := []Field{
		{"name": "fetch", "type": "enum", "title": "Condition", "required": true, "maxItems": 1, "options": options},
		{"name": "negate", "type": "boolean", "title": "Negate", "default": false},
	}
	for _, a := range []string{"header", "occurrence", "cookie", "param", "delimiter", "variable", "unit", "backend", "tlv"} {
		if takes[a] == nil {
			continue
		}
		m := Meanings[a]
		f := Field{"name": a, "title": m.Title, "visibleWhen": when(a)}
		switch {
		case m.Backend:
			f["type"], f["list"] = "reference", "/backends"
			f["where"] = Field{"property": "mode", "in": []string{kind}}
		case m.Integer:
			f["type"] = "integer"
		case m.Options != nil:
			f["type"], f["options"], f["maxItems"] = "enum", enumOptions(m.Options), 1
		default:
			f["type"], f["pattern"] = "string", m.Pattern
		}
		fields = append(fields, f)
	}
	if takes["stringMatch"] != nil {
		fields = append(fields,
			Field{"name": "stringMatch", "type": "enum", "title": "Match", "maxItems": 1, "options": enumOptions(StringMatches), "visibleWhen": when("stringMatch")},
			Field{"name": "ignoreCase", "type": "boolean", "title": "Ignore case", "default": false, "visibleWhen": when("stringMatch")},
			Field{"name": "strings", "type": "string-list", "title": "Values", "visibleWhen": when("stringMatch")})
	}
	if takes["integerMatch"] != nil {
		fields = append(fields,
			Field{"name": "integerMatch", "type": "enum", "title": "Comparison", "maxItems": 1, "options": enumOptions(IntegerMatches), "visibleWhen": when("integerMatch")},
			Field{"name": "integers", "type": "string-list", "title": "Values", "pattern": IntegerValue, "visibleWhen": when("integerMatch")})
	}
	if takes["networks"] != nil {
		fields = append(fields, Field{"name": "networks", "type": "string-list", "title": "Networks", "visibleWhen": when("networks")})
	}
	if takes["methods"] != nil {
		fields = append(fields, Field{"name": "methods", "type": "enum", "title": "Methods", "options": enumOptions(Methods), "visibleWhen": when("methods")})
	}
	fields = append(fields, Field{"name": "custom", "type": "string", "title": "Criterion", "advanced": true,
		"visibleWhen": Field{"property": "fetch", "in": []string{CustomFetch}}})
	return fields
}

func categoryTitle(name string) string {
	for _, c := range Categories {
		if c.Name == name {
			return c.Title
		}
	}
	return name
}

func enumOptions(values []string) []Field {
	out := make([]Field, len(values))
	for i, v := range values {
		out[i] = Field{"value": v, "title": v}
	}
	return out
}
