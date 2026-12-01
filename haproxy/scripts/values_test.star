load("values.star", "first_word", "msg", "network", "no_section", "quote", "server_address")

def matches(m, want):
    """matches reports whether message m has want's key and at least its arguments."""
    args = m.get("args", {}) if type(m) == "dict" else {}
    return type(m) == "dict" and m["i18n"] == want["i18n"] and all([args.get(k) == v for k, v in want.get("args", {}).items()])

def eq(got, want, what):
    if got != want:
        fail("%s: got %r, want %r" % (what, got, want))

def test_quote():
    for s, want in [
        ("/api/", "'/api/'"),
        # Hostile values stay one quoted word: no flag, comment, environment variable or line break escapes.
        ("-f", "'-f'"),
        ("/a # b", "'/a # b'"),
        ("/it's \"$HOME\" \\x", '"/it\'s \\"\\$HOME\\" \\\\x"'),
    ]:
        eq(quote(s), (want, None), "quote(%r)" % s)
    for s, want in [("", msg("emptyValue")), ("/a\nfrontend x", msg("controlCharacter", character = repr("\n"))), ("a\x7fb", msg("controlCharacter", character = repr("\x7f")))]:
        word, err = quote(s)
        if word != None or not matches(err, want):
            fail("quote(%r) = %r, %r; want an error with %r" % (s, word, err, want))

def test_first_word():
    for line, want in [
        ("  backend x", "backend"),
        ('"glo"\'bal\'', "global"),
        ("\\x62ackend evil", "backend"),
        ('"backend\\x00x" evil', "backend"),
        ("global#x", "global"),
        ("'a b' c", "a b"),
        ("a\\ b c", "a b"),
    ]:
        eq(first_word(line), want, "first_word(%r)" % line)

def test_no_section():
    eq(no_section("maxconn 1\n# backend is a word here"), None, "comment")
    for text, want in [
        ("maxconn 1\nfrontend evil", msg("sectionStart", line = 2, section = "frontend")),
        ("crt-store x", msg("sectionStart", line = 1, section = "crt-store")),
        ('"${S}" evil', msg("variableOrConditional", word = repr("${S}"))),
        (".if 0", msg("variableOrConditional", line = 1, word = repr(".if"))),
    ]:
        err = no_section(text)
        if not matches(err, want):
            fail("no_section(%r) = %r, want %r" % (text, err, want))

def test_network():
    for s, want in [
        ("10.0.0.1/8", "10.0.0.0/8"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:DB8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        ("fd00::/8", "fd00::/8"),
        ("fd12:3456::1/20", "fd12:3000::/20"),
        ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
        ("0:0:0:0:0:0:0:0", "::"),
        ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
        ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
        # A single zero group is not compressed.
        ("1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"),
        ("192.168.0.0/16", "192.168.0.0/16"),
    ]:
        eq(network(s), want, "network(%r)" % s)
    for s in ["example.com", "fe80::1%eth0", "010.0.0.1", "1.2.3.4/33", "1.2.3.4/08", "::1/129", "1::2::3", "1:2:3:4:5:6:7::8", "::1.2.3.4:5", "1.2.3.4::"]:
        eq(network(s), None, "network(%r)" % s)

def test_server_address():
    for s, want in [
        ("app.example.com", ("app.example.com", True, None)),
        ("192.0.2.1", ("192.0.2.1", False, None)),
        ("2001:db8::2", ("[2001:db8::2]", False, None)),
        ("::ffff:192.0.2.1", ("192.0.2.1", False, None)),
    ]:
        eq(server_address(s), want, "server_address(%r)" % s)

    # A last label of digits only is a mistyped address.
    for s in ["a b", "fe80::1%eth0", "010.0.0.1", "-a.example", "a..b"]:
        if not matches(server_address(s)[2], msg("serverAddress", address = repr(s))):
            fail("server_address(%r) was accepted" % s)
