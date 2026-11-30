# Checks and quoting for the values the generator writes into HAProxy's configuration: names, addresses, words and
# custom text. Starlark has no regular expressions, so each pattern is spelled out as a character set.

DIGITS = "0123456789"
HEX = "0123456789abcdefABCDEF"
LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# HAProxy 3.2's section keywords: REGISTER_CONFIG_SECTION and cfg_register_section in its sources. Custom text may not
# start a line with one, so it cannot open a section of its own.
SECTION_KEYWORDS = [
    "acme", "backend", "cache", "crt-store", "defaults", "fcgi-app", "frontend", "global", "http-errors", "listen",
    "log-forward", "log-profile", "mailers", "namespace_list", "peers", "program", "resolvers", "ring", "traces",
    "userlist", "spoe-agent", "spoe-group", "spoe-message",
]

def q(s):
    """q quotes a value for a message."""
    return repr(s)

def only(s, chars, lo = 1, hi = 64):
    """only reports whether s is lo to hi bytes, each one of chars."""
    if len(s) < lo or len(s) > hi:
        return False
    for c in s.elems():
        if c not in chars:
            return False
    return True

def is_name(s):
    """is_name: ^[a-z][a-z0-9-]{0,31}$, the names of frontends, backends, servers and rules."""
    return type(s) == "string" and len(s) > 0 and s[0] in LOWER and only(s, LOWER + DIGITS + "-", 1, 32)

def is_hostname(s):
    """is_hostname: dot-separated labels of letters, digits and inner hyphens, at most 253 bytes in all."""
    if type(s) != "string" or len(s) == 0 or len(s) > 253:
        return False
    for label in s.split("."):
        if not only(label, LOWER + UPPER + DIGITS + "-", 1, 63) or label[0] == "-" or label[-1] == "-":
            return False
    return True

def quote(s):
    """quote writes s as one HAProxy configuration word: strongly quoted, or weakly quoted with escapes when it holds a
    single quote. It returns (word, error); control characters and the empty string have no safe form."""

    # HAProxy reads an empty word as the end of the arguments, dropping the values after it.
    if s == "":
        return None, "an empty value has no safe form"
    for c in s.codepoint_ords():
        if c < 0x20 or c == 0x7f:
            return None, "control character %s" % q(chr(c))
    if "'" not in s:
        return "'" + s + "'", None
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"', None

def log_format(s):
    """log_format quotes a literal for an argument HAProxy reads as a log-format string, where % starts a sample."""
    return quote(s.replace("%", "%%"))

def one_line(s):
    """one_line refuses a line break in options written on one generated line; it returns an error or None."""
    for c in ["\r", "\n", "\0"]:
        if c in s:
            return "must be one line"
    if "\v" in s or "\f" in s:
        return "vertical tabs and form feeds are not allowed"
    return None

def first_word(l):
    """first_word is close to a line's first word as HAProxy's parser reads it: quotes removed, backslash escapes
    decoded (none within single quotes), and ended by a space, a tab, an unquoted # or a NUL. Where it differs (\\$
    outside quotes, a malformed \\x), it refuses more than HAProxy, or HAProxy refuses the line itself."""
    l = l.lstrip(" \t")
    w = []
    quote_char = ""
    skip = 0
    for i in range(len(l)):
        if skip > 0:
            skip -= 1
            continue
        c = l[i]
        if quote_char == "'" and c != "'":
            w.append(c)
        elif c == "'" or c == '"':
            if quote_char == "":
                quote_char = c
            elif quote_char == c:
                quote_char = ""
            else:
                w.append(c)
        elif quote_char == "" and (c == " " or c == "\t" or c == "#"):
            return "".join(w)
        elif c == "\\" and i + 3 < len(l) and l[i + 1] == "x":
            if l[i + 2] in HEX and l[i + 3] in HEX:
                n = int(l[i + 2:i + 4], 16)

                # HAProxy compares the word as a C string: a NUL ends it.
                if n == 0:
                    return "".join(w)
                w.append(chr(n))
                skip = 3
            else:
                w.append(c)
        elif c == "\\" and i + 1 < len(l):
            skip = 1
            e = l[i + 1]
            if e == "t":
                w.append("\t")
            elif e == "n":
                w.append("\n")
            elif e == "r":
                w.append("\r")
            elif e in "\\ #'\"$":
                w.append(e)
            else:
                w.append("\\" + e)
        else:
            w.append(c)
    return "".join(w)

def has_comment(l):
    """has_comment reports whether a line holds a # outside quotes and escapes, where HAProxy ends the line."""
    quote_char = ""
    skip = False
    for c in l.elems():
        if skip:
            skip = False
        elif quote_char == "'":
            quote_char = "" if c == "'" else quote_char
        elif c == "\\":
            skip = True
        elif c == "'" or c == '"':
            quote_char = "" if quote_char == c else (c if quote_char == "" else quote_char)
        elif c == "#" and quote_char == "":
            return True
    return False

def check_options(s):
    """check_options checks options written on one line before more text: one line, and no comment, which would hide what
    follows; it returns an error or None."""
    err = one_line(s)
    if err == None and has_comment(s):
        return "a # here would comment out what follows on the line"
    return err

def no_section(s):
    """no_section refuses a line that would open another section, or hide what follows; it returns an error or None."""
    for i, l in enumerate(s.split("\n")):
        word = first_word(l)
        if word in SECTION_KEYWORDS:
            return "line %d starts a %s section; custom text stays within its own section" % (i + 1, word)

        # An environment variable could hold a section keyword, and a conditional block (.if) could hide the
        # generated lines that follow.
        if "$" in word or word.startswith("."):
            return "line %d starts with %s; a line may not start with a variable or a conditional block" % (i + 1, q(word))
    return None

def check_text(s):
    """check_text checks custom section text, written as given; it returns an error or None."""

    # HAProxy also splits words at vertical tabs and form feeds, which would hide a keyword from no_section.
    for c in ["\r", "\v", "\f", "\0"]:
        if c in s:
            return "carriage returns, vertical tabs, form feeds and NUL bytes are not allowed"
    return no_section(s)

# Addresses. Starlark has no address type, so they are parsed into integers and written back canonically, as Go's
# net/netip does.

def parse_ipv4(s):
    """parse_ipv4 returns the four octets of a dotted IPv4 address, or None. Leading zeros are refused: libc would read
    010 as octal."""
    parts = s.split(".")
    if len(parts) != 4:
        return None
    out = []
    for p in parts:
        if not only(p, DIGITS, 1, 3) or (len(p) > 1 and p[0] == "0"):
            return None
        n = int(p)
        if n > 255:
            return None
        out.append(n)
    return out

def parse_ipv6(s):
    """parse_ipv6 returns the eight 16-bit groups of an IPv6 address, or None. A zone is refused."""
    if "%" in s or s == "":
        return None
    halves = s.split("::")
    if len(halves) > 2:
        return None
    groups = []
    for k, h in enumerate(halves):
        part = []
        if h != "":
            words = h.split(":")
            for j, word in enumerate(words):
                if "." in word:
                    # An embedded IPv4 address ends the address.
                    v4 = parse_ipv4(word)
                    if v4 == None or j != len(words) - 1 or k != len(halves) - 1:
                        return None
                    part.extend([v4[0] * 256 + v4[1], v4[2] * 256 + v4[3]])
                elif only(word, HEX, 1, 4):
                    part.append(int(word, 16))
                else:
                    return None
        groups.append(part)
    if len(halves) == 1:
        return groups[0] if len(groups[0]) == 8 else None
    missing = 8 - len(groups[0]) - len(groups[1])
    if missing < 1:
        return None
    return groups[0] + [0] * missing + groups[1]

def parse_addr(s):
    """parse_addr returns {"v4": octets} or {"v6": groups}, or None."""
    if type(s) != "string":
        return None
    v4 = parse_ipv4(s)
    if v4 != None:
        return {"v4": v4}
    v6 = parse_ipv6(s)
    if v6 != None:
        return {"v6": v6}
    return None

def is_4in6(g):
    return g[:6] == [0, 0, 0, 0, 0, 0xffff]

def unmap(g):
    """unmap is the IPv4 address of an IPv4-mapped one's groups."""
    return [g[6] // 256, g[6] % 256, g[7] // 256, g[7] % 256]

def format_ipv4(o):
    return "%d.%d.%d.%d" % (o[0], o[1], o[2], o[3])

def format_ipv6(g):
    """format_ipv6 writes groups as RFC 5952 does: lower case, the longest run of two or more zero groups (the first
    of equals) as ::, and an IPv4-mapped address as ::ffff:a.b.c.d."""
    if is_4in6(g):
        return "::ffff:" + format_ipv4(unmap(g))
    best, best_len, run, run_len = -1, 1, -1, 0
    for i in range(8):
        if g[i] == 0:
            if run_len == 0:
                run = i
            run_len += 1
            if run_len > best_len:
                best, best_len = run, run_len
        else:
            run_len = 0
    words = ["%x" % x for x in g]
    if best < 0:
        return ":".join(words)
    return ":".join(words[:best]) + "::" + ":".join(words[best + best_len:])

def format_addr(a):
    return format_ipv4(a["v4"]) if "v4" in a else format_ipv6(a["v6"])

def ip_literal(a):
    """ip_literal is an address as HAProxy reads it in an address:port: an IPv4-mapped one unmapped, IPv6 bracketed."""
    if "v4" in a:
        return format_ipv4(a["v4"])
    g = a["v6"]
    if is_4in6(g):
        return format_ipv4(unmap(g))
    return "[" + format_ipv6(g) + "]"

def mask(values, width, bits):
    """mask keeps the first bits of values, each width bits wide, and clears the rest."""
    out = []
    for i, v in enumerate(values):
        keep = bits - i * width
        if keep >= width:
            out.append(v)
        elif keep <= 0:
            out.append(0)
        else:
            out.append(v - v % (1 << (width - keep)))
    return out

def network(s):
    """network is an address or a network, written canonically with the host bits cleared, or None."""
    if type(s) != "string":
        return None
    if "/" not in s:
        a = parse_addr(s)
        return format_addr(a) if a != None else None
    addr, bits = s.split("/", 1)
    a = parse_addr(addr)
    if a == None or not only(bits, DIGITS, 1, 3) or (len(bits) > 1 and bits[0] == "0"):
        return None
    n = int(bits)
    if "v4" in a:
        if n > 32:
            return None
        return format_ipv4(mask(a["v4"], 8, n)) + "/" + bits
    if n > 128:
        return None
    return format_ipv6(mask(a["v6"], 16, n)) + "/" + bits

def server_address(s):
    """server_address returns (address, is_host_name, error): an IP address as HAProxy reads it, or a host name."""
    a = parse_addr(s)
    if a != None:
        return ip_literal(a), False, None

    # A last label of digits only is a mistyped address, which libc would read its own way (010.0.0.1 is 8.0.0.1).
    if is_hostname(s) and not only(s.split(".")[-1], DIGITS, 1, 253):
        return s, True, None
    return None, False, "%s is not an IP address or host name" % q(s)
