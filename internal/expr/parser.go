package expr

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"senopati/internal/ipset"
)

const (
	maxLength = 8192
	maxDepth  = 64
)

// Program is a compiled expression. It is safe for concurrent use.
type Program struct {
	eval  func(*Context) bool
	lists []string
}

func (p *Program) Eval(c *Context) bool { return p.eval(c) }

// Lists returns the named lists the expression refers to.
func (p *Program) Lists() []string { return p.lists }

// Compile parses and type-checks src.
func Compile(src string) (*Program, error) {
	if strings.TrimSpace(src) == "" {
		return nil, &Error{0, "ekspresi kosong"}
	}
	if len(src) > maxLength {
		return nil, &Error{maxLength, "ekspresi terlalu panjang"}
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	f, err := p.or()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		return nil, &Error{t.pos, fmt.Sprintf("tidak menyangka %q di sini", t.text)}
	}
	return &Program{eval: f, lists: p.lists}, nil
}

type parser struct {
	toks  []token
	i     int
	depth int
	lists []string
}

type pred = func(*Context) bool

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

func (p *parser) accept(words ...string) bool {
	t := p.peek()
	if t.kind == tString || t.kind == tEOF {
		return false
	}
	for _, w := range words {
		if t.text == w {
			p.i++
			return true
		}
	}
	return false
}

func (p *parser) expect(s string) error {
	if t := p.peek(); !p.accept(s) {
		return &Error{t.pos, fmt.Sprintf("seharusnya %q", s)}
	}
	return nil
}

func (p *parser) or() (pred, error) {
	return p.binary(p.xor, func(a, b pred) pred {
		return func(c *Context) bool { return a(c) || b(c) }
	}, "or", "||")
}

func (p *parser) xor() (pred, error) {
	return p.binary(p.and, func(a, b pred) pred {
		return func(c *Context) bool { return a(c) != b(c) }
	}, "xor", "^^")
}

func (p *parser) and() (pred, error) {
	return p.binary(p.unary, func(a, b pred) pred {
		return func(c *Context) bool { return a(c) && b(c) }
	}, "and", "&&")
}

func (p *parser) binary(sub func() (pred, error), join func(a, b pred) pred, ops ...string) (pred, error) {
	left, err := sub()
	if err != nil {
		return nil, err
	}
	for p.accept(ops...) {
		right, err := sub()
		if err != nil {
			return nil, err
		}
		left = join(left, right)
	}
	return left, nil
}

func (p *parser) unary() (pred, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, &Error{p.peek().pos, "ekspresi bersarang terlalu dalam"}
	}
	if p.accept("not", "!") {
		f, err := p.unary()
		if err != nil {
			return nil, err
		}
		return func(c *Context) bool { return !f(c) }, nil
	}
	if p.accept("(") {
		f, err := p.or()
		if err != nil {
			return nil, err
		}
		return f, p.expect(")")
	}
	return p.comparison()
}

func (p *parser) comparison() (pred, error) {
	start := p.peek()
	v, err := p.operand()
	if err != nil {
		return nil, err
	}
	op := p.peek()
	name := op.text
	if op.kind == tString {
		name = ""
	}
	switch name {
	case "eq", "==", "ne", "!=", "lt", "<", "le", "<=", "gt", ">", "ge", ">=",
		"contains", "matches", "~", "in", "wildcard", "strict":
		p.next()
	default:
		if v.typ == tyBool {
			return v.b, nil
		}
		return nil, &Error{start.pos, fmt.Sprintf("%q bertipe %s, perlu operator pembanding setelahnya", start.text, v.typ)}
	}
	if name == "strict" {
		if err := p.expect("wildcard"); err != nil {
			return nil, err
		}
	}
	if name == "in" {
		return p.in(v)
	}
	return p.compare(v, name, op)
}

func (p *parser) compare(v value, op string, at token) (pred, error) {
	arg := p.next()
	mismatch := func() error {
		return &Error{at.pos, fmt.Sprintf("operator %q tidak berlaku untuk %s", at.text, v.typ)}
	}
	switch v.typ {
	case tyBool:
		want := arg.text == "true"
		if arg.kind != tWord || (!want && arg.text != "false") {
			return nil, &Error{arg.pos, "seharusnya true atau false"}
		}
		switch op {
		case "eq", "==":
		case "ne", "!=":
			want = !want
		default:
			return nil, mismatch()
		}
		return func(c *Context) bool { return v.b(c) == want }, nil

	case tyInt:
		n, err := strconv.ParseInt(arg.text, 10, 64)
		if arg.kind != tWord || err != nil {
			return nil, &Error{arg.pos, "seharusnya angka"}
		}
		switch op {
		case "eq", "==":
			return func(c *Context) bool { return v.i(c) == n }, nil
		case "ne", "!=":
			return func(c *Context) bool { return v.i(c) != n }, nil
		case "lt", "<":
			return func(c *Context) bool { return v.i(c) < n }, nil
		case "le", "<=":
			return func(c *Context) bool { return v.i(c) <= n }, nil
		case "gt", ">":
			return func(c *Context) bool { return v.i(c) > n }, nil
		case "ge", ">=":
			return func(c *Context) bool { return v.i(c) >= n }, nil
		}
		return nil, mismatch()

	case tyIP:
		pfx, err := ipset.Parse(arg.text)
		if err != nil || strings.Contains(arg.text, "/") {
			return nil, &Error{arg.pos, "seharusnya satu alamat IP; untuk CIDR pakai: in {10.0.0.0/8}"}
		}
		switch op {
		case "eq", "==":
			return func(c *Context) bool { return v.ip(c).Unmap() == pfx.Addr() }, nil
		case "ne", "!=":
			return func(c *Context) bool { return v.ip(c).Unmap() != pfx.Addr() }, nil
		}
		return nil, mismatch()
	}

	// Strings and string sets.
	if arg.kind != tString {
		return nil, &Error{arg.pos, "seharusnya teks dalam tanda kutip"}
	}
	s := arg.text
	var test func(string) bool
	negate := false
	switch op {
	case "eq", "==":
		test = func(x string) bool { return x == s }
	case "ne", "!=":
		test, negate = func(x string) bool { return x == s }, true
	case "contains":
		test = func(x string) bool { return strings.Contains(x, s) }
	case "matches", "~":
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, &Error{arg.pos, "regex tidak valid: " + err.Error()}
		}
		test = re.MatchString
	case "wildcard", "strict":
		pat := `(?s)^` + strings.ReplaceAll(regexp.QuoteMeta(s), `\*`, `.*`) + `$`
		if op == "wildcard" {
			pat = `(?i)` + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, &Error{arg.pos, "pola wildcard tidak valid"}
		}
		test = re.MatchString
	default:
		return nil, mismatch()
	}
	return stringPred(v, test, negate), nil
}

func stringPred(v value, test func(string) bool, negate bool) pred {
	if v.typ == tyStr {
		return func(c *Context) bool { return test(v.s(c)) != negate }
	}
	return func(c *Context) bool {
		for _, x := range v.a(c) {
			if test(x) {
				return !negate
			}
		}
		return negate
	}
}

func (p *parser) in(v value) (pred, error) {
	if t := p.peek(); t.kind == tWord && strings.HasPrefix(t.text, "$") {
		p.next()
		if v.typ != tyIP {
			return nil, &Error{t.pos, "daftar bernama hanya berlaku untuk alamat IP"}
		}
		name := t.text[1:]
		p.lists = append(p.lists, name)
		return func(c *Context) bool { return c.InList != nil && c.InList(name, v.ip(c)) }, nil
	}
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var items []token
	for !p.accept("}") {
		t := p.next()
		if t.kind == tEOF {
			return nil, &Error{t.pos, `seharusnya "}"`}
		}
		if t.kind == tPunct && t.text == "," {
			continue
		}
		items = append(items, t)
	}
	if len(items) == 0 {
		return nil, &Error{p.peek().pos, "daftar kosong"}
	}
	switch v.typ {
	case tyInt:
		type span struct{ lo, hi int64 }
		var spans []span
		for _, t := range items {
			lo, hi, ranged := strings.Cut(t.text, "..")
			if !ranged {
				hi = lo
			}
			a, e1 := strconv.ParseInt(lo, 10, 64)
			b, e2 := strconv.ParseInt(hi, 10, 64)
			if t.kind != tWord || e1 != nil || e2 != nil || a > b {
				return nil, &Error{t.pos, "seharusnya angka atau rentang seperti 80..90"}
			}
			spans = append(spans, span{a, b})
		}
		return func(c *Context) bool {
			n := v.i(c)
			for _, s := range spans {
				if n >= s.lo && n <= s.hi {
					return true
				}
			}
			return false
		}, nil
	case tyIP:
		type span struct{ lo, hi netip.Addr }
		var spans []span
		set := &ipset.Map[struct{}]{}
		for _, t := range items {
			if lo, hi, ok := strings.Cut(t.text, ".."); ok {
				a, e1 := netip.ParseAddr(lo)
				b, e2 := netip.ParseAddr(hi)
				if e1 != nil || e2 != nil || a.Is4() != b.Is4() || b.Less(a) {
					return nil, &Error{t.pos, "rentang IP tidak valid"}
				}
				spans = append(spans, span{a, b})
				continue
			}
			pfx, err := ipset.Parse(t.text)
			if t.kind != tWord || err != nil {
				return nil, &Error{t.pos, "seharusnya alamat IP atau CIDR"}
			}
			set.Add(pfx, struct{}{})
		}
		return func(c *Context) bool {
			ip := v.ip(c).Unmap()
			if set.Contains(ip) {
				return true
			}
			for _, s := range spans {
				if ip.Is4() == s.lo.Is4() && !ip.Less(s.lo) && !s.hi.Less(ip) {
					return true
				}
			}
			return false
		}, nil
	case tyStr, tyArr:
		set := map[string]bool{}
		for _, t := range items {
			if t.kind != tString {
				return nil, &Error{t.pos, "seharusnya teks dalam tanda kutip"}
			}
			set[t.text] = true
		}
		return stringPred(v, func(s string) bool { return set[s] }, false), nil
	}
	return nil, &Error{p.peek().pos, fmt.Sprintf("operator in tidak berlaku untuk %s", v.typ)}
}

// operand parses a field, an indexed field or a function call.
func (p *parser) operand() (value, error) {
	t := p.next()
	if t.kind != tWord {
		if t.kind == tEOF {
			return value{}, &Error{t.pos, "ekspresi belum lengkap"}
		}
		return value{}, &Error{t.pos, fmt.Sprintf("seharusnya nama field, bukan %q", t.text)}
	}
	if p.accept("(") {
		p.depth++
		defer func() { p.depth-- }()
		if p.depth > maxDepth {
			return value{}, &Error{t.pos, "ekspresi bersarang terlalu dalam"}
		}
		return p.call(t)
	}
	switch t.text {
	case "true", "false":
		b := t.text == "true"
		return boolean(func(*Context) bool { return b }), nil
	}
	name := t.text
	if a, ok := aliases[name]; ok {
		name = a
	}
	if mk, ok := maps[name]; ok {
		if err := p.expect("["); err != nil {
			return value{}, err
		}
		key := p.next()
		if key.kind != tString {
			return value{}, &Error{key.pos, "seharusnya nama dalam tanda kutip"}
		}
		if err := p.expect("]"); err != nil {
			return value{}, err
		}
		return p.index(mk(key.text))
	}
	if v, ok := fields[name]; ok {
		return v, nil
	}
	return value{}, &Error{t.pos, fmt.Sprintf("field %q tidak dikenal", t.text)}
}

// index handles the optional [0] and [*] after a map lookup.
func (p *parser) index(v value) (value, error) {
	if !p.accept("[") {
		return v, nil
	}
	t := p.next()
	if err := p.expect("]"); err != nil {
		return value{}, err
	}
	if t.kind == tPunct && t.text == "*" {
		return v, nil
	}
	n, err := strconv.Atoi(t.text)
	if err != nil || n < 0 {
		return value{}, &Error{t.pos, "indeks harus angka atau *"}
	}
	get := v.a
	return value{typ: tyArr, a: func(c *Context) []string {
		if s := get(c); n < len(s) {
			return s[n : n+1]
		}
		return nil
	}}, nil
}

func (p *parser) call(fn token) (value, error) {
	switch fn.text {
	case "any":
		f, err := p.or()
		if err != nil {
			return value{}, err
		}
		return boolean(f), p.expect(")")
	case "len":
		v, err := p.operand()
		if err != nil {
			return value{}, err
		}
		switch v.typ {
		case tyStr:
			return num(func(c *Context) int64 { return int64(len(v.s(c))) }), p.expect(")")
		case tyArr:
			return num(func(c *Context) int64 { return int64(len(v.a(c))) }), p.expect(")")
		}
		return value{}, &Error{fn.pos, "len() butuh teks"}
	case "starts_with", "ends_with":
		v, err := p.operand()
		if err != nil {
			return value{}, err
		}
		if v.typ != tyStr && v.typ != tyArr {
			return value{}, &Error{fn.pos, fn.text + "() butuh teks"}
		}
		if err := p.expect(","); err != nil {
			return value{}, err
		}
		arg := p.next()
		if arg.kind != tString {
			return value{}, &Error{arg.pos, "seharusnya teks dalam tanda kutip"}
		}
		test := strings.HasPrefix
		if fn.text == "ends_with" {
			test = strings.HasSuffix
		}
		return boolean(stringPred(v, func(s string) bool { return test(s, arg.text) }, false)), p.expect(")")
	}
	f, ok := strFuncs[fn.text]
	if !ok {
		return value{}, &Error{fn.pos, fmt.Sprintf("fungsi %q tidak dikenal", fn.text)}
	}
	v, err := p.operand()
	if err != nil {
		return value{}, err
	}
	switch v.typ {
	case tyStr:
		return str(func(c *Context) string { return f(v.s(c)) }), p.expect(")")
	case tyArr:
		return value{typ: tyArr, a: func(c *Context) []string {
			in := v.a(c)
			out := make([]string, len(in))
			for i, s := range in {
				out[i] = f(s)
			}
			return out
		}}, p.expect(")")
	}
	return value{}, &Error{fn.pos, fn.text + "() butuh teks"}
}
