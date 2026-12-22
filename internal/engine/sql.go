package engine

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
)

// parseSQL accepts one small grammar and nothing else:
//
//	SELECT * | col [, col]... FROM table
//	  [WHERE col = literal [AND col = literal]...] [LIMIT n]
//
// The caller's text is never forwarded. It is parsed into catalog fields and
// typed values, and scopedSQL writes a new statement from those.
func parseSQL(input string) (read, int, bool) {
	p := &parser{tokens: tokenize(input)}
	r := read{sql: true}
	limit := 0
	if !p.word("select") {
		return r, 0, false
	}
	var names []string
	star := p.symbol("*")
	if !star {
		for {
			name, ok := p.ident()
			if !ok {
				return r, 0, false
			}
			names = append(names, name)
			if !p.symbol(",") {
				break
			}
		}
	}
	if !p.word("from") {
		return r, 0, false
	}
	table, ok := p.ident()
	if !ok {
		return r, 0, false
	}
	if r.op = catalog.FindTable(table); r.op == nil {
		return r, 0, false
	}
	if r.fields, ok = r.op.Select(names, true); !ok {
		return r, 0, false
	}
	r.show = r.fields
	if p.word("where") {
		for {
			name, ok := p.ident()
			if !ok || !p.symbol("=") {
				return r, 0, false
			}
			text, ok := p.literal()
			if !ok || !r.addWhere(name, text) {
				return r, 0, false
			}
			if !p.word("and") {
				break
			}
		}
	}
	if p.word("limit") {
		text, ok := p.literal()
		n, err := strconv.Atoi(text)
		if !ok || err != nil || n < 1 || n > sourceLimit {
			return r, 0, false
		}
		limit = n
	}
	return r, limit, p.done()
}

func (r *read) addWhere(name, text string) bool {
	f := r.op.Field(name)
	if f == nil || (r.sql && f.SQL == "") {
		return false
	}
	v, ok := f.Parse(text)
	if !ok {
		return false
	}
	r.where = append(r.where, condition{f, v, text})
	r.require(f)
	return true
}

// require projects a field that filters or groups but was not requested.
func (r *read) require(f *catalog.Field) {
	for _, have := range r.fields {
		if have == f {
			return
		}
	}
	r.fields = append(r.fields[:len(r.fields):len(r.fields)], f)
}

func scopedSQL(t config.Target, r read) string {
	cols := []string{"account_id", "region"}
	for _, f := range r.fields {
		if f.SQL == f.Name {
			cols = append(cols, f.Name)
		} else {
			cols = append(cols, f.SQL+" AS "+f.Name)
		}
	}
	// Connection, account and Region match strict patterns at config load.
	where := []string{"account_id = '" + t.Account + "'", "region = '" + t.Region + "'"}
	for _, c := range r.where {
		literal := c.text
		if c.field.Kind != catalog.Number && c.field.Kind != catalog.Bool {
			literal = "'" + literal + "'"
		}
		where = append(where, c.field.SQL+" = "+literal)
	}
	return "SELECT " + strings.Join(cols, ", ") + ` FROM "` + t.Connection + `".` + r.op.Table +
		" WHERE " + strings.Join(where, " AND ") +
		" ORDER BY " + r.op.Key().SQL + " LIMIT " + strconv.Itoa(sourceLimit+1)
}

type token struct{ kind, text string }

var tokenPattern = regexp.MustCompile(`^\s*(?:([A-Za-z_][A-Za-z0-9_]*)|'([^'\\]*)'|([0-9]+)|([,*=]))`)

// tokenize returns nil when any byte falls outside the grammar, which covers
// comments, semicolons, quoted identifiers, functions and operators.
func tokenize(s string) []token {
	s = strings.TrimSpace(s)
	if len(s) > 2048 {
		return nil
	}
	var out []token
	for s != "" {
		m := tokenPattern.FindStringSubmatchIndex(s)
		if m == nil {
			return nil
		}
		for i, kind := range []string{"ident", "string", "number", "symbol"} {
			if start := m[2+2*i]; start >= 0 {
				out = append(out, token{kind, s[start:m[3+2*i]]})
			}
		}
		s = s[m[1]:]
	}
	return out
}

type parser struct {
	tokens []token
	pos    int
}

func (p *parser) next(kind string) (string, bool) {
	if p.pos < len(p.tokens) && p.tokens[p.pos].kind == kind {
		p.pos++
		return p.tokens[p.pos-1].text, true
	}
	return "", false
}

func (p *parser) done() bool { return p.pos == len(p.tokens) }

func (p *parser) word(w string) bool {
	if t, ok := p.next("ident"); ok {
		if strings.EqualFold(t, w) {
			return true
		}
		p.pos--
	}
	return false
}

func (p *parser) symbol(s string) bool {
	if t, ok := p.next("symbol"); ok {
		if t == s {
			return true
		}
		p.pos--
	}
	return false
}

func (p *parser) ident() (string, bool) {
	t, ok := p.next("ident")
	switch t = strings.ToLower(t); t {
	case "select", "from", "where", "and", "limit":
		return "", false
	}
	return t, ok
}

func (p *parser) literal() (string, bool) {
	if t, ok := p.next("string"); ok {
		return t, true
	}
	if t, ok := p.next("number"); ok {
		return t, true
	}
	t, ok := p.ident()
	return t, ok && (t == "true" || t == "false")
}
