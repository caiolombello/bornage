package engine

import (
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/report"
)

type condition struct {
	field *catalog.Field
	op    string // = != < > <= >=
	text  string // what the caller typed, already validated
	value any    // nil when text is empty, which stands for "not set"
	// A time covers the span from value up to, but not including, end: one
	// second for a full timestamp, one day in UTC for a date.
	end string
}

var filterPattern = regexp.MustCompile(`^([a-z][a-z0-9_]*)(!=|<=|>=|=|<|>)(.*)$`)

// filter parses one field, operator and value.
func (r *read) filter(s string) error {
	m := filterPattern.FindStringSubmatch(s)
	if m != nil && r.addWhere(m[1], m[2], m[3]) {
		return nil
	}
	if m != nil {
		if f := r.op.Field(m[1]); f != nil {
			switch {
			case len(m[2]) > 0 && m[2] != "=" && m[2] != "!=" && !ordered(f):
				return &NameError{ErrOrder, "Fields", names(r.op, ordered)}
			case len(f.Enum) > 0:
				return &NameError{ErrFilter, "Values of " + f.Name, f.Enum}
			}
		}
	}
	return &NameError{ErrFilter, "Fields", names(r.op, func(*catalog.Field) bool { return true })}
}

func ordered(f *catalog.Field) bool {
	return !f.List && (f.Kind == catalog.Number || f.Kind == catalog.Time)
}

func names(op *catalog.Op, keep func(*catalog.Field) bool) []string {
	var out []string
	for i := range op.Fields {
		if keep(&op.Fields[i]) {
			out = append(out, op.Fields[i].Name)
		}
	}
	return out
}

// addWhere validates one condition. SQL takes equality with a value and
// nothing else, because scopedSQL writes every condition as "=".
func (r *read) addWhere(name, op, text string) bool {
	f := r.op.Field(name)
	if f == nil || (r.sql && (f.SQL == "" || op != "=" || text == "")) {
		return false
	}
	c := condition{field: f, op: op, text: text}
	equality := op == "=" || op == "!="
	switch {
	case !equality && (!ordered(f) || text == ""):
		return false
	case text == "":
	case f.Kind == catalog.Time && !r.sql:
		var ok bool
		if c.value, c.end, ok = span(text); !ok {
			return false
		}
	default:
		var ok bool
		if c.value, ok = f.Parse(text); !ok {
			return false
		}
	}
	r.where = append(r.where, c)
	r.require(f)
	return true
}

func span(text string) (start any, end string, ok bool) {
	length := 24 * time.Hour
	t, err := time.Parse(time.DateOnly, text)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, text); err != nil {
			return nil, "", false
		}
		t, length = t.UTC().Truncate(time.Second), time.Second
	}
	next := t.Add(length)
	// Times are compared as text, which needs four digit years.
	if t.Year() < 1 || next.Year() > 9999 {
		return nil, "", false
	}
	return t.Format(time.RFC3339), next.Format(time.RFC3339), true
}

func (r read) match(rec report.Record) bool {
	for _, c := range r.where {
		if !c.match(rec.Get(c.field.Name)) {
			return false
		}
	}
	return true
}

// match decides one value. "!=" is always the opposite of "=", so a row
// without a value matches it. An order never matches a missing value.
func (c condition) match(v any) bool {
	switch c.op {
	case "=":
		return c.equal(v)
	case "!=":
		return !c.equal(v)
	}
	var fromStart, fromEnd int // how v compares with both ends of the span
	switch v := v.(type) {
	case json.Number:
		fromStart = compare(v, c.value.(json.Number))
		fromEnd = fromStart
		if fromStart == 0 {
			fromEnd = -1
		}
	case string:
		fromStart, fromEnd = strings.Compare(v, c.value.(string)), strings.Compare(v, c.end)
	default:
		return false
	}
	switch c.op {
	case "<":
		return fromStart < 0
	case "<=":
		return fromEnd < 0
	case ">":
		return fromEnd >= 0
	default:
		return fromStart >= 0
	}
}

func (c condition) equal(v any) bool {
	if list, ok := v.([]string); ok { // a list equals a value it contains
		if c.value == nil {
			return len(list) == 0
		}
		s, ok := c.value.(string)
		return ok && slices.Contains(list, s)
	}
	if v == nil || c.value == nil {
		return v == c.value
	}
	if c.end != "" {
		s, ok := v.(string)
		return ok && s >= c.value.(string) && s < c.end
	}
	if a, ok := v.(json.Number); ok {
		return compare(a, c.value.(json.Number)) == 0
	}
	return v == c.value
}

// compare orders two numbers by value, so 9 comes before 10 and 40 equals
// 40.0. Both already passed the catalog's number pattern.
func compare(a, b json.Number) int {
	x, _ := new(big.Rat).SetString(a.String())
	y, _ := new(big.Rat).SetString(b.String())
	return x.Cmp(y)
}
