package catalog

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kind decides which values are allowed out. Adapter output is untrusted.
type Kind int

const (
	ID Kind = iota
	Slug
	Text // caller-chosen labels, withheld when they leave the safe alphabet
	Number
	Bool
	Time
	CIDR
	IP
	ARN
	Account
)

// Withheld replaces a label that does not fit the safe alphabet. The record
// survives, and the reader can see that something was left out.
const Withheld = "[withheld]"

var (
	idPattern      = regexp.MustCompile(`^[a-z]{1,8}-([0-9a-f]{8}|[0-9a-f]{17})$`)
	slugPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,139}$`)
	textPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/@+=-]{0,127}$`)
	arnPattern     = regexp.MustCompile(`^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[A-Za-z0-9._:/@+=,-]{1,512}$`)
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	numberPattern  = regexp.MustCompile(`^-?[0-9]{1,15}(\.[0-9]{1,6})?$`)
	prefixes       = map[string]string{"instance": "i-", "vpc": "vpc-", "subnet": "subnet-", "security_group": "sg-",
		"volume": "vol-", "network_interface": "eni-"}
)

// Prefix returns the ID prefix of a node type, or empty for named resources.
func Prefix(node string) string { return prefixes[node] }

// Check validates one decoded JSON value and returns its normalized form.
// A nil result with ok means the source had no value.
func (f *Field) Check(v any) (any, bool) {
	if !f.List {
		return f.scalar(v)
	}
	if v == nil {
		return []string{}, true
	}
	items, ok := v.([]any)
	if !ok || len(items) > 1000 {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		clean, ok := f.scalar(item)
		s, isString := clean.(string)
		if !ok || !isString {
			return nil, false
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

func (f *Field) scalar(v any) (any, bool) {
	if v == nil {
		return nil, true
	}
	switch f.Kind {
	case Number:
		n, ok := v.(json.Number)
		return n, ok && numberPattern.MatchString(n.String())
	case Bool:
		b, ok := v.(bool)
		return b, ok
	}
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	if s == "" { // AWS uses empty strings for "not configured", for example VpcConfig
		return nil, true
	}
	switch f.Kind {
	case ID:
		return s, idPattern.MatchString(s) && strings.HasPrefix(s, prefixes[f.Ref])
	case Slug:
		return s, slugPattern.MatchString(s)
	case Text:
		if !textPattern.MatchString(s) {
			return Withheld, true
		}
		return s, true
	case Account:
		return s, accountPattern.MatchString(s)
	case ARN:
		return s, arnPattern.MatchString(s)
	case CIDR:
		p, err := netip.ParsePrefix(s)
		return s, err == nil && p.String() == s
	case IP:
		a, err := netip.ParseAddr(s)
		return s, err == nil && a.Zone() == ""
	case Time:
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999-0700"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC().Format(time.RFC3339), true
			}
		}
	}
	return nil, false
}

// Parse validates a filter literal typed by a caller, before anything runs.
// Safe kinds cannot contain quotes, so a parsed literal can enter SQL.
func (f *Field) Parse(s string) (any, bool) {
	if s == "" || f.Kind == Time {
		return nil, false
	}
	var raw any = s
	switch f.Kind {
	case Number:
		raw = json.Number(s)
	case Bool:
		if s != "true" && s != "false" {
			return nil, false
		}
		raw = s == "true"
	}
	v, ok := f.scalar(raw)
	if !ok || v == Withheld || (len(f.Enum) > 0 && !slices.Contains(f.Enum, s)) {
		return nil, false
	}
	return v, true
}
