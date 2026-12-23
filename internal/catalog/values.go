package catalog

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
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
	Domain     // a DNS name, possibly a wildcard
	ELBName    // arrives as an ELBv2 ARN, leaves as the name inside it
	ARNName    // the same for Lambda, ECS and EKS, where a name is only unique inside its cluster: cluster/name
	IAMName    // the same for IAM, where the path before the name is not part of it
	ReasonTime // arrives as a reason such as "User initiated (2026-01-02 03:04:05 GMT)", leaves as the time in it
	Amount     // a number of any precision, leaves with two decimals
	APIPath    // a path of the Kubernetes API, withheld when it leaves the safe alphabet
	Software   // packages and versions, which use more signs than other text
	Label      // a name in a cluster, or an image, withheld when it leaves the safe alphabet
)

// Withheld replaces a label that does not fit the safe alphabet. The record
// survives, and the reader can see that something was left out.
const Withheld = "[withheld]"

var (
	idPattern      = regexp.MustCompile(`^[a-z]{1,8}-([0-9a-f]{8}|[0-9a-f]{17})$`)
	slugPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,139}$`)
	textPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/@+=-]{0,127}$`)
	labelPattern   = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,511}$`)
	softPattern    = regexp.MustCompile(`^[A-Za-z0-9@|][A-Za-z0-9 ._:/@+~=<>,^|-]{0,1000}$`)
	pathPattern    = regexp.MustCompile(`^/[A-Za-z0-9._:/{}=-]{1,511}$`)
	arnPattern     = regexp.MustCompile(`^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:[A-Za-z0-9._:/@+=,-]{1,512}$`) // a bucket ARN has no account
	domainPattern  = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63}){0,10}$`)
	elbPattern     = regexp.MustCompile(`^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:(?:loadbalancer/[a-z]+|targetgroup)/([A-Za-z0-9-]{1,32})/[0-9a-f]+$`)
	arnNamePattern = regexp.MustCompile(`^arn:aws[a-z-]*:(?:ecs:[a-z0-9-]+:[0-9]{12}:(?:cluster|service)/([A-Za-z0-9_-]{1,255}(?:/[A-Za-z0-9_-]{1,255})?)|eks:[a-z0-9-]+:[0-9]{12}:(?:nodegroup|addon)/([A-Za-z0-9_-]{1,100}/[A-Za-z0-9_-]{1,63})/[0-9a-f-]+|lambda:[a-z0-9-]+:[0-9]{12}:function:([A-Za-z0-9_-]{1,140})(?::[A-Za-z0-9$_-]{1,128})?)$`)
	hexPattern     = regexp.MustCompile(`^[0-9a-f]{8,17}$`)
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	iamPattern     = regexp.MustCompile(`^(?:arn:aws[a-z-]*:iam::(?:[0-9]{12}|aws):(?:role|policy|instance-profile)/(?:[!-~]{1,510}/)?)?([A-Za-z0-9_+=,.@-]{1,128})$`)
	reasonPattern  = regexp.MustCompile(`\(([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2}) (?:GMT|UTC)\)$`)
	numberPattern  = regexp.MustCompile(`^-?[0-9]{1,15}(\.[0-9]{1,6})?$`)
	prefixes       = map[string]string{"instance": "i-", "vpc": "vpc-", "subnet": "subnet-", "security_group": "sg-",
		"volume": "vol-", "network_interface": "eni-", "route_table": "rtb-", "internet_gateway": "igw-",
		"nat_gateway": "nat-", "elastic_ip": "eipalloc-", "vpc_endpoint": "vpce-", "image": "ami-", "snapshot": "snap-"}
)

// Prefix returns the ID prefix of a node type, or empty for named resources.
func Prefix(node string) string { return prefixes[node] }

// IsID tells whether a string is the ID of a known type, such as i-0123456789abcdef0.
func IsID(s string) bool {
	for _, prefix := range prefixes {
		if rest, ok := strings.CutPrefix(s, prefix); ok && hexPattern.MatchString(rest) {
			return true
		}
	}
	return false
}

// Argument validates a value from one AWS answer before it becomes an argument
// of the next call. The patterns rule out a leading dash.
func (s *Step) Argument(v any) (string, bool) {
	text, ok := v.(string)
	if s.ARN {
		return text, ok && arnPattern.MatchString(text)
	}
	return text, ok && slugPattern.MatchString(text)
}

// Check validates one decoded JSON value and returns its normalized form.
// A nil result with ok means the source had no value.
func (f *Field) Check(v any) (any, bool) {
	if !f.List {
		return f.scalar(v)
	}
	if v == nil {
		return []string{}, true
	}
	if s, ok := v.(string); ok && f.Comma {
		var parts []any
		for part := range strings.SplitSeq(s, ",") {
			if part = strings.TrimSpace(part); part != "" {
				parts = append(parts, part)
			}
		}
		v = parts
	}
	items, ok := v.([]any)
	if !ok || len(items) > 10000 {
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
	case Amount:
		n, ok := v.(json.Number)
		amount, err := n.Float64()
		if !ok || err != nil || amount < 0 || amount > 1e12 {
			return nil, false
		}
		return json.Number(strconv.FormatFloat(amount, 'f', 2, 64)), true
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
	case Label:
		if !labelPattern.MatchString(s) {
			return Withheld, true
		}
		return s, true
	case Software:
		if !softPattern.MatchString(s) {
			return Withheld, true
		}
		return s, true
	case APIPath:
		if !pathPattern.MatchString(s) {
			return Withheld, true
		}
		return s, true
	case Account:
		return s, accountPattern.MatchString(s)
	case ARN:
		return s, arnPattern.MatchString(s)
	case Domain:
		return s, len(s) <= 253 && domainPattern.MatchString(s)
	case ELBName:
		if m := elbPattern.FindStringSubmatch(s); m != nil {
			return m[1], true
		}
		return s, slugPattern.MatchString(s) // a filter or a saved snapshot
	case ARNName:
		if m := arnNamePattern.FindStringSubmatch(s); m != nil {
			return m[1] + m[2] + m[3], true
		}
		return s, slugPattern.MatchString(s)
	case IAMName:
		if m := iamPattern.FindStringSubmatch(s); m != nil {
			return m[1], true
		}
		return nil, false
	case ReasonTime:
		if t, err := time.Parse(time.RFC3339, s); err == nil { // a saved snapshot
			return t.UTC().Format(time.RFC3339), true
		}
		if m := reasonPattern.FindStringSubmatch(s); m != nil {
			if t, err := time.Parse(time.DateTime, m[1]+" "+m[2]); err == nil {
				return t.Format(time.RFC3339), true
			}
		}
		return nil, true // most reasons carry no time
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

// IsTime tells whether a value is a time once it is accepted.
func (f *Field) IsTime() bool { return f.Kind == Time || f.Kind == ReasonTime }

// IsNumber tells the same about a number.
func (f *Field) IsNumber() bool { return f.Kind == Number || f.Kind == Amount }

// Parse validates a filter literal typed by a caller, before anything runs.
// Safe kinds cannot contain quotes, so a parsed literal can enter SQL.
func (f *Field) Parse(s string) (any, bool) {
	if s == "" || f.IsTime() {
		return nil, false
	}
	var raw any = s
	switch f.Kind {
	case Number, Amount:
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
