// Package config loads the operator's explicit list of readable targets.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Target binds one name to exactly one account, Region and role.
type Target struct {
	Name       string `json:"name"`
	Profile    string `json:"profile"`
	Account    string `json:"account"`
	Region     string `json:"region"`
	Role       string `json:"role"`
	Connection string `json:"connection,omitempty"`
}

// Cluster binds one name to exactly one Kubernetes cluster. The UID is that of
// its kube-system namespace, which no other cluster has. A context can be
// renamed or point somewhere else tomorrow, the UID cannot.
type Cluster struct {
	Name       string `json:"name"`
	Context    string `json:"context"`
	UID        string `json:"uid"`
	Kubeconfig string `json:"kubeconfig,omitempty"` // default ~/.kube/config
	// Target is where the nodes and load balancers of the cluster run.
	Target string `json:"target,omitempty"`
	// EKSCluster is the name of the cluster in that target.
	EKSCluster string `json:"eks_cluster,omitempty"`
}

type Config struct {
	Version  int                 `json:"version"`
	Targets  []Target            `json:"targets"`
	Clusters []Cluster           `json:"clusters,omitempty"`
	Groups   map[string][]string `json:"groups,omitempty"`
	AuditLog string              `json:"audit_log,omitempty"`
}

// Diagnostics are static so config content never reaches a terminal or log.
var (
	ErrMissing  = errors.New("config not found, run: bornage config init")
	ErrWritable = errors.New("config must not be writable by group or others, run: chmod 600 ~/.config/bornage/config.json (or the path in BORNAGE_CONFIG)")
	ErrInvalid  = errors.New("config is invalid, compare it with config.example.json")
	ErrScope    = errors.New("select 1 to 16 configured targets with --target or --group")
	ErrClusters = errors.New("select 1 to 16 configured clusters with --cluster")
	ErrExists   = errors.New("config already exists, left unchanged")
	ErrWrite    = errors.New("cannot write config")
)

// InvalidError says what is wrong and where. It names positions, keys and
// rules, never a value from the file.
type InvalidError struct{ reason string }

func (e *InvalidError) Error() string { return "config is invalid: " + e.reason }
func (e *InvalidError) Unwrap() error { return ErrInvalid }

func invalid(format string, args ...any) error {
	return &InvalidError{fmt.Sprintf(format, args...)}
}

const maxSize = 64 << 10

var (
	namePattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	profilePattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@/+-]{0,127}$`)
	rolePattern       = regexp.MustCompile(`^[a-zA-Z0-9_+=,.@-]{1,64}$`)
	accountPattern    = regexp.MustCompile(`^[0-9]{12}$`)
	regionPattern     = regexp.MustCompile(`^[a-z]{2}(-[a-z]{2,10}){1,3}-[1-9][0-9]?$`)
	contextPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:@/+=-]{0,255}$`)
	uidPattern        = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	eksPattern        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$`)
	connectionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// Path returns BORNAGE_CONFIG or the per-user default.
func Path() string {
	if path := os.Getenv("BORNAGE_CONFIG"); path != "" {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	return filepath.Join(home, ".config", "bornage", "config.json")
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, invalid("this user cannot read the file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, invalid("it is not a regular file")
	}
	// The file decides which accounts are reachable. Its integrity matters
	// more than its confidentiality.
	if info.Mode().Perm()&0o022 != 0 {
		return nil, ErrWritable
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, invalid("this user cannot read the file")
	}
	if len(data) > maxSize {
		return nil, invalid("it is larger than 64 KiB")
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	line := func(offset int64) int {
		return 1 + bytes.Count(data[:min(max(offset, 0), int64(len(data)))], []byte("\n"))
	}
	var syntax *json.SyntaxError
	if err := json.Unmarshal(data, new(any)); errors.As(err, &syntax) {
		return nil, invalid("line %d is not valid JSON", line(syntax.Offset))
	}
	keys := json.NewDecoder(bytes.NewReader(data))
	if !strictKeys(keys, 0, false) {
		return nil, invalid("line %d has a key that is unknown, repeated or in the wrong place", line(keys.InputOffset()))
	}
	var c Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		var kind *json.UnmarshalTypeError
		if errors.As(err, &kind) {
			return nil, invalid("line %d has a value of the wrong kind, such as a number without quotes", line(kind.Offset))
		}
		return nil, invalid("a key is in the wrong place, compare it with config.example.json")
	}
	if reason := c.check(); reason != "" {
		return nil, invalid("%s", reason)
	}
	return &c, nil
}

// check returns what is wrong with the values, or nothing.
func (c *Config) check() string {
	switch {
	case c.Version != 1:
		return "version must be 1"
	case len(c.Targets)+len(c.Clusters) == 0:
		return "it needs at least one target or cluster"
	case len(c.Targets) > 64 || len(c.Clusters) > 64 || len(c.Groups) > 32:
		return "it can hold 64 targets, 64 clusters and 32 groups"
	case c.AuditLog != "" && !cleanPath(c.AuditLog):
		return "audit_log must be an absolute path"
	}
	const nameRule = "name must be 1 to 64 letters, digits, - or _"
	names, connections := map[string]bool{}, map[string]bool{}
	for i, t := range c.Targets {
		reason := ""
		switch {
		case !namePattern.MatchString(t.Name):
			reason = nameRule
		case names[t.Name]:
			reason = "name is already taken by another target"
		case !profilePattern.MatchString(t.Profile):
			reason = "profile must be the name of an AWS CLI profile, without spaces"
		case !accountPattern.MatchString(t.Account):
			reason = "account must be 12 digits, in quotes"
		case !regionPattern.MatchString(t.Region):
			reason = "region must be one Region, such as us-east-1"
		case !rolePattern.MatchString(t.Role):
			reason = "role must be the name of the role, without its path or ARN"
		case t.Connection != "" && !connectionPattern.MatchString(t.Connection):
			reason = "connection must be the name of a Steampipe connection"
		case t.Connection != "" && connections[t.Connection]:
			reason = "connection is already taken by another target"
		}
		if reason != "" {
			return fmt.Sprintf("targets[%d].%s", i, reason)
		}
		names[t.Name], connections[t.Connection] = true, true
	}
	clusters := map[string]bool{}
	for i, k := range c.Clusters {
		reason := ""
		switch {
		case !namePattern.MatchString(k.Name):
			reason = nameRule
		case clusters[k.Name]:
			reason = "name is already taken by another cluster"
		case !contextPattern.MatchString(k.Context):
			reason = "context must be the name of a kubectl context, without spaces"
		case !uidPattern.MatchString(k.UID):
			reason = "uid must be the uid of the kube-system namespace"
		case k.Kubeconfig != "" && !cleanPath(k.Kubeconfig):
			reason = "kubeconfig must be an absolute path"
		case k.Target != "" && !names[k.Target]:
			reason = "target is not the name of a target"
		case k.EKSCluster != "" && k.Target == "":
			reason = "eks_cluster needs a target"
		case k.EKSCluster != "" && !eksPattern.MatchString(k.EKSCluster):
			reason = "eks_cluster must be the name of a cluster in EKS"
		}
		if reason != "" {
			return fmt.Sprintf("clusters[%d].%s", i, reason)
		}
		clusters[k.Name] = true
	}
	for g, members := range c.Groups {
		if !namePattern.MatchString(g) || len(members) == 0 || len(members) > 16 {
			return "each group needs a name of letters, digits, - or _ and 1 to 16 targets"
		}
		seen := map[string]bool{}
		for _, m := range members {
			if !names[m] || seen[m] {
				return "a group names a target twice, or one that does not exist"
			}
			seen[m] = true
		}
	}
	return ""
}

func cleanPath(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

// strictKeys rejects duplicate and case-folded keys, which encoding/json
// would otherwise accept silently. Group names are data, so they are exempt
// from the key list but still checked for duplicates.
func strictKeys(d *json.Decoder, depth int, free bool) bool {
	if depth > 4 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		child := false
		if delim == '{' {
			tok, err := d.Token()
			key, ok := tok.(string)
			if err != nil || !ok || seen[key] {
				return false
			}
			seen[key] = true
			child = depth == 0 && key == "groups"
			if !free {
				switch key {
				case "version", "targets", "groups", "audit_log", "name", "profile", "account", "region", "role", "connection",
					"clusters", "context", "uid", "kubeconfig", "target", "eks_cluster":
				default:
					return false
				}
			}
		}
		if !strictKeys(d, depth+1, child) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

// Select resolves explicit names and groups in the order given. There is no
// wildcard and no default selection.
func (c *Config) Select(names, groups []string) ([]Target, error) {
	all := append([]string{}, names...)
	for _, g := range groups {
		members, ok := c.Groups[g]
		if !ok {
			return nil, c.scopeError()
		}
		all = append(all, members...)
	}
	if len(all) == 0 || len(all) > 16 {
		return nil, c.scopeError()
	}
	byName := map[string]Target{}
	for _, t := range c.Targets {
		byName[t.Name] = t
	}
	out := make([]Target, 0, len(all))
	for _, n := range all {
		t, ok := byName[n]
		if !ok {
			return nil, c.scopeError()
		}
		out = append(out, t)
		delete(byName, n)
	}
	return out, nil
}

// SelectClusters resolves explicit names, like Select.
func (c *Config) SelectClusters(names []string) ([]Cluster, error) {
	var known []string
	byName := map[string]Cluster{}
	for _, k := range c.Clusters {
		byName[k.Name], known = k, append(known, k.Name)
	}
	fail := &ScopeError{ErrClusters, listed("Clusters", known)}
	if len(names) == 0 || len(names) > 16 {
		return nil, fail
	}
	var out []Cluster
	for _, n := range names {
		k, ok := byName[n]
		if !ok {
			return nil, fail
		}
		out = append(out, k)
		delete(byName, n)
	}
	return out, nil
}

// Linked returns the target a cluster is linked to, or nil.
func (c *Config) Linked(k Cluster) *Target {
	for i := range c.Targets {
		if c.Targets[i].Name == k.Target {
			return &c.Targets[i]
		}
	}
	return nil
}

// ScopeError names the configured targets and groups, never what the caller
// asked for.
type ScopeError struct {
	err   error
	names string
}

func (e *ScopeError) Error() string { return e.err.Error() + e.names }
func (e *ScopeError) Unwrap() error { return e.err }

func listed(label string, names []string) string {
	const most = 30
	if n := len(names); n > most {
		names = append(names[:most:most], fmt.Sprintf("and %d more", n-most))
	}
	if len(names) == 0 {
		return ""
	}
	return ". " + label + ": " + strings.Join(names, ", ")
}

func (c *Config) scopeError() error {
	var targets, groups []string
	for _, t := range c.Targets {
		targets = append(targets, t.Name)
	}
	for g := range c.Groups {
		groups = append(groups, g)
	}
	slices.Sort(groups)
	return &ScopeError{ErrScope, listed("Targets", targets) + listed("Groups", groups)}
}

const template = `{
  "version": 1,
  "targets": [
    {
      "name": "example",
      "profile": "your-aws-profile",
      "account": "000000000000",
      "region": "us-east-1",
      "role": "BornageReadOnly"
    }
  ]
}
`

// Init writes a starter file for the operator to edit. It never overwrites.
func Init(path string) error {
	if path == "" || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return ErrWrite
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrExists
	}
	if err != nil {
		return ErrWrite
	}
	_, err = f.WriteString(template)
	if cerr := f.Close(); err != nil || cerr != nil {
		return ErrWrite
	}
	return nil
}
