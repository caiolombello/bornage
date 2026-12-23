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
	ErrWritable = errors.New("config must not be writable by group or others, run: chmod 600")
	ErrInvalid  = errors.New("config is invalid, compare it with config.example.json")
	ErrScope    = errors.New("select 1 to 16 configured targets with --target or --group")
	ErrClusters = errors.New("select 1 to 16 configured clusters with --cluster")
	ErrExists   = errors.New("config already exists, left unchanged")
	ErrWrite    = errors.New("cannot write config")
)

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
		return nil, ErrInvalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrInvalid
	}
	// The file decides which accounts are reachable. Its integrity matters
	// more than its confidentiality.
	if info.Mode().Perm()&0o022 != 0 {
		return nil, ErrWritable
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, ErrInvalid
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	if !strictKeys(json.NewDecoder(bytes.NewReader(data)), 0, false) {
		return nil, ErrInvalid
	}
	var c Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || !c.valid() {
		return nil, ErrInvalid
	}
	return &c, nil
}

func (c *Config) valid() bool {
	if c.Version != 1 || len(c.Targets)+len(c.Clusters) == 0 || len(c.Targets) > 64 || len(c.Clusters) > 64 || len(c.Groups) > 32 {
		return false
	}
	if c.AuditLog != "" && (!filepath.IsAbs(c.AuditLog) || filepath.Clean(c.AuditLog) != c.AuditLog) {
		return false
	}
	names, connections := map[string]bool{}, map[string]bool{}
	for _, t := range c.Targets {
		if !namePattern.MatchString(t.Name) || names[t.Name] || !profilePattern.MatchString(t.Profile) ||
			!rolePattern.MatchString(t.Role) || !regionPattern.MatchString(t.Region) || !accountPattern.MatchString(t.Account) {
			return false
		}
		names[t.Name] = true
		if t.Connection != "" {
			if !connectionPattern.MatchString(t.Connection) || connections[t.Connection] {
				return false
			}
			connections[t.Connection] = true
		}
	}
	clusters := map[string]bool{}
	for _, k := range c.Clusters {
		if !namePattern.MatchString(k.Name) || clusters[k.Name] || !contextPattern.MatchString(k.Context) || !uidPattern.MatchString(k.UID) ||
			(k.Kubeconfig != "" && (!filepath.IsAbs(k.Kubeconfig) || filepath.Clean(k.Kubeconfig) != k.Kubeconfig)) ||
			(k.Target != "" && !names[k.Target]) || (k.EKSCluster != "" && (k.Target == "" || !eksPattern.MatchString(k.EKSCluster))) {
			return false
		}
		clusters[k.Name] = true
	}
	for g, members := range c.Groups {
		if !namePattern.MatchString(g) || len(members) == 0 || len(members) > 16 {
			return false
		}
		seen := map[string]bool{}
		for _, m := range members {
			if !names[m] || seen[m] {
				return false
			}
			seen[m] = true
		}
	}
	return true
}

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
