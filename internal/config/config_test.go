package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const target = `{"name":"a","profile":"p","account":"111111111111","region":"us-east-1","role":"R","connection":"a"}`

func wrap(targets, rest string) string {
	return `{"version":1,"targets":[` + targets + `]` + rest + `}`
}

func TestParse(t *testing.T) {
	second := strings.NewReplacer(`"a"`, `"b"`).Replace(target)
	for name, ok := range map[string]string{
		"minimal": wrap(target, ""),
		"groups":  wrap(target+","+second, `,"groups":{"all-lab":["a","b"],"version":["a"]},"audit_log":"/var/log/bornage.jsonl"`),
		"sso":     wrap(strings.Replace(target, `"R"`, `"AWSReservedSSO_ReadOnly_0123456789abcdef"`, 1), ""),
	} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s rejected", name)
		}
	}
	for name, bad := range map[string]string{
		"empty":                "",
		"no version":           `{"targets":[` + target + `]}`,
		"future version":       strings.Replace(wrap(target, ""), `:1`, `:2`, 1),
		"no targets":           wrap("", ""),
		"trailing document":    wrap(target, "") + "{}",
		"duplicate key":        wrap(strings.Replace(target, `"profile":"p"`, `"profile":"p","profile":"q"`, 1), ""),
		"case-folded key":      wrap(strings.Replace(target, "profile", "Profile", 1), ""),
		"unknown key":          wrap(strings.Replace(target, "profile", "secret_key", 1), ""),
		"duplicate name":       wrap(target+","+target, ""),
		"duplicate connection": wrap(target+","+strings.Replace(target, `"name":"a"`, `"name":"b"`, 1), ""),
		"flag as profile":      wrap(strings.Replace(target, `"p"`, `"--debug"`, 1), ""),
		"wildcard Region":      wrap(strings.Replace(target, "us-east-1", "*", 1), ""),
		"short account":        wrap(strings.Replace(target, "111111111111", "111", 1), ""),
		"role path":            wrap(strings.Replace(target, `"R"`, `"path/R"`, 1), ""),
		"SQL in connection":    wrap(strings.Replace(target, `"connection":"a"`, `"connection":"a\".x"`, 1), ""),
		"unknown group member": wrap(target, `,"groups":{"g":["zzz"]}`),
		"repeated member":      wrap(target, `,"groups":{"g":["a","a"]}`),
		"empty group":          wrap(target, `,"groups":{"g":[]}`),
		"duplicate group":      wrap(target, `,"groups":{"g":["a"],"g":["a"]}`),
		"relative audit log":   wrap(target, `,"audit_log":"audit.jsonl"`),
		"audit log traversal":  wrap(target, `,"audit_log":"/var/../etc/x"`),
	} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
}

// The reason says where to look and never repeats what the file holds.
func TestInvalidSaysWhy(t *testing.T) {
	lines := "{\n\"version\":1,\n\"targets\":[\n" + target + "\n]\n}"
	cluster := `{"name":"c","context":"x","uid":"0f0e0d0c-0b0a-4908-8706-050403020100"}`
	for _, c := range []struct{ old, new, reason string }{
		{`"version":1,`, `"version":1`, "line 3 is not valid JSON"},
		{lines, "", "line 1 is not valid JSON"},
		{lines, lines + "\n{}", "line 7 is not valid JSON"},
		{`"profile"`, `"DO_NOT_PRINT"`, "line 4 has a key that is unknown, repeated or in the wrong place"},
		{`"profile":"p"`, `"profile":"p","profile":"DO_NOT_PRINT"`, "line 4 has a key that is unknown, repeated or in the wrong place"},
		{`"profile"`, `"uid"`, "a key is in the wrong place, compare it with config.example.json"},
		{`"111111111111"`, `111111111111`, "line 4 has a value of the wrong kind, such as a number without quotes"},
		{lines, "\n\n" + strings.Replace(lines, `"111111111111"`, `111111111111`, 1), "line 6 has a value of the wrong kind, such as a number without quotes"},
		{`:1,`, `:2,`, "version must be 1"},
		{target, "", "it needs at least one target or cluster"},
		{`"version":1,`, `"version":1,"audit_log":"DO_NOT_PRINT",`, "audit_log must be an absolute path"},
		{`"111111111111"`, `"DO_NOT_PRINT"`, "targets[0].account must be 12 digits, in quotes"},
		{`"us-east-1"`, `"DO_NOT_PRINT"`, "targets[0].region must be one Region, such as us-east-1"},
		{`"R"`, `"DO_NOT_PRINT/R"`, "targets[0].role must be the name of the role, without its path or ARN"},
		{`"p"`, `"DO NOT_PRINT"`, "targets[0].profile must be the name of an AWS CLI profile, without spaces"},
		{`"name":"a"`, `"name":"DO NOT_PRINT"`, "targets[0].name must be 1 to 64 letters, digits, - or _"},
		{target, target + "," + target, "targets[1].name is already taken by another target"},
		{"\n]", "\n],\"clusters\":[" + cluster + "," + cluster + "]", "clusters[1].name is already taken by another cluster"},
		{"\n]", "\n],\"clusters\":[" + strings.Replace(cluster, "}", `,"target":"DO_NOT_PRINT"}`, 1) + "]", "clusters[0].target is not the name of a target"},
		{"\n]", "\n],\"groups\":{\"DO_NOT_PRINT\":[]}", "each group needs a name of letters, digits, - or _ and 1 to 16 targets"},
		{"\n]", "\n],\"groups\":{\"g\":[\"DO_NOT_PRINT\"]}", "a group names a target twice, or one that does not exist"},
	} {
		_, err := Parse([]byte(strings.Replace(lines, c.old, c.new, 1)))
		if !errors.Is(err, ErrInvalid) || err.Error() != "config is invalid: "+c.reason {
			t.Errorf("want %q, got %v", c.reason, err)
		}
	}
}

func TestLoadChecksTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if _, err := Load(path); err != ErrMissing {
		t.Error(err)
	}
	if err := os.WriteFile(path, []byte(wrap(target, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Error(err)
	}
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != ErrWritable {
		t.Error(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("directory accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "big"), make([]byte, maxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, "big")); !errors.Is(err, ErrInvalid) {
		t.Error("oversized file accepted")
	}
}

func TestInitNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "config.json")
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode(), err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal("starter config does not load")
	}
	if err := Init(path); err != ErrExists {
		t.Fatal(err)
	}
}

func TestSelect(t *testing.T) {
	c, err := Parse([]byte(wrap(target+","+strings.ReplaceAll(target, `"a"`, `"b"`), `,"groups":{"g":["b","a"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Select(nil, []string{"g"})
	if err != nil || got[0].Name != "b" || got[1].Name != "a" {
		t.Fatal(got, err)
	}
	for _, bad := range [][2][]string{{nil, nil}, {{"*"}, nil}, {{"a", "a"}, nil}, {{"a"}, {"g"}}, {nil, {"nope"}}} {
		if _, err := c.Select(bad[0], bad[1]); !errors.Is(err, ErrScope) || strings.Contains(err.Error(), "nope") {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestScopeErrorListsAreCapped(t *testing.T) {
	c := &Config{}
	for i := range 40 {
		c.Targets = append(c.Targets, Target{Name: fmt.Sprintf("t%02d", i)})
	}
	_, err := c.Select(nil, nil)
	if err == nil || !strings.HasSuffix(err.Error(), ", t29, and 10 more") {
		t.Fatal(err)
	}
}

func TestClusters(t *testing.T) {
	const uid = "0f0e0d0c-0b0a-4908-8706-050403020100"
	const cluster = `{"name":"k","context":"arn:aws:eks:us-east-1:111111111111:cluster/k","uid":"` + uid + `"}`
	with := func(more string) string { return strings.TrimSuffix(cluster, "}") + more + "}" }
	for name, ok := range map[string]string{
		"alone":  `{"version":1,"targets":[],"clusters":[` + cluster + `]}`,
		"linked": wrap(target, `,"clusters":[`+with(`,"target":"a","eks_cluster":"k","kubeconfig":"/home/x/.kube/other"`)+`]`),
	} {
		c, err := Parse([]byte(ok))
		if err != nil {
			t.Fatal(name, err)
		}
		if linked := c.Linked(c.Clusters[0]); (linked != nil) != (name == "linked") {
			t.Error(name, linked)
		}
	}
	for name, bad := range map[string]string{
		"no context":            `{"name":"k","uid":"` + uid + `"}`,
		"no uid":                `{"name":"k","context":"k"}`,
		"flag as context":       strings.Replace(cluster, "arn:aws", "--arn", 1),
		"space in context":      strings.Replace(cluster, "arn:aws", "arn aws", 1),
		"upper case uid":        strings.Replace(cluster, "0f0e0d0c", "0F0E0D0C", 1),
		"relative kubeconfig":   with(`,"kubeconfig":"config"`),
		"traversal":             with(`,"kubeconfig":"/a/../b"`),
		"unknown target":        with(`,"target":"zzz"`),
		"EKS without a target":  with(`,"eks_cluster":"k"`),
		"flag as EKS cluster":   with(`,"target":"a","eks_cluster":"--debug"`),
		"unknown key":           with(`,"token":"x"`),
		"the same name twice":   cluster + "," + cluster,
		"name with a line feed": strings.Replace(cluster, `"name":"k"`, `"name":"k\n"`, 1),
	} {
		if _, err := Parse([]byte(wrap(target, `,"clusters":[`+bad+`]`))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
	c, err := Parse([]byte(wrap(target, `,"clusters":[`+cluster+","+strings.Replace(cluster, `"name":"k"`, `"name":"l"`, 1)+`]`)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.SelectClusters([]string{"l", "k"}); err != nil || got[0].Name != "l" || got[1].Name != "k" {
		t.Error(got, err)
	}
	for _, bad := range [][]string{nil, {"*"}, {"k", "k"}, {"nope"}, {"a"}, make([]string, 17)} {
		if _, err := c.SelectClusters(bad); !errors.Is(err, ErrClusters) || strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "Clusters: k, l") {
			t.Errorf("%v: %v", bad, err)
		}
	}
}
