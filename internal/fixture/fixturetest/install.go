// Package fixturetest puts the fake adapters on PATH for one test.
package fixturetest

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

const Config = `{"version":1,"targets":[
{"name":"lab-east","profile":"lab","account":"111111111111","region":"us-east-1","role":"BornageReadOnly","connection":"lab_east"},
{"name":"demo-west","profile":"demo","account":"222222222222","region":"us-west-2","role":"BornageReadOnly","connection":"demo_west"},
{"name":"expired","profile":"expired","account":"333333333333","region":"us-east-1","role":"BornageReadOnly"},
{"name":"denied","profile":"denied","account":"444444444444","region":"us-east-1","role":"BornageReadOnly"},
{"name":"wrong-role","profile":"lab","account":"111111111111","region":"us-east-1","role":"Administrator"},
{"name":"wrong-account","profile":"lab","account":"999999999999","region":"us-east-1","role":"BornageReadOnly"},
{"name":"unknown-profile","profile":"nope","account":"111111111111","region":"us-east-1","role":"BornageReadOnly"}],
"clusters":[
{"name":"platform","context":"platform","uid":"0f0e0d0c-0b0a-4908-8706-050403020100","target":"lab-east","eks_cluster":"platform"},
{"name":"plain","context":"platform","uid":"0f0e0d0c-0b0a-4908-8706-050403020100"},
{"name":"wrong-uid","context":"platform","uid":"ffffffff-0b0a-4908-8706-050403020100"},
{"name":"wrong-eks","context":"platform","uid":"0f0e0d0c-0b0a-4908-8706-050403020100","target":"lab-east","eks_cluster":"other"},
{"name":"no-aws","context":"platform","uid":"0f0e0d0c-0b0a-4908-8706-050403020100","target":"wrong-role"},
{"name":"forbidden","context":"forbidden","uid":"0f0e0d0c-0b0a-4908-8706-050403020100"},
{"name":"signed-out","context":"signed-out","uid":"0f0e0d0c-0b0a-4908-8706-050403020100"},
{"name":"no-context","context":"nope","uid":"0f0e0d0c-0b0a-4908-8706-050403020100"}],
"groups":{"sandbox":["lab-east","demo-west"]}}`

var build = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "bornage-fixture")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "aws")
	if msg, err := exec.Command("go", "build", "-o", out, "github.com/caiolombello/bornage/fixtures/adapter").CombinedOutput(); err != nil {
		return msg, err
	}
	return os.ReadFile(out)
})

// Install isolates HOME and PATH and returns the config path. No installed
// adapter stays reachable.
func Install(t *testing.T) string {
	t.Helper()
	data, err := build()
	if err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	dir := t.TempDir()
	for _, name := range []string{"aws", "steampipe", "kubectl", "trivy"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(Config), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	t.Setenv("BORNAGE_CONFIG", path)
	// The fake adapters refuse to run if any of these reach them.
	t.Setenv("AWS_PROFILE", "DO_NOT_PRINT")
	t.Setenv("AWS_ENDPOINT_URL", "https://DO_NOT_PRINT.invalid")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "DO_NOT_PRINT")
	t.Setenv("KUBECONFIG", "/DO_NOT_PRINT")
	return path
}
