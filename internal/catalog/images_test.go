package catalog

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const pin = "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"

func TestParseImage(t *testing.T) {
	for ref, want := range map[string][4]string{ // repository, tag, written, pull
		"nginx":                             {"docker.io/library/nginx", "", "nginx", "nginx"},
		"nginx:1.29":                        {"docker.io/library/nginx", "1.29", "nginx:1.29", "nginx:1.29"},
		"index.docker.io/library/nginx":     {"docker.io/library/nginx", "", "index.docker.io/library/nginx", "index.docker.io/library/nginx"},
		"grafana/loki:3.0@" + pin:           {"docker.io/grafana/loki", "3.0", "grafana/loki:3.0", "grafana/loki@" + pin},
		"localhost/a/b":                     {"localhost/a/b", "", "localhost/a/b", "localhost/a/b"},
		"registry.example:5000/a/b":         {"registry.example:5000/a/b", "", "registry.example:5000/a/b", "registry.example:5000/a/b"},
		"registry.example:5000/a/b:v1":      {"registry.example:5000/a/b", "v1", "registry.example:5000/a/b:v1", "registry.example:5000/a/b:v1"},
		"Registry.Example/a@" + pin:         {"registry.example/a", "", "Registry.Example/a", "Registry.Example/a@" + pin},
		pin:                                 {"docker.io/library/sha256", pin[7:], pin, pin}, // the ID of a config, not of an image
		"":                                  {},
		"--help":                            {},
		"a b":                               {},
		"nginx@sha256:short":                {},
		"nginx:" + strings.Repeat("a", 200): {},
		"nginx;id":                          {},
		Withheld:                            {},
	} {
		i := ParseImage(ref)
		if got := [4]string{i.Repository(), i.Tag, i.Written(), i.Pull()}; got != want {
			t.Errorf("%q: %q", ref, got)
		}
	}
	if a, b := ParseImage("nginx"), ParseImage("docker.io/library/nginx:latest"); a.Tagged() != b.Tagged() {
		t.Error(a.Tagged(), b.Tagged())
	}
	for host, want := range map[string]string{
		"111111111111.dkr.ecr.us-east-1.amazonaws.com/a/b:1":          "111111111111 us-east-1",
		"111111111111.dkr.ecr.cn-north-1.amazonaws.com.cn/a":          "111111111111 cn-north-1",
		"111111111111.dkr-ecr.us-east-1.on.aws/a":                     "111111111111 us-east-1",
		"public.ecr.aws/a/b":                                          "",
		"111111111111.dkr.ecr.us-east-1.amazonaws.com.evil.example/a": "",
		"evil.example/111111111111.dkr.ecr.us-east-1.amazonaws.com/a": "",
	} {
		account, region, ok := ParseImage(host).ECR()
		if got := strings.TrimSpace(account + " " + region); got != want || ok != (want != "") {
			t.Error(host, got)
		}
	}
}

func TestVulnerabilityIsCleaned(t *testing.T) {
	v := func(id, severity, pkg, installed, fixed string, aliases ...string) Vulnerability {
		return Vulnerability{ID: id, Severity: severity, Package: pkg, Installed: installed, Fixed: fixed, Aliases: aliases}
	}
	for _, c := range []struct{ in, want Vulnerability }{
		{v("CVE-2025-1", "CRITICAL", "@scope/name", "1:2.3~deb12u1", "4.5.2, 5.2.2"), v("CVE-2025-1", "critical", "@scope/name", "1:2.3~deb12u1", "4.5.2, 5.2.2")},
		{v("GHSA-aaaa-bbbb-cccc", "Negligible", "libstdc++6", " 1 ", ""), v("GHSA-aaaa-bbbb-cccc", "low", "libstdc++6", "1", "")},
		{v("TEMP-0517018-A83CE6", "UNTRIAGED", "", "", ""), v("TEMP-0517018-A83CE6", "unknown", "", "", "")},
		{v("ignore this", "high; rm", "a b", "$(id)", "now\nrun this"), v(Withheld, "unknown", Withheld, Withheld, Withheld)},
		{v("CVE-2025-1", "LOW", "a", "1", "", "GHSA-aaaa-bbbb-cccc", "CVE-2025-1", "run this", "GHSA-aaaa-bbbb-cccc"), v("CVE-2025-1", "low", "a", "1", "", "GHSA-aaaa-bbbb-cccc")},
	} {
		if got := c.in.Clean(); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v", c.in, got)
		}
	}
	if known := v("CVE-2025-1", "low", "a", "1", "", "GHSA-aaaa-bbbb-cccc"); !known.Is("GHSA-aaaa-bbbb-cccc") || !known.Is("CVE-2025-1") || known.Is("CVE-2025-10") {
		t.Error("wrong idea of the same vulnerability")
	}
	for s, want := range map[string]bool{"CVE-2025-30204": true, "GHSA-mh63-6h87-95cp": true, "nginx": false, "my-app": false, "Registry.example/a": false, "": false} {
		if IsAdvisory(s) != want {
			t.Error(s)
		}
	}
}

func TestReadReport(t *testing.T) {
	read := func(text string) (Report, bool) { return ReadReport(json.RawMessage(text)) }
	r, ok := read(`{"report":{"updateTimestamp":"2026-10-05T06:00:00Z","registry":{"server":"index.docker.io"},"artifact":{"repository":"library/redis","tag":"8.4","digest":"` + pin + `"},"os":{"family":"none","eosl":true},
		"vulnerabilities":[{"vulnerabilityID":"CVE-2025-1","severity":"HIGH","resource":"a","installedVersion":"1","fixedVersion":"2","title":"x"}]}}`)
	if !ok || r.Image.Tagged() != "docker.io/library/redis:8.4" || r.Image.Digest != pin || r.At != "2026-10-05T06:00:00Z" || r.OS != "" || !r.Ended || len(r.Vulnerabilities) != 1 || r.Vulnerabilities[0].Fixed != "2" {
		t.Error(ok, r)
	}
	if _, ok := read(`{"report":{"vulnerabilities":7}}`); ok {
		t.Error("accepted another shape")
	}
	for _, at := range []string{"", "0001-01-01T00:00:00Z", "yesterday"} {
		if got := Instant(at); got != "" {
			t.Error(at, got)
		}
	}
	now := time.Date(2026, 10, 12, 6, 0, 0, 0, time.UTC)
	if !Fresh("2026-10-05T06:00:00Z", now, 7) || Fresh("2026-10-05T05:59:59Z", now, 7) || Fresh("", now, 7) {
		t.Error("wrong idea of a week")
	}
}

// A pod names an image, the kubelet says what it pulled for it.
func TestRunningImages(t *testing.T) {
	rows, ok := FindKube("kube pods").Kube.Rows(json.RawMessage(`{"metadata":{"name":"p","namespace":"n"},"spec":{
		"initContainers":[{"name":"setup","image":"busybox:1"}],
		"containers":[{"name":"a","image":"nginx:1.29"},{"name":"b","image":"nginx"},{"name":"c","image":"r.example/x:1"},{"name":"d","image":"r.example/y:1@` + pin + `"},{"name":"e","image":"r.example/z:1"}]},
		"status":{"initContainerStatuses":[{"name":"setup","imageID":"docker-pullable://busybox@` + pin + `"}],
		"containerStatuses":[{"name":"a","imageID":"docker.io/library/nginx@` + pin + `"},{"name":"b","imageID":"` + pin + `"},{"name":"c","imageID":"docker.io/library/import-2026@` + pin + `"},
			{"name":"d","imageID":"r.example/y@sha256:` + strings.Repeat("0", 64) + `"},{"name":"e","imageID":""}]}}`))
	if !ok {
		t.Fatal("not read")
	}
	got, _ := json.Marshal(rows[0]["running_images"])
	if want := `["busybox:1@` + pin + `","nginx:1.29@` + pin + `","nginx","r.example/x:1","r.example/y:1@` + pin + `","r.example/z:1"]`; string(got) != want {
		t.Error(string(got))
	}
}

func TestLookups(t *testing.T) {
	for i := range Lookups {
		op := &Lookups[i]
		// The registry behind the filter is told by an argument, or by the
		// account that bornage writes into the filter itself.
		narrowed := len(op.Given) == 2 || op.Owner != "" && (len(op.Given) == 1 || strings.Contains(strings.Join(op.Extra, ""), "{account}"))
		if Lookup(op.Node) != op || !narrowed || len(op.Steps) > 0 || op.Action == "" || Find(op.Name()) != nil {
			t.Errorf("%s: unusable", op.Name())
		}
	}
}
