package engine

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func TestOutdated(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, covered(t, OutdatedOperations(), Execute))
	rep, err := e.Outdated(t.Context(), pick(t, e, "lab-east", "demo-west"), nil)
	if err != nil || rep.Failed() || rep.Operation != "outdated" || rep.Freshness != "live" {
		t.Fatal(err, rep.Operation)
	}
	if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
		t.Error("leaked a dropped field")
	}
	res := rep.Results[0]
	same(t, lines(res, "type", "id", "name", "version", "default_version", "why", "details"),
		"eks_insight 0b1c7d10-0000-4000-8000-000000000001 Deprecated APIs removed in Kubernetes v1.35 1.35 - EKS reports an error, solve it before the upgrade [in use: /apis/flowcontrol.apiserver.k8s.io/v1beta3/flowschemas replaced with: /apis/flowcontrol.apiserver.k8s.io/v1/flowschemas removed in: 1.35]",
		"eks_addon platform/coredns coredns v1.12.4-eksbuild.1 - EKS reports a problem with it [InsufficientNumberOfReplicas]",
		"eks_addon platform/vpc-cni vpc-cni v1.18.0-eksbuild.1 v1.21.1-eksbuild.1 EKS does not offer this version for Kubernetes 1.34 [newest: v1.23.4-eksbuild.3]",
		"eks_insight 0b1c7d10-0000-4000-8000-000000000003 Cluster health issues - - EKS warns, it may cause trouble []",
		// 1.12.10 is newer than 1.12.4, which text would not say.
		"eks_addon platform/coredns coredns v1.12.4-eksbuild.1 v1.12.10-eksbuild.1 older than the default for Kubernetes 1.34 [newest: v1.13.2-eksbuild.1]")
	if len(res.NotChecked) > 0 || !strings.Contains(res.Note, "not what was installed by hand") {
		t.Error(res.NotChecked, res.Note)
	}
	rep, err = e.Outdated(t.Context(), pick(t, e, "lab-east"), []string{"eks_insight"})
	if err != nil || len(rep.Results[0].Records) != 2 {
		t.Error(err, rep.Results[0].Records)
	}
	if _, err := e.Outdated(t.Context(), pick(t, e, "lab-east"), []string{"bucket"}); !errors.Is(err, ErrType) {
		t.Error(err)
	}
}

func outdatedIn(t *testing.T, s estate, types ...string) report.Result {
	t.Helper()
	e := setup(t, s.run)
	rep, err := e.Outdated(t.Context(), pick(t, e, "lab-east"), types)
	if err != nil || rep.Results[0].Error != nil {
		t.Fatal(err, code(rep.Results[0]))
	}
	return rep.Results[0]
}

func TestOutdatedAddons(t *testing.T) {
	base := func() estate {
		return estate{"eks list-clusters ids": `"a"`, "eks describe-cluster": `{"name":"a","version":"1.34"}`, "eks list-addons ids": `"coredns"`, "eks list-insights": `{"id":"i","cluster_name":"a","name":"x","status":"PASSING","category":"UPGRADE_READINESS"}`,
			"eks describe-addon": `{"name":"arn:aws:eks:us-east-1:111111111111:addon/a/coredns/1ec7a1b2-1111-2222-3333-444455556666","cluster_name":"a","addon_name":"coredns","version":"v1.2.3-eksbuild.1"}`, "eks describe-addon-versions": `{"version":"v1.2.3-eksbuild.1","default":true}`}
	}
	for name, c := range map[string]struct {
		read, answer string
		why          string // of the only record
		unsure       []string
		note         string
	}{
		"current":           {"", "", "", nil, "EKS manages"},
		"newer than usual":  {"eks describe-addon-versions", `{"version":"v1.2.3-eksbuild.1","default":false},{"version":"v1.2.2-eksbuild.9","default":true}`, "", nil, ""},
		"older build":       {"eks describe-addon-versions", `{"version":"v1.2.3-eksbuild.1","default":false},{"version":"v1.2.3-eksbuild.10","default":true}`, "older than the default for Kubernetes 1.34", nil, ""},
		"no default":        {"eks describe-addon-versions", `{"version":"v1.2.3-eksbuild.1","default":false}`, "", []string{"eks_addon"}, "a/coredns"},
		"unknown add-on":    {"eks describe-addon-versions", "", "", []string{"eks_addon"}, "a/coredns"},
		"another scheme":    {"eks describe-addon-versions", `{"version":"v1.2.3-eksbuild.1","default":false},{"version":"2026-01","default":true}`, "", []string{"eks_addon"}, "a/coredns"},
		"offers denied":     {"eks describe-addon-versions", "!access_denied", "", []string{"eks_addon"}, "a/coredns"},
		"offers cut":        {"eks describe-addon-versions", `+{"version":"v1.2.3-eksbuild.1","default":true}`, "", []string{"eks_addon"}, "a/coredns"},
		"add-ons denied":    {"eks describe-addon", "!access_denied", "", []string{"eks_addon"}, ""},
		"clusters denied":   {"eks describe-cluster", "!access_denied", "", []string{"eks_insight", "eks_addon"}, ""},
		"insights denied":   {"eks list-insights", "!access_denied", "", []string{"eks_insight"}, ""},
		"no insights yet":   {"eks list-insights", "", "", []string{"eks_insight"}, "no insights for: a"},
		"only for rollback": {"eks list-insights", `{"id":"i","cluster_name":"a","name":"x","status":"ERROR","category":"ROLLBACK_READINESS"}`, "", nil, ""},
		"undecided":         {"eks list-insights", `{"id":"i","cluster_name":"a","name":"x","status":"UNKNOWN","category":"UPGRADE_READINESS"}`, "EKS could not tell", nil, ""},
		"misconfiguration":  {"eks list-insights", `{"id":"i","cluster_name":"a","name":"x","status":"ERROR","category":"MISCONFIGURATION"}`, "EKS reports an error", nil, ""},
	} {
		s := base()
		if c.read != "" {
			s[c.read] = c.answer
		}
		res := outdatedIn(t, s)
		var want []string
		if c.why != "" {
			want = []string{c.why}
		}
		if got := lines(res, "why"); !slices.Equal(got, want) || !slices.Equal(res.NotChecked, c.unsure) || !strings.Contains(res.Note, c.note) {
			t.Errorf("%s: %q %v %s %v", name, got, res.NotChecked, res.Note, codes(res))
		}
	}
	if res := outdatedIn(t, estate{}); len(res.Records)+len(res.NotChecked) > 0 || res.Note != "" { // no cluster at all
		t.Error(res.Records, res.NotChecked, res.Note)
	}
	for _, c := range []struct {
		a, b      string
		older, ok bool
	}{{"v1.9.0-eksbuild.1", "v1.10.0-eksbuild.1", true, true}, {"v1.0.0", "v1.0.0", false, true}, {"v1.0.0", "v1.0.0-eksbuild.1", true, true}, {"1.2", "1.3.0", false, false}, {"v2.0.0-eksbuild.1", "v1.9.9-eksbuild.9", false, true}} {
		if older, ok := olderAddon(c.a, c.b); older != c.older || ok != c.ok {
			t.Error(c, older, ok)
		}
	}
}

func codes(res report.Result) (out []string) {
	for _, s := range res.Sources {
		if s.Error != nil {
			out = append(out, s.Operation+" "+s.Error.Code)
		}
	}
	return out
}
