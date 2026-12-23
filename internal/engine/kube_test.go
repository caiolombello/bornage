package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func clusters(t *testing.T, e *Engine, names ...string) []config.Cluster {
	t.Helper()
	picked, err := e.cfg.SelectClusters(names)
	if err != nil {
		t.Fatal(err)
	}
	return picked
}

// Every kind, with every field, against objects full of what must not leave.
func TestEveryKindEndToEnd(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	for i := range catalog.Kube {
		op := &catalog.Kube[i]
		rep, err := e.KubeInventory(t.Context(), clusters(t, e, "platform"), Inventory{Operation: op.Name(), Fields: []string{"*"}})
		if err != nil {
			t.Fatal(op.Name(), err)
		}
		res := rep.Results[0]
		if res.Error != nil || rep.Operation != op.Name() || rep.Freshness != "live" || res.Scope != nil || res.Cluster.Name != "platform" {
			t.Fatal(op.Name(), code(res), rep.Operation)
		}
		if op.Kube.Group == "gateway.networking.k8s.io" { // the synthetic cluster does not have the Gateway API
			if res.Observed != 0 || res.Error != nil {
				t.Error(op.Name(), res.Observed)
			}
			continue
		}
		if res.Observed == 0 || len(res.Records[0]) != len(op.Fields) {
			t.Error(op.Name(), res.Observed)
		}
		if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
			t.Error(op.Name(), "leaked a dropped field")
		}
	}
	rep, err := e.KubeInventory(t.Context(), clusters(t, e, "platform"), Inventory{Operation: "kube pods", Where: []string{"beyond_baseline=privileged"}, CountBy: "images"})
	if data, _ := json.Marshal(rep.Results[0].Records); err != nil || string(data) != `[{"images":"registry.example/monitoring/agent","count":2}]` {
		t.Error(err, string(data))
	}
	for name, want := range map[string]error{"kube secrets": ErrOperation, "ec2 describe-instances": ErrOperation, "pods": ErrOperation} {
		if _, err := e.KubeInventory(t.Context(), clusters(t, e, "platform"), Inventory{Operation: name}); !errors.Is(err, want) {
			t.Error(name, err)
		}
	}
	if _, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: "kube pods"}); !errors.Is(err, ErrOperation) {
		t.Error("a kind was taken for an AWS operation")
	}
}

// Nothing is read from a cluster that is not the configured one.
func TestClusterIsConfirmedBeforeReading(t *testing.T) {
	fixturetest.Install(t)
	var lock sync.Mutex
	var asked []string
	e := setup(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		lock.Lock()
		asked = append(asked, a[len(a)-1])
		lock.Unlock()
		return Execute(ctx, tool, a...)
	})
	for name, want := range map[string]string{"wrong-uid": "cluster_mismatch", "signed-out": "cluster_credentials", "no-context": "context_not_found", "forbidden": "cluster_denied"} {
		asked = nil
		rep, err := e.KubeInventory(t.Context(), clusters(t, e, name), Inventory{Operation: "kube pods"})
		if err != nil || code(rep.Results[0]) != want || !rep.Failed() {
			t.Error(name, err, code(rep.Results[0]))
		}
		if name != "forbidden" && !slices.Equal(asked, []string{systemNamespace}) {
			t.Error(name, "went on reading:", asked)
		}
		if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
			t.Error(name, "leaked a message")
		}
		if name == "forbidden" {
			continue // an incomplete answer, see below
		}
		if rep, err := e.TraceCluster(t.Context(), clusters(t, e, name), Trace{ID: "service/shop/web", Depth: 1}); err != nil || code(rep.Results[0]) != want {
			t.Error(name, err, code(rep.Results[0]))
		}
		if rep, err := e.ExposedInClusters(t.Context(), clusters(t, e, name), nil); err != nil || code(rep.Results[0]) != want {
			t.Error(name, err, code(rep.Results[0]))
		}
	}
	// One cluster that fails does not hide the other.
	rep, err := e.KubeInventory(t.Context(), clusters(t, e, "wrong-uid", "plain"), Inventory{Operation: "kube nodes"})
	if err != nil || code(rep.Results[0]) != "cluster_mismatch" || rep.Results[1].Observed != 2 {
		t.Error(err, rep)
	}
}

// The arguments are the whole contract with kubectl.
func TestKubectlArguments(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	var got []string
	e := setup(t, func(_ context.Context, tool string, a ...string) ([]byte, string) {
		got = append([]string{tool}, a...)
		return nil, "adapter_failed"
	})
	k := config.Cluster{Name: "x", Context: "some:context"}
	e.kubectl(t.Context(), k, "/p")
	if want := []string{"kubectl", "--kubeconfig", filepath.Join(home, ".kube", "config"), "--context", "some:context", "get", "--raw", "/p"}; !slices.Equal(got, want) {
		t.Error(got)
	}
	k.Kubeconfig = "/elsewhere/config"
	if e.kubectl(t.Context(), k, "/p"); got[2] != k.Kubeconfig {
		t.Error(got)
	}
}

func TestKubectlFailures(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir)
	for message, want := range map[string]string{
		`error: context "x" does not exist`:                                                                    "context_not_found",
		`error: You must be logged in to the server (Unauthorized)`:                                            "cluster_credentials",
		`Unable to connect to the server: getting credentials: exec: executable aws failed with exit code 255`: "cluster_credentials",
		"Error loading SSO Token: Token for x does not exist\nUnable to connect to the server: getting credentials: exec: executable aws failed with exit code 255": "session_expired",
		`Error from server (Forbidden): pods is forbidden: User "x" cannot list resource "pods"`:                                                                    "cluster_denied",
		`Error from server (NotFound): the server could not find the requested resource`:                                                                            "not_installed",
		`Error from server (Expired): The provided continue parameter is too old`:                                                                                   "list_expired",
		`Error from server (TooManyRequests): the server has received too many requests`:                                                                            "throttled",
		`Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority`:                                         "cluster_certificate",
		`The connection to the server 127.0.0.1:6443 was refused - did you specify the right host or port?`:                                                         "cluster_unreachable",
		`Unable to connect to the server: dial tcp: lookup x: no such host`:                                                                                         "cluster_unreachable",
		`DO_NOT_PRINT`: "adapter_failed",
	} {
		if err := os.WriteFile(filepath.Join(dir, "message"), []byte(message), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("#!/bin/sh\n/bin/cat \"$HOME/message\" >&2; exit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if data, got := Execute(t.Context(), "kubectl"); got != want || data != nil {
			t.Errorf("%s: %s", message, got)
		}
	}
}

// pages answers a list of pods with the given pages.
func pages(answers ...string) (Runner, *[]string) {
	asked := &[]string{}
	return func(_ context.Context, _ string, a ...string) ([]byte, string) {
		path := a[len(a)-1]
		if path == systemNamespace {
			return []byte(`{"kind":"NamespaceList","items":[{"metadata":{"name":"kube-system","uid":"` + fixture.ClusterUID + `"}}]}`), ""
		}
		*asked = append(*asked, path)
		answer := answers[min(len(*asked), len(answers))-1]
		if code, failed := strings.CutPrefix(answer, "!"); failed {
			return nil, code
		}
		return []byte(answer), ""
	}, asked
}

func TestPagesOfACluster(t *testing.T) {
	list := func(token string, names ...string) string {
		var items []string
		for _, n := range names {
			items = append(items, `{"metadata":{"name":"`+n+`","namespace":"n"}}`)
		}
		return `{"kind":"PodList","metadata":{"continue":"` + token + `"},"items":[` + strings.Join(items, ",") + `]}`
	}
	read := func(answers ...string) (report.Result, []string) {
		run, asked := pages(answers...)
		e := setup(t, run)
		rep, err := e.KubeInventory(t.Context(), clusters(t, e, "plain"), Inventory{Operation: "kube pods", Fields: []string{"name"}})
		if err != nil {
			t.Fatal(err)
		}
		return rep.Results[0], *asked
	}
	res, asked := read(list("abc.DEF_1-=", "b", "c"), list("", "a"))
	if data, _ := json.Marshal(res.Records); string(data) != `[{"name":"n/a"},{"name":"n/b"},{"name":"n/c"}]` || len(asked) != 2 || !strings.HasSuffix(asked[1], "&continue=abc.DEF_1-%3D") {
		t.Error(string(data), asked)
	}
	// It stops at the same limit as a read from AWS, and says so.
	res, asked = read(list("more", "a"))
	if len(asked) != sourceLimit/catalog.KubePage || !slices.Equal(res.Truncated, []string{"source"}) {
		t.Error(len(asked), res.Truncated)
	}
	for name, answers := range map[string][]string{
		"list_expired":     {list("x", "a"), "!list_expired"},
		"not_installed":    {"!not_installed"}, // only an addon may be missing
		"invalid_response": {`{"kind":"Status","items":[]}`},
	} {
		if res, _ := read(answers...); code(res) != name || res.Observed != 0 {
			t.Error(name, code(res), res.Observed)
		}
	}
	for _, bad := range []string{`[]`, `{"kind":"PodList","items":[7]}`, `{"kind":"PodList","items":[{"spec":{"containers":7}}]}`, `{"kind":"PodList","items":[]} x`,
		list("a&fieldSelector=b"), list(strings.Repeat("a", 9000))} {
		if res, _ := read(bad); code(res) != "invalid_response" {
			t.Errorf("%.60s: %s", bad, code(res))
		}
	}
	// An answer that is not what was asked for must not pass as the cluster.
	for _, bad := range []string{`{}`, `{"items":[{"metadata":{"name":"other","uid":"` + fixture.ClusterUID + `"}}]}`, `{"items":[]}`} {
		e := setup(t, func(context.Context, string, ...string) ([]byte, string) { return []byte(bad), "" })
		rep, _ := e.KubeInventory(t.Context(), clusters(t, e, "plain"), Inventory{Operation: "kube pods"})
		if code(rep.Results[0]) != "cluster_mismatch" {
			t.Error(bad, code(rep.Results[0]))
		}
	}
}

func TestTraceCluster(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, covered(t, TraceOperations(), Execute))
	run := func(cluster, id string, depth int) report.Result {
		t.Helper()
		rep, err := e.TraceCluster(t.Context(), clusters(t, e, cluster), Trace{ID: id, Depth: depth})
		if err != nil {
			t.Fatal(err)
		}
		return rep.Results[0]
	}
	has := func(r report.Result, direction, kind, id string) bool {
		return slices.ContainsFunc(r.Records, func(rec report.Record) bool {
			return rec.Get("direction") == direction && rec.Get("type") == kind && rec.Get("id") == id
		})
	}
	lab := fixture.Accounts["lab"]
	web := run("platform", "deployment/shop/web", 3)
	if web.Error != nil || web.Scope == nil || web.Note != "" || !has(web, "references", "role", "storefront-web") || !has(web, "references", "kube_service_account", "shop/web") ||
		!has(web, "referenced_by", "kube_service", "shop/web") || !has(web, "referenced_by", "kube_ingress", "shop/web") || !has(web, "referenced_by", "load_balancer", "storefront") {
		t.Fatal(web.Note, web.Records)
	}
	if got := run("platform", "pod/shop/web-6d5f7c9b8-aaaaa", 2); !has(got, "references", "instance", fixture.ID(lab, "i-", "worker-01")) {
		t.Error(got.Records)
	}
	// From the side of AWS: what in the cluster uses this role.
	if got := run("platform", "role/storefront-web", 2); !has(got, "referenced_by", "kube_service_account", "shop/web") || !has(got, "referenced_by", "kube_workload", "deployment/shop/web") {
		t.Error(got.Records)
	}
	if got := run("platform", "load_balancer/storefront", 1); !has(got, "references", "kube_ingress", "shop/web") {
		t.Error(got.Records)
	}
	// EKS Pod Identity gives data/queue a role, unless the name of the EKS
	// cluster in the config is that of another one.
	if got := run("platform", "serviceaccount/data/queue", 1); !slices.ContainsFunc(got.Records, func(r report.Record) bool { return r.Get("type") == "role" }) {
		t.Error(got.Records)
	}
	if got := run("wrong-eks", "serviceaccount/data/queue", 1); slices.ContainsFunc(got.Records, func(r report.Record) bool { return r.Get("type") == "role" }) || !strings.Contains(got.Note, "Pod Identity") {
		t.Error(got.Note, got.Records)
	}
	// Without a target the whole ARN is all there is to say about the role.
	if got := run("plain", "service_account/shop/web", 1); got.Scope != nil || !has(got, "references", "role", "arn:aws:iam::"+lab.ID+":role/shop/storefront-web") {
		t.Error(got.Records)
	}
	// An AWS side that cannot be read leaves the cluster readable, and shows.
	got := run("no-aws", "deployment/shop/web", 2)
	if got.Error != nil || !has(got, "referenced_by", "kube_service", "shop/web") || len(got.Sources) == 0 || got.Sources[0].Operation != callerIdentity || code(report.Result{Error: got.Sources[0].Error}) != "identity_mismatch" {
		t.Error(code(got), got.Sources)
	}
	if got := run("platform", "deployment/shop/none", 1); code(got) != "not_found" {
		t.Error(code(got))
	}
	if got := run("forbidden", "deployment/shop/web", 1); code(got) != "search_incomplete" {
		t.Error(code(got))
	}
	for _, bad := range []string{"", "a b", "../x", "--raw"} {
		if _, err := e.TraceCluster(t.Context(), clusters(t, e, "plain"), Trace{ID: bad, Depth: 1}); err != ErrTrace {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := e.TraceCluster(t.Context(), clusters(t, e, "plain", "platform"), Trace{ID: "pod/a/b", Depth: 1}); err != ErrTrace {
		t.Error("two clusters accepted")
	}
	if _, err := e.TraceCluster(t.Context(), clusters(t, e, "plain"), Trace{ID: "pod/a/b", Depth: 1, Types: []string{"kube_secret"}}); !errors.Is(err, ErrType) {
		t.Error(err)
	}
	if _, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: "x", Depth: 1, Types: []string{"kube_pod"}}); !errors.Is(err, ErrType) {
		t.Error("a trace of a target took a kind", err)
	}
}

func TestExposedInClusters(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, covered(t, ExposedOperations(), Execute))
	get := func(name string) report.Result {
		t.Helper()
		rep, err := e.ExposedInClusters(t.Context(), clusters(t, e, name), nil)
		if err != nil || rep.Results[0].Error != nil {
			t.Fatal(name, err, code(rep.Results[0]))
		}
		if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
			t.Error("leaked a dropped field")
		}
		return rep.Results[0]
	}
	res := get("platform")
	want := map[string][]string{
		// Neither the classic load balancer of shop/cart nor the node port of
		// shop/web has an open security group.
		"kube_ingress": {"shop/web"}, "kube_public_workload": {"deployment/shop/web"},
		"kube_binding": {"everyone-views"}, "kube_admin": {"monitoring/agent", "shop/deployer"}, "kube_privileged_workload": {"daemonset/monitoring/agent"},
		"kube_floating_image": {"docker.io/library/busybox", "registry.example/monitoring/agent", "registry.example/shop/cart:latest"}, "kube_open_namespace": {"monitoring", "shop"},
	}
	got := listed(res)
	for _, ids := range got {
		slices.Sort(ids)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if string(a) != string(b) || len(res.NotChecked) > 0 || len(res.Sources) > 0 {
		t.Errorf("got  %s %v %v\nwant %s", a, res.NotChecked, res.Sources, b)
	}
	if res.Note != clusterNote+clusterAccessNote+accessNote {
		t.Error(res.Note)
	}
	for _, r := range res.Records {
		if r.Get("id") == "deployment/shop/web" && r.Get("type") == "kube_public_workload" {
			if s := fmt.Sprint(r.Get("ports"), r.Get("service_account"), r.Get("cluster_access"), r.Get("role"), r.Get("role_access")); s != "[tcp/443]shop/webnot_fullstorefront-webfull" {
				t.Error(s)
			}
		}
	}
	// Without a target, what stands behind a host name is unknown and not safe.
	res = get("plain")
	if !slices.Equal(res.NotChecked, []string{"kube_service", "kube_ingress", "kube_public_workload"}) || !strings.Contains(res.Note, unlinkedNote) || len(listed(res)["kube_admin"]) != 2 {
		t.Error(res.NotChecked, res.Note)
	}
	// A denied read judges nothing.
	rep, err := e.ExposedInClusters(t.Context(), clusters(t, e, "forbidden"), nil)
	if err != nil || len(rep.Results[0].NotChecked) != len(clusterRules) || len(rep.Results[0].Records) > 0 {
		t.Error(err, rep.Results[0].NotChecked, rep.Results[0].Records)
	}
	if _, err := e.ExposedInClusters(t.Context(), clusters(t, e, "plain"), []string{"bucket"}); !errors.Is(err, ErrType) {
		t.Error(err)
	}
	if _, err := e.Exposed(t.Context(), pick(t, e, "lab-east"), []string{"kube_admin"}); !errors.Is(err, ErrType) {
		t.Error(err)
	}
}

// kubernetes answers from tables, like estate, for one situation in a cluster:
// a resource to its objects, or to !code.
type kubernetes map[string]string

func (k kubernetes) run(t *testing.T, aws estate) Runner {
	allowed := map[string]bool{systemNamespace: true}
	for i := range catalog.Kube {
		allowed[catalog.Kube[i].Kube.Path("")] = true
	}
	return func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		if tool == "aws" {
			return aws.run(ctx, tool, a...)
		}
		path := a[len(a)-1]
		if !allowed[path] {
			t.Errorf("%s is not in the catalog", path)
		}
		if path == systemNamespace {
			return []byte(`{"items":[{"metadata":{"name":"kube-system","uid":"` + fixture.ClusterUID + `"}}]}`), ""
		}
		u, _ := url.Parse(path)
		answer := k[u.Path[strings.LastIndex(u.Path, "/")+1:]]
		if code, failed := strings.CutPrefix(answer, "!"); failed {
			return nil, code
		}
		return []byte(`{"kind":"List","items":[` + answer + `]}`), ""
	}
}

// covered fails on a call to AWS that the printed policy does not allow.
func covered(t *testing.T, ops []*catalog.Op, run Runner) Runner {
	allowed := map[string]bool{"sts get-caller-identity": true}
	for _, op := range ops {
		allowed[op.Name()] = true
		for _, step := range op.Steps {
			allowed[op.Service+" "+step.Command] = true
		}
	}
	return func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		if at := slices.Index(a, "--no-cli-auto-prompt") + 1; tool == "aws" && !allowed[a[at]+" "+a[at+1]] {
			t.Errorf("%s %s is not in the policy", a[at], a[at+1])
		}
		return run(ctx, tool, a...)
	}
}

func dangersIn(t *testing.T, cluster string, k kubernetes, aws estate, types ...string) report.Result {
	t.Helper()
	e := setup(t, covered(t, ExposedOperations(), k.run(t, aws)))
	rep, err := e.ExposedInClusters(t.Context(), clusters(t, e, cluster), types)
	if err != nil || rep.Results[0].Error != nil {
		t.Fatal(err, code(rep.Results[0]))
	}
	return rep.Results[0]
}

func named1(namespace, name, more string) string {
	return `{"metadata":{"namespace":"` + namespace + `","name":"` + name + `"}` + more + `}`
}

// The same rows in every test about a way in.
const (
	openGroup   = `{"group_id":"sg-0000000a","world_open_ports":["tcp/443","tcp/30000-32767"],"world_open_ports_ipv6":[]}`
	closedGroup = `{"group_id":"sg-0000000b","world_open_ports":[],"world_open_ports_ipv6":[]}`
	publicTable = `{"route_table_id":"rtb-0000000a","subnet_ids":["subnet-0000000a"],"internet_gateway_ids":["igw-0000000a"],"ipv6_internet_gateway_ids":[]}`
)

func TestWaysIntoACluster(t *testing.T) {
	service := func(spec, status string) string {
		return named1("shop", "web", `,"spec":{"type":"LoadBalancer","ports":[{"protocol":"TCP","port":443`+spec+`,"status":{"loadBalancer":{"ingress":[`+status+`]}}`)
	}
	balancer := func(scheme, group string) estate {
		return estate{"ec2 describe-security-groups": openGroup + "," + closedGroup, "ec2 describe-route-tables": publicTable,
			"elbv2 describe-load-balancers":     `{"name":"front","dns_name":"Front.example","scheme":"` + scheme + `","subnet_ids":["subnet-0000000a"],"security_group_ids":["` + group + `"]}`,
			"elbv2 describe-load-balancers ids": `"arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/front/0123456789abcdef"`,
			"elbv2 describe-listeners":          `{"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/front/0123456789abcdef/0123456789abcdef","load_balancer_name":"front","protocol":"HTTPS","port":443}`}
	}
	classic := func(scheme, group, listener string) estate {
		s := balancer(scheme, group)
		s["elb describe-load-balancers"] = `{"name":"old","dns_name":"front.example","scheme":"` + scheme + `","subnet_ids":["subnet-0000000a"],"security_group_ids":["` + group + `"],"ports":["` + listener + `"],"instance_ids":[]}`
		delete(s, "elbv2 describe-load-balancers")
		return s
	}
	denied := balancer("internal", "sg-0000000b")
	denied["ec2 describe-security-groups"] = "!access_denied"
	const host, plain = `{"hostname":"front.EXAMPLE"}`, `}]}`
	for name, tc := range map[string]struct {
		cluster, service string
		aws              estate
		want             string // ports, or closed, or unknown
	}{
		"public address":              {"plain", service(plain, `{"ip":"203.0.113.9"}`), nil, "[tcp/443]"},
		"public IPv6 address":         {"plain", service(plain, `{"ip":"2001:4860::9"}`), nil, "[tcp/443]"},
		"private address":             {"plain", service(plain, `{"ip":"10.0.0.9"}`), nil, "closed"},
		"carrier address":             {"plain", service(plain, `{"ip":"100.64.0.9"}`), nil, "closed"},
		"limited to an office":        {"plain", service(`}],"loadBalancerSourceRanges":["192.0.2.0/24"]}`, `{"ip":"203.0.113.9"}`), nil, "closed"},
		"limited to everything":       {"plain", service(`}],"loadBalancerSourceRanges":["192.0.2.0/24","0.0.0.0/0"]}`, `{"ip":"203.0.113.9"}`), nil, "[tcp/443]"},
		"external address":            {"plain", service(`}],"externalIPs":["203.0.113.9"]}`, ``), nil, "[tcp/443]"},
		"host without a target":       {"plain", service(plain, host), nil, "unknown"},
		"open load balancer":          {"platform", service(plain, host), balancer("internet-facing", "sg-0000000a"), "[tcp/443]"},
		"load balancer behind groups": {"platform", service(plain, host), balancer("internet-facing", "sg-0000000b"), "closed"},
		"internal load balancer":      {"platform", service(plain, host), balancer("internal", "sg-0000000a"), "closed"},
		"unknown load balancer":       {"platform", service(plain, `{"hostname":"other.example"}`), balancer("internal", "sg-0000000a"), "unknown"},
		"group that is not listed":    {"platform", service(plain, host), balancer("internet-facing", "sg-0000000c"), "unknown"},
		"classic, group not listed":   {"platform", service(plain, host), classic("internet-facing", "sg-0000000c", "tcp/443"), "unknown"},
		"groups denied":               {"platform", service(plain, host), denied, "unknown"},
		"open classic":                {"platform", service(plain, host), classic("internet-facing", "sg-0000000a", "tcp/443"), "[tcp/443]"},
		"classic on a closed port":    {"platform", service(plain, host), classic("internet-facing", "sg-0000000a", "tcp/80"), "closed"},
		"internal classic":            {"platform", service(plain, host), classic("internal", "sg-0000000a", "tcp/443"), "closed"},
	} {
		res := dangersIn(t, tc.cluster, kubernetes{"services": tc.service}, tc.aws, "kube_service")
		got := "closed"
		if len(res.NotChecked) > 0 {
			got = "unknown"
		}
		if len(res.Records) > 0 {
			got = fmt.Sprint(res.Records[0].Get("ports"))
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s, %v", name, got, tc.want, res.Records)
		}
	}
}

func TestNodePorts(t *testing.T) {
	const instance = "i-0123456789abcdef0"
	service := func(port string) string {
		return named1("shop", "web", `,"spec":{"type":"NodePort","ports":[{"protocol":"TCP","port":80,"nodePort":`+port+`}]}`)
	}
	node := func(provider, address string) string {
		return `{"metadata":{"name":"n1"},"spec":{"providerID":"` + provider + `"},"status":{"addresses":[{"type":"ExternalIP","address":"` + address + `"}]}}`
	}
	aws := func(group, address string) estate {
		return estate{"ec2 describe-security-groups": openGroup + "," + closedGroup, "ec2 describe-route-tables": publicTable,
			"ec2 describe-instances":          `{"instance_id":"` + instance + `","subnet_id":"subnet-0000000a","security_group_ids":["` + group + `"]}`,
			"ec2 describe-network-interfaces": `{"network_interface_id":"eni-0123456789abcdef0","attached_instance_id":"` + instance + `","subnet_id":"subnet-0000000a","public_ips":[` + address + `],"ipv6_addresses":[],"security_group_ids":["` + group + `"]}`}
	}
	mine := node("aws:///us-east-1a/"+instance, "203.0.113.9")
	for name, tc := range map[string]struct {
		cluster, service, node string
		aws                    estate
		want                   string
	}{
		"open":                      {"platform", service("30080"), mine, aws("sg-0000000a", `"203.0.113.9"`), "[tcp/30080]"},
		"another port":              {"platform", service("20080"), mine, aws("sg-0000000a", `"203.0.113.9"`), "closed"},
		"closed group":              {"platform", service("30080"), mine, aws("sg-0000000b", `"203.0.113.9"`), "closed"},
		"private node":              {"platform", service("30080"), mine, aws("sg-0000000a", ``), "closed"},
		"no target":                 {"plain", service("30080"), mine, nil, "unknown"},
		"no target, no address":     {"plain", service("30080"), node("", ""), nil, "closed"},
		"node outside the target":   {"platform", service("30080"), node("gce://a/b/c", "203.0.113.9"), aws("sg-0000000a", `"203.0.113.9"`), "unknown"},
		"nodes that cannot be read": {"platform", service("30080"), "!cluster_denied", aws("sg-0000000a", ``), "unknown"},
	} {
		res := dangersIn(t, tc.cluster, kubernetes{"services": tc.service, "nodes": tc.node}, tc.aws, "kube_service")
		got := "closed"
		if len(res.NotChecked) > 0 {
			got = "unknown"
		}
		if len(res.Records) > 0 {
			got = fmt.Sprint(res.Records[0].Get("ports"))
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

func TestPublicWorkloadBehindAGateway(t *testing.T) {
	k := kubernetes{
		"gateways": named1("edge", "main", `,"spec":{"gatewayClassName":"c","listeners":[{"port":443,"protocol":"HTTPS"}]},"status":{"addresses":[{"type":"IPAddress","value":"203.0.113.9"}]}`),
		"httproutes": named1("shop", "web", `,"spec":{"parentRefs":[{"name":"main","namespace":"edge"}],"rules":[{"backendRefs":[{"name":"web"}]}]}`) + "," +
			named1("shop", "other", `,"spec":{"parentRefs":[{"name":"another","namespace":"edge"}],"rules":[{"backendRefs":[{"name":"db"}]}]}`),
		"endpointslices": `{"metadata":{"namespace":"shop","name":"web-1","labels":{"kubernetes.io/service-name":"web"}},"endpoints":[{"targetRef":{"kind":"Pod","name":"web"}}]},` +
			`{"metadata":{"namespace":"shop","name":"db-1","labels":{"kubernetes.io/service-name":"db"}},"endpoints":[{"targetRef":{"kind":"Pod","name":"db"}}]}`,
		"pods": named1("shop", "web", `,"spec":{"hostPID":true,"containers":[{"image":"a:1"}]}`) + "," + named1("shop", "db", `,"spec":{"containers":[{"image":"a:1"}]}`),
	}
	res := dangersIn(t, "plain", k, nil, "kube_gateway", "kube_public_workload")
	if data, _ := json.Marshal(listed(res)); string(data) != `{"kube_gateway":["edge/main"],"kube_public_workload":["pod/shop/web"]}` || len(res.NotChecked) > 0 {
		t.Fatal(string(data), res.NotChecked)
	}
	r := res.Records[1]
	if r.Get("why") != "reachable from the internet through gateway edge/main" || fmt.Sprint(r.Get("beyond_baseline"), r.Get("ports")) != "[host_pid] [tcp/443]" {
		t.Error(r)
	}
}

func TestPowerOfAServiceAccount(t *testing.T) {
	const full, secrets = `"rules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]`, `"rules":[{"verbs":["list"],"apiGroups":[""],"resources":["secrets"]}]`
	base := kubernetes{
		"clusterroles": `{"metadata":{"name":"admin"},` + full + `},{"metadata":{"name":"secrets"},` + secrets + `},{"metadata":{"name":"view"},"rules":[]},{"metadata":{"name":"odd role"},` + full + `}`,
		"roles":        `{"metadata":{"namespace":"shop","name":"admin"},` + full + `}`,
		"pods":         named1("shop", "web", `,"spec":{"serviceAccountName":"web","hostPID":true}`),
	}
	bind := func(role, subject string) string {
		return `{"metadata":{"name":"b","namespace":"shop"},"roleRef":{"kind":"` + role + `"},"subjects":[{` + subject + `}]}`
	}
	const me = `"kind":"ServiceAccount","namespace":"shop","name":"web"`
	for name, tc := range map[string]struct {
		change kubernetes
		want   any
	}{
		"nothing":                                {nil, "not_full"},
		"admin":                                  {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, me)}, "full"},
		"secrets":                                {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"secrets`, me)}, "all_secrets"},
		"view":                                   {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"view`, me)}, "not_full"},
		"a role that does not exist":             {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"none`, me)}, "not_full"},
		"a role without a safe name":             {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"odd role`, me)}, nil},
		"admin of the namespace":                 {kubernetes{"rolebindings": bind(`ClusterRole","name":"admin`, me)}, "full_in_namespace"},
		"role in the namespace":                  {kubernetes{"rolebindings": bind(`Role","name":"admin`, me)}, "full_in_namespace"},
		"secrets of the namespace":               {kubernetes{"rolebindings": bind(`ClusterRole","name":"secrets`, me)}, "not_full"},
		"someone else":                           {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, `"kind":"ServiceAccount","namespace":"data","name":"web"`)}, "not_full"},
		"every account":                          {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, `"kind":"Group","name":"system:serviceaccounts"`)}, "full"},
		"accounts of the namespace":              {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, `"kind":"Group","name":"system:serviceaccounts:shop"`)}, "full"},
		"accounts of another":                    {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, `"kind":"Group","name":"system:serviceaccounts:data"`)}, "not_full"},
		"everyone signed in":                     {kubernetes{"clusterrolebindings": bind(`ClusterRole","name":"admin`, `"kind":"Group","name":"system:authenticated"`)}, "full"},
		"admin of the namespace, and maybe more": {kubernetes{"clusterrolebindings": "!cluster_denied", "rolebindings": bind(`ClusterRole","name":"admin`, me)}, nil},
		"bindings denied":                        {kubernetes{"clusterrolebindings": "!cluster_denied"}, nil},
		"roles denied, but admin":                {kubernetes{"roles": "!cluster_denied", "clusterrolebindings": bind(`ClusterRole","name":"admin`, me)}, "full"},
		"pod without a token":                    {kubernetes{"pods": named1("shop", "web", `,"spec":{"serviceAccountName":"web","hostPID":true,"automountServiceAccountToken":false}`)}, "no_token"},
		"account without a token":                {kubernetes{"serviceaccounts": named1("shop", "web", `,"automountServiceAccountToken":false`)}, "no_token"},
		"pod that asks for it":                   {kubernetes{"serviceaccounts": named1("shop", "web", `,"automountServiceAccountToken":false`), "pods": named1("shop", "web", `,"spec":{"serviceAccountName":"web","hostPID":true,"automountServiceAccountToken":true}`)}, "not_full"},
		"account that is not listed":             {kubernetes{"serviceaccounts": ""}, nil},
		"token mounted by hand":                  {kubernetes{"pods": named1("shop", "web", `,"spec":{"serviceAccountName":"web","hostPID":true,"automountServiceAccountToken":false,"volumes":[{"projected":{"sources":[{"configMap":{}},{"serviceAccountToken":{"path":"t"}}]}}]}`)}, "not_full"},
		"token for something else":               {kubernetes{"pods": named1("shop", "web", `,"spec":{"serviceAccountName":"web","hostPID":true,"automountServiceAccountToken":false,"volumes":[{"projected":{"sources":[{"serviceAccountToken":{"audience":"sts.amazonaws.com"}}]}}]}`)}, "no_token"},
		"accounts denied":                        {kubernetes{"serviceaccounts": "!cluster_denied"}, nil},
	} {
		k := kubernetes{"serviceaccounts": named1("shop", "web", "")}
		for _, from := range []kubernetes{base, tc.change} {
			for resource, objects := range from {
				k[resource] = objects
			}
		}
		res := dangersIn(t, "plain", k, nil, "kube_privileged_workload")
		if len(res.Records) != 1 || res.Records[0].Get("cluster_access") != tc.want {
			t.Errorf("%s: want %v, got %v", name, tc.want, res.Records)
		}
	}
}

func TestLoadsJoinTemplatesAndPods(t *testing.T) {
	workload := func(name, spec string) string {
		return named1("shop", name, `,"spec":{`+spec+`"template":{"spec":{"containers":[{"image":"`+name+`"}]}}}`)
	}
	owned := func(name, kind, owner, more string) string {
		return `{"metadata":{"namespace":"shop","name":"` + name + `","ownerReferences":[{"kind":"` + kind + `","name":"` + owner + `","controller":true}]},` + more + `}`
	}
	k := kubernetes{
		"deployments": workload("running", "") + "," + workload("off", `"replicas":0,`),
		"cronjobs": named1("shop", "nightly", `,"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"image":"nightly"}]}}}}}`) + "," +
			named1("shop", "paused", `,"spec":{"suspend":true,"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"image":"paused"}]}}}}}`),
		"jobs": owned("nightly-1", "CronJob", "nightly", `"spec":{}`),
		"pods": owned("nightly-1-a", "Job", "nightly-1", `"spec":{"containers":[{"image":"nightly"},{"image":"injected"}]},"status":{"phase":"Running"}`) + "," +
			owned("old-1-a", "Job", "old-1", `"spec":{"containers":[{"image":"done"}]},"status":{"phase":"Succeeded"}`) + "," +
			`{"metadata":{"namespace":"kube-system","name":"apiserver","ownerReferences":[{"kind":"DaemonSet","name":"a","controller":true}]},"spec":{"containers":[{"image":"system"}]}}`,
	}
	res := dangersIn(t, "plain", k, nil, "kube_floating_image")
	var got []string
	for _, r := range res.Records {
		_, users, _ := strings.Cut(r.Get("why").(string), "Used by ")
		got = append(got, r.Get("id").(string)+" "+users)
	}
	slices.Sort(got)
	if want := []string{"injected cronjob/shop/nightly", "nightly cronjob/shop/nightly", "running deployment/shop/running", "system daemonset/kube-system/a"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if last := res.Records[len(res.Records)-1]; last.Get("id") != "system" {
		t.Error("what Kubernetes brings along is not last:", last)
	}
	// A namespace whose policies cannot be read is not called open.
	if res := dangersIn(t, "plain", kubernetes{"pods": named1("shop", "a", ""), "networkpolicies": "!cluster_denied"}, nil, "kube_open_namespace"); len(res.Records) > 0 || len(res.NotChecked) != 1 {
		t.Error(res.Records, res.NotChecked)
	}
}

// The pods of one workload can differ after a change to the service account.
func TestOnePodWithATokenIsEnough(t *testing.T) {
	pod := func(name, token string) string {
		return `{"metadata":{"namespace":"shop","name":"` + name + `","ownerReferences":[{"kind":"StatefulSet","name":"web","controller":true}]},"spec":{"serviceAccountName":"web","hostPID":true` + token + `}}`
	}
	const yes, no = `,"automountServiceAccountToken":true`, `,"automountServiceAccountToken":false`
	for want, tokens := range map[string][][]string{"not_full": {{yes, no}, {no, yes}, {yes, ""}, {"", yes}}, "no_token": {{no, no}, {"", no}, {no, ""}}} {
		for _, two := range tokens {
			res := dangersIn(t, "plain", kubernetes{"serviceaccounts": named1("shop", "web", `,"automountServiceAccountToken":false`), "pods": pod("web-0", two[0]) + "," + pod("web-1", two[1])}, nil, "kube_privileged_workload")
			if len(res.Records) != 1 || res.Records[0].Get("cluster_access") != want {
				t.Errorf("%q: want %s, got %v", two, want, res.Records)
			}
		}
	}
}

func TestOpenBindings(t *testing.T) {
	bind := func(name, group string) string {
		return `{"metadata":{"name":"` + name + `"},"roleRef":{"kind":"ClusterRole","name":"view"},"subjects":[{"kind":"Group","name":"` + group + `"}]}`
	}
	res := dangersIn(t, "plain", kubernetes{"clusterrolebindings": strings.Join([]string{bind("system:discovery", "system:authenticated"), bind("mine", "system:unauthenticated"), bind("all", "system:authenticated"), bind("team", "team")}, ",")}, nil, "kube_binding")
	var got []string
	for _, r := range res.Records {
		got = append(got, fmt.Sprint(r.Get("id"), strings.Contains(r.Get("why").(string), "without signing in")))
	}
	if !slices.Equal(got, []string{"allfalse", "minetrue"}) {
		t.Error(got)
	}
}

// A wrong EKS name in the config must not show the roles of that cluster.
func TestPodIdentityNeedsAConfirmedNode(t *testing.T) {
	k := kubernetes{"nodes": `{"metadata":{"name":"n"},"spec":{"providerID":"aws:///us-east-1a/i-0123456789abcdef0"}}`, "serviceaccounts": named1("shop", "web", ""),
		"pods": named1("shop", "a", `,"spec":{"serviceAccountName":"web","hostPID":true}`)}
	for tag, want := range map[string]any{`"platform"`: "from-eks", `"other"`: nil, `null`: nil} {
		res := dangersIn(t, "platform", k, estate{
			"ec2 describe-instances": `{"instance_id":"i-0123456789abcdef0","eks_cluster_name":` + tag + `}`,
			"eks list-clusters ids":  `"platform"`, "eks list-pod-identity-associations ids": `"a-0123456789abcdef0"`,
			"eks describe-pod-identity-association": `{"association_id":"a-0123456789abcdef0","cluster_name":"platform","namespace":"shop","service_account":"web","role_name":"arn:aws:iam::111111111111:role/from-eks"}`,
		}, "kube_privileged_workload")
		if res.Records[0].Get("role") != want || strings.Contains(res.Note, "Pod Identity") != (want == nil) {
			t.Error(tag, res.Records[0], res.Note)
		}
	}
}

// The policy without --optional denies two reads. This is what a linked
// cluster looks like for most people, so it is neither partial nor silent.
func TestLinkedClusterWithoutTheOptionalPermissions(t *testing.T) {
	for _, tag := range []string{`"platform"`, `null`} {
		aws := estate{roleDetails: "!access_denied", "ec2 describe-instances": `{"instance_id":"i-0123456789abcdef0","eks_cluster_name":` + tag + `}`}
		run := kubernetes{"nodes": `{"metadata":{"name":"n"},"spec":{"providerID":"aws:///us-east-1a/i-0123456789abcdef0"}}`, "serviceaccounts": named1("shop", "web", ""),
			"pods": named1("shop", "a", `,"spec":{"nodeName":"n","serviceAccountName":"web","hostPID":true}`)}.run(t, aws)
		e := setup(t, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
			if slices.Contains(a, "eks") && slices.Contains(a, "list-clusters") {
				return []byte(`{"ids":["platform"],"more":false}`), ""
			}
			if slices.Contains(a, "list-pod-identity-associations") {
				return nil, "access_denied"
			}
			return run(ctx, tool, a...)
		})
		exposed, err1 := e.ExposedInClusters(t.Context(), clusters(t, e, "platform"), nil)
		trace, err2 := e.TraceCluster(t.Context(), clusters(t, e, "platform"), Trace{ID: "pod/shop/a", Depth: 3})
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		for _, rep := range []report.Report{exposed, trace} {
			res := rep.Results[0]
			if rep.Failed() || res.Error != nil || len(res.Sources) > 0 || len(res.NotChecked) > 0 || len(res.Records) == 0 ||
				!strings.Contains(res.Note, optionalNotes[podIdentity+" access_denied"]) || !strings.Contains(res.Note, optionalNotes[roleDetails+" access_denied"]) || strings.Contains(res.Note, "left out, because") {
				t.Errorf("%s: %v %v %v\n%s", rep.Operation, code(res), res.Sources, res.NotChecked, res.Note)
			}
		}
	}
}

// With both kinds of role the SDKs of AWS take the annotation, and a role of
// another account is named in full, because its target can say nothing of it.
func TestRoleOfAServiceAccount(t *testing.T) {
	const name = `"metadata":{"namespace":"shop","name":"web","annotations":{"eks.amazonaws.com/role-arn":"%s"}}`
	aws := estate{
		"ec2 describe-instances": `{"instance_id":"i-0123456789abcdef0","eks_cluster_name":"platform"}`,
		"eks list-clusters ids":  `"other","platform"`, "eks list-pod-identity-associations ids": `"a-0123456789abcdef0"`,
		"eks describe-pod-identity-association": `{"association_id":"a-0123456789abcdef0","cluster_name":"platform","namespace":"shop","service_account":"web","role_name":"arn:aws:iam::111111111111:role/from-eks"}`,
	}
	for arn, want := range map[string]any{
		"": "from-eks", "arn:aws:iam::111111111111:role/path/annotated": "annotated", "arn:aws:iam::222222222222:role/annotated": "arn:aws:iam::222222222222:role/annotated", "nonsense": "from-eks",
	} {
		k := kubernetes{"nodes": `{"metadata":{"name":"n"},"spec":{"providerID":"aws:///us-east-1a/i-0123456789abcdef0"}}`,
			"serviceaccounts": `{` + fmt.Sprintf(name, arn) + `}`, "pods": named1("shop", "a", `,"spec":{"serviceAccountName":"web","hostPID":true}`)}
		res := dangersIn(t, "platform", k, aws, "kube_privileged_workload")
		if len(res.Records) != 1 || res.Records[0].Get("role") != want {
			t.Errorf("%q: got %v, want %v", arn, res.Records, want)
		}
	}
}

func TestClassicLoadBalancer(t *testing.T) {
	aws := estate{"ec2 describe-security-groups": openGroup, "ec2 describe-route-tables": publicTable,
		"ec2 describe-network-interfaces": `{"network_interface_id":"eni-0123456789abcdef0","managed_by":"amazon-elb","subnet_id":"subnet-0000000a","public_ips":["203.0.113.9"],"ipv6_addresses":[],"security_group_ids":["sg-0000000a"]}`,
		"elb describe-load-balancers":     `{"name":"old","scheme":"internet-facing","subnet_ids":["subnet-0000000a"],"security_group_ids":["sg-0000000a"],"ports":["tcp/80","tcp/443"],"instance_ids":["i-0123456789abcdef0"]}`}
	res := exposedIn(t, aws, "classic_load_balancer", "load_balancer_target", "network_interface")
	if data, _ := json.Marshal(listed(res)); string(data) != `{"classic_load_balancer":["old"],"load_balancer_target":["i-0123456789abcdef0"]}` {
		t.Fatal(string(data)) // its own interface is not listed a second time
	}
	if got := fmt.Sprint(res.Records[0].Get("ports")); got != "[tcp/443]" {
		t.Error(got)
	}
	aws["ec2 describe-security-groups"] = closedGroup
	if res := exposedIn(t, aws, "classic_load_balancer"); len(res.Records) > 0 || len(res.NotChecked) != 1 {
		t.Error("a group that is not visible was taken for closed", res.Records, res.NotChecked)
	}
}

// Whoever has no cluster in the config never starts kubectl.
func TestNoClusterNoKubectl(t *testing.T) {
	fixturetest.Install(t)
	c, err := config.Parse([]byte(`{"version":1,"targets":[{"name":"lab-east","profile":"lab","account":"111111111111","region":"us-east-1","role":"BornageReadOnly"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	e := New(c, func(ctx context.Context, tool string, a ...string) ([]byte, string) {
		if tool != "aws" {
			t.Error("started", tool)
		}
		return Execute(ctx, tool, a...)
	}, "test")
	lab := pick(t, e, "lab-east")
	trace, err1 := e.Trace(t.Context(), lab, Trace{ID: "load_balancer/storefront", Depth: 3})
	exposed, err2 := e.Exposed(t.Context(), lab, nil)
	unused, err3 := e.Unused(t.Context(), lab, nil)
	doctor, err4 := Doctor(t.Context(), e, nil, lab, nil)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	for _, rep := range []report.Report{trace, exposed, unused, doctor} {
		if data, _ := json.Marshal(rep); strings.Contains(string(data), "kube") || strings.Contains(string(data), `"cluster":`) {
			t.Error(rep.Operation, "speaks of clusters")
		}
	}
}

func TestAuditNamesClusters(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	e.cfg.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	if _, err := e.KubeInventory(t.Context(), clusters(t, e, "plain", "wrong-uid"), Inventory{Operation: "kube pods"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExposedInClusters(t.Context(), clusters(t, e, "platform"), []string{"kube_admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Doctor(t.Context(), e, nil, nil, clusters(t, e, "plain")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(e.cfg.AuditLog)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if err != nil || len(lines) != 3 || !strings.Contains(lines[0], `"cluster":"plain"`) || !strings.Contains(lines[0], `"cluster":"wrong-uid"`) || !strings.Contains(lines[0], "cluster_mismatch") ||
		!strings.Contains(lines[1], `"target":"lab-east"`) || !strings.Contains(lines[1], `"cluster":"platform"`) || strings.Contains(string(data), "shop") {
		t.Error(err, string(data))
	}
}

func TestDoctorChecksClusters(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	rep, err := Doctor(t.Context(), e, nil, nil, clusters(t, e, "plain", "wrong-uid"))
	if err != nil || len(rep.Results) != 3 || code(rep.Results[1]) != "" || code(rep.Results[2]) != "cluster_mismatch" || rep.Results[1].Cluster.Name != "plain" {
		t.Fatal(err, rep)
	}
	if data, _ := json.Marshal(rep.Results[0]); strings.Contains(string(data), "aws_cli_v2") || !strings.Contains(string(data), "kubectl") {
		t.Error(string(data))
	}
}

func TestRulesNameWhatTheyRead(t *testing.T) {
	for _, r := range clusterRules {
		for _, name := range r.reads() {
			if catalog.Find(name) == nil && catalog.FindKube(name) == nil {
				t.Error(r.node, "reads", strconv.Quote(name))
			}
		}
	}
}
