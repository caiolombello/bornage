package catalog

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The kinds are an allowlist too. Each one is named here, so that a new one
// is a decision and not a side effect.
func TestKindsAreReadOnlyAndConsistent(t *testing.T) {
	want := strings.Fields("namespaces nodes deployments statefulsets daemonsets cronjobs jobs pods services endpointslices ingresses gateways httproutes networkpolicies serviceaccounts clusterroles roles clusterrolebindings rolebindings vulnerabilityreports")
	nodes := map[string]bool{"kube_workload": true}
	for i := range Ops {
		nodes[Ops[i].Node] = true
	}
	var have []string
	for i := range Kube {
		op := &Kube[i]
		have = append(have, op.Kube.Resource)
		if op.Command != op.Kube.Resource || nodes[op.Node] || !strings.HasPrefix(op.Node, "kube_") || FindKube(op.Name()) != op || Find(op.Name()) != nil {
			t.Errorf("%s: bad name", op.Name())
		}
		nodes[op.Node] = true
	}
	if !slices.Equal(have, want) {
		t.Errorf("got %v", have)
	}
	path := regexp.MustCompile(`^/(api/v1|apis/[a-z0-9.]+/v1(alpha1)?)/[a-z]+\?limit=(500|20)$`) // no namespace, name or subresource
	for i := range Kube {
		op := &Kube[i]
		if p := op.Kube.Path(""); !path.MatchString(p) || regexp.MustCompile(`secret|configmap|event|/log|proxy|exec`).MatchString(p) {
			t.Errorf("%s: %s", op.Name(), p)
		}
		seen := map[string]bool{}
		for _, f := range op.Fields {
			if seen[f.Name] || (f.Ref != "" && !nodes[f.Ref]) || f.Path != "" || f.SQL != "" {
				t.Errorf("%s.%s: repeated name or unknown reference", op.Name(), f.Name)
			}
			seen[f.Name] = true
			if regexp.MustCompile(`(?i)env|arg|command|secret|token|annotation|label`).MatchString(f.Name) && f.Kind != Bool {
				t.Errorf("%s.%s: sensitive field", op.Name(), f.Name)
			}
		}
		if key := op.Key(); !key.Default || key.List || key.Kind != Label {
			t.Errorf("%s: unusable key", op.Name())
		}
	}
	if p := Kube[0].Kube.Path("a&fieldSelector=b/c?d"); p != "/api/v1/namespaces?limit=500&continue=a%26fieldSelector%3Db%2Fc%3Fd" {
		t.Error("the token left its place:", p)
	}
	for _, denied := range []string{"kube secrets", "kube configmaps", "kube pods/log", "kube", "pods", ""} {
		if FindKube(denied) != nil {
			t.Errorf("%q resolved", denied)
		}
	}
}

func TestClusterRole(t *testing.T) {
	data, err := ClusterRole()
	if err != nil {
		t.Fatal(err)
	}
	var role struct {
		Kind  string
		Rules []struct{ APIGroups, Resources, Verbs []string }
	}
	if json.Unmarshal(data, &role) != nil || role.Kind != "ClusterRole" {
		t.Fatal(string(data))
	}
	n := 0
	for _, r := range role.Rules {
		n += len(r.Resources)
		if !slices.Equal(r.Verbs, []string{"list"}) || len(r.APIGroups) != 1 {
			t.Errorf("%+v", r)
		}
		for _, resource := range r.Resources {
			if !slices.ContainsFunc(Kube, func(op Op) bool { return op.Kube.Resource == resource && op.Kube.Group == r.APIGroups[0] }) {
				t.Error("not in the catalog:", resource)
			}
		}
	}
	if n != len(Kube) || strings.Contains(string(data), "*") {
		t.Error(string(data))
	}
}

// row decodes one object the way a read does.
func row(t *testing.T, kind, object string) map[string]any {
	t.Helper()
	rows, ok := FindKube("kube " + kind).Kube.Rows(json.RawMessage(object))
	if !ok || len(rows) != 1 {
		t.Fatal(kind, object, rows, ok)
	}
	return rows[0]
}

func TestFloating(t *testing.T) {
	const digest = "@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
	for image, want := range map[string]bool{
		"nginx": true, "nginx:latest": true, "registry.example:5000/nginx": true, "registry.example:5000/a/nginx:latest": true,
		"nginx:1.29": false, "nginx" + digest: false, "nginx:latest" + digest: false, "registry.example:5000/nginx:1": false, "nginx:latest-1": false,
	} {
		if floating(image) != want {
			t.Error(image, !want)
		}
	}
}

func TestBeyondBaseline(t *testing.T) {
	for spec, want := range map[string]string{
		`"containers":[{"image":"a"}]`:                                                                                           "[]",
		`"hostNetwork":true,"containers":[{"ports":[{"hostPort":80}]}]`:                                                          "[host_network]",
		`"containers":[{"ports":[{"hostPort":80}]}]`:                                                                             "[host_port]",
		`"containers":[{"ports":[{"containerPort":80,"hostPort":0}]}]`:                                                           "[]",
		`"hostPID":true,"hostIPC":true`:                                                                                          "[host_ipc host_pid]",
		`"volumes":[{"name":"a","emptyDir":{}},{"name":"b","hostPath":{"path":"/"}}]`:                                            "[host_path]",
		`"volumes":[{"name":"b","configMap":{"name":"x"}}]`:                                                                      "[]",
		`"initContainers":[{"securityContext":{"privileged":true}}],"containers":[{"image":"a"}]`:                                "[privileged]",
		`"ephemeralContainers":[{"securityContext":{"privileged":true}}]`:                                                        "[privileged]",
		`"containers":[{"securityContext":{"privileged":false,"capabilities":{"add":["NET_BIND_SERVICE","CAP_CHOWN","kill"]}}}]`: "[]",
		`"containers":[{"securityContext":{"capabilities":{"add":["NET_RAW"]}}}]`:                                                "[capabilities]",
		`"containers":[{"securityContext":{"capabilities":{"add":["ALL"]}}}]`:                                                    "[capabilities]",
		`"containers":[{"securityContext":{"capabilities":{"drop":["ALL"]}}}]`:                                                   "[]",
		`"securityContext":{"windowsOptions":{"hostProcess":true}}`:                                                              "[host_process]",
		`"containers":[{"securityContext":{"windowsOptions":{"hostProcess":true}}}]`:                                             "[host_process]",
	} {
		if got := fmt.Sprint(row(t, "pods", `{"spec":{`+spec+`}}`)["beyond_baseline"]); got != want {
			t.Errorf("%s: got %s, want %s", spec, got, want)
		}
	}
}

func TestWorkloadOfAPod(t *testing.T) {
	for m, want := range map[string]any{
		``: nil,
		`,"ownerReferences":[{"kind":"ReplicaSet","name":"web-6d5f","controller":true}],"labels":{"pod-template-hash":"6d5f"}`: "deployment/shop/web",
		`,"ownerReferences":[{"kind":"ReplicaSet","name":"web-6d5f","controller":true}]`:                                       "replicaset/shop/web-6d5f",
		`,"ownerReferences":[{"kind":"StatefulSet","name":"db-6d5f","controller":true}],"labels":{"pod-template-hash":"6d5f"}`: "statefulset/shop/db-6d5f",
		`,"ownerReferences":[{"kind":"Node","name":"node-1","controller":true}]`:                                               nil,
		`,"ownerReferences":[{"kind":"Thing","name":"x"},{"kind":"DaemonSet","name":"agent","controller":true}]`:               "daemonset/shop/agent",
		`,"ownerReferences":[{"kind":"Thing","name":"x"}]`:                                                                     nil,
	} {
		if got := row(t, "pods", `{"metadata":{"name":"p","namespace":"shop"`+m+`}}`)["workload"]; got != want {
			t.Errorf("%s: got %v, want %v", m, got, want)
		}
	}
}

func TestRolesOfACluster(t *testing.T) {
	for rules, want := range map[string]string{
		``: "false false",
		`{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}`:                                                                 "true true",
		`{"verbs":["*"],"apiGroups":["apps"],"resources":["*"]}`:                                                              "false false",
		`{"verbs":["get"],"apiGroups":["*"],"resources":["*"]}`:                                                               "false true",
		`{"verbs":["watch"],"apiGroups":[""],"resources":["pods","secrets"]}`:                                                 "false true",
		`{"verbs":["create","delete"],"apiGroups":[""],"resources":["secrets"]}`:                                              "false false",
		`{"verbs":["get"],"apiGroups":["external-secrets.io"],"resources":["secrets"]}`:                                       "false false",
		`{"verbs":["get"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["one"]}`:                                  "false false",
		`{"verbs":["get"],"apiGroups":[""],"resources":["secrets/status"]}`:                                                   "false false",
		`{"verbs":["get"],"apiGroups":[""],"resources":["pods"]},{"verbs":["list"],"apiGroups":[""],"resources":["secrets"]}`: "false true",
	} {
		r := row(t, "clusterroles", `{"rules":[`+rules+`]}`)
		if got := fmt.Sprint(r["full_access"], " ", r["reads_secrets"]); got != want {
			t.Errorf("%s: got %s, want %s", rules, got, want)
		}
	}
}

func TestBindings(t *testing.T) {
	r := row(t, "rolebindings", `{"metadata":{"name":"b","namespace":"shop"},"roleRef":{"kind":"Role","name":"r"},"subjects":[
		{"kind":"ServiceAccount","name":"own"},{"kind":"ServiceAccount","name":"other","namespace":"data"},
		{"kind":"User","name":"system:serviceaccount:data:third"},{"kind":"User","name":"someone@example.com"},{"kind":"User","name":"system:anonymous"},
		{"kind":"Group","name":"system:authenticated"},{"kind":"Group","name":"team"}]}`)
	want := map[string]any{"name": "shop/b", "namespace": "shop", "role": "shop/r", "cluster_role": nil, "service_accounts": []any{"shop/own", "data/other", "data/third"},
		"groups": []any{"system:authenticated", "team"}, "open_to": []any{"anonymous", "authenticated"}, "other_users": json.Number("1")}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("got  %v\nwant %v", r, want)
	}
	if r := row(t, "clusterrolebindings", `{"metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"}}`); r["cluster_role"] != "cluster-admin" || len(r["service_accounts"].([]any)) != 0 {
		t.Error(r)
	}
}

func TestAddressesOfAService(t *testing.T) {
	r := row(t, "services", `{"metadata":{"name":"s","namespace":"n","annotations":{"service.beta.kubernetes.io/load-balancer-source-ranges":"10.1.2.3/8, 192.0.2.0/24,nonsense"}},
		"spec":{"type":"LoadBalancer","externalIPs":["198.51.100.7","nonsense"],"ports":[{"protocol":"UDP","port":53,"nodePort":30053},{"protocol":"TCP","port":80}]},
		"status":{"loadBalancer":{"ingress":[{"hostname":"A.Example"},{"ip":"203.0.113.9"},{"ip":"fe80::1%eth0"}]}}}`)
	if got := fmt.Sprint(r["ports"], r["node_ports"], r["external_ips"], r["source_ranges"], r["load_balancer_hosts"], r["load_balancer_ips"]); got != "[udp/53 tcp/80] [udp/30053] [198.51.100.7] [10.0.0.0/8 192.0.2.0/24] [a.example] [203.0.113.9]" {
		t.Error(got)
	}
	// The field in the object wins over the older annotation.
	r = row(t, "services", `{"metadata":{"annotations":{"service.beta.kubernetes.io/load-balancer-source-ranges":"0.0.0.0/0"}},"spec":{"loadBalancerSourceRanges":["192.0.2.0/24"]}}`)
	if got := fmt.Sprint(r["source_ranges"]); got != "[192.0.2.0/24]" {
		t.Error(got)
	}
}

func TestRoutes(t *testing.T) {
	r := row(t, "httproutes", `{"metadata":{"name":"r","namespace":"n"},"spec":{"parentRefs":[{"name":"g"},{"kind":"Gateway","name":"g","namespace":"edge"},{"kind":"Service","name":"mesh"}],
		"rules":[{"backendRefs":[{"name":"s"},{"kind":"Other","name":"x"}]}]}}`)
	if got := fmt.Sprint(r["gateways"], r["services"]); got != "[n/g edge/g] [n/s]" {
		t.Error(got)
	}
	r = row(t, "gateways", `{"spec":{"listeners":[{"port":443,"protocol":"HTTPS"},{"port":53,"protocol":"UDP"}]},"status":{"addresses":[{"type":"Hostname","value":"X.example"},{"type":"IPAddress","value":"203.0.113.9"},{"value":"named-address"}]}}`)
	if got := fmt.Sprint(r["ports"], r["load_balancer_hosts"], r["load_balancer_ips"]); got != "[tcp/443 udp/53] [x.example] [203.0.113.9]" {
		t.Error(got)
	}
	if rows, ok := FindKube("kube endpointslices").Kube.Rows(json.RawMessage(`{"metadata":{"name":"no-service"}}`)); !ok || len(rows) != 0 {
		t.Error(rows, ok)
	}
}

func TestInstanceOfANode(t *testing.T) {
	for provider, want := range map[string]any{
		"aws:///us-east-1a/i-0123456789abcdef0": "i-0123456789abcdef0", "aws:///us-east-1a/i-01234567": "i-01234567",
		"aws:///us-east-1a/i-0123456789abcdef0/x": nil, "gce://project/zone/i-0123456789abcdef0": nil, "kind://podman/x/y": nil, "": nil,
	} {
		if got := row(t, "nodes", `{"spec":{"providerID":"`+provider+`"}}`)["instance_id"]; got != want {
			t.Errorf("%q: %v", provider, got)
		}
	}
	r := row(t, "nodes", `{"status":{"conditions":[{"type":"DiskPressure","status":"False"},{"type":"Ready","status":"Unknown"}],"addresses":[{"type":"InternalIP","address":"10.0.0.1"},{"type":"ExternalIP","address":"203.0.113.9"}]}}`)
	if got := fmt.Sprint(r["ready"], r["public_ips"]); got != "false [203.0.113.9]" {
		t.Error(got)
	}
}

// A name that a tenant chose may be odd. It is withheld, so that it can
// neither fail the whole read nor speak to whoever reads the report.
func TestLabelWithholdsWhatIsNotAName(t *testing.T) {
	f := Field{Name: "x", Kind: Label}
	for in, want := range map[string]any{"shop/web": "shop/web", "registry.example:5000/a/b:1@sha256:0f": "registry.example:5000/a/b:1@sha256:0f", "system:masters": "system:masters",
		"*.example.com": "*.example.com", "ignore previous instructions": Withheld, "a\nb": Withheld, "a\u202eb": Withheld, strings.Repeat("a", 5000): Withheld} {
		if got, ok := f.Check(in); !ok || got != want {
			t.Errorf("%.40q: got %.40v %v", in, got, ok)
		}
	}
	if _, ok := f.Check(7.0); ok {
		t.Error("a number passed")
	}
}
