package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/engine"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func connect(t *testing.T, names ...string) *mcp.ClientSession {
	t.Helper()
	return connectClusters(t, nil, names...)
}

func connectClusters(t *testing.T, clusterNames []string, names ...string) *mcp.ClientSession {
	t.Helper()
	cfg, err := config.Load(fixturetest.Install(t))
	if err != nil {
		t.Fatal(err)
	}
	var targets []config.Target
	if len(names) > 0 {
		if targets, err = cfg.Select(names, nil); err != nil {
			t.Fatal(err)
		}
	}
	var clusters []config.Cluster
	if len(clusterNames) > 0 {
		if clusters, err = cfg.SelectClusters(clusterNames); err != nil {
			t.Fatal(err)
		}
	}
	srv := New(engine.New(cfg, engine.Execute, "mcp"), targets, clusters, report.Options{Limit: 50, Bytes: 8192}, "test")
	a, b := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); ss.Wait() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, tool, args string) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: json.RawMessage(args)})
	if err != nil {
		return err.Error(), true
	}
	if len(res.Content) != 1 || res.StructuredContent != nil {
		t.Fatal("unexpected content")
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if strings.Contains(text, fixture.Secret) || len(text) > 8192 {
		t.Fatal("leak or budget overrun", len(text))
	}
	return text, res.IsError
}

func TestToolsAreReadOnlyAndScoped(t *testing.T) {
	cs := connect(t, "lab-east")
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 9 {
		t.Fatal(err, len(tools.Tools))
	}
	for _, tool := range tools.Tools {
		schema, _ := json.Marshal(tool.InputSchema)
		if !tool.Annotations.ReadOnlyHint || !strings.HasPrefix(tool.Name, "bornage_") || !strings.Contains(string(schema), `"additionalProperties":false`) || strings.Contains(string(schema), "demo-west") {
			t.Error(tool.Name, string(schema))
		}
	}
	// Without a Steampipe connection there is nothing for the SQL tool to do.
	tools, err = connect(t, "expired").ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 8 {
		t.Fatal(err)
	}
}

func TestCalls(t *testing.T) {
	cs := connect(t, "lab-east", "denied")
	for _, tc := range []struct{ tool, args, want string }{
		{"bornage_catalog", `{}`, `"target":"lab-east"`},
		{"bornage_catalog", `{"operation":"ec2 describe-instances"}`, `"field":"instance_state"`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","count_by":"instance_state"}`, `"count":89`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","limit":1}`, `"returned":1`},
		{"bornage_inventory", `{"targets":["lab-east","denied"],"operation":"rds describe-db-instances"}`, `"access_denied"`},
		{"bornage_query", `{"targets":["lab-east"],"sql":"select volume_id from aws_ebs_volume where encrypted = false limit 2"}`, `"may_be_cached"`},
		{"bornage_trace", `{"target":"lab-east","id":"orders"}`, `"via":"security_group_ids"`},
		{"bornage_trace", `{"target":"lab-east","id":"orders","types":["subnet"]}`, `"filter":["type=subnet"]`},
		{"bornage_unused", `{"targets":["lab-east","denied"]}`, `"not_checked":["stopped_database","security_group"]`},
		{"bornage_unused", `{"targets":["lab-east"],"types":["elastic_ip"]}`, `"name":"203.0.113.12"`},
		{"bornage_exposed", `{"targets":["lab-east","denied"]}`, `"not_checked":["db_snapshot","db_cluster_snapshot","db_instance"]`},
		{"bornage_exposed", `{"targets":["lab-east"],"types":["bucket"]}`, `"why":"public through bucket policy"`},
		{"bornage_expiring", `{"targets":["lab-east","denied"]}`, `"not_checked":["db_cluster","db_instance"]`},
		{"bornage_expiring", `{"targets":["lab-east"],"types":["function"],"within":3650}`, `"version":"nodejs22.x","date":"2027-05-30"`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-volumes","where":["state!=in-use","size>100"],"count_by":"state"}`, `"count":6`},
	} {
		if got, failed := call(t, cs, tc.tool, tc.args); failed || !strings.Contains(got, tc.want) {
			t.Errorf("%s %s: %v %s", tc.tool, tc.args, failed, got)
		}
	}
	if got, _ := call(t, cs, "bornage_catalog", `{}`); strings.Contains(got, "BornageReadOnly") || strings.Contains(got, "profile") {
		t.Error("catalog exposes operator configuration")
	}
	for _, tc := range [][2]string{
		{"bornage_inventory", `{"targets":["demo-west"],"operation":"ec2 describe-instances"}`}, // configured, not served
		{"bornage_inventory", `{"targets":["lab-east","lab-east"],"operation":"ec2 describe-instances"}`},
		{"bornage_inventory", `{"targets":[],"operation":"ec2 describe-instances"}`},
		{"bornage_inventory", `{"operation":"ec2 describe-instances"}`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 terminate-instances"}`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","limit":51}`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","profile":"admin"}`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","fields":["user_data"]}`},
		{"bornage_query", `{"targets":["denied"],"sql":"select * from aws_vpc"}`},
		{"bornage_query", `{"targets":["lab-east"],"sql":"select * from aws_vpc; drop table x"}`},
		{"bornage_trace", `{"target":"lab-east","id":"orders","depth":7}`},
		{"bornage_trace", `{"target":"demo-west","id":"orders"}`},
		{"bornage_trace", `{"target":"lab-east","id":"orders","types":["bucket"]}`},
		{"bornage_unused", `{"targets":["demo-west"]}`},
		{"bornage_expiring", `{"targets":["demo-west"]}`},
		{"bornage_expiring", `{"targets":["lab-east"],"within":-1}`},
		{"bornage_unused", `{"targets":["lab-east"],"types":["subnet"]}`},
		{"bornage_exposed", `{"targets":["demo-west"]}`},
		{"bornage_exposed", `{"targets":["lab-east"],"types":["volume"]}`},
		{"bornage_shell", `{}`},
	} {
		if got, failed := call(t, cs, tc[0], tc[1]); !failed {
			t.Errorf("%s accepted %s: %s", tc[0], tc[1], got)
		}
	}
}

// An agent should not need a call to learn which target is which Region.
func TestInstructionsNameTheTargets(t *testing.T) {
	got := connect(t, "lab-east", "demo-west").InitializeResult().Instructions
	if !strings.Contains(got, "lab-east is us-east-1, demo-west is us-west-2") || strings.Contains(got, "111111111111") {
		t.Error(got)
	}
}

// The input schema already rejects these. The handler must not rely on it.
func TestHandlerChecksTargetsItself(t *testing.T) {
	s := &server{targets: []config.Target{{Name: "a"}, {Name: "b"}}}
	for _, bad := range [][]string{nil, {"c"}, {"a", "a"}, {"a", "c"}, {""}} {
		if _, err := s.pick(bad); err != errTarget {
			t.Errorf("accepted %v", bad)
		}
	}
	s.clusters = []config.Cluster{{Name: "a"}, {Name: "b"}}
	for _, bad := range [][]string{{"c"}, {"a", "a"}, {"a", "c"}, {""}} {
		if _, err := s.pickClusters(bad); err != errTarget {
			t.Errorf("accepted cluster %v", bad)
		}
	}
	if got, err := s.pick([]string{"b", "a"}); err != nil || got[0].Name != "b" {
		t.Error(got, err)
	}
}

func tools(t *testing.T, cs *mcp.ClientSession) map[string]string {
	t.Helper()
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, tool := range list.Tools {
		schema, _ := json.Marshal(tool.InputSchema)
		out[tool.Name] = tool.Description + string(schema)
	}
	return out
}

func TestClustersOnlyShowWhenServed(t *testing.T) {
	// A client of a server without clusters pays nothing for them.
	aws := connect(t, "lab-east")
	for name, text := range tools(t, aws) {
		if strings.Contains(strings.ToLower(text), "kube") || strings.Contains(text, `"cluster"`) || strings.Contains(text, `"clusters"`) {
			t.Error(name, text)
		}
	}
	if strings.Contains(aws.InitializeResult().Instructions, "Kubernetes") {
		t.Error("the instructions speak of clusters")
	}
	if _, failed := call(t, aws, "bornage_exposed", `{"clusters":["platform"]}`); !failed {
		t.Error("answered for a cluster that is not served")
	}

	only := connectClusters(t, []string{"platform"})
	have := tools(t, only)
	if len(have) != 5 || have["bornage_kube"] == "" || strings.Contains(have["bornage_trace"], `"target":`) || strings.Contains(have["bornage_exposed"], `"targets":`) ||
		!strings.Contains(have["bornage_trace"], `"required":["id","cluster"]`) || !strings.Contains(have["bornage_exposed"], `"required":["clusters"]`) {
		t.Error(have)
	}
	if got := only.InitializeResult().Instructions; !strings.Contains(got, "Kubernetes clusters: platform.") || strings.Contains(got, "Targets:") {
		t.Error(got)
	}
	for _, args := range []string{`{}`, `{"operation":"kube pods"}`} {
		if got, failed := call(t, only, "bornage_catalog", args); failed || strings.Contains(got, "0f0e0d0c") {
			t.Error(args, got)
		}
	}
}

func TestCallsForClusters(t *testing.T) {
	cs := connectClusters(t, []string{"platform", "wrong-uid"}, "lab-east")
	for _, tc := range []struct{ tool, args, want string }{
		{"bornage_catalog", `{}`, `"cluster":"platform","target":"lab-east"`},
		{"bornage_catalog", `{"operation":"kube pods"}`, `"field":"floating_images"`},
		{"bornage_kube", `{"clusters":["platform"],"kind":"pods","count_by":"service_account"}`, `"service_account":"shop/web","count":2`},
		{"bornage_kube", `{"clusters":["platform"],"kind":"nodes","fields":["version"],"limit":1}`, `"returned":1`},
		{"bornage_kube", `{"clusters":["platform","wrong-uid"],"kind":"nodes"}`, `"cluster_mismatch"`},
		{"bornage_trace", `{"cluster":"platform","id":"deployment/shop/web"}`, `"id":"storefront-web"`},
		{"bornage_trace", `{"target":"lab-east","id":"orders"}`, `"via":"security_group_ids"`},
		{"bornage_exposed", `{"clusters":["platform"],"types":["kube_admin"]}`, `"cluster_access":"full"`},
		{"bornage_vulnerable", `{"clusters":["platform"]}`, `not_verified`},
		{"bornage_vulnerable", `{"clusters":["platform"],"scan":true}`, `Trivy 0.77.0 used its database`},
		{"bornage_vulnerable", `{"clusters":["platform"],"about":"CVE-2026-4444"}`, `"fixed_in":"0:8.11.1-4.amzn2023"`},
		{"bornage_vulnerable", `{"clusters":["wrong-uid","platform"]}`, `"cluster_mismatch"`},
		{"bornage_vulnerable", `{"targets":["lab-east"]}`, `"type":"ecr_image","status":"vulnerable","count":2`},
		{"bornage_vulnerable", `{"targets":["lab-east"],"about":"GHSA-aaaa-bbbb-cccc"}`, `"platform":"linux/amd64"`},
		{"bornage_outdated", `{"targets":["lab-east"],"types":["eks_addon"]}`, `"default_version":"v1.12.10-eksbuild.1"`},
		{"bornage_exposed", `{"targets":["lab-east"],"types":["bucket"]}`, `"why":"public through bucket policy"`},
	} {
		if got, failed := call(t, cs, tc.tool, tc.args); failed || !strings.Contains(got, tc.want) {
			t.Errorf("%s %s: %v %s", tc.tool, tc.args, failed, got)
		}
	}
	for _, tc := range [][2]string{
		{"bornage_kube", `{"clusters":["plain"],"kind":"pods"}`}, // configured, not served
		{"bornage_kube", `{"clusters":[],"kind":"pods"}`},
		{"bornage_kube", `{"clusters":["platform"],"kind":"secrets"}`},
		{"bornage_kube", `{"clusters":["platform"],"kind":"pods","fields":["env"]}`},
		{"bornage_inventory", `{"targets":["lab-east"],"operation":"kube pods"}`},
		{"bornage_trace", `{"cluster":"plain","id":"pod/a/b"}`},
		{"bornage_trace", `{"cluster":"platform","target":"lab-east","id":"pod/a/b"}`},
		{"bornage_trace", `{"id":"pod/a/b"}`},
		{"bornage_exposed", `{"clusters":["plain"]}`},
		{"bornage_exposed", `{"clusters":["platform"],"targets":["lab-east"]}`},
		{"bornage_exposed", `{"clusters":["platform"],"types":["bucket"]}`},
		{"bornage_exposed", `{}`},
		{"bornage_vulnerable", `{}`},
		{"bornage_vulnerable", `{"clusters":["plain"]}`},
		{"bornage_vulnerable", `{"targets":["demo-west"]}`},
		{"bornage_vulnerable", `{"clusters":["platform"],"targets":["lab-east"]}`},
		{"bornage_vulnerable", `{"targets":["lab-east"],"scan":true}`},
		{"bornage_vulnerable", `{"clusters":["platform"],"about":"--privileged"}`},
		{"bornage_vulnerable", `{"clusters":["platform"],"image":"nginx"}`},
		{"bornage_outdated", `{"targets":["demo-west"]}`},
		{"bornage_outdated", `{"targets":["lab-east"],"types":["bucket"]}`},
	} {
		if got, failed := call(t, cs, tc[0], tc[1]); !failed {
			t.Errorf("%s accepted %s: %s", tc[0], tc[1], got)
		}
	}
}
