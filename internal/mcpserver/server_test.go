package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/caiolombello/baliza/internal/config"
	"github.com/caiolombello/baliza/internal/engine"
	"github.com/caiolombello/baliza/internal/fixture"
	"github.com/caiolombello/baliza/internal/fixture/fixturetest"
	"github.com/caiolombello/baliza/internal/report"
)

func connect(t *testing.T, names ...string) *mcp.ClientSession {
	t.Helper()
	cfg, err := config.Load(fixturetest.Install(t))
	if err != nil {
		t.Fatal(err)
	}
	targets, err := cfg.Select(names, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(engine.New(cfg, engine.Execute, "mcp"), targets, report.Options{Limit: 50, Bytes: 8192}, "test")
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
	if err != nil || len(tools.Tools) != 4 {
		t.Fatal(err, len(tools.Tools))
	}
	for _, tool := range tools.Tools {
		schema, _ := json.Marshal(tool.InputSchema)
		if !tool.Annotations.ReadOnlyHint || !strings.HasPrefix(tool.Name, "baliza_") || !strings.Contains(string(schema), `"additionalProperties":false`) || strings.Contains(string(schema), "demo-west") {
			t.Error(tool.Name, string(schema))
		}
	}
	// Without a Steampipe connection there is nothing for the SQL tool to do.
	tools, err = connect(t, "expired").ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatal(err)
	}
}

func TestCalls(t *testing.T) {
	cs := connect(t, "lab-east", "denied")
	for _, tc := range []struct{ tool, args, want string }{
		{"baliza_catalog", `{}`, `"target":"lab-east"`},
		{"baliza_catalog", `{"operation":"ec2 describe-instances"}`, `"field":"instance_state"`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","count_by":"instance_state"}`, `"count":89`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","limit":1}`, `"returned":1`},
		{"baliza_inventory", `{"targets":["lab-east","denied"],"operation":"rds describe-db-instances"}`, `"access_denied"`},
		{"baliza_query", `{"targets":["lab-east"],"sql":"select volume_id from aws_ebs_volume where encrypted = false limit 2"}`, `"may_be_cached"`},
		{"baliza_trace", `{"target":"lab-east","id":"orders"}`, `"via":"security_group_ids"`},
	} {
		if got, failed := call(t, cs, tc.tool, tc.args); failed || !strings.Contains(got, tc.want) {
			t.Errorf("%s %s: %v %s", tc.tool, tc.args, failed, got)
		}
	}
	if got, _ := call(t, cs, "baliza_catalog", `{}`); strings.Contains(got, "BalizaReadOnly") || strings.Contains(got, "profile") {
		t.Error("catalog exposes operator configuration")
	}
	for _, tc := range [][2]string{
		{"baliza_inventory", `{"targets":["demo-west"],"operation":"ec2 describe-instances"}`}, // configured, not served
		{"baliza_inventory", `{"targets":["lab-east","lab-east"],"operation":"ec2 describe-instances"}`},
		{"baliza_inventory", `{"targets":[],"operation":"ec2 describe-instances"}`},
		{"baliza_inventory", `{"operation":"ec2 describe-instances"}`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 terminate-instances"}`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","limit":51}`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","profile":"admin"}`},
		{"baliza_inventory", `{"targets":["lab-east"],"operation":"ec2 describe-instances","fields":["user_data"]}`},
		{"baliza_query", `{"targets":["denied"],"sql":"select * from aws_vpc"}`},
		{"baliza_query", `{"targets":["lab-east"],"sql":"select * from aws_vpc; drop table x"}`},
		{"baliza_trace", `{"target":"lab-east","id":"orders","depth":7}`},
		{"baliza_trace", `{"target":"demo-west","id":"orders"}`},
		{"baliza_shell", `{}`},
	} {
		if got, failed := call(t, cs, tc[0], tc[1]); !failed {
			t.Errorf("%s accepted %s: %s", tc[0], tc[1], got)
		}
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
	if got, err := s.pick([]string{"b", "a"}); err != nil || got[0].Name != "b" {
		t.Error(got, err)
	}
}
