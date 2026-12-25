package judge

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
)

const (
	head = `{"subjects":[%s],"snapshot":{"scope":{"account":"111111111111"},"operations":[`
	tail = `{"operation":"ec2 describe-subnets","truncated":false,"error":"","records":[]}]}}`
)

func task(subjects ...string) []byte {
	return []byte(fmt.Sprintf(head, `"`+strings.Join(subjects, `","`)+`"`) + tail)
}

const missing = "subnet-00000001 inconclusive because=not_found path= association=\n"

func TestAsk(t *testing.T) {
	got, err := Ask(t.Context(), task("subnet-00000001"))
	if err != nil || got != missing {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "{", "[]", `{"subjects":["subnet-00000001"]}`} {
		if got, err := Ask(t.Context(), []byte(bad)); !errors.Is(err, ErrJudge) || got != "" {
			t.Errorf("%q: %q %v", bad, got, err)
		}
	}
}

// An answer larger than the first buffer is asked for again.
func TestAskLongAnswer(t *testing.T) {
	ids := make([]string, 3000)
	for i := range ids {
		ids[i] = fmt.Sprintf("subnet-%08x", i)
	}
	got, err := Ask(t.Context(), task(ids...))
	if err != nil || strings.Count(got, "\n") != len(ids) || !strings.HasSuffix(got, "association=\n") {
		t.Errorf("%d lines, %v", strings.Count(got, "\n"), err)
	}
}

func TestAskCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := Ask(ctx, task("subnet-00000001")); !errors.Is(err, ErrJudge) || got != "" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := Ask(t.Context(), task("subnet-00000001")); err != nil { // the next one is not affected
		t.Error(err)
	}
}

// Where a system gives no memory to run new code from, the interpreter is used.
func TestInterpreter(t *testing.T) {
	p, err := compile(wazero.NewRuntimeConfigInterpreter(), module)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ask(t.Context(), task("subnet-00000001")); err != nil || got != missing {
		t.Errorf("%q %v", got, err)
	}
	if _, err := compile(wazero.NewRuntimeConfig(), []byte("not a module")); err == nil {
		t.Error("compiled")
	}
}

// The module can ask bornage for nothing: it has no way out.
func TestModuleImportsNothing(t *testing.T) {
	p, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(p.code.ImportedFunctions()) + len(p.code.ImportedMemories()); n != 0 {
		t.Errorf("%d imports", n)
	}
}

// A change to the source without a new module would leave the old judge at
// work. scripts/blood_build.sh --write writes the module and this list.
func TestModuleIsOfThisSource(t *testing.T) {
	list, err := os.ReadFile("judge.sum")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(list)), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d files", len(lines))
	}
	for _, line := range lines {
		sum, name, _ := strings.Cut(line, "  ")
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != sum {
			t.Errorf("%s changed: run scripts/blood_build.sh --write", name)
		}
	}
}
