// Command catalogjson prints the catalog for scripts/check_upstream.py.
package main

import (
	"encoding/json"
	"os"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/engine"
)

func main() {
	type entry struct {
		catalog.Op
		Projection string
	}
	var out []entry
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		fields, _ := op.Select([]string{"*"}, false)
		out = append(out, entry{*op, engine.Projection(op, fields)})
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(1)
	}
}
