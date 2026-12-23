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
		Lookup     bool // not a command of its own
	}
	var out []entry
	for i := range len(catalog.Ops) + len(catalog.Lookups) {
		var op *catalog.Op
		if i < len(catalog.Ops) {
			op = &catalog.Ops[i]
		} else {
			op = &catalog.Lookups[i-len(catalog.Ops)]
		}
		fields, _ := op.Select([]string{"*"}, false)
		out = append(out, entry{*op, engine.Projection(op, fields), i >= len(catalog.Ops)})
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(1)
	}
}
