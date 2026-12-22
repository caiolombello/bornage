// Package schema embeds the published report contract.
package schema

import _ "embed"

//go:embed report.v1.json
var Report []byte
