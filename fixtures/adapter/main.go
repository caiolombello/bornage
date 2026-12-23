// Command adapter impersonates the AWS CLI or Steampipe, depending on the
// name it is started with. It serves internal/fixture data, opens no socket
// and reads no credential or profile file.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jmespath/go-jmespath"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
)

func main() {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "AWS_PROFILE", "AWS_REGION", "AWS_CONFIG_FILE", "AWS_ENDPOINT_URL", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN":
			fail(3, "unexpected environment variable "+name)
		}
	}
	switch filepath.Base(os.Args[0]) {
	case "aws":
		aws(os.Args[1:])
	case "steampipe":
		steampipe(os.Args[1:])
	default:
		fail(3, "start this fixture as aws or steampipe")
	}
}

func fail(code int, message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(code)
}

func print(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "    ")
	if err := enc.Encode(v); err != nil {
		fail(3, "cannot write")
	}
}

func aws(args []string) {
	if slices.Equal(args, []string{"--version"}) {
		fmt.Println("aws-cli/2.31.0 Python/3.13.7 fixture")
		return
	}
	if len(args) < 9 || args[0] != "--profile" || args[2] != "--region" || !slices.Equal(args[4:7], []string{"--output", "json", "--no-cli-pager"}) {
		fail(252, "unexpected arguments")
	}
	account, ok := fixture.Accounts[args[1]]
	if !ok {
		fail(255, "The config profile ("+args[1]+") could not be found")
	}
	if account.Region != args[3] {
		fail(252, "unexpected Region")
	}
	rest := args[7:]
	if rest[0] == "--no-cli-auto-prompt" {
		rest = rest[1:]
	}
	operation, flags := rest[0]+" "+rest[1], rest[2:]
	expression := "@"
	if n := len(flags); n >= 2 && flags[n-2] == "--query" {
		expression, flags = flags[n-1], flags[:n-2]
	}
	if args[1] == "expired" {
		fail(255, "Error when retrieving token from sso: Token has expired and refresh failed "+fixture.Secret)
	}
	var data any
	if operation == "sts get-caller-identity" {
		data = map[string]any{"UserId": fixture.Secret, "Account": account.ID, "Arn": "arn:aws:sts::" + account.ID + ":assumed-role/BornageReadOnly/fixture"}
	} else {
		op := catalog.Find(operation)
		paging := []string{"--max-items", "10000", "--page-size", "100"}
		if op != nil && op.PageSize > 0 {
			paging[3] = strconv.Itoa(op.PageSize)
		}
		switch operation {
		case "ec2 describe-addresses":
			paging = nil // no paginator, so the real CLI knows neither option
		case "elbv2 describe-load-balancers", "elbv2 describe-target-groups":
			// The real CLI takes --page-size here for the native PageSize
			// parameter, turns pagination off and then refuses --max-items.
			if slices.Contains(flags, "--page-size") {
				fail(252, "Cannot specify --no-paginate along with pagination arguments: --max-items")
			}
			paging = paging[:2]
		}
		if op == nil || !slices.Equal(flags, append(slices.Clone(op.Extra), paging...)) {
			fail(252, "unexpected operation")
		}
		if args[1] == "denied" && op.Service == "rds" {
			fail(254, "An error occurred (AccessDenied) when calling the DescribeDBInstances operation: User: "+fixture.Secret+" is not authorized to perform: rds:DescribeDBInstances")
		}
		data = fixture.Response(account, operation)
	}
	out, err := jmespath.Search(expression, fixture.Normalize(data))
	if err != nil {
		fail(255, "Bad value for --query")
	}
	print(out)
}

var statement = regexp.MustCompile(`^SELECT (.+) FROM "([a-z0-9_]+)"\.([a-z0-9_]+) WHERE (.+) ORDER BY ([a-z_]+) LIMIT ([0-9]+)$`)

func steampipe(args []string) {
	if len(args) != 5 || args[0] != "query" || !slices.Equal(args[2:], []string{"--output", "json", "--progress=false"}) {
		fail(1, "unexpected arguments")
	}
	m := statement.FindStringSubmatch(args[1])
	if m == nil {
		fail(1, "unexpected SQL")
	}
	account, ok := fixture.Accounts[fixture.Connections[m[2]]]
	op := catalog.FindTable(m[3])
	if !ok || op == nil {
		fail(1, "relation does not exist")
	}
	items := op.Items + "[]"
	if op.Group != "" {
		items = op.Group + "[]." + items
	}
	found, err := jmespath.Search(items, fixture.Normalize(fixture.Response(account, op.Name())))
	if err != nil {
		fail(1, "cannot read items")
	}
	// value evaluates one SQL expression by way of the matching raw field.
	value := func(item any, expr string) any {
		switch expr {
		case "account_id":
			return account.ID
		case "region":
			return account.Region
		}
		for _, f := range op.Fields {
			if f.SQL == expr {
				v, err := jmespath.Search(f.Path, item)
				if err != nil {
					fail(1, "cannot evaluate column")
				}
				return v
			}
		}
		fail(1, "column does not exist: "+expr)
		return nil
	}
	rows := []map[string]any{}
	columns := []map[string]any{}
	for i, item := range found.([]any) {
		keep := true
		for _, cond := range strings.Split(m[4], " AND ") {
			expr, literal, _ := strings.Cut(cond, " = ")
			keep = keep && fmt.Sprint(value(item, expr)) == strings.Trim(literal, "'")
		}
		row := map[string]any{}
		for _, col := range strings.Split(m[1], ", ") {
			expr, name, renamed := strings.Cut(col, " AS ")
			if !renamed {
				name = expr
			}
			row[name] = value(item, expr)
			if i == 0 {
				columns = append(columns, map[string]any{"name": name, "data_type": "text"})
			}
		}
		if keep {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, func(a, b map[string]any) int { return strings.Compare(fmt.Sprint(a[m[5]]), fmt.Sprint(b[m[5]])) })
	limit, _ := strconv.Atoi(m[6])
	print(map[string]any{"columns": columns, "rows": rows[:min(limit, len(rows))]})
}
