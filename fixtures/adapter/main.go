// Command adapter impersonates the AWS CLI, Steampipe, kubectl or Trivy, depending on the
// name it is started with. It serves internal/fixture data, opens no socket
// and reads no credential or profile file.
package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jmespath/go-jmespath"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
)

func main() {
	if filepath.Base(os.Args[0]) == "trivy" {
		trivy(os.Args[1:])
		return
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "AWS_PROFILE", "AWS_REGION", "AWS_CONFIG_FILE", "AWS_ENDPOINT_URL", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "KUBECONFIG":
			fail(3, "unexpected environment variable "+name)
		}
	}
	switch filepath.Base(os.Args[0]) {
	case "aws":
		aws(os.Args[1:])
	case "steampipe":
		steampipe(os.Args[1:])
	case "kubectl":
		kubectl(os.Args[1:])
	default:
		fail(3, "start this fixture as aws, steampipe or kubectl")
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
	if quiet := []string{"--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}; slices.Contains(args, "configure") {
		if slices.Equal(args, append(quiet, "configure", "list-profiles")) {
			for _, name := range slices.Sorted(maps.Keys(fixture.Accounts)) {
				fmt.Println(name)
			}
			fmt.Println(fixture.Secret + " with spaces")
			return
		}
		if len(args) != 9 || args[0] != "--profile" || !slices.Equal(args[2:], append(quiet, "configure", "get", "region")) {
			fail(252, "unexpected arguments")
		}
		account, ok := fixture.Accounts[args[1]]
		if !ok {
			fail(255, "The config profile ("+args[1]+") could not be found")
		}
		if account.Region == "" {
			os.Exit(1) // the AWS CLI says nothing either
		}
		fmt.Println(account.Region)
		return
	}
	if len(args) < 9 || args[0] != "--profile" || args[2] != "--region" || !slices.Equal(args[4:7], []string{"--output", "json", "--no-cli-pager"}) {
		fail(252, "unexpected arguments")
	}
	account, ok := fixture.Accounts[args[1]]
	if !ok {
		fail(255, "The config profile ("+args[1]+") could not be found")
	}
	if account.Region != args[3] && account.Region != "" {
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
		arn := "arn:aws:sts::" + account.ID + ":assumed-role/BornageReadOnly/fixture"
		if args[1] == "person" {
			arn = "arn:aws:iam::" + account.ID + ":user/" + fixture.Secret
		}
		data = map[string]any{"UserId": fixture.Secret, "Account": account.ID, "Arn": arn}
	} else if op := lookup(operation); op != nil {
		given := map[string][]string{}
		if !op.Unpaged {
			n := len(flags) - 4
			if n < 0 || !slices.Equal(flags[n:], []string{"--max-items", "10000", "--page-size", "100"}) {
				fail(252, "unexpected paging")
			}
			flags = flags[:n]
		}
		flags = flags[:max(0, len(flags)-len(op.Extra))]
		name := ""
		for _, f := range flags {
			if strings.HasPrefix(f, "--") {
				name = f
			} else {
				given[name] = append(given[name], f)
			}
		}
		if len(given) != len(op.Given) || slices.ContainsFunc(op.Given, func(name string) bool { return len(given[name]) == 0 }) {
			fail(252, "unexpected arguments")
		}
		if data = fixture.Answer(account, operation, given); operation == "eks describe-addon-versions" && given["--kubernetes-version"][0] == "" {
			fail(252, "no version")
		}
		if missing, ok := data.(fixture.Missing); ok {
			fail(254, "aws: [ERROR]: An error occurred ("+missing.Code+") when calling the operation: "+fixture.Secret)
		}
	} else {
		expected, native, paged, known := expect(operation, account)
		given := map[string][]string{}
		if !known || len(flags) < len(expected) || !slices.Equal(flags[:len(expected)], expected) {
			fail(252, "unexpected operation")
		}
		flags = flags[len(expected):]
		if paged {
			n := len(flags) - 4
			if native {
				// The real CLI takes --page-size here for the native PageSize
				// parameter, turns pagination off and then refuses --max-items.
				if slices.Contains(flags, "--page-size") {
					fail(252, "Cannot specify --no-paginate along with pagination arguments: --max-items")
				}
				n += 2
			}
			if n < 0 || flags[n] != "--max-items" || flags[n+1] != "10000" || (!native && (flags[n+2] != "--page-size" || flags[n+3] != pageSize(operation))) {
				fail(252, "unexpected paging")
			}
			flags = flags[:n]
		}
		if !parents(flags, operation, given) {
			fail(252, "unexpected arguments")
		}
		if args[1] == "denied" && strings.HasPrefix(operation, "rds ") {
			fail(254, "An error occurred (AccessDenied) when calling the DescribeDBInstances operation: User: "+fixture.Secret+" is not authorized to perform: rds:DescribeDBInstances")
		}
		data = fixture.Answer(account, operation, given)
		if missing, ok := data.(fixture.Missing); ok {
			fail(254, "aws: [ERROR]: An error occurred ("+missing.Code+") when calling the operation: "+fixture.Secret)
		}
	}
	out, err := jmespath.Search(expression, fixture.Normalize(data))
	if err != nil {
		fail(255, "Bad value for --query")
	}
	print(out)
}

// expect returns the fixed arguments and the paging of a catalog operation, or
// of a step that comes before one.
func expect(operation string, account fixture.Account) (fixed []string, native, paged, known bool) {
	fill := func(args []string) (out []string) {
		for _, a := range args {
			out = append(out, strings.NewReplacer("{region}", account.Region, "{account}", account.ID).Replace(a))
		}
		return out
	}
	if op := catalog.Find(operation); op != nil {
		return fill(op.Extra), op.NativePageSize, !op.Unpaged, true
	}
	if s := step(operation); s != nil {
		return fill(s.Extra), s.NativePageSize, true, true
	}
	return nil, false, false, false
}

func lookup(operation string) *catalog.Op {
	for i := range catalog.Lookups {
		if catalog.Lookups[i].Name() == operation {
			return &catalog.Lookups[i]
		}
	}
	return nil
}

func step(operation string) *catalog.Step {
	for i := range catalog.Ops {
		for j := range catalog.Ops[i].Steps {
			if s := &catalog.Ops[i].Steps[j]; catalog.Ops[i].Service+" "+s.Command == operation {
				return s
			}
		}
	}
	return nil
}

func pageSize(operation string) string {
	if op := catalog.Find(operation); op != nil && op.PageSize > 0 {
		return strconv.Itoa(op.PageSize)
	}
	return "100"
}

// parents reads the arguments that steps produced. The real CLI would refuse
// a call without them, or answer for a default cluster.
func parents(flags []string, operation string, out map[string][]string) bool {
	name := ""
	for _, f := range flags {
		if strings.HasPrefix(f, "--") {
			name = f
			out[name] = nil
		} else if name == "" {
			return false
		} else {
			out[name] = append(out[name], f)
		}
	}
	want := 0
	if op := catalog.Find(operation); op != nil {
		want = len(op.Steps)
		if len(op.Public) > 0 && slices.Equal(out[op.Public[0]], op.Public[1:]) {
			want++
		}
	} else if operation == "ecs list-services" || operation == "eks list-nodegroups" || operation == "eks list-addons" || operation == "eks list-insights" || operation == "eks list-pod-identity-associations" {
		want = 1
	}
	return len(out) == want && !slices.ContainsFunc(slices.Collect(maps.Values(out)), func(v []string) bool { return len(v) == 0 })
}

// kubectl answers for the synthetic cluster. It only knows the one form that
// bornage uses, and refuses a path that is not a plain list.
func kubectl(args []string) {
	if len(args) != 7 || args[0] != "--kubeconfig" || !filepath.IsAbs(args[1]) || args[2] != "--context" || args[4] != "get" || args[5] != "--raw" {
		fail(1, "unexpected arguments")
	}
	if os.Getenv("KUBERC") != "off" {
		fail(1, "the preferences of the user would apply")
	}
	if !fixture.Contexts[args[3]] {
		fail(1, `error: context "`+args[3]+`" does not exist `+fixture.Secret)
	}
	request, err := url.Parse(args[6])
	if err != nil {
		fail(1, "bad path")
	}
	resource, query := request.Path[strings.LastIndex(request.Path, "/")+1:], request.Query()
	switch {
	case args[3] == "signed-out":
		fail(1, "error: You must be logged in to the server (Unauthorized) "+fixture.Secret)
	case args[3] == "forbidden" && resource != "namespaces":
		fail(1, `Error from server (Forbidden): `+resource+` is forbidden: User "`+fixture.Secret+`" cannot list resource`)
	}
	objects := fixture.Cluster(resource)
	if _, missing := objects.(fixture.KubeUnknown); missing {
		fail(1, "Error from server (NotFound): the server could not find the requested resource")
	}
	if selector := query.Get("fieldSelector"); selector != "" {
		_, name, _ := strings.Cut(selector, "metadata.name=")
		objects = fixture.Named(objects, name)
	}
	size, err := strconv.Atoi(query.Get("limit"))
	if err != nil || size < 1 {
		fail(1, "a list without a limit")
	}
	from, _ := strconv.Atoi(query.Get("continue"))
	page, next := fixture.ClusterPage(objects, from, size)
	token := ""
	if next > 0 {
		token = strconv.Itoa(next)
	}
	os.Stdout.Write(fixture.Encode(resource, page, token))
}

// trivy answers for the synthetic registries. It refuses a call that could
// read the settings of the user or sign in with a profile nobody named.
func trivy(args []string) {
	if dir, _ := os.Getwd(); dir != "/" {
		fail(3, "a .trivyignore here would hide findings")
	}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "TRIVY_") || strings.HasPrefix(name, "DOCKER_") || name == "AWS_SECRET_ACCESS_KEY" || strings.Contains(value, fixture.Secret) {
			fail(3, "unexpected environment variable "+name)
		}
	}
	switch {
	case slices.Equal(args, []string{"version", "--format", "json"}):
		print(map[string]any{"Version": "0.77.0", "VulnerabilityDB": map[string]any{"Version": 2, "UpdatedAt": time.Now().UTC()}})
		return
	case slices.Equal(args, []string{"image", "--download-db-only", "--quiet", "--skip-version-check", "--disable-telemetry"}):
		return
	}
	fixed := []string{"image", "--image-src=remote", "--scanners=vuln", "--format=json", "--skip-db-update"}
	if len(args) == 11 { // the registry did not say for which platform it is
		args = slices.Insert(args, 9, "--platform=")
	}
	if len(args) != 12 || !slices.Equal(args[:5], fixed) || !slices.Equal(args[6:9], []string{"--quiet", "--skip-version-check", "--disable-telemetry"}) || args[10] != "--" {
		fail(1, "Fatal error unexpected arguments")
	}
	private := strings.HasPrefix(args[11], fixture.Registry)
	if private && os.Getenv("AWS_PROFILE") == "" && os.Getenv("AWS_CONFIG_FILE") == os.DevNull {
		fail(1, "FATAL Fatal error remote error: GET https://"+fixture.Secret+": unexpected status code 401 Unauthorized: Not Authorized")
	}
	if (os.Getenv("AWS_PROFILE") == "lab") != private || (os.Getenv("AWS_CONFIG_FILE") == os.DevNull) == private {
		fail(1, "Fatal error signed in with the wrong profile")
	}
	data, message := fixture.Scan(args[11], strings.TrimPrefix(args[9], "--platform="), args[5] == "--list-all-pkgs=true")
	if message != "" {
		fail(1, "FATAL Fatal error "+message)
	}
	print(data)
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
