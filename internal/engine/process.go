package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Runner starts an adapter and returns its stdout or a stable error code.
type Runner func(ctx context.Context, tool string, args ...string) ([]byte, string)

const (
	maxStdout = 32 << 20
	maxStderr = 64 << 10
)

// capped collects stdout and fails the process when it grows too large.
type capped struct {
	buf      []byte
	exceeded bool
}

func (w *capped) Write(p []byte) (int, error) {
	if len(p) > maxStdout-len(w.buf) {
		w.exceeded = true
		return 0, errors.New("adapter output too large")
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

// tail keeps the end of stderr in memory for classification only.
type tail struct{ buf []byte }

func (w *tail) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if extra := len(w.buf) - maxStderr; extra > 0 {
		w.buf = append(w.buf[:0], w.buf[extra:]...)
	}
	return len(p), nil
}

// Execute runs an installed adapter with a narrow environment. Caller
// credentials, endpoints and config locations are never forwarded.
// Authentication belongs to the named profile in the user's home.
func Execute(ctx context.Context, tool string, args ...string) ([]byte, string) {
	path, err := exec.LookPath(tool)
	if err != nil || !filepath.IsAbs(path) {
		return nil, "missing_tool"
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil, "invalid_home"
	}
	locale := "C.UTF-8"
	if runtime.GOOS == "darwin" {
		locale = "en_US.UTF-8"
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LC_ALL=" + locale, "AWS_PAGER=",
		"AWS_CLI_AUTO_PROMPT=off", "AWS_EC2_METADATA_DISABLED=true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true",
		"AWS_RETRY_MODE=standard", "AWS_MAX_ATTEMPTS=3", "STEAMPIPE_UPDATE_CHECK=false",
		// The first is for kubectl 1.34 and later, the second for those before.
		"KUBERC=off", "KUBECTL_KUBERC=false"}
	if tool == "trivy" {
		// It reads trivy.yaml and .trivyignore from the folder it starts in, and
		// one left in the home would hide findings.
		cmd.Dir = "/"
		cmd.Env = append(cmd.Env, scannerEnv(ctx)...)
	}
	// Own process group, so cancellation also reaches credential helpers.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// How long the rest of the output may take after the process has ended. Too
	// short, and a good answer counts as failed on a busy machine.
	cmd.WaitDelay = 5 * time.Second
	out, diag := &capped{}, &tail{}
	cmd.Stdout, cmd.Stderr = out, diag
	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, "deadline_or_cancelled"
	case out.exceeded:
		return nil, "adapter_output_limit"
	case err != nil:
		switch tool {
		case "kubectl":
			return nil, classifyCluster(string(diag.buf))
		case "trivy":
			return nil, diagnosis(string(diag.buf), scannerDiagnostics)
		}
		return nil, classify(string(diag.buf))
	}
	return out.buf, ""
}

type profileKey struct{}

// withProfile lets the scanner sign in to a registry of AWS with the profile
// of a target. Trivy takes it from the environment only.
func withProfile(ctx context.Context, profile string) context.Context {
	return context.WithValue(ctx, profileKey{}, profile)
}

// scannerEnv keeps the default profile of the user out of a scan. Nobody named
// it, so nothing may be read with it.
func scannerEnv(ctx context.Context) []string {
	env := []string{"AWS_CONFIG_FILE=" + os.DevNull, "AWS_SHARED_CREDENTIALS_FILE=" + os.DevNull}
	if profile, ok := ctx.Value(profileKey{}).(string); ok {
		env = []string{"AWS_PROFILE=" + profile}
	}
	// Layers are unpacked in the first, and /tmp is often in memory. The second
	// is where podman login leaves its sign-in on Linux.
	for _, name := range []string{"TMPDIR", "XDG_RUNTIME_DIR"} {
		if dir := os.Getenv(name); filepath.IsAbs(dir) {
			env = append(env, name+"="+dir)
		}
	}
	return env
}

// classify maps known diagnostics to a stable code. The text itself is
// discarded because it can carry ARNs, request IDs and local paths.
func classify(stderr string) string { return diagnosis(stderr, awsDiagnostics) }

// classifyCluster does the same for kubectl. A kubeconfig for EKS starts the
// AWS CLI to sign in, so a session that ended shows up here as well.
func classifyCluster(stderr string) string { return diagnosis(stderr, kubeDiagnostics) }

type diagnostic struct {
	code  string
	marks []string
}

var awsDiagnostics = []diagnostic{
	{"unsupported_tool", []string{"unknown options:", "argument operation: invalid choice", "argument command: invalid choice"}},
	{"session_expired", []string{"expiredtoken", "token has expired", "sso session", "error loading sso token", "requestexpired", "aws sso login", "error loading login session token", "reauthenticate with 'aws login'"}},
	{"access_denied", []string{"unauthorizedoperation", "accessdenied", "not authorized to perform", "authorizationerror"}},
	{"throttled", []string{"throttling", "requestlimitexceeded", "toomanyrequests", "rate exceeded", "slowdown"}},
	{"not_scanned", []string{"(scannotfoundexception)"}},
	{"gone", []string{"(imagenotfoundexception)", "(repositorynotfoundexception)", "clusternotfound", "servicenotfound", "loadbalancernotfound", "listenernotfound", "(resourcenotfoundexception)",
		"(nosuchbucket)", "snapshotnotfound"}},
	{"not_enabled", []string{"optinrequired"}},
	{"unset", []string{"nosuchpublicaccessblockconfiguration", "nosuchbucketpolicy"}},
	{"profile_not_found", []string{"config profile"}},
	{"aws_config_invalid", []string{"unable to parse config file"}},
	{"credentials_missing", []string{"unable to locate credentials", "no credential providers", "partial credentials"}},
	{"credentials_rejected", []string{"invalidclienttokenid", "unrecognizedclient", "signaturedoesnotmatch", "authfailure"}},
	{"network_unreachable", []string{"could not connect to the endpoint", "connect timeout", "name or service not known", "connection was closed", "no such host"}},
}

var kubeDiagnostics = []diagnostic{
	{"session_expired", awsDiagnostics[1].marks},
	{"cluster_credentials", []string{"(unauthorized)", "you must be logged in", "provide credentials", "getting credentials"}},
	{"context_not_found", []string{"does not exist", "no such file or directory", "invalid configuration", "error loading config"}},
	{"cluster_denied", []string{"(forbidden)"}},
	{"not_installed", []string{"(notfound)", "could not find the requested resource"}},
	{"list_expired", []string{"(expired)", "continue parameter is too old"}},
	{"throttled", []string{"(toomanyrequests)", "too many requests"}},
	{"cluster_certificate", []string{"x509:", "failed to verify certificate"}},
	{"cluster_unreachable", []string{"unable to connect to the server", "was refused", "i/o timeout", "no such host", "no route to host", "handshake timeout"}},
}

var scannerDiagnostics = []diagnostic{
	{"unsupported_scanner", []string{"unknown flag", "unknown command", "invalid argument"}},
	{"scanner_busy", []string{"cache may be in use by another process"}},
	{"scanner_database", []string{"on the first run", "failed to download vulnerability db", "database error"}},
	{"platform_missing", []string{"no child with platform"}},
	{"image_not_found", []string{"manifest_unknown", "name_unknown", "manifest unknown", "404 not found"}},
	{"throttled", []string{"toomanyrequests", "too many requests"}},
	{"registry_denied", []string{"unauthorized", "denied", "403 forbidden", "no basic auth credentials"}},
	{"registry_unreachable", []string{"no such host", "connection refused", "i/o timeout", "network is unreachable", "no route to host", "tls handshake timeout", "x509:"}},
	{"no_space", []string{"no space left on device"}},
}

func diagnosis(stderr string, rules []diagnostic) string {
	s := strings.ToLower(stderr)
	for _, rule := range rules {
		for _, m := range rule.marks {
			if strings.Contains(s, m) {
				return rule.code
			}
		}
	}
	return "adapter_failed"
}
