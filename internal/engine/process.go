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
		"AWS_RETRY_MODE=standard", "AWS_MAX_ATTEMPTS=3", "STEAMPIPE_UPDATE_CHECK=false"}
	// Own process group, so cancellation also reaches credential helpers.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 250 * time.Millisecond
	out, diag := &capped{}, &tail{}
	cmd.Stdout, cmd.Stderr = out, diag
	err = cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, "deadline_or_cancelled"
	case out.exceeded:
		return nil, "adapter_output_limit"
	case err != nil:
		return nil, classify(string(diag.buf))
	}
	return out.buf, ""
}

// classify maps known diagnostics to a stable code. The text itself is
// discarded because it can carry ARNs, request IDs and local paths.
func classify(stderr string) string {
	s := strings.ToLower(stderr)
	for _, rule := range []struct {
		code  string
		marks []string
	}{
		{"unsupported_tool", []string{"unknown options:", "argument operation: invalid choice", "argument command: invalid choice"}},
		{"session_expired", []string{"expiredtoken", "token has expired", "sso session", "error loading sso token", "requestexpired", "aws sso login"}},
		{"access_denied", []string{"unauthorizedoperation", "accessdenied", "not authorized to perform", "authorizationerror"}},
		{"throttled", []string{"throttling", "requestlimitexceeded", "toomanyrequests", "rate exceeded", "slowdown"}},
		{"gone", []string{"clusternotfound", "servicenotfound", "loadbalancernotfound", "listenernotfound", "(resourcenotfoundexception)",
			"(nosuchbucket)", "snapshotnotfound"}},
		{"not_enabled", []string{"optinrequired"}},
		{"unset", []string{"nosuchpublicaccessblockconfiguration", "nosuchbucketpolicy"}},
		{"profile_not_found", []string{"config profile"}},
		{"credentials_missing", []string{"unable to locate credentials", "no credential providers", "partial credentials"}},
		{"credentials_rejected", []string{"invalidclienttokenid", "unrecognizedclient", "signaturedoesnotmatch", "authfailure"}},
		{"network_unreachable", []string{"could not connect to the endpoint", "connect timeout", "name or service not known", "connection was closed", "no such host"}},
	} {
		for _, m := range rule.marks {
			if strings.Contains(s, m) {
				return rule.code
			}
		}
	}
	return "adapter_failed"
}
