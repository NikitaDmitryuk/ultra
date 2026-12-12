package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/deployansible"

	"github.com/NikitaDmitryuk/ultra/internal/operatorssh"
)

// A fresh SSH connection may be retried only when its private local trace
// proves the server banner never arrived. A lost command reply is ambiguous.
func runRetainedMutationBeforeBannerRetry(ctx context.Context, role string, args []string, stdin []byte, log func(string)) ([]byte, error) {
	directory, err := os.MkdirTemp("", "ultra-ssh-mutation-")
	if err != nil {
		return nil, errors.New("replacement_ssh_trace_unavailable")
	}
	defer os.RemoveAll(directory) //nolint:errcheck
	attempts := operatorssh.DefaultPolicy.ReadonlyAttempts
	for attempt := 1; attempt <= attempts; attempt++ {
		trace := filepath.Join(directory, fmt.Sprintf("attempt-%d.log", attempt))
		withTrace := append([]string{args[0], "-v", "-E", trace}, args[1:]...)
		raw, runErr := runRetainedMutationSSH(ctx, role, withTrace, stdin, log)
		if runErr == nil || attempt == attempts || ctx.Err() != nil {
			return raw, runErr
		}
		var status *operatorssh.Error
		if !errors.As(runErr, &status) || status.ExitCode != 255 || !replacementSSHFailedBeforeBanner(trace) {
			return nil, runErr
		}
		if log != nil {
			log(fmt.Sprintf("remote role=%s retry=ssh_before_banner attempt=%d/%d", role, attempt+1, attempts))
		}
	}
	return nil, errors.New("replacement_ssh_mutation_unavailable")
}

func replacementSSHFailedBeforeBanner(trace string) bool {
	info, err := os.Stat(trace)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return false
	}
	raw, err := os.ReadFile(trace)
	if err != nil {
		return false
	}
	seenLocalVersion, failed := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "debug1: Local version string SSH-2.0-OpenSSH_"):
			seenLocalVersion = true
		case strings.HasPrefix(line, "debug1: Remote protocol version"),
			strings.HasPrefix(line, "debug1: Sending command:"):
			return false
		default:
			switch strings.TrimSpace(line) {
			case "Connection timed out during banner exchange",
				"kex_exchange_identification: Connection closed by remote host",
				"kex_exchange_identification: read: Connection reset by peer":
				failed = true
			}
		}
	}
	return seenLocalVersion && failed
}

// One mutation attempt. A lost response never authorizes replay.
func runRetainedMutationSSH(ctx context.Context, role string, args []string, stdin []byte, log func(string)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	start := time.Now()
	policy := operatorssh.DefaultPolicy
	result := replacementSSHRunner().Run(ctx, args, stdin, policy.MaxStdoutBytes, policy.MaxStderrBytes)
	kind := operatorssh.Classify(result)
	if ctx.Err() != nil {
		kind = "cancelled"
	} else if result.StdoutTruncated {
		kind = "output_invalid"
	} else if result.Err == nil && result.ExitCode == 0 {
		kind = "ok"
	}
	reason := operatorssh.DiagnosticReason(result)
	if log != nil {
		log(
			fmt.Sprintf(
				"remote role=%s attempt=1/1 rc=%d kind=%s reason=%s elapsed=%s",
				role,
				result.ExitCode,
				retainedLogKind(kind),
				retainedLogReason(reason),
				time.Since(start).Round(time.Millisecond),
			),
		)
	}
	if kind == "ok" {
		return result.Stdout, nil
	}
	if kind == "transient_transport" {
		kind = "transport_exhausted"
	}
	return nil, &operatorssh.Error{Kind: kind, Reason: reason, Attempts: 1, ExitCode: result.ExitCode}
}

// runRetainedReadOnlySSH is the adapter for retainedRemote's non-mutating reads.
// Mutation paths have separate rules that require proof a command could not start.
func retainedReadOnlyPolicy(role string) operatorssh.Policy {
	policy := operatorssh.DefaultPolicy
	if role == "database" {
		// A stalled jump-host banner can consume a whole attempt. Give the
		// read-only preservation gates time to survive a burst of such stalls
		// during VPN downtime without rerunning the replacement.
		policy.ReadonlyAttempts = 6
		policy.ReadonlyTotalTimeoutSeconds = 390
		policy.ReadonlyBackoffSeconds = []int{1, 3, 5, 10, 20}
	}
	return policy
}

func runRetainedReadOnlySSH(ctx context.Context, role string, args []string, stdin []byte, log func(string)) ([]byte, error) {
	executor := operatorssh.Executor{Policy: retainedReadOnlyPolicy(role), Runner: replacementSSHRunner()}
	if log != nil {
		executor.Log = func(role string, attempt, max, rc int, kind, reason string, elapsed time.Duration) {
			log(
				"remote role=" + role + " attempt=" + strconv.Itoa(
					attempt,
				) + "/" + strconv.Itoa(
					max,
				) + " rc=" + strconv.Itoa(
					rc,
				) + " kind=" + retainedLogKind(
					kind,
				) + " reason=" + retainedLogReason(reason) + " elapsed=" + elapsed.Round(time.Millisecond).
					String(),
			)
		}
	}
	return executor.ReadOnly(ctx, role, args, stdin)
}

// retainedReadOnlyFailureKind lets callers preserve the distinction between
// exhausted transport and a remote command failure without exposing diagnostics.
func retainedReadOnlyFailureKind(err error) string {
	var remoteErr *operatorssh.Error
	if errors.As(err, &remoteErr) {
		return remoteErr.Kind
	}
	return "program_failure"
}

func retainedLogKind(kind string) string {
	switch kind {
	case "ok":
		return "success"
	case "transient_transport", "transport_exhausted":
		return "transport"
	case "permanent":
		return "permanent"
	case "cancelled":
		return "cancelled"
	default:
		return "program"
	}
}

func retainedLogReason(reason string) string {
	switch reason {
	case "timeout", "reset", "closed", "refused", "no_route", "broken_pipe", "auth", "host_key", "unknown":
		return reason
	default:
		return "unknown"
	}
}

func replacementSSHRunner() operatorssh.ExecRunner {
	return operatorssh.ExecRunner{Prepare: func(ctx context.Context, command *exec.Cmd) error {
		return deployansible.RetainReplacementSSH(ctx, command)
	}}
}
