package deployansible

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigurationStateRequiresVerifiedMissingAndTerminalResult(t *testing.T) {
	controllerErr := errors.New("controller exchange failed")
	for _, tc := range []struct {
		name     string
		response Response
		err      error
		want     ConfigurationState
	}{
		{"missing", Response{State: "missing"}, nil, ConfigurationMissing},
		{"transport failure", Response{}, controllerErr, ConfigurationUnknown},
		{"ambiguous job", Response{Code: "job_unavailable"}, controllerErr, ConfigurationUnknown},
		{"pending drain", Response{State: "running", Code: "execution_uncertain_reconciliation_required"}, controllerErr, ConfigurationPending},
		{"succeeded", Response{State: "succeeded"}, nil, ConfigurationSucceeded},
		{"failed", Response{State: "failed", Code: "ansible_failed"}, controllerErr, ConfigurationFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := configurationState(tc.response, tc.err)
			if got != tc.want {
				t.Fatalf("configuration state %q, want %q", got, tc.want)
			}
		})
	}
}

func TestQueuedGamingConfigurationBlocksNewLifecycleLease(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "11111111-2222-3333-4444-555555555555")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	request := filepath.Join(directory, "request.json")
	if err := writeJSON(request, ExitRequest{Gaming: &ExitGaming{}}); err != nil {
		t.Fatal(err)
	}
	if gamingJobBlocksLease(root) {
		t.Fatal("an incomplete preparation blocked the lifecycle lease")
	}
	if err := os.WriteFile(filepath.Join(directory, "prepared"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !gamingJobBlocksLease(root) {
		t.Fatal("a queued Gaming job did not block the lifecycle lease")
	}
	if err := writeJSON(filepath.Join(directory, "receipt.json"), Receipt{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if !gamingJobBlocksLease(root) {
		t.Fatal("a raw terminal receipt did not keep the lifecycle lease blocked")
	}
	if err := os.Remove(request); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(request, ExitRequest{}); err != nil {
		t.Fatal(err)
	}
	if gamingJobBlocksLease(root) {
		t.Fatal("an ordinary configure job changed lifecycle lease admission")
	}
}
