package deployansible

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestLifecycleLivePingReleaseSurvivesReplyLossAndNewOwner(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const other = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	open := func() *lifecycleGate {
		g, err := openLifecycleGate(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.close)
		return g
	}
	want := func(r Response, state string) {
		t.Helper()
		if r.Code != "" || r.State != state {
			t.Fatalf("got state=%q code=%q, want %q", r.State, r.Code, state)
		}
	}
	g := open()
	want(g.livePingRelease(id, false), "unowned")
	want(g.transition(id, "applying"), "applying")
	want(g.livePingRelease(id, false), "owned")
	// Simulate a crash after the exact-ID release receipt is synced but before
	// the broker replaces lifecycle.json or returns any response.
	if _, err := g.savePrivateJSON(g.livePingReceipt(id), []byte(`{"id":"`+id+`","phase":"released"}`)); err != nil {
		t.Fatal(err)
	}
	g.close()
	g = open()
	want(g.livePingRelease(id, false), "pending")
	if !g.blocked() || g.transition(id, "released").Code == "" || g.retire(id).Code == "" ||
		g.attach(id).Code == "" || g.observe(id).Code == "" {
		t.Fatal("pending exact release did not fence alternate transitions")
	}
	want(g.livePingRelease(id, true), "released") // client loses this response
	want(g.transition(other, "applying"), "applying")
	g.close()
	g = open()
	want(g.livePingRelease(id, false), "released")
	want(g.livePingRelease(id, true), "released")
	if !g.blocked() || g.current.ID != other || g.transition(id, "applying").Code == "" {
		t.Fatal("receipt recovery changed the new owner or authorized replay")
	}
	want(g.transition(other, "released"), "released")
	want(g.livePingRelease(other, false), "unowned")
	if g.livePingRelease(other, true).Code == "" {
		t.Fatal("ordinary release falsely acquired an exact receipt")
	}
}

func TestLifecycleLivePingReleaseWaitsForSurvivingDescriptorsAndRestarts(t *testing.T) {
	for _, origin := range []string{"attach", "observe", "operator-lock"} {
		t.Run(origin, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			const other = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
			open := func() *lifecycleGate {
				t.Helper()
				g, err := openLifecycleGate(root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(g.close)
				return g
			}
			want := func(r Response, state, code string) {
				t.Helper()
				if r.State != state || r.Code != code {
					t.Fatalf("got %v, want state=%q code=%q", r, state, code)
				}
			}
			g := open()
			var release func()
			var localCtx context.Context
			if origin == "operator-lock" {
				ctx, closeLease, err := WithOperationLock(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				release = closeLease
				localCtx = ctx
				want(g.transitionWithLock(id, "applying", ctx.Value(operationLeaseKey{}).(*operationLease).file), "applying", "")
			} else {
				want(g.transition(id, "applying"), "applying", "")
				var r Response
				if origin == "attach" {
					r = g.attach(id)
				} else {
					r = g.observe(id)
				}
				want(r, "applying", "")
				if len(r.leaseOutputs) != 1 {
					t.Fatal("missing external descriptor")
				}
				release = func() { closeInputs(r.leaseOutputs) }
			}
			t.Cleanup(release)
			assertPending := func() {
				t.Helper()
				want(g.livePingRelease(id, false), "pending", "")
				if !g.blocked() || g.current != (lifecycleState{ID: id, Phase: "applying"}) {
					t.Fatal("pending release opened admission")
				}
				want(g.transition(other, "applying"), "", "lifecycle_busy")
				want(g.transition(id, "released"), "", "lifecycle_release_fenced")
				want(g.attach(id), "", "lifecycle_release_pending")
				if r := g.observe(id); r.Code == "" || len(r.leaseOutputs) != 0 {
					closeInputs(r.leaseOutputs)
					t.Fatal("pending release transferred a descriptor")
				}
				if f, err := g.jobLock("configure-replica"); err == nil {
					_ = f.Close()
					t.Fatal("pending release admitted a worker")
				}
			}
			// Lose the failed release response, then restart with the original
			// OFD still alive outside the broker.
			want(g.livePingRelease(id, true), "", "infrastructure_busy")
			assertPending()
			// Even when the kernel lock becomes free, durable admission stays closed.
			assertLocalRefused := func() {
				t.Helper()
				if _, unlock, err := WithOperationLock(context.Background(), root); err == nil {
					unlock()
					t.Fatal("local lease bypassed pending release")
				}
				job := filepath.Join(root, "local-job")
				r, err := RunLocal(context.Background(), "inspect-bootstrap", nil, nil, job, "/bin/false", "/bin/false")
				if err == nil || r.Diagnostic.Code != "infrastructure_lock_busy" {
					t.Fatalf("local operation bypassed pending release: %v %v", r, err)
				}
				if _, err := os.Stat(job); !os.IsNotExist(err) {
					t.Fatal("rejected operation prepared a job")
				}
				if unlock, err := recoveryExecutionAdmission(context.Background(), root); err == nil {
					unlock()
					t.Fatal("direct execution bypassed pending release")
				}
			}
			if origin == "operator-lock" {
				// The pending gate also refuses new stages on a surviving OFD.
				result, err := RunLocal(
					localCtx,
					"inspect-bootstrap",
					nil,
					nil,
					filepath.Join(root, "leased-job"),
					"/bin/false",
					"/bin/false",
				)
				if err == nil || result.Diagnostic.Code != "lifecycle_admission_refused" {
					t.Fatal("existing lease bypassed pending state", result, err)
				}
				if unlock, err := recoveryExecutionAdmission(localCtx, root); err == nil {
					unlock()
					t.Fatal("existing lease bypassed direct execution admission")
				}
			}
			g.close()
			g = open()
			assertPending()
			want(g.livePingRelease(id, true), "", "infrastructure_busy")
			assertPending()
			release()
			assertLocalRefused()
			// Holder exit alone is not a durable release. A crash before the
			// lifecycle journal is replaced must leave a pending reservation.
			g.close()
			g = open()
			assertPending()
			want(g.livePingRelease(id, true), "released", "") // lose success reply too
			g.close()
			g = open()
			want(g.livePingRelease(id, false), "released", "")
			want(g.transition(other, "applying"), "applying", "")
			g.close()
			g = open()
			want(g.livePingRelease(id, false), "released", "")
			want(g.livePingRelease(id, true), "released", "")
			if !g.blocked() || g.current.ID != other {
				t.Fatal("old release affected new owner")
			}
			want(g.transition(other, "released"), "released", "")
			want(g.livePingRelease(other, false), "unowned", "")
			_, unlock, err := WithOperationLock(context.Background(), root)
			if err != nil {
				t.Fatal("historical receipt blocked new operation", err)
			}
			unlock()
		})
	}
}

func TestLifecycleLivePingReleasePersistenceFailureKeepsGateClosed(t *testing.T) {
	root := lifecycleTestDirectory(t)
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if r := g.transition(id, "applying"); r.Code != "" {
		t.Fatal(r)
	}
	// Fail the second atomic rename, after the pending intent and independent
	// flock have been established. Restore the previous durable applying file
	// to model the on-disk state surviving the failed write and broker crash.
	path := filepath.Join(root, "lifecycle.json")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if r := g.livePingRelease(id, true); r.Code != "lifecycle_persistence_failed" || !g.blocked() || g.lock == nil {
		t.Fatal("failed final persistence opened admission", r)
	}
	if r := g.livePingRelease(id, false); r.State != "pending" || r.Code != "" {
		t.Fatal("failed persistence reported completion", r)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	g.close()
	restarted, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	if r := restarted.livePingRelease(id, false); r.State != "pending" || !restarted.blocked() {
		t.Fatal("restart lost pending release", r)
	}
	if r := restarted.livePingRelease(id, true); r.State != "released" || r.Code != "" || restarted.blocked() {
		t.Fatal("retry did not complete", r)
	}
}

func TestLifecycleLivePingLocalAdmissionWhileReleasePending(t *testing.T) {
	root := lifecycleTestDirectory(t)
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if r := g.transition(id, "applying"); r.Code != "" {
		t.Fatal(r)
	}
	r := g.attach(id)
	if r.Code != "" || len(r.leaseOutputs) != 1 {
		t.Fatal(r)
	}
	if result := g.livePingRelease(id, true); result.Code != "infrastructure_busy" {
		closeInputs(r.leaseOutputs)
		t.Fatal(result)
	}
	closeInputs(r.leaseOutputs)
	// Prove the actual flock is free, rather than relying on a restart to
	// reacquire it and accidentally mask the admission bug.
	f, err := controllerLock(filepath.Join(root, "infrastructure.lock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	// Independent legacy dispatcher: the old protocol only acquires flock.
	// This is a negative compatibility test, not a claim of exclusion.
	legacy := exec.Command("python3", "-c", `import os,fcntl,sys
fd=os.open(sys.argv[1],os.O_RDWR|os.O_NOFOLLOW)
fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
print('legacy admitted')`, filepath.Join(root, "infrastructure.lock"))
	if out, err := legacy.CombinedOutput(); err != nil || string(out) != "legacy admitted\n" {
		t.Fatalf("legacy compatibility counterexample not reproduced: %v %s", err, out)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, unlock, err := WithOperationLock(context.Background(), root); err == nil {
				unlock()
				t.Error("local lease admitted during pending release")
			}
			r, err := RunLocal(context.Background(), "inspect-bootstrap", nil, nil, filepath.Join(root, "job"), "/bin/false", "/bin/false")
			if err == nil || r.Diagnostic.Code != "infrastructure_lock_busy" {
				t.Errorf("local dispatch admitted during pending release: %v %v", r, err)
			}
		}()
	}
	wg.Wait()
	if _, err := os.Stat(filepath.Join(root, "job")); !os.IsNotExist(err) {
		t.Fatal("rejected operation prepared job")
	}
	if r := g.livePingRelease(id, true); r.Code != "" || r.State != "released" {
		t.Fatal(r)
	}
	_, unlock, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestLifecycleLocalAdmissionRejectsInvalidState(t *testing.T) {
	for _, state := range []string{"malformed", "symlink", "missing-with-receipt", "invalid-receipt"} {
		t.Run(state, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			journal := filepath.Join(root, "lifecycle.json")
			write := func(path, raw string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch state {
			case "malformed":
				write(journal, "{")
			case "symlink":
				if err := os.Symlink("absent", journal); err != nil {
					t.Fatal(err)
				}
			case "invalid-receipt", "missing-with-receipt":
				write(filepath.Join(root, "lifecycle-live-ping-release-"+id+".json"), "invalid")
				if state == "invalid-receipt" {
					write(journal, `{"id":"`+id+`","phase":"applying"}`)
				}
			}
			if _, unlock, err := WithOperationLock(context.Background(), root); err == nil {
				unlock()
				t.Fatal("invalid lifecycle state admitted")
			}
		})
	}
}

func TestLifecyclePersistsLockAndCheckingTopologyGate(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	other := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if r := g.transition(id, "applying"); r.Code != "" {
		t.Fatal(r)
	}
	if !g.blocked() {
		t.Fatal("topology remains open")
	}
	if lock, err := controllerLock(filepath.Join(root, "infrastructure.lock")); err == nil {
		_ = lock.Close()
		t.Fatal("external lifecycle escaped lock")
	}
	if r := g.transition(other, "released"); r.Code == "" {
		t.Fatal("another operation released lock")
	}
	g.close()
	// Restart restores the durable lock before any queued worker can start.
	g, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	if _, err = g.jobLock("configure-replica"); err == nil {
		t.Fatal("maintenance ran during applying")
	}
	if r := g.transition(id, "checking"); r.Code != "" {
		t.Fatal(r)
	}
	if !g.blocked() {
		t.Fatal("checking released topology freeze")
	}
	if _, err = g.jobLock("configure-exit"); err == nil {
		t.Fatal("new topology ran during checking")
	}
	maintenance, err := g.jobLock("configure-replica")
	if err != nil {
		t.Fatal(err)
	}
	if r := g.transition(id, "applying"); r.Code != "infrastructure_busy" {
		t.Fatal("applying did not wait for running maintenance", r)
	}
	_ = maintenance.Close()
	if r := g.transition(id, "applying"); r.Code != "" {
		t.Fatal(r)
	}
	if r := g.transition(id, "released"); r.Code != "" {
		t.Fatal(r)
	}
	if g.blocked() {
		t.Fatal("release did not reopen topology")
	}
	if r := g.transition(id, "released"); r.Code != "" {
		t.Fatal("idempotent release failed", r)
	}
	worker, err := g.jobLock("configure-exit")
	if err != nil {
		t.Fatal(err)
	}
	_ = worker.Close()
}
func TestLifecycleRejectsUnsafeJournal(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "lifecycle.json")
	for _, raw := range []string{`{}`, `{"id":"11111111-2222-3333-4444-555555555555","phase":"future"}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if g, err := openLifecycleGate(root); err == nil {
			g.close()
			t.Fatal("invalid journal accepted")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := openLifecycleGate(root); err == nil {
		t.Fatal("symlink journal accepted")
	}
}

func TestLifecycleAdoptsExistingBridgeLocalLease(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	_, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// SCM_RIGHTS preserves this open-file-description; retaining it must not
	// attempt an independent flock which would conflict with our own operation.
	f, err := controllerLock(filepath.Join(root, "other.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	id := "11111111-2222-3333-4444-555555555555"
	if r := g.transitionWithLock(id, "applying", f); r.Code != "infrastructure_busy" {
		t.Fatal("foreign descriptor accepted", r)
	}
}

func TestLifecycleRetainedLockSurvivesOriginalDescriptorClosure(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	leased, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	lease := leased.Value(operationLeaseKey{}).(*operationLease)
	id := "11111111-2222-3333-4444-555555555555"
	if r := g.transitionWithLock(id, "applying", lease.file); r.Code != "" {
		t.Fatal(r)
	}
	release()
	if f, err := controllerLock(filepath.Join(root, "infrastructure.lock")); err == nil {
		_ = f.Close()
		t.Fatal("broker lost transferred flock")
	}
	if r := g.transition(id, "released"); r.Code != "" {
		t.Fatal(r)
	}
	f, err := controllerLock(filepath.Join(root, "infrastructure.lock"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func TestLifecycleRestartAcceptsStillRunningLocalOwner(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	leased, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	lease := leased.Value(operationLeaseKey{}).(*operationLease)
	g, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	if r := g.transitionWithLock(id, "applying", lease.file); r.Code != "" {
		t.Fatal(r)
	}
	g.close()
	restarted, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal("controller deadlocked behind surviving local owner", err)
	}
	defer restarted.close()
	if _, err := restarted.jobLock("configure-replica"); err == nil {
		t.Fatal("restart opened workers before reattachment")
	}
	if r := restarted.transitionWithLock(id, "applying", lease.file); r.Code != "" {
		t.Fatal(r)
	}
	if restarted.lock == nil {
		t.Fatal("same-ID resume skipped reattachment")
	}
}

func TestLifecycleResumeRequiresSameActiveOwner(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	id := "11111111-2222-3333-4444-555555555555"
	if result := gate.transitionWithLock(id, "applying", nil, true); result.Code != "lifecycle_not_owned" {
		t.Fatal(result)
	}
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.transition(id, "checking"); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.transitionWithLock("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "applying", nil, true); result.Code != "lifecycle_not_owned" {
		t.Fatal(result)
	}
	if result := gate.transitionWithLock(id, "applying", nil, true); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.transition(id, "released"); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.transitionWithLock(id, "applying", nil, true); result.Code != "lifecycle_not_owned" {
		t.Fatal(result)
	}
}

func TestLifecycleAttachmentResumesRetainedLockAfterOperatorCrash(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	leased, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	id := "11111111-2222-3333-4444-555555555555"
	if result := gate.transitionWithLock(id, "applying", leased.Value(operationLeaseKey{}).(*operationLease).file); result.Code != "" {
		t.Fatal(result)
	}
	release()
	if _, unlock, err := WithOperationLock(context.Background(), root); err == nil {
		unlock()
		t.Fatal("operator exit released broker's reservation")
	}
	if result := gate.attach("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"); result.Code != "lifecycle_not_owned" {
		closeInputs(result.leaseOutputs)
		t.Fatal("foreign attempt attached", result)
	}
	attached := gate.attach(id)
	if attached.Code != "" || len(attached.leaseOutputs) != 1 {
		t.Fatal(attached)
	}
	retained, err := retainInfrastructureLock(attached.leaseOutputs[0], filepath.Join(root, "infrastructure.lock"))
	closeInputs(attached.leaseOutputs)
	if err != nil {
		t.Fatal(err)
	}
	if result := gate.transition(id, "released"); result.Code != "" {
		t.Fatal(result)
	}
	if _, unlock, err := WithOperationLock(context.Background(), root); err == nil {
		unlock()
		t.Fatal("attached caller lost its retained lock")
	}
	if err := retained.Close(); err != nil {
		t.Fatal(err)
	}
	_, unlock, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal("completed attempt did not release lock", err)
	}
	unlock()
	if result := gate.attach(id); result.Code != "lifecycle_not_owned" {
		closeInputs(result.leaseOutputs)
		t.Fatal("released attempt attached", result)
	}
}

func TestLifecycleCheckingAttachmentWaitsForMaintenanceLock(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	id := "11111111-2222-3333-4444-555555555555"
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.transition(id, "checking"); result.Code != "" {
		t.Fatal(result)
	}
	maintenance, err := gate.jobLock("configure-replica")
	if err != nil {
		t.Fatal(err)
	}
	if result := gate.attach(id); result.Code != "infrastructure_busy" {
		closeInputs(result.leaseOutputs)
		t.Fatal("attachment raced maintenance", result)
	}
	if err := maintenance.Close(); err != nil {
		t.Fatal(err)
	}
	attached := gate.attach(id)
	defer closeInputs(attached.leaseOutputs)
	if attached.Code != "" || gate.phase() != "applying" {
		t.Fatal("attachment did not reserve applying phase", attached)
	}
}

func assertRetiredLifecycle(t *testing.T, gate *lifecycleGate, id string) {
	t.Helper()
	for _, phase := range []string{"applying", "checking", "released"} {
		if result := gate.transition(id, phase); result.Code != "lifecycle_retired" {
			t.Fatalf("retired %s accepted: %+v", phase, result)
		}
	}
	if result := gate.transitionWithLock(id, "applying", nil, true); result.Code != "lifecycle_retired" {
		t.Fatal("retired resume accepted", result)
	}
	if result := gate.attach(id); result.Code != "lifecycle_retired" {
		closeInputs(result.leaseOutputs)
		t.Fatal("retired attachment accepted", result)
	}
}

func TestLifecycleRetirementPersistsAcrossRestartAndNewOperations(t *testing.T) {
	root := lifecycleTestDirectory(t)
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	other := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if result := gate.retire(id); result.Code != "lifecycle_not_owned" {
		t.Fatal("unreserved operation retired", result)
	}
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.retire(other); result.Code != "lifecycle_not_owned" || !gate.blocked() {
		t.Fatal("mismatched retirement changed reservation", result)
	}
	if result := gate.retire(id); result.Code != "" || result.State != "released" || gate.blocked() {
		t.Fatal(result)
	}
	info, err := os.Lstat(filepath.Join(root, "lifecycle-retired.json"))
	if err != nil || info.Mode().Perm() != 0600 || !ownedByProcess(info) {
		t.Fatal("retirement journal is not private", err)
	}
	gate.close()
	gate, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	assertRetiredLifecycle(t, gate, id)
	if result := gate.retire(id); result.Code != "" {
		t.Fatal("idempotent retirement failed", result)
	}
	if result := gate.transition(other, "applying"); result.Code != "" {
		t.Fatal("new operation blocked after retirement", result)
	}
	assertRetiredLifecycle(t, gate, id)
	if result := gate.retire(id); result.Code != "" || gate.current.ID != other || !gate.blocked() {
		t.Fatal("repeated retirement released newer reservation", result)
	}
	if result := gate.retire(other); result.Code != "" {
		t.Fatal(result)
	}
	gate.close()
	gate, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	assertRetiredLifecycle(t, gate, id)
	assertRetiredLifecycle(t, gate, other)
}

func TestLifecycleRetirementWaitsForSurvivingOperatorAndRestarts(t *testing.T) {
	root := lifecycleTestDirectory(t)
	ctx, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	other := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if result := gate.transitionWithLock(id, "applying", ctx.Value(operationLeaseKey{}).(*operationLease).file); result.Code != "" {
		t.Fatal(result)
	}
	if result := gate.retire(id); result.Code != "infrastructure_busy" || !gate.blocked() {
		t.Fatal("surviving operator reservation released", result)
	}
	// This is the crash window after the tombstone is durable and before the
	// applying journal can be closed. Restart must permit only retirement.
	gate.close()
	gate, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	assertRetiredLifecycle(t, gate, id)
	if result := gate.transition(other, "applying"); result.Code != "lifecycle_busy" {
		t.Fatal("new operation bypassed interrupted retirement", result)
	}
	if lock, err := gate.jobLock("configure-replica"); err == nil {
		_ = lock.Close()
		t.Fatal("maintenance bypassed interrupted retirement")
	}
	if result := gate.retire(id); result.Code != "infrastructure_busy" {
		t.Fatal(result)
	}
	release()
	if result := gate.transition(other, "applying"); result.Code != "lifecycle_busy" {
		t.Fatal("descriptor closure alone released reservation", result)
	}
	if result := gate.retire(id); result.Code != "" {
		t.Fatal("retirement retry failed", result)
	}
	if result := gate.transition(other, "applying"); result.Code != "" {
		t.Fatal(result)
	}
}

func TestLifecycleRetirementRejectsCheckingAndInvalidIDs(t *testing.T) {
	gate, err := openLifecycleGate(lifecycleTestDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	if result := gate.retire("../bad"); result.Code != "invalid_operation_id" {
		t.Fatal(result)
	}
	id := "11111111-2222-3333-4444-555555555555"
	for _, phase := range []string{"applying", "checking"} {
		if result := gate.transition(id, phase); result.Code != "" {
			t.Fatal(result)
		}
	}
	if result := gate.retire(id); result.Code != "lifecycle_not_owned" || !gate.blocked() {
		t.Fatal("checking operation retired", result)
	}
}

func TestLifecycleRejectsUnsafeRetirementJournal(t *testing.T) {
	id := "11111111-2222-3333-4444-555555555555"
	for _, raw := range []string{
		`{}`, `null`, `{"version":2,"ids":[]}`, `{"version":1,"ids":null}`,
		`{"version":1,"ids":["invalid"]}`, `{"version":1,"ids":[],"future":true}`,
		`{"version":1,"ids":[]} {}`, `{"version":1,"ids":["` + id + `","` + id + `"]}`,
	} {
		t.Run(raw, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			if err := os.WriteFile(filepath.Join(root, "lifecycle-retired.json"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if gate, err := openLifecycleGate(root); err == nil {
				gate.close()
				t.Fatal("malformed retirement journal accepted")
			}
		})
	}
	for _, kind := range []string{"public", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			path := filepath.Join(root, "lifecycle-retired.json")
			var err error
			switch kind {
			case "public":
				err = os.WriteFile(path, []byte(`{"version":1,"ids":[]}`), 0644)
			case "symlink":
				err = os.Symlink(filepath.Join(root, "missing"), path)
			case "directory":
				err = os.Mkdir(path, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if gate, err := openLifecycleGate(root); err == nil {
				gate.close()
				t.Fatal("unsafe retirement journal accepted")
			}
		})
	}
}

func TestLifecycleRetirementPersistenceFailureKeepsReservationClosed(t *testing.T) {
	root := lifecycleTestDirectory(t)
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	id := "11111111-2222-3333-4444-555555555555"
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	// A directory in place of the journal makes the atomic rename fail.
	path := filepath.Join(root, "lifecycle-retired.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if result := gate.retire(id); result.Code != "lifecycle_persistence_failed" || !gate.blocked() || gate.lock == nil {
		t.Fatal("failed tombstone persistence released reservation", result)
	}
	assertRetiredLifecycle(t, gate, id)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if result := gate.retire(id); result.Code != "" {
		t.Fatal("retirement could not be retried", result)
	}
}

func lifecycleTestDirectory(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestLifecycleSupersessionPreservesLockAndRetiresOldID(t *testing.T) {
	root := lifecycleTestDirectory(t)
	ctx, release, err := WithOperationLock(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	lease := ctx.Value(operationLeaseKey{}).(*operationLease)
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	next := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if result := gate.transitionWithLock(id, "applying", lease.file); result.Code != "" {
		t.Fatal(result)
	}
	for _, pair := range [][2]string{{next, id}, {id, id}, {"invalid", next}} {
		if result := gate.supersede(pair[0], pair[1], lease.file); result.Code == "" || gate.retired[id] {
			t.Fatal("mismatched handoff accepted", result)
		}
	}
	if result := gate.supersede(id, next, nil); result.Code != "lifecycle_attachment_failed" || gate.retired[id] {
		t.Fatal("missing handoff descriptor accepted", result)
	}
	foreign, err := controllerLock(filepath.Join(root, "other.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close() //nolint:errcheck
	if result := gate.supersede(id, next, foreign); result.Code != "lifecycle_attachment_failed" || gate.retired[id] {
		t.Fatal("foreign handoff descriptor accepted", result)
	}
	if result := gate.supersede(id, next, lease.file); result.Code != "" || gate.current.ID != next || !gate.blocked() {
		t.Fatal(result)
	}
	assertRetiredLifecycle(t, gate, id)
	if result := gate.supersede(id, next, lease.file); result.Code != "" {
		t.Fatal("idempotent handoff failed", result)
	}
	release()
	if lock, err := controllerLock(filepath.Join(root, "infrastructure.lock")); err == nil {
		_ = lock.Close()
		t.Fatal("handoff released infrastructure lock")
	}
	gate.close()
	gate, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	assertRetiredLifecycle(t, gate, id)
	if gate.current.ID != next || gate.current.Phase != "applying" || !gate.blocked() {
		t.Fatal("restart lost successor reservation", gate.current)
	}
}

func TestLifecycleSupersessionReconcilesWriteAheadIntent(t *testing.T) {
	root := lifecycleTestDirectory(t)
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "11111111-2222-3333-4444-555555555555"
	next := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	// Emulate a crash after fsync of the tombstone + handoff intent, before
	// replacing the applying lifecycle journal. The old ID must never reopen.
	gate.retired[id] = true
	gate.handoff = &lifecycleHandoff{OldID: id, NewID: next}
	if err := gate.saveRetired(); err != nil {
		t.Fatal(err)
	}
	assertRetiredLifecycle(t, gate, id)
	if result := gate.retire(id); result.Code != "lifecycle_not_owned" {
		t.Fatal("retirement discarded pending successor", result)
	}
	if result := gate.transition(next, "applying"); result.Code != "lifecycle_busy" {
		t.Fatal("successor bypassed unfinished handoff", result)
	}
	gate.close()
	gate, err = openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	assertRetiredLifecycle(t, gate, id)
	if gate.current.ID != next || gate.current.Phase != "applying" || gate.lock == nil {
		t.Fatal("write-ahead handoff not reconciled", gate.current)
	}
	attached := gate.attach(next)
	defer closeInputs(attached.leaseOutputs)
	if attached.Code != "" {
		t.Fatal("successor could not attach", attached)
	}
}

func TestLifecycleSupersessionPersistenceFailureKeepsOldClosed(t *testing.T) {
	root := lifecycleTestDirectory(t)
	gate, err := openLifecycleGate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.close()
	id := "11111111-2222-3333-4444-555555555555"
	next := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if result := gate.transition(id, "applying"); result.Code != "" {
		t.Fatal(result)
	}
	path := filepath.Join(root, "lifecycle-retired.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if result := gate.supersede(id, next, gate.lock); result.Code != "lifecycle_persistence_failed" || gate.current.ID != id ||
		gate.lock == nil ||
		!gate.blocked() {
		t.Fatal("failed handoff released or changed reservation", result)
	}
	assertRetiredLifecycle(t, gate, id)
	if result := gate.transition(next, "applying"); result.Code != "lifecycle_busy" {
		t.Fatal(result)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if result := gate.supersede(id, next, gate.lock); result.Code != "" {
		t.Fatal("handoff retry failed", result)
	}
}

func TestLifecycleRejectsInconsistentRetirementState(t *testing.T) {
	id := "11111111-2222-3333-4444-555555555555"
	for _, phase := range []string{"missing", "checking"} {
		t.Run(phase, func(t *testing.T) {
			root := lifecycleTestDirectory(t)
			gate, err := openLifecycleGate(root)
			if err != nil {
				t.Fatal(err)
			}
			if phase == "checking" {
				if err := gate.save(lifecycleState{ID: id, Phase: phase}); err != nil {
					t.Fatal(err)
				}
			}
			gate.retired[id] = true
			if err := gate.saveRetired(); err != nil {
				t.Fatal(err)
			}
			gate.close()
			if reopened, err := openLifecycleGate(root); err == nil {
				reopened.close()
				t.Fatal("inconsistent retirement state accepted")
			}
		})
	}
}
