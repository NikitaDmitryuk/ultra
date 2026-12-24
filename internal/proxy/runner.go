package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
)

// Runner owns a single in-process xray core.Instance and supports reload.
type Runner struct {
	mu sync.Mutex

	inst     *core.Instance
	config   *core.Config
	status   ReloadStatus
	meter    *routeMeter
	closeErr error
}

var validationSlot = make(chan struct{}, 1)

func (r *Runner) closeCore(inst *core.Instance) error {
	if inst == nil {
		return nil
	}
	var handlers []*measuredOutbound
	if manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager); ok && manager != nil {
		for _, handler := range manager.ListHandlers(context.Background()) {
			if measured, ok := handler.(*measuredOutbound); ok {
				handlers = append(handlers, measured)
			}
		}
	}
	drainErr := drainOutbounds(handlers)
	err := errors.Join(drainErr, inst.Close())
	if err != nil {
		r.closeErr = errors.Join(r.closeErr, err)
	}
	return err
}

func drainOutbounds(handlers []*measuredOutbound) error {
	for _, h := range handlers {
		h.stopAdmission()
	}
	var wg sync.WaitGroup
	errs := make([]error, len(handlers))
	for i, handler := range handlers {
		wg.Add(1)
		go func(i int, h *measuredOutbound) { defer wg.Done(); errs[i] = h.Close() }(i, handler)
	}
	wg.Wait()
	return errors.Join(errs...)
}

// ConfigureAccounting changes credential ownership without replacing the meter
// shared by the current core and any subsequently reloaded core.
func (r *Runner) ConfigureAccounting(store *runtimestate.Store, users []auth.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inst != nil {
		manager, ok := r.inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if !ok || manager == nil {
			return errors.New("missing outbound manager")
		}
		if err := requireTaggedOutbounds(manager); err != nil {
			return err
		}
	}
	if r.meter == nil {
		r.meter = &routeMeter{}
	}
	return r.meter.configure(store, users)
}

// ReloadStatus exposes lifecycle events without configuration or credentials.
type ReloadStatus struct {
	Count        uint64    `json:"count"`
	At           time.Time `json:"at,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	Error        string    `json:"error,omitempty"`
	RoutingCount uint64    `json:"routing_count"`
	RoutingAt    time.Time `json:"routing_at,omitempty"`
}

func (r *Runner) Status() ReloadStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Runner) StartJSON(data []byte) error { return r.ReloadReason(data, "configuration") }
func (r *Runner) Reload(data []byte) error    { return r.ReloadReason(data, "configuration") }

// ValidateJSON prepares all core features without starting listeners. A durable
// startup candidate must pass this before replacing the confirmed snapshot.
func (r *Runner) ValidateJSON(data []byte) error {
	cfg, err := loadCoreConfig(data)
	if err != nil {
		return err
	}
	r.mu.Lock()
	unchanged := r.inst != nil && proto.Equal(cfg, r.config)
	r.mu.Unlock()
	if unchanged {
		return nil
	}
	r.mu.Lock()
	accounting := r.meter != nil
	configured := false
	if accounting {
		r.meter.Lock()
		configured = r.meter.configured
		r.meter.Unlock()
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	select {
	case validationSlot <- struct{}{}:
		defer func() { <-validationSlot }()
	case <-ctx.Done():
		return fmt.Errorf("waiting for validation: %w", ctx.Err())
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate validation executable: %w", err)
	}
	mode := "none"
	if accounting {
		mode = "meter"
	}
	if configured {
		mode = "configured"
	}
	cmd := exec.CommandContext(ctx, executable, "--internal-validate-xray", mode)
	cmd.Env = []string{}
	if assetDir, ok := os.LookupEnv("XRAY_LOCATION_ASSET"); ok {
		cmd.Env = append(cmd.Env, "XRAY_LOCATION_ASSET="+assetDir)
	}
	cmd.Stdin = bytes.NewReader(data)
	reader, writer, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("create validation response pipe: %w", err)
	}
	defer func() { _ = reader.Close() }()
	cmd.ExtraFiles = []*os.File{writer}
	err = cmd.Run()
	_ = writer.Close()
	if err != nil {
		return fmt.Errorf("prepare configuration in isolated process: %w", err)
	}
	result, err := io.ReadAll(io.LimitReader(reader, 256))
	if err != nil || string(result) != "ultra-xray-validation-v1\n" {
		return errors.New("invalid validation subprocess response")
	}
	return nil
}

// RunValidationHelper handles the private subprocess protocol before normal CLI processing.
func RunValidationHelper() bool {
	if len(os.Args) != 3 || os.Args[1] != "--internal-validate-xray" {
		return false
	}
	mode := os.Args[2]
	if mode != "none" && mode != "meter" && mode != "configured" {
		os.Exit(1)
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20+1))
	if err != nil || len(data) > 16<<20 {
		os.Exit(1)
	}
	cfg, err := loadCoreConfig(data)
	if err != nil {
		os.Exit(1)
	}
	prepared, err := core.New(cfg)
	if err != nil {
		os.Exit(1)
	}
	if mode != "none" {
		meter := &routeMeter{configured: mode == "configured"}
		err = attachRouteMeter(prepared, meter)
	}
	err = errors.Join(err, (&Runner{}).closeCore(prepared))
	if err != nil {
		os.Exit(1)
	}
	response := os.NewFile(3, "validation-response")
	if response == nil {
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(response, "ultra-xray-validation-v1"); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
	return true
}

func loadCoreConfig(data []byte) (*core.Config, error) {
	var input any
	if err := json.Unmarshal(data, &input); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	cfg, err := core.LoadConfig("json", bytes.NewReader(canonical))
	if err != nil {
		return nil, fmt.Errorf("build configuration: %w", err)
	}
	if err := manageXHTTPListeners(cfg); err != nil {
		return nil, fmt.Errorf("prepare XHTTP lifecycle: %w", err)
	}
	if err := normalizeTypedMessages(cfg.ProtoReflect()); err != nil {
		return nil, fmt.Errorf("normalize configuration: %w", err)
	}
	return cfg, nil
}

// ReloadReason validates before closing listeners and restores the last valid config on failure.
func (r *Runner) ReloadReason(data []byte, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closeErr != nil {
		return fmt.Errorf("previous core close failed: %w", r.closeErr)
	}
	cfg, err := loadCoreConfig(data)
	if err != nil {
		return err
	}
	if r.inst != nil && proto.Equal(cfg, r.config) {
		r.status.Error = ""
		return nil
	}
	if isExitHealthSelectionReason(reason) && r.inst != nil {
		if applied, routeErr := r.reloadHealthRouting(cfg); applied || routeErr != nil {
			return routeErr
		}
	}
	next, err := core.New(cfg)
	if err != nil {
		return fmt.Errorf("prepare configuration: %w", err)
	}
	if r.meter == nil {
		r.meter = &routeMeter{}
	}
	if err = attachRouteMeter(next, r.meter); err != nil {
		return errors.Join(fmt.Errorf("prepare route counters: %w", err), r.closeCore(next))
	}
	old := r.config
	if r.inst != nil {
		if err = r.closeCore(r.inst); err != nil {
			return errors.Join(fmt.Errorf("close previous core: %w", err), r.closeCore(next))
		}
		r.inst = nil
	}
	r.status = ReloadStatus{
		Count: r.status.Count + 1, At: time.Now().UTC(), Reason: reason,
		RoutingCount: r.status.RoutingCount, RoutingAt: r.status.RoutingAt,
	}
	if err = next.Start(); err != nil {
		closeErr := r.closeCore(next)
		r.status.Error = "start failed"
		if closeErr != nil {
			return errors.Join(fmt.Errorf("start: %w", err), closeErr)
		}
		if old != nil {
			restored, restoreErr := core.New(old)
			if restoreErr == nil {
				restoreErr = attachRouteMeter(restored, r.meter)
				if restoreErr == nil {
					restoreErr = restored.Start()
				}
			}
			if restoreErr != nil {
				if restored != nil {
					restoreErr = errors.Join(restoreErr, r.closeCore(restored))
				}
				r.status.Error = "start and restore failed"
				return fmt.Errorf("start: %w; restore: %v", err, restoreErr)
			}
			r.inst = restored
		}
		return fmt.Errorf("start failed (previous configuration restored if available): %w", err)
	}
	r.inst = next
	r.config = cfg
	return nil
}

func isExitHealthSelectionReason(reason string) bool {
	switch reason {
	case "exit health selection", "gaming exit health selection":
		return true
	default:
		return false
	}
}

// Xray stores nested settings in TypedMessage.Value. Plain proto.Equal compares
// those bytes, whose map ordering varies even for identical JSON. Normalize the
// nested messages too; keeping LoadConfig above still detects changed asset files.
func normalizeTypedMessages(message protoreflect.Message) error {
	if typed, ok := message.Interface().(*serial.TypedMessage); ok {
		value, err := typed.GetInstance()
		if err != nil {
			return err
		}
		if err := normalizeTypedMessages(value.ProtoReflect()); err != nil {
			return err
		}
		typed.Value, err = (proto.MarshalOptions{Deterministic: true}).Marshal(value)
		return err
	}
	var err error
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsMap():
			if field.MapValue().Kind() == protoreflect.MessageKind {
				value.Map().Range(func(_ protoreflect.MapKey, entry protoreflect.Value) bool {
					err = normalizeTypedMessages(entry.Message())
					return err == nil
				})
			}
		case field.IsList():
			if field.Kind() == protoreflect.MessageKind {
				for i := 0; i < value.List().Len() && err == nil; i++ {
					err = normalizeTypedMessages(value.List().Get(i).Message())
				}
			}
		case field.Kind() == protoreflect.MessageKind:
			err = normalizeTypedMessages(value.Message())
		}
		return err == nil
	})
	return err
}

// Close stops xray.
func (r *Runner) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inst == nil {
		return r.closeErr
	}
	if err := r.closeCore(r.inst); err == nil {
		r.inst = nil
	}
	return r.closeErr
}

// Shutdown is Close with context (for symmetry; xray closes synchronously).
func (r *Runner) Shutdown(_ context.Context) error {
	return r.Close()
}

// Instance returns the running xray core.Instance, or nil if not started.
// The caller must not close the instance directly.
func (r *Runner) Instance() *core.Instance {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inst
}

// GetStatsManager returns the Xray stats.Manager feature of the running instance,
// or nil when the instance is stopped or stats are not enabled in the config.
func (r *Runner) GetStatsManager() stats.Manager {
	r.mu.Lock()
	inst := r.inst
	r.mu.Unlock()
	if inst == nil {
		return nil
	}
	f := inst.GetFeature(stats.ManagerType())
	if f == nil {
		return nil
	}
	sm, _ := f.(stats.Manager)
	return sm
}

// PeekCounter returns the current value of a named stats counter without resetting it.
func (r *Runner) PeekCounter(name string) int64 {
	sm := r.GetStatsManager()
	if sm == nil {
		return 0
	}
	c := sm.GetCounter(name)
	if c == nil {
		return 0
	}
	if v, ok := c.(interface{ Value() int64 }); ok {
		return v.Value()
	}
	if a, ok := c.(interface{ Add(int64) int64 }); ok {
		return a.Add(0)
	}
	return 0
}
