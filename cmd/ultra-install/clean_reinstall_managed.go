package main

import (
	"context"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/google/uuid"
)

type cleanManagedOperationReader interface {
	List(context.Context) ([]cloud.Operation, error)
}

type cleanManagedProviderReader interface {
	Instances(context.Context) ([]cloud.Instance, error)
}

// collectCleanManagedSources reads only the existing list APIs. Provider tags
// are hints, not ownership proof; unclassified resources prevent completeness.
// Routes and identity pins require a separate authoritative observation.
func collectCleanManagedSources(
	ctx context.Context,
	db cleanManagedOperationReader,
	provider cleanManagedProviderReader,
) cleanManagedSnapshot {
	s := cleanManagedSnapshot{}
	if db != nil {
		ops, err := db.List(ctx)
		if err == nil {
			s.Operations = ops
			s.OperationsComplete = true
		}
	}
	if provider != nil {
		items, err := provider.Instances(ctx)
		if err == nil {
			known := make(map[string]bool)
			for _, op := range s.Operations {
				if op.InstanceID != "" {
					known[op.InstanceID] = true
				}
			}
			for _, item := range items {
				candidate := known[item.ID]
				for _, tag := range item.Tags {
					candidate = candidate || tag == "ultra" || strings.HasPrefix(tag, "ultra-operation-")
				}
				if candidate {
					s.Instances = append(s.Instances, cleanManagedInstance{ID: item.ID, Address: item.IP})
				}
			}
		}
	}
	return s
}

// cleanManagedSnapshot is an inventory, not authorization to resume workers.
// Completeness flags refer to successful, current, exhaustive observations, not receipts.
type cleanManagedSnapshot struct {
	// Routes and Instances must include managed objects only, including orphans.
	Routes                                                []cleanManagedRoute
	Operations                                            []cloud.Operation
	Instances                                             []cleanManagedInstance
	Evidence                                              []cleanManagedEvidence
	RoutesComplete, OperationsComplete, InstancesComplete bool
}
type cleanManagedRoute struct {
	ID, Address, TunnelID, TLSPin string
	Port                          int
}
type cleanManagedInstance struct{ ID, Address string }
type cleanManagedEvidence struct{ OperationID, Reference string }
type cleanManagedBinding struct {
	Route     *cleanManagedRoute
	Operation cloud.Operation
	Instance  *cleanManagedInstance
	Evidence  []cleanManagedEvidence
	Outcome   string
	Blockers  []string
}
type cleanManagedInventory struct {
	Bindings         []cleanManagedBinding
	UnlinkedEvidence []cleanManagedEvidence
	Blockers         []string
}

func cleanManagedUUID(s string) bool { _, err := uuid.Parse(s); return err == nil }
func cleanManagedPin(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

// inspectCleanManagedBindings only combines supplied observations. It deliberately
// never promotes a DB status or a provider listing to a reconciled outcome: other
// delayed effects (including DNS, firewall and deployment) still need T023.
func inspectCleanManagedBindings(s cleanManagedSnapshot) cleanManagedInventory {
	out := cleanManagedInventory{}
	if !s.RoutesComplete {
		out.Blockers = append(out.Blockers, "routes observation incomplete")
	}
	if !s.OperationsComplete {
		out.Blockers = append(out.Blockers, "operations observation incomplete")
	}
	if !s.InstancesComplete {
		out.Blockers = append(out.Blockers, "provider observation incomplete")
	}
	routes := map[string][]cleanManagedRoute{}
	for _, r := range s.Routes {
		id, err := uuid.Parse(r.ID)
		if err != nil {
			out.Blockers = append(out.Blockers, "invalid route identity")
			continue
		}
		routes[id.String()] = append(routes[id.String()], r)
	}
	instances := map[string][]cleanManagedInstance{}
	for _, i := range s.Instances {
		if i.ID == "" {
			out.Blockers = append(out.Blockers, "invalid provider identity")
			continue
		}
		instances[i.ID] = append(instances[i.ID], i)
	}
	opIDs, exitIDs, instanceIDs := map[string]int{}, map[string]int{}, map[string]int{}
	for _, op := range s.Operations {
		if id, err := uuid.Parse(op.ID); err == nil {
			opIDs[id.String()]++
		}
		if id, err := uuid.Parse(op.ExitID); err == nil {
			exitIDs[id.String()]++
		}
		if op.InstanceID != "" {
			instanceIDs[op.InstanceID]++
		}
	}
	for id := range routes {
		if exitIDs[id] != 1 {
			out.Blockers = append(out.Blockers, "managed route linkage missing or ambiguous")
		}
	}
	for id := range instances {
		if instanceIDs[id] != 1 {
			out.Blockers = append(out.Blockers, "provider instance linkage missing or ambiguous")
		}
	}
	evidence := map[string][]cleanManagedEvidence{}
	for _, e := range s.Evidence {
		id, err := uuid.Parse(e.OperationID)
		if err != nil || opIDs[id.String()] != 1 || strings.TrimSpace(e.Reference) == "" {
			out.Blockers = append(out.Blockers, "local evidence linkage unknown")
			out.UnlinkedEvidence = append(out.UnlinkedEvidence, e)
			continue
		}
		evidence[id.String()] = append(evidence[id.String()], e)
	}
	for _, op := range s.Operations {
		b := cleanManagedBinding{Operation: op, Outcome: "unresolved"}
		add := func(reason string) { b.Blockers = append(b.Blockers, reason) }
		id, err := uuid.Parse(op.ID)
		if err != nil || opIDs[id.String()] != 1 {
			add("invalid or duplicate operation identity")
		} else {
			b.Evidence = append(b.Evidence, evidence[id.String()]...)
		}
		exit, err := uuid.Parse(op.ExitID)
		if err != nil {
			add("operation route linkage unknown")
		} else if exitIDs[exit.String()] != 1 || len(routes[exit.String()]) != 1 {
			add("operation route linkage missing or ambiguous")
		} else {
			r := routes[exit.String()][0]
			b.Route = &r
			if _, err := netip.ParseAddr(r.Address); err != nil || r.Port < 1 || r.Port > 65535 || !cleanManagedUUID(r.TunnelID) || !cleanManagedPin(r.TLSPin) {
				add("route identity or TLS pin invalid")
			}
		}
		if op.InstanceID == "" || instanceIDs[op.InstanceID] != 1 || len(instances[op.InstanceID]) != 1 {
			add("provider linkage missing or ambiguous")
		} else {
			i := instances[op.InstanceID][0]
			b.Instance = &i
			if b.Route != nil && !strings.EqualFold(i.Address, b.Route.Address) {
				add("provider and route address mismatch")
			}
		}
		if op.State != "ready" || op.Phase != "ready" {
			add("operation not terminal ready")
		}
		add("external effects not reconciled")
		out.Bindings = append(out.Bindings, b)
	}
	return out
}
