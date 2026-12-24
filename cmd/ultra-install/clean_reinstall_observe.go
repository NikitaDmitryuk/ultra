package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode"
)

// These records describe supplied findings only. They neither collect live state
// nor establish completeness, freshness, exclusivity or permission to mutate.
type cleanObservedWriter struct {
	Host, Source, State string
}

type cleanObservedObject struct {
	Host, Object, Kind string
}

type cleanObservationInput struct {
	Current, Previous []cleanReinstallHost
	Writers           []cleanObservedWriter
	Objects           []cleanObservedObject
	InventoryHints    []cleanInventoryHint
}

type cleanObservation struct {
	Hosts          []cleanReinstallHost
	Writers        []cleanObservedWriter
	Objects        []cleanObservedObject
	InventoryHints []cleanInventoryHint
	Blockers       []string
}

// Inventory aliases and SSH endpoints are historical hints, not host identity,
// role ownership, current membership or proof that a writer is absent.
type cleanInventoryHint struct{ Group, Alias, Address string }

// loadCleanFrozenInventory reads the existing bootstrap inventory format. The
// caller must explicitly select the attempt; this is not a search for history.
func loadCleanFrozenInventory(directory string) ([]cleanInventoryHint, error) {
	fail := func() ([]cleanInventoryHint, error) {
		return nil, errors.New("clean_reinstall_inventory_untrusted_or_incomplete")
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return fail()
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	defer func() { _ = syscall.Close(fd) }()
	parts := strings.Split(strings.TrimPrefix(directory, "/"), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fail()
		}
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || st.Mode&0022 != 0 {
			return fail()
		}
		next, e := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return fail()
		}
		_ = syscall.Close(fd)
		fd = next
	}
	var dir syscall.Stat_t
	if syscall.Fstat(fd, &dir) != nil || dir.Uid != uint32(os.Geteuid()) || (dir.Mode&07777 != 0700 && dir.Mode&07777 != 0500) {
		return fail()
	}
	fileFD, err := syscall.Openat(fd, "inventory.frozen.json", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	f := os.NewFile(uintptr(fileFD), "inventory.frozen.json")
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	var before, after syscall.Stat_t
	if syscall.Fstat(fileFD, &before) != nil || before.Uid != uint32(os.Geteuid()) || before.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		(before.Mode&07777 != 0600 && before.Mode&07777 != 0400) ||
		before.Nlink != 1 ||
		before.Size < 1 ||
		before.Size > 8<<20 {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil || int64(len(raw)) != before.Size || syscall.Fstat(fileFD, &after) != nil || !stableRuntimeSecretStat(before, after) {
		return fail()
	}
	err = f.Close()
	closed = true
	if err != nil {
		return fail()
	}
	// Reject duplicate JSON members, including in ignored private fields.
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err = cleanInventoryJSONValue(dec); err != nil {
		return fail()
	}
	if _, err = dec.Token(); err != io.EOF {
		return fail()
	}
	var value struct {
		All struct {
			Children map[string]struct {
				Hosts map[string]struct {
					Address string `json:"ansible_host"`
				} `json:"hosts"`
			} `json:"children"`
		} `json:"all"`
	}
	if json.Unmarshal(raw, &value) != nil {
		return fail()
	}
	bridge, ok := value.All.Children["bridge"]
	if !ok || len(bridge.Hosts) != 1 {
		return fail()
	}
	if _, ok = bridge.Hosts["bridge"]; !ok {
		return fail()
	}
	var hints []cleanInventoryHint
	for _, group := range []string{"bridge", "exits", "databases"} {
		g, ok := value.All.Children[group]
		if !ok || g.Hosts == nil {
			return fail()
		}
		for alias, host := range g.Hosts {
			address, valid := cleanInventoryEndpoint(host.Address)
			if !cleanScopeText(alias) || !valid {
				return fail()
			}
			hints = append(hints, cleanInventoryHint{group, alias, address})
		}
	}
	sort.Slice(hints, func(i, j int) bool {
		if hints[i].Group != hints[j].Group {
			return hints[i].Group < hints[j].Group
		}
		return hints[i].Alias < hints[j].Alias
	})
	return hints, nil
}

// DNS names are retained as untrusted strings, never resolved or identified.
// Numeric final labels are rejected to avoid alternate IP literal forms.
func cleanInventoryEndpoint(value string) (string, bool) {
	if address, ok := cleanScopeAddress(value); ok {
		return address, true
	}
	if !cleanScopeText(value) || len(value) > 253 {
		return "", false
	}
	name := strings.TrimSuffix(value, ".")
	if name == "" || len(name) > 253 {
		return "", false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	last := labels[len(labels)-1]
	if len(labels) == 1 && last[0] >= '0' && last[0] <= '9' {
		return "", false
	}
	hasLetter := false
	for _, c := range last {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			hasLetter = true
		}
	}
	if !hasLetter {
		return "", false
	}
	return value, true
}

func cleanInventoryJSONValue(dec *json.Decoder) error {
	return cleanInventoryJSONValueDepth(dec, 0)
}

func cleanInventoryJSONValueDepth(dec *json.Decoder, depth int) error {
	if depth > 128 {
		return errors.New("inventory nesting too deep")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			key, e := dec.Token()
			if e != nil {
				return e
			}
			s, valid := key.(string)
			if !valid {
				return errors.New("duplicate key")
			}
			folded := strings.Map(func(r rune) rune {
				min := r
				for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
					if next < min {
						min = next
					}
				}
				return min
			}, s)
			if seen[folded] {
				return errors.New("duplicate key")
			}
			seen[folded] = true
			if e = cleanInventoryJSONValueDepth(dec, depth+1); e != nil {
				return e
			}
		}
	case '[':
		for dec.More() {
			if err = cleanInventoryJSONValueDepth(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	_, err = dec.Token()
	return err
}

// observeCleanReinstall combines independently supplied inventories without
// inferring absence from a missing entry. Previous-only hosts remain writers,
// never cleanup targets. Every result remains blocked pending live discovery.
func observeCleanReinstall(in cleanObservationInput) cleanObservation {
	out := cleanObservation{Blockers: []string{"live inventory completeness and freshness not established"}}
	out.InventoryHints = append([]cleanInventoryHint(nil), in.InventoryHints...)
	if len(in.InventoryHints) > 0 {
		out.Blockers = append(out.Blockers, "inventory aliases and historical endpoints require identity reconciliation")
	}
	hosts := map[string]cleanReinstallHost{}
	add := func(h cleanReinstallHost, previous bool) {
		if !cleanScopeText(h.Identity) {
			out.Blockers = append(out.Blockers, "unknown host identity")
			return
		}
		if old, ok := hosts[h.Identity]; ok {
			if !previous || (h.Role != old.Role && h.Role != "former") {
				out.Blockers = append(out.Blockers, "ambiguous host inventory")
			}
			if previous {
				for _, address := range h.Addresses {
					found := false
					for _, current := range old.Addresses {
						if current == address {
							found = true
							break
						}
					}
					if !found {
						old.Addresses = append(old.Addresses, address)
						out.Blockers = append(out.Blockers, "historical host address requires inspection")
					}
				}
				hosts[h.Identity] = old
			}
			return
		}
		if previous {
			h.Role = "former"
		}
		h.Addresses = append([]string(nil), h.Addresses...)
		hosts[h.Identity] = h
	}
	for _, h := range in.Current {
		add(h, false)
	}
	seenPrevious := map[string]bool{}
	for _, h := range in.Previous {
		if seenPrevious[h.Identity] {
			out.Blockers = append(out.Blockers, "ambiguous previous inventory")
		}
		seenPrevious[h.Identity] = true
		add(h, true)
	}
	for _, h := range hosts {
		out.Hosts = append(out.Hosts, h)
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Identity < out.Hosts[j].Identity })
	writerKeys := map[[2]string]int{}
	for _, w := range in.Writers {
		if _, ok := hosts[w.Host]; !ok || !cleanScopeText(w.Source) || (w.State != "active" && w.State != "inactive") {
			w.State = "unknown"
			out.Blockers = append(out.Blockers, "unknown writer finding")
		}
		key := [2]string{w.Host, w.Source}
		if i, exists := writerKeys[key]; exists {
			out.Writers[i].State = "unknown"
			w.State = "unknown"
			out.Blockers = append(out.Blockers, "duplicate or conflicting writer finding")
		} else {
			writerKeys[key] = len(out.Writers)
		}
		out.Writers = append(out.Writers, w)
	}
	objectKeys := map[[2]string]int{}
	for _, o := range in.Objects {
		if _, ok := hosts[o.Host]; !ok || !cleanScopeText(o.Object) || !cleanObservationKind(o.Kind) {
			o.Kind = "unknown"
			out.Blockers = append(out.Blockers, "unknown object finding")
		}
		key := [2]string{o.Host, o.Object}
		if i, exists := objectKeys[key]; exists {
			out.Objects[i].Kind = "unknown"
			o.Kind = "unknown"
			out.Blockers = append(out.Blockers, "duplicate or conflicting object finding")
		} else {
			objectKeys[key] = len(out.Objects)
		}
		out.Objects = append(out.Objects, o)
	}
	return out
}

func cleanObservationKind(kind string) bool {
	switch kind {
	case "old", "isolated", "candidate-staged", "candidate-active", "absent":
		return true
	default:
		return false
	}
}
