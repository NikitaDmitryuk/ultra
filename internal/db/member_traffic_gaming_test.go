package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMemberTrafficAggregatesRemoteExitTags(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	members := NewMemberRepo(d)
	token, err := members.Invite(ctx, 731, 1)
	if err != nil {
		t.Fatal(err)
	}
	member, err := members.Enroll(ctx, 731, "traffic", "invite", token, 0)
	if err != nil {
		t.Fatal(err)
	}

	exitID := uuid.NewString()
	now := time.Now().UTC()
	if err := NewTrafficRepo(d).RecordSamples(ctx, []TrafficSample{
		{UserUUID: member.UUID, CollectedAt: now, UplinkBytes: 11, ExitTag: "to-exit-" + exitID},
		{UserUUID: member.UUID, CollectedAt: now, DownlinkBytes: 17, ExitTag: "gaming-to-exit-" + exitID},
		{UserUUID: member.UUID, CollectedAt: now, UplinkBytes: 3, ExitTag: "to-exit-retired-node"},
		{UserUUID: member.UUID, CollectedAt: now, DownlinkBytes: 5, ExitTag: "direct"},
	}); err != nil {
		t.Fatal(err)
	}

	result, err := members.Traffic(ctx, 731, now)
	if err != nil {
		t.Fatal(err)
	}
	byTag := make(map[string]RouteTraffic, len(result.Routes))
	for _, route := range result.Routes {
		byTag[route.Tag] = route
	}
	remote, remoteOK := byTag["remote"]
	if !remoteOK || len(result.Routes) != 2 {
		t.Fatalf("expected one remote and one direct route, got: %+v", result.Routes)
	}
	if remote.Name != "Удалённые серверы" || remote.PoolScope != "" || remote.Uplink != 14 || remote.Downlink != 17 {
		t.Fatalf("ordinary and gaming traffic were not combined as remote: %+v", remote)
	}
	if len(result.DayRoutes) != 2 || result.DayRoutes[0].Tag != "direct" || result.DayRoutes[1].Tag != "remote" {
		t.Fatalf("daily route chart did not aggregate exit tags: %+v", result.DayRoutes)
	}
	if len(result.Hours) != 2 {
		t.Fatalf("hourly route chart did not aggregate exit tags: %+v", result.Hours)
	}
	if direct := byTag["direct"]; direct.Name != "Напрямую с bridge" || direct.PoolScope != "" || direct.Downlink != 5 {
		t.Fatalf("ordinary non-exit route label changed: %+v", direct)
	}
}
