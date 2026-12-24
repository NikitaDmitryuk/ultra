package db

import (
	"context"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/exits"
	"github.com/google/uuid"
)

func TestMemberTrafficSeparatesExitHistoryAndQuotas(t *testing.T) {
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

	live, inactive, deleted, operation := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid,enabled)
		VALUES($1,'Same City','198.51.100.1',443,$3,true),
			($2,'Same City','198.51.100.2',443,$4,false)`, live, inactive, uuid.NewString(), uuid.NewString())
	exec(`INSERT INTO exit_traffic_budgets(exit_id,monthly_bytes,source) VALUES($1,10000,'manual'),($2,40000,'vultr')`, live, inactive)
	exec(
		`INSERT INTO quota_exit_membership(exit_id,scope) VALUES($1,'vultr'),($2,'manual'),('unidentified','manual')`,
		deleted,
		exits.GamingOutboundTag(live),
	)
	exec(`INSERT INTO cloud_offers(id,actor,expires_at,body) VALUES($1,1,now(),'{}')`, operation)
	exec(`INSERT INTO cloud_operations(id,state,body,occupies_slot) VALUES($1,'deleted',
		jsonb_build_object('exit_id',$2::text,'offer',jsonb_build_object('region',jsonb_build_object('city','Same City'))),false)`,
		operation, deleted)

	now := time.Now().UTC()
	if err := recordTrafficFixtures(ctx, d, []trafficFixtureSample{
		{UserUUID: member.UUID, CollectedAt: now, UplinkBytes: 11, ExitTag: exits.OutboundTag(live)},
		{UserUUID: member.UUID, CollectedAt: now, DownlinkBytes: 17, ExitTag: exits.GamingOutboundTag(live)},
		{UserUUID: member.UUID, CollectedAt: now, UplinkBytes: 7, ExitTag: exits.OutboundTag(inactive)},
		{UserUUID: member.UUID, CollectedAt: now, UplinkBytes: 3, ExitTag: exits.OutboundTag(deleted)},
		{UserUUID: member.UUID, CollectedAt: now, DownlinkBytes: 4, ExitTag: "to-exit-unidentified"},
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
	if len(byTag) != 5 || result.Uplink != 21 || result.Downlink != 26 {
		t.Fatalf("unexpected traffic summary: %+v", result)
	}
	if r := byTag[exits.OutboundTag(live)]; r.Kind != "exit" || r.Monthly != 10000 || r.Uplink != 11 || r.Downlink != 17 ||
		r.Enabled == nil ||
		!*r.Enabled {
		t.Fatalf("active exit: %+v", r)
	}
	if r := byTag[exits.OutboundTag(inactive)]; r.Kind != "exit" || r.Monthly != 0 || r.Uplink != 7 || r.Enabled == nil || *r.Enabled {
		t.Fatalf("disabled exit: %+v", r)
	}
	if r := byTag[exits.OutboundTag(deleted)]; r.Kind != "deleted" || r.Name != "Same City" || r.Monthly != 0 || r.Uplink != 3 {
		t.Fatalf("deleted exit: %+v", r)
	}
	if r := byTag["unknown"]; r.Downlink != 4 {
		t.Fatalf("unknown historical route: %+v", r)
	}
	for _, points := range [][]RoutePoint{result.DayRoutes, result.Hours} {
		var up, down int64
		if len(points) != 5 {
			t.Fatalf("expected five separate series, got %+v", points)
		}
		for _, p := range points {
			r := byTag[p.Tag]
			if p.Uplink != r.Uplink || p.Downlink != r.Downlink {
				t.Fatalf("point %+v differs from summary %+v", p, r)
			}
			up += p.Uplink
			down += p.Downlink
		}
		if up != result.Uplink || down != result.Downlink {
			t.Fatalf("chart bytes = %d/%d, expected %d/%d", up, down, result.Uplink, result.Downlink)
		}
	}
}
