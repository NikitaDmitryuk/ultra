package db

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func (r *MemberRepo) trafficRoutes(ctx context.Context) (map[string]RouteTraffic, error) {
	// Only the confirmed terminal state classifies historical traffic as deleted.
	// Keep the same ID even when a new exit is later created in the same region.
	rows, err := r.db.Pool.Query(ctx, `
WITH deleted AS (
	SELECT DISTINCT ON (body->>'exit_id') body->>'exit_id' AS exit_id,
		COALESCE(NULLIF(body#>>'{offer,region,city}', ''), 'Vultr') AS name
	FROM cloud_operations
	WHERE state='deleted' AND COALESCE(body->>'exit_id', '')<>''
	ORDER BY body->>'exit_id', created_at DESC, id DESC
)
SELECT n.id::text, n.name, n.display_name, n.city, n.country_name, n.enabled,
	CASE WHEN b.source <> 'vultr' THEN COALESCE(b.monthly_bytes, 0) ELSE 0 END,
	COALESCE(m.scope, ''), 'exit'
FROM exit_nodes n
LEFT JOIN exit_traffic_budgets b ON b.exit_id=n.id
LEFT JOIN quota_exit_membership m ON m.exit_id=n.id::text
WHERE NOT EXISTS (SELECT 1 FROM deleted d WHERE d.exit_id=n.id::text)
UNION ALL
SELECT exit_id, name, '', '', '', false, 0, 'vultr', 'deleted'
FROM deleted`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	routes := map[string]RouteTraffic{
		"direct":  {Tag: "direct", Name: "Напрямую с bridge"},
		"block":   {Tag: "block", Name: "Заблокировано"},
		"unknown": {Tag: "unknown", Name: "Выход не определён · прежняя статистика"},
	}
	for rows.Next() {
		var n exits.Node
		var route RouteTraffic
		var scope string
		if err := rows.Scan(&n.ID, &n.Name, &n.DisplayName, &n.City, &n.CountryName, &n.Enabled, &route.Monthly, &scope, &route.Kind); err != nil {
			return nil, err
		}
		route.Tag, route.Name = exits.OutboundTag(n.ID), n.LocationLabel()
		if route.Kind == "exit" {
			route.Enabled = &n.Enabled
		}
		if scope == "vultr" {
			route.PoolScope = scope
		}
		routes[route.Tag] = route
	}
	return routes, rows.Err()
}

func canonicalTrafficTag(tag string, routes map[string]RouteTraffic) string {
	tag = strings.TrimPrefix(tag, "gaming-")
	if _, ok := routes[tag]; ok {
		return tag
	}
	return "unknown"
}

type routeBucket struct{ bucket, tag string }

func sortedRoutePoints(points map[routeBucket]RoutePoint) []RoutePoint {
	keys := slices.SortedFunc(maps.Keys(points), func(a, b routeBucket) int {
		if order := strings.Compare(a.bucket, b.bucket); order != 0 {
			return order
		}
		return strings.Compare(a.tag, b.tag)
	})
	out := make([]RoutePoint, 0, len(keys))
	for _, key := range keys {
		out = append(out, points[key])
	}
	return out
}

func summarizeTrafficRoutes(routes map[string]RouteTraffic, traffic MemberTraffic) []RouteTraffic {
	totals := make(map[string]RouteTraffic)
	var up, down int64
	for _, p := range traffic.DayRoutes {
		t, ok := totals[p.Tag]
		if !ok {
			t = routes[p.Tag]
		}
		t.Uplink += p.Uplink
		t.Downlink += p.Downlink
		totals[p.Tag] = t
		up += p.Uplink
		down += p.Downlink
	}
	if traffic.Uplink > up || traffic.Downlink > down {
		unknown, ok := totals["unknown"]
		if !ok {
			unknown = routes["unknown"]
		}
		unknown.Uplink += max(0, traffic.Uplink-up)
		unknown.Downlink += max(0, traffic.Downlink-down)
		totals["unknown"] = unknown
	}
	for _, p := range traffic.Hours {
		if _, ok := totals[p.Tag]; !ok {
			totals[p.Tag] = routes[p.Tag]
		}
	}
	for tag, route := range routes {
		if _, ok := totals[tag]; !ok && route.Kind == "exit" {
			totals[tag] = route
		}
	}
	out := make([]RouteTraffic, 0, len(totals))
	for _, tag := range slices.Sorted(maps.Keys(totals)) {
		out = append(out, totals[tag])
	}
	return out
}
