package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/quota"
)

type RouteTraffic struct {
	Tag       string `json:"tag"`
	Name      string `json:"name"`
	Group     string `json:"group,omitempty"`
	PoolScope string `json:"pool_scope,omitempty"`
	Uplink    int64  `json:"uplink_bytes"`
	Downlink  int64  `json:"downlink_bytes"`
}
type DayTraffic struct {
	Day      string `json:"day"`
	Uplink   int64  `json:"uplink_bytes"`
	Downlink int64  `json:"downlink_bytes"`
}
type RoutePoint struct {
	Bucket   string `json:"bucket"`
	Tag      string `json:"tag"`
	Uplink   int64  `json:"uplink_bytes"`
	Downlink int64  `json:"downlink_bytes"`
}
type MemberTraffic struct {
	DayRoutes  []RoutePoint   `json:"day_routes"`
	Hours      []RoutePoint   `json:"hours"`
	Today      string         `json:"today"`
	Limits     []MemberLimit  `json:"limits"`
	QuotaPools []PoolQuota    `json:"quota_pools"`
	Month      string         `json:"month"`
	Uplink     int64          `json:"uplink_bytes"`
	Downlink   int64          `json:"downlink_bytes"`
	Routes     []RouteTraffic `json:"routes"`
	Days       []DayTraffic   `json:"days"`
}

// MemberTraffic returns current-month usage of enrolled accesses only. ID zero is the overview.
func (r *MemberRepo) Traffic(ctx context.Context, id int64, now time.Time) (MemberTraffic, error) {
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	result := MemberTraffic{
		Today:     now.Format("2006-01-02"),
		DayRoutes: []RoutePoint{},
		Hours:     []RoutePoint{},
		Month:     start.Format("2006-01"),
		Routes:    []RouteTraffic{},
		Days:      []DayTraffic{},
	}
	filter := `u.enrollment_source IS NOT NULL AND ($1::bigint=0 OR u.telegram_id=$1)`
	e := r.db.Pool.QueryRow(ctx, `SELECT COALESCE(SUM(t.uplink_bytes),0)::bigint,COALESCE(SUM(t.downlink_bytes),0)::bigint FROM monthly_traffic t JOIN users u ON u.uuid=t.user_uuid WHERE `+filter+` AND t.year=$2 AND t.month=$3`, id, now.Year(), int(now.Month())).
		Scan(&result.Uplink, &result.Downlink)
	if e != nil {
		return result, e
	}
	rows, e := r.db.Pool.Query(
		ctx,
		`SELECT t.exit_tag,COALESCE(NULLIF(e.display_name,''),NULLIF(e.country_name,''),NULLIF(e.city,''),e.name,''),COALESCE(e.country_code,''),COALESCE(e.city,''),COALESCE(m.scope,''),SUM(t.uplink_bytes)::bigint,SUM(t.downlink_bytes)::bigint FROM daily_route_traffic t JOIN users u ON u.uuid=t.user_uuid LEFT JOIN exit_nodes e ON 'to-exit-'||e.id::text=t.exit_tag LEFT JOIN quota_exit_membership m ON 'to-exit-'||m.exit_id=t.exit_tag WHERE `+filter+` AND t.day>=$2 AND t.day<$3 GROUP BY t.exit_tag,e.display_name,e.country_name,e.country_code,e.city,e.name,m.scope ORDER BY SUM(t.uplink_bytes+t.downlink_bytes) DESC`,
		id,
		start,
		end,
	)
	if e != nil {
		return result, e
	}
	var up, down int64
	for rows.Next() {
		var item RouteTraffic
		var country, city string
		if e = rows.Scan(&item.Tag, &item.Name, &country, &city, &item.PoolScope, &item.Uplink, &item.Downlink); e != nil {
			rows.Close()
			return result, e
		}
		// Presentation only: history and quota ownership retain the original exit tag.
		country = strings.ToUpper(strings.TrimSpace(country))
		city = strings.ToLower(strings.Join(strings.Fields(city), " "))
		if country != "" && city != "" {
			item.Group = "location:" + country + ":" + city
		}
		if item.Name == "" {
			switch item.Tag {
			case "direct":
				item.Name = "Напрямую с bridge"
			case "block":
				item.Name = "Заблокировано"
			default:
				item.Name = "Другой или удалённый выход"
			}
		}
		up += item.Uplink
		down += item.Downlink
		result.Routes = append(result.Routes, item)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return result, e
	}
	if result.Uplink > up || result.Downlink > down {
		result.Routes = append(
			result.Routes,
			RouteTraffic{
				Tag:      "unknown",
				Name:     "Выход не определён · прежняя статистика",
				Uplink:   max(0, result.Uplink-up),
				Downlink: max(0, result.Downlink-down),
			},
		)
	}
	rows, e = r.db.Pool.Query(
		ctx,
		`WITH compaction AS (SELECT phase,cursor_id,high_id FROM traffic_compaction_state WHERE singleton), history AS (SELECT user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes FROM traffic_hourly UNION ALL SELECT t.user_uuid,date_trunc('hour',t.collected_at),t.exit_tag,t.uplink_bytes,t.downlink_bytes FROM traffic_stats t CROSS JOIN compaction c WHERE c.phase='backfill' AND t.id>c.cursor_id AND NOT t.compacted) SELECT (t.bucket_start AT TIME ZONE 'UTC')::date::text,SUM(t.uplink_bytes)::bigint,SUM(t.downlink_bytes)::bigint FROM history t JOIN users u ON u.uuid=t.user_uuid WHERE `+filter+` AND t.bucket_start+INTERVAL '1 hour'>$2 AND t.bucket_start<$3 GROUP BY 1 ORDER BY 1`,
		id,
		start,
		end,
	)
	if e != nil {
		return result, e
	}
	defer rows.Close()
	for rows.Next() {
		var day DayTraffic
		if e = rows.Scan(&day.Day, &day.Uplink, &day.Downlink); e != nil {
			return result, fmt.Errorf("traffic day: %w", e)
		}
		result.Days = append(result.Days, day)
	}
	if e = rows.Err(); e != nil {
		return result, e
	}
	rows.Close()
	result.DayRoutes, e = r.routePoints(ctx, id, start, end, false)
	if e != nil {
		return result, e
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	result.Hours, e = r.routePoints(ctx, id, today, today.AddDate(0, 0, 1), true)
	if e != nil {
		return result, e
	}
	result.Limits, e = r.Limits(ctx, id, now)
	if e != nil {
		return result, e
	}
	result.QuotaPools = []PoolQuota{}
	if id != 0 {
		var account string
		var row struct{ AccountID string }
		e = cloudLookupError(r.db.orm.WithContext(ctx).Table("users").Select("account_id").Where("telegram_id = ?", id).Take(&row).Error)
		account = row.AccountID
		if e != nil {
			return result, e
		}
		q, err := NewRuntimeQuotaRepo(r.db, r.state).SubscriptionQuota(ctx, account, now)
		if err != nil {
			return result, err
		}
		if q.Scope != "" {
			result.QuotaPools = append(result.QuotaPools, q)
		}
	}
	return result, nil
}

type MemberLimit struct {
	Period        string    `json:"period"`
	PersonalLimit int64     `json:"personal_limit_bytes"`
	Name          string    `json:"name"`
	ExitID        string    `json:"exit_id"`
	Used          int64     `json:"used_bytes"`
	Limit         int64     `json:"limit_bytes"`
	Remaining     int64     `json:"remaining_bytes"`
	ResetsAt      time.Time `json:"resets_at"`
	Monthly       int64     `json:"monthly_bytes"`
	Fallback      bool      `json:"is_fallback"`
	State         string    `json:"state"`
	Reason        string    `json:"reason"`
	Pending       bool      `json:"pending"`
}

func (r *MemberRepo) Limits(ctx context.Context, id int64, now time.Time) ([]MemberLimit, error) {
	out := []MemberLimit{}
	if id == 0 {
		return out, nil
	}
	var rows []struct {
		ExitID   string
		Name     string
		Monthly  int64
		Fallback bool
		Used     *int64
		Limit    *int64
		Day      *time.Time
		Blocked  *bool
		Applied  *bool
		Reason   string
	}
	e := r.db.orm.WithContext(ctx).
		Table("exit_traffic_budgets AS b").
		Select("b.exit_id, COALESCE(NULLIF(n.display_name, ''), NULLIF(n.city, ''), n.name) AS name, b.monthly_bytes AS monthly, b.is_fallback AS fallback, q.used_bytes AS used, q.limit_bytes AS limit, q.day, q.blocked, q.applied, COALESCE(q.reason, '') AS reason").
		Joins("JOIN exit_nodes n ON n.id = b.exit_id").
		Joins("JOIN users u ON u.telegram_id = ?", id).
		Joins("LEFT JOIN user_exit_quotas q ON q.user_uuid = u.uuid AND q.exit_id = b.exit_id").
		Where("n.enabled AND b.source <> ?", "vultr").
		Order("n.priority, n.id").
		Find(&rows).
		Error
	if e != nil {
		return nil, e
	}
	for _, row := range rows {
		l := MemberLimit{ExitID: row.ExitID, Name: row.Name, Monthly: row.Monthly, Fallback: row.Fallback, Reason: row.Reason}
		used, limit, day, blocked, applied := row.Used, row.Limit, row.Day, row.Blocked, row.Applied
		l.Period = "month"
		if !l.Fallback {
			l.PersonalLimit = quota.PersonalLimit(l.Monthly)
		}
		l.ResetsAt = time.Date(now.UTC().Year(), now.UTC().Month()+1, 1, 0, 0, 0, 0, time.UTC)
		l.State = "unknown"
		if day != nil && day.Format("2006-01-02") == now.UTC().Format("2006-01-02") && used != nil && limit != nil && blocked != nil {
			l.Used = *used
			l.Limit = *limit
			l.Remaining = max(0, *limit-*used)
			l.State = "available"
			if *blocked {
				l.State = "exhausted"
			}
			if l.Reason == "provider_unavailable" {
				l.State = "unknown"
			}
			l.Pending = applied == nil || !*applied
		}
		out = append(out, l)
	}
	return out, nil
}

func (r *MemberRepo) Budgets(ctx context.Context) ([]ExitBudget, error) {
	return NewQuotaRepo(r.db).Budgets(ctx)
}

func (r *MemberRepo) routePoints(ctx context.Context, id int64, start, end time.Time, hourly bool) ([]RoutePoint, error) {
	table, stamp, bucket := "daily_route_traffic", "t.day", "t.day::text"
	query := `SELECT ` + bucket + `,t.exit_tag,SUM(t.uplink_bytes)::bigint,SUM(t.downlink_bytes)::bigint FROM ` + table + ` t JOIN users u ON u.uuid=t.user_uuid WHERE u.enrollment_source IS NOT NULL AND ($1::bigint=0 OR u.telegram_id=$1) AND ` + stamp + ` >=$2 AND ` + stamp + ` <$3 AND t.exit_tag<>'' GROUP BY 1,2 ORDER BY 1,2`
	if hourly {
		query = `WITH compaction AS (SELECT phase,cursor_id,high_id FROM traffic_compaction_state WHERE singleton), history AS (SELECT user_uuid,bucket_start,exit_tag,uplink_bytes,downlink_bytes FROM traffic_hourly UNION ALL SELECT t.user_uuid,date_trunc('hour',t.collected_at),t.exit_tag,t.uplink_bytes,t.downlink_bytes FROM traffic_stats t CROSS JOIN compaction c WHERE c.phase='backfill' AND t.id>c.cursor_id AND NOT t.compacted) SELECT to_char(t.bucket_start AT TIME ZONE 'UTC','YYYY-MM-DD HH24:00'),t.exit_tag,SUM(t.uplink_bytes)::bigint,SUM(t.downlink_bytes)::bigint FROM history t JOIN users u ON u.uuid=t.user_uuid WHERE u.enrollment_source IS NOT NULL AND ($1::bigint=0 OR u.telegram_id=$1) AND t.bucket_start+INTERVAL '1 hour'>$2 AND t.bucket_start <$3 AND t.exit_tag<>'' GROUP BY 1,2 ORDER BY 1,2`
	}
	rows, e := r.db.Pool.Query(ctx, query, id, start, end)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []RoutePoint{}
	for rows.Next() {
		var p RoutePoint
		if e = rows.Scan(&p.Bucket, &p.Tag, &p.Uplink, &p.Downlink); e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
