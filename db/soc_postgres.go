package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

func (p *PostgresStore) AddSIEMEvents(ctx context.Context, events []siem.Event) ([]siem.Event, error) {
	now := time.Now().UTC()
	out := make([]siem.Event, 0, len(events))
	for _, ev := range events {
		ev.ID = ensureID(ev.ID)
		if ev.Timestamp.IsZero() {
			ev.Timestamp = now
		}
		if ev.CreatedAt.IsZero() {
			ev.CreatedAt = now
		}
		tags := ev.Tags
		if tags == nil {
			tags = []string{}
		}
		_, err := p.pool.Exec(ctx,
			`INSERT INTO siem_events (id, timestamp, source, host, category, action, outcome, severity, src_ip, src_port, dst_ip, dst_port, protocol, username, message, raw, tags, mitre_id, capture_id, packet_index, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
			 ON CONFLICT (id) DO NOTHING`,
			ev.ID, ev.Timestamp, ev.Source, ev.Host, ev.Category, ev.Action, ev.Outcome, ev.Severity,
			ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.Protocol, ev.Username, ev.Message, ev.Raw,
			mustJSON(tags), ev.MitreID, ev.CaptureID, ev.PacketIndex, ev.CreatedAt,
		)
		if err != nil {
			return out, err
		}
		out = append(out, ev)
	}
	return out, nil
}

func (p *PostgresStore) ListSIEMEvents(ctx context.Context, limit int) ([]siem.Event, error) {
	return p.QuerySIEMEvents(ctx, "", "", "", "", limit)
}

func (p *PostgresStore) QuerySIEMEvents(ctx context.Context, q, category, severity, source string, limit int) ([]siem.Event, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	pattern := ""
	if t := strings.TrimSpace(q); t != "" {
		pattern = "%" + t + "%"
	}
	rows, err := p.pool.Query(ctx,
		`SELECT id, timestamp, source, host, category, action, outcome, severity, src_ip, src_port, dst_ip, dst_port, protocol, username, message, raw, tags, mitre_id, capture_id, packet_index, created_at
		 FROM siem_events
		 WHERE ($1 = '' OR LOWER(category) = LOWER($1))
		   AND ($2 = '' OR LOWER(severity) = LOWER($2))
		   AND ($3 = '' OR LOWER(source) = LOWER($3))
		   AND ($4 = '' OR message ILIKE $4 OR src_ip ILIKE $4 OR dst_ip ILIKE $4 OR host ILIKE $4 OR username ILIKE $4 OR protocol ILIKE $4 OR action ILIKE $4)
		 ORDER BY timestamp DESC LIMIT $5`,
		strings.TrimSpace(category), strings.TrimSpace(severity), strings.TrimSpace(source), pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []siem.Event
	for rows.Next() {
		var ev siem.Event
		var tagsRaw []byte
		if err := rows.Scan(&ev.ID, &ev.Timestamp, &ev.Source, &ev.Host, &ev.Category, &ev.Action, &ev.Outcome, &ev.Severity,
			&ev.SrcIP, &ev.SrcPort, &ev.DstIP, &ev.DstPort, &ev.Protocol, &ev.Username, &ev.Message, &ev.Raw,
			&tagsRaw, &ev.MitreID, &ev.CaptureID, &ev.PacketIndex, &ev.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(tagsRaw, &ev.Tags)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (p *PostgresStore) PruneSIEMEvents(ctx context.Context, olderThanUnix int64) (int64, error) {
	cutoff := time.Unix(olderThanUnix, 0).UTC()
	tag, err := p.pool.Exec(ctx, `DELETE FROM siem_events WHERE timestamp < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) PrunePacketCaptures(ctx context.Context, maxKeep int) (int64, error) {
	if maxKeep <= 0 {
		return 0, nil
	}
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM packet_captures WHERE id NOT IN (SELECT id FROM packet_captures ORDER BY created_at DESC LIMIT $1)`, maxKeep)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) UpsertDetectionRule(ctx context.Context, r siem.DetectionRule) (siem.DetectionRule, error) {
	r.ID = ensureID(r.ID)
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if r.Keywords == nil {
		r.Keywords = []string{}
	}
	if r.ResponseSteps == nil {
		r.ResponseSteps = []string{}
	}
	if r.FalsePositives == nil {
		r.FalsePositives = []string{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO detection_rules (id, name, description, enabled, severity, mitre_tactic, mitre_technique, source_filter, category_filter, match_field, match_op, match_value, keywords, keywords_all, threshold_count, threshold_window_sec, group_by, distinct_field, response_steps, false_positives, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, enabled=EXCLUDED.enabled, severity=EXCLUDED.severity, mitre_tactic=EXCLUDED.mitre_tactic, mitre_technique=EXCLUDED.mitre_technique, source_filter=EXCLUDED.source_filter, category_filter=EXCLUDED.category_filter, match_field=EXCLUDED.match_field, match_op=EXCLUDED.match_op, match_value=EXCLUDED.match_value, keywords=EXCLUDED.keywords, keywords_all=EXCLUDED.keywords_all, threshold_count=EXCLUDED.threshold_count, threshold_window_sec=EXCLUDED.threshold_window_sec, group_by=EXCLUDED.group_by, distinct_field=EXCLUDED.distinct_field, response_steps=EXCLUDED.response_steps, false_positives=EXCLUDED.false_positives, updated_at=EXCLUDED.updated_at`,
		r.ID, r.Name, r.Description, r.Enabled, r.Severity, r.MitreTactic, r.MitreTechnique,
		r.SourceFilter, r.CategoryFilter, r.MatchField, r.MatchOp, r.MatchValue,
		mustJSON(r.Keywords), r.KeywordsAll, r.ThresholdCount, r.ThresholdWindowSec,
		r.GroupBy, r.DistinctField, mustJSON(r.ResponseSteps), mustJSON(r.FalsePositives),
		r.CreatedAt, r.UpdatedAt,
	)
	return r, err
}

func scanRule(row pgx.Row) (siem.DetectionRule, error) {
	var r siem.DetectionRule
	var kw, resp, fp []byte
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Enabled, &r.Severity, &r.MitreTactic, &r.MitreTechnique,
		&r.SourceFilter, &r.CategoryFilter, &r.MatchField, &r.MatchOp, &r.MatchValue,
		&kw, &r.KeywordsAll, &r.ThresholdCount, &r.ThresholdWindowSec,
		&r.GroupBy, &r.DistinctField, &resp, &fp, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	_ = json.Unmarshal(kw, &r.Keywords)
	_ = json.Unmarshal(resp, &r.ResponseSteps)
	_ = json.Unmarshal(fp, &r.FalsePositives)
	return r, nil
}

func (p *PostgresStore) ListDetectionRules(ctx context.Context) ([]siem.DetectionRule, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, description, enabled, severity, mitre_tactic, mitre_technique, source_filter, category_filter, match_field, match_op, match_value, keywords, keywords_all, threshold_count, threshold_window_sec, group_by, distinct_field, response_steps, false_positives, created_at, updated_at
		 FROM detection_rules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []siem.DetectionRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetDetectionRule(ctx context.Context, id string) (siem.DetectionRule, error) {
	r, err := scanRule(p.pool.QueryRow(ctx,
		`SELECT id, name, description, enabled, severity, mitre_tactic, mitre_technique, source_filter, category_filter, match_field, match_op, match_value, keywords, keywords_all, threshold_count, threshold_window_sec, group_by, distinct_field, response_steps, false_positives, created_at, updated_at
		 FROM detection_rules WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return siem.DetectionRule{}, ErrNotFound
	}
	return r, err
}

func (p *PostgresStore) DeleteDetectionRule(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM detection_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateSOCAlert(ctx context.Context, a siem.Alert) (siem.Alert, error) {
	a.ID = ensureID(a.ID)
	now := time.Now().UTC()
	if a.Status == "" {
		a.Status = "new"
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.EventIDs == nil {
		a.EventIDs = []string{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO soc_alerts (id, rule_id, rule_name, severity, status, mitre_tactic, mitre_technique, title, summary, src_ip, dst_ip, host, username, event_count, event_ids, assignee, notes, incident_id, approval_id, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		a.ID, a.RuleID, a.RuleName, a.Severity, a.Status, a.MitreTactic, a.MitreTechnique,
		a.Title, a.Summary, a.SrcIP, a.DstIP, a.Host, a.Username, a.EventCount, mustJSON(a.EventIDs),
		a.Assignee, a.Notes, a.IncidentID, a.ApprovalID, a.CreatedAt, a.UpdatedAt,
	)
	return a, err
}

func scanAlert(row pgx.Row) (siem.Alert, error) {
	var a siem.Alert
	var evIDs []byte
	err := row.Scan(&a.ID, &a.RuleID, &a.RuleName, &a.Severity, &a.Status, &a.MitreTactic, &a.MitreTechnique,
		&a.Title, &a.Summary, &a.SrcIP, &a.DstIP, &a.Host, &a.Username, &a.EventCount, &evIDs,
		&a.Assignee, &a.Notes, &a.IncidentID, &a.ApprovalID, &a.CreatedAt, &a.UpdatedAt)
	if err != nil {
		return a, err
	}
	_ = json.Unmarshal(evIDs, &a.EventIDs)
	return a, nil
}

func (p *PostgresStore) GetSOCAlert(ctx context.Context, id string) (siem.Alert, error) {
	a, err := scanAlert(p.pool.QueryRow(ctx,
		`SELECT id, rule_id, rule_name, severity, status, mitre_tactic, mitre_technique, title, summary, src_ip, dst_ip, host, username, event_count, event_ids, assignee, notes, incident_id, approval_id, created_at, updated_at
		 FROM soc_alerts WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return siem.Alert{}, ErrNotFound
	}
	return a, err
}

func (p *PostgresStore) ListSOCAlerts(ctx context.Context, limit int) ([]siem.Alert, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx,
		`SELECT id, rule_id, rule_name, severity, status, mitre_tactic, mitre_technique, title, summary, src_ip, dst_ip, host, username, event_count, event_ids, assignee, notes, incident_id, approval_id, created_at, updated_at
		 FROM soc_alerts ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []siem.Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateSOCAlert(ctx context.Context, a siem.Alert) error {
	a.UpdatedAt = time.Now().UTC()
	tag, err := p.pool.Exec(ctx,
		`UPDATE soc_alerts SET status=$2, assignee=$3, notes=$4, incident_id=$5, approval_id=$6, updated_at=$7 WHERE id=$1`,
		a.ID, a.Status, a.Assignee, a.Notes, a.IncidentID, a.ApprovalID, a.UpdatedAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) CreateSOCIncident(ctx context.Context, inc siem.Incident) (siem.Incident, error) {
	inc.ID = ensureID(inc.ID)
	now := time.Now().UTC()
	if inc.Status == "" {
		inc.Status = "open"
	}
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	inc.UpdatedAt = now
	if inc.AlertIDs == nil {
		inc.AlertIDs = []string{}
	}
	if inc.Timeline == nil {
		inc.Timeline = []siem.TimelineEntry{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO soc_incidents (id, title, severity, status, owner, summary, mitre_tactics, alert_ids, affected_assets, timeline, containment_proposal, approval_id, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		inc.ID, inc.Title, inc.Severity, inc.Status, inc.Owner, inc.Summary,
		mustJSON(inc.MitreTactics), mustJSON(inc.AlertIDs), mustJSON(inc.AffectedAssets),
		mustJSON(inc.Timeline), inc.ContainmentProposal, inc.ApprovalID, inc.CreatedAt, inc.UpdatedAt,
	)
	return inc, err
}

func scanIncident(row pgx.Row) (siem.Incident, error) {
	var inc siem.Incident
	var tactics, alerts, assets, tl []byte
	err := row.Scan(&inc.ID, &inc.Title, &inc.Severity, &inc.Status, &inc.Owner, &inc.Summary,
		&tactics, &alerts, &assets, &tl, &inc.ContainmentProposal, &inc.ApprovalID, &inc.CreatedAt, &inc.UpdatedAt)
	if err != nil {
		return inc, err
	}
	_ = json.Unmarshal(tactics, &inc.MitreTactics)
	_ = json.Unmarshal(alerts, &inc.AlertIDs)
	_ = json.Unmarshal(assets, &inc.AffectedAssets)
	_ = json.Unmarshal(tl, &inc.Timeline)
	return inc, nil
}

func (p *PostgresStore) GetSOCIncident(ctx context.Context, id string) (siem.Incident, error) {
	inc, err := scanIncident(p.pool.QueryRow(ctx,
		`SELECT id, title, severity, status, owner, summary, mitre_tactics, alert_ids, affected_assets, timeline, containment_proposal, approval_id, created_at, updated_at
		 FROM soc_incidents WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return siem.Incident{}, ErrNotFound
	}
	return inc, err
}

func (p *PostgresStore) ListSOCIncidents(ctx context.Context) ([]siem.Incident, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, title, severity, status, owner, summary, mitre_tactics, alert_ids, affected_assets, timeline, containment_proposal, approval_id, created_at, updated_at
		 FROM soc_incidents ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []siem.Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateSOCIncident(ctx context.Context, inc siem.Incident) error {
	inc.UpdatedAt = time.Now().UTC()
	tag, err := p.pool.Exec(ctx,
		`UPDATE soc_incidents SET title=$2, severity=$3, status=$4, owner=$5, summary=$6, mitre_tactics=$7, alert_ids=$8, affected_assets=$9, timeline=$10, containment_proposal=$11, approval_id=$12, updated_at=$13 WHERE id=$1`,
		inc.ID, inc.Title, inc.Severity, inc.Status, inc.Owner, inc.Summary,
		mustJSON(inc.MitreTactics), mustJSON(inc.AlertIDs), mustJSON(inc.AffectedAssets),
		mustJSON(inc.Timeline), inc.ContainmentProposal, inc.ApprovalID, inc.UpdatedAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) SavePacketCapture(ctx context.Context, cap netcap.Capture, pkts []netcap.Packet) (netcap.Capture, error) {
	cap.ID = ensureID(cap.ID)
	if cap.CreatedAt.IsZero() {
		cap.CreatedAt = time.Now().UTC()
	}
	if cap.Protocols == nil {
		cap.Protocols = map[string]int{}
	}
	if pkts == nil {
		pkts = []netcap.Packet{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO packet_captures (id, name, source, interface, filter, status, packet_count, byte_count, protocols, packets, error, created_by, created_at, stopped_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		 ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status, packet_count=EXCLUDED.packet_count, byte_count=EXCLUDED.byte_count, protocols=EXCLUDED.protocols, packets=EXCLUDED.packets, error=EXCLUDED.error, stopped_at=EXCLUDED.stopped_at`,
		cap.ID, cap.Name, cap.Source, cap.Interface, cap.Filter, cap.Status, cap.PacketCount, cap.ByteCount,
		mustJSON(cap.Protocols), mustJSON(pkts), cap.Error, cap.CreatedBy, cap.CreatedAt, cap.StoppedAt,
	)
	return cap, err
}

func (p *PostgresStore) ListPacketCaptures(ctx context.Context) ([]netcap.Capture, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT id, name, source, interface, filter, status, packet_count, byte_count, protocols, error, created_by, created_at, stopped_at
		 FROM packet_captures ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []netcap.Capture
	for rows.Next() {
		var c netcap.Capture
		var protos []byte
		if err := rows.Scan(&c.ID, &c.Name, &c.Source, &c.Interface, &c.Filter, &c.Status, &c.PacketCount, &c.ByteCount, &protos, &c.Error, &c.CreatedBy, &c.CreatedAt, &c.StoppedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(protos, &c.Protocols)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetPacketCapture(ctx context.Context, id string) (netcap.Capture, []netcap.Packet, error) {
	var c netcap.Capture
	var protos, pktsRaw []byte
	err := p.pool.QueryRow(ctx,
		`SELECT id, name, source, interface, filter, status, packet_count, byte_count, protocols, packets, error, created_by, created_at, stopped_at
		 FROM packet_captures WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.Source, &c.Interface, &c.Filter, &c.Status, &c.PacketCount, &c.ByteCount, &protos, &pktsRaw, &c.Error, &c.CreatedBy, &c.CreatedAt, &c.StoppedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return netcap.Capture{}, nil, ErrNotFound
	}
	if err != nil {
		return netcap.Capture{}, nil, err
	}
	_ = json.Unmarshal(protos, &c.Protocols)
	var pkts []netcap.Packet
	_ = json.Unmarshal(pktsRaw, &pkts)
	return c, pkts, nil
}

func (p *PostgresStore) DeletePacketCapture(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM packet_captures WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
