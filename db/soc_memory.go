package db

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/samurai-io/ares/netcap"
	"github.com/samurai-io/ares/siem"
)

const maxMemSIEMEvents = 10000

func (m *MemoryStore) AddSIEMEvents(_ context.Context, events []siem.Event) ([]siem.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
		m.siemEvents = append(m.siemEvents, ev)
		out = append(out, ev)
	}
	if len(m.siemEvents) > maxMemSIEMEvents {
		m.siemEvents = append([]siem.Event(nil), m.siemEvents[len(m.siemEvents)-maxMemSIEMEvents:]...)
	}
	return out, nil
}

func (m *MemoryStore) ListSIEMEvents(_ context.Context, limit int) ([]siem.Event, error) {
	return m.QuerySIEMEvents(context.Background(), "", "", "", "", limit)
}

func (m *MemoryStore) QuerySIEMEvents(_ context.Context, q, category, severity, source string, limit int) ([]siem.Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	ql := strings.ToLower(strings.TrimSpace(q))
	cat := strings.ToLower(strings.TrimSpace(category))
	sev := strings.ToLower(strings.TrimSpace(severity))
	src := strings.ToLower(strings.TrimSpace(source))
	out := make([]siem.Event, 0, len(m.siemEvents))
	for _, ev := range m.siemEvents {
		if cat != "" && strings.ToLower(ev.Category) != cat {
			continue
		}
		if sev != "" && strings.ToLower(ev.Severity) != sev {
			continue
		}
		if src != "" && strings.ToLower(ev.Source) != src {
			continue
		}
		if ql != "" {
			hay := strings.ToLower(ev.Message + " " + ev.SrcIP + " " + ev.DstIP + " " + ev.Host + " " + ev.Username + " " + ev.Protocol + " " + ev.Action)
			if !strings.Contains(hay, ql) {
				continue
			}
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) PruneSIEMEvents(_ context.Context, olderThanUnix int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := time.Unix(olderThanUnix, 0).UTC()
	kept := m.siemEvents[:0]
	var removed int64
	for _, ev := range m.siemEvents {
		if ev.Timestamp.Before(cutoff) {
			removed++
			continue
		}
		kept = append(kept, ev)
	}
	m.siemEvents = append([]siem.Event(nil), kept...)
	return removed, nil
}

func (m *MemoryStore) PrunePacketCaptures(_ context.Context, maxKeep int) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if maxKeep <= 0 || len(m.packetCaptures) <= maxKeep {
		return 0, nil
	}
	caps := make([]netcap.Capture, 0, len(m.packetCaptures))
	for _, c := range m.packetCaptures {
		caps = append(caps, c)
	}
	sort.Slice(caps, func(i, j int) bool { return caps[i].CreatedAt.After(caps[j].CreatedAt) })
	var removed int64
	for _, c := range caps[maxKeep:] {
		delete(m.packetCaptures, c.ID)
		delete(m.packetFrames, c.ID)
		removed++
	}
	return removed, nil
}

func (m *MemoryStore) UpsertDetectionRule(_ context.Context, r siem.DetectionRule) (siem.DetectionRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.ID = ensureID(r.ID)
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	m.detectionRules[r.ID] = r
	return r, nil
}

func (m *MemoryStore) ListDetectionRules(context.Context) ([]siem.DetectionRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]siem.DetectionRule, 0, len(m.detectionRules))
	for _, r := range m.detectionRules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) GetDetectionRule(_ context.Context, id string) (siem.DetectionRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.detectionRules[id]
	if !ok {
		return siem.DetectionRule{}, ErrNotFound
	}
	return r, nil
}

func (m *MemoryStore) DeleteDetectionRule(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.detectionRules[id]; !ok {
		return ErrNotFound
	}
	delete(m.detectionRules, id)
	return nil
}

func (m *MemoryStore) CreateSOCAlert(_ context.Context, a siem.Alert) (siem.Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.ID = ensureID(a.ID)
	now := time.Now().UTC()
	if a.Status == "" {
		a.Status = "new"
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	m.socAlerts[a.ID] = a
	return a, nil
}

func (m *MemoryStore) GetSOCAlert(_ context.Context, id string) (siem.Alert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.socAlerts[id]
	if !ok {
		return siem.Alert{}, ErrNotFound
	}
	return a, nil
}

func (m *MemoryStore) ListSOCAlerts(_ context.Context, limit int) ([]siem.Alert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := make([]siem.Alert, 0, len(m.socAlerts))
	for _, a := range m.socAlerts {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) UpdateSOCAlert(_ context.Context, a siem.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.socAlerts[a.ID]; !ok {
		return ErrNotFound
	}
	a.UpdatedAt = time.Now().UTC()
	m.socAlerts[a.ID] = a
	return nil
}

func (m *MemoryStore) CreateSOCIncident(_ context.Context, inc siem.Incident) (siem.Incident, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inc.ID = ensureID(inc.ID)
	now := time.Now().UTC()
	if inc.Status == "" {
		inc.Status = "open"
	}
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	inc.UpdatedAt = now
	m.socIncidents[inc.ID] = inc
	return inc, nil
}

func (m *MemoryStore) GetSOCIncident(_ context.Context, id string) (siem.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inc, ok := m.socIncidents[id]
	if !ok {
		return siem.Incident{}, ErrNotFound
	}
	return inc, nil
}

func (m *MemoryStore) ListSOCIncidents(context.Context) ([]siem.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]siem.Incident, 0, len(m.socIncidents))
	for _, inc := range m.socIncidents {
		out = append(out, inc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) UpdateSOCIncident(_ context.Context, inc siem.Incident) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.socIncidents[inc.ID]; !ok {
		return ErrNotFound
	}
	inc.UpdatedAt = time.Now().UTC()
	m.socIncidents[inc.ID] = inc
	return nil
}

func (m *MemoryStore) SavePacketCapture(_ context.Context, cap netcap.Capture, pkts []netcap.Packet) (netcap.Capture, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cap.ID = ensureID(cap.ID)
	if cap.CreatedAt.IsZero() {
		cap.CreatedAt = time.Now().UTC()
	}
	if cap.Protocols == nil {
		cap.Protocols = map[string]int{}
	}
	m.packetCaptures[cap.ID] = cap
	copied := make([]netcap.Packet, len(pkts))
	copy(copied, pkts)
	m.packetFrames[cap.ID] = copied
	return cap, nil
}

func (m *MemoryStore) ListPacketCaptures(context.Context) ([]netcap.Capture, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]netcap.Capture, 0, len(m.packetCaptures))
	for _, c := range m.packetCaptures {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) GetPacketCapture(_ context.Context, id string) (netcap.Capture, []netcap.Packet, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.packetCaptures[id]
	if !ok {
		return netcap.Capture{}, nil, ErrNotFound
	}
	pkts := m.packetFrames[id]
	copied := make([]netcap.Packet, len(pkts))
	copy(copied, pkts)
	return c, copied, nil
}

func (m *MemoryStore) DeletePacketCapture(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.packetCaptures[id]; !ok {
		return ErrNotFound
	}
	delete(m.packetCaptures, id)
	delete(m.packetFrames, id)
	return nil
}
