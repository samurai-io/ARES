package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/samurai-io/ares/db"
)

// SSEHub fans out ActivityEvent records to connected dashboard streams.
type SSEHub struct {
	mu   sync.Mutex
	subs map[chan db.ActivityEvent]string // channel -> optional task filter
}

func NewSSEHub() *SSEHub {
	return &SSEHub{subs: make(map[chan db.ActivityEvent]string)}
}

func (h *SSEHub) Broadcast(ev db.ActivityEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch, filter := range h.subs {
		if filter != "" && ev.TaskID != filter {
			continue
		}
		select {
		case ch <- ev:
		default: // drop for slow consumer rather than stalling engine
		}
	}
}

func (h *SSEHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	taskFilter := r.URL.Query().Get("task_id")
	ch := make(chan db.ActivityEvent, 64)
	h.mu.Lock()
	h.subs[ch] = taskFilter
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			data, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: activity\ndata: %s\n\n", data)
			flusher.Flush()
		}
	}
}
