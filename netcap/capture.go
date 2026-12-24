package netcap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

var safeBPFRe = regexp.MustCompile(`^[A-Za-z0-9 .:/()_\-]{0,128}$`)

// LiveConfig governs optional host live packet capture (off by default).
type LiveConfig struct {
	Enabled           bool
	AllowedInterfaces []string
}

// LoadLiveConfigFromEnv enables live host capture ONLY when ARES_NETCAP_ENABLED=1.
// ARES_NETCAP_INTERFACES defaults to loopback ("lo") if omitted.
func LoadLiveConfigFromEnv(getenv func(string) string) LiveConfig {
	enabled := getenv("ARES_NETCAP_ENABLED") == "1" || strings.EqualFold(getenv("ARES_NETCAP_ENABLED"), "true")
	raw := strings.TrimSpace(getenv("ARES_NETCAP_INTERFACES"))
	var ifaces []string
	if raw == "" {
		ifaces = []string{"lo"}
	} else {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				ifaces = append(ifaces, p)
			}
		}
	}
	return LiveConfig{Enabled: enabled, AllowedInterfaces: ifaces}
}

type liveState struct {
	cancel context.CancelFunc
	capRec Capture
	pkts   []Packet
}

// Manager coordinates bounded live captures, real-time in-memory packet buffers, and SSE callbacks.
type Manager struct {
	cfg      LiveConfig
	mu       sync.Mutex
	active   map[string]*liveState
	onPacket func(Packet)
	onDone   func(Capture, []Packet)
}

func NewManager(cfg LiveConfig, onPacket func(Packet), onDone func(Capture, []Packet)) *Manager {
	return &Manager{
		cfg:      cfg,
		active:   make(map[string]*liveState),
		onPacket: onPacket,
		onDone:   onDone,
	}
}

func findCaptureTool() string {
	for _, bin := range []string{"dumpcap", "tshark", "/usr/bin/dumpcap", "/usr/bin/tshark"} {
		if p, err := exec.LookPath(bin); err == nil {
			return p
		}
	}
	return ""
}

func (m *Manager) LiveStatus() LiveStatus {
	st := LiveStatus{
		Enabled:           m.cfg.Enabled,
		AllowedInterfaces: append([]string{}, m.cfg.AllowedInterfaces...),
	}
	if !m.cfg.Enabled {
		st.Reason = "Live host capture is disabled by default. Launch ARES X with ARES_NETCAP_ENABLED=1 ARES_NETCAP_INTERFACES=lo,eth0,wlan0 (using your host wireshark group / dumpcap caps) to sniff live traffic."
		return st
	}
	st.Tool = findCaptureTool()
	if st.Tool == "" {
		st.Enabled = false
		st.Reason = "Neither dumpcap nor tshark was found on PATH."
	}
	return st
}

func (m *Manager) ListInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	allowedSet := map[string]bool{}
	for _, name := range m.cfg.AllowedInterfaces {
		allowedSet[name] = true
	}
	out := make([]InterfaceInfo, 0, len(ifaces))
	for _, inf := range ifaces {
		var addrs []string
		if list, err := inf.Addrs(); err == nil {
			for _, a := range list {
				addrs = append(addrs, a.String())
			}
		}
		out = append(out, InterfaceInfo{
			Name:      inf.Name,
			Addresses: addrs,
			Up:        inf.Flags&net.FlagUp != 0,
			Loopback:  inf.Flags&net.FlagLoopback != 0,
			Allowed:   m.cfg.Enabled && (allowedSet[inf.Name] || allowedSet["*"]),
		})
	}
	if m.cfg.Enabled && (allowedSet["any"] || allowedSet["*"]) {
		out = append(out, InterfaceInfo{
			Name:    "any",
			Up:      true,
			Allowed: true,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// GetLiveCapture returns a live snapshot of an active capture and its packets collected so far.
func (m *Manager) GetLiveCapture(id string) (Capture, []Packet, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ls, ok := m.active[id]
	if !ok {
		return Capture{}, nil, false
	}
	protos := make(map[string]int, len(ls.capRec.Protocols))
	for k, v := range ls.capRec.Protocols {
		protos[k] = v
	}
	cpCap := ls.capRec
	cpCap.Protocols = protos
	cpPkts := make([]Packet, len(ls.pkts))
	copy(cpPkts, ls.pkts)
	return cpCap, cpPkts, true
}

// StartLive starts a bounded, allowlisted live capture using fixed argv (never a shell).
func (m *Manager) StartLive(parent context.Context, iface, bpf, createdBy string, durationSec, maxPkts int) (Capture, error) {
	st := m.LiveStatus()
	if !st.Enabled {
		return Capture{}, errors.New(st.Reason)
	}
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return Capture{}, errors.New("network interface is required")
	}
	allowed := false
	for _, a := range m.cfg.AllowedInterfaces {
		if a == iface || a == "*" {
			allowed = true
			break
		}
	}
	if !allowed {
		return Capture{}, fmt.Errorf("interface %q is not in ARES_NETCAP_INTERFACES allowlist", iface)
	}
	if !safeBPFRe.MatchString(bpf) {
		return Capture{}, errors.New("invalid BPF filter characters")
	}
	if durationSec <= 0 {
		durationSec = 30
	}
	if durationSec > 300 {
		durationSec = 300
	}
	if maxPkts <= 0 {
		maxPkts = 1000
	}
	if maxPkts > MaxPackets {
		maxPkts = MaxPackets
	}

	m.mu.Lock()
	if len(m.active) >= 2 {
		m.mu.Unlock()
		return Capture{}, errors.New("maximum of 2 concurrent live captures already running")
	}
	id := uuid.NewString()
	ctx, cancel := context.WithTimeout(parent, time.Duration(durationSec+5)*time.Second)
	capRec := Capture{
		ID:        id,
		Name:      fmt.Sprintf("Live %s (%ds)", iface, durationSec),
		Source:    "live",
		Interface: iface,
		Filter:    bpf,
		Status:    "active",
		Protocols: map[string]int{},
		CreatedBy: createdBy,
		CreatedAt: time.Now().UTC(),
	}
	ls := &liveState{cancel: cancel, capRec: capRec}
	m.active[id] = ls
	m.mu.Unlock()

	args := []string{"-i", iface, "-a", "duration:" + strconv.Itoa(durationSec), "-c", strconv.Itoa(maxPkts), "-w", "-", "-q"}
	if strings.Contains(st.Tool, "dumpcap") {
		args = []string{"-i", iface, "-a", "duration:" + strconv.Itoa(durationSec), "-c", strconv.Itoa(maxPkts), "-P", "-w", "-", "-q"}
	}
	if strings.TrimSpace(bpf) != "" {
		args = append(args, "-f", strings.TrimSpace(bpf))
	}

	go func() {
		var stderrBuf bytes.Buffer
		var finalCap Capture
		var finalPkts []Packet
		defer func() {
			cancel()
			m.mu.Lock()
			delete(m.active, id)
			m.mu.Unlock()
			if m.onDone != nil {
				m.onDone(finalCap, finalPkts)
			}
		}()

		finish := func(status, errMsg string) {
			now := time.Now().UTC()
			m.mu.Lock()
			ls.capRec.Status = status
			ls.capRec.Error = strings.TrimSpace(errMsg)
			ls.capRec.StoppedAt = &now
			finalCap = ls.capRec
			protos := make(map[string]int, len(ls.capRec.Protocols))
			for k, v := range ls.capRec.Protocols {
				protos[k] = v
			}
			finalCap.Protocols = protos
			finalPkts = make([]Packet, len(ls.pkts))
			copy(finalPkts, ls.pkts)
			m.mu.Unlock()
		}

		cmd := exec.CommandContext(ctx, st.Tool, args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}
		cmd.Stderr = &stderrBuf
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			finish("error", err.Error())
			return
		}
		if err := cmd.Start(); err != nil {
			finish("error", err.Error())
			return
		}
		serr := StreamFrames(stdout, func(idx int, frame RawFrame) bool {
			pkt := DissectPacket(id, idx, frame)
			m.mu.Lock()
			ls.pkts = append(ls.pkts, pkt)
			ls.capRec.PacketCount++
			ls.capRec.ByteCount += int64(pkt.Length)
			ls.capRec.Protocols[pkt.Protocol]++
			count := len(ls.pkts)
			m.mu.Unlock()
			if m.onPacket != nil {
				m.onPacket(pkt)
			}
			return count < maxPkts && ctx.Err() == nil
		})
		waitErr := cmd.Wait()
		m.mu.Lock()
		n := len(ls.pkts)
		m.mu.Unlock()
		errDetail := strings.TrimSpace(stderrBuf.String())
		if len(errDetail) > 400 {
			errDetail = errDetail[:400]
		}
		if ctx.Err() == context.Canceled {
			finish("stopped", "")
		} else if serr != nil && n == 0 {
			if errDetail != "" {
				finish("error", errDetail)
			} else {
				finish("error", serr.Error())
			}
		} else if waitErr != nil && n == 0 {
			if errDetail != "" {
				finish("error", errDetail)
			} else {
				finish("error", waitErr.Error())
			}
		} else {
			finish("completed", "")
		}
	}()
	return capRec, nil
}

func (m *Manager) Stop(id string) bool {
	m.mu.Lock()
	ls, ok := m.active[id]
	m.mu.Unlock()
	if ok {
		ls.cancel()
	}
	return ok
}

func (m *Manager) StopAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.active)
	for _, ls := range m.active {
		ls.cancel()
	}
	return n
}

func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}
