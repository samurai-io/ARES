package netcap

import "time"

// Field represents one decoded protocol header field in the packet detail tree.
type Field struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Layer represents one protocol layer (e.g., Ethernet II, IPv4, TCP, DNS).
type Layer struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

// Packet is a single decoded, redacted packet ready for Wireshark-style inspection.
type Packet struct {
	Index          int       `json:"index"`
	CaptureID      string    `json:"capture_id"`
	Timestamp      time.Time `json:"timestamp"`
	Length         int       `json:"length"`
	CapturedLen    int       `json:"captured_len"`
	LinkType       uint32    `json:"link_type"`
	SrcMAC         string    `json:"src_mac,omitempty"`
	DstMAC         string    `json:"dst_mac,omitempty"`
	SrcIP          string    `json:"src_ip,omitempty"`
	DstIP          string    `json:"dst_ip,omitempty"`
	SrcPort        uint16    `json:"src_port,omitempty"`
	DstPort        uint16    `json:"dst_port,omitempty"`
	Protocol       string    `json:"protocol"`
	Flags          string    `json:"flags,omitempty"`
	Info           string    `json:"info"`
	StreamKey      string    `json:"stream_key,omitempty"`
	Layers         []Layer   `json:"layers"`
	PayloadPreview string    `json:"payload_preview,omitempty"`
	HexDump        string    `json:"hex_dump"`
}

// Capture summarizes a packet capture session (upload, sample, replay, or live).
type Capture struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Source      string         `json:"source"` // upload, sample, live
	Interface   string         `json:"interface,omitempty"`
	Filter      string         `json:"filter,omitempty"`
	Status      string         `json:"status"` // active, completed, stopped, error
	PacketCount int            `json:"packet_count"`
	ByteCount   int64          `json:"byte_count"`
	Protocols   map[string]int `json:"protocols"`
	Error       string         `json:"error,omitempty"`
	CreatedBy   string         `json:"created_by,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	StoppedAt   *time.Time     `json:"stopped_at,omitempty"`
}

// CountItem holds a label and frequency for protocol hierarchy / top talkers.
type CountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
	Bytes int64  `json:"bytes"`
}

// ConvItem summarizes bidirectional or directional traffic between two IP endpoints.
type ConvItem struct {
	Src       string   `json:"src"`
	Dst       string   `json:"dst"`
	Protocol  string   `json:"protocol"`
	Ports     []uint16 `json:"ports,omitempty"`
	Packets   int      `json:"packets"`
	Bytes     int64    `json:"bytes"`
	FirstSeen string   `json:"first_seen,omitempty"`
	LastSeen  string   `json:"last_seen,omitempty"`
}

// EndpointItem summarizes all communication seen for one host IP (Wireshark Endpoints).
type EndpointItem struct {
	IP          string   `json:"ip"`
	PacketsSent int      `json:"packets_sent"`
	PacketsRecv int      `json:"packets_recv"`
	BytesSent   int64    `json:"bytes_sent"`
	BytesRecv   int64    `json:"bytes_recv"`
	Protocols   []string `json:"protocols"`
}

// Stats aggregates Wireshark-style statistics for a capture.
type Stats struct {
	TotalPackets  int            `json:"total_packets"`
	TotalBytes    int64          `json:"total_bytes"`
	Protocols     []CountItem    `json:"protocols"`
	TopTalkers    []CountItem    `json:"top_talkers"`
	Conversations []ConvItem     `json:"conversations"`
	Endpoints     []EndpointItem `json:"endpoints"`
}

// StreamSummary represents a reassembled TCP/UDP conversation stream.
type StreamSummary struct {
	Key     string `json:"key"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Proto   string `json:"proto"`
	Packets int    `json:"packets"`
	Bytes   int64  `json:"bytes"`
	Text    string `json:"text"`
}

// InterfaceInfo reports a host network interface and whether policy allows capture.
type InterfaceInfo struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	Allowed   bool     `json:"allowed"`
}

// LiveStatus reports whether live packet capture is enabled on this server.
type LiveStatus struct {
	Enabled           bool     `json:"enabled"`
	Tool              string   `json:"tool,omitempty"`
	AllowedInterfaces []string `json:"allowed_interfaces"`
	Reason            string   `json:"reason,omitempty"`
}
