package netcap

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxUploadBytes  = 16 * 1024 * 1024 // 16 MiB upload cap
	MaxPackets      = 5000             // Max decoded packets per capture
	MaxPayloadSaved = 1536             // Cap hex/preview bytes per packet

	LinkNull     uint32 = 0
	LinkEthernet uint32 = 1
	LinkRawIP    uint32 = 101
	LinkLinuxSLL uint32 = 113
	LinkIPv4     uint32 = 228
	LinkIPv6     uint32 = 229
	LinkSLL2     uint32 = 276
)

var secretHeaderRe = regexp.MustCompile(`(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*).+$`)

// RedactText strips sensitive HTTP header values and bearer tokens before display or storage.
func RedactText(s string) string {
	return secretHeaderRe.ReplaceAllString(s, `${1}[REDACTED]`)
}

// RawFrame is a single captured link-layer frame before dissection.
type RawFrame struct {
	Timestamp time.Time
	LinkType  uint32
	OrigLen   int
	Data      []byte
}

// ParseCapture parses either classic PCAP or PCAPNG bytes safely in pure Go.
func ParseCapture(captureID string, data []byte) ([]Packet, error) {
	if len(data) == 0 {
		return nil, errors.New("empty capture file")
	}
	if len(data) > MaxUploadBytes {
		return nil, fmt.Errorf("capture exceeds %d MiB limit", MaxUploadBytes/(1024*1024))
	}
	var out []Packet
	err := StreamFrames(bytes.NewReader(data), func(idx int, frame RawFrame) bool {
		pkt := DissectPacket(captureID, idx, frame)
		out = append(out, pkt)
		return len(out) < MaxPackets
	})
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// StreamFrames reads classic PCAP or PCAPNG streams incrementally (used by both uploads and live dumpcap pipes).
func StreamFrames(r io.Reader, emit func(index int, frame RawFrame) bool) error {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return fmt.Errorf("read capture magic: %w", err)
	}
	magic := binary.LittleEndian.Uint32(hdr)
	switch magic {
	case 0xa1b2c3d4:
		return streamPCAP(r, binary.LittleEndian, false, emit)
	case 0xd4c3b2a1:
		return streamPCAP(r, binary.BigEndian, false, emit)
	case 0xa1b23c4d:
		return streamPCAP(r, binary.LittleEndian, true, emit)
	case 0x4d3cb2a1:
		return streamPCAP(r, binary.BigEndian, true, emit)
	case 0x0a0d0d0a:
		return streamPCAPNG(r, emit)
	default:
		return errors.New("unsupported file format (expected .pcap or .pcapng)")
	}
}

func streamPCAP(r io.Reader, bo binary.ByteOrder, nano bool, emit func(int, RawFrame) bool) error {
	rest := make([]byte, 20)
	if _, err := io.ReadFull(r, rest); err != nil {
		return fmt.Errorf("read pcap header: %w", err)
	}
	linkType := bo.Uint32(rest[16:20])
	recHdr := make([]byte, 16)
	idx := 1
	for idx <= MaxPackets {
		if _, err := io.ReadFull(r, recHdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		sec := int64(bo.Uint32(recHdr[0:4]))
		sub := int64(bo.Uint32(recHdr[4:8]))
		incl := int(bo.Uint32(recHdr[8:12]))
		orig := int(bo.Uint32(recHdr[12:16]))
		if incl < 0 || incl > 262144 {
			return fmt.Errorf("invalid packet length %d", incl)
		}
		buf := make([]byte, incl)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil
		}
		nsec := sub * 1000
		if nano {
			nsec = sub
		}
		if !emit(idx, RawFrame{
			Timestamp: time.Unix(sec, nsec).UTC(),
			LinkType:  linkType,
			OrigLen:   orig,
			Data:      buf,
		}) {
			return nil
		}
		idx++
	}
	return nil
}

func streamPCAPNG(r io.Reader, emit func(int, RawFrame) bool) error {
	// We already consumed the 4-byte block type 0x0A0D0D0A.
	firstRest := make([]byte, 8)
	if _, err := io.ReadFull(r, firstRest); err != nil {
		return fmt.Errorf("read pcapng SHB: %w", err)
	}
	bom := firstRest[4:8]
	var bo binary.ByteOrder
	switch {
	case bytes.Equal(bom, []byte{0x4d, 0x3c, 0x2b, 0x1a}):
		bo = binary.LittleEndian
	case bytes.Equal(bom, []byte{0x1a, 0x2b, 0x3c, 0x4d}):
		bo = binary.BigEndian
	default:
		return errors.New("invalid pcapng byte-order magic")
	}
	totalLen := bo.Uint32(firstRest[0:4])
	if totalLen < 28 || totalLen > 4*1024*1024 {
		return errors.New("invalid pcapng SHB length")
	}
	skip := make([]byte, int(totalLen)-12)
	if _, err := io.ReadFull(r, skip); err != nil {
		return fmt.Errorf("read pcapng SHB body: %w", err)
	}

	var linkTypes []uint32
	idx := 1
	bh := make([]byte, 8)
	for idx <= MaxPackets {
		if _, err := io.ReadFull(r, bh); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		btype := bo.Uint32(bh[0:4])
		blen := bo.Uint32(bh[4:8])
		if blen < 12 || blen > 4*1024*1024 {
			return fmt.Errorf("invalid pcapng block length %d", blen)
		}
		body := make([]byte, int(blen)-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil
		}
		switch btype {
		case 0x00000001: // Interface Description Block
			if len(body) >= 4 {
				linkTypes = append(linkTypes, uint32(bo.Uint16(body[0:2])))
			}
		case 0x00000006: // Enhanced Packet Block
			if len(body) >= 24 {
				ifID := int(bo.Uint32(body[0:4]))
				tsHi := uint64(bo.Uint32(body[4:8]))
				tsLo := uint64(bo.Uint32(body[8:12]))
				capLen := int(bo.Uint32(body[12:16]))
				origLen := int(bo.Uint32(body[16:20]))
				if capLen >= 0 && 20+capLen <= len(body)-4 {
					lt := LinkEthernet
					if ifID >= 0 && ifID < len(linkTypes) {
						lt = linkTypes[ifID]
					}
					tsMicros := (tsHi << 32) | tsLo
					ts := time.UnixMicro(int64(tsMicros)).UTC()
					pktData := append([]byte(nil), body[20:20+capLen]...)
					if !emit(idx, RawFrame{Timestamp: ts, LinkType: lt, OrigLen: origLen, Data: pktData}) {
						return nil
					}
					idx++
				}
			}
		case 0x00000003: // Simple Packet Block
			if len(body) >= 8 {
				origLen := int(bo.Uint32(body[0:4]))
				pktData := body[4 : len(body)-4]
				if origLen < len(pktData) {
					origLen = len(pktData)
				}
				lt := LinkEthernet
				if len(linkTypes) > 0 {
					lt = linkTypes[0]
				}
				if !emit(idx, RawFrame{Timestamp: time.Now().UTC(), LinkType: lt, OrigLen: origLen, Data: append([]byte(nil), pktData...)}) {
					return nil
				}
				idx++
			}
		case 0x0a0d0d0a: // Additional SHB inside concatenated pcapng
			if len(body) >= 8 {
				if bytes.Equal(body[0:4], []byte{0x4d, 0x3c, 0x2b, 0x1a}) {
					bo = binary.LittleEndian
				} else if bytes.Equal(body[0:4], []byte{0x1a, 0x2b, 0x3c, 0x4d}) {
					bo = binary.BigEndian
				}
				linkTypes = nil
			}
		}
	}
	return nil
}

// DissectPacket decodes Ethernet/SLL/RawIP -> ARP/IPv4/IPv6 -> ICMP/TCP/UDP -> DNS/HTTP/TLS.
func DissectPacket(captureID string, index int, frame RawFrame) Packet {
	data := frame.Data
	orig := frame.OrigLen
	if orig == 0 {
		orig = len(data)
	}
	p := Packet{
		Index:       index,
		CaptureID:   captureID,
		Timestamp:   frame.Timestamp,
		Length:      orig,
		CapturedLen: len(data),
		LinkType:    frame.LinkType,
		Protocol:    "ETH",
		HexDump:     formatHexDump(data),
	}
	if p.Timestamp.IsZero() {
		p.Timestamp = time.Now().UTC()
	}

	var etherType uint16
	offset := 0
	switch frame.LinkType {
	case LinkEthernet:
		if len(data) < 14 {
			p.Info = "Truncated Ethernet frame"
			return p
		}
		p.DstMAC = net.HardwareAddr(data[0:6]).String()
		p.SrcMAC = net.HardwareAddr(data[6:12]).String()
		etherType = binary.BigEndian.Uint16(data[12:14])
		offset = 14
		p.Layers = append(p.Layers, Layer{
			Name: "Ethernet II",
			Fields: []Field{
				{Key: "Source MAC", Value: p.SrcMAC},
				{Key: "Destination MAC", Value: p.DstMAC},
				{Key: "EtherType", Value: fmt.Sprintf("0x%04x", etherType)},
			},
		})
		if etherType == 0x8100 && len(data) >= 18 {
			vlan := binary.BigEndian.Uint16(data[14:16]) & 0x0fff
			etherType = binary.BigEndian.Uint16(data[16:18])
			offset = 18
			p.Layers[len(p.Layers)-1].Fields = append(p.Layers[len(p.Layers)-1].Fields, Field{Key: "VLAN ID", Value: fmt.Sprintf("%d", vlan)})
		}
	case LinkRawIP, LinkIPv4, LinkIPv6:
		if len(data) > 0 && (data[0]>>4) == 6 {
			etherType = 0x86dd
		} else {
			etherType = 0x0800
		}
	case LinkNull:
		if len(data) < 4 {
			p.Info = "Truncated loopback frame"
			return p
		}
		af := binary.LittleEndian.Uint32(data[0:4])
		if af == 2 || af == 33554432 {
			etherType = 0x0800
		} else {
			etherType = 0x86dd
		}
		offset = 4
	case LinkLinuxSLL:
		if len(data) < 16 {
			p.Info = "Truncated Linux SLL frame"
			return p
		}
		etherType = binary.BigEndian.Uint16(data[14:16])
		offset = 16
	case LinkSLL2:
		if len(data) < 20 {
			p.Info = "Truncated Linux SLL2 frame"
			return p
		}
		etherType = binary.BigEndian.Uint16(data[0:2])
		offset = 20
	default:
		p.Info = fmt.Sprintf("Link-type %d frame (%d bytes)", frame.LinkType, len(data))
		return p
	}

	netData := data[offset:]
	switch etherType {
	case 0x0806:
		dissectARP(&p, netData)
	case 0x0800:
		dissectIPv4(&p, netData)
	case 0x86dd:
		dissectIPv6(&p, netData)
	default:
		p.Info = fmt.Sprintf("EtherType 0x%04x (%d bytes)", etherType, len(netData))
	}
	return p
}

func dissectARP(p *Packet, data []byte) {
	p.Protocol = "ARP"
	if len(data) < 28 {
		p.Info = "Truncated ARP packet"
		return
	}
	op := binary.BigEndian.Uint16(data[6:8])
	sha := net.HardwareAddr(data[8:14]).String()
	spa := net.IP(data[14:18]).String()
	tha := net.HardwareAddr(data[18:24]).String()
	tpa := net.IP(data[24:28]).String()
	p.SrcIP, p.DstIP = spa, tpa
	opName := fmt.Sprintf("op=%d", op)
	if op == 1 {
		opName = "Request"
		p.Info = fmt.Sprintf("Who has %s? Tell %s", tpa, spa)
	} else if op == 2 {
		opName = "Reply"
		p.Info = fmt.Sprintf("%s is at %s", spa, sha)
	} else {
		p.Info = fmt.Sprintf("ARP %s %s -> %s", opName, spa, tpa)
	}
	p.Layers = append(p.Layers, Layer{
		Name: "Address Resolution Protocol (ARP)",
		Fields: []Field{
			{Key: "Operation", Value: opName},
			{Key: "Sender MAC", Value: sha},
			{Key: "Sender IP", Value: spa},
			{Key: "Target MAC", Value: tha},
			{Key: "Target IP", Value: tpa},
		},
	})
}

func dissectIPv4(p *Packet, data []byte) {
	if len(data) < 20 {
		p.Protocol = "IPv4"
		p.Info = "Truncated IPv4 header"
		return
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || ihl > len(data) {
		p.Protocol = "IPv4"
		p.Info = "Invalid IPv4 IHL"
		return
	}
	totalLen := int(binary.BigEndian.Uint16(data[2:4]))
	ttl := data[8]
	proto := data[9]
	p.SrcIP = net.IP(data[12:16]).String()
	p.DstIP = net.IP(data[16:20]).String()
	p.Protocol = "IPv4"
	p.Layers = append(p.Layers, Layer{
		Name: "Internet Protocol Version 4",
		Fields: []Field{
			{Key: "Source IP", Value: p.SrcIP},
			{Key: "Destination IP", Value: p.DstIP},
			{Key: "Header Length", Value: fmt.Sprintf("%d bytes", ihl)},
			{Key: "Total Length", Value: fmt.Sprintf("%d", totalLen)},
			{Key: "TTL", Value: fmt.Sprintf("%d", ttl)},
			{Key: "Protocol", Value: fmt.Sprintf("%d", proto)},
		},
	})
	end := len(data)
	if totalLen >= ihl && totalLen < end {
		end = totalLen
	}
	dissectTransport(p, proto, data[ihl:end])
}

func dissectIPv6(p *Packet, data []byte) {
	if len(data) < 40 {
		p.Protocol = "IPv6"
		p.Info = "Truncated IPv6 header"
		return
	}
	payloadLen := int(binary.BigEndian.Uint16(data[4:6]))
	nextHdr := data[6]
	hopLimit := data[7]
	p.SrcIP = net.IP(data[8:24]).String()
	p.DstIP = net.IP(data[24:40]).String()
	p.Protocol = "IPv6"
	p.Layers = append(p.Layers, Layer{
		Name: "Internet Protocol Version 6",
		Fields: []Field{
			{Key: "Source IP", Value: p.SrcIP},
			{Key: "Destination IP", Value: p.DstIP},
			{Key: "Next Header", Value: fmt.Sprintf("%d", nextHdr)},
			{Key: "Payload Length", Value: fmt.Sprintf("%d", payloadLen)},
			{Key: "Hop Limit", Value: fmt.Sprintf("%d", hopLimit)},
		},
	})
	end := len(data)
	if payloadLen > 0 && 40+payloadLen < end {
		end = 40 + payloadLen
	}
	dissectTransport(p, nextHdr, data[40:end])
}

func dissectTransport(p *Packet, proto byte, data []byte) {
	switch proto {
	case 1:
		dissectICMP(p, data, false)
	case 58:
		dissectICMP(p, data, true)
	case 6:
		dissectTCP(p, data)
	case 17:
		dissectUDP(p, data)
	default:
		p.Info = fmt.Sprintf("IP protocol %d (%d bytes)", proto, len(data))
	}
}

func dissectICMP(p *Packet, data []byte, v6 bool) {
	p.Protocol = "ICMP"
	if v6 {
		p.Protocol = "ICMPv6"
	}
	if len(data) < 4 {
		p.Info = "Truncated ICMP packet"
		return
	}
	typ := data[0]
	code := data[1]
	label := fmt.Sprintf("Type %d Code %d", typ, code)
	if !v6 && typ == 8 {
		label = "Echo (ping) request"
	} else if !v6 && typ == 0 {
		label = "Echo (ping) reply"
	} else if !v6 && typ == 3 {
		label = fmt.Sprintf("Destination unreachable (code %d)", code)
	} else if v6 && typ == 128 {
		label = "Echo (ping) request"
	} else if v6 && typ == 129 {
		label = "Echo (ping) reply"
	}
	p.Info = label
	p.Layers = append(p.Layers, Layer{
		Name: p.Protocol,
		Fields: []Field{
			{Key: "Type", Value: fmt.Sprintf("%d", typ)},
			{Key: "Code", Value: fmt.Sprintf("%d", code)},
			{Key: "Summary", Value: label},
		},
	})
}

func makeStreamKey(proto, aIP string, aPort uint16, bIP string, bPort uint16) string {
	a := fmt.Sprintf("%s:%d", aIP, aPort)
	b := fmt.Sprintf("%s:%d", bIP, bPort)
	if a > b {
		a, b = b, a
	}
	return fmt.Sprintf("%s|%s<->%s", proto, a, b)
}

func dissectTCP(p *Packet, data []byte) {
	p.Protocol = "TCP"
	if len(data) < 20 {
		p.Info = "Truncated TCP header"
		return
	}
	p.SrcPort = binary.BigEndian.Uint16(data[0:2])
	p.DstPort = binary.BigEndian.Uint16(data[2:4])
	seq := binary.BigEndian.Uint32(data[4:8])
	ack := binary.BigEndian.Uint32(data[8:12])
	dataOff := int(data[12]>>4) * 4
	flags := data[13]
	window := binary.BigEndian.Uint16(data[14:16])
	if dataOff < 20 || dataOff > len(data) {
		dataOff = 20
	}
	var fl []string
	if flags&0x02 != 0 {
		fl = append(fl, "SYN")
	}
	if flags&0x10 != 0 {
		fl = append(fl, "ACK")
	}
	if flags&0x08 != 0 {
		fl = append(fl, "PSH")
	}
	if flags&0x01 != 0 {
		fl = append(fl, "FIN")
	}
	if flags&0x04 != 0 {
		fl = append(fl, "RST")
	}
	if flags&0x20 != 0 {
		fl = append(fl, "URG")
	}
	p.Flags = strings.Join(fl, ",")
	p.StreamKey = makeStreamKey("TCP", p.SrcIP, p.SrcPort, p.DstIP, p.DstPort)
	payload := data[dataOff:]
	p.Layers = append(p.Layers, Layer{
		Name: "Transmission Control Protocol",
		Fields: []Field{
			{Key: "Source Port", Value: fmt.Sprintf("%d", p.SrcPort)},
			{Key: "Destination Port", Value: fmt.Sprintf("%d", p.DstPort)},
			{Key: "Flags", Value: p.Flags},
			{Key: "Sequence", Value: fmt.Sprintf("%d", seq)},
			{Key: "Ack", Value: fmt.Sprintf("%d", ack)},
			{Key: "Window", Value: fmt.Sprintf("%d", window)},
			{Key: "Payload Length", Value: fmt.Sprintf("%d bytes", len(payload))},
		},
	})
	p.Info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", p.SrcPort, p.DstPort, p.Flags, seq, ack, window, len(payload))
	if len(payload) > 0 {
		p.PayloadPreview = RedactText(safeASCII(payload))
		if !dissectHTTP(p, payload) && !dissectTLSClientHello(p, payload) {
			if (p.SrcPort == 53 || p.DstPort == 53) && len(payload) > 2 {
				dissectDNS(p, payload[2:])
			}
		}
	}
}

func dissectUDP(p *Packet, data []byte) {
	p.Protocol = "UDP"
	if len(data) < 8 {
		p.Info = "Truncated UDP header"
		return
	}
	p.SrcPort = binary.BigEndian.Uint16(data[0:2])
	p.DstPort = binary.BigEndian.Uint16(data[2:4])
	length := int(binary.BigEndian.Uint16(data[4:6]))
	p.StreamKey = makeStreamKey("UDP", p.SrcIP, p.SrcPort, p.DstIP, p.DstPort)
	payload := data[8:]
	if length >= 8 && length-8 < len(payload) {
		payload = payload[:length-8]
	}
	p.Layers = append(p.Layers, Layer{
		Name: "User Datagram Protocol",
		Fields: []Field{
			{Key: "Source Port", Value: fmt.Sprintf("%d", p.SrcPort)},
			{Key: "Destination Port", Value: fmt.Sprintf("%d", p.DstPort)},
			{Key: "Length", Value: fmt.Sprintf("%d bytes", length)},
		},
	})
	p.Info = fmt.Sprintf("%d → %d Len=%d", p.SrcPort, p.DstPort, len(payload))
	if len(payload) > 0 {
		p.PayloadPreview = RedactText(safeASCII(payload))
		if p.SrcPort == 53 || p.DstPort == 53 || p.SrcPort == 5353 || p.DstPort == 5353 {
			dissectDNS(p, payload)
		}
	}
}

func dissectDNS(p *Packet, data []byte) {
	if len(data) < 12 {
		return
	}
	txID := binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	isResp := (flags & 0x8000) != 0
	qdCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))
	off := 12
	var qName string
	var qType uint16
	if qdCount > 0 && off < len(data) {
		qName, off = readDNSName(data, off, 0)
		if off+4 <= len(data) {
			qType = binary.BigEndian.Uint16(data[off : off+2])
		}
	}
	p.Protocol = "DNS"
	kind := "Standard query"
	if isResp {
		kind = fmt.Sprintf("Standard query response (%d ans)", anCount)
	}
	qt := dnsTypeName(qType)
	if qName != "" {
		p.Info = fmt.Sprintf("%s 0x%04x %s %s", kind, txID, qt, qName)
	} else {
		p.Info = fmt.Sprintf("%s 0x%04x", kind, txID)
	}
	p.Layers = append(p.Layers, Layer{
		Name: "Domain Name System",
		Fields: []Field{
			{Key: "Transaction ID", Value: fmt.Sprintf("0x%04x", txID)},
			{Key: "Type", Value: kind},
			{Key: "Query Name", Value: qName},
			{Key: "Query Type", Value: qt},
			{Key: "Questions", Value: fmt.Sprintf("%d", qdCount)},
			{Key: "Answers", Value: fmt.Sprintf("%d", anCount)},
		},
	})
}

func readDNSName(msg []byte, offset, depth int) (string, int) {
	if depth > 8 || offset >= len(msg) {
		return "", offset
	}
	var labels []string
	cur := offset
	jumped := false
	next := offset
	for cur < len(msg) {
		n := int(msg[cur])
		if n == 0 {
			if !jumped {
				next = cur + 1
			}
			break
		}
		if n&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3fff)
			if !jumped {
				next = cur + 2
				jumped = true
			}
			tail, _ := readDNSName(msg, ptr, depth+1)
			if tail != "" {
				labels = append(labels, tail)
			}
			break
		}
		cur++
		if cur+n > len(msg) {
			break
		}
		labels = append(labels, string(msg[cur:cur+n]))
		cur += n
		if !jumped {
			next = cur
		}
	}
	return strings.Join(labels, "."), next
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func dissectHTTP(p *Packet, payload []byte) bool {
	if len(payload) < 8 {
		return false
	}
	s := string(payload)
	if len(s) > MaxPayloadSaved {
		s = s[:MaxPayloadSaved]
	}
	prefixes := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1."}
	ok := false
	for _, pf := range prefixes {
		if strings.HasPrefix(s, pf) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	s = RedactText(s)
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	first := strings.TrimSpace(lines[0])
	fields := []Field{{Key: "Start Line", Value: first}}
	for _, ln := range lines[1:] {
		if ln == "" {
			break
		}
		k, v, found := strings.Cut(ln, ":")
		if found {
			fields = append(fields, Field{Key: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
		}
	}
	p.Protocol = "HTTP"
	p.Info = first
	p.HexDump = formatHexDump([]byte(s))
	p.Layers = append(p.Layers, Layer{Name: "Hypertext Transfer Protocol", Fields: fields})
	return true
}

func dissectTLSClientHello(p *Packet, payload []byte) bool {
	// TLS record: 0x16 (Handshake), version 0x03 0x00..0x04, len(2), handshake type 0x01 (ClientHello)
	if len(payload) < 43 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
		return false
	}
	recVer := fmt.Sprintf("0x%02x%02x", payload[1], payload[2])
	sni := extractTLSSNI(payload[5:])
	p.Protocol = "TLS"
	p.Info = "Client Hello"
	if sni != "" {
		p.Info = "Client Hello (SNI=" + sni + ")"
	}
	fields := []Field{
		{Key: "Content Type", Value: "Handshake (22)"},
		{Key: "Record Version", Value: recVer},
		{Key: "Handshake Type", Value: "Client Hello (1)"},
	}
	if sni != "" {
		fields = append(fields, Field{Key: "Server Name (SNI)", Value: sni})
	}
	p.Layers = append(p.Layers, Layer{Name: "Transport Layer Security", Fields: fields})
	return true
}

func extractTLSSNI(hs []byte) string {
	// handshake hdr (4) + version (2) + random (32) = 38 bytes
	if len(hs) < 39 {
		return ""
	}
	off := 38
	sessLen := int(hs[off])
	off += 1 + sessLen
	if off+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	if off+1 > len(hs) {
		return ""
	}
	compLen := int(hs[off])
	off += 1 + compLen
	if off+2 > len(hs) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(hs[off : off+2])
		extLen := int(binary.BigEndian.Uint16(hs[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		if extType == 0 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
			if 2+listLen <= extLen && hs[off+2] == 0 {
				nameLen := int(binary.BigEndian.Uint16(hs[off+3 : off+5]))
				if 5+nameLen <= extLen {
					return string(hs[off+5 : off+5+nameLen])
				}
			}
		}
		off += extLen
	}
	return ""
}

func safeASCII(b []byte) string {
	if len(b) > MaxPayloadSaved {
		b = b[:MaxPayloadSaved]
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func formatHexDump(b []byte) string {
	if len(b) > MaxPayloadSaved {
		b = b[:MaxPayloadSaved]
	}
	return hex.Dump(b)
}

// ComputeStats calculates protocol hierarchy, top talkers, conversations, and endpoints.
func ComputeStats(pkts []Packet) Stats {
	protoMap := map[string]*CountItem{}
	talkMap := map[string]*CountItem{}
	type convAgg struct {
		item  ConvItem
		ports map[uint16]bool
		first time.Time
		last  time.Time
	}
	convMap := map[string]*convAgg{}
	type epAgg struct {
		item   EndpointItem
		protos map[string]bool
	}
	epMap := map[string]*epAgg{}

	var totalBytes int64
	for _, p := range pkts {
		totalBytes += int64(p.Length)
		if protoMap[p.Protocol] == nil {
			protoMap[p.Protocol] = &CountItem{Label: p.Protocol}
		}
		protoMap[p.Protocol].Count++
		protoMap[p.Protocol].Bytes += int64(p.Length)
		if p.SrcIP != "" {
			if talkMap[p.SrcIP] == nil {
				talkMap[p.SrcIP] = &CountItem{Label: p.SrcIP}
			}
			talkMap[p.SrcIP].Count++
			talkMap[p.SrcIP].Bytes += int64(p.Length)
			if epMap[p.SrcIP] == nil {
				epMap[p.SrcIP] = &epAgg{item: EndpointItem{IP: p.SrcIP}, protos: map[string]bool{}}
			}
			epMap[p.SrcIP].item.PacketsSent++
			epMap[p.SrcIP].item.BytesSent += int64(p.Length)
			epMap[p.SrcIP].protos[p.Protocol] = true
		}
		if p.DstIP != "" {
			if epMap[p.DstIP] == nil {
				epMap[p.DstIP] = &epAgg{item: EndpointItem{IP: p.DstIP}, protos: map[string]bool{}}
			}
			epMap[p.DstIP].item.PacketsRecv++
			epMap[p.DstIP].item.BytesRecv += int64(p.Length)
			epMap[p.DstIP].protos[p.Protocol] = true
		}
		if p.SrcIP != "" && p.DstIP != "" {
			a, b := p.SrcIP, p.DstIP
			if a > b {
				a, b = b, a
			}
			k := fmt.Sprintf("%s|%s|%s", a, b, p.Protocol)
			if convMap[k] == nil {
				convMap[k] = &convAgg{
					item:  ConvItem{Src: a, Dst: b, Protocol: p.Protocol},
					ports: map[uint16]bool{},
					first: p.Timestamp,
					last:  p.Timestamp,
				}
			}
			ca := convMap[k]
			ca.item.Packets++
			ca.item.Bytes += int64(p.Length)
			if p.DstPort > 0 {
				ca.ports[p.DstPort] = true
			}
			if !p.Timestamp.IsZero() && (ca.first.IsZero() || p.Timestamp.Before(ca.first)) {
				ca.first = p.Timestamp
			}
			if !p.Timestamp.IsZero() && p.Timestamp.After(ca.last) {
				ca.last = p.Timestamp
			}
		}
	}
	protos := make([]CountItem, 0, len(protoMap))
	for _, v := range protoMap {
		protos = append(protos, *v)
	}
	sort.Slice(protos, func(i, j int) bool { return protos[i].Count > protos[j].Count })
	talkers := make([]CountItem, 0, len(talkMap))
	for _, v := range talkMap {
		talkers = append(talkers, *v)
	}
	sort.Slice(talkers, func(i, j int) bool { return talkers[i].Count > talkers[j].Count })
	if len(talkers) > 10 {
		talkers = talkers[:10]
	}
	convs := make([]ConvItem, 0, len(convMap))
	for _, ca := range convMap {
		if len(ca.ports) > 0 {
			pts := make([]int, 0, len(ca.ports))
			for pt := range ca.ports {
				pts = append(pts, int(pt))
			}
			sort.Ints(pts)
			if len(pts) > 8 {
				pts = pts[:8]
			}
			for _, pt := range pts {
				ca.item.Ports = append(ca.item.Ports, uint16(pt))
			}
		}
		if !ca.first.IsZero() {
			ca.item.FirstSeen = ca.first.UTC().Format(time.RFC3339)
		}
		if !ca.last.IsZero() {
			ca.item.LastSeen = ca.last.UTC().Format(time.RFC3339)
		}
		convs = append(convs, ca.item)
	}
	sort.Slice(convs, func(i, j int) bool { return convs[i].Packets > convs[j].Packets })
	if len(convs) > 50 {
		convs = convs[:50]
	}
	eps := make([]EndpointItem, 0, len(epMap))
	for _, ea := range epMap {
		pr := make([]string, 0, len(ea.protos))
		for name := range ea.protos {
			pr = append(pr, name)
		}
		sort.Strings(pr)
		ea.item.Protocols = pr
		eps = append(eps, ea.item)
	}
	sort.Slice(eps, func(i, j int) bool {
		return (eps[i].PacketsSent + eps[i].PacketsRecv) > (eps[j].PacketsSent + eps[j].PacketsRecv)
	})
	if len(eps) > 50 {
		eps = eps[:50]
	}
	return Stats{
		TotalPackets:  len(pkts),
		TotalBytes:    totalBytes,
		Protocols:     protos,
		TopTalkers:    talkers,
		Conversations: convs,
		Endpoints:     eps,
	}
}

// BuildStream reassembles redacted ASCII payload previews for a TCP/UDP StreamKey.
func BuildStream(pkts []Packet, streamKey string) StreamSummary {
	var res StreamSummary
	res.Key = streamKey
	var sb strings.Builder
	for _, p := range pkts {
		if p.StreamKey != streamKey {
			continue
		}
		if res.Packets == 0 {
			res.Src = fmt.Sprintf("%s:%d", p.SrcIP, p.SrcPort)
			res.Dst = fmt.Sprintf("%s:%d", p.DstIP, p.DstPort)
			res.Proto = p.Protocol
		}
		res.Packets++
		res.Bytes += int64(p.Length)
		if p.PayloadPreview != "" {
			fmt.Fprintf(&sb, "[#%d %s:%d -> %s:%d]\n%s\n\n", p.Index, p.SrcIP, p.SrcPort, p.DstIP, p.DstPort, p.PayloadPreview)
		}
	}
	res.Text = sb.String()
	return res
}

// WritePCAP serializes raw Ethernet frames as classic little-endian PCAP bytes.
func WritePCAP(linkType uint32, frames []RawFrame) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], linkType)
	buf.Write(hdr)
	rec := make([]byte, 16)
	for _, f := range frames {
		ts := f.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		binary.LittleEndian.PutUint32(rec[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(rec[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(f.Data)))
		orig := f.OrigLen
		if orig == 0 {
			orig = len(f.Data)
		}
		binary.LittleEndian.PutUint32(rec[12:16], uint32(orig))
		buf.Write(rec)
		buf.Write(f.Data)
	}
	return buf.Bytes()
}

// GenerateSamplePCAP builds a benign synthetic lab capture demonstrating ARP, DNS, HTTP (with redacted header), TLS SNI, ICMP, and a multi-port SYN probe.
func GenerateSamplePCAP() []byte {
	base := time.Now().UTC().Add(-2 * time.Minute)
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x02}
	var frames []RawFrame
	add := func(offsetMs int, data []byte) {
		frames = append(frames, RawFrame{Timestamp: base.Add(time.Duration(offsetMs) * time.Millisecond), LinkType: LinkEthernet, Data: data})
	}
	// 1. ARP Request & Reply
	add(0, buildEthARP(srcMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 1, srcMAC, "192.0.2.10", net.HardwareAddr{0, 0, 0, 0, 0, 0}, "192.0.2.20"))
	add(2, buildEthARP(dstMAC, srcMAC, 2, dstMAC, "192.0.2.20", srcMAC, "192.0.2.10"))
	// 2. DNS query/response
	add(20, buildEthUDP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.53", 53100, 53, buildDNSQuery("app.lab.local", false)))
	add(25, buildEthUDP(dstMAC, srcMAC, "192.0.2.53", "192.0.2.10", 53, 53100, buildDNSQuery("app.lab.local", true)))
	// 3. TCP handshake + HTTP GET (with secret header that MUST be redacted) + 200 OK
	add(50, buildEthTCP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.20", 49152, 80, 0x02, 1000, 0, nil))
	add(52, buildEthTCP(dstMAC, srcMAC, "192.0.2.20", "192.0.2.10", 80, 49152, 0x12, 2000, 1001, nil))
	add(54, buildEthTCP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.20", 49152, 80, 0x10, 1001, 2001, nil))
	httpReq := "GET /api/health HTTP/1.1\r\nHost: app.lab.local\r\nAuthorization: Bearer lab-demo-secret-token\r\nUser-Agent: ARES-Lab/1.0\r\n\r\n"
	add(60, buildEthTCP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.20", 49152, 80, 0x18, 1001, 2001, []byte(httpReq)))
	httpResp := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: session=demo-cookie-value\r\n\r\n{\"ok\":true,\"lab\":true}"
	add(68, buildEthTCP(dstMAC, srcMAC, "192.0.2.20", "192.0.2.10", 80, 49152, 0x18, 2001, uint32(1001+len(httpReq)), []byte(httpResp)))
	// 4. TLS Client Hello with SNI api.lab.local
	add(100, buildEthTCP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.20", 49160, 443, 0x18, 500, 600, buildTLSClientHello("api.lab.local")))
	// 5. ICMP echo request & reply
	add(130, buildEthICMP(srcMAC, dstMAC, "192.0.2.10", "192.0.2.20", 8))
	add(134, buildEthICMP(dstMAC, srcMAC, "192.0.2.20", "192.0.2.10", 0))
	// 6. Benign synthetic SYN scan burst from 198.51.100.77 across 12 ports (triggers SIEM port-scan rule!)
	ports := []uint16{21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 8080}
	for i, port := range ports {
		add(200+i*15, buildEthTCP(srcMAC, dstMAC, "198.51.100.77", "192.0.2.20", uint16(55000+i), port, 0x02, uint32(100+i), 0, nil))
	}
	return WritePCAP(LinkEthernet, frames)
}

// PacketsToPCAP re-exports synthetic summary frames? No — ExportPCAP stores raw frames?
// We also add ExportPCAP helper when raw frames exist; otherwise generate safe Ethernet/IPv4/TCP/UDP/Payload export metadata.
func ExportSummaryPCAP(pkts []Packet) []byte {
	var frames []RawFrame
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	for _, p := range pkts {
		if p.SrcIP == "" || p.DstIP == "" || net.ParseIP(p.SrcIP).To4() == nil || net.ParseIP(p.DstIP).To4() == nil {
			continue
		}
		payload := []byte(p.PayloadPreview)
		var frame []byte
		switch strings.ToUpper(p.Protocol) {
		case "ARP":
			frame = buildEthARP(srcMAC, dstMAC, 1, srcMAC, p.SrcIP, dstMAC, p.DstIP)
		case "ICMP":
			frame = buildEthICMP(srcMAC, dstMAC, p.SrcIP, p.DstIP, 8)
		case "UDP", "DNS":
			frame = buildEthUDP(srcMAC, dstMAC, p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, payload)
		default:
			var flags byte
			if strings.Contains(p.Flags, "SYN") {
				flags |= 0x02
			}
			if strings.Contains(p.Flags, "ACK") {
				flags |= 0x10
			}
			if strings.Contains(p.Flags, "PSH") {
				flags |= 0x08
			}
			if strings.Contains(p.Flags, "FIN") {
				flags |= 0x01
			}
			if strings.Contains(p.Flags, "RST") {
				flags |= 0x04
			}
			frame = buildEthTCP(srcMAC, dstMAC, p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, flags, 1, 1, payload)
		}
		frames = append(frames, RawFrame{Timestamp: p.Timestamp, LinkType: LinkEthernet, OrigLen: p.Length, Data: frame})
	}
	return WritePCAP(LinkEthernet, frames)
}

func buildEthHeader(src, dst net.HardwareAddr, ethType uint16) []byte {
	b := make([]byte, 14)
	copy(b[0:6], dst)
	copy(b[6:12], src)
	binary.BigEndian.PutUint16(b[12:14], ethType)
	return b
}

func buildIPv4Header(src, dst string, proto byte, payloadLen int) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+payloadLen))
	b[8] = 64
	b[9] = proto
	copy(b[12:16], net.ParseIP(src).To4())
	copy(b[16:20], net.ParseIP(dst).To4())
	return b
}

func buildEthARP(ethSrc, ethDst net.HardwareAddr, op uint16, sha net.HardwareAddr, spa string, tha net.HardwareAddr, tpa string) []byte {
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], 0x0800)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], op)
	copy(arp[8:14], sha)
	copy(arp[14:18], net.ParseIP(spa).To4())
	copy(arp[18:24], tha)
	copy(arp[24:28], net.ParseIP(tpa).To4())
	return append(buildEthHeader(ethSrc, ethDst, 0x0806), arp...)
}

func buildEthICMP(ethSrc, ethDst net.HardwareAddr, src, dst string, typ byte) []byte {
	icmp := []byte{typ, 0, 0, 0, 0, 1, 0, 1}
	out := buildEthHeader(ethSrc, ethDst, 0x0800)
	out = append(out, buildIPv4Header(src, dst, 1, len(icmp))...)
	return append(out, icmp...)
}

func buildEthUDP(ethSrc, ethDst net.HardwareAddr, src, dst string, sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	out := buildEthHeader(ethSrc, ethDst, 0x0800)
	out = append(out, buildIPv4Header(src, dst, 17, len(u)+len(payload))...)
	out = append(out, u...)
	return append(out, payload...)
}

func buildEthTCP(ethSrc, ethDst net.HardwareAddr, src, dst string, sport, dport uint16, flags byte, seq, ack uint32, payload []byte) []byte {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:2], sport)
	binary.BigEndian.PutUint16(t[2:4], dport)
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 0x50
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 64240)
	out := buildEthHeader(ethSrc, ethDst, 0x0800)
	out = append(out, buildIPv4Header(src, dst, 6, len(t)+len(payload))...)
	out = append(out, t...)
	return append(out, payload...)
}

func buildDNSQuery(name string, resp bool) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x12, 0x34})
	if resp {
		b.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	} else {
		b.Write([]byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	}
	for _, lbl := range strings.Split(name, ".") {
		b.WriteByte(byte(len(lbl)))
		b.WriteString(lbl)
	}
	b.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01})
	if resp {
		b.Write([]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 20})
	}
	return b.Bytes()
}

func buildTLSClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	var ext bytes.Buffer
	// extension type 0x0000 (server_name)
	ext.Write([]byte{0x00, 0x00})
	_ = binary.Write(&ext, binary.BigEndian, uint16(5+len(sniBytes)))
	_ = binary.Write(&ext, binary.BigEndian, uint16(3+len(sniBytes)))
	ext.WriteByte(0x00) // host_name
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sniBytes)))
	ext.Write(sniBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 legacy version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0)              // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})
	extData := ext.Bytes()
	_ = binary.Write(&body, binary.BigEndian, uint16(len(extData)))
	body.Write(extData)

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	bLen := body.Len()
	hs.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}
