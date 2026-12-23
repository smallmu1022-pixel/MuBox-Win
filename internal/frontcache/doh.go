package frontcache

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// dohLookup builds a DNS-over-HTTPS A-record lookup against a fixed
// resolver IP (no bootstrap DNS needed to reach it).
func dohLookup(serverIP string) LookupFunc {
	return func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		query, err := buildDNSQuery(host)
		if err != nil {
			return nil, 0, err
		}
		url := "https://" + serverIP + "/dns-query"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(query))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		client := &http.Client{Timeout: RaceTimeout}
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, 0, fmt.Errorf("DoH %s HTTP %d", serverIP, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return nil, 0, err
		}
		return parseDNSAnswers(body)
	}
}

func buildDNSQuery(host string) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return nil, fmt.Errorf("域名无效")
	}
	var buf bytes.Buffer
	header := []byte{0x4d, 0x75, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	buf.Write(header)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("域名无效")
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01}) // A, IN
	return buf.Bytes(), nil
}

// parseDNSAnswers extracts A records and the smallest answer TTL
// from a DNS response message. The TTL matters: airport domains
// rotate IPs on short TTLs, and caching past it pinned stale IPs
// (Liu log 2026-12-23 #112).
func parseDNSAnswers(msg []byte) ([]net.IP, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, fmt.Errorf("DNS 响应过短")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	skipName := func() error {
		for {
			if off >= len(msg) {
				return fmt.Errorf("DNS 响应截断")
			}
			l := int(msg[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xc0 == 0xc0 {
				off += 2
				return nil
			}
			off += 1 + l
		}
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, 0, err
		}
		off += 4
	}
	var ips []net.IP
	var minTTL time.Duration
	for i := 0; i < an; i++ {
		if err := skipName(); err != nil {
			return nil, 0, err
		}
		if off+10 > len(msg) {
			return nil, 0, fmt.Errorf("DNS 响应截断")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := time.Duration(binary.BigEndian.Uint32(msg[off+4:off+8])) * time.Second
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, 0, fmt.Errorf("DNS 响应截断")
		}
		if rtype == 1 && rdlen == 4 {
			ips = append(ips, net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3]))
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		}
		off += rdlen
	}
	if len(ips) == 0 {
		return nil, 0, fmt.Errorf("DNS 无 A 记录")
	}
	return ips, minTTL, nil
}
