package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Batch 3: MTU auto-probe must preserve 1400 on a standard
// 1500 link, adapt down on PPPoE, ignore our own TUN/loopback/
// down interfaces, and fall back to 1400 with nothing usable.
func TestChooseAutoTunMTU(t *testing.T) {
	cases := []struct {
		name   string
		ifaces []ifaceMTU
		want   int
		iface  string
	}{
		{"standard ethernet", []ifaceMTU{{"以太网", 1500, true, false}}, 1400, "以太网"},
		{"pppoe", []ifaceMTU{{"以太网", 1492, true, false}}, 1392, "以太网"},
		{"jumbo capped", []ifaceMTU{{"以太网", 9000, true, false}}, 1500, "以太网"},
		{"small link floored", []ifaceMTU{{"Wi-Fi", 1300, true, false}}, 1280, "Wi-Fi"},
		{"own tun ignored", []ifaceMTU{
			{"MuBox", 1400, true, false}, {"以太网", 1500, true, false},
		}, 1400, "以太网"},
		{"loopback and down ignored", []ifaceMTU{
			{"Loopback", 65536, true, true}, {"以太网 2", 1500, false, false},
		}, 1400, ""},
		{"none", nil, 1400, ""},
		{"largest wins", []ifaceMTU{
			{"Wi-Fi", 1400, true, false}, {"以太网", 1500, true, false},
		}, 1400, "以太网"},
	}
	for _, c := range cases {
		got, iface := chooseAutoTunMTU(c.ifaces)
		if got != c.want || iface != c.iface {
			t.Errorf("%s: got %d/%q want %d/%q", c.name, got, iface, c.want, c.iface)
		}
	}
}

func TestRecommendFront(t *testing.T) {
	if got := recommendFront(nil); got != "" {
		t.Errorf("empty must recommend nothing, got %q", got)
	}
	if got := recommendFront([]FrontBandwidthResult{
		{Name: "JP01", Error: "timeout"}, {Name: "JP02", Error: "样本太小"},
	}); got != "" {
		t.Errorf("all-failed must recommend nothing, got %q", got)
	}
	// The rate-limited front loses to the healthy one; a failed
	// front with a stale rate never wins.
	got := recommendFront([]FrontBandwidthResult{
		{Name: "限速JP", Mbps: 18.5},
		{Name: "坏JP", Mbps: 999, Error: "timeout"},
		{Name: "健康JP", Mbps: 320.2},
	})
	if got != "健康JP" {
		t.Errorf("recommend = %q, want 健康JP", got)
	}
}

func TestMeasureDownload(t *testing.T) {
	payload := strings.Repeat("x", 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()
	n, elapsed, err := measureDownload(srv.Client(), srv.URL, 8<<20)
	if err != nil || n != 1<<20 || elapsed <= 0 {
		t.Fatalf("measure = %d bytes %v err=%v", n, elapsed, err)
	}
	if mbpsOf(n, elapsed) <= 0 || mbpsOf(0, time.Second) != 0 || mbpsOf(100, 0) != 0 {
		t.Fatal("mbpsOf boundary wrong")
	}
	// Tiny sample is an error, never a fabricated rate.
	tiny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer tiny.Close()
	if _, _, err := measureDownload(tiny.Client(), tiny.URL, 8<<20); err == nil {
		t.Fatal("tiny sample must error")
	}
	// Non-200 is an error.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	if _, _, err := measureDownload(bad.Client(), bad.URL, 8<<20); err == nil {
		t.Fatal("HTTP 502 must error")
	}
}

// Connection reuse: two requests over the shared clash pool
// (with drained bodies, as every call site now does) must ride
// ONE TCP connection, not two.
func TestSharedPoolReusesConnection(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"now":"front"}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	client := clashHTTPClient(2 * time.Second)
	for i := 0; i < 2; i++ {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		drainClose(resp.Body, 4096)
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("shared pool opened %d connections for 2 requests, want 1", got)
	}
	// The per-port proxy pool is stable per port, distinct
	// across ports.
	if proxyTransport(2080) != proxyTransport(2080) {
		t.Fatal("proxyTransport must return the same pool per port")
	}
	if proxyTransport(2080) == proxyTransport(2081) {
		t.Fatal("proxyTransport must not share pools across ports")
	}
}
