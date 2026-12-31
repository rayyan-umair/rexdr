/*
rexdr - DNS Behavioral Intelligence Engine
sniffer/lookups_test.go - One lookup, one event, for the client that asked

Author  : Rayyan Umair
Date    : 2026-12-30
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR platform. ---
*/

package main

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func dnsPacket(t *testing.T, src, dst string, answer bool, code layers.DNSResponseCode) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	if answer {
		udp.SrcPort, udp.DstPort = 53, 40000
	}
	_ = udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{ID: 7, QR: answer, ResponseCode: code,
		Questions: []layers.DNSQuestion{{Name: []byte("abc.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, dns); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}

func TestLookupIsOneEventForTheClient(t *testing.T) {
	var events []map[string]interface{}
	l := newLookups(func(e map[string]interface{}) { events = append(events, e) })
	now := time.Now()
	processPacket(dnsPacket(t, "10.0.0.5", "10.0.0.1", false, 0), l, now)
	processPacket(dnsPacket(t, "10.0.0.5", "10.0.0.1", false, 0), l, now) // retransmitted
	processPacket(dnsPacket(t, "10.0.0.1", "10.0.0.5", true, layers.DNSResponseCodeNXDomain), l, now)
	l.expire(now.Add(time.Minute))
	if len(events) != 1 || events[0]["source_ip"] != "10.0.0.5" || events[0]["response_code"] != "NXDOMAIN" {
		t.Fatalf("want one NXDOMAIN lookup by 10.0.0.5, got %v", events)
	}
}

func TestUnansweredQuestionIsReported(t *testing.T) {
	var events []map[string]interface{}
	l := newLookups(func(e map[string]interface{}) { events = append(events, e) })
	now := time.Now()
	processPacket(dnsPacket(t, "10.0.0.5", "10.0.0.1", false, 0), l, now)
	l.expire(now.Add(time.Second))
	if len(events) != 0 {
		t.Fatal("reported before the timeout")
	}
	l.expire(now.Add(answerTimeout))
	if len(events) != 1 || events[0]["response_code"] != noResponse {
		t.Fatalf("want one unanswered lookup, got %v", events)
	}
}
