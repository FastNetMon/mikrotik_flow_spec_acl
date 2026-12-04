package main

import (
	"strings"
	"testing"

	"github.com/fastnetmon/fastnetmon-go"
)

const testAttackUUID = "c9493972-0ec6-411c-86df-1dbaa6df331f"

func TestFlowSpecRuleToFirewallCommandAdd(t *testing.T) {
	tests := []struct {
		name    string
		rule    fastnetmon.FlowSpecRule
		want    string
		wantErr string
	}{
		{
			name: "IPv4 TCP",
			rule: fastnetmon.FlowSpecRule{
				ActionType: "discard", SourcePrefix: "198.51.100.77/32", DestinationPrefix: "192.0.2.1/32",
				Protocols: []string{"tcp"}, SourcePorts: []uint{443}, DestinationPorts: []uint{56226},
			},
			want: "/ip firewall raw add chain=fastnetmon action=drop comment=" + testAttackUUID + " src-address=198.51.100.77/32 dst-address=192.0.2.1/32 protocol=tcp src-port=443 dst-port=56226",
		},
		{
			name: "IPv6 UDP multiple ports",
			rule: fastnetmon.FlowSpecRule{
				ActionType: "discard", DestinationPrefix: "2001:db8::1/128",
				Protocols: []string{"udp"}, SourcePorts: []uint{123, 53}, DestinationPorts: []uint{443, 80},
			},
			want: "/ipv6 firewall raw add chain=fastnetmon action=drop comment=" + testAttackUUID + " dst-address=2001:db8::1/128 protocol=udp src-port=53,123 dst-port=80,443",
		},
		{
			name: "IPv6 source only",
			rule: fastnetmon.FlowSpecRule{ActionType: "discard", SourcePrefix: "2001:db8::/64"},
			want: "/ipv6 firewall raw add chain=fastnetmon action=drop comment=" + testAttackUUID + " src-address=2001:db8::/64",
		},
		{
			name: "IPv4 destination only",
			rule: fastnetmon.FlowSpecRule{ActionType: "discard", DestinationPrefix: "192.0.2.0/24"},
			want: "/ip firewall raw add chain=fastnetmon action=drop comment=" + testAttackUUID + " dst-address=192.0.2.0/24",
		},
		{
			name:    "invalid source prefix",
			rule:    fastnetmon.FlowSpecRule{ActionType: "discard", SourcePrefix: "192.0.2.1/33"},
			wantErr: "invalid source prefix",
		},
		{
			name:    "invalid destination prefix",
			rule:    fastnetmon.FlowSpecRule{ActionType: "discard", DestinationPrefix: "2001:db8::1/129"},
			wantErr: "invalid destination prefix",
		},
		{
			name:    "mixed IP families",
			rule:    fastnetmon.FlowSpecRule{ActionType: "discard", SourcePrefix: "192.0.2.1/32", DestinationPrefix: "2001:db8::1/128"},
			wantErr: "IPv4 but ipv6 ACL requested",
		},
		{
			name:    "unsupported action",
			rule:    fastnetmon.FlowSpecRule{ActionType: "rate-limit", DestinationPrefix: "192.0.2.1/32"},
			wantErr: "unsupported action type",
		},
		{
			name:    "multiple protocols",
			rule:    fastnetmon.FlowSpecRule{ActionType: "discard", DestinationPrefix: "192.0.2.1/32", Protocols: []string{"tcp", "udp"}},
			wantErr: "multiple protocols specified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := flowSpecRuleToFirewallCommandAdd(tt.rule, testAttackUUID, "fastnetmon")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
				if got != "" {
					t.Errorf("unexpected command on error: %q", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Ignore insignificant whitespace between command arguments.
			if strings.Join(strings.Fields(got), " ") != tt.want {
				t.Errorf("command mismatch:\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}

func TestFlowSpecRuleToFirewallCommandRemove(t *testing.T) {
	tests := []struct {
		name  string
		rule  fastnetmon.FlowSpecRule
		chain string
		want  string
	}{
		{
			name:  "IPv4",
			rule:  fastnetmon.FlowSpecRule{ActionType: "discard", SourcePrefix: "198.51.100.77/32", DestinationPrefix: "192.0.2.1/32", Protocols: []string{"tcp"}, SourcePorts: []uint{443}},
			chain: "fastnetmon",
			want:  "/ip firewall raw remove [find where chain=fastnetmon and comment=" + testAttackUUID + "]",
		},
		{
			name:  "IPv6 destination",
			rule:  fastnetmon.FlowSpecRule{DestinationPrefix: "2001:db8::1/128"},
			chain: "fastnetmon",
			want:  "/ipv6 firewall raw remove [find where chain=fastnetmon and comment=" + testAttackUUID + "]",
		},
		{
			name:  "IPv6 source and custom chain",
			rule:  fastnetmon.FlowSpecRule{SourcePrefix: "2001:db8::/64"},
			chain: "fnm-test",
			want:  "/ipv6 firewall raw remove [find where chain=fnm-test and comment=" + testAttackUUID + "]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := flowSpecRuleToFirewallCommandRemove(tt.rule, testAttackUUID, tt.chain)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("command mismatch:\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}
