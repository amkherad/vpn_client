package rules

import (
	"context"
	"net/netip"
	"testing"

	"vpn_client/routing"
)

type resolverStub struct{ addresses []netip.Addr }

func (r resolverStub) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addresses, nil
}

func TestSelectorUsesInboundDomainAndPriority(t *testing.T) {
	selector, err := NewSelector("direct", []Route{
		{ID: "global", OutboundID: "global-out", Priority: 100, Enabled: true, Filters: []FilterSpec{{Type: FilterDomain, Value: "example.com"}}},
		{ID: "specific", InboundID: "proxy-a", OutboundID: "ssh", Priority: 5, Enabled: true, Filters: []FilterSpec{{Type: FilterDomain, Value: "example.com"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		inbound string
		host    string
		want    string
	}{
		{"proxy-a", "www.example.com", "global-out"},
		{"proxy-b", "example.com", "global-out"},
		{"proxy-a", "notexample.com", "direct"},
	} {
		got, err := selector.Select(context.Background(), routing.RouteContext{InboundID: test.inbound, Destination: routing.Destination{Network: "tcp", Host: test.host, Port: 443}})
		if err != nil || got.OutboundID != test.want {
			t.Errorf("Select(%q, %q) = %#v, %v, want %q", test.inbound, test.host, got, err, test.want)
		}
	}
}

func TestSelectorFallsBackAfterNonMatchingHigherPriorityRule(t *testing.T) {
	selector, err := NewSelector("direct", []Route{
		{OutboundID: "high", Priority: 20, Enabled: true, Filters: []FilterSpec{{Type: FilterDomain, Value: "example.com"}}},
		{OutboundID: "low", Priority: -20, Enabled: true, Filters: []FilterSpec{{Type: FilterDomain, Value: "google.com"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := selector.Select(context.Background(), routing.RouteContext{Destination: routing.Destination{Host: "mail.google.com"}})
	if err != nil || got.OutboundID != "low" {
		t.Fatalf("Select() = %#v, %v, want low", got, err)
	}
}

func TestIPCIDRMatchesLiteralAndResolvedDomain(t *testing.T) {
	resolver := resolverStub{addresses: []netip.Addr{netip.MustParseAddr("192.168.0.12")}}
	compiler := StandardCompiler{Resolver: resolver}
	filter, err := compiler.Compile(FilterSpec{Type: FilterIPCIDR, Value: "192.168.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"192.168.0.99", "router.example"} {
		matched, err := filter.Match(context.Background(), routing.Destination{Host: host})
		if err != nil || !matched {
			t.Errorf("Match(%q) = %v, %v, want true", host, matched, err)
		}
	}
	matched, err := filter.Match(context.Background(), routing.Destination{Host: "10.0.0.1"})
	if err != nil || matched {
		t.Fatalf("nonmatching literal = %v, %v", matched, err)
	}
}

func TestDomainNormalizationAndSubdomains(t *testing.T) {
	filter, err := (StandardCompiler{}).Compile(FilterSpec{Type: FilterDomain, Value: "Google.COM."})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"google.com", "mail.google.com"} {
		matched, err := filter.Match(context.Background(), routing.Destination{Host: host})
		if err != nil || !matched {
			t.Errorf("Match(%q) = %v, %v, want true", host, matched, err)
		}
	}
	matched, _ := filter.Match(context.Background(), routing.Destination{Host: "evilgoogle.com"})
	if matched {
		t.Fatal("domain suffix without a label boundary matched")
	}
}

func TestSelectorRejectsInvalidFilters(t *testing.T) {
	for _, spec := range []FilterSpec{{Type: FilterDomain, Value: "https://example.com"}, {Type: FilterIPCIDR, Value: "999.0.0.1"}, {Type: "future", Value: "x"}} {
		if _, err := NewSelector("direct", []Route{{OutboundID: "out", Enabled: true, Filters: []FilterSpec{spec}}}, nil); err == nil {
			t.Errorf("expected invalid filter %q to fail", spec.Type)
		}
	}
}
