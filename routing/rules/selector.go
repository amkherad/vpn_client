// Package rules implements destination-filtered route selection. It depends on
// the transport-neutral routing models and has no inbound or outbound plugins.
package rules

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/net/idna"
	"vpn_client/routing"
)

const (
	FilterDomain = "domain"
	FilterIPCIDR = "ip_cidr"
)

// FilterSpec is the serializable form of a destination filter.
type FilterSpec struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Route is a transport-neutral routing rule. An empty InboundID applies to all
// inbounds. Multiple filters are alternatives: any matching filter selects the
// route. An empty Filters list matches every destination.
type Route struct {
	ID         string       `json:"id"`
	InboundID  string       `json:"inboundId"`
	OutboundID string       `json:"outboundId"`
	Priority   int          `json:"priority"`
	Enabled    bool         `json:"enabled"`
	Filters    []FilterSpec `json:"filters,omitempty"`
}

// DestinationFilter is a compiled predicate, separated from transport code.
type DestinationFilter interface {
	Match(context.Context, routing.Destination) (bool, error)
}

// Compiler turns persisted filter descriptions into predicates. Callers can
// register new filter types without changing inbounds, outbounds, or Router.
type Compiler interface {
	Compile(FilterSpec) (DestinationFilter, error)
}

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type StandardCompiler struct {
	Resolver Resolver
}

func (c StandardCompiler) Compile(spec FilterSpec) (DestinationFilter, error) {
	value := strings.TrimSpace(spec.Value)
	if value == "" {
		return nil, fmt.Errorf("%s filter value is required", spec.Type)
	}
	switch strings.ToLower(strings.TrimSpace(spec.Type)) {
	case FilterDomain:
		domain, err := normalizeDomain(value)
		if err != nil {
			return nil, fmt.Errorf("invalid domain filter %q: %w", value, err)
		}
		return domainFilter{domain: domain}, nil
	case FilterIPCIDR:
		prefix, err := parsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid IP/CIDR filter %q: %w", value, err)
		}
		resolver := c.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		return ipFilter{prefix: prefix, resolver: resolver}, nil
	default:
		return nil, fmt.Errorf("unsupported destination filter type %q", spec.Type)
	}
}

type domainFilter struct{ domain string }

func (f domainFilter) Match(_ context.Context, destination routing.Destination) (bool, error) {
	host, err := normalizeDomain(destination.Host)
	if err != nil {
		return false, nil
	}
	return host == f.domain || strings.HasSuffix(host, "."+f.domain), nil
}

type ipFilter struct {
	prefix   netip.Prefix
	resolver Resolver
}

func (f ipFilter) Match(ctx context.Context, destination routing.Destination) (bool, error) {
	host := strings.Trim(strings.TrimSpace(destination.Host), "[]")
	if address, err := netip.ParseAddr(host); err == nil {
		return f.prefix.Contains(address.Unmap()), nil
	}
	addresses, err := f.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return false, fmt.Errorf("resolve destination %q for IP/CIDR route filter: %w", host, err)
	}
	for _, address := range addresses {
		if f.prefix.Contains(address.Unmap()) {
			return true, nil
		}
	}
	return false, nil
}

type compiledRoute struct {
	route   Route
	filters []DestinationFilter
}

// Selector applies enabled rules in descending priority order, preserving
// configuration order for ties. If no rule matches, it selects FallbackID.
type Selector struct {
	fallbackID string
	routes     []compiledRoute
}

func NewSelector(fallbackID string, routes []Route, compiler Compiler) (*Selector, error) {
	fallbackID = strings.TrimSpace(fallbackID)
	if fallbackID == "" {
		return nil, fmt.Errorf("fallback outbound ID is required")
	}
	if compiler == nil {
		compiler = StandardCompiler{}
	}
	selector := &Selector{fallbackID: fallbackID}
	for _, route := range routes {
		if !route.Enabled {
			continue
		}
		if strings.TrimSpace(route.OutboundID) == "" {
			return nil, fmt.Errorf("route %q has no outbound ID", route.ID)
		}
		if route.Priority < -100000 || route.Priority > 100000 {
			return nil, fmt.Errorf("route %q priority must be between -100000 and 100000", route.ID)
		}
		compiled := compiledRoute{route: route, filters: make([]DestinationFilter, 0, len(route.Filters))}
		for _, spec := range route.Filters {
			filter, err := compiler.Compile(spec)
			if err != nil {
				return nil, fmt.Errorf("compile route %q filter: %w", route.ID, err)
			}
			compiled.filters = append(compiled.filters, filter)
		}
		selector.routes = append(selector.routes, compiled)
	}
	sort.SliceStable(selector.routes, func(i, j int) bool {
		return selector.routes[i].route.Priority > selector.routes[j].route.Priority
	})
	return selector, nil
}

func (s *Selector) Select(ctx context.Context, request routing.RouteContext) (routing.RouteDecision, error) {
	for _, candidate := range s.routes {
		route := candidate.route
		if route.InboundID != "" && route.InboundID != request.InboundID {
			continue
		}
		matches := len(candidate.filters) == 0
		for _, filter := range candidate.filters {
			matched, err := filter.Match(ctx, request.Destination)
			if err != nil {
				return routing.RouteDecision{}, err
			}
			if matched {
				matches = true
				break
			}
		}
		if matches {
			return routing.RouteDecision{OutboundID: route.OutboundID}, nil
		}
	}
	return routing.RouteDecision{OutboundID: s.fallbackID}, nil
}

func normalizeDomain(value string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if domain == "" || strings.ContainsAny(domain, "/:@[] \t\r\n") {
		return "", fmt.Errorf("expected a hostname without a port or path")
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", err
	}
	if len(ascii) > 253 {
		return "", fmt.Errorf("hostname is too long")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid hostname label")
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return "", fmt.Errorf("invalid hostname character")
			}
		}
	}
	return ascii, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return normalizePrefix(prefix), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	address := prefix.Addr()
	if address.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(address.Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}
