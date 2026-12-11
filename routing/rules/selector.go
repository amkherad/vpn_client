// Package rules implements destination-filtered route selection. It depends on
// the transport-neutral routing models and has no inbound or outbound plugins.
package rules

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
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
		subdomainsOnly := strings.HasPrefix(value, "*.")
		if subdomainsOnly {
			value = strings.TrimPrefix(value, "*.")
		}
		if strings.Contains(value, "*") {
			return nil, fmt.Errorf("wildcard is only supported as a leading '*.'")
		}
		domain, err := normalizeDomain(value)
		if err != nil {
			return nil, fmt.Errorf("invalid domain filter %q: %w", value, err)
		}
		return domainFilter{domain: domain, subdomainsOnly: subdomainsOnly}, nil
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

type domainFilter struct {
	domain         string
	subdomainsOnly bool
}

func (f domainFilter) Match(_ context.Context, destination routing.Destination) (bool, error) {
	host, err := normalizeDomain(destination.Host)
	if err != nil {
		return false, nil
	}
	if f.subdomainsOnly {
		return strings.HasSuffix(host, "."+f.domain), nil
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
	logger     *slog.Logger
}

func NewSelector(fallbackID string, routes []Route, compiler Compiler) (*Selector, error) {
	return NewSelectorWithLogger(fallbackID, routes, compiler, nil)
}

// NewSelectorWithLogger compiles valid route filters and skips invalid filters
// or routes. This keeps a malformed persisted filter from taking down routing;
// configuration surfaces should validate filters before saving them.
func NewSelectorWithLogger(fallbackID string, routes []Route, compiler Compiler, logger *slog.Logger) (*Selector, error) {
	fallbackID = strings.TrimSpace(fallbackID)
	if fallbackID == "" {
		return nil, fmt.Errorf("fallback outbound ID is required")
	}
	if compiler == nil {
		compiler = StandardCompiler{Resolver: newCachedResolver(net.DefaultResolver)}
	}
	selector := &Selector{fallbackID: fallbackID, logger: logger}
	for routeIndex, route := range routes {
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
		for filterIndex, spec := range route.Filters {
			filter, err := compiler.Compile(spec)
			if err != nil {
				selector.logFilterError("route filter configuration skipped", route.ID, routeIndex, filterIndex, err)
				continue
			}
			compiled.filters = append(compiled.filters, filter)
		}
		if len(route.Filters) != 0 && len(compiled.filters) == 0 {
			selector.logFilterError("route skipped because it has no valid filters", route.ID, routeIndex, -1, nil)
			continue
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
		matches := len(route.Filters) == 0
		for filterIndex, filter := range candidate.filters {
			matched, err := filter.Match(ctx, request.Destination)
			if err != nil {
				s.logFilterError("route filter match failed; filter skipped", route.ID, -1, filterIndex, err)
				continue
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

func (s *Selector) logFilterError(message, routeID string, routeIndex, filterIndex int, err error) {
	if s.logger == nil {
		return
	}
	attrs := []any{"route_id", routeID}
	if routeIndex >= 0 {
		attrs = append(attrs, "route_index", routeIndex)
	}
	if filterIndex >= 0 {
		attrs = append(attrs, "filter_index", filterIndex)
	}
	if err != nil {
		attrs = append(attrs, "error", err)
	}
	s.logger.Warn(message, attrs...)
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
	if strings.Contains(value, "*") {
		return parseIPv4WildcardPrefix(value)
	}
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

// parseIPv4WildcardPrefix accepts trailing IPv4 wildcards as subnet notation:
// 192.168.* is /16, 192.168.1.* is /24, and 192.*.*.* is /8.
func parseIPv4WildcardPrefix(value string) (netip.Prefix, error) {
	parts := strings.Split(value, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return netip.Prefix{}, fmt.Errorf("IPv4 wildcard must contain one to three concrete octets")
	}
	concrete := 0
	for index, part := range parts {
		if part == "*" {
			if index != len(parts)-1 {
				return netip.Prefix{}, fmt.Errorf("wildcard must be the final IPv4 component")
			}
			break
		}
		if concrete != index {
			return netip.Prefix{}, fmt.Errorf("wildcards must be trailing IPv4 octets")
		}
		if len(part) == 0 {
			return netip.Prefix{}, fmt.Errorf("invalid IPv4 octet")
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return netip.Prefix{}, fmt.Errorf("invalid IPv4 octet %q", part)
			}
		}
		if len(part) > 1 && part[0] == '0' {
			return netip.Prefix{}, fmt.Errorf("IPv4 octets cannot contain leading zeros")
		}
		octet, err := strconv.Atoi(part)
		if err != nil || octet > 255 {
			return netip.Prefix{}, fmt.Errorf("IPv4 octet %q exceeds 255", part)
		}
		concrete++
	}
	if concrete == 0 || concrete >= 4 || concrete != len(parts)-1 {
		return netip.Prefix{}, fmt.Errorf("IPv4 wildcard must end after one to three concrete octets")
	}
	addressParts := append([]string{}, parts[:concrete]...)
	for len(addressParts) < 4 {
		addressParts = append(addressParts, "0")
	}
	address, err := netip.ParseAddr(strings.Join(addressParts, "."))
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address, concrete*8).Masked(), nil
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	address := prefix.Addr()
	if address.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(address.Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}
