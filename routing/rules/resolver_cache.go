package rules

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultResolverCacheSize = 4096
	defaultResolverCacheTTL  = 30 * time.Second
	negativeResolverCacheTTL = 3 * time.Second
)

type resolverCacheEntry struct {
	key     string
	addrs   []netip.Addr
	err     error
	expires time.Time
}

// cachedResolver bounds repeated DNS work while evaluating IP route filters.
// Its LRU cap prevents route matching from retaining an unbounded hostname set.
type cachedResolver struct {
	base    Resolver
	mu      sync.Mutex
	entries map[string]*list.Element
	lru     list.List
}

// newCachedResolver wraps the configured resolver with a short-lived cache.
func newCachedResolver(base Resolver) Resolver {
	if base == nil {
		base = net.DefaultResolver
	}
	return &cachedResolver{base: base, entries: make(map[string]*list.Element)}
}

func (r *cachedResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")) + "\x00" + network
	now := time.Now()
	r.mu.Lock()
	if element := r.entries[key]; element != nil {
		entry := element.Value.(*resolverCacheEntry)
		if now.Before(entry.expires) {
			r.lru.MoveToFront(element)
			addrs, err := cloneResolvedAddresses(entry.addrs), entry.err
			r.mu.Unlock()
			return addrs, err
		}
		delete(r.entries, key)
		r.lru.Remove(element)
	}
	r.mu.Unlock()

	addrs, err := r.base.LookupNetIP(ctx, network, host)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return addrs, err
	}
	ttl := defaultResolverCacheTTL
	if err != nil {
		ttl = negativeResolverCacheTTL
	}
	entry := &resolverCacheEntry{key: key, addrs: cloneResolvedAddresses(addrs), err: err, expires: time.Now().Add(ttl)}
	r.mu.Lock()
	if previous := r.entries[key]; previous != nil {
		r.lru.Remove(previous)
	}
	element := r.lru.PushFront(entry)
	r.entries[key] = element
	if r.lru.Len() > defaultResolverCacheSize {
		oldest := r.lru.Back()
		delete(r.entries, oldest.Value.(*resolverCacheEntry).key)
		r.lru.Remove(oldest)
	}
	r.mu.Unlock()
	return addrs, err
}

func cloneResolvedAddresses(addresses []netip.Addr) []netip.Addr {
	return append([]netip.Addr(nil), addresses...)
}
