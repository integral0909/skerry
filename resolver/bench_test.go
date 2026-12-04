package resolver

import (
	"context"
	"strconv"
	"testing"

	"github.com/integral0909/skerry/dns"
)

// BenchmarkCacheHit resolves a name that is already cached and validated.
func BenchmarkCacheHit(b *testing.B) {
	w := newWorld(b, nil)
	ctx := context.Background()
	q := dns.NewQuery("www.good.test.", dns.TypeA).SetEDNS(1232, true)
	if m := w.r.Resolve(ctx, q); !m.AuthenticData {
		b.Fatal("warm-up failed")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.r.Resolve(ctx, q)
	}
}

// BenchmarkCacheMiss resolves a new name each time. The delegation chain
// and keys are cached, so each op is one upstream query over the
// simulated network plus validation of the answer and its wildcard proof.
func BenchmarkCacheMiss(b *testing.B) {
	w := newWorld(b, nil)
	ctx := context.Background()
	w.r.Resolve(ctx, dns.NewQuery("warm.wild.good.test.", dns.TypeTXT))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := w.r.Resolve(ctx, dns.NewQuery("n"+strconv.Itoa(i)+".wild.good.test.", dns.TypeTXT).SetEDNS(1232, true))
		if !m.AuthenticData {
			b.Fatal("not validated")
		}
	}
}

// BenchmarkColdResolution resolves from an empty cache every time: root,
// TLD and leaf referrals plus DS and DNSKEY fetches and validation.
func BenchmarkColdResolution(b *testing.B) {
	w := newWorld(b, nil)
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		w.r.Cache().Flush()
		w.r.kmu.Lock()
		w.r.keys = map[string]*zoneKeys{}
		w.r.kmu.Unlock()
		if res := w.r.Lookup(ctx, "www.good.test.", dns.TypeA); res.Security != Secure {
			b.Fatal(res.Security)
		}
	}
}
