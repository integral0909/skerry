// Package metrics keeps counters and gauges and writes them in the plain
// text exposition format used by Prometheus.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds named metrics.
type Registry struct {
	mu      sync.Mutex
	metrics map[string]*family
}

type family struct {
	name, help, kind string
	mu               sync.Mutex
	series           map[string]*atomic.Int64 // label string -> value
	gauge            func() int64
}

// New returns an empty registry.
func New() *Registry { return &Registry{metrics: map[string]*family{}} }

func (r *Registry) family(name, help, kind string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.metrics[name]
	if f == nil {
		f = &family{name: name, help: help, kind: kind, series: map[string]*atomic.Int64{}}
		r.metrics[name] = f
	}
	return f
}

// Counter is a monotonically increasing value with fixed label names.
type Counter struct {
	f      *family
	labels []string
}

// Counter registers (or returns) a counter.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	return &Counter{f: r.family(name, help, "counter"), labels: labels}
}

// Add adds n to the series selected by label values.
func (c *Counter) Add(n int64, values ...string) {
	if c == nil {
		return
	}
	key := labelString(c.labels, values)
	c.f.mu.Lock()
	v := c.f.series[key]
	if v == nil {
		v = new(atomic.Int64)
		c.f.series[key] = v
	}
	c.f.mu.Unlock()
	v.Add(n)
}

// Inc adds one.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Value returns the current value of a series.
func (c *Counter) Value(values ...string) int64 {
	if c == nil {
		return 0
	}
	key := labelString(c.labels, values)
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if v := c.f.series[key]; v != nil {
		return v.Load()
	}
	return 0
}

// GaugeFunc registers a gauge read from fn at exposition time.
func (r *Registry) GaugeFunc(name, help string, fn func() int64) {
	f := r.family(name, help, "gauge")
	f.mu.Lock()
	f.gauge = fn
	f.mu.Unlock()
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func labelString(names, values []string) string {
	if len(names) == 0 {
		return ""
	}
	parts := make([]string, len(names))
	for i, n := range names {
		v := ""
		if i < len(values) {
			v = values[i]
		}
		if strings.ContainsAny(v, "\\\"\n") {
			v = labelEscaper.Replace(v)
		}
		parts[i] = n + `="` + v + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// WriteTo writes all metrics in text format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	names := make([]string, 0, len(r.metrics))
	for n := range r.metrics {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		r.mu.Lock()
		f := r.metrics[n]
		r.mu.Unlock()
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.kind)
		f.mu.Lock()
		if f.gauge != nil {
			fmt.Fprintf(&b, "%s %d\n", f.name, f.gauge())
		}
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s%s %d\n", f.name, k, f.series[k].Load())
		}
		f.mu.Unlock()
	}
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

// Handler serves the metrics over HTTP.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = r.WriteTo(w)
	})
}
