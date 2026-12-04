package metrics

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := New()
	c := r.Counter("q_total", "Queries.", "proto")
	c.Inc("udp")
	c.Add(2, "udp")
	c.Inc(`we"ird`)
	r.GaugeFunc("zones", "Zones.", func() int64 { return 3 })
	var b bytes.Buffer
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP q_total Queries.
# TYPE q_total counter
q_total{proto="udp"} 3
q_total{proto="we\"ird"} 1
# HELP zones Zones.
# TYPE zones gauge
zones 3
`
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
	if c.Value("udp") != 3 {
		t.Fatal("Value")
	}
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "zones 3") {
		t.Fatal("handler output")
	}
}
