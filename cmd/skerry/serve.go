package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/integral0909/skerry/authority"
	"github.com/integral0909/skerry/config"
	"github.com/integral0909/skerry/dns"
	"github.com/integral0909/skerry/metrics"
	"github.com/integral0909/skerry/resolver"
	"github.com/integral0909/skerry/rrl"
	"github.com/integral0909/skerry/server"
	"github.com/integral0909/skerry/zone"
)

var errUsage = errors.New("usage")

func newFlags(name string, stderr io.Writer, help string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: skerry %s\n", help)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	return nil
}

// loadZones reads every configured zone. It fails if any zone fails, so
// a reload never half-applies.
func loadZones(cfg *config.Config) (*authority.Zones, error) {
	var zs []*zone.Zone
	for _, zc := range cfg.Zones {
		z, err := zone.Load(zc.Origin, zc.File)
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", zc.Origin, err)
		}
		zs = append(zs, z)
	}
	return authority.NewZones(zs...), nil
}

func trustAnchors(spec string) ([]dns.RR, error) {
	switch spec {
	case "default", "":
		return resolver.DefaultTrustAnchors(), nil
	case "off":
		return nil, nil
	}
	f, err := os.Open(spec)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rrs, err := dns.ParseZone(f, ".", spec)
	if err != nil {
		return nil, err
	}
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Type == dns.TypeDS || rr.Type == dns.TypeDNSKEY {
			out = append(out, rr)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no DS or DNSKEY records", spec)
	}
	return out, nil
}

func cmdServe(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "serve -config FILE")
	path := fs.String("config", "skerry.conf", "configuration file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloads := make(chan struct{}, 1)
	go func() {
		for sig := range sigs {
			if sig == syscall.SIGHUP {
				select {
				case reloads <- struct{}{}:
				default:
				}
				continue
			}
			fmt.Fprintf(stderr, "skerry: received %v, shutting down\n", sig)
			cancel()
			return
		}
	}()
	return serveConfig(ctx, *path, reloads, nil, stdout, stderr)
}

// serveConfig runs the server described by the config file until ctx is
// done. A value on reloads re-reads the zones. ready, if set, is called
// with the bound DNS addresses.
func serveConfig(ctx context.Context, path string, reloads <-chan struct{}, ready func(dnsAddrs []string, metricsAddr string), stdout, stderr io.Writer) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	logger := log.New(stderr, "skerry: ", log.LstdFlags)
	reg := metrics.New()
	scfg := server.Config{
		Minimal:     cfg.Minimal,
		UDPSize:     cfg.UDPSize,
		TransferACL: cfg.AllowTransfer,
		AlsoNotify:  cfg.AlsoNotify,
		Metrics:     reg,
		Logger:      logger,
	}
	if cfg.RRLResponses > 0 {
		scfg.RRL = rrl.New(rrl.Config{ResponsesPerSecond: cfg.RRLResponses, ErrorsPerSecond: cfg.RRLErrors,
			Window: cfg.RRLWindow, Slip: cfg.RRLSlip}, nil)
	}
	var qlog io.WriteCloser
	switch cfg.QueryLog {
	case "", "off":
	case "stdout":
		scfg.QueryLog = stdout
	case "stderr":
		scfg.QueryLog = stderr
	default:
		qlog, err = os.OpenFile(cfg.QueryLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer qlog.Close()
		scfg.QueryLog = qlog
	}
	if cfg.Recursion {
		anchors, err := trustAnchors(cfg.TrustAnchor)
		if err != nil {
			return fmt.Errorf("trust anchor: %w", err)
		}
		scfg.Recursor = resolver.New(resolver.Config{
			RootHints:                cfg.RootHints,
			TrustAnchors:             anchors,
			DisableQNameMinimisation: !cfg.QNameMinimisation,
			ServeStale:               cfg.ServeStale,
			CacheSize:                cfg.CacheSize,
			Metrics:                  reg,
		})
		scfg.RecursionACL = cfg.AllowRecursion
	}
	srv := server.New(scfg)
	zs, err := loadZones(cfg)
	if err != nil {
		return err
	}
	srv.SetZones(zs)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var bound []string
	errc := make(chan error, len(cfg.Listen)+1)
	for _, addr := range cfg.Listen {
		l, err := server.Listen(addr)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		logger.Printf("listening on %s (udp and tcp)", l.Addr())
		bound = append(bound, l.Addr().String())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ctx, l); err != nil {
				errc <- err
			}
		}()
	}
	var httpSrv *http.Server
	metricsAddr := ""
	if cfg.Metrics != "" {
		ln, err := net.Listen("tcp", cfg.Metrics)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("metrics listener: %w", err)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", reg.Handler())
		httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		metricsAddr = ln.Addr().String()
		logger.Printf("metrics on http://%s/metrics", metricsAddr)
		go func() { _ = httpSrv.Serve(ln) }()
	}
	logger.Printf("serving %d zone(s), recursion %v", len(cfg.Zones), cfg.Recursion)

	if ready != nil {
		ready(bound, metricsAddr)
	}
	for {
		select {
		case err := <-errc:
			cancel()
			wg.Wait()
			return err
		case <-reloads:
			reload(path, srv, logger)
		case <-ctx.Done():
			if httpSrv != nil {
				sctx, c := context.WithTimeout(context.Background(), 2*time.Second)
				_ = httpSrv.Shutdown(sctx)
				c()
			}
			wg.Wait()
			srv.Wait()
			return nil
		}
	}
}

// reload re-reads the zone list and zone files. On any error the old
// zones stay in service.
func reload(path string, srv *server.Server, logger *log.Logger) {
	cfg, err := config.Load(path)
	if err != nil {
		logger.Printf("reload failed, keeping old zones: %v", err)
		return
	}
	zs, err := loadZones(cfg)
	if err != nil {
		logger.Printf("reload failed, keeping old zones: %v", err)
		return
	}
	srv.SetZones(zs)
	var names []string
	for _, z := range zs.All() {
		names = append(names, fmt.Sprintf("%s(serial %d)", z.Origin, z.Serial()))
	}
	logger.Printf("reloaded zones: %s", strings.Join(names, " "))
}
