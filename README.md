# skerry

skerry is a DNS server written in Go with only the standard library. It
can serve zones authoritatively, resolve names iteratively from the root
with DNSSEC validation, and sign zones. The `skerry` command also has a
small dig-like query tool.

The project is young. It has a broad test suite and has been tried
against the public DNS, but it has not run in production anywhere.

## Quick start

Requires Go 1.22 or newer.

```
go build -o skerry ./cmd/skerry
./skerry check-zone example.test. examples/example.test.zone
./skerry serve -config examples/skerry.conf
```

In another terminal:

```
./skerry query @127.0.0.1:5300 www.example.test AAAA
./skerry query @127.0.0.1:5300 www.isc.org A +dnssec
```

The example config serves `example.test.` and answers other names by
recursion for clients on 127.0.0.1. Send `SIGHUP` to reload the zones.

To resolve one name from the root without running a server:

```
./skerry resolve -trace www.isc.org A
```

To sign a zone:

```
./skerry keygen -a ED25519 -ksk example.test.     # prints the key name and a DS record
./skerry keygen -a ED25519 example.test.
./skerry sign -k Kexample.test.+015+12345 -k Kexample.test.+015+23456 \
    -nsec3 -o example.test.signed example.test. examples/example.test.zone
```

## Example output

These were captured on the development machine with the example config.
The first answer comes from the local zone, the second by recursion with
validation (note the `ad` flag), the third from a domain whose DNSSEC is
broken on purpose.

```
$ skerry query @127.0.0.1:5300 www.example.test AAAA
;; opcode: QUERY, status: NOERROR, id: 14669
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0
;; EDNS: version: 0, flags:; udp: 1232

;; QUESTION SECTION:
;www.example.test.	IN	AAAA

;; ANSWER SECTION:
www.example.test.	300	IN	AAAA	2001:db8::80

;; Query time: 6 msec
;; SERVER: 127.0.0.1:5300

$ skerry query @127.0.0.1:5300 www.isc.org A +dnssec
;; opcode: QUERY, status: NOERROR, id: 20939
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 5, AUTHORITY: 0, ADDITIONAL: 0
;; EDNS: version: 0, flags: do; udp: 1232

;; QUESTION SECTION:
;www.isc.org.	IN	A

;; ANSWER SECTION:
www.isc.org.	300	IN	A	151.101.131.42
www.isc.org.	300	IN	A	151.101.3.42
www.isc.org.	300	IN	A	151.101.67.42
www.isc.org.	300	IN	A	151.101.195.42
www.isc.org.	300	IN	RRSIG	A 13 3 300 20261209051125 20261125050025 27566 isc.org. novU18qAD86ZZQi8XennQvx4Q5wD7fKckyt8LA28Wun4X8vskzg9vsqtvfYGVWwMp4o8RK8qz2q8eCCm+kbA6A==

;; Query time: 802 msec
;; SERVER: 127.0.0.1:5300

$ skerry query @127.0.0.1:5300 www.dnssec-failed.org A
;; opcode: QUERY, status: SERVFAIL, id: 59328
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0
;; EDNS: version: 0, flags:; udp: 1232
;; EDE: 9 (no DNSKEY of dnssec-failed.org. matches its DS)

;; QUESTION SECTION:
;www.dnssec-failed.org.	IN	A

;; Query time: 938 msec
;; SERVER: 127.0.0.1:5300
```

## Features

| Area | What is there |
| --- | --- |
| Wire format | Full message encoding and decoding, name compression, EDNS(0) with cookies and extended errors, client subnet parsed and ignored, truncation |
| Record types | A, AAAA, NS, CNAME, SOA, MX, TXT, SPF, SRV, PTR, CAA, DNAME, SVCB, HTTPS, DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM; any other type as RFC 3597 generic data |
| Zone files | `$ORIGIN`, `$TTL`, `$INCLUDE`, parentheses, comments, relative names, `@`, escapes, TTL units, `\#` generic rdata. No `$GENERATE` |
| Authoritative | UDP and TCP with pipelining, many zones, delegations with glue, wildcards (RFC 4592), CNAME and DNAME chasing inside the zone, NXDOMAIN versus NODATA, minimal responses (on by default) |
| Transfers | AXFR out, IXFR out from an in-memory journal of reloads, NOTIFY sent on reload, access lists |
| DNSSEC serving | Pre-signed zones with NSEC or NSEC3 (including opt-out) denial, DS answered by the parent |
| Signer | `skerry sign`: ECDSA P-256, ECDSA P-384 and Ed25519 keys, KSK/ZSK or single key, NSEC or NSEC3 with opt-out |
| Recursive resolver | Iteration from root hints, QNAME minimisation, cache with TTL decay, negative caching (RFC 2308), serve-stale (RFC 8767), CNAME chains, bailiwick checks on glue, retries, server choice by smoothed RTT, lame server detection, TCP fallback, deduplication of identical queries in flight |
| Validation | Chain of trust from DS or DNSKEY trust anchors, RSA/SHA-256, RSA/SHA-512, ECDSA P-256/P-384 and Ed25519, NSEC and NSEC3 proofs (NXDOMAIN, NODATA, wildcard, opt-out), Secure/Insecure/Bogus, AD and CD bits, extended DNS errors |
| Operations | Config file, response rate limiting with slip, plain text metrics over HTTP, query log, zone reload on SIGHUP without dropping queries |
| CLI | `serve`, `query`, `resolve`, `sign`, `keygen`, `check-zone` |

## Architecture

```
                 UDP/TCP listeners (server/listen.go)
                              |
                     server.HandleRaw
         decode, EDNS, cookies, RRL, truncation, query log
                 /              |               \
   authority.Answer      AXFR / IXFR / NOTIFY     resolver.Resolve
   (local zones)           (server/xfr.go)       (other names, RD set)
         |                                               |
     zone.Zone                               cache  <->  iterate  <->  validate
  names, cuts, NSEC/NSEC3                       |            |            |
                                             infra (RTT)  transport   dnssec
                                                       (real network or netsim)
```

| Package | Role |
| --- | --- |
| `dns` | Wire format, record types, names, presentation format and zone file parser |
| `zone` | One loaded zone: nodes in canonical order, empty non-terminals, delegation and DNAME lookup, NSEC/NSEC3 indexes |
| `authority` | Builds authoritative answers from a set of zones |
| `dnssec` | Keys, signing, signature checks, DS digests, NSEC3 hashing, zone signing, denial-of-existence proofs |
| `resolver` | Iterative resolution, cache, server selection, validation |
| `server` | Query handling, UDP/TCP listeners, transfers, NOTIFY, cookies |
| `transport` | Client side of UDP and TCP; the `Exchanger` interface |
| `netsim` | In-memory network with a fake clock and a builder for test hierarchies |
| `rrl` | Response rate limiting |
| `metrics` | Counters and gauges in text format |
| `config` | Config file parser |
| `cmd/skerry` | The command line tool |

[docs/internals.md](docs/internals.md) explains how the pieces work.

## How correctness is checked

- **Simulated internet.** `netsim` builds a root, TLDs and leaf zones from
  zone text, signs them with skerry's own signer and serves them with
  skerry's own authoritative server on an in-memory network. Time comes
  from a fake clock that moves by each exchange's latency, so the tests
  never sleep and give the same query log on every run (there is a test
  for that). Hosts can be given latency, packet loss, forced truncation,
  or be taken down. The standard hierarchy has zones with a corrupted
  signature, expired signatures, a missing DS, a DS that matches no key,
  stripped signatures, a lame server, a slow server, an NSEC3 zone and an
  NSEC3 opt-out TLD with signed and unsigned children. Resolver tests run
  against it offline.
- **RFC examples.** NSEC3 hashes from RFC 5155 appendix A, the DS and key
  tag example from RFC 4034, the Ed25519 signature from RFC 8080, the
  canonical ordering example from RFC 4034 section 6.1 and the wildcard
  cases from RFC 4592 section 2.2.1 are tests.
- **Golden files** for the zone parser (`dns/testdata/zones`), regenerated
  with `go test ./dns -run Golden -update`.
- **Fuzzing.** `FuzzUnpack` checks that any message the decoder accepts
  packs and decodes to the same thing; `FuzzParseZone` checks that every
  parsed record survives a wire and a text round trip. Seed corpora are in
  `dns/testdata/fuzz`. Fuzzing found two bugs during development (an OPT
  size clamp that changed messages, and zoned IPv6 addresses accepted in
  AAAA records). CI runs each fuzzer for 30 seconds.
- **Live checks by hand.** `skerry resolve` was run against the public DNS
  for signed and unsigned names, NXDOMAIN under NSEC and NSEC3 TLDs, and
  two deliberately broken domains (`dnssec-failed.org`,
  `brokendnssec.net`), which came back bogus. These checks are not part of
  the test suite, which never uses the network.

The suite has 90 test functions (123 cases with subtests) plus 2 fuzz
targets and 8 benchmarks. Run it with `go test -race ./...`.

## Performance

Measured with `go test -bench` on an Apple M1 (8 cores, macOS) while the
machine was busy with other work (load average around 50 to 70), so the
numbers are noisy and lower than an idle machine would give. Each line
shows the range over three runs.

| Benchmark | Result |
| --- | --- |
| Authoritative answer only (`authority.Answer`, one core) | 0.78 to 0.96 µs per query |
| Full in-process query: decode, answer, encode (`HandleRaw`, 8 goroutines) | 6 to 18 µs per query |
| UDP over loopback, 32 clients, one query in flight each | 23,000 to 28,000 queries/s |
| Resolver cache hit (`Resolve`, validated answer) | 3.8 to 4.4 µs |
| Resolver cache miss: one upstream query over netsim plus validation of answer and wildcard proof | 0.38 to 0.43 ms |
| Cold resolution of `www.good.test` over netsim: 6 upstream queries, DS/DNSKEY checks for three zones | 0.95 to 1.13 ms |
| Message encode / decode (small response) | 1.6 to 3.4 µs / 2.3 to 2.7 µs |

The netsim numbers are CPU cost only; the simulated latency is not slept.
A cold lookup of `www.good.test` sends 6 queries: one referral each from
the root and the TLD, the answer, and one DNSKEY query per zone (DS
records come with the referrals).

## Status

Working and tested: everything in the feature table. Known limits:

- Data from a child zone that is unsigned but hosted on the same servers
  as a signed parent is accepted only if the parent proves the
  delegation is unsigned; there is no other special handling of
  co-hosted zones.
- The IXFR journal lives in memory and starts empty at each start.
- skerry cannot act as a secondary (no zone transfer in, NOTIFY received
  is refused).
- No TSIG, so transfers are protected only by address lists.
- Zone files are loaded fully into memory; there is no on-disk database.
- `$GENERATE` is not supported.
- The resolver has no prefetching, no aggressive use of NSEC (RFC 8198)
  and does not randomise the case of query names.
- Reloading on SIGHUP reloads zones only; other config changes need a
  restart.

## Roadmap

1. DNS over TLS and DNS over HTTPS for clients.
2. Secondary zones: AXFR/IXFR in, NOTIFY handling and TSIG.
3. Catalog zones (RFC 9432) to manage the zone list.
4. Dynamic updates (RFC 2136) with online signing.
5. Response policy zones for the resolver.

## License

MIT. See [LICENSE](LICENSE).
