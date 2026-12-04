# How skerry works

This document walks through the code in the order a query travels. It
assumes you know what a DNS query, a zone and a referral are.

## Names and records (`dns`)

Domain names are plain Go strings in presentation format, always ending
in a dot: `www.example.`. Special bytes are escaped as `\.` or `\DDD`, so
a string can hold any label. Helpers split, join, compare and walk names
without allocating where they can. `CanonicalName` lowercases a name and
normalises its escapes; that form is used as a map key everywhere.

A record is an `RR` with a name, type, class, TTL and an `RData` value.
Each record type has a struct (`*dns.A`, `*dns.SOA`, `*dns.RRSIG`, ...)
with four jobs: write itself to wire format, read itself back, parse
itself from zone file tokens and print itself. Types without a struct use
`*dns.Unknown`, which holds the raw bytes and prints in the RFC 3597
`\# length hex` form. The zone parser also accepts that form for known
types and decodes it into the proper struct.

### Encoding

`Message.PackLimit` writes the header and question, then records one at a
time. A map from lowercased name suffix to offset gives name compression:
before writing a label the packer checks whether the rest of the name was
written before and, if so, writes a two-byte pointer instead. Record types
whose names may be compressed (NS, CNAME, SOA, MX, PTR) ask for it; the
others (SRV, RRSIG, NSEC, DNAME, SVCB) only add their names to the map.

Truncation works on whole records. If an answer or authority record does
not fit in the size limit, the message is rewritten as header, question
and OPT with the TC bit set, and the client retries over TCP. Additional
records that do not fit are simply left out.

### Decoding

`Unpack` checks the record counts against the message length first, so a
hostile header cannot make it allocate much. Compression pointers must
point strictly backwards, which rules out loops. Each record's data is
decoded inside its declared length and must use all of it. The OPT record
is taken out of the additional section and turned into `Message.EDNS`.

### Zone files

A small lexer turns text into words and line ends. Parentheses switch
line ends off, `;` starts a comment, quotes group text, and backslash
escapes are kept as written for the record parsers. A line that starts
with whitespace reuses the previous owner name. The parser handles
`$ORIGIN`, `$TTL` and `$INCLUDE` (with an optional origin that applies
only inside the included file). Errors carry the file name and line.

## A loaded zone (`zone`)

`zone.New` groups records by owner and type into `RRset`s and attaches
each RRSIG to the set it covers. It rejects a zone without exactly one
SOA at the apex, without NS records, with names outside the origin, with
CNAME next to other data or with more than one DNAME at a name. It then
adds nodes for empty non-terminals: if `a.b.example.` exists, so does
`b.example.`, with no data. Names are kept sorted in DNSSEC canonical
order (labels compared from the right, case-insensitive), which gives
zone transfers a stable order and lets NSEC lookups use binary search.

Three lookups drive the answer logic:

- `FindCut` walks from the apex towards the query name and stops at the
  first node with NS records (a delegation) or a DNAME above the name.
  A DS query exactly at a delegation is not a cut, because the parent
  owns DS records.
- `ClosestEncloser` returns the longest existing ancestor of a name.
- `CoveringNSEC` and `NSEC3For` find the NSEC whose owner sorts at or
  before a name, or the NSEC3 whose hash matches or covers the name's
  hash.

## Authoritative answers (`authority`)

`Answer` picks the most specific zone for the name and then runs a loop
that follows RFC 1034 section 4.3.2:

1. If `FindCut` finds a delegation, return a referral: the NS records in
   the authority section, the addresses of name servers that the zone
   holds (glue) in the additional section, and for DNSSEC clients the DS
   records or the NSEC/NSEC3 that proves there is no DS.
2. If it finds a DNAME above the name, add the DNAME, add a CNAME made by
   swapping the name's suffix, and continue with the new name if it is
   still inside the zone.
3. If the name exists: an empty non-terminal gives NODATA; a CNAME (when
   the query is not for CNAME) is added and followed; otherwise the
   requested set is the answer, or NODATA if there is none.
4. If the name does not exist, look for `*.<closest encloser>`. A match
   is copied into the answer with the owner changed to the query name.
5. Otherwise the answer is NXDOMAIN.

Negative answers carry the SOA with the TTL set to the smaller of the SOA
TTL and its minimum field (RFC 2308). With the DO bit and a signed zone
they also carry the proofs a validator needs:

| Case | NSEC zone | NSEC3 zone |
| --- | --- | --- |
| NODATA | NSEC at the name | NSEC3 matching the name |
| NXDOMAIN | NSEC covering the name, NSEC covering the wildcard | NSEC3 matching the closest encloser, covering the next closer name, covering the wildcard |
| Wildcard answer | NSEC covering the name | NSEC3 covering the next closer name |
| Wildcard NODATA | NSEC covering the name, NSEC of the wildcard | closest encloser proof, NSEC3 matching the wildcard |
| Unsigned delegation | NSEC at the delegation | NSEC3 matching it, or an opt-out span covering it |

CNAME chains stop after 8 steps, which also ends loops.

## The server (`server`)

`HandleRaw` is the whole query path as one function from bytes to bytes,
which is why the simulated network can call it directly. It:

1. decodes the query, answering FORMERR to malformed queries it can
   still read the ID of;
2. checks EDNS (version 0 only; cookies must be 8 or 16 to 40 bytes);
3. sends standard queries to the authority package, and refused names to
   the resolver if recursion is on, the RD bit is set and the client is
   allowed;
4. adds the OPT record with the server's cookie: an HMAC of the client
   cookie and address under a secret, so no state is kept per client;
5. applies response rate limiting to UDP answers;
6. encodes within the client's buffer size (512 bytes without EDNS, at
   most 1232 by default), counts metrics and writes the query log line.

The UDP loop reads packets and handles each in a goroutine, bounded by a
semaphore. The TCP loop reads length-prefixed messages from each
connection and also handles each in a goroutine, so several queries on
one connection are answered as they finish (pipelining). Writes on a
connection are serialised by a mutex. Idle connections close after 10
seconds.

Zones are held in an `atomic.Pointer`. A reload builds a complete new set
and swaps it in; queries already running finish with the old set. When a
zone's serial changes, the server records the difference between the two
versions in a journal for IXFR and sends NOTIFY to the configured
servers.

### Rate limiting (`rrl`)

Responses are grouped by client network (/24 for IPv4, /56 for IPv6), by
kind (answer, NXDOMAIN, error ...) and by name. Negative answers are
grouped by zone, so a flood of random names shares one bucket. Each group
has a token bucket. When it is empty the response is dropped, except that
every Nth one is sent as an empty truncated answer ("slip"): a real client
then retries over TCP, which is not limited, while a spoofed victim gets
little traffic.

## The resolver (`resolver`)

### Finding the servers

`iterate` starts at the deepest delegation in the cache above the name
(or at the root hints) and asks that zone's servers. With QNAME
minimisation it does not send the full name: if the current zone is
`test.` and the name is `www.good.test.`, it asks for `good.test.` first.
A referral moves it down one zone. A NOERROR answer for a shortened name
means there is no zone cut there, so it adds one more label and asks the
same servers again. An NXDOMAIN for a shortened name ends the search,
since nothing can exist below a name that does not exist (RFC 8020). If
shortened queries fail, it retries with the full name.

`queryCut` chooses a server. The `infra` table keeps a smoothed RTT per
server address (new samples count 30%), doubles the estimate after a
timeout and marks servers lame for a zone when they answer REFUSED or
give a non-authoritative answer that is not a downward referral. Servers
never measured count as 10 ms, so each gets tried before a slow server is
used again. If no address is known for any name server, it resolves the
name server names one at a time. A server that timed out gets one more
try after the others. Truncated answers are retried over TCP; FORMERR to
an EDNS query is retried without EDNS.

Referrals are checked before use: the new zone must be below the current
one and above the query name. Glue is accepted only for the listed name
server names and only if they are inside the zone of the server that sent
them (the bailiwick rule). Records in final answers outside the server's
zone are dropped.

### The cache

The cache maps (name, type) to an entry: an RRset with its signatures, or
a negative entry. NXDOMAIN is stored under type 0 and covers every type at
that name. Entries keep the time they were stored and their TTL; reads
subtract the elapsed time, which gives TTL decay. Entries carry a rank:
glue is below referral data, which is below authoritative answers, and
lower ranks never replace live higher ranks or answer clients.

Expired entries stay in the cache (until pushed out by the LRU limit) so
that, with serve-stale on, a failed refresh can still return them with a
30-second TTL and extended error 3.

Entries are never changed after they are stored. Validation stores a copy
with the result, so readers need no lock.

### Validation

Validation is lazy: data is cached unchecked and validated the first time
it is used. `trustedKeys(zone)` returns a zone's DNSKEYs once they are
proven, or says the zone is insecure or bogus:

- For a trust anchor zone, fetch its DNSKEY set and require that a key
  matching the anchor (DS digest or exact key) signs it.
- For any other zone, look up its DS records with the normal lookup. That
  lookup validates the DS set with the parent's keys, which calls
  `trustedKeys(parent)`, and so on up to the anchor. A DS set proves the
  zone is signed: fetch DNSKEY, find a key matching a DS, and require it
  to sign the DNSKEY set. A proven absence of DS means the zone is
  insecure. DS records that use only unsupported algorithms also make it
  insecure, as RFC 4035 asks.

An RRset is then checked with the keys of the zone named in its RRSIG
signer field. The signer must be an ancestor of the owner name. If the
RRSIG labels field is smaller than the owner's label count, the answer
came from a wildcard and the NSEC or NSEC3 records sent with it must show
that the exact name does not exist.

Negative answers find their zone from the SOA, check the SOA signature
and every NSEC/NSEC3 record, and then check the proof with the functions
in `dnssec/denial.go`. NSEC3 chains with more than 100 iterations are
treated as insecure, as RFC 9276 allows.

Unsigned data from a zone whose keys are known is bogus, unless the
resolver can show that the data lies below a delegation that the parent
proves to be unsigned (an NSEC or NSEC3 with the NS bit and without DS or
SOA, or an opt-out span).

The final result combines the states of every step of a CNAME chain:
any bogus step makes it bogus, any insecure step makes it insecure.
Bogus answers become SERVFAIL with an extended DNS error (signature
expired, DNSKEY missing, RRSIGs missing, NSEC missing ...), unless the
client set CD. The AD bit is set only for secure answers to clients that
set DO or AD.

### Identical queries

`Resolve` first checks the cache. On a miss it registers the (name, type)
pair as in flight; other clients asking the same thing wait for that
result instead of starting their own resolution. Only client-facing
queries are merged; the lookups the resolver makes for itself (name
server addresses, DS, DNSKEY) are not, which avoids lookups waiting on
each other in a cycle. A per-query state detects loops and limits the
number of upstream queries to 100.

## The simulated network (`netsim`)

`Network` implements the same `Exchanger` interface as the real network
client. Each host is a function from query bytes to response bytes,
normally `server.HandleRaw` of a real skerry server. An exchange advances
a fake clock by the host's latency, or by the timeout if the packet is
lost, and returns. Because the resolver reads time from the same clock,
RTT estimates, TTL decay, signature validity and serve-stale all behave as
they would in real time, while the tests run in milliseconds.

`Build` takes a list of zone specs, works bottom-up so each parent can
include its children's NS, glue and DS records, signs with Ed25519 keys
derived from the zone name (Ed25519 signatures are deterministic, so every
run produces the same bytes), applies any deliberate damage and starts one
server per address.

## Signing (`dnssec`)

`SignZone` removes old DNSSEC records, adds the DNSKEY set, finds
delegations and the glue below them (which is not signed), and builds the
NSEC chain in canonical order or the NSEC3 chain in hash order. For NSEC3
it adds empty non-terminals to the chain and, with opt-out, leaves out
delegations without DS. Keys with the SEP flag sign the DNSKEY set and
the other keys sign everything else; a single key signs everything. At a
delegation only the DS and NSEC sets are signed. The signed data follows
RFC 4034 section 3.1.8.1: RRSIG fields, then each record in canonical
form (lowercased names where required, TTL from the RRSIG), sorted by
rdata.
