# M1 - Packet flow of a DNS lookup through the OpenGuard Kids proxy

**Status of the evidence in this section**

| Part | Status |
|---|---|
| Diagrams (Figures 1 and 2) | Drawn from the code (`agent/openguard_agent/dns/proxy.py`); reproducible with `docs/netreport/captures/make_figures.py`. |
| Section 1.6 "loopback demonstration" | **Real output**, produced by running the agent's real DNS proxy in the Linux build sandbox against a stub upstream resolver. It is *not* a Windows capture and used no real internet resolver. |
| Section 1.7 Windows VM capture (Wireshark) | TO BE FILLED by the student on the Windows VM. Procedure and annotation template are given. |

## 1.1 What happens, in one paragraph

The installer points every connected network adapter's DNS server at `127.0.0.1` (IPv4) and `::1` (IPv6) (`dns/netconfig.py`, `DnsConfigurator.apply`). The Windows DNS Client service therefore sends every lookup to the agent's DNS proxy, which listens on UDP and TCP port 53 of the loopback addresses (`dns/proxy.py`, `DNSProxy.start`). For each query the proxy runs the decision pipeline of Figure 2. An allowed name is forwarded unchanged to the resolvers the machine used *before* the takeover (saved by `DnsConfigurator`, used as `upstream_servers()`), and the answer is cached. A blocked name is answered **locally and visibly**: `A 127.0.0.1`, `AAAA ::1`, and an empty (NODATA) answer for other record types such as HTTPS/SVCB. The browser then connects to the loopback address, where a small HTTP server (`dns/blockpage.py`) shows a page explaining which site was blocked, why, and who set the rule. Nothing is dropped silently (transparency principle NT4).

![Figure 1 - Packet flow of one DNS lookup](img/m1_packet_flow.png)

*Figure 1. Packet flow of one lookup. Drawn from the code, not measured.*

## 1.2 Addresses, ports and code

| Element | Address / port | Code |
|---|---|---|
| Stub resolver (Windows DNS Client) | sends to 127.0.0.1:53 and [::1]:53 | configured by `DnsConfigurator.apply` (`Set-DnsClientServerAddress ... ('127.0.0.1','::1')`) |
| DNS proxy, UDP and TCP | 127.0.0.1:53 and [::1]:53 (`dns_listen`, `dns_port` in `config.py`) | `DNSProxy._start_udp`, `_start_tcp`; 16 worker threads, 2 s upstream timeout |
| Upstream resolvers | the adapters' original DNS servers (fallback `1.1.1.1`, `8.8.8.8`) | `AgentRuntime._upstreams`, refreshed every 30 s |
| Block page | 127.0.0.1:80 (`blockpage_port`) | `BlockPageServer` |
| Sinkhole answer | A `127.0.0.1`, AAAA `::1`, TTL 30 s | `DNSProxy._blocked_answer`, `packet.rr_a/rr_aaaa` |
| Cache | up to 2048 entries, TTL clamped to 5..300 s | `TTLCache`, `DNSProxy._forward_cached` |

## 1.3 Decision pipeline

![Figure 2 - Order of checks in the proxy](img/m1_decision_pipeline.png)

*Figure 2. Order of checks in `DNSProxy._handle` (mirrors the code and `docs/protocol.md` section 1).*

Inside step 5 (`Blocklist.decide`, `dns/blocklist.py`) names are matched on whole labels, longest suffix first: blocking `example.com` blocks `a.b.example.com` but not `notexample.com`. The order is **exempt list, then the parent's `domain_rules` (most specific rule wins, allow wins a tie), then the category table (`data/categories.csv`, six categories, 276 entries), then default allow.**

## 1.4 Allowed query, step by step

1. The browser calls `getaddrinfo("khanacademy.org")`. The DNS Client service has no cached answer.
2. The service sends a UDP datagram (A query, recursion desired) to `127.0.0.1:53`.
3. `DNSProxy._handle` parses the query with the hand-written RFC 1035 codec (`dns/packet.py`), normalises the name to lower case and runs the checks of Figure 2. The name is in the *education* category, which the default profile allows, so the decision is `allow`.
4. The proxy calls `on_query` (the engine logs a `domain_query` event with the host name only, at most once per 60 s per name), looks in the TTL cache (miss), and forwards the **same bytes** to the upstream resolver over a fresh UDP socket (random source port; the reply must carry the same 16-bit id).
5. The reply is parsed. If it is not truncated and its rcode is NOERROR or NXDOMAIN it is cached for `clamp(min TTL, 5, 300)` s (NXDOMAIN/no-answer: 30 s).
6. The reply is returned to the Windows DNS Client with the original transaction id, which resolves the browser's call.

A second lookup of the same name is answered from the cache without touching the upstream (step 8 of the demonstration).

## 1.5 Blocked query, step by step

1-3 are identical. The decision is `block` (`source=category`, `category=social`).

4. The proxy calls `on_block`; the engine queues a `blocked_domain` event (host name only; A, AAAA and HTTPS queries for the same name arrive together, so they are collapsed within 10 s) and shows a tray notification.
5. `_blocked_answer` builds the reply locally: A query gives `127.0.0.1`, AAAA gives `::1`, any other type gives NOERROR with no answer records (this makes browsers that ask for HTTPS/SVCB records first fall back to A/AAAA). **Nothing is sent upstream.**
6. The browser connects to `127.0.0.1:80` (http) and receives the block page. For https the connection to `127.0.0.1:443` fails, because nothing listens there; the tray notification is the explanation. A block page for HTTPS would need a forged certificate; this was rejected (see M2).

Annotated bytes of one blocked response, taken from the real demonstration (section 1.6):

| Offset | Bytes | Meaning |
|---|---|---|
| 0000 | `be ef` | transaction id, copied from the query |
| 0002 | `81 80` | flags: QR=1 (response), opcode 0, AA=0, TC=0, RD=1, RA=1, rcode 0 (NOERROR) |
| 0004 | `00 01 00 01 00 00 00 00` | QDCOUNT 1, ANCOUNT 1, NSCOUNT 0, ARCOUNT 0 |
| 000c | `03 www 08 facebook 03 com 00` `00 01` `00 01` | question: name, type A, class IN |
| 0022 | same name again | answer owner name (the codec writes it uncompressed) |
| 0034 | `00 01` `00 01` | type A, class IN |
| 0038 | `00 00 00 1e` | TTL = 30 s |
| 003c | `00 04` `7f 00 00 01` | RDLENGTH 4, RDATA 127.0.0.1 (the sinkhole) |

## 1.6 Real loopback demonstration (produced in the Linux build sandbox)

**How it was produced.** `docs/netreport/captures/loopback_demo.py` starts the real `DNSProxy`, `Blocklist` and `BlockPageServer` with the real `data/` lists and the shipped default 6-11 profile, plus a stub upstream on 127.0.0.1 that answers `203.0.113.7` (RFC 5737 documentation address) to every A query. It sends a fixed list of queries and records the packets on the `lo` interface with a small `AF_PACKET` sniffer (tcpdump is not installed in the sandbox). The packets are saved in `docs/netreport/captures/loopback_capture.pcap` (open it in Wireshark; the proxy and the stub use random high ports, shown as PROXY and UPSTREAM below). Command used: `sudo python3 docs/netreport/captures/loopback_demo.py --pcap docs/netreport/captures/loopback_capture.pcap`.

**Limits.** Loopback only, Linux, stub upstream. It demonstrates the *logic and the wire format*. It says nothing about Windows behaviour, real resolvers or real latency.

Transcript (verbatim output, ports differ on every run):

```
proxy 127.0.0.1:59935   stub upstream 127.0.0.1:60789 (answers 203.0.113.7 to every A query)   block page 127.0.0.1:35005
blocklist: 276 categorised domains; policy: default 6-11 profile (social=block, games=block, education=allow)

== 1 allowed name, cold cache: khanacademy.org A
   answer: NOERROR: A 203.0.113.7
   upstream saw: ['khanacademy.org A']

== 2 blocked name: www.facebook.com A / AAAA / HTTPS
   A     NOERROR: A 127.0.0.1
   AAAA  NOERROR: AAAA ::1
   HTTPS NOERROR, no answer records
   upstream saw: nothing (answered locally)

== 3 subdomain of a blocked domain: a.b.c.facebook.com A
   answer: NOERROR: A 127.0.0.1
   upstream saw: nothing (answered locally)

== 4 label boundary: notfacebook.com A (must NOT be blocked)
   answer: NOERROR: A 203.0.113.7
   upstream saw: ['notfacebook.com A']

== 5 SafeSearch: www.google.com A
   answer: NOERROR: CNAME->forcesafesearch.google.com, A 203.0.113.7
   upstream saw: ['forcesafesearch.google.com A']

== 6 DoH canary and DoH endpoint: use-application-dns.net, dns.google
   use-application-dns.net    NXDOMAIN, no answer records
   dns.google                 NXDOMAIN, no answer records
   upstream saw: nothing (answered locally)

== 7 TCP transport: www.facebook.com (blocked) and khanacademy.org (cached)
   www.facebook.com     NOERROR: A 127.0.0.1
   khanacademy.org      NOERROR: A 203.0.113.7
   upstream saw: nothing (answered locally)

== 8 TTL cache: khanacademy.org again
   answer: NOERROR: A 203.0.113.7
   upstream saw: nothing (answered locally)

== 9 exempt (OS update) name: windowsupdate.com (never blocked, never logged)
   answer: NOERROR: A 203.0.113.7
   upstream saw: ['windowsupdate.com A']

== 10 block page (what a child sees for http://www.facebook.com)
   block page text: Blocked - OpenGuard Kids &#128721; This page is blocked The website www.facebook.com is not open right now. Why? This website is in the group &quot;social media&quot;, which is turned off for you. The rule was set by Mom. OpenGuard Kids is a program your parent installed. It tells you every time it blocks something.
   upstream saw: nothing (answered locally)

== 11 watchdog self-test DNSProxy.healthy() on a proxy with a COLD cache:
   upstream answering          -> True  (0.5 ms)
   upstream silent (outage)    -> False  (1.5 s)   <-- the probe name health.openguard.invalid is forwarded upstream

== proxy counters: {"queries": 13, "blocked": 5, "forwarded": 4, "cache_hits": 2, "safesearch": 1, "doh_blocked": 2, "errors": 0}
== raw proxy hook calls (the engine later de-duplicates: blocked_domain within 10 s, domain_query within 60 s):
    domain_query    khanacademy.org
    blocked_domain  www.facebook.com  (category:social)
    blocked_domain  www.facebook.com  (category:social)
    blocked_domain  www.facebook.com  (category:social)
    blocked_domain  a.b.c.facebook.com  (category:social)
    domain_query    notfacebook.com
    blocked_domain  www.facebook.com  (category:social)
    domain_query    khanacademy.org
    domain_query    khanacademy.org
    domain_query    health.openguard.invalid   <-- from the watchdog probe
    domain_query    health.openguard.invalid   <-- from the watchdog probe
```

What the transcript shows:

- Step 1: an allowed name reaches the upstream exactly once. Step 8: the second lookup is a cache hit (`cache_hits` in the counters, upstream saw nothing).
- Step 2: for the blocked name the upstream saw **nothing**; A, AAAA and HTTPS were all answered locally (sinkhole, sinkhole, NODATA).
- Steps 3 and 4: `a.b.c.facebook.com` is blocked, `notfacebook.com` is not (whole-label matching).
- Step 5: SafeSearch. `www.google.com` is answered with `CNAME forcesafesearch.google.com` plus the target's address, resolved by the proxy itself (upstream saw `forcesafesearch.google.com A`).
- Step 6: the Firefox DoH canary name and a public DoH endpoint get NXDOMAIN.
- Step 7: the TCP transport works for both a blocked and a cached name.
- Step 9: an exempt (OS update) name is forwarded and was not logged as a `domain_query`.
- Step 10: the block page text names the site, the reason ("social media") and who set the rule.

Packets captured on `lo` for four of the steps (annotation of the pcap file; times are relative to the first packet):

```
--- 1 allowed name, cold cache: khanacademy.org A
    0.00 ms         127.0.0.1:57282 -> 127.0.0.1:PROXY        UDP            id=0x1001 QUERY    khanacademy.org A
    0.51 ms         127.0.0.1:36466 -> 127.0.0.1:UPSTREAM     UDP            id=0x1001 QUERY    khanacademy.org A
    0.52 ms      127.0.0.1:UPSTREAM -> 127.0.0.1:36466        UDP            id=0x1001 RESPONSE khanacademy.org A NOERROR: A 203.0.113.7
    0.66 ms         127.0.0.1:PROXY -> 127.0.0.1:57282        UDP            id=0x1001 RESPONSE khanacademy.org A NOERROR: A 203.0.113.7
--- 2 blocked name: www.facebook.com A / AAAA / HTTPS
   51.33 ms         127.0.0.1:43734 -> 127.0.0.1:PROXY        UDP            id=0x2001 QUERY    www.facebook.com A
   51.53 ms         127.0.0.1:PROXY -> 127.0.0.1:43734        UDP            id=0x2001 RESPONSE www.facebook.com A NOERROR: A 127.0.0.1
   52.12 ms         127.0.0.1:38100 -> 127.0.0.1:PROXY        UDP            id=0x201c QUERY    www.facebook.com AAAA
   52.14 ms         127.0.0.1:PROXY -> 127.0.0.1:38100        UDP            id=0x201c RESPONSE www.facebook.com AAAA NOERROR: AAAA ::1
   52.17 ms         127.0.0.1:48548 -> 127.0.0.1:PROXY        UDP            id=0x2041 QUERY    www.facebook.com HTTPS
   52.41 ms         127.0.0.1:PROXY -> 127.0.0.1:48548        UDP            id=0x2041 RESPONSE www.facebook.com HTTPS NOERROR: no answer records
--- 5 SafeSearch: www.google.com A
  204.99 ms         127.0.0.1:41124 -> 127.0.0.1:PROXY        UDP            id=0x4001 QUERY    www.google.com A
  205.03 ms         127.0.0.1:58203 -> 127.0.0.1:UPSTREAM     UDP            id=0x5353 QUERY    forcesafesearch.google.com A
  205.04 ms      127.0.0.1:UPSTREAM -> 127.0.0.1:58203        UDP            id=0x5353 RESPONSE forcesafesearch.google.com A NOERROR: A 203.0.113.7
  205.33 ms         127.0.0.1:PROXY -> 127.0.0.1:41124        UDP            id=0x4001 RESPONSE www.google.com A NOERROR: CNAME->forcesafesearch.google.com, A 203.0.113.7
--- 7 TCP transport: www.facebook.com (blocked) and khanacademy.org (cached)
  307.05 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[SYN]       
  307.09 ms         127.0.0.1:PROXY -> 127.0.0.1:38430        TCP[SYN,ACK]   
  307.10 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[ACK]       
  307.10 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[ACK,PSH]   id=0x6000 QUERY    www.facebook.com A
  307.38 ms         127.0.0.1:PROXY -> 127.0.0.1:38430        TCP[ACK]       
  307.44 ms         127.0.0.1:PROXY -> 127.0.0.1:38430        TCP[ACK,PSH]   id=0x6000 RESPONSE www.facebook.com A NOERROR: A 127.0.0.1
  307.63 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[ACK]       
  307.64 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[ACK,FIN]   
  307.64 ms         127.0.0.1:PROXY -> 127.0.0.1:38430        TCP[ACK,FIN]   
  307.65 ms         127.0.0.1:38430 -> 127.0.0.1:PROXY        TCP[ACK]       
  307.98 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[SYN]       
  307.98 ms         127.0.0.1:PROXY -> 127.0.0.1:38440        TCP[SYN,ACK]   
  307.99 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[ACK]       
  307.99 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[ACK,PSH]   id=0x6001 QUERY    khanacademy.org A
  308.09 ms         127.0.0.1:PROXY -> 127.0.0.1:38440        TCP[ACK]       
  308.25 ms         127.0.0.1:PROXY -> 127.0.0.1:38440        TCP[ACK,PSH]   id=0x6001 RESPONSE khanacademy.org A NOERROR: A 203.0.113.7
  308.28 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[ACK]       
  308.34 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[ACK,FIN]   
  308.37 ms         127.0.0.1:PROXY -> 127.0.0.1:38440        TCP[ACK,FIN]   
  308.39 ms         127.0.0.1:38440 -> 127.0.0.1:PROXY        TCP[ACK]       
--- 10 block page (what a child sees for http://www.facebook.com)
all upstream resolvers failed: timed out
```

Raw bytes (query and response of one blocked lookup, as received by the client socket):

```
query:
  0000  be ef 01 00 00 01 00 00 00 00 00 00 03 77 77 77  .............www
  0010  08 66 61 63 65 62 6f 6f 6b 03 63 6f 6d 00 00 01  .facebook.com...
  0020  00 01                                            ..
response:
  0000  be ef 81 80 00 01 00 01 00 00 00 00 03 77 77 77  .............www
  0010  08 66 61 63 65 62 6f 6f 6b 03 63 6f 6d 00 00 01  .facebook.com...
  0020  00 01 03 77 77 77 08 66 61 63 65 62 6f 6f 6b 03  ...www.facebook.
  0030  63 6f 6d 00 00 01 00 01 00 00 00 1e 00 04 7f 00  com.............
  0040  00 01                                            ..
```

## 1.7 Capture on the Windows VM (to be done by the student)

The Windows capture is the evidence that counts for M1. Do it once, on the VM where the agent is installed.

**Procedure**

1. Install Wireshark with Npcap and tick **"Support loopback traffic"** in the Npcap installer (this creates the *Adapter for loopback traffic capture*).
2. Start Wireshark and select **two** interfaces together (Ctrl-click): the *Adapter for loopback traffic capture* (client to proxy leg) and your physical/virtual Ethernet or Wi-Fi adapter (proxy to upstream leg).
3. Display filter: `dns && (ip.addr == 127.0.0.1 || udp.port == 53)`. Also try `dns.qry.name contains "facebook"`.
4. In a **PowerShell window of the child account** run `Resolve-DnsName khanacademy.org -Type A` (allowed) and `Resolve-DnsName www.facebook.com -Type A` (blocked) and `nslookup www.google.com` (SafeSearch). Add `Resolve-DnsName www.facebook.com -Type AAAA`.
5. Stop the capture. Save as `docs/netreport/captures/m1_windows.pcapng` and export a screenshot of each of the two exchanges to `docs/netreport/captures/m1_allowed.png` and `m1_blocked.png` (annotated: see `captures/TEMPLATE_wireshark_notes.md`).
6. Fill the table below from the packet details pane.

| Item | Allowed: khanacademy.org | Blocked: www.facebook.com |
|---|---|---|
| Frame numbers (query / response) | TO BE FILLED | TO BE FILLED |
| Source and destination of the query | TO BE FILLED | TO BE FILLED |
| Was a packet sent to the upstream resolver? (yes/no, frame) | TO BE FILLED | TO BE FILLED |
| DNS flags of the response (hex) | TO BE FILLED | TO BE FILLED |
| Answer record(s) and TTL | TO BE FILLED | TO BE FILLED |
| Time from query to response (ms, `dns.time`) | TO BE FILLED | TO BE FILLED |
| Screenshot file | TO BE FILLED | TO BE FILLED |

## 1.8 Observations and known issues (found while writing this report)

1. **Transaction ids are passed through.** The proxy forwards the client's query bytes unchanged, so the upstream sees the client's 16-bit id; spoofing resistance on the upstream leg rests on the OS-chosen random source port of the fresh UDP socket and the id check in `_udp_query`. The SafeSearch lookup uses the fixed id `0x5353` (visible in the capture table) with the same port randomisation. This is acceptable for a local filter; it is not a hardened recursive resolver.
2. **Watchdog probe is not answered locally.** `DNSProxy.healthy()` asks for `health.openguard.invalid`, whose docstring says "always answered locally", but the name goes through the normal pipeline: it is forwarded upstream and (as an allowed name) reported through `on_query`. Two consequences, both confirmed by running the code: (a) the engine logs a `domain_query health.openguard.invalid` event about once a minute (the 10 s probe interval is collapsed by the 60 s de-duplication), which would pollute the parent's "top domains" report and the stored event log; (b) when the upstream is silent the probe fails (demonstration step 11), see M5. No code was changed in this task; the fix is small (answer that name inside `_handle` before the pipeline).
3. **Only `http://` shows the explanation page.** HTTPS lookups of a blocked name end in a refused connection; the browser's own error page appears and the tray notification explains.

## 1.9 Conclusion

The proxy's behaviour on the wire matches the design: allowed names are relayed and cached, blocked names are answered locally with a visible sinkhole answer, and special names (SafeSearch, DoH canary, exempt) take their own path. This conclusion rests on the loopback demonstration and the unit tests `agent/tests/test_dns.py` (`test_proxy_blocks_with_visible_sinkhole_and_logs`, `test_proxy_blocks_subdomain_and_forwards_allowed`, `test_proxy_tcp_path`, `test_proxy_exempt_is_forwarded_and_not_logged`, `test_proxy_doh_and_canary_nxdomain`, `test_proxy_safesearch_cname_and_fallback`, `test_proxy_cache_and_not_enforcing_passthrough`); the Windows behaviour is confirmed only once section 1.7 is filled.
