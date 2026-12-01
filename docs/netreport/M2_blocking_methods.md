# M2 - Comparison of web-blocking methods and why a local DNS proxy was chosen

**Status of the evidence in this section.** This section is *analysis*: a reasoned comparison of four techniques against five criteria, followed by the design decision. The ratings are engineering judgements, not measurements. Where a statement about *our* implementation can be checked, the file or test is named. Measured behaviour of the chosen method is in M1 (packet flow), M3 (bypass tests) and M4 (performance).

## 2.1 The problem

The parent must be able to block categories of web sites and individual domains on a child's Windows PC. The assignment adds constraints that rule out some obvious designs:

- no full URLs, keystrokes or screenshots may be collected (privacy rules), so the filter may only ever see and store host names;
- the child must be told what is blocked and why (principle NT4: no silent failure);
- rules apply to a domain **and all its subdomains** (a 50-domain acceptance test is in `data/test_domains_50.txt`);
- SafeSearch must be enforced for the major search engines;
- the installer must be doable by a lecturer in 15 minutes on a clean VM, without a kernel driver.

## 2.2 The four candidates

1. **Hosts file** (`C:\Windows\System32\drivers\etc\hosts`): map blocked names to `0.0.0.0` or `127.0.0.1`.
2. **Local DNS proxy** (chosen): a resolver on `127.0.0.1:53` that answers blocked names itself and forwards the rest.
3. **HTTP(S) proxy**: a local proxy server that the browser is forced to use (system proxy setting or WinHTTP), deciding per request.
4. **WFP filter** (Windows Filtering Platform): packet filters in the network stack that permit or drop traffic by address, port, protocol or application.

## 2.3 Comparison on the five criteria

| Criterion | Hosts file | Local DNS proxy | HTTP(S) proxy | WFP filter |
|---|---|---|---|---|
| **Accuracy** (blocks the right things, few false positives) | Exact names only. No wildcards: `a.b.c.example.com` is not covered, so subdomains would have to be listed one by one. Cannot do categories or SafeSearch. | Whole-label suffix matching (`example.com` covers every subdomain, `notexample.com` is untouched), categories, per-domain allow/block, SafeSearch via CNAME. Sees host names only, not paths. One shared host (a CDN, a large platform) cannot be split by path. | Highest: sees host and, for plain HTTP, the path. For HTTPS it sees only `CONNECT host:port` unless it breaks TLS. Per-path rules would need full URLs, which the privacy rules forbid us to handle. | Works on IP addresses, ports and programs, not on names. A domain's addresses change and are shared by many sites on CDNs, so a name-based policy is approximated by IP lists that go stale or over-block. Good for "this program may not use the network" and "no outbound port 53/853". |
| **HTTPS handling** | Independent of the protocol (it blocks the name lookup). | Independent of the protocol: the lookup fails or is redirected before TLS starts. Cannot show a page for blocked HTTPS sites (connection refused on the sinkhole instead). | Needs either blind tunnelling (`CONNECT`, only the host name is visible) or TLS interception with a root certificate installed on the child's PC. Interception breaks certificate pinning, weakens the machine and sees full URLs and page contents: rejected for security and privacy. | Does not see inside TLS at all (only IPs/ports); no certificate problem. |
| **Implementation cost** | Very low (write a file), but a file with thousands of names is slow to load and needs admin rights to edit; a subdomain-aware list is not realistic. | Medium: a DNS codec, UDP and TCP listeners, cache, upstream handling, watchdog and DNS restore on every exit path. About 1,000 lines in `agent/openguard_agent/dns/` plus the supervising code in `runtime.py`; the DNS logic is runnable and testable without Windows (the PowerShell part, `netconfig.py`, is not). | Medium to high: a forwarding proxy, system proxy configuration that every application must honour, authentication of the child's session, and a TLS decision. | High: needs the WFP API (user-mode `fwpuclnt` through ctypes, or a kernel callout driver for anything beyond simple filters), elevated installation and careful cleanup so a crash cannot leave the machine without network. Not realistic in the 6-week schedule for a team of two, and untestable on the Linux build machine. |
| **Bypassability** (by a determined child) | Easy: any program can use an IP address; editing the file needs admin rights; DoH and a different resolver ignore it. | Medium: bypassed by hard-coded IP addresses, a VPN, a public web proxy, DoH/DoT with a hard-coded IP, or changing the adapter DNS (needs admin; the agent re-applies it, see M3). All of those also defeat a hosts file. | Medium: applications that ignore the proxy setting (many games, some browsers with their own settings) bypass it; it is also bypassed by a VPN. Harder to bypass than DNS for browsers that honour the system setting. | Lowest for what it covers: a standard user cannot remove a filter, and it applies whatever resolver or protocol the program uses. Still bypassed by a program or address that the rules do not name (a new VPN endpoint). |
| **Performance impact** | None per lookup (OS reads the file); large files slow the DNS Client cache. | One extra loopback hop per lookup; cache hits answered locally. Blocked names are faster than allowed ones (no upstream). Magnitude is measured in M4: TO BE FILLED (with/without agent, p50/p95). | Every request goes through the proxy (connection setup, buffering): the highest per-request cost; TLS interception more. | Very low (in-kernel packet classification). |

## 2.4 Why the local DNS proxy

The requirements can be met by exactly one candidate without extra risk:

- **Subdomains and categories** (a 276-entry, six-category table plus the parent's own rules) need name matching with suffix semantics. Only the DNS proxy and the HTTP proxy have that; the hosts file cannot, and WFP works on addresses.
- **No URLs** (privacy rule). A DNS query contains only a host name. The proxy therefore *cannot* record a URL, a path or a query string, which makes the privacy statement a structural property rather than a promise. The event schema stores the host name only (`agent/openguard_agent/events.py`, `clean_subject`; the server rejects anything else).
- **SafeSearch** is a DNS-level feature of the search engines (CNAME to `forcesafesearch.google.com`, `strict.bing.com`, `restrict.youtube.com`, ...). It is implemented in `dns/safesearch.py` and `DNSProxy._safesearch_answer`; a hosts file cannot do it and WFP cannot do it at all.
- **Explainable blocks.** Because the proxy chooses the answer, a blocked name can resolve to the local block page, which tells the child which site, why, and who set the rule (`dns/blockpage.py`). A dropped packet (WFP) or a refused CONNECT would look like a network fault.
- **No TLS interception and no kernel driver.** The HTTP(S) proxy would force a choice between seeing nothing inside HTTPS and breaking it; WFP needs a level of privilege and complexity that the team could not test on its Linux build machine. A user-mode service that restores DNS on every exit path is something two students can reason about and defend.
- **Testability.** Every decision of the proxy is covered by tests that run on any OS (`agent/tests/test_dns.py`, 50 blocked and 20 education domains, subdomain and label-boundary tests, DoH and SafeSearch tests, TCP path, cache).

## 2.5 What we accept (honest limits of the choice)

- **A DNS filter is a polite gate, not a wall.** A browser or application that resolves names itself (DoH with a hard-coded IP address), a VPN, a web proxy that is not on the list, or a direct IP address defeats it. M3 tests each of these on the VM and reports what actually happens.
- **HTTPS block pages are not shown.** The browser gets a refused connection for `https://` sites; the tray notification tells the child why. Showing a page would require TLS interception, which was rejected above.
- **Granularity is the host name.** The proxy cannot allow `example.com/learning` and block `example.com/games`; a large mixed platform has to be allowed or blocked as a whole. The policy offers a per-domain allow that wins over a category block for exactly this case.
- **Everything depends on the adapters' DNS settings.** The agent re-applies them (`DnsConfigurator.verify`, every 30 s while enforcing) and records a `tamper:dns_changed` event, but there is a window of up to about 35 s (30 s check interval plus the 5 s watchdog loop) after a change.
- **Not implemented, possible later (not tested):** a Windows Firewall / WFP rule that blocks outbound UDP/TCP 53 and TCP 853 except from the agent, closing the "type 8.8.8.8 by hand" and DoT paths at the network layer. This is the natural complement; it was left out because it cannot be validated without the Windows VM and a wrong rule can leave the machine without name resolution.

## 2.6 Decision record

| Item | Decision |
|---|---|
| Chosen method | Local DNS proxy on `127.0.0.1:53` / `[::1]:53` with a visible sinkhole answer and a local block page. |
| Rejected | Hosts file (no subdomains/categories/SafeSearch); HTTP(S) proxy (TLS interception rejected for privacy and security); WFP filter (cost and untestable here; IP-based). |
| Fail mode of the filter | Fail-open for connectivity (if the proxy cannot run, the original DNS settings are restored so the child keeps internet); fail-static for rules while offline (see M5 and `docs/protocol.md` section 9). |
| Accepted residual risk | Documented in M3; none is hidden. |
