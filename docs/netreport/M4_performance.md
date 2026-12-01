# M4 - Performance measurements

**Status of the evidence in this section.**

| Part | Status |
|---|---|
| Method, commands, definitions, threats to validity | Written from the code of the measurement tools (`tools/measure_perf.py`, `tools/dns_latency.py`, `tools/measure_latency.py`, `tools/_common.py`). |
| Tools themselves | `dns_latency.py`, `dns_acceptance.py` and `measure_perf.py` were smoke-run in the Linux build sandbox against a development agent (stub upstream resolver) and ran correctly. `measure_latency.py` needs a running server and an enrolled agent and was **not** run. None of those smoke runs is reported as a result. |
| Every number in the result tables | TO BE FILLED. They must be measured on the Windows test VM. No performance figure is claimed in this report without a measurement. |

## 4.1 What is measured

| ID | Metric | Tool | Samples | Condition |
|---|---|---|---|---|
| P1 | Agent CPU %, idle | `tools/measure_perf.py` | 30 (1 per second) | no DNS traffic, session idle |
| P2 | Agent RAM (RSS, MiB), idle | `tools/measure_perf.py` | 30 | same run as P1 |
| P3 | Agent CPU %, under load | `tools/measure_perf.py` | 30 | about 100 DNS queries per second from the same machine |
| P4 | Agent RAM, under load | `tools/measure_perf.py` | 30 | same run as P3 |
| P5 | DNS latency **without** the agent, p50 / p95 | `tools/dns_latency.py --server <upstream>` | at least 30 cold, 30 warm | direct to the upstream resolver |
| P6 | DNS latency **with** the agent, p50 / p95 (cold, warm, blocked name) | `tools/dns_latency.py --server 127.0.0.1` | at least 30 cold, 30 warm, 30 blocked | through the proxy |
| P7 | Dashboard to agent, **policy** change | `tools/measure_latency.py --mode policy` | 30 | target: under 60 s (`docs/protocol.md` section 4) |
| P8 | Dashboard to agent, **urgent command** | `tools/measure_latency.py --mode command` | 30 | target: under 5 s (needs the WebSocket channel) |

## 4.2 Environment record (fill in before measuring)

| Item | Value |
|---|---|
| Windows version and build | TO BE FILLED |
| VM software, vCPUs, RAM | TO BE FILLED |
| Python version / PyInstaller exe or script install | TO BE FILLED |
| Agent version (`agent/openguard_agent/__init__.py`) | TO BE FILLED |
| Upstream resolver used (address, who runs it) | TO BE FILLED |
| Server location (same host, LAN, or other) and TLS (self-signed, pinned) | TO BE FILLED |
| Was the `websockets` package installed in the agent environment? (decides P8) | TO BE FILLED |
| Date, time, other load on the host | TO BE FILLED |

## 4.3 Method

### P1-P4: CPU and RAM (`tools/measure_perf.py`)

1. Start the agent as installed (service). Open an **administrator** PowerShell (psutil needs rights to read a SYSTEM process). The child's session should be at rest; do not touch the VM during the idle phase.
2. From the repository root:

```
python tools\measure_perf.py --name openguard --samples 30 --qps 100 --dns-port 53
```

3. What the tool does: finds all processes whose command line contains `openguard` (the service and the tray; with a script install, the Python process of `openguard_agent`), sums CPU % and RSS over them, and samples **once per second for 30 s with no DNS traffic** (idle). It then sends DNS queries to `127.0.0.1:53` at about 100 per second for another 30 s (a rotation through the names of `data/categories.csv`, so a mix of allowed and blocked names) and samples again (load). CPU % is the process CPU time divided by wall time over each 1 s interval (it can exceed 100 % on several cores). RSS is the resident set size in MiB. The number of queries actually sent is reported; check it is close to 30 x 100.
4. Output: a Markdown and a JSON file in `docs/netreport/captures/` (`perf_<timestamp>.md/.json`). Copy the numbers into Table A.
5. Run the whole procedure three times on different days or reboots and keep all three files; report the one run in the table and mention the spread.

### P5-P6: DNS latency (`tools/dns_latency.py`)

Measure twice and compare. Run both from the **same VM**, back to back, in this order:

```
python tools\dns_latency.py --server <upstream-resolver-ip> --port 53 --label without-agent
python tools\dns_latency.py --server 127.0.0.1 --port 53 --label with-agent
```

`<upstream-resolver-ip>` is the DNS server address that `Get-DnsClientServerAddress` showed **before** the agent was installed (write it down during the set-up; the agent saves the same list as its upstream). The tool bypasses the OS DNS cache because it talks to the resolver directly.

What the tool does: it takes up to `--samples` (default 50) distinct domains from `data/categories.csv` whose category is education, uncategorised or entertainment (the default profile allows them). **Cold:** each name is queried once; at the agent this is a cache miss and the query goes to the upstream. **Warm:** the same names are queried again; at the agent they come from the TTL cache. **Blocked:** a name the agent blocks (`--blocked-sample`, default `www.facebook.com`) is queried 30 times; the agent answers locally. Each query uses a fresh UDP socket and is timed with `time.perf_counter()` around `sendto()` and `recvfrom()`; a 3 s timeout counts as a lost query (reported separately). The tool warns when fewer than 30 cold samples succeeded.

Interpretation: **overhead of the agent** = (with-agent cold p50) - (without-agent cold p50) for the first lookup, and (with-agent warm p50) - (without-agent warm p50) for repeated lookups. Blocked names should be answered faster than allowed ones because no upstream is involved.

### P7-P8: dashboard to agent latency (`tools/measure_latency.py`)

Run **on the child's VM** so that the request and the observation share one clock (no clock-synchronisation error). The agent must be enrolled and online, the server reachable.

```
python tools\measure_latency.py --server https://<host>:8443 --email <parent-email> --child-id <uuid> --mode command --samples 30 --insecure-lab-cert
python tools\measure_latency.py --server https://<host>:8443 --email <parent-email> --child-id <uuid> --mode policy  --samples 30 --insecure-lab-cert
```

The password is typed at a prompt (never on the command line). `--insecure-lab-cert` makes only **this tool** accept the lab's self-signed certificate; the agent itself still pins the certificate.

- **command mode:** sends `add_minutes` (1 minute) as the parent and polls the agent's local IPC every 100 ms until `remaining_seconds` rises by more than 30 s. This is the "urgent command" path (WebSocket push; the heartbeat is the fallback).
- **policy mode:** alternates the weekday quota by 1 minute (creating a new policy version each time) and polls the IPC until `policy_version` reaches the new version. This is the "policy change" path (policy-changed command, then `GET /policy`).
- Latency is `time.perf_counter()` from just before the HTTP request to the moment the change is observed, so it includes the HTTP request time and up to 100 ms of polling resolution. A request that does not show up within 90 s is a **timeout** and is reported. The tool waits 2 s between samples.
- The server records its own view of every command (`issued_at`, `sent_after`, `acked_after`) which you can read with `GET /api/v1/parent/children/<id>/commands` (the dashboard's latency table). Quote both numbers; they measure different things (server clock vs. this tool's polling).

If the `websockets` package is not installed on the agent, commands travel by the heartbeat fast-poll of 10 s instead of the push channel and the 5 s target cannot be met; report that honestly rather than hiding it.

## 4.4 Results (fill in from the VM; do not leave a cell empty)

All times in milliseconds unless stated. "n" is the number of successful samples.

### Table A - Resource usage (P1-P4)

| Condition | n | mean | p50 | p95 | min | max |
|---|---|---|---|---|---|---|
| Idle CPU (%) | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Idle RSS (MiB) | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Load CPU (%) at about 100 queries/s | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Load RSS (MiB) | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Queries actually sent under load | TO BE FILLED | | | | | |
| Processes included (names, PIDs) | TO BE FILLED | | | | | |

### Table B - DNS latency (P5-P6)

| Condition | n | mean | p50 | p95 | min | max | timeouts |
|---|---|---|---|---|---|---|---|
| Without agent, cold | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Without agent, warm | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| With agent, cold | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| With agent, warm (cache hit) | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| With agent, blocked name | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Overhead cold (with - without, p50) | TO BE FILLED | | | | | | |
| Overhead cold (with - without, p95) | TO BE FILLED | | | | | | |

### Table C - Dashboard to agent latency (P7-P8)

| Path | n | p50 (s) | p95 (s) | max (s) | timeouts | Target | Met? |
|---|---|---|---|---|---|---|---|
| Policy change | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | under 60 s | TO BE FILLED |
| Urgent command | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | under 5 s | TO BE FILLED |
| Server's own `acked_after` (urgent), p50 | TO BE FILLED | | | | | | |

### Interpretation (write after measuring)

TO BE FILLED: two to four sentences. State the overhead the agent adds to a first and a repeated lookup, whether the idle footprint is acceptable for a machine used by a child, whether both latency targets were met and, if not, what limited them (heartbeat interval, WebSocket not connected, VM). Report numbers that are not impressive as they are; the assignment rewards an honest explanation of limits.

## 4.5 Definitions

- **Percentile.** `tools/_common.py` computes percentiles by linear interpolation between the closest ranks: sort the samples, let `k = (n - 1) * p / 100`, `lo = floor(k)`, `hi = min(lo + 1, n - 1)`, and `percentile = s[lo] + (s[hi] - s[lo]) * (k - lo)`. So p50 is the median and p95 is the value below which 95 % of the samples fall.
- **Cold / warm.** Cold = first query for a name at that resolver (cache miss at the agent). Warm = repeated query (cache hit at the agent).
- **CPU %.** CPU seconds consumed by the processes divided by elapsed wall seconds over a 1 s interval, times 100, summed over the processes found.
- **RSS.** Resident set size of the processes (the memory actually in RAM), summed over the processes found.

## 4.6 Threats to validity (read before quoting the numbers)

1. **Loopback round trip.** The client-to-proxy hop is on the loopback interface; its cost is tiny and is *included* in "with agent". The difference to "without agent" therefore mixes the proxy's processing with one extra local hop and one extra socket.
2. **Upstream cache state.** A "cold" lookup at the agent can still be a warm hit at a big public resolver (popular names are cached there), so "cold" may understate the real first-lookup cost for rare names. The two runs are made seconds apart on purpose; note any run where the first pass was clearly slower than the second at the *same* resolver.
3. **Virtual machine noise.** Other processes, CPU steal, and host load change the numbers between runs. Repeat three times and report the spread; do not run other heavy work in the VM or on the host.
4. **Synthetic load.** `measure_perf.py` sends queries from the same machine in a single thread at a fixed rate; real browsing is burstier. The 100 queries/s figure is an assumption chosen to be above normal desktop use, not a measured workload.
5. **Names that fail.** Some names in `data/categories.csv` may not resolve at the time of the test; timeouts are reported separately and excluded from the percentiles, so a high timeout count weakens the sample.
6. **Polling resolution.** `measure_latency.py` observes the agent every 100 ms and includes the HTTP time to the server; latencies are accurate to about 0.1 s plus network time, which is fine against a 5 s target and irrelevant against a 60 s target.
7. **Wall-clock vs monotonic.** All tools use `time.perf_counter()` on one machine; they are unaffected by clock changes.
8. **Sample count.** The plan requires at least 30 samples per measurement. The tools print a warning when fewer succeed; do not report a row with fewer.

## 4.7 Files produced

| File | Content |
|---|---|
| `docs/netreport/captures/perf_<timestamp>.md/.json` | Tables A source data |
| `docs/netreport/captures/dns_latency_without-agent_<timestamp>.md/.json` | Table B, without agent |
| `docs/netreport/captures/dns_latency_with-agent_<timestamp>.md/.json` | Table B, with agent |
| `docs/netreport/captures/latency_policy_<timestamp>.md/.json`, `latency_command_<timestamp>.md/.json` | Table C |
