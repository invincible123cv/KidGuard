# Wireshark annotation template (M1)

Capture on the VM: adapter = ____ ; filter = `dns || (tcp.port==8080)` ; agent DNS address = ____

For each of the two exchanges, take a screenshot with the DNS request/response expanded and fill in:

| Item | Allowed query (e.g. khanacademy.org) | Blocked query (e.g. a social site) |
|---|---|---|
| Frame numbers (query / response) | TO BE FILLED | TO BE FILLED |
| Source -> destination of the query | stub resolver -> agent proxy (expect 127.0.0.1:53) | same |
| Is there a second query from the agent to the upstream? | expect YES (forwarded) | expect NO (answered locally) |
| Response code and answer | NOERROR, real address | NOERROR, 127.0.0.1 (sinkhole) and ::1 for AAAA |
| TTL in the answer | TO BE FILLED | TO BE FILLED (short) |
| Time between query and response (`dns.time`) | TO BE FILLED | TO BE FILLED |
| What the browser does next | HTTPS to the real server | HTTP to 127.0.0.1:8080 block page |

Annotate with arrows/boxes: (1) query, (2) agent decision, (3) upstream leg (allowed only), (4) response. Caption each screenshot with what
the reader should notice.
