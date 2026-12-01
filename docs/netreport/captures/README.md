# captures/

Raw evidence. Files already here were produced in the Linux build sandbox:

| File | What |
|---|---|
| `loopback_demo.py` | Starts the real DNS proxy against a stub upstream and runs a fixed query sequence (`python loopback_demo.py`; `sudo ... --pcap out.pcap` records the packets) |
| `loopback_demo_output.txt`, `loopback_capture.pcap` | Output of that run (open the pcap in Wireshark) - **not** a Windows capture |
| `make_figures.py` | Regenerates `../img/*.png` |
| `clock_tamper_sim_*.md/.json` | Simulation output (M6) |
| `dns_acceptance_*.md/.json` | 50 blocked / 20 education acceptance run against a dev proxy |

Put **your** evidence here: `m1_windows.pcapng`, `m1_allowed.png`, `m1_blocked.png`, `m3_*.png`, and the `perf_*`, `dns_latency_*`, `latency_*` reports written by the tools.
