# Network technical report (M1-M6)

| File | Section |
|---|---|
| `M1_packet_flow.md` | Packet flow: browser -> stub resolver -> agent DNS proxy -> blocklist -> answer |
| `M2_blocking_methods.md` | hosts file vs DNS proxy vs HTTP(S) proxy vs WFP, and why a DNS proxy |
| `M3_bypass_analysis.md` | Bypass techniques, countermeasures, residual risk |
| `M4_performance.md` | CPU/RAM, DNS latency, dashboard-to-agent latency (>= 30 samples each) |
| `M5_fault_tolerance.md` | Network down / server down / agent killed |
| `M6_time_sync.md` | Monotonic trusted clock, thresholds, tamper test |

**What is real and what is a placeholder.** Design, code references and the loopback/simulation outputs were produced in a Linux build
sandbox and are labelled as such. Everything that needs the Windows VM is marked `TO BE FILLED` (searchable). Nothing in these files is an
invented measurement.

## Evidence checklist (do this on your VM, then fill the markers)

1. `scripts\setup_test_vm.ps1`, then install the agent (README section 4). Snapshot the VM.
2. **M1:** Wireshark on the loopback/Ethernet adapter, filter `dns`, query an allowed and a blocked name; annotate (template in
   `captures/TEMPLATE_wireshark_notes.md`); save `captures/m1_windows.pcapng`, `m1_allowed.png`, `m1_blocked.png`.
3. **M3:** run each bypass attempt from the procedure column, record what happened and screenshots in `captures/m3_*.png`.
4. **M4:** `python tools\measure_perf.py`, `tools\dns_latency.py --label without-agent` then `--label with-agent`, `tools\measure_latency.py` (>= 30 samples; the scripts enforce it).
5. **M5:** do the three scenarios with a stopwatch; note recovery times.
6. **M6:** `python tools\clock_tamper_test.py` and `--live --yes-this-is-my-test-machine`.
7. Replace every `TO BE FILLED`, then build the PDF: `python tools\build_netreport_pdf.py` -> `BaoCaoKyThuatMang.pdf` in the repository root.
   (`grep -rn "TO BE FILLED" docs/netreport` must return nothing before you submit.)

Only test bypasses on your own VM or computer.
