# M6 - Time synchronisation and clock-tamper resistance

**Status of the evidence.** The design and thresholds below are read from `agent/openguard_agent/clock.py` and `config.py`. The tables
in 6.4 are a **deterministic simulation on Linux** (fake clocks driving the real `TrustedClock` and `Engine`), not a Windows
measurement. The Windows-VM table in 6.5 is `TO BE FILLED`.

## 6.1 Why the agent cannot trust the OS clock

Quota, schedule and "today" all depend on time. A child with the right to change the system time (Windows allows a standard user
to change it unless policy forbids it) could set the clock back 3 hours to regain time, forward a day to reset the quota, or "creep"
the clock slowly so no single jump looks suspicious. The agent therefore never uses the wall clock directly for *elapsed time*.

## 6.2 Design

**Trusted clock** (`TrustedClock`):

```
trusted_now = anchor_wall + (monotonic_now - anchor_mono)
```

* `time.monotonic()` cannot be changed by the user, so elapsed time and countdowns are immune to clock changes.
* **Every tick** (`observe()`, about once per second): `drift = os_wall - trusted_now`.
  * `|drift| <= 5 s` (`CLOCK_TOLERANCE_SECONDS`): normal. The anchor follows the OS clock by **at most 200 ppm** (`SLEW_PPM`,
    0.2 s per 1000 s) to absorb oscillator differences and NTP slewing.
  * `|drift| > 5 s`: the clock was changed. `suspect = true`, a `tamper` event is queued (`clock_backward` or `clock_forward`, with
    the magnitude in `duration_sec`), once per distinct jump, and the **trusted time keeps running unaffected**. When the OS clock returns
    to within tolerance, `suspect` clears.
  * The 200 ppm limit is what stops creeping: an attacker who moves the clock by +4 s every second is judged on drift from the
    trusted line, not on the size of each step, and is flagged after the 5 s tolerance is exceeded (2 s in the simulation below).
* **Every heartbeat** (60 s, `Engine.server_time`): the server's time (corrected by half the round trip) is compared with the trusted
  clock. If they differ by more than **120 s** (`SERVER_DRIFT_SECONDS`) a `tamper:server_time_mismatch` event is recorded and the trusted
  clock is **re-anchored to the server time** (this also repairs a machine whose clock was wrong from the start). The server also stores `clock_suspect` and
  `clock_drift_sec` per device for the dashboard.
* **Reboot rollback:** the monotonic clock restarts at boot, so the last trusted time is persisted (`clock_last` in the store, written on
  the persist interval and at clean shutdown). At start the anchor is `max(os_wall, persisted_last)`: setting the clock back and rebooting
  does not move the trusted time backwards.
* **What is not counted:** gaps between ticks longer than 5 s (sleep, hibernate, debugger pause) are never counted as usage.

| Constant | Value | Reason |
|---|---|---|
| Tolerance OS vs trusted | 5 s | larger than normal NTP steps, small enough to catch real changes |
| Slew limit | 200 ppm | typical crystal error is tens of ppm; blocks creeping attacks |
| Server mismatch | 120 s | heartbeat is 60 s with network jitter; avoids false alarms |
| Re-anchor | on mismatch only | a lying server clock is a server-side risk (accepted) |

**Behaviour on a tamper event.** Quota and schedule use the trusted clock, so a set-back does **not** add quota and a set-forward does
not start a new day (`test_clock_set_back_3_hours_does_not_increase_quota_and_is_recorded`,
`test_clock_forward_one_day_does_not_reset_the_day`). The child is not punished; the parent sees the event.

## 6.3 Automated tests (all pass in the build sandbox)

`agent/tests/test_clock.py` (7): back 3 h detected and trusted time does not move back; forward jump reported once not every tick; small
drift tolerated and followed; creeping clock caught; restoring the clock clears `suspect`; server sync re-anchors on a large mismatch;
persisted last time prevents a start in the past. `agent/tests/test_engine.py` (2): quota not increased / day not reset.
`agent/tests/test_sync.py`: `test_server_time_mismatch_is_recorded_and_clock_reanchored`.

## 6.4 Simulation results (`python tools/clock_tamper_test.py`)

Deterministic simulation on Linux (Python 3.13). Saved as `captures/clock_tamper_sim_20261129-140701.md/.json`.

| Scenario | Result |
|---|---|
| Clock set back 3 h | remaining 3480 s before, **3470 s** 10 s later (decreased, not increased); event `tamper:clock_backward` magnitude 10800 s; `suspect = true` |
| Clock set forward 1 day | used 120 s -> 125 s (**no day reset**); event `tamper:clock_forward` magnitude 86400 s |
| Creeping clock, +4 s every second | detected after **2 s** |
| Small NTP step, +2 s | tolerated, **no event** |
| Server time 1 h ahead | event `tamper:server_time_mismatch` 3600 s, clock re-anchored |

These show the **logic**. They do not show that Windows lets a standard user move the clock in a way the agent sees as modelled, nor how
the service behaves with real timers.

## 6.5 Windows VM test (to be run by the student)

Run in an administrator PowerShell on the test VM with the service running and the child signed in:

```powershell
python tools\clock_tamper_test.py --live --yes-this-is-my-test-machine
```

The script reads the agent state through the local IPC, sets the Windows clock back 3 hours, waits 15 s, reads again, restores the clock
and reads a third time. Also check manually: the dashboard device page shows the clock warning, the child's remaining time did not increase,
and the event `clock_backward` appears in the reports. Then repeat with the clock set forward 1 day and with a reboot while the clock is set back.

| Step | Remaining before | Remaining after | `clock_suspect` | Event seen on dashboard | Notes |
|---|---|---|---|---|---|
| Back 3 h | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Restore clock | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Forward 1 day | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Back 3 h + reboot | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Windows time service re-sync (normal NTP) | TO BE FILLED | TO BE FILLED | TO BE FILLED | no false alarm expected | TO BE FILLED |

## 6.6 Limits (be ready to defend)

* Total offline and rebooted for days: trusted time starts from `max(os_wall, persisted_last)`; an attacker can *advance* time by
  moving the clock forward before a reboot (this only costs the child quota days, not the reverse).
* If the server's clock is wrong, the agent re-anchors to it; the server is trusted for time (single trusted party).
* A child with administrator rights can stop the service, which no clock logic can prevent (see M3).

![Trusted clock diagram](img/m6_trusted_clock.png)
