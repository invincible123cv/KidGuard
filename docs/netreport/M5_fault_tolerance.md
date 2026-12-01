# M5 - Fault tolerance: network down, server down, agent process killed

**Status of the evidence in this section.**

| Part | Status |
|---|---|
| "Expected behaviour" | Derived from the code (files and functions named) and from `docs/protocol.md` sections 8-9. |
| Automated tests cited | Exist and pass in the Linux build sandbox with simulated time and a simulated platform (`agent/tests/`). They prove the *logic*, not the Windows service machinery. |
| "Actual behaviour" and "recovery time" columns | TO BE FILLED from the Windows VM. Nothing here claims an observed Windows result. |
| One real loopback observation | The watchdog self-test with a silent upstream (section 5.5), from `docs/netreport/captures/loopback_demo_output.txt`, step 11. |

## 5.1 Design in one paragraph (why these behaviours)

The agent is **fail-static** for rules and **fail-open** for connectivity. If it cannot reach the server it keeps enforcing the last good, signed policy and keeps counting time, because cutting the cable must not free the child (`docs/protocol.md` section 9). After `offline_expiry_days` (default 14, range 1-60) without a successful contact it becomes fail-open with a visible notice: blocks, quota and schedule are suspended, the original DNS settings are restored and recording stops; the next successful heartbeat restores enforcement. A crash of the DNS proxy must never leave the child without internet (`runtime.py`: health check, restart, restore). Usage and the outbox live in a local SQLite store, so a restart or a power cut does not lose the rules or the unsent events.

## 5.2 Constants that matter (from the code)

| What | Value | Where |
|---|---|---|
| Heartbeat interval | 60 s | `config.py` `HEARTBEAT_SECONDS` |
| Retry delay after failures | 10, 20, 40, then 60 s (5 s x 2^failures, capped at the heartbeat interval) | `sync/client.py` `SyncClient.run` |
| WebSocket reconnect | 1 s doubling to 60 s, plus up to 1 s jitter | `sync/ws.py` `WsClient.run` |
| Offline expiry | `offline_expiry_days`, default 14 (1-60), measured from the last successful heartbeat on the trusted clock | `engine.py` `_check_offline_expiry`, `config.py` |
| Event outbox | persistent, at most 50,000 rows (oldest dropped), uploaded in batches of at most 200 with a stable `batch_id` | `store/db.py` |
| Usage persisted | at most every 5 s | `engine.py` `persist` |
| Command validity | expires 5 minutes after issue; replays refused (processed ids persisted) | `engine.py` `handle_command`, `docs/protocol.md` section 4 |
| Tray watchdog | 45 s grace after the session becomes active, relaunch at most every 30 s, self-stop after 5 failed launches | `engine.py` `_tray_watchdog` |
| DNS proxy health check | every 10 s; restart after 3 consecutive failures; restore DNS if the restart fails | `runtime.py` `_watchdog`, `_recover_proxy` |
| DNS settings check | every 30 s while enforcing; the watchdog loop runs every 5 s | `runtime.py` `_watchdog`, `netconfig.verify` |
| Service recovery | `sc failure OpenGuardKids reset= 86400 actions= restart/5000/restart/5000/restart/60000`, `failureflag 1` | `scripts/install_service.ps1` |

## 5.3 Scenario 1 - Network down

**Definition.** The VM's network connection is removed (virtual cable unplugged). The server and the agent are both running; they simply cannot reach each other or the internet.

### Expected behaviour (from the code)

1. Every heartbeat fails with a network error. The agent marks itself offline (`Engine.sync_failed`) and retries after 10, 20, 40, then every 60 s. No exception reaches the child; the tray shows the offline state.
2. **Rules keep being enforced.** The cached, HMAC-verified policy stays in force; quota and schedule continue to count and lock from the monotonic clock; app control continues; blocked names are still answered locally (sinkhole) and the block page still works. Allowed names cannot resolve because the upstream is unreachable (this is the same as having no network).
3. Events (domain queries, blocks, warnings, tamper) are queued in the persistent outbox with a stable batch id.
4. A command the parent issued during the outage is not applied while offline; if it is still unexpired (5 minutes) when the agent reconnects it is applied, otherwise it is refused as expired.
5. When the network returns, the next retry (at most 60 s later) succeeds, the agent records the contact, re-anchors if the server time differs by more than 120 s, applies any newer policy, then uploads the queued events. If the response to an upload is lost the **identical** batch is sent again and the server discards the duplicate.
6. If the outage outlasts `offline_expiry_days`, the agent goes fail-open (section 5.1) and recovers at the next contact.

### Automated evidence (Linux build sandbox, simulated time)

| Behaviour | Test |
|---|---|
| Keeps enforcing and counting while the server is unreachable, queues events, then syncs | `agent/tests/test_sync.py::test_disconnect_keeps_enforcing_then_syncs_after_reconnect` |
| Events survive and are replayed without duplicates even if the response was lost | `agent/tests/test_sync.py::test_offline_events_replay_without_duplicates_even_if_the_response_is_lost`; `agent/tests/test_store.py::test_outbox_batches_are_stable_until_acked_so_nothing_is_counted_twice` |
| Fail-static, then fail-open after the expiry, then recovery | `agent/tests/test_engine.py::test_offline_fail_static_then_fail_open_then_recover` |
| Usage and quota day survive a restart | `agent/tests/test_engine.py::test_usage_survives_restart_and_not_a_new_day`; `agent/tests/test_store.py::test_tracker_persistence_roundtrip_and_restart` |
| Expired / replayed / forged commands are refused | `agent/tests/test_engine.py::test_bad_signature_expired_wrong_device_and_replay_rejected` |

### Procedure on the VM

1. Baseline: dashboard shows the device online; tray shows the remaining time. Note the policy version.
2. As administrator, T0 = disconnect: `Disable-NetAdapter -Name "Ethernet" -Confirm:$false` (or remove the virtual cable in the VM settings; use the adapter name from `Get-NetAdapter`).
3. As `kid`, every 10 s for 3 minutes: `nslookup www.facebook.com` (expect `127.0.0.1`), `nslookup khanacademy.org` (expect a failure), and look at the tray (still counting? offline indicator?). Visit `http://www.facebook.com` once to create an event.
4. While offline, as the parent (from another machine or on the host) change the quota in the dashboard. It cannot reach the agent now.
5. T1 = reconnect: `Enable-NetAdapter -Name "Ethernet"`. As admin, every 5 s run `openguard-agent status` (or `python -m openguard_agent status` from the `agent` folder) until `offline : False`; T2 = that moment. In the dashboard, note when the queued event and the new policy version appear (T3).
6. Look at `%ProgramData%\OpenGuardKids\agent.log` (administrator only) for `offline:` lines and, see section 5.5, for `DNS proxy unhealthy: restarting`.

### Results

| Item | Expected | Actual on the VM | Time |
|---|---|---|---|
| Quota still counted and enforced while offline | yes | TO BE FILLED | n/a |
| Blocked name answered locally while offline | yes (`127.0.0.1`) | TO BE FILLED | n/a |
| Allowed name while offline | fails (no upstream) | TO BE FILLED | n/a |
| Tray state while offline | offline notice, still counting | TO BE FILLED | n/a |
| Time from reconnect to `offline : False` (T2 - T1) | at most about 60 s | TO BE FILLED | TO BE FILLED s |
| Time until queued events visible on the dashboard (T3 - T1) | shortly after T2 | TO BE FILLED | TO BE FILLED s |
| New policy version applied after reconnect | yes | TO BE FILLED | TO BE FILLED s |
| Evidence file | | TO BE FILLED | |

## 5.4 Scenario 2 - Server down

**Definition.** The parent's server process is stopped (or crashes) while the machine's network and DNS work normally.

### Expected behaviour (from the code)

1. The agent sees connection refused / timeout, which is handled exactly like scenario 1: offline marker, retry backoff, queued events.
2. **The difference for the child:** the internet works. The DNS proxy forwards allowed names to the real upstream, and the server's own host name is on the exempt list (`runtime.py` adds it), so nothing about the proxy depends on the server. The child keeps browsing under the cached rules; quota and schedule still lock.
3. The parent loses the dashboard and cannot send commands or policy changes until the server is back.
4. On restart of the server (with the **same database**), the agent's next heartbeat succeeds, the access token is refreshed if needed, the WebSocket reconnects with exponential back-off (at most about 60 s plus jitter), queued events are uploaded, and a newer policy is fetched. If the server is replaced by one with an empty database the device is unknown to it: refresh fails, the agent stays offline and reaches the offline-expiry rule; re-enrollment with a new pairing code is then needed. Keep the server's database.
5. `403 device_revoked` is the only server answer that makes the agent drop its rules (and DNS) at once; an unreachable server never does.

### Automated evidence

| Behaviour | Test |
|---|---|
| Unreachable server: keeps enforcing, queues, recovers | `agent/tests/test_sync.py::test_disconnect_keeps_enforcing_then_syncs_after_reconnect` (the test stops the fake server) |
| Expired access token is refreshed and the refresh token rotated | `agent/tests/test_sync.py::test_expired_access_token_is_refreshed_transparently_and_rotated` |
| Only `device_revoked` unenrolls | `agent/tests/test_sync.py::test_device_revoked_unenrolls_and_stops_enforcing` |
| Wrong certificate pin: the connection is refused and nothing is sent | `agent/tests/test_sync.py::test_wrong_pin_refuses_connection_and_sends_nothing` |
| Sync loop starts and stops cleanly | `agent/tests/test_sync.py::test_sync_loop_runs_and_stops` |

The real server was not available in the sandbox; the end-to-end tests in `tests/integration/test_end_to_end.py` cover offline replay against the real server and run on the student's machine.

### Procedure on the VM

1. Baseline as in scenario 1. Note the time and the dashboard's "last seen".
2. T0: stop the server (close the Uvicorn window / stop the process). Keep the VM's network up.
3. As `kid`: `nslookup khanacademy.org` (expect a real address), open an allowed site, `nslookup www.facebook.com` (expect `127.0.0.1`). Let the quota run for a minute and check the tray counts.
4. As admin on the VM, run `openguard-agent status` every 5 s for 3 minutes and note `offline : True` and when it first appears (T0a).
5. T1: start the server again. Poll `openguard-agent status` every 5 s until `offline : False` (T2). On the dashboard, note when the device returns to "online" and when the queued events appear (T3).
6. Optional: during the outage issue an `add_minutes` command and a quota edit as the parent after the server is back; note which are applied (the command may have expired, the policy must apply).

### Results

| Item | Expected | Actual on the VM | Time |
|---|---|---|---|
| Child can browse allowed sites while the server is down | yes | TO BE FILLED | n/a |
| Blocked name still blocked | yes | TO BE FILLED | n/a |
| Agent shows offline | yes | TO BE FILLED | TO BE FILLED s (T0a - T0) |
| Time from server restart to `offline : False` | at most about 60 s | TO BE FILLED | TO BE FILLED s |
| Queued events visible on the dashboard | yes, with their original timestamps | TO BE FILLED | TO BE FILLED s |
| Policy edited in the meantime applied | yes | TO BE FILLED | TO BE FILLED s |
| Evidence file | | TO BE FILLED | |

## 5.5 Known issue found while preparing this section (code not changed)

The watchdog's self-test `DNSProxy.healthy()` sends the query `health.openguard.invalid` to the proxy. Its docstring says the name is "always answered locally", but the name is an ordinary allowed name: the proxy **forwards it to the upstream resolver** and the engine reports it through `on_query`. Observed in the loopback demonstration (step 11, real output, Linux sandbox):

```
== 11 watchdog self-test DNSProxy.healthy() on a proxy with a COLD cache:
   upstream answering          -> True  (0.5 ms)
   upstream silent (outage)    -> False  (1.5 s)   <-- the probe name health.openguard.invalid is forwarded upstream
```

Consequences for fault tolerance (the first is **predicted from the code**, not yet observed on Windows; the second was reproduced with the engine in the sandbox):

1. During a network outage or an unreachable upstream, once the cached negative answer for the probe name has expired (30 s), the probe fails; after 3 consecutive failures (checked every 10 s) `_recover_proxy` restarts the proxy. The restart succeeds, so DNS is **not** restored and the child is not affected, but the proxy and its cache are rebuilt about every 30-40 s for the duration of the outage and the log shows `DNS proxy unhealthy: restarting`. On the VM, look for this line in `agent.log` during scenarios 1 and 2 and record it.
2. Because the probe goes through `on_query`, the engine logs a `domain_query` event for `health.openguard.invalid` about once per minute (the 60 s de-duplication window). Reproduced with the engine and a simulated clock: two such events in two minutes. Over a day that is roughly 1,400 junk events per device, which would show in the parent's "top domains" list and in the stored event log.

The suggested fix is a few lines: answer that name inside `_handle`, before the pipeline, with a fixed local reply (and do not call `on_query`).

## 5.6 Scenario 3 - Agent process killed

Three different processes can be killed; they have different consequences.

### Expected behaviour (from the code)

**3a. The tray (a user process; the child can end it).**
- Enforcement is done by the service, so quota, schedule, DNS and app control continue.
- The service notices the missing tray (`Engine._tray_watchdog`): after the 45 s grace it queues `tamper:tray_missing` once and relaunches the tray in the child's session (`CreateProcessAsUser`), at most every 30 s. If five launches fail, the agent stops itself and disables its own start-up (`tray_cannot_display`): the system must never run invisibly to the child.

**3b. The service process, killed by an administrator (`Stop-Process -Force`) or crashing.**
- A forced kill skips every cleanup path (`atexit`, `finally`), so the adapters keep pointing at `127.0.0.1` with **nothing listening**: name resolution fails (the child's DNS is dead) until the service is back. `scripts/restore_dns.ps1` is the emergency way out.
- The Service Control Manager restarts the service after 5 s (first and second failure) and after 60 s (third); what happens after the third failure within the 86,400 s reset period is **to be verified** (the Windows documentation says the last action is repeated; do not assume it).
- On start the engine finds `clean_shutdown != 1`, queues `agent_state:start` and `tamper:service_killed`; the stored policy is verified again (HMAC); usage is restored from the store (at most about 5 s of counted time can be lost, the persist interval); the watchdog re-applies DNS (the saved original resolvers are kept, so `restore` still works). During the gap **nothing counts and nothing locks**.
- A graceful `Stop-Service` / `net stop` by an administrator runs `AgentRuntime.stop()`, which restores DNS; the SCM does **not** restart a service that was stopped on purpose, so the machine is unmanaged until it is started again. This is the intended administrator path.

**3c. A child without admin rights** cannot end or stop a SYSTEM service (access denied) and cannot write to the agent's data folder (ACL: SYSTEM and Administrators only; `store/acl.py`, installed by `openguard-agent lockdown`).

### Automated evidence

| Behaviour | Test |
|---|---|
| Killed tray is relaunched, enforcement continues | `agent/tests/test_engine.py::test_killed_tray_is_relaunched_and_enforcement_continues` |
| Tray cannot be shown: relaunch attempts, then self-stop, `tray_missing` recorded | `agent/tests/test_engine.py::test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown` |
| An unclean previous run is recorded at the next start | `agent/tests/test_engine.py::test_unclean_shutdown_is_recorded` |
| Usage survives a restart; not mistaken for a new day | `agent/tests/test_engine.py::test_usage_survives_restart_and_not_a_new_day` |
| A modified stored policy is refused at start | `agent/tests/test_engine.py::test_stored_policy_modified_on_disk_is_refused_at_start` |
| DNS port in use does not crash the agent | `agent/tests/test_runtime.py::test_dns_port_in_use_does_not_crash_agent` |
| Proxy survives garbage packets and reports healthy | `agent/tests/test_dns.py::test_proxy_survives_garbage_and_reports_healthy` |
| ACL commands use well-known SIDs and remove inheritance | `agent/tests/test_store.py::test_acl_commands_use_well_known_sids_and_remove_inheritance` (command text only; not executed on Windows) |

Not covered by any automated test: the SCM restart, the `sc failure` settings, DNS being dead after a forced kill, `CreateProcessAsUser`, and the effective ACL on Windows.

### Procedure on the VM

1. Baseline: `Get-Service OpenGuardKids` shows Running; `sc qfailure OpenGuardKids` shows the three restart actions (copy the output into your notes).
2. **3a.** As `kid`: Task Manager > End task on the OpenGuard tray. T0 = time. Watch for the tray returning (expect about 45-75 s: the grace period plus the watchdog tick) and check the dashboard for `tray_missing`. Meanwhile `nslookup www.facebook.com` must still return `127.0.0.1`.
3. **3c.** As `kid`: `Stop-Service OpenGuardKids` and Task Manager > End task on `openguard-service.exe`; try to open `C:\ProgramData\OpenGuardKids\agent.db`. Expect access denied for all three. Record the messages.
4. **3b.** As `admin`: `Stop-Process -Name openguard-service -Force` (script install: the Python process named `python`/`pythonw` running `openguard_agent`; find it with `Get-CimInstance Win32_Process | Where CommandLine -like "*openguard*"`). T0 = time. As `kid`, run `nslookup khanacademy.org` every 2 s until it works again. T1 = first successful answer. Note `Get-Service` status over time, the dashboard events (`service_killed`, `start`) and the log.
5. Repeat the forced kill three more times within a few minutes to see what the SCM does after the third failure (T for each restart).
6. Graceful stop for comparison: `Stop-Service OpenGuardKids` as admin; `nslookup www.facebook.com` as `kid` (DNS should work normally and block rules are off); `Start-Service OpenGuardKids`.

### Results

| Item | Expected | Actual on the VM | Time |
|---|---|---|---|
| 3a Tray relaunched after the child ends it | yes | TO BE FILLED | TO BE FILLED s |
| 3a Blocked names still blocked meanwhile | yes | TO BE FILLED | n/a |
| 3a Dashboard event | `tamper:tray_missing` | TO BE FILLED | n/a |
| 3c `kid` can stop / end the service | no (access denied) | TO BE FILLED | n/a |
| 3c `kid` can read the data folder | no | TO BE FILLED | n/a |
| 3b Service restarted by the SCM | after about 5 s | TO BE FILLED | TO BE FILLED s |
| 3b DNS unavailable for the child during the gap | yes | TO BE FILLED | TO BE FILLED s (T1 - T0) |
| 3b Dashboard events after restart | `service_killed`, `start` | TO BE FILLED | n/a |
| 3b Usage lost by the kill | at most about 5 s | TO BE FILLED | TO BE FILLED s |
| 3b Restarts 1, 2, 3, 4 (delays) | 5 s, 5 s, 60 s, then TO BE FILLED | TO BE FILLED | TO BE FILLED |
| Graceful stop: DNS restored, rules off | yes | TO BE FILLED | n/a |
| Evidence file | | TO BE FILLED | |

## 5.7 Summary and honest limits

| Failure | Rules while it lasts | Internet for the child | Recovery |
|---|---|---|---|
| Network down | last good policy enforced (fail-static) | none anyway | next heartbeat, at most about 60 s after reconnect |
| Server down | last good policy enforced | works | next heartbeat after the server is back |
| Outage longer than `offline_expiry_days` | suspended (fail-open), notice shown | works | next successful heartbeat |
| Tray killed | enforced by the service | works | relaunched by the service |
| Service killed (admin) | **not enforced** during the gap; nothing is counted | **DNS dead** until restart | SCM restart (about 5 s plus start-up), then `service_killed` is recorded |
| Service stopped gracefully (admin) | off until started | works (DNS restored) | an administrator must start it |

The weak point is the forced kill of the service by an administrator: during the gap the child's time is not counted and DNS is dead rather than open. A standard-user child cannot cause it. Two mitigations were left out: restoring DNS from a second watcher process, and using the SCM's failure action "run a program" to execute the DNS restore if the service fails repeatedly.
