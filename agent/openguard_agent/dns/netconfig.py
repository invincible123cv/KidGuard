"""Point the machine's DNS at the local proxy and always put it back (Phase 2/3).

* Original resolvers per adapter are saved first (and re-used as the proxy's upstream servers).
* Adapters whose DNS came from DHCP are restored with -ResetServerAddresses.
* IPv6: the adapters' IPv6 DNS is set to ::1 (the proxy also listens on [::1]:53) so IPv6 resolvers cannot be a side door.
* verify() is called periodically: if somebody (or some software) changed the DNS, it is re-applied and reported.
Every PowerShell call goes through ``run_ps`` so tests can inject a fake.
"""
from __future__ import annotations

import json
import logging
import subprocess
import sys
from typing import Callable, Dict, List, Optional

log = logging.getLogger("openguard.netconfig")
IS_WINDOWS = sys.platform.startswith("win")
V4, V6 = 2, 23
LOCAL = ("127.0.0.1", "::1")

LIST_SCRIPT = r"""
$up = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.ifIndex })
$rows = @(Get-DnsClientServerAddress | Where-Object { $up -contains $_.InterfaceIndex } | ForEach-Object {
  $dhcp = 0
  try { $dhcp = [int](Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop).Dhcp } catch {}
  [pscustomobject]@{ idx = [int]$_.InterfaceIndex; alias = [string]$_.InterfaceAlias; fam = [int]$_.AddressFamily; servers = @($_.ServerAddresses); dhcp = $dhcp }
})
ConvertTo-Json -InputObject $rows -Compress -Depth 4
"""


def run_powershell(script: str) -> str:
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=40, creationflags=0x08000000)
    if r.returncode != 0:
        raise RuntimeError(f"powershell failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout


class DnsConfigurator:
    def __init__(self, store, run_ps: Callable[[str], str] = run_powershell, enabled: bool = IS_WINDOWS) -> None:
        self.store = store
        self.run_ps = run_ps
        self.enabled = enabled

    # -- reading -----------------------------------------------------------------------------------------
    def snapshot(self) -> List[Dict]:
        out = self.run_ps(LIST_SCRIPT).strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]

    @staticmethod
    def _by_adapter(rows: List[Dict]) -> Dict[int, Dict]:
        ad: Dict[int, Dict] = {}
        for r in rows:
            a = ad.setdefault(r["idx"], {"idx": r["idx"], "alias": r["alias"], "v4": [], "v6": [], "dhcp": 0})
            servers = r["servers"] if isinstance(r["servers"], list) else ([r["servers"]] if r["servers"] else [])
            a["v4" if r["fam"] == V4 else "v6"] = servers
            if r["fam"] == V4:
                a["dhcp"] = int(r.get("dhcp") or 0)
        return ad

    def originals(self) -> Dict[str, Dict]:
        return self.store.get_json("dns_original", {}) or {}

    def upstream_servers(self) -> List[str]:
        """The resolvers the machine used before we took over - the proxy forwards to these."""
        seen: List[str] = []
        for a in self.originals().values():
            for s in a["v4"] + a["v6"]:
                if s not in LOCAL and s not in seen and not s.startswith("fe80"):
                    seen.append(s)
        return seen

    # -- apply / restore ------------------------------------------------------------------------------------
    def apply(self) -> List[int]:
        """Save originals (once per adapter), then point every connected adapter at the local proxy.
        Returns the adapter indexes that were changed."""
        if not self.enabled:
            return []
        current = self._by_adapter(self.snapshot())
        saved = self.originals()
        changed: List[int] = []
        for idx, a in current.items():
            already_local = a["v4"] == ["127.0.0.1"]
            if str(idx) not in saved and not already_local:
                saved[str(idx)] = a                                    # first time we see this adapter: remember its resolvers
            if already_local and a["v6"] in ([], ["::1"]):
                continue
            self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('127.0.0.1','::1')")
            changed.append(idx)
        self.store.set_json("dns_original", saved)
        return changed

    def restore(self) -> None:
        """Put every adapter back the way it was.  Safe to call repeatedly and when nothing was applied."""
        if not self.enabled:
            return
        saved = self.originals()
        for idx, a in saved.items():
            idx = int(idx)
            try:
                self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
                if not a.get("dhcp"):
                    servers = [s for s in a["v4"] + a["v6"] if s not in LOCAL]
                    if servers:
                        quoted = ",".join(f"'{s}'" for s in servers)
                        self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({quoted})")
            except Exception:
                log.exception("restoring DNS of adapter %s failed", idx)
        # adapters we never saw but that may point at us (e.g. a crash during first apply): reset them too
        try:
            for idx, a in self._by_adapter(self.snapshot()).items():
                if str(idx) not in saved and a["v4"] == ["127.0.0.1"]:
                    self.run_ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ResetServerAddresses")
        except Exception:
            log.exception("restore sweep failed")
        self.store.kv_del("dns_original")

    def verify(self) -> List[int]:
        """Return the adapters that no longer point at the proxy (and re-apply)."""
        if not self.enabled:
            return []
        bad = [idx for idx, a in self._by_adapter(self.snapshot()).items() if a["v4"] != ["127.0.0.1"]]
        if bad:
            self.apply()
        return bad
