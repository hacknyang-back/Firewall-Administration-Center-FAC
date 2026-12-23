"""Suricata IDS/IPS applier (order 60: after nftables).

validate  generate the configuration into a scratch directory and run
          ``suricata -T`` (YAML + every rule); NFQUEUE capability check
          (IPS mode degrades to IDS + active response with a warning);
          monitored interfaces must exist in the target.
snapshot  config/rule files + whether Suricata was running (and its mode).
apply     1. re-add active blocks to ``fac_block*`` / ``app_*`` sets (the nft
             table was just replaced atomically, which empties dynamic sets);
          2. write config; start, restart (mode/interfaces/yaml changed) or
             ``reload-rules`` over the unix socket (only rules changed);
             stop when IDS/IPS is disabled.
restore   put the previous files back and return Suricata to its previous
          state; once every engine is back, make the block sets match the list.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from ..engine import ids, suricata
from ..engine.apply import Applier, live_config


def _links(ns):
    from ..engine import system
    try:
        return {l["name"] for l in system.get_links(ns)}
    except Exception:
        return set()


class IpsApplier(Applier):
    name = "ips"
    order = 60
    sections = ("ips", "app_control", "zones", "settings", "policies")
    always = True  # block sets must be re-populated after every nft reload

    def validate(self, cfg, target, ns):
        errors: list[str] = []
        warnings: list[str] = []
        if not cfg.ips.enabled:
            return {"errors": errors, "warnings": warnings}
        if not suricata.installed():
            return {"errors": ["IDS/IPS is enabled but Suricata is not installed (sudo ./install.sh --with-suricata)"],
                    "warnings": warnings}
        sock = str(suricata.paths(_data_dir_hint(), target)["socket"])
        if len(sock.encode()) > 107:  # AF_UNIX sun_path limit: Suricata would start without its control socket
            errors.append(f"Suricata socket path is longer than 107 bytes ({sock}); use a shorter FAC_DATA_DIR")
        if cfg.ips.mode == "ips" and not suricata.nfqueue_available():
            cap = suricata.nfqueue_capability()
            warnings.append(f"inline IPS (NFQUEUE) unavailable ({cap.get('detail') or cap.get('method')}): "
                            "running IDS on AF_PACKET with active-response blocking instead")
        ifs = suricata.monitor_interfaces(cfg)
        if not ifs:
            errors.append("no interfaces to monitor: put interfaces into zones or set ips.interfaces")
        else:
            have = _links(ns)
            # interfaces created by earlier appliers of the same apply (VLANs:
            # network 40, WireGuard: vpn 55) do not exist yet at validation time
            future = {i.name for i in cfg.interfaces if i.vlan_parent}
            if cfg.wireguard.enabled:
                future.add(cfg.wireguard.interface)
            missing = [i for i in ifs if have and i not in have and i not in future]
            if missing and suricata.effective_mode(cfg) == "ids":
                errors.append(f"monitored interfaces do not exist in target {target}: {missing}")
        if cfg.ips.et_open and not suricata.update_rules_path(_data_dir_hint()):
            warnings.append("ET Open rules not downloaded yet (Security > Rules > Update); using FAC local rules")
        tmp = Path(tempfile.mkdtemp(prefix="fac-suricata-validate-"))
        try:
            suricata.write_config(cfg, _data_dir_hint(), target, base=tmp)
            t = suricata.test_config(_data_dir_hint(), target, base=tmp)
            warnings += t.get("warnings", [])
            if not t["ok"]:
                errors.append(f"suricata -T failed: {t['error']}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return {"errors": errors, "warnings": warnings}

    def snapshot(self, target, ns, ctx):
        snap = suricata.snapshot_files(ctx.data_dir, target)
        _set_data_dir(ctx.data_dir)
        return snap

    def apply(self, cfg, target, ns, ctx):
        _set_data_dir(ctx.data_dir)
        cmds: list[str] = []
        mon = ids.get_monitor(ctx.data_dir, target, cfg_provider=lambda: live_config(ctx.store, target))
        rs = mon.resync_blocks(cfg)
        if rs["restored"] or rs["failed"]:
            cmds.append(f"# re-added {rs['restored']} blocked address(es) to nft sets ({rs['failed']} failed)")
        was_running = suricata.installed() and suricata.running(ctx.data_dir, target)
        if not cfg.ips.enabled:
            if was_running:
                suricata.stop(ctx.data_dir, target)
                cmds.append(f"stop suricata ({target})")
            return {"ok": True, "error": None, "commands": cmds}
        old = suricata.snapshot_files(ctx.data_dir, target)
        mode = suricata.effective_mode(cfg)
        info = suricata.write_config(cfg, ctx.data_dir, target, mode)
        new = suricata.snapshot_files(ctx.data_dir, target)
        p = suricata.paths(ctx.data_dir, target)
        yaml_changed = old["files"].get(str(p["yaml"])) != new["files"].get(str(p["yaml"]))
        rules_changed = {k: v for k, v in old["files"].items() if k != str(p["yaml"])} != \
                        {k: v for k, v in new["files"].items() if k != str(p["yaml"])}
        if not was_running or yaml_changed or old.get("state", {}).get("mode") != mode:
            r = suricata.start(cfg, ctx.data_dir, target, mode)
            cmds.append(r.get("command") or "suricata start")
            if not r["ok"]:
                return {"ok": False, "error": f"{r.get('error')}: {(r.get('log') or '')[-300:]}", "commands": cmds}
        elif rules_changed:
            r = suricata.reload_rules(ctx.data_dir, target)
            cmds.append(f"suricatasc -c reload-rules {p['socket']}")
            if not r.get("ok"):
                return {"ok": False, "error": f"rule reload failed: {r.get('error') or r.get('message')}", "commands": cmds}
        else:
            cmds.append(f"# suricata ({mode}) unchanged, {info['rules']} rules")
        return {"ok": True, "error": None, "commands": cmds}

    def restored(self, target, ns, ctx):
        # only now: the nftables applier (restored after this one) brought back a table with its old block sets
        ids.get_monitor(ctx.data_dir, target).resync_blocks(live_config(ctx.store, target))

    def drifted(self, cfg, target, ns, ctx):
        return bool(cfg.ips.enabled) and suricata.installed() and not suricata.running(ctx.data_dir, target)

    def restore(self, snap, target, ns, ctx):
        try:
            suricata.restore_files(ctx.data_dir, target, snap or {"files": {}})
            st = (snap or {}).get("state") or {}
            if (snap or {}).get("running") and suricata.installed():
                cfg = ctx.prev or ctx.store.candidate()
                r = suricata.start(cfg, ctx.data_dir, target, st.get("mode") or "ids")
                if not r["ok"]:
                    return {"ok": False, "error": r.get("error")}
            elif suricata.installed() and suricata.running(ctx.data_dir, target):
                suricata.stop(ctx.data_dir, target)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "error": None}


# validate() does not receive the data dir; remember the last one seen (the
# ApplyManager always snapshots before applying, and the API router sets it at
# startup). Only used for reading ET Open rules and scratch paths.
_DATA_DIR: dict = {"path": None}


def _set_data_dir(d) -> None:
    _DATA_DIR["path"] = Path(d)


def _data_dir_hint() -> Path:
    import os
    return _DATA_DIR["path"] or Path(os.environ.get("FAC_DATA_DIR", "/var/lib/fac"))


APPLIER = IpsApplier()
