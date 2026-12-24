"""IP forwarding (order 51: right after the ruleset is loaded; restored right before it is removed).

The installer leaves forwarding alone, so a machine with FAC but without a confirmed ruleset is not a router.
Kernel: https://docs.kernel.org/networking/ip-sysctl.html (``net.ipv4.ip_forward``, ``net.ipv6.conf.all.forwarding``).

``<data>/forwarding.before`` (sysctl.conf format, host only) lists the switches FAC turned on, with the value they had.
It is used when forwarding is switched off in the settings, when a first apply is undone, and by
``install.sh --uninstall`` (``sysctl -p``)."""
from __future__ import annotations

from ..engine import runner
from ..engine.apply import Applier

KEYS = ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")
RECORD = "forwarding.before"


def _read(ns) -> dict[str, str]:
    """Current values; a switch the kernel does not have (IPv6 disabled) is left out."""
    out = {}
    for k in KEYS:
        r = runner.run(["sysctl", "-n", k], ns=ns, record=False)
        if r.ok:
            out[k] = r.stdout.strip()
    if KEYS[0] not in out:
        raise RuntimeError("cannot read net.ipv4.ip_forward")
    return out


def _write(values: dict[str, str], ns) -> tuple[list[str], list[str]]:
    cmds, errs = [], []
    for k, v in values.items():
        r = runner.run(["sysctl", "-w", f"{k}={v}"], ns=ns)
        cmds.append(r.cmdline)
        if not r.ok:
            errs.append(r.stderr.strip() or f"sysctl exited {r.rc}")
    return cmds, errs


def _parse(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
    return {k.strip(): v.strip() for k, v in pairs if k.strip() in KEYS and v.strip() in ("0", "1")}


class ForwardingApplier(Applier):
    name = "forwarding"
    order = 51
    sections = ("settings",)

    def _record(self, target, ctx):
        """Only the host outlives FAC: the Lab builds its firewall with forwarding on."""
        return ctx.data_dir / RECORD if target == "host" else None

    def snapshot(self, target, ns, ctx):
        f = self._record(target, ctx)
        return {"live": _read(ns), "record": f.read_text() if f and f.exists() else None}

    def _save(self, f, text: str | None, ctx) -> None:
        if f and text:
            ctx.store.write_text(f, text)
        elif f:
            f.unlink(missing_ok=True)

    def apply(self, cfg, target, ns, ctx):
        f = self._record(target, ctx)
        before = _parse(f.read_text()) if f and f.exists() else {}
        live = _read(ns)
        if not cfg.settings.ip_forward:
            cmds, errs = _write({k: v for k, v in before.items() if live.get(k, v) != v}, ns)
            if not errs:
                self._save(f, None, ctx)
            return {"ok": not errs, "error": "; ".join(errs) or None, "commands": cmds}
        off = {k: v for k, v in live.items() if v != "1"}
        if off:  # recorded first: a crash in between must not lose the old value
            self._save(f, "# switched on by HackNyang FAC; the values from before\n"
                       + "".join(f"{k} = {v}\n" for k, v in {**before, **off}.items()), ctx)
        cmds, errs = _write({k: "1" for k in off}, ns)
        return {"ok": not errs, "error": "; ".join(errs) or None, "commands": cmds}

    def restore(self, snap, target, ns, ctx):
        live = _read(ns)
        cmds, errs = _write({k: v for k, v in snap["live"].items() if live.get(k) != v}, ns)
        self._save(self._record(target, ctx), snap["record"], ctx)
        return {"ok": not errs, "error": "; ".join(errs) or None, "commands": cmds}

    def drifted(self, cfg, target, ns, ctx):
        return cfg.settings.ip_forward and "0" in _read(ns).values()


APPLIER = ForwardingApplier()
