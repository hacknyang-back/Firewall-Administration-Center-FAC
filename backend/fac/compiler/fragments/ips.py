"""IDS/IPS fragment: active-response block sets and the NFQUEUE ``ips`` chain.

* ``fac_block4`` / ``fac_block6`` (flags timeout) are always present so that
  manual blocks and Suricata active response (``engine/ids.py``) work in every
  mode, also on kernels without nft_queue. Elements are re-added after each
  apply by ``appliers/ips.py`` (the table is replaced atomically).
  ``fac_cut4`` / ``fac_cut6`` hold pairs (client . server) instead: used when
  only the client's own words point at the server, so nobody else loses it.
  Rules sit at the very top of forward (existing sessions are cut, too) and
  input (except management ports, so an operator cannot lock himself out).
* The ``ips`` base chain (forward, priority filter + 10) queues every packet
  of marked connections (policy ``ips: true`` sets ct mark 0x1) - or of all
  forwarded traffic with ``ips.inline_scope = all`` - to Suricata. It is only
  emitted when IPS mode is on *and* the kernel can load ``queue`` (F-01/F-02).

Refs: wiki.nftables.org "Sets" + "Element timeouts", "Queueing to userspace";
docs.suricata.io/en/suricata-7.0.x/setting-up-ipsinline-for-linux.html
"""
from __future__ import annotations

from ...models import FacConfig

IPS_MARK = "0x00000001"


def fragment(cfg: FacConfig) -> dict:
    from ...engine import suricata  # capability cache (kernel dry-run, cached 5 min)

    st = cfg.settings
    sets = ["set fac_block4 { type ipv4_addr; flags timeout; }",
            "set fac_block6 { type ipv6_addr; flags timeout; }",
            "set fac_cut4 { type ipv4_addr . ipv4_addr; flags timeout; }",
            "set fac_cut6 { type ipv6_addr . ipv6_addr; flags timeout; }"]
    fwd = []
    inp = []
    for fam, s in (("ip", "fac_block4"), ("ip6", "fac_block6")):
        fwd.append(f'{fam} saddr @{s} counter drop comment "fac:ips:block-src"')
        fwd.append(f'{fam} daddr @{s} counter drop comment "fac:ips:block-dst"')
        cut = s.replace("block", "cut")
        fwd.append(f'{fam} saddr . {fam} daddr @{cut} counter drop comment "fac:ips:cut"')
        fwd.append(f'{fam} daddr . {fam} saddr @{cut} counter drop comment "fac:ips:cut"')
        if st.allow_mgmt_ports:
            ports = ", ".join(str(p) for p in st.allow_mgmt_ports)
            inp.append(f'{fam} saddr @{s} tcp dport != {{ {ports} }} counter drop comment "fac:ips:block-in"')
            inp.append(f'{fam} saddr @{s} meta l4proto != tcp counter drop comment "fac:ips:block-in"')
        else:
            inp.append(f'{fam} saddr @{s} counter drop comment "fac:ips:block-in"')

    warnings: list[str] = []
    chains: list[str] = []
    ips_pols = [p for p in cfg.policies if p.enabled and p.ips and p.action == "accept"]
    want_inline = cfg.ips.enabled and cfg.ips.mode == "ips"
    if want_inline:
        cap = suricata.nfqueue_capability()
        if cap["available"]:
            q = f"queue num {st.ips_queue}" + (" bypass" if st.ips_fail_open else "")
            match = "" if cfg.ips.inline_scope == "all" else f"ct mark and {IPS_MARK} == {IPS_MARK} "
            if cfg.ips.inline_scope == "all" or ips_pols:
                chains.append("chain ips {\n\t\ttype filter hook forward priority filter + 10; policy accept;\n"
                              f'\t\t{match}counter {q} comment "fac:sys:ips"\n\t}}')
            else:
                warnings.append("IPS mode is on but no policy has IPS enabled (inline_scope=policies): nothing is queued")
        else:
            warnings.append("IPS inline mode needs the nft_queue/nfnetlink_queue kernel modules, which are not "
                            "available (%s); falling back to IDS (AF_PACKET) + active response blocking"
                            % (cap.get("detail") or cap.get("method")))
    elif ips_pols:
        warnings.append("policies %s have IPS enabled but IPS inline mode is off (Security > IDS/IPS); "
                        "their traffic is inspected only in IDS mode" % [p.id for p in ips_pols])
    return {"sets": sets, "forward_pre": fwd, "input_pre": inp, "chains": chains, "warnings": warnings}
