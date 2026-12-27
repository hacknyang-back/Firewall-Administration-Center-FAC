"""DNS filter enforcement (SEC-06, ENGINE_RESEARCH F-24):

* redirect every DNS query (udp/tcp 53) from the filtered zones to the
  firewall's own resolver (nat prerouting ``redirect``), so clients that use
  8.8.8.8 or the upstream directly still get filtered answers;
* reject DNS-over-TLS (tcp/853) and DNS-over-QUIC (udp/853);
* reject HTTPS (TCP 443 and HTTP/3 on UDP 443) to a list of known DoH resolver addresses.
"""
from __future__ import annotations

from ...compiler.nft import _q, _set, merged
from ...compiler.services import dns_listen_interfaces
from ...models import FacConfig


def fragment(cfg: FacConfig) -> dict:
    d = cfg.dns_filter
    if not d.enabled:
        return {}
    ifs = dns_listen_interfaces(cfg)
    if not ifs:
        return {"warnings": ["DNS filter: no LAN/DMZ zone interfaces, DNS redirect is not installed"]}
    iif = f"iifname {_set([_q(i) for i in ifs])}"
    out: dict = {"sets": [], "prerouting": [], "forward_pre": []}
    if d.force_redirect:
        out["prerouting"].append(f'{iif} meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :53 '
                                 f'comment "fac:dns:redirect"')
    if d.block_dot:
        out["forward_pre"] += [
            f'{iif} tcp dport 853 counter reject with tcp reset comment "fac:dns:dot-block"',
            f'{iif} udp dport 853 counter reject comment "fac:dns:doq-block"',
        ]
    for fam, typ, name, ref in (("ip", "ipv4_addr", "fac_doh4", "doh"), ("ip6", "ipv6_addr", "fac_doh6", "doh6")):
        ips = [x for x in d.doh_block_ips if (":" in x) == (fam == "ip6")]
        if ips:
            out["sets"].append(f"set {name} {{ type {typ}; flags interval; elements = {{ {', '.join(merged(ips))} }}; }}")
            out["forward_pre"] += [
                f'{iif} {fam} daddr @{name} tcp dport 443 counter reject with tcp reset comment "fac:dns:{ref}-block"',
                f'{iif} {fam} daddr @{name} udp dport 443 counter reject comment "fac:dns:{ref}-quic-block"',
            ]
    return out
