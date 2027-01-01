"""Read-only comparisons for the classroom. No policy editing, no execution of user text."""
from __future__ import annotations

from hashlib import sha256
from ipaddress import ip_address, ip_network

from ..compiler.nft import AddressResolver


def version(cfg):
    return sha256(cfg.model_dump_json().encode()).hexdigest()[:16] if cfg else None


def changes(old, new):
    rows = []
    for section in ("zones", "addresses", "services", "policies", "nat"):
        ordered = section in ("policies", "nat")

        def index(cfg):
            return {(r.id if ordered else r.name): ({"order": i} if ordered else {}) | r.model_dump()
                    for i, r in enumerate(getattr(cfg, section), 1)} if cfg else {}

        a, b = index(old), index(new)
        for k in dict.fromkeys([*a, *b]):
            if a.get(k) != b.get(k):
                rows.append(dict(section=section, key=k, before=a.get(k), after=b.get(k)))
    return rows


def _span(token):
    if "-" in token:
        lo, hi = map(ip_address, token.split("-"))
    else:
        n = ip_network(token, strict=False)
        lo, hi = n.network_address, n.broadcast_address
    return int(lo), int(hi)


def _ports(cfg, names):
    groups = {}
    if "any" in names:
        return {"*": [(0, 65535)]}
    for s in cfg.services:
        if s.name not in names:
            continue
        if s.protocol == "any" and not s.ports:
            return {"*": [(0, 65535)]}
        for proto in (["tcp", "udp"] if s.protocol == "any" else [s.protocol]):
            for p in s.ports or ["0-65535"]:
                bounds = p.split("-")
                groups.setdefault(proto, []).append((int(bounds[0]), int(bounds[-1])))
    return groups


def _relation(a, b):
    """Does union A cover union B? Closed intervals. None denotes a disjoint pair."""
    if not any(l <= y and x <= r for l, r in a for x, y in b):
        return None
    for x, y in b:
        for l, r in sorted(a):
            if l <= x <= r:
                x = r + 1
        if x <= y:
            return False
    return True


def overlaps(cfg):
    """Compare enabled rules pairwise. A warning is never permission to remove a rule."""
    res = AddressResolver(cfg.addresses)
    zones = {z.name: set(z.interfaces) for z in cfg.zones}

    def scope(p):
        dims = [zones.get(z, {"*"}) for z in (p.src_zone, p.dst_zone)]
        src, dst = (res.expand(v) or (["0.0.0.0/0"], ["::/0"]) for v in (p.src, p.dst))
        parts = {}
        for fam in range(2):
            for proto, ports in _ports(cfg, p.service).items():
                if not src[fam] or not dst[fam] or proto == ("icmp", "icmpv6")[1 - fam]:
                    continue
                parts[fam, proto] = (list(map(_span, src[fam])), list(map(_span, dst[fam])), ports)
        return dims, parts

    def compare(a, b):
        (za, pa), (zb, pb) = a, b
        if not all(za + zb) or not pa or not pb:
            return "unknown"
        full = True
        for left, right in zip(za, zb):
            if "*" not in left:
                if "*" not in right and left.isdisjoint(right):
                    return None
                full &= right <= left
        common = False
        for (family, proto), dims in pb.items():
            candidates = [x for (f, p), x in pa.items() if f == family and (p == proto or "*" in (proto, p))]
            covered = False
            for x in candidates:
                rel = [_relation(i, j) for i, j in zip(x, dims)]
                common |= None not in rel
                covered |= all(rel) and (proto != "*" or (family, "*") in pa)
            full &= covered
        return "shadow" if full else "partial" if common else None

    seen, rows = [], []
    for rule in cfg.policies:
        if not rule.enabled:
            continue
        spec = scope(rule)
        for first, old in seen:
            kind = compare(old, spec)
            if not kind:
                continue
            if rule.schedule or first.schedule or rule.ips or first.ips:
                kind = "unknown"
            elif kind == "shadow" and compare(spec, old) == "shadow" and (rule.action, rule.log) == (first.action, first.log):
                kind = "duplicate"
            rows.append(dict(kind=kind, first=first.id, later=rule.id, actions=[first.action, rule.action]))
        seen.append((rule, spec))
    return rows
