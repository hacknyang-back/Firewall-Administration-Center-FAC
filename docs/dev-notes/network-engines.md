# Network service engines (v0.2.0) — DNS filter, WireGuard VPN, QoS, interfaces/routes

Owner: network-engines work stream. Status: implemented, unit + real-kernel tests in the Practice Lab.
This note is the contract for the GUI (every endpoint with request/response examples), the
verification matrix (cloud vs VMware) and the install-script additions.

Requirements covered: NET-03, NET-04, NET-08, SEC-05, SEC-06, VPN-01, VPN-02, QOS-01, QOS-02.

## 1. Architecture

All four engines plug into the common `validate → snapshot → apply → confirm / auto-rollback`
flow (`engine/apply.py`), so a single `POST /api/apply` changes nftables *and* interfaces, VPN,
DNS and QoS atomically from the operator's point of view, and a missed confirm restores all of them.

| Applier (`fac/appliers/*.py`) | order | config sections that trigger it | engine module |
|---|---|---|---|
| `network` | 40 | `interfaces`, `routes` | `engine/network.py` |
| `nftables` (built-in) | 50 | always | `compiler/nft.py` + fragments |
| `forwarding` | 51 | `settings` | `appliers/forwarding.py` (IP forwarding on after the ruleset; `<data>/forwarding.before` keeps the old values for an undone first apply and `install.sh --uninstall`) |
| `vpn` | 55 | `wireguard` | `engine/vpn.py` |
| `dns` | 60 | `dns_filter`, `zones`, `app_control` | `engine/dnsfilter.py` |
| `qos` | 70 | `qos`, `services`, `addresses` | `engine/qos.py` |

nft fragments (pure): `compiler/fragments/dns.py` (DNS redirect, DoT/DoQ/DoH block),
`compiler/fragments/qos.py` (classification chain `qos`). Comment ids: `fac:dns:redirect`,
`fac:dns:dot-block`, `fac:dns:doq-block`, `fac:dns:doh-block`, `fac:dns:doh6-block`, `fac:dns:doh-quic-block`, `fac:dns:doh6-quic-block` (HTTP/3),
`fac:qos:<class name>` — they show up in `rule_hits` of lab probes and in `/api/counters`.

Pure generators stay in `compiler/services.py` (`tc_plan`, `tc_commands`, `dnsmasq_conf`,
`wireguard_conf`, `wireguard_client_conf`, `dns_listen_interfaces`); `suricata_nfq_snippet`
is untouched. `GET /api/compile/services` still works (tc preview = stock Ubuntu kernel caps).

### 1.1 Interfaces & static routes (NET-03/04/08) — `engine/network.py`
* **Diff apply**: `read_state()` (`ip -j -d addr`, `ip -j route show proto 250`) → `diff()` emits only
  the needed `ip` commands (op kinds `vlan-add/vlan-del/alias/mtu/addr-add/addr-del/up/down/route-add/route-del`).
* Ownership: interfaces listed in `cfg.interfaces`. `addresses: []` = addresses unmanaged (MTU/state only);
  non-empty = exactly that set. FAC VLANs carry `ip link ... alias fac:vlan` and are deleted when removed
  from the config. Static routes use `proto 250`; VPN peer routes `proto 251`.
* **Validation** (`validate_against`): interface/VLAN parent exists, kernel VLAN support, duplicate IPs /
  overlapping subnets (config vs config and vs other live interfaces), gateway on a connected subnet
  (live or newly configured), gateway is not a local address, duplicate route keys, default-route warning,
  **management address protection**: the router middleware (`api/netops.py:setup`) remembers the local
  address every `/api/*` request arrived on; removing it (or downing its interface) warns, and is an
  error when `settings.confirm_timeout_sec == 0` (no auto-rollback safety net) / when downing the interface.
* **Snapshot/restore**: full state snapshot; restore touches only interfaces of the old/new config plus FAC
  VLANs (so wg0/ifb owned by other engines are left to them), flushes and re-creates proto-250 routes.
* **Post-apply verification** (`verify`): link up + addresses present, route installed, gateway reachable
  (`ping -c1 -W1` or neighbour state REACHABLE/STALE/DELAY/PERMANENT). Returned as `verify` in the apply
  step and as warnings (does not fail the apply).
* Kernel capability probe `kernel_caps()` runs in a throw-away namespace `facprobe-<pid>` (no host change),
  cached 1 h: `vlan, wireguard, ifb, qdisc:{fq_codel,sfq,cake,pfifo,tbf,htb,ingress}, filter:{flower,u32},
  action:mirred, wireguard_go, wg_tool, dnsmasq`.

### 1.2 DNS filter (SEC-05/06) — `engine/dnsfilter.py`
* dnsmasq instance owned by FAC. lab → runs inside `fac-fw` (listens on the LAN/DMZ zone interfaces with
  `bind-dynamic`), upstream forced to the lab Internet DNS `203.0.113.50`; host → `fac-dnsmasq.service`
  when `/etc/systemd/system/fac-dnsmasq.service` exists and systemd is PID 1, else supervised by `procs`.
* Files `<data>/dns/<target>/`: `dnsmasq.conf`, `blocklist.conf` (`address=/d/` = NXDOMAIN incl.
  sub-domains, or `address=/d/#` = 0.0.0.0/:: in `block_mode: null`), `index.json` (domain→category for
  statistics), `safesearch.hosts`, `dnsmasq.log`, `dnsmasq.pid`, `dnsmasq.err`.
* Lists: bundled categories `fac/content/blocklists/*.txt` (ads, trackers, malware, phishing, adult,
  gambling, social, streaming, p2p, doh — small curated samples incl. every lab site name) + imported lists
  `<data>/dns/lists/<name>.txt` (hosts / plain / AdBlock `||d^` / dnsmasq formats; URL http(s) ≤ 20 MB,
  local file only below `/tmp`, `/srv/fac`, `/var/lib/fac/dns/import`, `<data>/dns/import`, or inline
  content ≤ 5 MB; ≤ 500 000 domains).
* Allowlist: exact entries are removed from the block set, and every allowed domain gets
  `server=/<d>/#` (dnsmasq: the most specific `--server/--address` match wins) → `c2.badcat.example`
  can be allowed inside a blocked `badcat.example`. Verified in the lab.
* Safe search (optional): resolves `forcesafesearch.google.com`, `strict.bing.com`,
  `restrictmoderate.youtube.com`, `safe.duckduckgo.com` at apply time via the upstream, writes them to an
  `addn-hosts` file and pins `cname=www.google.com,forcesafesearch.google.com` etc. (dnsmasq requires the
  CNAME target to be locally known). Not testable in the offline lab (warning only).
* Enforcement fragment: `iifname {lan ifs} meta l4proto {tcp,udp} th dport 53 redirect to :53`
  (`fac:dns:redirect`), `tcp dport 853 reject with tcp reset` / `udp dport 853 reject`, DoH IP sets
  `fac_doh4/fac_doh6` (tcp/443 reject). Per-zone: `dns_filter.zones` (empty = all lan/dmz/guest/mgmt zones).
* Query log: `log-queries=extra` → parsed by serial (`query[...]` / `forwarded` / `reply` / `cached` /
  `config` = blocked). Rotation at 16 MB (rename to `.log.1` + `SIGUSR2`, dnsmasq reopens).
* **Contract for analytics**: `fac.engine.dnsfilter.stats(target) -> dict` (keys `queries, blocked, allowed,
  cached, block_ratio, top_blocked, top_queried, top_clients, by_category, by_type, recent, running, time`).
  Data dir defaults to `$FAC_DATA_DIR` and is set by the dns router `setup(app)` and by the applier.
* **Contract with App Control**: `services.dnsmasq_conf()` appends `fac.engine.appctl.dnsmasq_nftset_lines(cfg)`
  (imported defensively). dnsmasq also runs when the DNS filter is off but App Control returns lines
  (resolver-only mode, `needed(cfg)`); the applier watches `app_control` for that reason.

### 1.3 WireGuard (VPN-01/02) — `engine/vpn.py`
* Keys: `wg genkey | wg pubkey` with `record=False` (never in the CLI history); server key file
  `<data>/vpn/<target>/<if>.key` (0600, dir 0700) + `.pub`. `wireguard.private_key` in the config is only
  read for v0.1 compatibility (validation warning).
* A rotated server key waits in `<if>.key.next` and is put into use by the next apply; a rollback brings the old files
  back. `drifted` compares the key of the running interface (`wg show <if> public-key`) with the stored one.
* `<data>/vpn/<target>/interfaces` lists the interfaces FAC made. It survives a crash in the confirm window, so an
  interface no confirmed configuration mentions is still removed.
* Link: kernel `ip link add dev wg0 type wireguard` when `kernel_caps()["wireguard"]`, else userspace
  `wireguard-go -f wg0` supervised by `procs` (`wireguard-go-wg0@<ns>`).
* Config: `wg syncconf wg0 <data>/vpn/<target>/wg0.conf` (0600; no tunnel drop when only peers change),
  address/MTU via iproute2, peer AllowedIPs outside the tunnel subnet → `ip route replace <net> dev wg0 proto 251`.
* Validation: wg tool + kernel/userspace support, interface in a zone (warning; `POST /api/vpn/zone` fixes it),
  road-warrior AllowedIPs wider than /32 (warning), peer AllowedIPs containing the server address, tunnel
  subnet overlapping another interface. Model: base64 key format, unique names/keys, overlapping AllowedIPs.
* Snapshot = `wg showconf` + link + routes + userspace flag; restore re-creates or tears down exactly.
* Status: `wg show wg0 dump` (private key column dropped by the parser) merged with configured peers.
* Practice Lab road warrior: new namespace **`fac-road`** (203.0.113.80/24) hangs off `fac-wan` via veth
  `road0`, published on the WAN segment with proxy ARP (no change to `fac-fw`). Its client interface is
  `wgroad` (userspace socket names are global, see Known issues). Verified: handshake, rx/tx, TCP to
  192.168.10.10:22 through the tunnel with `seen_src` = tunnel address, policy hit `fac:pol:<VPN→LAN>`, and
  the LAN is unreachable once the tunnel is down.

### 1.4 QoS (QOS-01/02) — `engine/qos.py`
* Egress HTB on `qos.interface`: root `1:` default `1:99`, parent `1:1` = bandwidth, classes `1:a, 1:b …`
  (decimal 10+i written in hex, F-20), default class `1:99` with `default_rate_mbit`; quantum set per class (F-19).
* Leaf qdisc: `fq_codel → sfq → pfifo` (first available; `leaf_qdisc` can force one; fallback noted).
* Classification: **nft `meta priority set 1:<minor>`** in chain `qos` (filter, postrouting, priority mangle;
  HTB uses skb->priority as class id) — needs no tc classifier module, matches service ports in both
  directions (`ct original proto-dst`), address objects (either side), DSCP; optional DSCP re-mark
  (`ip/ip6 dscp set`). Plus tc filters `flower` → `u32` (ranges skipped for u32, nft covers them).
* Download shaping (`ingress_enabled`): `ifb<dev>` + `ingress` qdisc + `u32 match u32 0 0 action mirred egress
  redirect dev ifb<dev>`, same HTB tree with `ingress_mbit` on the IFB (classified by tc filters only —
  ingress runs before netfilter).
* State `<data>/qos/<target>.json` (applied commands) → restore re-runs the previous FAC tree or removes it;
  a non-FAC root qdisc is re-created by kind.
* Stats: `tc -s class show` text parser (HTB classes are not JSON in iproute2 6.1, F-22) +
  `tc -s -j qdisc show`; live `rate_bps`/`pps` computed from the previous sample (call the endpoint
  periodically, e.g. every 2 s).

## 2. Model fields (backward compatible defaults)

```text
InterfaceConfig  name, description, addresses[], vlan_parent, vlan_id, mtu, enabled          (unchanged)
StaticRoute      destination (normalised), gateway, interface, metric=100, description, enabled=True (new)
QosClass         name, rate_mbit, ceil_mbit, priority, match_service[],
                 match_address[] (new), match_dscp (new), set_dscp (new), description (new)
QosConfig        enabled, interface, bandwidth_mbit, classes[],
                 default_rate_mbit=1, leaf_qdisc="auto"|fq_codel|sfq|pfifo, ingress_enabled=False, ingress_mbit (new)
DnsFilter        enabled, blocked_domains[], categories[], upstream[] ("ip" or "ip#port"),
                 allowed_domains[], lists[], block_mode="nxdomain"|"null", zones[], force_redirect=True,
                 block_dot=True, doh_block_ips[], safe_search=False, log_queries=True, cache_size=10000 (new)
WgPeer           name, public_key (validated), allowed_ips (normalised), endpoint (host:port), keepalive,
                 enabled=True (new), description (new)
WireGuard        enabled, interface, listen_port, address, private_key (deprecated), public_key (info),
                 mtu=1420, endpoint_host, client_dns, client_allowed_ips[], peers[] (new fields)
```
DSCP names: `cs0..cs7, af11..af43, ef, le`. Max 80 QoS classes.

## 3. REST API (all JSON; mutating calls need `X-FAC-Request: 1`; `target` = `lab` | `host`, default `lab`)

### 3.1 `/api/net` — interfaces & routes
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/net/state?target=lab` | – | `{target, links:[{name,addresses,mtu,up,oper,kind,vlan_id,parent,alias}], fac_routes:[{destination,gateway,interface,metric}], main_routes:[ip -j route], mgmt_ips:[...]}` |
| GET | `/api/net/capabilities?refresh=false` | – | `{vlan, wireguard, ifb, "qdisc:fq_codel", ..., "filter:u32", "action:mirred", wireguard_go, wg_tool, dnsmasq}` |
| POST | `/api/net/plan` | `{"target":"lab","use_running":false}` | diff preview of the candidate (see example) |
| POST | `/api/net/verify` | `{"target":"lab","use_running":true}` | `{target, ok, checks:[{check, ok, detail}]}` |

Apply goes through `POST /api/apply` (network step contains `commands`, `verify`, `warnings`);
there is no other way to change addresses or routes.

```json
POST /api/net/plan {"target":"lab"}
{"target":"lab","ok":true,"errors":[],"warnings":[],"changes":2,
 "ops":[{"op":"addr-add","cmd":"ip netns exec fac-fw ip address add 172.16.20.1/24 dev ens35","why":"address added"},
        {"op":"route-add","cmd":"ip netns exec fac-fw ip route replace 10.50.0.0/16 via 172.16.10.10 metric 100 proto 250","why":"route added"}]}

apply step: {"engine":"network","ok":true,"commands":[...],
 "verify":[{"check":"link ens35","ok":true,"detail":"state=up oper=UP mtu=1500"},
           {"check":"route 10.50.0.0/16","ok":true,"detail":"installed; gateway 172.16.10.10 reachable"}],"warnings":[]}
validation error example: "[network] route 10.70.0.0/16: gateway 8.8.8.8 is not on a connected subnet"
```

### 3.2 `/api/dns` — DNS filter
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/dns/status?target=lab` | – | `{target, enabled, needed, running, process, mode: supervised\|systemd, installed, listen_interfaces, upstream, blocked_entries, categories, lists, conf_path, log_path, enforcement:{redirect, block_dot, doh_ips}}` |
| GET | `/api/dns/stats?target=lab` | – | analytics contract (see 1.2) |
| GET | `/api/dns/queries?target=lab&limit=200&q=ads&status=blocked` | – | newest first `[{time, client, type, name, status: blocked\|allowed\|forwarded\|cached\|local\|pending, answer, upstream, category?, rule?}]` |
| POST | `/api/dns/test` | `{"target":"lab","name":"ads.tracker.example","src":"fac-lan","server":null}` | `{expected:{blocked, rule?, category?, allowed_by?}, result:{rcode, answers, blocked, ...}, command, rule_hits, conntrack}` (host: queries 127.0.0.1) |
| POST | `/api/dns/check` | `{"name":"c2.badcat.example"}` | `{domain, blocked, rule?, category?, allowed_by?}` (candidate config, no traffic) |
| GET | `/api/dns/categories` | – | `[{id, title, title_ko, description, source, count}]` |
| GET | `/api/dns/categories/{id}` | – | `{id, domains:[...]}` |
| GET | `/api/dns/lists` | – | `[{name, category, source, count, rejected, bytes, time}]` |
| POST | `/api/dns/lists` | `{"name":"school","category":"games","url"\|"path"\|"content":"...","max_bytes":20971520,"enable":true}` | `{ok, name, category, source, count, rejected, bytes, time}` (adds to `dns_filter.lists`) |
| DELETE | `/api/dns/lists/{name}` | – | `{ok}` |
| GET | `/api/dns/preview?target=lab` | – | `{conf, blocklist_head:[first 40 lines], blocked_entries, warnings}` |

```json
POST /api/dns/test {"target":"lab","name":"ads.tracker.example"}
{"expected":{"domain":"ads.tracker.example","blocked":true,"rule":"ads.tracker.example","category":"ads"},
 "result":{"proto":"dns","server":"192.168.10.1","name":"ads.tracker.example","ok":false,"rcode":"NXDOMAIN",
           "answers":[],"blocked":true,"ms":0},
 "command":"ip netns exec fac-lan dig @192.168.10.1 ads.tracker.example A",
 "rule_hits":[{"rule":"fac:sys:dns-dhcp","chain":"input","packets":1},
              {"rule":"fac:dns:redirect","chain":"prerouting","packets":1}],"conntrack":[...]}

GET /api/dns/stats?target=lab
{"target":"lab","running":true,"queries":2,"blocked":1,"allowed":1,"cached":0,"block_ratio":0.5,
 "top_blocked":[{"name":"ads.tracker.example","count":1}],"top_queried":[...],
 "top_clients":[{"client":"192.168.10.10","count":2}],"by_category":{"ads":1},"by_type":{"A":2},
 "recent":[{"time":"Dec  5 09:31:07","client":"192.168.10.10","type":"A","name":"ads.tracker.example",
            "status":"blocked","answer":"NXDOMAIN","upstream":null,"category":"ads","rule":"ads.tracker.example"}]}
```
Enable/disable and all filter options are edited with the generic `PUT /api/settings/dns_filter`
(or `PUT /api/config`) and applied with `POST /api/apply`.

### 3.3 `/api/vpn` — WireGuard
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/vpn/status?target=lab` | – | `{target, enabled, interface, up, addresses, mtu, mode: kernel\|userspace, listen_port, public_key, peers:[{name, public_key, allowed_ips, enabled, configured_endpoint, keepalive, live:{endpoint, latest_handshake, handshake_age, rx_bytes, tx_bytes, keepalive, connected}\|null}], unknown_peers, in_zone}` |
| GET | `/api/vpn/pubkey?target=lab` | – | `{interface, public_key, listen_port}` (generates the server key on first call) |
| POST | `/api/vpn/keys/rotate` | `{"target":"lab"}` | `{ok, public_key, note}` (apply afterwards; clients must update) |
| POST | `/api/vpn/zone` | – | `{ok, zone}` — puts the wg interface into the role-`vpn` zone (creates `VPN`) |
| POST | `/api/vpn/peers` | `{"name":"alice","public_key":null,"address":null,"extra_allowed_ips":[],"keepalive":null,"endpoint":null,"description":"","target":"lab"}` | `{ok, peer, client_config, private_key_included, note}` — key pair generated when `public_key` is null; the private key is returned **only here** |
| PUT | `/api/vpn/peers/{name}` | any of `{allowed_ips, keepalive, endpoint, enabled, description}` | `{ok, peer}` |
| DELETE | `/api/vpn/peers/{name}` | – | `{ok}` |
| GET | `/api/vpn/peers/{name}/config?target=lab` | – | text/plain wg-quick config with `PrivateKey = <the private key generated for this peer>` |
| POST | `/api/vpn/lab/road/setup` | – | `{ok, peer:"lab-road", address, zone, next, warnings}` — enables WireGuard, VPN zone, peer whose key FAC keeps (lab only) |
| POST | `/api/vpn/lab/road/connect` | – | `{ok, error, commands, mode, interface:"wgroad"}` — brings the client up in `fac-road` using the **running lab** config |
| POST | `/api/vpn/lab/road/disconnect` | – | `{ok, commands}` |
| GET | `/api/vpn/lab/road/status` | – | `{up, interface, public_key, peers:[live dump]}` |
| POST | `/api/vpn/lab/road/probe` | `{"proto":"tcp","dst":"192.168.10.10","port":22}` | lab probe result (`result`, `rule_hits`, `conntrack`) from `fac-road` |

```json
POST /api/vpn/peers {"name":"alice","target":"lab"}
{"ok":true,"peer":{"name":"alice","public_key":"illEN8a...9TA=","allowed_ips":["10.99.0.3/32"],"endpoint":null,
 "keepalive":null,"enabled":true,"description":""},
 "client_config":"[Interface]\n# alice - generated by HackNyang FAC\nPrivateKey = 0BC0...mXw=\nAddress = 10.99.0.3/32\n\n[Peer]\nPublicKey = SsP/...WVE=\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 10.99.0.0/24, 192.168.10.0/24, 172.16.10.0/24\nPersistentKeepalive = 25\n",
 "private_key_included":true,"note":"the client private key is shown only once; FAC does not store it"}

POST /api/vpn/lab/road/probe {"proto":"tcp","dst":"192.168.10.10","port":22}
{"result":{"proto":"tcp","dst":"192.168.10.10","dport":22,"ok":true,
           "reply":{"server":"fac-lan","port":22,"seen_src":"10.99.0.2"}},"rule_hits":[{"rule":"fac:pol:5",...}],...}
```
Road-warrior exercise: `POST /lab/road/setup` → add a policy `VPN → LAN` (SSH, PING accept) →
`POST /api/apply {"target":"lab"}` → `POST /lab/road/connect` → `POST /lab/road/probe` → watch
`GET /status` (handshake, rx/tx) → `POST /lab/road/disconnect` (probe now fails).

### 3.4 `/api/qos`
| Method | Path | Response |
|---|---|---|
| GET | `/api/qos/status?target=lab` | `{applied:{dev, ifb, commands:[str], leaf, classifier, classes:[{name, classid}], time}\|null, live_qdiscs, installed, configured, plan:[str], leaf, classifier, notes}` |
| GET | `/api/qos/stats?target=lab` | `{active, time, leaf, classifier, egress:{dev, classes:[...], qdiscs:[...]}, ingress:{...}\|null}` |
| GET | `/api/qos/capabilities?refresh=false` | `{qdiscs:{fq_codel,sfq,cake,pfifo,tbf,htb,ingress}, filters:{flower,u32}, ifb, mirred, nft_priority:true}` |
| GET | `/api/qos/plan?caps=detected\|ideal` | `{caps, leaf, classifier, notes, cleanup:[str], commands:[str], classes:[{name, classid}]}` |

```json
GET /api/qos/stats?target=lab   (10 mbit tree on ens34, Web = 6/8 mbit, during a lab bulk download)
{"active":true,"leaf":"pfifo","classifier":"nft-priority+u32",
 "egress":{"dev":"ens34","classes":[
   {"classid":"1:1","name":"(total)","rate_bits":10000000,"ceil_bits":10000000,"bytes":3151356,"packets":2099,
    "drops":0,"overlimits":116,"backlog_bytes":0,"rate_bps":7818295,"pps":649.1,...},
   {"classid":"1:a","name":"Web","parent":"1:1","leaf":"a:","prio":4,"rate_bits":6000000,"ceil_bits":8000000,
    "bytes":3150806,"drops":0,"overlimits":123,"backlog_bytes":201428,"backlog_packets":4,"borrowed":63,
    "rate_bps":7818295,"pps":649.1},
   {"classid":"1:99","name":"default",...}],
  "qdiscs":[{"kind":"htb","handle":"1:","root":true,"bytes":...,"overlimits":239,"backlog":201428,"qlen":4,
             "options":{"r2q":10,"default":"0x99"}}, {"kind":"pfifo","handle":"a:","parent":"1:a",...}]},
 "ingress":null}
```
QoS settings are edited with `PUT /api/settings/qos` and applied with `POST /api/apply`.
Lab measurement: `POST /api/lab/bulk {"src":"fac-lan","ip":"203.0.113.60","seconds":3}` (Mbps).

## 4. Verification matrix

### 4.1 Verified in the cloud container (kernel 6.18, real kernel, Practice Lab, `tests/backend/test_network_integration.py`)
| Item | Evidence |
|---|---|
| dnsmasq resolver in `fac-fw`, category + custom block (NXDOMAIN), allowlist override, normal answers | `test_dns_filter_blocks_redirects_and_counts` |
| Bypass prevention: query to 203.0.113.50 redirected (`fac:dns:redirect`), DoT 853 rejected | same + `test_dns_dot_blocked` |
| Query log parsing, stats by category/client, API test/status/queries | same |
| WireGuard via **wireguard-go** (kernel module absent): key gen, interface, syncconf, peer routes, real handshake from `fac-road`, TCP through the tunnel to the LAN, policy hit, status dump | `test_wireguard_road_warrior_tunnel` |
| WireGuard rollback (interface removed again) | `test_wireguard_rollback_removes_interface` |
| HTB egress shaping measured: ~8 Gbit/s unshaped → 5–9.5 Mbit/s with ceil 8 mbit; nft classification counter; class stats | `test_qos_shapes_real_traffic` (manual run: 9.61 Mbit/s at ceil 10) |
| Download shaping via IFB + mirred on WAN ingress (6 mbit ceil measured) | `test_qos_download_shaping_via_ifb` |
| QoS rollback restores the previous tree | `test_qos_rollback_restores_previous_tree` |
| Address/MTU/route change, post-apply verify, **auto-rollback by timer** restores exact state, connectivity OK | `test_network_change_auto_rollback` |
| Unreachable gateway rejected at validation | `test_network_invalid_gateway_rejected` |

### 4.2 Partially verified (code + unit tests, fallback used here)
| Item | Why partial |
|---|---|
| fq_codel / sfq leaf, `flower` classifier | modules absent → pfifo + u32 + nft priority used; generators unit-tested |
| VLAN create/delete/restore | `8021q` absent → validation error path tested, diff/restore unit-tested |
| Kernel WireGuard (`ip link add type wireguard`) | module absent → userspace path verified |
| Host target: `fac-dnsmasq.service` / systemd | no systemd PID 1; supervised-process mode verified |
| Safe search CNAME pinning | needs Internet resolver; generator unit-tested |
| Blocklist import from URL | unit-tested for content/path/limits; URL fetch not exercised in tests |
| Management-address protection | logic unit-tested; real GUI session over a removed address only on VMware |

### 4.3 VMware checklist (Ubuntu 24.04 VM, ens33 WAN / ens34 LAN / ens35 DMZ) — exact steps
1. **Modules**: `sudo install -m644 deploy/fac-modules.conf /etc/modules-load.d/fac-net.conf && sudo systemctl restart systemd-modules-load`;
   `GET /api/net/capabilities?refresh=true` must show `vlan, wireguard, qdisc:fq_codel, qdisc:cake, filter:flower` = true.
   Run `sudo python3 -m pytest tests/backend/test_network_integration.py -q` (expects all pass; QoS now uses fq_codel/flower,
   VPN the kernel module — check `/api/vpn/status` `mode: "kernel"`).
2. **VLAN on a vSwitch trunk**: set the ens34 port group VLAN ID to 4095 (trunk) in vSphere/Workstation
   (Workstation: VLANs are passed through on bridged/host-only networks with the guest tagging). Add
   `{"name":"ens34.20","vlan_parent":"ens34","vlan_id":20,"addresses":["192.168.20.1/24"]}`, apply with
   confirm timeout 60 → `ip -d link show ens34.20` shows `vlan protocol 802.1Q id 20`, alias `fac:vlan`;
   a second VM in VLAN 20 pings 192.168.20.1; do not confirm → after 60 s the VLAN is gone.
3. **Management protection**: open the GUI via ens34's address, remove that address in Interfaces, apply →
   validation warning shown, GUI unreachable, auto-rollback restores access after the timeout.
4. **DNS host mode**: `sudo apt install dnsmasq-base`; `sudo install -m644 deploy/fac-dnsmasq.service /etc/systemd/system/ && sudo systemctl daemon-reload`;
   enable the DNS filter (target host), apply, confirm → `systemctl status fac-dnsmasq` active; a LAN client
   using any resolver (e.g. `dig @8.8.8.8 doubleclick.net`) gets NXDOMAIN; `kdig +tls @1.1.1.1` fails (853 blocked);
   `GET /api/dns/stats?target=host` counts it. Check systemd-resolved (127.0.0.53) still works on the VM itself.
   Test URL import: `POST /api/dns/lists {"name":"stevenblack","url":"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"}` (~3 MB).
   Safe search: enable, apply, `dig @192.168.10.1 www.google.com` → CNAME forcesafesearch.google.com.
5. **WireGuard host mode** (kernel): enable, `POST /api/vpn/zone`, add a policy VPN→LAN, `POST /api/vpn/peers {"name":"phone","target":"host"}`,
   import the returned config into a phone/laptop on the WAN side (set `endpoint_host` to the VM's WAN IP),
   connect → `GET /api/vpn/status?target=host` shows handshake/rx/tx; reach a LAN host; reboot check: FAC re-applies on start (see note below).
6. **QoS with fq_codel/flower/cake**: shape ens33 at 20 mbit with a Web class, run `iperf3` LAN→WAN host; verify
   `tc -s class show dev ens33` and `/api/qos/stats?target=host` rates; enable ingress shaping and check download.
7. **netplan coexistence** (F-33/NET-07): with FAC managing ens34 addresses, run `sudo netplan apply` → FAC
   addresses may be removed; document `optional: true` / no addresses for FAC-managed NICs in netplan.

## 5. install.sh — proposed additions (lead merges; files already in `deploy/`)
```bash
# after "Kernel settings":
install -m 0644 "$PREFIX/deploy/fac-modules.conf" /etc/modules-load.d/fac-net.conf
for m in 8021q wireguard sch_htb sch_fq_codel act_mirred cls_u32 cls_flower; do modprobe "$m" 2>/dev/null || say "kernel module $m not available"; done
mkdir -p /etc/iproute2/rt_protos.d
install -m 0644 "$PREFIX/deploy/fac-rt_protos.conf" /etc/iproute2/rt_protos.d/fac.conf   # "proto fac" in ip route
# packages: add wireguard-go as a fallback where the kernel lacks the module (universe):
[ $WITH_WG = 1 ] && PKGS="$PKGS wireguard-tools"   # unchanged; optionally: apt-get install -y wireguard-go || true
# after the fac.service block (only when dnsmasq is installed):
if [ $WITH_DNSMASQ = 1 ]; then
  install -m 0644 "$PREFIX/deploy/fac-dnsmasq.service" /etc/systemd/system/fac-dnsmasq.service
  sed -i "s#/var/lib/fac#$DATA#g" /etc/systemd/system/fac-dnsmasq.service
  mkdir -p "$DATA/dns/import"
  systemctl is-enabled --quiet dnsmasq.service 2>/dev/null && say "NOTE: distribution dnsmasq.service is enabled; disable it to free port 53 on LAN interfaces"
  systemctl daemon-reload   # FAC starts it on the first DNS-filter apply (unit not enabled until then)
fi
```
Boot persistence: FAC applies the running config at start only if the lead's startup logic does so; the
dnsmasq unit is not `enable`d by install.sh — FAC restarts it on apply. Recommend FAC calling
`systemctl enable fac-dnsmasq` on the first successful host apply (follow-up).

## 6. Known issues / follow-ups
* wireguard-go control sockets live in `/var/run/wireguard/<if>.sock` (global, not per netns): two userspace
  interfaces with the same name in different namespaces collide → lab client is `wgroad`; parallel labs that
  both enable VPN with `wg0` in userspace mode would conflict (kernel mode on the VM has no such issue).
* Processes started via `procs.spawn` are never `wait()`ed by the parent: after they exit they stay zombies
  until the FAC server exits (procs reports them as not running). Fix belongs in `engine/procs.py`
  (e.g. keep the Popen object and poll it, or `signal(SIGCHLD, SIG_IGN)`).
* `lab.destroy()` now stops every supervised process registered for the lab namespaces (dnsmasq, wireguard-go).
* A config change that only alters `services`/`addresses` used by QoS classes re-applies QoS (sections list).
* DNS `stats()` reads at most the last 4 MB of the current log + 1 MB of the previous one.
* Host-mode DNS needs the LAN zone interfaces to exist at apply time (`bind-dynamic` also picks up later ones).
* Observed in the shared container (not caused by this work): a loop spawning `wireguard-go wgx` (another
  session, started 08:58) produced hundreds of short-lived zombies.

## 7. References
* dnsmasq(8) — `--address`, `--server` (most specific match), `--log-queries=extra`, `--log-facility`, SIGUSR2,
  `--cname` target must be local, `--addn-hosts`, `--bind-dynamic`, `--test`: https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
* nftables wiki — redirect / NAT: https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) ;
  meta priority / dscp: https://wiki.nftables.org/wiki-nftables/index.php/Setting_packet_metainformation ;
  ct expressions: https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation
* WireGuard quick start: https://www.wireguard.com/quickstart/ ; wg(8): https://man7.org/linux/man-pages/man8/wg.8.html ;
  wg-quick(8): https://man7.org/linux/man-pages/man8/wg-quick.8.html ; wireguard-go: https://git.zx2c4.com/wireguard-go/about/
* tc-htb(8) (classification via skb->priority, quantum/r2q): https://man7.org/linux/man-pages/man8/tc-htb.8.html ;
  tc-u32(8): https://man7.org/linux/man-pages/man8/tc-u32.8.html ; tc-flower(8): https://man7.org/linux/man-pages/man8/tc-flower.8.html ;
  tc-mirred(8): https://man7.org/linux/man-pages/man8/tc-mirred.8.html ; tc-fq_codel(8): https://man7.org/linux/man-pages/man8/tc-fq_codel.8.html ;
  IFB: https://wiki.linuxfoundation.org/networking/ifb
* ip-address(8) https://man7.org/linux/man-pages/man8/ip-address.8.html ; ip-link(8) (vlan, alias)
  https://man7.org/linux/man-pages/man8/ip-link.8.html ; ip-route(8) (protocol RTPROTO)
  https://man7.org/linux/man-pages/man8/ip-route.8.html ; proxy_arp: https://docs.kernel.org/networking/ip-sysctl.html
