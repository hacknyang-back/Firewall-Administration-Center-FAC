# 레퍼런스 매핑 (REFERENCE_MAPPING)

FAC의 구현 요소와 교육 콘텐츠가 근거로 삼은 **공식 문서**를 연결합니다. 모든 URL 접근일: 2026-12-05.

원본 데이터(기계 판독용):
- 제품 연구: `docs/research/product_refs.json` (77개)
- 엔진 연구: `docs/research/engine_refs.json` (53개)
- 교육 콘텐츠: `frontend/js/edu/content/references.json` (레슨·실습별, `tests/test_content.py`가 형식과 최신성 검사)

## 1. 구현 ↔ 공식 문서

| FAC 구현 요소 | 코드 위치 | 공식 근거 |
|---|---|---|
| table inet fac 원자적 교체 (`table`/`delete table` 관용구) | `backend/fac/compiler/nft.py:compile_config` | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement |
| `nft -c -f` 커널 사전 검증 | `engine/apply.py:validate` | https://www.netfilter.org/projects/nftables/manpage.html |
| 훅·우선순위 (filter, dstnat, srcnat, filter+10) | `compiler/nft.py:chain()` | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks ; https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains#Base_chain_priority |
| inet 패밀리 DNAT/SNAT/masquerade | `compiler/nft.py:compile_nat` | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) |
| ct state established/related/invalid | `forward/input 체인 머리` | https://wiki.nftables.org/wiki-nftables/index.php/Connection_Tracking_System |
| 새 TCP 연결은 SYN부터 (`tcp flags & (fin \| syn \| rst \| ack) != syn`) | `compiler/nft.py`, `fac:sys:no-syn` | https://www.netfilter.org/projects/nftables/manpage.html ; https://docs.kernel.org/networking/nf_conntrack-sysctl.html (`nf_conntrack_tcp_loose`) |
| 자동 차단 전에 양쪽이 주고받은 연결인지 확인 (`ASSURED`, `UNREPLIED`) | `engine/ids.py:Evidence` | https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html |
| 한 PC와 한 서버 쌍을 담는 세트 (concatenation) | `compiler/fragments/ips.py` (`fac_cut4/6`), `fragments/appctl.py` (`app_<id>_c4/6`) | https://wiki.nftables.org/wiki-nftables/index.php/Concatenations |
| IP 전달은 규칙을 올린 다음에 켬 | `appliers/forwarding.py` | https://docs.kernel.org/networking/ip-sysctl.html |
| DNS 답과 질문 맞추기 (번호, 이름, 보낸 곳) | `engine/lab_agent.py`, `engine/dnsfilter.py` | https://www.rfc-editor.org/rfc/rfc5452 |
| IDS가 패킷을 받기 시작했는지 확인 (`/proc/net/packet`) | `engine/suricata.py:wait_capturing` | https://man7.org/linux/man-pages/man7/packet.7.html |
| 규칙 카운터 ↔ 정책 매핑 (`counter`, `comment`, `nft -j`) | `engine/system.py:parse_nft_counters` | https://wiki.nftables.org/wiki-nftables/index.php/Counters |
| log + limit rate 분리 규칙 | `compiler/nft.py:LOG_LIMIT` | https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic |
| IPS: ct mark + `queue num N bypass` | `compiler/nft.py:_verdict, chain ips` | https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace ; https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html |
| Suricata exception-policy / midstream | `compiler/services.py:suricata_nfq_snippet` | https://docs.suricata.io/en/latest/configuration/exception-policies.html |
| Suricata EVE 경보 파싱 | `engine/ids.py:parse_eve` | https://docs.suricata.io/en/latest/output/eve/eve-json-format.html |
| conntrack 세션 조회/삭제, IPv4+IPv6 | `engine/system.py:get_sessions, kill_session` | https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html |
| nf_conntrack_acct (패킷/바이트) | `deploy/90-fac.conf, engine/lab.py` | https://docs.kernel.org/networking/nf_conntrack-sysctl.html |
| nf_log_all_netns (Lab 로그) | `engine/lab.py:create` | https://docs.kernel.org/networking/netfilter-sysctl.html |
| tc HTB + fq_codel + flower | `compiler/services.py:tc_commands` | https://man7.org/linux/man-pages/man8/tc-htb.8.html ; https://man7.org/linux/man-pages/man8/tc-flower.8.html |
| dnsmasq address=/dom/ 차단 | `compiler/services.py:dnsmasq_conf` | https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html |
| WireGuard 설정 (wg setconf, Address 제외) | `compiler/services.py:wireguard_conf` | https://www.wireguard.com/quickstart/ |
| WireGuard와 네임스페이스 | `engine/lab.py (향후 VPN 실습)` | https://www.wireguard.com/netns/ |
| iproute2 JSON 출력 (`ip -j`) | `engine/system.py:get_links/get_routes` | https://man7.org/linux/man-pages/man8/ip.8.html |
| tcpdump 캡처/읽기 | `engine/capture.py` | https://www.tcpdump.org/manpages/tcpdump.1.html |
| 확인 없으면 자동 복원 (commit confirmed 개념) | `engine/apply.py` | PRODUCT_RESEARCH.md §FortiGate/OPNsense 구성 관리 절 (개념 참고) |

## 2. 엔진 연구 레퍼런스

| 엔진 | 주제 | URL |
|---|---|---|
| nftables | Atomic rule replacement | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement |
| nftables | Performing Network Address Translation (NAT) | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) |
| nftables | Netfilter hooks | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks |
| nftables | Configuring chains (Base chain priority) | https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains#Base_chain_priority |
| nftables | Queueing to userspace | https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace |
| nftables | Logging traffic | https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic |
| nftables | Flowtables | https://wiki.nftables.org/wiki-nftables/index.php/Flowtables |
| nftables | Connection Tracking System | https://wiki.nftables.org/wiki-nftables/index.php/Connection_Tracking_System |
| nftables | Counters | https://wiki.nftables.org/wiki-nftables/index.php/Counters |
| nftables | nft(8) man page (netfilter.org) | https://www.netfilter.org/projects/nftables/manpage.html |
| nftables | netfilter.org nftables project | https://netfilter.org/projects/nftables/ |
| conntrack | netfilter.org | https://netfilter.org/projects/conntrack-tools/conntrack-manpage.html |
| conntrack | Ubuntu noble manpage | https://manpages.ubuntu.com/manpages/noble/man8/conntrack.8.html |
| conntrack | Netfilter Conntrack Sysfs variables | https://docs.kernel.org/networking/nf_conntrack-sysctl.html |
| netfilter-log | Netfilter Sysfs variables (nf_log_all_netns) | https://docs.kernel.org/networking/netfilter-sysctl.html |
| tc | Ubuntu noble | https://manpages.ubuntu.com/manpages/noble/man8/tc-flower.8.html |
| tc | man7.org | https://man7.org/linux/man-pages/man8/tc-flower.8.html |
| tc | man7.org | https://man7.org/linux/man-pages/man8/tc-htb.8.html |
| tc | man7.org | https://www.man7.org/linux/man-pages/man8/tc-cake.8.html |
| tc | man7.org | https://man7.org/linux/man-pages/man8/tc.8.html |
| tc | man7.org | https://man7.org/linux/man-pages/man8/tc-mirred.8.html |
| tc | LARTC HOWTO | https://www.lartc.org/lartc.html |
| tc | LARTC HTB manpage | https://lartc.org/manpages/tc-htb.html |
| tc | Classful qdiscs | https://tldp.org/HOWTO/Traffic-Control-HOWTO/classful-qdiscs.html |
| Suricata | Setting up IPS/inline for Linux | https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html |
| Suricata | Exception Policies | https://docs.suricata.io/en/latest/configuration/exception-policies.html |
| Suricata | suricata.yaml (6.0.20, NFQ 모드 설명) | https://docs.suricata.io/en/suricata-6.0.20/configuration/suricata-yaml.html |
| Suricata | suricata.yaml (latest) | https://docs.suricata.io/en/latest/configuration/suricata-yaml.html |
| Suricata | Eve JSON Output | https://docs.suricata.io/en/latest/output/eve/eve-json-output.html |
| Suricata | Eve JSON Format | https://docs.suricata.io/en/latest/output/eve/eve-json-format.html |
| Suricata | Licenses | https://docs.suricata.io/en/latest/_sources/licenses/index.rst.txt |
| ET Open rules | FAQ (ET Open 라이선스) | https://community.emergingthreats.net/t/frequently-asked-questions/56 |
| ET Open rules | Licensing of third-party rules | https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396 |
| Zeek | Installing Zeek | https://docs.zeek.org/en/current/install.html |
| Zeek | Log formats | https://docs.zeek.org/en/current/log-formats.html |
| Zeek | conn.log | https://docs.zeek.org/en/current/reference/logs/conn.html |
| Zeek | Logging Framework | https://docs.zeek.org/en/master/frameworks/logging.html |
| nDPI | product page | https://www.ntop.org/products/deep-packet-inspection/ndpi/ |
| nDPI | GitHub | https://github.com/ntop/nDPI |
| nDPI | README.license.md | https://github.com/ntop/nDPI/blob/dev/README.license.md |
| nDPI | Announcing nDPI Dual License Change | https://www.ntop.org/announcing-ndpi-dual-license-change |
| ntopng | Available Versions & Licensing | https://www.ntop.org/guides/ntopng/versions_and_licensing.html |
| ntopng | RESTful API v2 | https://www.ntop.org/guides/ntopng/api/rest/api_v2.html |
| ntopng | Documentation | https://www.ntop.org/guides/ntopng/ |
| ntopng | GitHub | https://github.com/ntop/ntopng |
| dnsmasq | dnsmasq man page | https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html |
| Unbound | Response Policy Zones | https://unbound.docs.nlnetlabs.nl/en/latest/topics/filtering/rpz.html |
| Unbound | unbound.conf(5) | https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html |
| Unbound | unbound-control(8) | https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html |
| WireGuard | Quick Start | https://www.wireguard.com/quickstart/ |
| WireGuard | man7.org | https://man7.org/linux/man-pages/man8/wg-quick.8.html |
| WireGuard | Routing & Network Namespaces | https://www.wireguard.com/netns/ |
| TShark | wireshark.org | https://www.wireshark.org/docs/man-pages/tshark.html |

## 3. 제품 연구 레퍼런스

| 제품 | 주제 | URL |
|---|---|---|
| Fortinet FortiGate | firewall policy model | https://docs.fortinet.com/document/fortigate/7.6.2/administration-guide/656084/firewall-policy |
| Fortinet FortiGate | policy lookup / policy views | https://docs.fortinet.com/document/fortigate/7.0.4/administration-guide/497952/policy-views-and-policy-lookup |
| Fortinet FortiGate | config save mode / revert timeout | https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/228450/using-configuration-save-mode |
| Fortinet FortiGate | architecture / packet flow | https://docs.fortinet.com/document/fortigate/7.6.0/parallel-path-processing-life-of-a-packet/364543/parallel-path-processing |
| Fortinet FortiGate | NGFW profile vs policy mode | https://docs.fortinet.com/document/fortigate/7.0.1/administration-guide/978598/profile-based-ngfw-vs-policy-based-ngfw |
| Fortinet FortiGate | licensing / FortiGuard subscriptions | https://docs.fortinet.com/document/fortigate/7.4.4/ngfw-atp-deployment-guide/758568/services-and-licensing |
| Fortinet FortiGate | NAT (central SNAT) | https://docs.fortinet.com/document/fortigate/7.0.0/administration-guide/421028/central-snat |
| Fortinet FortiGate | zones | https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/116821/zone |
| Fortinet FortiGate | packet flow debugging | https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/54688/debugging-the-packet-flow |
| Fortinet FortiGate | QoS / traffic shaping | https://docs.fortinet.com/document/fortigate/7.6.4/administration-guide/673634/traffic-shaping-policies |
| Fortinet FortiGate | VPN | https://docs.fortinet.com/document/fortigate/7.6.6/fortios-release-notes/173430/ssl-vpn-tunnel-mode-replaced-with-ipsec-vpn |
| Fortinet FortiGate | logging | https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/250999/log-settings-and-targets |
| Fortinet FortiGate | real-time monitoring (FortiView) | https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/96300/using-the-fortiview-interface |
| Arista NG Firewall | apps / policy manager / reports | https://www.arista.com/en/ug-etm-ngf/etm-ngf-ng-firewall-manage-apps |
| Arista NG Firewall | deployment modes / navigation | https://www.arista.com/en/ug-etm-ngf/etm-ngf-getting-started |
| Arista NG Firewall | policy manager | https://wiki.edge.arista.com/index.php/Racks |
| Arista NG Firewall | firewall policy model | https://wiki.edge.arista.com/index.php/Firewall |
| Arista NG Firewall | app catalogue | https://wiki.edge.arista.com/index.php/Applications |
| Arista NG Firewall | feature set / licensing | https://edge.arista.com/wp-content/uploads/website-PDFs/Arista-ETM-NG-Firewall-Data-Sheet.pdf |
| Arista NG Firewall | IPS | https://wiki.edge.arista.com/index.php/Intrusion_Prevention |
| Arista NG Firewall | session viewer | https://wiki.edge.arista.com/index.php?title=Sessions |
| Arista NG Firewall | application control | https://wiki.edge.arista.com/index.php/Application_Control |
| Arista NG Firewall | architecture / upstream components / licensing | https://wiki.edge.arista.com/index.php/Upstream_Projects |
| OPNsense | firewall policy model | https://docs.opnsense.org/manual/firewall.html |
| OPNsense | zones | https://docs.opnsense.org/manual/how-tos/security-zones.html |
| OPNsense | rule automation / SNAT ordering | https://docs.opnsense.org/manual/firewall_automation.html |
| OPNsense | IPS | https://docs.opnsense.org/manual/ips.html |
| OPNsense | config history / revert | https://docs.opnsense.org/manual/backups.html |
| OPNsense | overview / architecture | https://docs.opnsense.org/intro.html |
| OPNsense | traffic analytics (NetFlow) | https://docs.opnsense.org/manual/netflow.html |
| OPNsense | firewall API / apply | https://docs.opnsense.org/development/api/core/firewall.html |
| OPNsense | QoS / traffic shaping | https://docs.opnsense.org/manual/shaping.html |
| OPNsense | dashboard | https://docs.opnsense.org/manual/dashboard.html |
| OPNsense | logging / live view | https://docs.opnsense.org/manual/logging_firewall.html |
| OPNsense | snapshots / rollback | https://docs.opnsense.org/manual/snapshots.html |
| OPNsense | VPN (WireGuard) | https://docs.opnsense.org/manual/how-tos/wireguard-client.html |
| OPNsense | GUI / navigation | https://docs.opnsense.org/manual/gui.html |
| OPNsense | NAT | https://docs.opnsense.org/manual/nat.html |
| pfSense | NAT and filter processing order | https://docs.netgate.com/pfsense/en/latest/firewall/firewall-rule-processing-order.html |
| pfSense | firewall policy model | https://docs.netgate.com/pfsense/en/latest/firewall/firewall-rule-basics.html |
| pfSense | config history / restore | https://docs.netgate.com/pfsense/en/latest/backup/restore.html |
| pfSense | IPS | https://docs.netgate.com/pfsense/en/latest/packages/snort/index.html |
| pfSense | IP blocklists | https://docs.netgate.com/pfsense/en/latest/packages/pfblocker.html |
| pfSense | NAT (outbound) | https://docs.netgate.com/pfsense/en/latest/nat/outbound.html |
| pfSense | QoS / traffic shaping | https://docs.netgate.com/pfsense/en/latest/trafficshaper/index.html |
| pfSense | navigation / diagnostics | https://docs.netgate.com/pfsense/en/latest/menuguide/diagnostics.html |
| pfSense | sessions / states | https://docs.netgate.com/pfsense/en/latest/monitoring/status/firewall-states-gui.html |
| pfSense | dashboard | https://docs.netgate.com/pfsense/en/latest/monitoring/dashboard-widgets.html |
| pfSense | overview | https://docs.netgate.com/pfsense/en/latest/general/index.html |
| pfSense | editions / licensing | https://docs.netgate.com/pfsense/en/latest/general/plus.html |
| Sophos Firewall | firewall policy model | https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/RulesAndPolicies/FirewallRules/index.html |
| Sophos Firewall | NAT processing order | https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/RulesAndPolicies/NATRules/NATTrafficProcessing/index.html |
| Sophos Firewall | architecture | https://docs.sophos.com/nsg/sophos-firewall/19.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/GettingStarted/Architecture/index.html |
| Sophos Firewall | policy tester | https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Diagnostics/Tools/PolicyTest/index.html |
| Sophos Firewall | zones | https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Network/Zones/index.html |
| Sophos Firewall | licensing / subscriptions | https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/Licensing/AdministrationLicensing/index.html |
| Sophos Firewall | dashboard | https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/ControlCenter/index.html |
| Sophos Firewall | config compare / analysis | https://docs.sophos.com/nsg/sophos-firewall/22.0/help/en-us/webhelp/onlinehelp/AdministratorHelp/ConfigurationViewer/index.html |
| Sophos Firewall | logging | https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Logs/LogViewer/index.html |
| Sophos Firewall | backup / restore | https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/BackupAndFirmware/BackupAndRestore/BackupAndRestoreCreateRestore/index.html |
| Sophos Firewall | dashboard / traffic insight | https://docs.sophos.com/nsg/sophos-firewall/20.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/ControlCenter/ControlCenterTrafficInsight/index.html |
| Sophos Firewall | navigation | https://docs.sophos.com/nsg/Sophos-firewall/23.0/help/en-us/webhelp/onlinehelp/AdministratorHelp/index.html |
| Sophos Firewall | live connections / sessions | https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/CurrentActivities/LiveConnectionsIPv4IPv6/index.html |
| ntopng | editions / licensing | https://www.ntop.org/guides/ntopng/versions_and_licensing.html |
| ntopng | flows | https://www.ntop.org/guides/ntopng/user_interface/network_interface/flows/flows.html |
| ntopng | navigation | https://www.ntop.org/guides/ntopng/user_interface/index.html |
| ntopng | policy enforcement scope | https://www.ntop.org/guides/ntopng/advanced_features/bridging_and_policing.html |
| ntopng | overview / architecture | https://www.ntop.org/products/traffic-analysis/ntopng/ |
| ntopng | behavioural checks / alerts | https://www.ntop.org/guides/ntopng/user_interface/shared/alerts/others/flow_checks.html |
| ntopng | nDPI | https://www.ntop.org/products/deep-packet-inspection/ndpi/ |
| ntopng | hosts | https://www.ntop.org/guides/ntopng/user_interface/network_interface/hosts/hosts.html |
| Open-source components | Suricata NFQUEUE IPS | https://docs.suricata.io/en/latest/ips/setting-up-ipsinline-for-linux.html |
| Open-source components | ET Open rules | https://community.emergingthreats.net/t/frequently-asked-questions/56 |
| Open-source components | Spamhaus DROP blocklist | https://www.spamhaus.org/drop/ |
| Open-source components | abuse.ch Feodo Tracker blocklist | https://feodotracker.abuse.ch/blocklist/ |
| Open-source components | nftables atomic replacement | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement |
| Open-source components | nft --check | https://netfilter.org/projects/nftables/manpage.html |

## 4. 교육 콘텐츠 레퍼런스

| 레슨/실습 | 문서 | URL |
|---|---|---|
| osi | RFC 1122 — Requirements for Internet Hosts: Communication Layers | https://www.rfc-editor.org/rfc/rfc1122 |
| osi | RFC 791 — Internet Protocol | https://www.rfc-editor.org/rfc/rfc791 |
| osi | RFC 768 — User Datagram Protocol | https://www.rfc-editor.org/rfc/rfc768 |
| osi | RFC 9293 — Transmission Control Protocol | https://www.rfc-editor.org/rfc/rfc9293 |
| subnet | RFC 4632 — Classless Inter-domain Routing (CIDR) | https://www.rfc-editor.org/rfc/rfc4632 |
| subnet | RFC 1918 — Address Allocation for Private Internets | https://www.rfc-editor.org/rfc/rfc1918 |
| subnet | RFC 5737 — IPv4 Address Blocks Reserved for Documentation | https://www.rfc-editor.org/rfc/rfc5737 |
| tcp | RFC 9293 — Transmission Control Protocol (TCP) | https://www.rfc-editor.org/rfc/rfc9293 |
| tcp | tcp(7) — Linux manual page | https://man7.org/linux/man-pages/man7/tcp.7.html |
| tcp | ss(8) — Linux manual page | https://man7.org/linux/man-pages/man8/ss.8.html |
| routing | ip-route(8) — Linux manual page | https://man7.org/linux/man-pages/man8/ip-route.8.html |
| routing | Linux kernel docs — IP sysctl (ip_forward) | https://docs.kernel.org/networking/ip-sysctl.html |
| routing | Linux Advanced Routing & Traffic Control HOWTO | https://lartc.org/howto/ |
| netfilter | nftables wiki — Netfilter hooks | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks |
| netfilter | nftables wiki — Configuring chains | https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains |
| netfilter | nft(8) manual | https://www.netfilter.org/projects/nftables/manpage.html |
| netfilter | nftables wiki — Atomic rule replacement | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement |
| netfilter | netfilter.org project | https://www.netfilter.org/ |
| conntrack | nftables wiki — Matching connection tracking stateful metainformation | https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation |
| conntrack | conntrack-tools user manual | https://conntrack-tools.netfilter.org/manual.html |
| conntrack | Linux kernel docs — Netfilter conntrack sysctl | https://docs.kernel.org/networking/nf_conntrack-sysctl.html |
| policy | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
| policy | nftables wiki — Simple rule management | https://wiki.nftables.org/wiki-nftables/index.php/Simple_rule_management |
| policy | nftables wiki — Quick reference: nftables in 10 minutes | https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes |
| objects | nftables wiki — Sets | https://wiki.nftables.org/wiki-nftables/index.php/Sets |
| objects | IANA Service Name and Transport Protocol Port Number Registry | https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml |
| nat | nftables wiki — Performing Network Address Translation (NAT) | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) |
| nat | RFC 3022 — Traditional IP Network Address Translator | https://www.rfc-editor.org/rfc/rfc3022 |
| nat | RFC 4787 — NAT Behavioral Requirements for Unicast UDP | https://www.rfc-editor.org/rfc/rfc4787 |
| dns | RFC 1034 — Domain Names: Concepts and Facilities | https://www.rfc-editor.org/rfc/rfc1034 |
| dns | RFC 1035 — Domain Names: Implementation and Specification | https://www.rfc-editor.org/rfc/rfc1035 |
| dns | dnsmasq man page | https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html |
| ids-ips | Suricata docs — Setting up IPS/inline for Linux | https://docs.suricata.io/en/latest/setting-up-ipsinline-for-linux.html |
| ids-ips | nftables wiki — Queueing to userspace | https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace |
| ids-ips | Suricata docs — EVE JSON output | https://docs.suricata.io/en/latest/output/eve/eve-json-output.html |
| ids-ips | Suricata docs — Rules introduction | https://docs.suricata.io/en/latest/rules/intro.html |
| vpn | WireGuard — official site (cryptokey routing) | https://www.wireguard.com/ |
| vpn | WireGuard whitepaper | https://www.wireguard.com/papers/wireguard.pdf |
| vpn | WireGuard quick start | https://www.wireguard.com/quickstart/ |
| qos | tc-htb(8) — Linux manual page | https://man7.org/linux/man-pages/man8/tc-htb.8.html |
| qos | tc-fq_codel(8) — Linux manual page | https://man7.org/linux/man-pages/man8/tc-fq_codel.8.html |
| qos | RFC 8290 — The Flow Queue CoDel Packet Scheduler | https://www.rfc-editor.org/rfc/rfc8290 |
| qos | LARTC — Queueing disciplines for bandwidth management | https://lartc.org/howto/lartc.qdisc.html |
| capture | tcpdump(1) manual | https://www.tcpdump.org/manpages/tcpdump.1.html |
| capture | pcap-filter(7) manual | https://www.tcpdump.org/manpages/pcap-filter.7.html |
| capture | ntop — ntopng traffic analysis | https://www.ntop.org/products/traffic-analysis/ntop/ |
| logs | nftables wiki — Logging traffic | https://wiki.nftables.org/wiki-nftables/index.php/Logging_traffic |
| logs | journalctl(1) — Linux manual page | https://man7.org/linux/man-pages/man1/journalctl.1.html |
| logs | NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations (CSF 2.0 profile) | https://csrc.nist.gov/pubs/sp/800/61/r3/final |
| logs | NIST SP 800-92 — Guide to Computer Security Log Management | https://csrc.nist.gov/pubs/sp/800/92/final |
|  | RFC 1122 — Requirements for Internet Hosts: Communication Layers | https://www.rfc-editor.org/rfc/rfc1122 |
|  | nftables wiki — Matching connection tracking stateful metainformation | https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation |
|  | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
|  | nftables wiki — Netfilter hooks | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks |
|  | nftables wiki — Sets | https://wiki.nftables.org/wiki-nftables/index.php/Sets |
|  | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
|  | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
|  | nftables wiki — Performing Network Address Translation (NAT) | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) |
|  | nftables wiki — Matching connection tracking stateful metainformation | https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation |
|  | nftables wiki — Performing Network Address Translation (NAT) | https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT) |
|  | nftables wiki — Netfilter hooks | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks |
|  | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
|  | nftables wiki — Matching connection tracking stateful metainformation | https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation |
|  | RFC 9293 — Transmission Control Protocol (TCP) | https://www.rfc-editor.org/rfc/rfc9293 |
|  | nftables wiki — Netfilter hooks | https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks |
|  | ip-route(8) — Linux manual page | https://man7.org/linux/man-pages/man8/ip-route.8.html |
|  | NIST SP 800-41 Rev. 1 — Guidelines on Firewalls and Firewall Policy | https://csrc.nist.gov/pubs/sp/800/41/r1/final |
|  | tcpdump(1) manual | https://www.tcpdump.org/manpages/tcpdump.1.html |

## 5. 라이선스 메모

- Suricata 문서는 CC BY-NC 4.0: Learning Center는 링크·요약만 하고 본문을 복사하지 않습니다.
- ET Open 룰은 패키지에 포함하지 않고 `suricata-update`로 사용자가 내려받습니다.
- nDPI는 2026-08 일부 dissector 이중 라이선스 전환 발표: 상용 배포 전 법률 검토 필요 (ENGINE_RESEARCH 참조).
- 제품 연구는 개념만 참고하며 상표·화면·명칭을 사용하지 않습니다.

## v0.2 엔진 레퍼런스

Suricata(EVE, AF_PACKET, NFQUEUE, suricata-update), dnsmasq(nftset), WireGuard(wg, wireguard-go), tc(HTB, IFB, fq_codel), iproute2 관련 공식 문서 대응표는 [dev-notes/security-engines.md](dev-notes/security-engines.md)와 [dev-notes/network-engines.md](dev-notes/network-engines.md)의 참고 문헌 절에 있습니다.

## Security Assurance 레퍼런스 (2026-12)

| 대상 | 문서 | URL |
|---|---|---|
| SA-01 CSP | MDN — Content-Security-Policy | https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy |
| SA-01 클릭재킹 | OWASP Clickjacking Defense Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html |
| SA-02/03 로그인 | OWASP Authentication Cheat Sheet (시도 제한, 응답 시간) | https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html |
| SA-04 기본 비밀번호 | CWE-1392 Use of Default Credentials | https://cwe.mitre.org/data/definitions/1392.html |
| SA-05 외부 스크립트 | MDN — Subresource Integrity | https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity |
| SA-06 검색 경로 | CWE-427 Uncontrolled Search Path Element | https://cwe.mitre.org/data/definitions/427.html |
| SAST | Bandit / Semgrep | https://bandit.readthedocs.io/ · https://semgrep.dev/docs/ |
| SCA | pip-audit | https://pypi.org/project/pip-audit/ |
| 비밀정보 | Gitleaks | https://github.com/gitleaks/gitleaks |
| DAST | OWASP ZAP Automation Framework | https://www.zaproxy.org/docs/automate/automation-framework/ |
| 악성코드 | ClamAV 문서 | https://docs.clamav.net/ |
| 네트워크·행위 | tshark(1), strace(1), unshare(1) | https://www.wireshark.org/docs/man-pages/tshark.html · https://man7.org/linux/man-pages/man1/strace.1.html · https://man7.org/linux/man-pages/man1/unshare.1.html |

## AI Agent Boarding 레퍼런스 (2026-12)

| 구현 | 공식 문서 | URL |
|---|---|---|
| Claude Code 비대화형 실행, stream-json, 세션 이어가기 | Claude Code — Headless | https://code.claude.com/docs/en/headless |
| 내장 도구 끄기, 권한 모드, 설정 출처 제한 | Claude Code — CLI reference | https://code.claude.com/docs/en/cli-reference |
| MCP 서버 설정(`--mcp-config`, `--strict-mcp-config`) | Claude Code — MCP | https://code.claude.com/docs/en/mcp |
| `codex exec --json`, resume, 샌드박스 | Codex — Non-interactive mode | https://learn.chatgpt.com/docs/non-interactive-mode |
| Codex MCP 서버 설정 | Codex — MCP | https://learn.chatgpt.com/docs/extend/mcp |
| fac-mcp 어댑터(stdio) | MCP Python SDK / MCP 명세 | https://github.com/modelcontextprotocol/python-sdk · https://modelcontextprotocol.io/specification/latest |
| 인증 방식과 배포 조건 | Claude Code — Legal and compliance / Codex — Authentication | https://code.claude.com/docs/en/legal-and-compliance · https://learn.chatgpt.com/docs/auth.md |
| CLI 권한 상승 금지 | setpriv(1), PR_SET_NO_NEW_PRIVS | https://man7.org/linux/man-pages/man1/setpriv.1.html |
| 프롬프트 주입 | OWASP LLM01 Prompt Injection | https://genai.owasp.org/llmrisk/llm01-prompt-injection/ |
| sudo 없는 Lab 검증 | user_namespaces(7) | https://man7.org/linux/man-pages/man7/user_namespaces.7.html |

## 종합 개선 레퍼런스 (2026-12)

| 구현 | 공식 문서 | URL |
|---|---|---|
| 부팅 때 네트워크보다 먼저 차단 룰셋 적재(`network-pre.target`) | systemd.special(7) | https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html |
| 요일·시각 조건(`meta day`, `meta hour`) | nft(8) | https://manpages.ubuntu.com/manpages/jammy/man8/nft.8.html |
| EVE 로그 회전 뒤 파일 다시 열기(`reopen-log-files`) | Suricata — Unix Socket / Log Rotation | https://docs.suricata.io/en/latest/unix-socket.html · https://docs.suricata.io/en/latest/output/log-rotation.html |
| 사용자 룰에서 파일 해시 키워드 제외 | Suricata — File Keywords | https://docs.suricata.io/en/latest/rules/file-keywords.html |
| 세션을 쿠키 대신 헤더로 | RFC 6265 §8.5 / MDN sessionStorage | https://www.rfc-editor.org/rfc/rfc6265.html · https://developer.mozilla.org/en-US/docs/Web/API/Window/sessionStorage |
| 화면 파일은 매번 재확인(`Cache-Control: no-cache`) | MDN — Cache-Control | https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control |

## v0.6.0 (2026-12)

| 구현 | 공식 문서 | URL |
|---|---|---|
| 규칙과 차단 목록을 한 거래로 싣기 (`nft -f`에 표와 `add element`를 함께) | nftables wiki — Atomic rule replacement | https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement |
| 집합의 값이 겹치지 않게 합치기 (`flags interval`) | nft(8) SETS | https://manpages.ubuntu.com/manpages/jammy/man8/nft.8.html |
| 연결을 연 방향만 보기 (`ct direction original`) | nft(8) CONNTRACK EXPRESSIONS | https://manpages.ubuntu.com/manpages/jammy/man8/nft.8.html |
| 견줄 규칙을 버려지는 네트워크 네임스페이스에 싣기 (`unshare -n`) | unshare(1), network_namespaces(7) | https://man7.org/linux/man-pages/man1/unshare.1.html · https://man7.org/linux/man-pages/man7/network_namespaces.7.html |
| 벽시계가 아니라 단조 시계로 남은 시간 세기 | clock_gettime(2) `CLOCK_MONOTONIC` | https://man7.org/linux/man-pages/man2/clock_gettime.2.html |
| QoS 분류의 우선순위 (`prio`, `protocol ip/ipv6`) | tc(8) | https://man7.org/linux/man-pages/man8/tc.8.html |
| 사용자 탐지 규칙에서 파일을 쓰는 낱말 제외 (`dataset`) | Suricata — Datasets | https://docs.suricata.io/en/latest/rules/datasets.html |
| 무작위 순서 시험 | Hypothesis — Stateful tests | https://hypothesis.readthedocs.io/en/latest/stateful.html |
| 첫 화면의 모듈 미리 알리기 (`modulepreload`) | MDN — rel="modulepreload" | https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Attributes/rel/modulepreload |
