# OpenWrt MCP — Roadmap

Updated: 2026-11-28. Goal: native MCP on generic OpenWrt, typed diagnostics and safe network management.

## Current source status

- [x] Opt-in private LAN read-only mode, bearer auth, ACLs, audit, explicit ubus method allowlist and origin checks; merged in [PR #1](https://github.com/melod1n/openwrt-mcp/pull/1).
- [x] Scoped diagnostics: get_proxy_status (bounded Podkop/Forkop/sing-box fields), get_network_packages, get_routing_state, get_logs_page, tcp_probe, dns_lookup. Separate ACLs and probe destination restrictions; no automatic expansion of existing grants.
- [x] Local CLI update with versioned IPK, SHA-256, private temporary UCI/token-state backup and health check; no MCP self-update or automatic rollback. Release workflow, security and pagination tests added.
- [x] Policy-granted LAN exec and v0.5.1 release preparation merged in [PR #2](https://github.com/melod1n/openwrt-mcp/pull/2), main f1798668. Broad exec grants are root-equivalent, not read-only.
- [x] Existing upstream primitives include uci_get, uci_apply with confirmation/rollback, ubus introspection/calls, logread and policy-scoped exec. Reuse these.
- [x] Representative deployment smoke check (28 Nov): installed package 0.5.1 on aarch64 OpenWrt-derived firmware; system information and package status readable via MCP. This is an installation/access check, not full end-to-end or release-provenance verification.
- [ ] Verify published release assets/checksums, reproducible install/upgrade and full end-to-end tests across supported OpenWrt configurations. Merge and a single installed package do not establish publication provenance or complete coverage.
- [ ] Verify deny-by-default for mutations and unauthorized exec, WAN/guest ingress, LAN exposure and credential transport. HTTP does not encrypt bearer credentials; document secure transport and explicit grants.

## P0 — monitoring and diagnostics

- [ ] Typed get_system_status (CPU, RAM, temperature, uptime, storage), get_connected_devices (IP/MAC/hostname/interface/online), get_network_interfaces and get_port_statistics (link, speed, counters, errors/drops).
- [ ] get_wifi_status/get_wifi_clients (channel, frequency, power, utilization, RSSI, bitrate), DHCP leases, IPv4/IPv6 routes, DNS/DoH/upstream status, VPN state (WireGuard/AWG/OpenVPN). Reuse routing/proxy tools; dns_lookup already implemented.
- [ ] Bounded ping/traceroute, TLS/HTTP/outbound tests, MTU, nftables/conntrack, ethtool, Wi-Fi survey, process metrics and typed read-only firewall inspection with sensitive-field redaction. No arbitrary shell required for diagnostic-only tools.
- [ ] Expand Podkop/Forkop adapters: DNS detour/bootstrap, real outbound tests, safe diagnostic reports without secrets.
- [ ] Structured JSON, explicit schemas, limits and documented allowed methods; authorization, pagination, timeout and resource-ceiling tests.
- [ ] Generic LuCI configuration page for daemon, tokens, ACL and audit (next iteration after diagnostic coverage); keep GL.iNet-specific UI separate. Local privileged administration, no network self-escalation.
- [ ] External collection integration for logs/metrics with configurable retention (e.g. 30 days) and baseline comparisons.

## P1 — safe network management

Only after read-only and privilege separation are verified; separate ACLs, gateway approvals and reuse UCI rollback/confirmation.

- [ ] Typed static leases, block/unblock device, wake-on-LAN.
- [ ] Port forwarding, firewall rules, DNS records, VPN management, restart service, Wi-Fi and routing.
- [ ] Validation, scoped grants, no unintended arbitrary command execution, connectivity verification and rollback.

## P2 — maintenance

- [ ] Package inventory/update checks and controlled installation/removal.
- [ ] Extend configuration backups, preview/diff, transactions and automated rollback using existing UCI primitives.
- [ ] Firmware update checks, security audit, safe local updater recovery.

## P3 — optional firmware integrations

Discover availability and signatures; verify calls on supported firmware and use explicit method allowlists.

- [ ] luci.amneziawg: getAwgInstances and tunnel diagnostics without private keys.
- [ ] luci.doh-proxy: status, providers, runtime and confirmed service management.
- [ ] luci.natflow: get_users and scoped confirmed allow/kick/block.
- [ ] luci.internet-detector: Status/InetStatus, method semantics and availability monitoring.

## P4 — architecture and integration

- [ ] Full generic LuCI integration, MCP Resources for inventory and Prompts for diagnostic workflows.
- [ ] Risk metadata compatible with MCP gateways, input/output schemas and structuredContent; independent read/write/destructive permissions, secure transport, token lifecycle and revocation.
- [ ] Extend existing IPK CI, authorization/limit/security tests, release checksums and install/upgrade coverage.
- [ ] Cross-service diagnostics through an MCP gateway: host/container resources, network interfaces, port errors and Wi-Fi; correlate application behavior with network/host metrics.

Priorities: diagnostics and generic LuCI first, then controlled management and maintenance. No deadlines implied. Verify implementation, CI, published assets and live deployment separately.
