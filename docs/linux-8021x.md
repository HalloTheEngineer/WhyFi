# Linux and 802.1X notes

The Linux collector uses read-only queries against NetworkManager, `iw`, `ip`, and `resolvectl` when available. It does not request secrets and does not change the connection profile.

## Information to compare with a working platform

- EAP method (for example, PEAP, TTLS, or TLS).
- Phase-2/inner authentication method.
- CA certificate and domain-suffix validation settings.
- PMF/management-frame protection requirements when exposed by the tools.
- Interface state, association state, DHCP result, and DNS servers.

A working Windows profile does not necessarily use the same supplicant defaults as Linux. In particular, certificate validation, anonymous identity, domain suffixes, and inner authentication can differ. WhyFi records only fields exposed by the read-only queries and leaves unavailable fields unknown.

## Troubleshooting order

1. Confirm the interface is enabled and associated.
2. Check whether authentication completes before investigating DHCP.
3. Check whether DHCP supplies an address, gateway, and DNS servers.
4. Only then run domain connectivity probes.
5. Compare EAP and certificate settings with the working platform or administrator documentation.

Do not disable CA validation or reuse credentials in an insecure configuration as a diagnostic shortcut. Consult the network administrator for the correct enterprise profile.
