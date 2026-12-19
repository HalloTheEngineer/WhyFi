# Interpreting results

WhyFi reports observations separately from interpretations. A remote firewall or blocklist is usually not directly readable from a client, so the tool deliberately uses phrases such as **possible** and **consistent with**.

## Useful comparisons

1. Run the same target and control on a known-good network.
2. Run the same configuration on the affected network.
3. Compare Linux and Windows using the same target, controls, ports, and timeout.
4. Repeat intermittent tests before drawing a conclusion.

A control should be a domain you are authorized to contact and that is known to work on the affected network. A baseline is most useful when its network and target configuration are recorded in the run label.

## Common patterns

| Observation | What it may mean | What it does not prove |
|---|---|---|
| Wi-Fi disconnected and no IP | Association, 802.1X, DHCP, or supplicant configuration | Which exact credential or setting is wrong |
| IP and gateway present, DNS fails | DNS configuration, DNS filtering, portal authentication | A particular DNS blocklist rule |
| Target DNS fails, control DNS passes | Target-specific DNS behavior or a target-side DNS problem | Firewall filtering without more evidence |
| Target TCP fails, control TCP passes | Destination filtering, routing, or target availability | A blocklist entry by itself |
| TCP passes, TLS fails | Certificate validation, interception, protocol mismatch, or server configuration | Malicious interception without certificate evidence |
| HTTP 403/407/511 or block-page text | Web filter, proxy authentication, or captive portal | The exact administrative policy |
| All target checks pass | No failure was observed during this run | That an intermittent issue is resolved permanently |

## Evidence and confidence

- **Observed** describes a direct result, such as an HTTP status or TLS error.
- **Inferred** describes a possible explanation based on multiple results.
- **Unknown** means the available evidence is insufficient.
- **High confidence** means the pattern is strong, not that the remote configuration is known.

Review the referenced check IDs in `report.json`. Collection warnings matter: missing commands, permissions, or unrecognized localized output can create apparent failures.

## Safe next steps

Check the local supplicant and DHCP state first, then DNS, then TCP, then HTTP/TLS. Compare certificate issuers and DNS answers with a known-good network. Ask the network administrator to confirm policy when filter indicators are present. Do not disable certificate validation or attempt to evade a block.
