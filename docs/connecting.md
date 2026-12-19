# Opt-in connection attempts

The `connect` command can try **existing operating-system Wi-Fi profiles** after explicit confirmation. It is separate from the default read-only `diagnose` command.

It does not create or rewrite profiles, guess credentials, bypass captive portals or firewalls, disable certificate validation, or guarantee internet access. Use it only on networks the user is authorized to access. Repeated authentication failures can lock accounts, so confirmation and stop conditions are intentional.

## Start with a dry run

```bash
whyfi connect --ssid ExampleCampus --dry-run
```

`--dry-run` is accepted for clarity but is not required: omitting `--apply` always performs a dry run. The dry run lists the current connection and matching existing profiles, including security/EAP information when the operating system exposes it. It does not run activation commands, collect a post-connection snapshot, or run domain probes.

To restrict the candidates to one existing profile name or UUID:

```bash
whyfi connect --ssid ExampleCampus --profile ExampleCampus
```

## Apply confirmed attempts

```bash
whyfi connect --ssid ExampleCampus --apply
whyfi connect --ssid ExampleCampus --apply --max-attempts 2
```

- The default is one attempt.
- Two or three attempts must be requested explicitly; three is the hard cap.
- Every activation attempt requires a separate confirmation.
- A later profile is tried only after a proven local/profile incompatibility at **PREFLIGHT**.
- Authentication rejection, timeout, ambiguous failure, or captive-portal detection stops the sequence.
- The tool does not generate credential lists or automatically retry rejected credentials.

The dry run also shows the diagnostic target and controls. After a profile reports activation success, WhyFi collects a fresh snapshot and runs the existing domain probes. An IP address alone is reported as `IP_READY`, not proof of internet access.

## Credentials and platform limits

The tool has no `--password` option and no credential fields in its configuration or report models.

| Platform | Existing-profile behavior | Credential behavior |
|---|---|---|
| Linux NetworkManager | Reads profile UUID, SSID, security, EAP, phase-2, CA, and domain settings when available; checks profile and Wi-Fi device state before activation | Uses `nmcli --ask con up uuid ...` with inherited terminal streams so NetworkManager can request missing secrets directly |
| Windows WLAN | Reads existing profiles and non-secret settings with `netsh`; activation uses `netsh wlan connect name=... interface=...` | Uses credentials already saved in the profile. New credentials are not injected and are marked unsupported if the profile cannot use them |

Never put passwords in shell commands, `whyfi.toml`, environment variables, or report files. Linux activation output is not captured or logged. Windows profile queries never use `key=clear`. If an operating system cannot accept credentials without creating or modifying a profile, WhyFi stops as unsupported rather than using an insecure fallback.

The command does not elevate privileges; administrator permissions may still be required by the operating system.

Profile parsing can be limited by localized or older command output. Unknown SSIDs are never silently treated as exact matches. A profile-name fallback is shown explicitly and must be verified during confirmation.

## Stages and stop behavior

| Stage | Meaning |
|---|---|
| `PREFLIGHT` | Existing profile and local device checks; no authentication has occurred |
| `ASSOCIATION` | Wi-Fi association was attempted |
| `AUTHENTICATION` | Network or 802.1X authentication was attempted |
| `DHCP` | Activation was reported, but local IP setup is incomplete or unverified |
| `IP_READY` | An IP address was collected; gateway/DNS and internet access still need verification |
| `UNKNOWN` | The available evidence cannot identify the failure stage safely |

A non-zero activation result is not automatically treated as permission to try another profile. This prevents an ambiguous failure or rejected login from becoming an automated authentication loop.

## Restoration and interruption

No profile configuration is changed, so there is no profile backup to restore. Switching networks can still change connection state. After post-connection probes, WhyFi offers to restore the previous existing connection and waits for confirmation.

If the process is interrupted, the operating system may remain on the attempted network. Reconnect the previous network manually or with the operating system's normal network tools.

## Reports and exit codes

An applied run writes:

- `connection.json` and `connection.md` for candidates, attempts, stages, warnings, and restoration.
- `report.json` and `report.md` for post-connection domain diagnostics when activation reported success.

Reports redact profile identifiers and network details by default. `--include-sensitive` retains identifiers for local troubleshooting; secrets are always redacted.

Exit codes:

- `0`: dry run completed or a connection reached `IP_READY`.
- `1`: connection failed, was unsupported, or restoration failed.
- `2`: invalid configuration or a post-connection diagnostic error.
- `130`: cancelled by the user.

## Tests

Automated tests use fake Linux and Windows adapters, synthetic profiles, and synthetic snapshots. They verify confirmation, attempt caps, stop conditions, restoration, argument safety, and report redaction without real credentials or network changes.
