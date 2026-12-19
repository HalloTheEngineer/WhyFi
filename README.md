# WhyFi

WhyFi is a small diagnostic toolkit for investigating Wi-Fi configuration and domain connectivity. Its default `diagnose` command is read-only; a separate opt-in `connect` command can try existing operating-system profiles with explicit confirmation. It collects a normalized network snapshot, tests a target and optional control domains, and writes evidence-backed findings.

**Repository:** <https://github.com/HalloTheEngineer/WhyFi>

It is designed to help answer questions such as:

- Did the device associate and authenticate to the Wi-Fi?
- Did DHCP provide an IP address, gateway, and DNS servers?
- Does DNS resolve the target while a control domain works?
- Does TCP connect, and does HTTP/TLS complete afterward?
- Are there captive-portal, proxy, or web-filter indicators?
- Did results change compared with a known-good network or another OS?

**WhyFi cannot read a remote firewall's blocklist.** A timeout or reset is evidence, not proof of a blocklist entry. Findings therefore include confidence, alternative causes, and a next check.

## Quick start — no clone

### Prerequisites

- Python 3.11 or newer
- [pipx](https://pipx.pypa.io/stable/installation/) (recommended), or [uv](https://docs.astral.sh/uv/getting-started/installation/)
- Git only for the `uvx` alternative below

### Run with pipx

```bash
pipx run --spec 'https://github.com/HalloTheEngineer/WhyFi/archive/refs/tags/v0.1.0.zip' whyfi --target example.com --control example.org --label my-network
```

### Run with uv

```bash
uvx --from 'git+https://github.com/HalloTheEngineer/WhyFi.git@v0.1.0' whyfi --target example.com --control example.org --label my-network
```

Replace the documentation-only target and control with an authorized target and a known-working control. Reports are written under `reports/` in the current directory.

The first run downloads the source and build dependencies, then creates an isolated, cached environment. It does not install WhyFi globally; subsequent runs can reuse the cache.

**Security:** these commands download and execute code with the visitor's user permissions. Review the pinned release and source before running them. Environment isolation is not a security sandbox.

## Requirements

- Python 3.11 or newer; no third-party runtime packages.
- Linux: optional `nmcli`, `iw`, `ip`, `resolvectl`, and `ping` for the most complete snapshot.
- Windows: `netsh`, `ipconfig`, `route`, and `ping` (normally included with Windows).

Missing tools are reported as collection warnings or skipped checks. Only run active probes against systems and networks you are authorized to test.

## Run from a source checkout

From the root of a source checkout, run:

```bash
python3 whyfi.py --target example.com --control example.org --label my-network
```

Replace the documentation-only example target and control with an authorized target and a known-working control. The command performs local read-only collection plus DNS, TCP, HTTP/TLS, and gateway checks, then prints a summary and writes reports under `reports/`.

On Windows, the equivalent single command is:

```powershell
py -3 whyfi.py --target example.com --control example.org --label my-network
```

A configuration file can make the whole run even shorter. Copy `whyfi.toml.example` to `whyfi.toml`, edit the generic values, and run:

```bash
python3 whyfi.py
```

`whyfi.toml` is gitignored so local targets and labels are not committed.

## Opt-in connection attempts

The `connect` command is disabled unless explicitly requested and can switch networks only after per-attempt confirmation. It uses **existing profiles only**; it does not create or rewrite profiles, guess credentials, bypass portals or firewalls, or disable certificate validation.

```bash
python3 whyfi.py connect --ssid ExampleCampus --dry-run
python3 whyfi.py connect --ssid ExampleCampus --apply
python3 whyfi.py connect --ssid ExampleCampus --apply --max-attempts 2
```

The default is one attempt, with a hard cap of three. Later profiles are tried only after a proven local/preflight incompatibility; authentication rejection, timeout, or ambiguous failure stops the sequence. Passwords are never accepted as command-line arguments or written to reports. Linux can use NetworkManager's hidden prompt; Windows uses saved profile credentials only.

See `docs/connecting.md` for authorization requirements, account-lockout warnings, platform limitations, restoration, stages, and exit codes.

## What a run does

| Phase | Checks |
|---|---|
| Local snapshot | OS, Wi-Fi state/SSID/BSSID, security and EAP details when exposed, IP addresses, gateways, routes, DNS, proxy variables |
| DNS | Target and control resolution, addresses, errors, and latency |
| TCP | Configured target ports (80 and 443 by default) and a control connection |
| HTTP/TLS | Status, selected headers, short response excerpt, redirects, TLS version/cipher/certificate metadata |
| Gateway | One ICMP echo request when a gateway and platform support are available |
| Analysis | Conservative rules, control comparisons, optional baseline regression detection |
| Output | `report.json` for automation and `report.md` for reading |

The default target ports are 80 and 443, and the port in an explicit target URL is also included. Use repeated `--port` options to change the configured ports. TCP and HTTP probes connect directly rather than automatically using proxy variables; proxy settings are recorded separately. The optional public-IP lookup is disabled unless `public_ip_url` or `--public-ip-url` is explicitly configured.

## Reports and status meanings

Each run creates a timestamped directory:

```text
reports/<timestamp>-<label>/report.json
reports/<timestamp>-<label>/report.md
```

- `PASS`: the requested observation succeeded.
- `FAIL`: the requested observation failed; the cause is not automatically known.
- `WARN`: a response or collection result needs interpretation.
- `SKIPPED`: the check was not applicable or its required data/tool was unavailable.
- `UNKNOWN`: the probe could not produce a reliable result.
- `INFO`: contextual information, not a health verdict.

Findings are labeled `observed`, `inferred`, or `unknown`, with low/medium/high confidence. A successful diagnostic command exits zero even when checks fail; the report contains the diagnostic result.

Reports are sanitized by default. Secrets are always redacted. Local identifiers such as SSIDs, MAC addresses, and IP addresses are redacted unless `--include-sensitive` is explicitly supplied. Keep sensitive reports local and review them before sharing.

## Compare networks or operating systems

Save a known-good run, then use it as a baseline:

```bash
python3 whyfi.py --target example.com --control example.org --label known-good --output-dir reports
python3 whyfi.py --target example.com --control example.org --label affected --baseline reports/<known-good-directory>/report.json
```

Compare two existing reports or render one again:

```bash
python3 whyfi.py compare reports/<affected-directory>/report.json reports/<known-good-directory>/report.json
python3 whyfi.py report reports/<affected-directory>/report.json
```

For an OS comparison, run the same target, controls, ports, and timeout on each platform and compare the normalized check IDs. Raw command output differs by OS; the JSON schema is intended to be stable.

## Configuration

See `whyfi.toml.example` for all supported keys. Command-line values override file values.

| Key | Purpose |
|---|---|
| `target` | Hostname or HTTP(S) URL to diagnose |
| `controls` | Known-working hostnames/URLs for comparison |
| `label` | Report label and output directory suffix |
| `timeout` | Per-probe timeout in seconds |
| `ports` | Target TCP/HTTP ports |
| `output_dir` | Parent directory for reports |
| `baseline` | Optional previous `report.json` |
| `include_sensitive` | Retain local identifiers in generated reports |
| `public_ip_url` | Optional endpoint returning a plain IP address; disabled by default |

## Development

### Clone the source repository

```bash
git clone https://github.com/HalloTheEngineer/WhyFi.git
cd WhyFi
```

### Run the tests

Run the offline test suite from the project root:

```bash
python3 -m unittest discover -s tests -v
```

Tests use sanitized fixtures, local loopback servers, and mocked CLI orchestration. They do not require an external or restricted network. See `docs/interpreting-results.md`, `docs/linux-8021x.md`, and `docs/windows-collection.md` for operational notes.

## Safety and limitations

- No port scanning, deauthentication, credential capture, authentication bypass, or firewall changes.
- `connect` is opt-in and can switch networks; it never creates profiles or accepts password arguments.
- No insecure TLS retry is performed; certificate validation remains enabled.
- ICMP can be filtered independently of TCP/HTTP, so gateway ping is only supporting evidence.
- Parsers may not recognize localized or older command output; unavailable fields remain unknown.
- A target can fail because of its own server, DNS, routing, or application configuration. Use controls and baselines before attributing a result to local policy.
