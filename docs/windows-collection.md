# Windows collection notes

The Windows collector uses:

- `netsh wlan show interfaces` for link, SSID, BSSID, radio, authentication, cipher, channel, and signal data.
- `netsh wlan show profiles name=...` without `key=clear` for profile availability; it never requests profile keys.
- `ipconfig /all` for adapters, addresses, gateways, DHCP, and DNS data.
- `route print` for IPv4 route information.
- One platform-appropriate `ping` request for optional gateway evidence.

Command output can be localized or formatted differently across Windows versions. Unrecognized fields are omitted rather than guessed, and collection warnings are included in the report. Run the same target and controls on Linux and Windows before comparing their normalized results.
