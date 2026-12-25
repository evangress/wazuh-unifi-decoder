# Wazuh decoder for Ubiquiti UniFi (CEF syslog / SIEM integration)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Wazuh 4.14](https://img.shields.io/badge/Wazuh-4.14-3595F9)](https://wazuh.com/)
[![UniFi Network 10.x](https://img.shields.io/badge/UniFi%20Network-10.x-0559C9)](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration)

A **Wazuh** decoder that parses **Ubiquiti UniFi** CEF syslog into searchable fields. It covers every [publicly documented UniFi CEF key](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration), plus keys that real UniFi Network 10.x controllers send but the documentation leaves out (`UNIFIsettings*`, `UNIFIwifi*`, `UNIFInetwork*`, `UNIFIusage*` and others).

Works with any device that runs UniFi Network and exports logs through **Integration → System Logging / SIEM**: UniFi Dream Machine (UDM, UDM Pro, UDM SE), Cloud Gateway (UCG Ultra, UCG Max), Cloud Key, UniFi OS Server, and self-hosted controllers.

📖 **Docs site with install guide, alert table and FAQ: <https://evangress.github.io/wazuh-unifi-decoder/>**

For alerts, install the companion rule set **[wazuh-unifi-rules](https://github.com/evangress/wazuh-unifi-rules)**. It alerts on IDS/IPS threats, admin logins, config and firewall changes, WAN outages and offline devices.

## Which version do I need?

| Your Wazuh | Decoders | Rules |
|---|---|---|
| **4.14** | [latest release](https://github.com/evangress/wazuh-unifi-decoder/releases/latest) of `wazuh-unifi-decoder` | [latest release](https://github.com/evangress/wazuh-unifi-rules/releases/latest) of `wazuh-unifi-rules` |
| **5.0** (test version) | [v5.0.0-beta.1](https://github.com/evangress/wazuh-unifi-decoder/releases/tag/v5.0.0-beta.1), branch [`wazuh-5.0`](https://github.com/evangress/wazuh-unifi-decoder/tree/wazuh-5.0/wazuh-5.0) | included in the same release |

The two versions do not work on each other's Wazuh. On 4.14, install the decoder before the rules. The rest of this page is about 4.14; Wazuh 5.0 has [its own instructions](https://github.com/evangress/wazuh-unifi-decoder/blob/wazuh-5.0/wazuh-5.0/README.md).

## What gets decoded

- **CEF header:** `event.id`, `event.name`, `event.severity`, `vendor`, `product`, `device.version`
- **UniFi keys** become snake_case fields with a `unifi_` prefix, for example `UNIFIdeviceName` → `unifi_device_name` and `UNIFIwanIsp` → `unifi_wan_isp`. That includes clients, devices, WAN and failover, WiFi and RF, mesh, admin and settings changes, security events, PoE and power, cellular, and certificates.
- **Standard Wazuh fields** are filled too, so built-in rules and dashboards work: `srcip`, `dstip`, `srcport`, `dstport`, `system_name`, `user` and `action`.

Every key has its own sibling decoder, so a key missing from one event does not stop the others from being decoded. A key that is new to the decoder is skipped and changes nothing else.

### Device syslog (not CEF)

With SIEM logging on, UniFi devices also send plain syslog. Five more decoders cover it:

| Decoder | Lines | Fields |
|---|---|---|
| `ubiquiti-coredns` | Gateway DNS filtering (`coredns`): ad blocks and content-filter blocks, one JSON object per line | `unifi_dns_type`, `unifi_dns_category`, `unifi_dns_domain`, `unifi_client_ip`, `unifi_client_mac`, `unifi_dns_time`, `unifi_dns_unix_ms`, plus `srcip`, `srcport`, `dstip`, `dstport`, `protocol` |
| `ubiquiti-dhcp` | Gateway DHCP (`dnsmasq-dhcp`) | `unifi_dhcp_message`, `unifi_dhcp_interface`, `srcip`, `unifi_client_mac`, `unifi_client_hostname` |
| `ubiquiti-reputation` | Connections the gateway blocked because of an address's reputation (`ulogd`, `IP_REPUTATION_ALERT`). Logged only when the gateway's own alert script fails | `unifi_reputation_result`, `srcip`, `srcport`, `dstip`, `dstport`, `protocol` |
| `ubiquiti-syslog` | Gateway daemons such as `ubios-udapi-server` and `mcad` (status and provisioning output) | none |
| `ubiquiti-device` | Switch output sent without a syslog timestamp (`<host> <mac>,<model-firmware>: <process>: …`) | `unifi_device_mac`, `unifi_device_firmware`, `unifi_device_process` |

Two quirks, both checked with `wazuh-logtest` on Wazuh 4.14.10:

- The gateway writes its hostname twice in the syslog header (`<time> GW-Name GW-Name coredns[n]: {…}`). Wazuh's pre-decoder then finds no program name, so `ubiquiti-coredns` has one parent for that form and one for a normal `coredns[n]:` header.
- Access points and switches put `<mac>,<model-firmware>:` where the program name would be. With a timestamp, Wazuh's stock `symantec-av` decoder (which looks for twelve word characters and a comma) takes these lines before any custom decoder can. A custom child of `symantec-av` would catch them, but it stops `symantec-av` from decoding real Symantec logs, so this repo leaves the decoder alone; rule 100334 in the rules repo labels these lines instead.

## What an address in an alert is worth

UniFi writes names (clients, devices, access points, networks) into its log lines without quotes. Many of these names are chosen by whoever joins the network. The decoder therefore compares the order of the keys in a line with the order UniFi uses for that kind of event, and adds a marker field when it cannot rely on it:

| Line | Fields | Marker |
|---|---|---|
| The keys fit | all | none |
| The keys do not fit | CEF header, plus category, sub-category and risk if they stand directly after it; everything else is empty | `unifi_ambiguous` |
| No key order is known for this kind of event | addresses, ports, users, risk and `action` are empty, other fields are filled but not checked | `unifi_unlisted` |

The alert itself never depends on this: event name and severity come from the CEF header, which holds no names. A marked event still gives its usual rule, or one of the same level. Quiet events that are marked as ambiguous give rule 100115 (level 3) if you use the companion rules. The complete line is always in `full_log`.

**Do not block addresses automatically because of these alerts.** If you use [active response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html) with `srcip`:

- An address in an alert is what the log line says, not proof. Plain syslog has no sender check, so anyone who can send to the listener, or write to a log file that Wazuh reads, can produce a complete UniFi event with any address in it.
- `srcip` is often one of your own clients, for example in connection and firewall events.
- If UniFi leaves the address of a client out of a connection event, the decoder cannot tell a name that supplies one from the real thing.
- Limit an active response to single rule IDs, set a `timeout`, and put your gateway, DNS servers, the manager and your own machines in Wazuh's `white_list`.

To keep forged lines out, set `allowed-ips` to the address of your UniFi console only, open port 514 in the firewall only for that address, and keep the listener off networks that guests can reach. The [rules README](https://github.com/evangress/wazuh-unifi-rules#accept-events-only-from-your-unifi-console) shows how to accept UniFi events from one source only.

If ordinary events carry `unifi_ambiguous` or `unifi_unlisted`, for example after a UniFi upgrade, please open an issue with an anonymized line, so that the key order can be added.

## Installation

Tested on Wazuh 4.14.10 with UniFi Network 10.x and 11.x samples. Run on the Wazuh **manager**, as root:

```sh
cd /var/ossec/etc
curl -fsSL -o decoders/ubiquiti_decoders.xml \
  https://raw.githubusercontent.com/evangress/wazuh-unifi-decoder/main/ubiquiti_decoders.xml
chown wazuh:wazuh decoders/ubiquiti_decoders.xml
chmod 660 decoders/ubiquiti_decoders.xml
systemctl restart wazuh-manager
```

The default `ossec.conf` loads every file in `etc/decoders`, so no `<ruleset>` change is needed. You can also upload the file in the Wazuh dashboard under **Server management → Decoders** (custom files).

Then add a syslog listener for your UniFi console, point UniFi at Wazuh, and install the rules. The full walkthrough, with a `wazuh-logtest` check and troubleshooting, is in the [wazuh-unifi-rules README](https://github.com/evangress/wazuh-unifi-rules#installation).

### Quick check

Paste this into `/var/ossec/bin/wazuh-logtest`:

```
Oct 10 16:00:00 unifi CEF:0|Ubiquiti|UniFi Network|10.6.106|512|Device Offline|8|UNIFIcategory=UniFi Devices UNIFIdeviceName=Lobby AP UNIFIdeviceModel=U6-Pro UNIFIdeviceIp=192.0.2.20 msg=Lobby AP went offline.
```

Phase 2 should show `name: 'ubiquiti'` with fields such as `unifi_device_name: 'Lobby AP'` and `unifi_device_model: 'U6-Pro'`.

If you used a version of this decoder from before October 2026, upgrade it: older versions don't match syslog-framed CEF (`<timestamp> <host> CEF:0|…`), which is how UniFi sends it.

## Testing

`samples/events.log` holds anonymized live events plus a few marked synthetic, each annotated with the decoder, rule and fields it should produce. `samples/hostile.log` holds generated lines with names that look like log fields. `test.py` runs both through `wazuh-logtest` in a Docker lab defined in [`lab/`](lab/README.md), which also loads the rules from [wazuh-unifi-rules](https://github.com/evangress/wazuh-unifi-rules):

```sh
docker compose -f lab/docker-compose.yml up -d
./test.py
./test_names.py     # several minutes: plants every key in every name of every kind of event
docker compose -f lab/docker-compose.yml down -v
```

The lab can also receive live syslog from a UniFi controller; see [`lab/README.md`](lab/README.md). After a UniFi upgrade, `./test.py --scan-archives` lists any new CEF keys or event types in that live traffic that the decoder and rules don't handle yet.

## Contributing

UniFi's real output differs from its documentation, so new event types and keys keep turning up. If your controller sends a key that isn't decoded, open an issue with an **anonymized** copy of the log line (replace hostnames, client and device names, MAC addresses, IPs and ISP names), or add it to `samples/events.log` and send a pull request.

## How it works

The decoder uses Wazuh's [sibling decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/sibling-decoders.html) pattern: a parent `ubiquiti` decoder matches UniFi CEF lines, and one child decoder per key extracts its value. Because CEF values have no delimiters and can contain spaces, each key uses the same PCRE2 pattern, which captures up to the next `key=` token or the end of the line. In front of these stand a few `ubiquiti-ambiguous-*` decoders that take over lines whose keys do not fit the event; the comment at the top of `ubiquiti_decoders.xml` explains how.

## Credits

Forked from [EvilForge/wazuh-unifi-decoder](https://github.com/EvilForge/wazuh-unifi-decoder) and since extended with syslog-framed CEF support, undocumented UniFi Network 10.x keys, standard Wazuh field mapping, and a test suite.

## License

[MIT](LICENSE)
