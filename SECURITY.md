# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue or pull request:

**[Report a vulnerability](https://github.com/evangress/wazuh-unifi-decoder/security/advisories/new)** (GitHub, **Security** tab → **Report a vulnerability**)

Please include:

- the release or commit you use, and your Wazuh and UniFi Network versions
- a log line that shows the problem, and the `wazuh-logtest` output for it
- what an attacker gains, for example a missed alert or a wrong address in one

**Anonymize every log line first.** Replace hostnames, client and device names, MAC addresses, IPs and ISP names, and remove passwords and device auth keys.

This is a small project maintained in spare time. Reports are handled as time allows, and there is no bug bounty. Please give a fix a reasonable chance to be released before you publish details. You will be credited in the advisory if you want to be.

If you are not sure whether the problem is in the decoder or the rules, report it in either repository. This repository is a fork; please report problems in this version here, not to the original project.

## Supported versions

| Version | Security fixes |
|---|---|
| [Latest release](https://github.com/evangress/wazuh-unifi-decoder/releases/latest) (Wazuh 4.14) | Yes |
| 5.0 beta, branch `wazuh-5.0` | Yes, in the next beta; for testing only |
| Older releases | No, please upgrade |

## What counts as a vulnerability

- A log line that stops Wazuh's analysis engine, or slows it down badly, because of this decoder
- A name chosen by a client or device that hides an event, or that fills a field such as `srcip`, `user` or `action` with a false value while the line carries neither `unifi_ambiguous` nor `unifi_unlisted`
- An event that is not decoded because of text an attacker controls
- Real personal or network data left in the samples
- A problem in the test scripts, the lab or the docs site that puts the person using them at risk

These are known limits, not vulnerabilities:

- Plain syslog has no sender check, so anyone who can reach the listener can forge a complete event. The README explains [what an address in an alert is worth](README.md#what-an-address-in-an-alert-is-worth) and how to limit who can send.
- If UniFi leaves a client's address out of a connection event, the decoder cannot tell a name that supplies one from the real thing.
- The lab accepts syslog from any address and archives everything. It is for testing only; do not use it in production.

A key or event type that is simply not decoded yet is an ordinary bug: please open an [issue](https://github.com/evangress/wazuh-unifi-decoder/issues).

## Problems in other projects

- **Wazuh itself:** see [Wazuh's security policy](https://github.com/wazuh/wazuh/security/policy).
- **UniFi devices or software:** report to Ubiquiti through [HackerOne](https://hackerone.com/ui) or security@ui.com.
