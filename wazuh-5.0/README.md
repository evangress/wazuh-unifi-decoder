# UniFi decoders and rules for Wazuh 5.0 (untested draft)

> **This has never run on a Wazuh 5.0 server.** It was written from the documentation and source code of
> Wazuh 5.0.0 and checked only with the offline tests below. Use it in a lab, not in production.
>
> On Wazuh 4.14, use [`ubiquiti_decoders.xml`](../README.md) and the separate rules repository. Nothing in
> this folder works there, and nothing here changes them.

| File | What it is |
| --- | --- |
| `integration/integration.yml` | The integration `unifi`, which holds everything else |
| `integration/decoders/` | Five decoders: an entry point, and one each for CEF events, DNS filtering, DHCP and Wi-Fi password failures |
| `integration/rules/` | 40 rules |
| `load.py` | Loads all of it through the API. Needs only Python 3 (written with 3.14) |
| `logtest.py` | Sends `samples/events.log` through the server's `/logtest` and compares the results |
| `MAPPING.md` | Every 4.14 field and rule and what became of it |
| `tests/` | Expected results, generated hostile lines and offline tests |

## Install in a lab

You need the indexer's address, its admin password, and the CA certificate that signed its certificate.

```bash
cd wazuh-5.0
read -rs WAZUH_INDEXER_PASSWORD && export WAZUH_INDEXER_PASSWORD

python3 load.py --url https://indexer.example.com:9200 --ca root-ca.pem --dry-run
python3 load.py --url https://indexer.example.com:9200 --ca root-ca.pem
python3 logtest.py --url https://indexer.example.com:9200 --ca root-ca.pem
```

`load.py` writes to the **draft** space and promotes it to **test**. Live events do not go through these two
spaces. When the results are good, this promotes test to **custom**, where live events are processed:

```bash
python3 load.py --url https://indexer.example.com:9200 --ca root-ca.pem --promote-custom
```

Good to know:

- You can run `load.py` again at any time. It updates what changed and does not create duplicates. It never
  deletes anything.
- Promotion always covers a whole space. If the space holds changes that are not part of this integration,
  the script stops and lists them. `--include-other-changes` promotes them too.
- A space has one root decoder. If yours has none, `decoder/unifi/0` becomes the root. If it already has one,
  the script stops. Then use `--parent-decoder decoder/your-root/0` to put the UniFi decoders below it.
- Changes you made to these decoders and rules in the dashboard are overwritten by the next run.
- The certificate is always verified, unless you pass `--insecure`.

To remove the integration, delete its rules, decoders and the integration itself in the draft space in the
dashboard, then promote.

## Get the logs in

The Wazuh 5.0 manager does not listen for syslog. The path is:

```
UniFi  --syslog-->  rsyslog  --file-->  Wazuh agent  -->  Wazuh manager
```

The agent must run on the machine with rsyslog. It is not installed together with the manager.

**1. rsyslog.** Create the folder. On Debian and Ubuntu rsyslog runs as the user `syslog`:

```bash
sudo install -d -o syslog -g adm -m 0750 /var/log/unifi
```

Then create `/etc/rsyslog.d/30-unifi.conf`:

```
module(load="imudp")

# Write each line as it was sent. The default format would treat "CEF" as a program name.
template(name="unifi_line" type="string" string="%rawmsg-after-pri%\n")

ruleset(name="unifi") {
    action(type="omfile" file="/var/log/unifi/unifi.log" template="unifi_line")
}

input(type="imudp" port="514" ruleset="unifi")
```

Leave out the `module` line if your rsyslog already loads `imudp`. Check with `rsyslogd -N1` and restart rsyslog.
Allow UDP port 514 in the firewall only from your UniFi devices, and set up logrotate for the file.

**2. Agent.** Add this to the agent's `ossec.conf` and restart the agent:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/unifi/unifi.log</location>
</localfile>
```

**3. UniFi.** Point the syslog (SIEM) setting at the rsyslog machine, as described in the
[main README](../README.md).

Going through journald instead of a file should work too, but then the host name in each line is that of the
rsyslog machine. The decoders accept `CEF:0|`, `CEF: 0|`, `CEF[123]: 0|` and lines without a syslog header.

## Differences from 4.14

- **Fields have other names.** `unifi_wan_id` is now `log.syslog.structured_data.unifi_wan_id`, and many values
  are also in standard fields such as `source.ip`. [MAPPING.md](MAPPING.md) has the full list.
- **Most rules look at `event.action`.** The CEF decoder sets it once per event, so an event gives at most one
  finding.
  The exception is `ambiguous-event`, see "Names that look like log fields".
- **A specific rule wins over the event's severity.** The severity rules only see events without a rule of
  their own.
- **No counting rules.** 100113 (many blocked DNS lookups) and 100336 (many Wi-Fi password failures) cannot be
  written as 5.0 rules. MAPPING.md describes Alerting monitors that could replace them.
- **Fewer levels.** 10, 12 and 13 are all `high`.
- **Every decoded line is stored.** So the internal messages of gateways, access points and switches, which 4.14
  decodes and keeps silent, are not decoded here.

## Names that look like log fields

UniFi writes names without quotes. A client that calls itself `x src=192.0.2.1 UNIFIadmin=root` therefore adds two
fields to the line. Anyone who can join the network, or only be seen by it, can choose such a name.

The CEF decoder does not believe them:

- **Names chosen by clients** (client alias and host name, foreign Wi-Fi network, VPN account, remote host name,
  and changed settings, which may quote them). The keys from the first such name to the end of the line must be
  exactly the keys of that kind of event, in their order. Otherwise nothing from that name on becomes a field.
  The order comes from `samples/events.log`; the lists are in `integration/decoders/unifi-cef.yml`.
- **Names set by administrators** (devices, networks, policies, administrators) in the part before. Here only the next
  key and repeated keys are checked.

An event that fails is still stored and still gets the finding of its kind, because the kind comes from the CEF
header. It also gets the tag `unifi-ambiguous` and the finding `ambiguous-event` (medium). The full line is in
`event.original`.

This has a price: **an event of a kind, or from a UniFi version, whose keys are not in the lists is reported as
ambiguous too** if it contains a client name, and its client fields stay empty. If you see `ambiguous-event` for ordinary
events, please open an issue with an anonymised line.

What stays open:

- **A key that the real event should have but lacks.** If UniFi writes "WiFi Client Connected" without
  `UNIFIclientIp`, a host name `x UNIFIclientIp=192.0.2.1` puts the planted address exactly where the real one
  would be. Nothing in the line tells them apart, so `source.ip` is then the planted address. This works only with
  the one missing key. `tests/hostile.yml` holds this case as "KNOWN GAP".
- **The name itself** is always what the client says it is. A host name can also be planted through the alias when the
  event has none.
- **An administrator** can plant fields through device, network, policy or account names if the event lacks the
  key that the check looks for.

## Tests without a server

```bash
python3 tests/test_tools.py
python3 tests/offline_check.py --schema /path/to/fields.csv
```

`test_tools.py` runs both scripts against a small fake API on 127.0.0.1. `offline_check.py` checks field names,
rules, the mapping document and all samples with a simulator of the few engine functions used here. It also plants
every known key in every client-chosen name of the samples and fails if a planted value becomes a field.
`fields.csv` is part of Wazuh's `wazuh-indexer-plugins` repository, in `wcs/stateless/events/main/docs/`.

Both follow the documentation. They find mistakes in these files, but they cannot show that Wazuh 5.0 behaves
as documented.
