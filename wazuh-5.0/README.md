# UniFi decoders and rules for Wazuh 5.0 (lab-tested draft)

> **Tested only in a lab**, with the stock Wazuh 5.0.0 containers, the anonymised samples of this repository and
> generated lines. It has not seen a live UniFi network on 5.0. Do not use it in production yet.
>
> On Wazuh 4.14, use [`ubiquiti_decoders.xml`](../README.md) and the separate rules repository. Nothing in
> this folder works there, and nothing here changes them.

| File | What it is |
| --- | --- |
| `integration/integration.yml` | The integration `unifi`, which holds everything else |
| `integration/decoders/` | Six decoders: an entry point, and one each for CEF events, DNS filtering, DHCP, IP reputation blocks and Wi-Fi password failures |
| `integration/rules/` | 41 rules |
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
python3 load.py --url https://indexer.example.com:9200 --ca root-ca.pem --promote-custom --create-detector
```

**`--create-detector` is needed for findings.** Wazuh 5.0.0 creates detectors for its own rules only. Without one,
UniFi events are stored but no rule ever runs on them. The option creates a detector called `unifi-custom` that runs
every minute (`--interval` changes this), or gives an existing one the current rules. Events stored before the detector
exists are not checked afterwards.

New content reaches the manager with a delay. In our lab it took one to two minutes. Lines that arrive earlier and
have no decoder are not stored at all.

Good to know:

- You can run `load.py` again at any time. It updates what changed and does not create duplicates. It never
  deletes anything.
- Promotion always covers a whole space. If the space holds changes that are not part of this integration,
  the script stops and lists them. `--include-other-changes` promotes them too.
- A space has one root decoder. If yours has none, `decoder/unifi/0` becomes the root. If it already has one,
  the script stops. Then use `--parent-decoder decoder/your-root/0` to put the UniFi decoders below it.
- Rules are recognised by their title. If a title changes in these files, the script creates a new rule and names the
  old one in a note; delete the old one yourself.
- After a change to a rule's level, findings can show the old level until the indexer restarts (seen in 5.0.0). The
  match itself uses the new rule at once.
- Wazuh allows 50 rules in a detector of your own, and 10 such detectors. This integration uses 41 rules and one
  detector.
- Changes you made to these decoders and rules in the dashboard are overwritten by the next run.
- The certificate is always verified, unless you pass `--insecure`.

To remove the integration, delete the detector `unifi-custom`, then its rules, decoders and the integration itself in the draft space in the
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
rsyslog writes a tab inside a message as `#011`. None of the decoders depends on a tab.
Allow UDP port 514 in the firewall only from the addresses of your UniFi devices (see "What stays open"), and set up
logrotate for the file.

**2. Agent.** Add this to the agent's `ossec.conf` and restart the agent:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/unifi/unifi.log</location>
</localfile>
```

**3. UniFi.** Point the syslog (SIEM) setting at the rsyslog machine, as described in the
[main README](../README.md).

### Where the lines may come from

The decoders accept lines only from `/var/log/unifi/unifi.log`. The Custom space sees the logs of all your agents, and
text in them is often chosen by strangers: a failed SSH login with the user name `CEF:0|Ubiquiti|...` must not count as
a UniFi event. The agent sends the file name beside the line (`wazuh.protocol.location`), so nothing inside a line can
change it.

**If you collect the log another way, change the setting, or no UniFi event is stored and nothing tells you so.** It is
`log_files` in `integration/decoders/unifi.yml`, a list. Write each source as it appears in `wazuh.protocol.location`,
which for a file is its full path. Then run `load.py` again. For journald, look the value up first; we have not tried it. It would
also let every program that writes to the journal pass this check.

The line itself must look right too. In front of the message only a syslog header may stand: a priority, a time
(`Oct 10 16:00:00` or a full ISO time) and the host name, or nothing. The gateway's DNS lines repeat the host name. A
host name may have letters, digits, `_`, `.` and `-`, and must not be a log level such as `WARN`.
The decoders accept `CEF:0|`, `CEF: 0|` and `CEF[123]: 0|`.

### What stays open

**Whoever can send syslog to the rsyslog machine can forge whole UniFi events.** Plain syslog over UDP has no check of the
sender, and a sender address can be faked. Limit the port to the addresses of your UniFi devices in the firewall, and
keep it off networks that guests can reach. The same holds for anyone who can write to the log file or who controls the agent.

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

The CEF decoder does not believe such a line. It lists all known keys of the line, in order, and compares the list with
the one that this kind of event has. The lists come from `samples/events.log` and are in
`integration/decoders/unifi-cef.yml`. It is all or nothing:

| The key list | Fields | Tag | Finding |
| --- | --- | --- | --- |
| is right | all | | the usual one |
| is wrong for this kind of event | header, category, subcategory | `unifi-ambiguous` | the usual one, and `ambiguous-event` (medium) |
| belongs to a kind of event that has no list | header, category, subcategory | `unifi-unlisted` | by severity, as before |

The usual finding stays because the kind of event and its severity come from the CEF header, which holds no names. The
names in its title are then empty; the full line is in `event.original`.

This has a price:

- **A doubtful line loses its good fields too**, for example the address of an attacker. Saving "the part before the
  name" was tried and could be fooled, because the names decide where the parts end.
- **A UniFi version that writes a new key, or another order, makes ordinary events ambiguous.** They do not vanish: the
  event is stored with its header fields, category and full line, tagged `unifi-ambiguous`, and gives its usual finding
  and `ambiguous-event`. But addresses and names are missing until the list is extended, and rules that need them do
  not fire. This holds for every key that starts with `UNIFI`; any other new key is ignored. It happened with UniFi Network 11.1, which
  added `UNIFIsrcRegion` to threats from the internet. That key is in the list now. Kinds of events that
  are not in the samples only give header fields. If you see either tag on ordinary events, please open an issue with
  an anonymised line, so that the list can be added.

What stays open, because the planted line is the same as a genuine one:

- **A client host name or a switch port that the real line lacks.** The lists allow lines without
  `UNIFIclientHostname` (also `src` and `dst`), `UNIFIconnectedToDevicePort` and `UNIFIlastConnectedToDevicePort`. A client
  can plant its own host name through the alias, and a device name can plant a port. No rule looks at these fields.
- **A key that the real line should have but lacks.** If UniFi writes "WiFi Client Connected" without
  `UNIFIclientIp`, the host name `x UNIFIclientIp=192.0.2.1` puts the planted address exactly where the real one would be,
  and `source.ip` is the planted address. It works only with exactly the missing key. `tests/hostile.yml` holds this case
  as "KNOWN GAP".
- **The name itself** is always only what somebody typed.

## Tests without a server

```bash
python3 tests/test_tools.py
python3 tests/offline_check.py --schema /path/to/fields.csv
```

`test_tools.py` runs both scripts against a small fake API on 127.0.0.1. `offline_check.py` checks field names,
rules, the mapping document and all samples with a simulator of the few engine functions used here. It also makes
about 41,000 hostile lines (always the same ones): every known key, and pieces of genuine lines, planted in every
name, setting and message of the samples. It fails if a planted value becomes a field, and if the key lists allow
more look-alikes than those named above. This takes about half a minute.
`fields.csv` is part of Wazuh's `wazuh-indexer-plugins` repository, in `wcs/stateless/events/main/docs/`.

In the lab, `/logtest`, the simulator and live events gave the same decoder, fields and findings for all samples. For
600 of the generated hostile lines, the simulator and `/logtest` agreed on every field.
