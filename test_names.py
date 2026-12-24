#!/usr/bin/env python3
"""Plant every known key in every name of every kind of event and let wazuh-logtest judge the result.

Usage: ./test_names.py [--container NAME] [--jobs N] [--every N] [-v]

The lines are generated from samples/events.log, always the same ones. A line fails if
  - a planted value becomes one of the fields that rules and active response use (GUARDED), or shows up in
    the description of the alert; the cases in OPEN are the exceptions,
  - it is no longer decoded, or does not give its usual rule (see usual_rules).
Other fields can still be planted if the event does not have them; they are only counted.
Needs the lab, like test.py. Restart Wazuh first (./test.py does) if the decoders or rules changed.
"""
import argparse
import collections
import concurrent.futures
import random
import re
import sys
from pathlib import Path

import test

# Values that somebody can choose: names, settings, the message.
FREE = re.compile(r"UNIFI(host|site|admin|application|wanIsp|ipsSignature|deviceList|firewallPolicy|dstDomain|settings(Changes|Entry)"
                  r"|.*(Name|Alias|[Hh]ostname|Zone|SignalStrength))|suser|app|msg|device(In|Out)boundInterface")
MARKS = {"word": "PLANTED", "ip": "192.0.2.99", "mac": "02:00:5e:00:00:99"}
TAKEN = re.compile("(?<!=)(?:" + "|".join(map(re.escape, MARKS.values())) + ")")
GUARDED = {
    "srcip", "dstip", "srcport", "dstport", "protocol", "user", "dstuser", "action", "system_name", "src", "dst", "spt", "dpt",
    "proto", "act", "unifi_admin", "unifi_risk", "unifi_category", "unifi_sub-category", "unifi_client_ip",
    "unifi_client_mac", "unifi_src_client_alias", "unifi_src_client_ip", "unifi_src_client_mac", "unifi_dst_client_mac",
    "unifi_settings_section", "unifi_application",
}
# Known gaps: (event name, planted keys whose order is checked). The sample line lacks these keys, and
# UniFi writes them in just this place when it has them, so nothing in the line tells the two apart.
OPEN = {
    ("Wired Client Disconnected", ("UNIFIclientHostname",)),
    ("Device Reconnected", ("UNIFIconnectedToDevicePort",)),
    ("Device Offline", ("UNIFIconnectedToDeviceIp",)),
    ("Device Offline", ("UNIFIconnectedToDevicePort", "UNIFIconnectedToDeviceIp")),
    ("Config Modified", ("src",)),
    ("Teleport Client Connected", ("src",)),
    ("Threat Detected and Blocked", ("proto", "spt", "dpt", "act", "UNIFIrisk")),
    ("Admin Accessed UniFi Network", ()),  # UNIFIaccessMethod in msg shows up in the description only
}


def checked_keys():
    """Group k of UNIFI_CHECK: the keys whose order the decoder checks."""
    group = re.search(r"\(\?'k'(.*?)=\)\(\?'v'", test.DECODER_FILE.read_text())[1]
    return re.compile(group)


def value_for(key):
    kind = "ip" if re.search(r"(Ip|IP)$|^src$|^dst$", key) else "mac" if re.search(r"Mac$|MAC$|bssid$", key) else "word"
    return MARKS[kind]


def hostile_lines(lines, known):
    """Yield (genuine line, name key, planted keys, hostile line)."""
    chance = random.Random(414)
    layouts = {}
    for line in lines:
        if cef := test.parse_cef(line):
            layouts.setdefault((cef[3], *cef[5]), line)
    for (kind, *layout), line in layouts.items():
        cut = re.search(r"Ubiquiti\|(?:[^|]*\|){4}\d+\|", line).end()
        head, tail = line[:cut], line[cut:]
        lacking = [[k for k in other[1:] if k not in layout] for other in layouts if other[0] == kind]
        for name in filter(FREE.fullmatch, layout):
            attempts = [[k] for k in known] + [keys for keys in lacking if keys]
            attempts.append(layout[layout.index(name) + 1:])  # a second, complete end of the line
            for _ in range(20):  # a piece of any genuine line, or a random handful
                genuine = chance.choice(list(layouts))[1:]
                start = chance.randrange(len(genuine))
                attempts.append(list(genuine[start:start + chance.randint(2, 12)]))
                attempts.append(chance.choices(known, k=chance.randint(2, 6)))
            for planted in attempts:
                gap = chance.choice([" ", " ", " ", "  ", "\t", " |"])
                text = "".join(f"{gap}{k}={value_for(k)}" for k in planted)
                start = re.search(rf"(?:^|\s){name}=", tail).end()
                yield line, name, planted, f"{head}{tail[:start]}x{text}{' ' if name == 'msg' else ' y '}{tail[start:]}"


def usual_rules(genuine):
    """Rules that a hostile version of a line may give. Never quieter, except where the section or alias only words it."""
    rule = genuine["rule"]
    return {
        "100010": {"100010", "100115"},           # quiet event: 100115 makes it visible
        "100109": {"100109", "100105"},           # same level, other description
        "100204": {"100204", "100208"},           # same level
        "100303": {"100303", "100392"},           # same level
        "100201": {"100201", "100208"}, "100202": {"100202", "100208"}, "100203": {"100203", "100208"},
    }.get(rule, {rule})


def judge(genuine, planted, res):
    fields = res["fields"]
    if res["decoder"] != "ubiquiti":
        yield "not decoded"
        return
    if res["rule"] not in usual_rules(genuine):
        yield f"rule {res['rule']} instead of {genuine['rule']}"
    if genuine["rule"] == "100010" and "unifi_ambiguous" in fields and res["rule"] != "100115":
        yield "marked, but still quiet"
    # "x |KEY=PLANTED" may stay part of a name as typed; only a mark without its "KEY=" was taken as a value.
    for field, value in fields.items():
        if field in GUARDED and TAKEN.search(value):
            yield f"field {field}"
    if TAKEN.search(res["description"]):
        yield "description"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--container", default="wazuh-lab")
    ap.add_argument("--jobs", type=int, default=4, help="parallel wazuh-logtest sessions (default 4)")
    ap.add_argument("--every", type=int, default=1, help="test only every Nth line, for a quick look")
    ap.add_argument("--verbose", "-v", action="store_true", help="show an example line per kind of problem")
    args = ap.parse_args()

    # Lines with their own rule only: the frequency rules need a history.
    lines = [s["log"] for s in test.load_samples(test.REPO / "samples" / "events.log") if test.parse_cef(s["log"])]
    genuine = dict(zip(lines, test.run_logtest(args.container, lines)))
    cases = list(hostile_lines(lines, sorted(test.decoded_keys())))[::args.every]
    checked = checked_keys()
    chunks = [cases[i:i + 500] for i in range(0, len(cases), 500)]
    problems, opened, marked, other, examples = collections.Counter(), collections.Counter(), 0, 0, {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for chunk, results in zip(chunks, pool.map(lambda c: test.run_logtest(args.container, [x[3] for x in c]), chunks)):
            if len(results) != len(chunk):
                sys.exit(f"logtest returned {len(results)} results for {len(chunk)} lines")
            for (line, name, planted, hostile), res in zip(chunk, results):
                marked += "unifi_ambiguous" in res["fields"]
                other += any(TAKEN.search(v) for f, v in res["fields"].items() if f not in GUARDED)
                kind = test.parse_cef(line)[3]
                gap = (kind, tuple(k for k in planted if checked.fullmatch(k))) in OPEN
                for problem in judge(genuine[line], planted, res):
                    where = (kind, name, " ".join(planted) if len(planted) < 4 else "several keys", problem)
                    if gap and problem.startswith(("field", "description")):
                        opened[where] += 1
                        continue
                    problems[where] += 1
                    examples.setdefault(where, hostile)
    print(f"{len(cases)} generated lines, {marked} marked as ambiguous, "
          f"{other} with a planted value in a field that no rule uses")
    for (kind, name, planted, problem), n in sorted(opened.items()):
        print(f"known gap: {kind}: {planted} in {name}: {problem}")
    for where, n in problems.most_common(200):
        print(f"FAIL {n}x {where[0]}: {where[2]} in {where[1]}: {where[3]}")
        if args.verbose:
            print(f"     {examples[where]}")
    print(f"{sum(problems.values())} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
