#!/usr/bin/env python3
"""Check the 5.0 content without a Wazuh server. Passing does not mean it works on Wazuh 5.0.

  python3 tests/offline_check.py [--schema fields.csv]

fields.csv is Wazuh's list of schema fields, from the wazuh-indexer-plugins repository at
wcs/stateless/events/main/docs/fields.csv. Without it the field names are not checked.
"""
import argparse
import csv
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
sys.dont_write_bytecode = True

import logtest  # noqa: E402
from simulator import Simulator, parse_helper, rx  # noqa: E402
from unifi5 import read_content  # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
LEVELS = {"informational", "low", "medium", "high", "critical"}


def operations(decoder):
    """Yield (field, operation, is_check) for every line of a decoder."""
    for item in decoder.get("check") or []:
        yield *next(iter(item.items())), True
    for block in decoder.get("normalize") or []:
        for item in block.get("check") or []:
            yield *next(iter(item.items())), True
        for item in block["map"]:
            yield *next(iter(item.items())), False


# Values that somebody can choose: names, settings, descriptions, the message.
FREE = re.compile("UNIFI(host|site|admin|application|wanIsp|ipsSignature|deviceList|firewallPolicy|dstDomain|settings.*|"
                  ".*(Name|Alias|[Hh]ostname|Zone|SignalStrength))|suser|app|msg|device(In|Out)boundInterface")
MARKS = ("PLANTED", "192.0.2.99", "02:00:5e:00:00:99")
# Key sequences that make one genuine line look like another genuine one. Nothing can tell these
# apart; the README lists them. open_plants() must find exactly these.
OPEN = {"UNIFIclientHostname", "UNIFIsrcClientHostname", "UNIFIdstClientHostname",
        "UNIFIconnectedToDevicePort", "UNIFIlastConnectedToDevicePort"}


def keys_of(text):
    return re.findall(r"(?:^|\s)([A-Za-z][A-Za-z0-9]*)=", text)


def expand(pattern):
    """All texts that a pattern of words, (?:a|b) and (?:a)? can match."""
    def alternatives(position):
        done, current = [], [""]
        while position < len(pattern) and pattern[position] != ")":
            if pattern.startswith("(?:", position):
                inner, position = alternatives(position + 3)
                position += 1
                if pattern[position:position + 1] == "?":
                    inner, position = inner + [""], position + 1
                current = [text + more for text in current for more in inner]
            elif pattern[position] == "|":
                done, current, position = done + current, [""], position + 1
            else:
                current, position = [text + pattern[position] for text in current], position + 1
        return done + current, position
    return alternatives(0)[0]


def open_plants(cef):
    """Sequences that can be planted in one genuine line so that it looks like another genuine line."""
    head, kinds = "", {}
    for block in cef["normalize"]:
        for item in block["map"]:
            if "_own_keys" in item:  # The keys that every line begins with.
                head = parse_helper(item["_own_keys"])[1][-1][1].strip("^$").replace("(.*)", "")
        checks = {key: value for item in block.get("check") or [] for key, value in item.items()}
        if "_own_keys" in checks:
            pattern = head + parse_helper(checks["_own_keys"])[1][0][1].strip("^$").replace("[pP]", "p")
            # Two lists for the same kind of event count as one.
            kinds.setdefault(checks["_unifi.unifi_event_name"], []).extend(text.split() for text in expand(pattern))
    found = set()
    for lines in kinds.values():
        for line in lines:
            for other in lines:
                more = len(other) - len(line)
                for i, key in enumerate(line, 1) if more > 0 else ():
                    if FREE.fullmatch(key) and other[:i] == line[:i] and other[i + more:] == line[i:]:
                        found.add(" ".join(other[i:i + more]))
    return found


def plant(simulator, lines):
    """Plant known keys in every free value of every kind of line, alone and in sequences.

    Yield (line, text) if a planted value becomes a field, or if a line of a listed kind loses its
    finding or its ambiguous-event finding. Always the same lines: the seed is fixed.
    """
    chance = random.Random(5)
    layouts = {(line.split("|")[5], *keys_of(line.split("|", 7)[7])): line for line in lines if "|Ubiquiti|" in line}
    known = sorted({key for layout in layouts for key in layout[1:]})
    count = 0
    for (kind, *layout), line in layouts.items():
        head, tail = line.rsplit("|", 1)
        usual = set(simulator.detect(simulator.decode(line))) - {"ambiguous-event"}
        # What other lines of this kind have and this one lacks, in their order.
        lacking = [[key for key in other[1:] if key not in layout] for other in layouts if other[0] == kind]
        for key in filter(FREE.fullmatch, layout):
            attempts = [[one] for one in known] + [keys for keys in lacking if keys]
            for _ in range(25):  # A piece of any genuine line, or a random handful.
                genuine = chance.choice(list(layouts))[1:]
                start = chance.randrange(len(genuine))
                attempts.append(list(genuine[start:start + chance.randint(2, 12)]))
                attempts.append(chance.choices(known, k=chance.randint(2, 6)))
            for planted in attempts:
                text = " ".join(f"{one}={MARKS[1] if re.search('Ip$|^src$|^dst$', one) else MARKS[2] if 'Mac' in one else MARKS[0]}"
                                for one in planted)
                start = re.search(rf"(?:^|\s){key}=", tail).end()
                hostile = f"{head}|{tail[:start]}x {text}{' ' if key == 'msg' else ' y '}{tail[start:]}"
                count += 1
                event = simulator.decode(hostile)
                del event["event"]["original"]
                found = set(simulator.detect(event))
                tags = event.get("tags") or []
                if "unifi-ambiguous" not in tags and "unifi-unlisted" not in tags and set(planted) <= OPEN:
                    continue
                for path, value in leaves(event):
                    if any(mark in str(value) for mark in MARKS):
                        yield hostile, f"{path} is {value!r}"
                if "unifi-unlisted" not in tags and (
                        "ambiguous-event" not in found or len(found) < len(usual) + 1):
                    yield hostile, f"rules are {sorted(found)}"
    print(f"{count} generated hostile lines")


def leaves(event, path=""):
    for key, value in event.items():
        if isinstance(value, dict):
            yield from leaves(value, f"{path}{key}.")
        else:
            yield path + key, value


def check(schema_path=None):
    problems = []
    integration, decoders, rules = read_content()
    title = integration["metadata"]["title"]

    # Schema fields.
    types = {}
    if schema_path:
        with open(schema_path, encoding="utf-8", newline="") as file:
            types = {row["Field"]: row["Type"] for row in csv.DictReader(file)}
    used = {}
    for decoder in decoders:
        # The API of 5.0.0 refuses a decoder over 50,000 bytes. It adds a little of its own.
        size = len(json.dumps(decoder, separators=(",", ":")).encode())
        if size > 49000:
            problems.append(f"{decoder['name']} has {size} bytes, the limit is 49,000")
        definitions = decoder.get("definitions") or {}
        for field, operation, _ in operations(decoder):
            used.setdefault(field, decoder["name"])
            helper = parse_helper(operation) if isinstance(operation, str) else None
            references = [value for kind, value in helper[1] if kind == "reference"] if helper else \
                [operation[1:]] if isinstance(operation, str) and operation.startswith("$") else []
            for reference in references:
                if reference not in definitions:
                    used.setdefault(reference, decoder["name"])
            if helper and helper[0].startswith("regex_"):
                rx(helper[1][-1][1])  # Raises if the expression is not valid.
    titles = set()
    for name, rule in rules.items():
        for key in rule["detection"]["selection"]:
            field = key.partition("|")[0]
            used.setdefault(field, f"rule {name}")
            if field.startswith("log.syslog.structured_data."):
                problems.append(f"rule {name}: detection uses {field}, which is not a schema field")
        for field in re.findall(r"\{\{\s*([\w.]+)\s*\}\}", rule["metadata"]["title"]):
            used.setdefault(field, f"title of rule {name}")
        if rule["logsource"]["product"] != title:
            problems.append(f"rule {name}: logsource.product is not {title}")
        if rule["level"] not in LEVELS:
            problems.append(f"rule {name}: unknown level {rule['level']}")
        if rule["detection"]["selection"].get("wazuh.integration.name") != title:
            problems.append(f"rule {name}: does not ask for this integration's events")
        if rule["metadata"]["title"] in titles:
            problems.append(f"rule {name}: title used twice")
        if len(rule["metadata"]["title"]) > 256:  # Placeholders count as written.
            problems.append(f"rule {name}: the title is longer than the 256 characters the server takes")
        titles.add(rule["metadata"]["title"])
    if types:
        for field, user in used.items():
            if not field.startswith(("_", "log.syslog.structured_data.")) and field not in types:
                problems.append(f"{field} ({user}) is not in the schema")

    # Vendor fields named in titles must be written by a decoder.
    written = {field for decoder in decoders for field, _, is_check in operations(decoder) if not is_check}
    for field, user in used.items():
        if field.startswith("log.syslog.structured_data.") and "_unifi." + field.split(".", 3)[3] not in written:
            problems.append(f"{user}: no decoder writes {field}")

    # Classes and rules in step.
    cef = next(d for d in decoders if d["name"] == "decoder/unifi-cef/0")
    classes = {op for field, op, is_check in operations(cef) if field == "_class" and not is_check}
    classes = {c for c in classes if not c.startswith("$")} | set(cef["definitions"]["named_actions"])
    asked = []
    for rule in rules.values():
        action = rule["detection"]["selection"].get("event.action") or []
        asked += action if isinstance(action, list) else [action]
    if len(asked) != len(set(asked)):
        problems.append("two rules ask for the same event.action")
    for action in sorted(classes - set(asked)):
        problems.append(f"no rule asks for the class {action}")
    for action in sorted(classes - set(cef["definitions"]["named_actions"])):
        problems.append(f"named_actions does not list the class {action}")

    # Every 4.14 field and rule must be explained in the mapping document.
    with open(os.path.join(HERE, "..", "MAPPING.md"), encoding="utf-8") as file:
        mapping = file.read()
    with open(os.path.join(REPO, "ubiquiti_decoders.xml"), encoding="utf-8") as file:
        xml = re.sub(r"<!--.*?-->", "", file.read(), flags=re.S)
    fields = {f.strip() for order in re.findall(r"<order>(.*?)</order>", xml, re.S) for f in order.split(",")}
    for field in sorted(fields):
        if f"`{field}`" not in mapping:
            problems.append(f"MAPPING.md does not mention the field {field}")
    for name in rules:
        if f"`{name}`" not in mapping:
            problems.append(f"MAPPING.md does not mention the rule {name}")

    # Samples.
    simulator = Simulator(integration, decoders, rules, types)
    pairs = logtest.all_samples()
    hit = set()
    for label, line, entry in pairs:
        event = simulator.decode(line, entry.get("location") or logtest.LOCATION)
        matched = simulator.detect(event) if event else []
        hit |= set(matched)
        for problem in logtest.compare(entry, event, matched):
            problems.append(f"sample {label}: {problem}")
        if len(set(matched) - {"ambiguous-event"}) > 1:
            problems.append(f"sample {label}: {len(matched)} findings")
    if open_plants(cef) != OPEN:
        problems.append(f"sequences that nothing can tell apart are {sorted(open_plants(cef))}")
    for line, text in plant(simulator, [line for _, line, entry in pairs if "line" not in entry and entry["decoder"]]):
        problems.append(f"planted key: {text} in {line}")
    return problems, len(decoders), len(rules), len(fields), len(pairs), sorted(set(rules) - hit)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--schema", metavar="fields.csv", help="Wazuh's list of schema fields")
    args = parser.parse_args()
    problems, decoders, rules, fields, samples, unhit = check(args.schema)
    for problem in problems:
        print("FAIL", problem)
    print(f"{decoders} decoders, {rules} rules, {fields} fields of 4.14, {samples} samples: {len(problems)} problems")
    print("schema fields: " + ("checked" if args.schema else "NOT checked, pass --schema"))
    print("rules without a sample: " + (", ".join(unhit) or "none"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
