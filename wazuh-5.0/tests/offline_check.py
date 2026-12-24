#!/usr/bin/env python3
"""Check the 5.0 content without a Wazuh server. Passing does not mean it works on Wazuh 5.0.

  python3 tests/offline_check.py [--schema fields.csv]

fields.csv is Wazuh's list of schema fields, from the wazuh-indexer-plugins repository at
wcs/stateless/events/main/docs/fields.csv. Without it the field names are not checked.
"""
import argparse
import csv
import os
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


CLIENT_NAMES = ("UNIFIclientAlias UNIFIclientHostname UNIFIsrcClientAlias UNIFIsrcClientHostname UNIFIdstClientAlias "
                "UNIFIdstClientHostname UNIFIwifiName UNIFIdstDomain suser UNIFIsettingsChanges UNIFIsettingsEntry").split()


def plant(simulator, lines):
    """Put every key the samples use into every client-chosen name of every kind of event.

    Yield (line, field) for each planted value that comes out as a field. Also yield if the
    event loses its finding or gets no ambiguous-event finding.
    """
    kinds = {line.split("|")[5]: line for line in lines if "|Ubiquiti|" in line}
    keys = sorted({key for line in kinds.values() for key in re.findall(r"\s([A-Za-z0-9]+)=", line)})
    for line in kinds.values():
        usual = set(simulator.detect(simulator.decode(line)))
        for name in CLIENT_NAMES:
            if f" {name}=" not in line:
                continue
            for key in keys:
                if key.lower().endswith("clienthostname"):
                    continue  # May be missing; a client that plants it only sets its own name.
                for planted in (f"{name}=x {key}=PLANTED ", f"{name}=x {key}=PLANTED UNIFIadmin=PLANTED src=192.0.2.99 "):
                    hostile = line.replace(f"{name}=", planted, 1)
                    event = simulator.decode(hostile)
                    del event["event"]["original"]
                    for path, value in leaves(event):
                        if "PLANTED" in str(value) or "192.0.2.99" in str(value):
                            yield hostile, f"{path} is {value!r}"
                    found = set(simulator.detect(event))
                    if "ambiguous-event" not in found or len(found) < len(usual) + 1:
                        yield hostile, f"rules are {sorted(found)}"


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
        event = simulator.decode(line)
        matched = simulator.detect(event) if event else []
        hit |= set(matched)
        for problem in logtest.compare(entry, event, matched):
            problems.append(f"sample {label}: {problem}")
        if len(set(matched) - {"ambiguous-event"}) > 1:
            problems.append(f"sample {label}: {len(matched)} findings")
    for line, text in plant(simulator, [line for _, line, entry in pairs if "line" not in entry]):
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
