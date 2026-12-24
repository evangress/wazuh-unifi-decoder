#!/usr/bin/env python3
"""Send samples/events.log through Wazuh 5.0's /logtest and check it against tests/expected.yml.

Tested in a lab with Wazuh 5.0.0, not in production.

Load the integration first (load.py). The password comes from WAZUH_INDEXER_PASSWORD.
"""
import argparse
import json
import os
import re
import sys

from unifi5 import API, HERE, Client, Error, add_connection_arguments, read_content, read_yaml

SAMPLES = os.path.join(os.path.dirname(HERE), "samples", "events.log")
EXPECTED = os.path.join(HERE, "tests", "expected.yml")
HOSTILE = os.path.join(HERE, "tests", "hostile.yml")


def read_samples(path=SAMPLES):
    """Return [(line number, log line)]. The "# expect:" comments belong to 4.14 and are ignored."""
    with open(path, encoding="utf-8") as file:
        return [(number, line.rstrip("\n")) for number, line in enumerate(file, 1)
                if line.strip() and not line.startswith("#")]


# The file that the decoders accept, see integration/decoders/unifi.yml.
LOCATION = "/var/log/unifi/unifi.log"


def pair(samples, expectations):
    """Give every sample its expectation. Both sides must be complete, or this raises Error."""
    problems, pairs, used = [], [], [0] * len(expectations)
    for number, line in samples:
        found = [i for i, entry in enumerate(expectations) if entry["contains"] in line]
        if len(found) != 1:
            problems.append(f"sample line {number} matches {len(found)} expectations")
            continue
        used[found[0]] += 1
        pairs.append((number, line, expectations[found[0]]))
    for entry, count in zip(expectations, used):
        if count != (entry.get("count") or 1):
            problems.append(f"expectation \"{entry['contains']}\" matches {count} samples")
    if problems:
        raise Error("samples and tests/expected.yml do not fit together:\n  " + "\n  ".join(problems))
    return pairs


def all_samples():
    """Return [(label, log line, expectation)] of the samples and of the generated hostile lines."""
    return [(f"line {number}", line, entry) for number, line, entry in pair(read_samples(), read_yaml(EXPECTED))] + \
        [(f"hostile {number}", entry["line"], entry) for number, entry in enumerate(read_yaml(HOSTILE), 1)]


def lookup(event, path):
    for key in path.split("."):
        event = event.get(key) if isinstance(event, dict) else None
    return event


def compare(entry, event, rules):
    """Compare a decoded event and the names of the matched rules with one expectation."""
    problems = []
    decoder = (lookup(event, "wazuh.integration.decoders") or [None])[-1]
    wanted = f"decoder/{entry['decoder']}/0" if entry["decoder"] else None
    if wanted is None and str(decoder).startswith("decoder/unifi"):
        problems.append(f"decoded by {decoder}, but no UniFi decoder should take it")
    elif wanted is not None and decoder != wanted:
        problems.append(f"decoder is {decoder}, expected {wanted}")
    wanted_rules = sorted(entry["rules"]) if "rules" in entry else [entry["rule"]] if entry["rule"] else []
    if sorted(rules) != wanted_rules:
        problems.append(f"rules are {sorted(rules)}, expected {wanted_rules}")
    for path, value in (entry.get("fields") or {}).items():
        actual = lookup(event, path)
        if actual != value:
            problems.append(f"{path} is {actual!r}, expected {value!r}")
    for path in entry.get("absent") or []:
        if lookup(event, path) is not None:
            problems.append(f"{path} is {lookup(event, path)!r}, expected no value")
    return problems


def rule_name(match, by_id, rules):
    """File name of a matched rule: by document ID, or else by title with the {{ }} parts open."""
    rule = match["rule"]
    if rule.get("id") in by_id:
        return by_id[rule["id"]]
    fitting = []
    for name, local in rules.items():
        parts = re.split(r"\{\{.*?\}\}", local["metadata"]["title"])
        if re.fullmatch(".*".join(map(re.escape, parts)), rule.get("title") or "", re.S):
            fitting.append((len("".join(parts)), name))
    # Several can fit; the one with the most fixed text is the right one.
    return max(fitting)[1] if fitting else f"unknown rule {rule.get('id')} ({rule.get('title')})"


def run(client, space, verbose=False, say=print):
    integration, _, rules = read_content()
    stored = client.find_integration(space, integration["metadata"]["title"])
    if not stored:
        raise Error(f"the {space} space does not hold the integration; run load.py first")
    names = {rule["metadata"]["title"]: name for name, rule in rules.items()}
    by_id = {document["id"]: names.get(document["metadata"]["title"])
             for document in client.find("rules", space, "document.id", stored.get("rules") or [])}
    by_id = {key: name for key, name in by_id.items() if name}
    failed = 0
    samples = all_samples()
    for label, line, entry in samples:
        answer = client.call("POST", API + "/logtest", {
            "integration": stored["id"], "space": space, "queue": 1, "location": entry.get("location") or LOCATION,
            "event": line, "trace_level": "NONE"})["message"]
        if not isinstance(answer, dict):
            raise Error(f"/logtest answered: {answer}")
        normalization, detection = answer.get("normalization") or {}, answer.get("detection") or {}
        event = normalization.get("output") or {}
        if isinstance(event, str):
            event = json.loads(event)
        problems = compare(entry, event, [rule_name(m, by_id, rules) for m in detection.get("matches") or []])
        # A line no decoder takes may legitimately end without an event, so only judge the others.
        if entry["decoder"]:
            if normalization.get("status") == "error":
                problems.append(f"normalization failed: {json.dumps(normalization)[:500]}")
            validation = normalization.get("validation") or {}
            if validation.get("valid") is False:
                problems.append(f"the event does not fit the schema: {validation.get('errors')}")
            if detection.get("status") not in ("success", None):
                problems.append(f"detection status is {detection.get('status')}: {detection.get('reason')}")
        failed += bool(problems)
        if problems or verbose:
            say(f"{'FAIL' if problems else 'ok  '} {label}: {line[:90]}")
            for problem in problems:
                say(f"       {problem}")
    say(f"{len(samples) - failed} of {len(samples)} samples passed")
    return failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    add_connection_arguments(parser)
    parser.add_argument("--space", choices=("test", "custom"), default="test", help="space to test (default: test)")
    parser.add_argument("-v", "--verbose", action="store_true", help="list passing samples too")
    args = parser.parse_args(argv)
    try:
        return 1 if run(Client(args), args.space, args.verbose) else 0
    except Error as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
