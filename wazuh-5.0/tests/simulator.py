"""A small imitation of the parts of the Wazuh 5.0 engine that these decoders and rules use.

It follows the 5.0.0 documentation. It is no proof that the real engine agrees: it only
catches mistakes in the content itself. An operation it does not know raises an error.
Python's "re" stands in for RE2; rx() refuses the constructs that RE2 does not have.
"""
import datetime
import functools
import ipaddress
import json
import re

MISSING = object()


class Failed(Exception):
    """An operation that fails at run time: the engine skips it, or fails the check."""


def get(event, path):
    for key in path.split("."):
        if not isinstance(event, dict) or key not in event:
            return MISSING
        event = event[key]
    return event


def put(event, path, value):
    keys = path.split(".")
    for key in keys[:-1]:
        event = event.setdefault(key, {})
    event[keys[-1]] = json.loads(json.dumps(value))


@functools.lru_cache(None)
def rx(pattern):
    if re.search(r"\(\?(?:[=!]|<[=!])|\\[1-9]|[*+?}]\+", pattern):
        raise ValueError(f"not an RE2 pattern: {pattern}")
    return re.compile(pattern, re.ASCII)


@functools.lru_cache(None)
def parse_helper(text):
    """Split name(arg, ...) as the engine does. Return None for a plain value."""
    match = re.match(r"(\w+)\(", text)
    if not match:
        return None
    position, args = match.end(), []
    while True:
        while position < len(text) and text[position] == " ":
            position += 1
        if position >= len(text):
            raise ValueError(f"unterminated helper: {text}")
        if text[position] == ")" and not args:
            position += 1
            break
        if text[position] == "'":
            value, position = "", position + 1
            while text[position] != "'":
                if text[position] == "\\":
                    position += 1
                    if text[position] not in "\\'":
                        raise ValueError(f"invalid escape in {text}")
                value += text[position]
                position += 1
            position += 1
            args.append(("value", value))
        elif text[position] == "$":
            reference = re.match(r"\$([\w.@-]+)", text[position:])
            position += reference.end()
            args.append(("reference", reference[1]))
        else:
            try:
                value, end = json.JSONDecoder().raw_decode(text[position:])
                position += end
            except ValueError:
                raw = re.match(r"[^,) \\$']+", text[position:])
                value = raw[0]
                position += raw.end()
            args.append(("value", value))
        while text[position] == " ":
            position += 1
        position += 1
        if text[position - 1] == ")":
            break
        if text[position - 1] != ",":
            raise ValueError(f"cannot read the arguments of {text}")
    if position != len(text):
        raise ValueError(f"text after the helper: {text}")
    return match[1], args


def parse_date(text, form):
    pattern = {"ISO8601Z": "%Y-%m-%dT%H:%M:%SZ", "ISO8601": "%Y-%m-%dT%H:%M:%S%z"}[form]
    fraction = re.search(r"(?<=:\d\d)\.\d+", text)
    try:
        value = datetime.datetime.strptime(text.replace(fraction[0], "", 1) if fraction else text, pattern)
    except ValueError:
        raise Failed
    if value.tzinfo:
        value = value.astimezone(datetime.timezone.utc)
    milliseconds = (fraction[0][1:] + "000")[:3] if fraction else "000"
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + milliseconds + "Z"


class Simulator:
    def __init__(self, integration, decoders, rules, types=None):
        """types: {field: type} from the schema. Without it, only IP addresses are validated."""
        self.integration, self.decoders, self.rules, self.types = integration, decoders, rules, types or {}

    # --- decoding ---

    def resolve(self, event, definitions, arg):
        kind, value = arg
        if kind == "value":
            return value
        if value in definitions:
            return definitions[value]
        value = get(event, value)
        if value is MISSING:
            raise Failed
        return value

    def checks(self, event, definitions, conditions):
        try:
            return all(self.check(event, definitions, *next(iter(item.items()))) for item in conditions)
        except Failed:
            return False

    def check(self, event, definitions, field, condition):
        value = get(event, field)
        helper = parse_helper(condition) if isinstance(condition, str) else None
        if helper is None:
            if isinstance(condition, str) and condition.startswith("$"):
                condition = self.resolve(event, definitions, ("reference", condition[1:]))
            return value is not MISSING and value == condition
        name, args = helper
        if name == "exists":
            return value is not MISSING
        if name == "not_exists":
            return value is MISSING
        wanted = self.resolve(event, definitions, args[0])
        if name == "one_of":
            return value in wanted
        if not isinstance(value, str):
            return False
        if name in ("regex_match", "regex_not_match"):
            return bool(rx(wanted).search(value)) == (name == "regex_match")
        return {"contains": lambda: wanted in value, "starts_with": lambda: value.startswith(wanted)}[name]()

    def map(self, event, definitions, field, operation):
        helper = parse_helper(operation) if isinstance(operation, str) else None
        if helper is None:
            value = operation
            if isinstance(value, str) and value.startswith("$"):
                value = self.resolve(event, definitions, ("reference", value[1:]))
        else:
            name, args = helper
            if name == "array_append_any":
                found = [get(event, reference) for _, reference in args]
                value = [item for item in found if item is not MISSING]
                if not value:
                    raise Failed
            else:
                values = [self.resolve(event, definitions, arg) for arg in args]
                value = self.helper(name, values, get(event, field))
        self.validate(field, value)
        put(event, field, value)

    def helper(self, name, values, current):
        if name == "regex_extract":
            match = rx(values[1]).search(values[0]) if isinstance(values[0], str) else None
            if not match:
                raise Failed
            return match[1]
        if name == "regex_extract_all":
            found = [match[1] or "" for match in rx(values[1]).finditer(values[0])]
            if not found:
                raise Failed
            return found
        if name == "join":
            return values[1].join(values[0])
        if name == "to_int":
            if not re.fullmatch(r"[+-]?\d+", str(values[0])):
                raise Failed
            return int(values[0])
        if name == "to_string":
            return str(values[0])
        if name == "lowercase":
            return values[0].lower()
        if name == "snake_case_keys":
            if not isinstance(current, str):
                raise Failed
            text = re.sub(r"[ /.\\:_-]+", "_", current.lower())
            text = re.sub(r"[^a-z0-9_]", "", text).strip("_")
            if not text:
                raise Failed
            return text
        if name == "array_append":
            return ([] if current is MISSING else current) + values
        if name == "parse_json":
            try:
                return json.loads(values[0])
            except ValueError:
                raise Failed
        if name == "parse_date":
            return parse_date(*values)
        raise ValueError(f"the simulator does not know the helper {name}")

    def validate(self, field, value):
        if field.endswith(".ip") or self.types.get(field) == "ip":
            for address in value if isinstance(value, list) else [value]:
                try:
                    ipaddress.ip_address(address)
                except ValueError:
                    raise Failed

    def decode(self, line, location="/var/log/unifi/unifi.log"):
        """Return the decoded event, or None if the root decoder does not accept the line."""
        event = {"event": {"original": line}, "wazuh": {"protocol": {"location": location}}}
        parent, matched = None, []
        while True:
            for decoder in self.decoders:
                if (decoder.get("parents") or [None]) != [parent]:
                    continue
                definitions = decoder.get("definitions") or {}
                if self.checks(event, definitions, decoder.get("check") or []):
                    break
            else:
                break
            for block in decoder.get("normalize") or []:
                if self.checks(event, definitions, block.get("check") or []):
                    for item in block["map"]:
                        for field, operation in item.items():
                            try:
                                self.map(event, definitions, field, operation)
                            except Failed:
                                pass
            parent = decoder["name"]
            matched.append(parent)
        if not matched:
            return None
        event = {key: value for key, value in event.items() if not key.startswith("_")}
        event["wazuh"] = {"protocol": {"location": location}, "integration": {"name": self.integration["metadata"]["title"],
                                          "category": self.integration["category"], "decoders": matched}}
        return event

    # --- detection ---

    def matches(self, rule, event):
        detection = rule["detection"]
        if detection["condition"] != "selection":
            raise ValueError("the simulator only knows the condition 'selection'")
        for key, wanted in detection["selection"].items():
            field, _, modifier = key.partition("|")
            value = get(event, field)
            if value is MISSING:
                return False
            if modifier:
                if not {"gte": value >= wanted, "lte": value <= wanted, "lt": value < wanted}[modifier]:
                    return False
            else:
                have = value if isinstance(value, list) else [value]
                if not set(have) & set(wanted if isinstance(wanted, list) else [wanted]):
                    return False
        return True

    def detect(self, event):
        return [name for name, rule in self.rules.items() if self.matches(rule, event)]

    def title(self, rule, event):
        """The rule title with its {{ field }} placeholders filled in; a missing field becomes empty."""
        def fill(match):
            value = get(event, match[1])
            return "" if value is MISSING else str(value)
        return re.sub(r"\{\{\s*([\w.@-]+)\s*\}\}", fill, rule["metadata"]["title"])
