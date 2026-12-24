#!/usr/bin/env python3
"""Load the UniFi integration into Wazuh 5.0: draft space, then test space.

Tested in a lab with Wazuh 5.0.0, not in production.

The password comes from the environment variable WAZUH_INDEXER_PASSWORD. Running the script
again updates what changed and creates nothing twice. Nothing reaches the custom space, where
real events are processed, unless you pass --promote-custom. Rules there only give findings when a
detector runs them; --create-detector makes one.
"""
import argparse
import sys

from unifi5 import API, INDEX, Client, Error, add_connection_arguments, read_content


DETECTORS = "/_plugins/_security_analytics/detectors"
DETECTOR_NAME = "unifi-custom"
DETECTOR_RULE_LIMIT = 50  # Of Wazuh 5.0.0, for detectors that users create.


def same(wanted, stored):
    """True if every value we want is already stored. The server may add fields of its own."""
    if isinstance(wanted, dict):
        return isinstance(stored, dict) and all(same(value, stored.get(key)) for key, value in wanted.items())
    if isinstance(wanted, list):
        return isinstance(stored, list) and len(wanted) == len(stored) and all(map(same, wanted, stored))
    return wanted == stored


def with_parent(decoder, parent):
    """Copy of a decoder with "parents" in the place the engine expects: before "check"."""
    result = {}
    for key, value in decoder.items():
        if key == "check":
            result["parents"] = [parent]
        if key != "parents":
            result[key] = value
    return result


class Loader:
    def __init__(self, client, dry_run=False, say=print):
        self.client, self.dry_run, self.say = client, dry_run, say
        self.integration_id = self.root_id = None  # Ours, once sync_draft() has run.

    def write(self, method, path, body, text):
        """Send a change and return the "message" of the answer (the new ID on creation)."""
        self.say(("would " if self.dry_run else "") + text)
        if self.dry_run:
            return None
        return self.client.call(method, path if path.startswith("/_plugins/") else API + path, body).get("message")

    def refresh(self):
        # Searches only see documents written before the last index refresh.
        self.client.call("POST", "/" + ",".join(INDEX.values()) + "/_refresh")

    def sync(self, kind, label, resource, stored, integration_id):
        """Create or update one decoder or rule and return its ID."""
        if stored is None:
            return self.write("POST", f"/{kind}", {"integration": integration_id, "resource": resource},
                              f"create {label}")
        # A leftover "parents" matters: the root decoder must not have one.
        if same(resource, stored) and ("parents" in resource or not stored.get("parents")):
            self.say(f"unchanged {label}")
        else:
            self.write("PUT", f"/{kind}/{stored['id']}", {"resource": resource}, f"update {label}")
        return stored["id"]

    def sync_draft(self, integration, decoders, rules, parent=None):
        """Bring the draft space in line with the files. Return the IDs of what the files describe."""
        client, title, root_name = self.client, integration["metadata"]["title"], decoders[0]["name"]
        self.refresh()

        # Look at everything first, so that a conflict stops the script before it changes anything.
        policies = client.find("policies", "draft")
        if len(policies) != 1:
            raise Error(f"expected one policy in the draft space, found {len(policies)}")
        mine = client.find_integration("draft", title) or {}
        owned = set(mine.get("decoders") or []) | set(mine.get("rules") or [])
        stored_decoders = {}
        for document in client.find("decoders", "draft", "document.name", [d["name"] for d in decoders]):
            # The API accepts a second decoder with the same name and only fails at promotion.
            if document["id"] not in owned or document["name"] in stored_decoders:
                raise Error(f"the draft space already holds another {document['name']}; remove or rename it first")
            stored_decoders[document["name"]] = document
        stored_rules = {}
        for document in client.find("rules", "draft", "document.metadata.title",
                                    [rule["metadata"]["title"] for rule in rules.values()]):
            if document["id"] not in owned:
                raise Error(f"the draft space already holds another rule \"{document['metadata']['title']}\"")
            stored_rules[document["metadata"]["title"]] = document
        current_root = policies[0].get("root_decoder") or None
        our_root = stored_decoders.get(root_name, {}).get("id")
        if parent and current_root == our_root is not None:
            raise Error(f"{root_name} is the root decoder of this space, so it cannot get a parent")
        if not parent and current_root not in (None, our_root):
            raise Error(f"the draft space already uses another root decoder ({current_root}). A space has only one. "
                        "To run the UniFi decoders below it, pass --parent-decoder with its name")

        if mine:
            integration_id = mine["id"]
            if same(integration, mine):
                self.say(f"unchanged integration {title}")
            else:
                lists = {kind: mine.get(kind) or [] for kind in ("rules", "decoders", "kvdbs")}
                self.write("PUT", f"/integrations/{integration_id}", {"resource": {**integration, **lists}},
                           f"update integration {title}")
        else:
            integration_id = self.write("POST", "/integrations", {"resource": integration},
                                        f"create integration {title}")

        ids = {integration_id}
        for decoder in decoders:
            name = decoder["name"]
            if name == root_name and parent:
                decoder = with_parent(decoder, parent)
            decoder_id = self.sync("decoders", name, decoder, stored_decoders.get(name), integration_id)
            ids.add(decoder_id)
            if name == root_name and not parent:
                self.set_root(policies[0], decoder_id)
        for name, rule in rules.items():
            ids.add(self.sync("rules", f"rule {name}", rule, stored_rules.get(rule["metadata"]["title"]),
                              integration_id))
        for extra in sorted(owned - ids):
            self.say(f"note: {extra} is in the integration but not in these files; left alone")
        self.integration_id = integration_id
        return ids

    def set_root(self, policy, root_id):
        self.root_id = root_id
        if root_id and policy.get("root_decoder") == root_id:
            self.say("unchanged root decoder of the draft policy")
            return
        metadata = policy.get("metadata") or {}
        # integrations, filters and enrichments are left out: the API then keeps them as they are.
        self.write("PUT", "/policy/draft", {"resource": {
            "metadata": {"title": metadata.get("title") or "Custom policy",
                         "author": metadata.get("author") or "unknown",
                         "description": metadata.get("description") or "Custom policy",
                         "documentation": metadata.get("documentation") or "",
                         "references": metadata.get("references") or []},
            "root_decoder": root_id,
            "enabled": policy.get("enabled", True),
            "index_unclassified_events": policy.get("index_unclassified_events", False),
            "index_discarded_events": policy.get("index_discarded_events", False),
        }}, "set the root decoder of the draft policy")

    def foreign_policy_changes(self, source, target):
        """Name the settings in which two spaces' policies differ and that are not our doing.

        Ours are only: the root decoder, if the target has none yet and gets our decoder, and
        our integration in the list of integrations.
        """
        old, new = ({**self.client.find("policies", space)[0]} for space in (target, source))
        for policy in (old, new):
            policy["metadata"] = {key: value for key, value in (policy.get("metadata") or {}).items()
                                  if value and key not in ("date", "modified")}
            policy["integrations"] = [i for i in policy.get("integrations") or [] if i != self.integration_id]
            policy.pop("id", None)
        if self.root_id and new.get("root_decoder") == self.root_id and not old.get("root_decoder"):
            old["root_decoder"] = self.root_id
        return sorted(key for key in {*old, *new} if (old.get(key) or None) != (new.get(key) or None))

    def promote(self, source, ids, include_others=False):
        """Promote a space to the next one. A promotion always covers the whole space."""
        target = {"draft": "test", "test": "custom"}[source]
        for attempt in (1, 2):
            self.refresh()
            changes = self.client.call("GET", f"{API}/promote?space={source}")["changes"]
            listed = [(kind, change) for kind, items in changes.items() for change in items or []]
            if not listed:
                self.say(f"nothing to promote from {source} to {target}")
                return
            others = [f"{change['operation']} {kind} {change['id']}" for kind, change in listed
                      if kind != "policy" and change["id"] not in ids]
            if changes.get("policy"):
                others += [f"update policy: {key}" for key in self.foreign_policy_changes(source, target)]
            if others and not include_others:
                raise Error(f"promoting {source} would also promote changes that are not ours:\n  "
                            + "\n  ".join(others) + "\nPass --include-other-changes to promote them too")
            self.say(f"promote {len(listed)} changes from {source} to {target}")
            try:
                self.client.call("POST", API + "/promote", {"space": source, "changes": changes})
                return
            except Error as error:
                # The preview can be older than the space for a moment; look once more.
                if attempt == 2 or "Refresh the promotion preview" not in str(error):
                    raise

    def sync_detector(self, integration, rules, minutes):
        """Create the detector that runs our rules on live events, or give an existing one our rules."""
        title, category = integration["metadata"]["title"], integration["category"]
        self.refresh()
        mine = self.client.find_integration("custom", title) or {}
        titles = {rule["metadata"]["title"] for rule in rules.values()}
        ids = sorted(rule["id"] for rule in self.client.find("rules", "custom", "document.metadata.title", list(titles))
                     if rule["id"] in (mine.get("rules") or []))
        if len(ids) != len(titles):
            raise Error(f"the custom space holds {len(ids)} of our {len(titles)} rules; run with --promote-custom")
        if len(ids) > DETECTOR_RULE_LIMIT:
            raise Error(f"{len(ids)} rules are too many for one detector (at most {DETECTOR_RULE_LIMIT})")
        found = self.client.call("POST", DETECTORS + "/_search", {"size": 1000, "query": {"match_all": {}}})
        ours = [hit for hit in found["hits"]["hits"]
                if hit["_source"]["name"] == DETECTOR_NAME and hit["_source"].get("source") != "standard"]
        if len(ours) > 1:
            raise Error(f"there are {len(ours)} detectors called {DETECTOR_NAME}")
        if ours:
            detector = ours[0]["_source"]
            source = detector["inputs"][0]["detector_input"]
            if sorted(rule["id"] for rule in source["custom_rules"]) == ids:
                self.say(f"unchanged detector {DETECTOR_NAME}")
                return
            source["custom_rules"] = [{"id": rule_id} for rule_id in ids]
            self.write("PUT", f"{DETECTORS}/{ours[0]['_id']}", detector, f"update detector {DETECTOR_NAME}")
            return
        self.write("POST", DETECTORS, {
            "type": "detector", "name": DETECTOR_NAME, "detector_type": title, "enabled": True,
            "schedule": {"period": {"interval": minutes, "unit": "MINUTES"}},
            "inputs": [{"detector_input": {"description": "UniFi rules", "indices": [f"wazuh-events-v5-{category}"],
                                           "custom_rules": [{"id": rule_id} for rule_id in ids],
                                           "pre_packaged_rules": []}}],
            "triggers": []}, f"create detector {DETECTOR_NAME}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0], epilog=__doc__.split("\n", 2)[2],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    add_connection_arguments(parser)
    parser.add_argument("--dry-run", action="store_true", help="only show what would change in the draft space")
    parser.add_argument("--draft-only", action="store_true", help="do not promote to the test space")
    parser.add_argument("--promote-custom", action="store_true",
                        help="also promote test to custom, where live events are processed")
    parser.add_argument("--include-other-changes", action="store_true",
                        help="promote even if the space holds changes that are not part of this integration")
    parser.add_argument("--parent-decoder", metavar="NAME",
                        help="put the UniFi decoders below this decoder instead of making them the root")
    parser.add_argument("--create-detector", action="store_true",
                        help="with --promote-custom: create the detector that turns matches into findings")
    parser.add_argument("--interval", type=int, default=1, metavar="MINUTES",
                        help="how often a new detector runs (default 1)")
    args = parser.parse_args(argv)
    if args.promote_custom and (args.draft_only or args.dry_run):
        parser.error("--promote-custom cannot be combined with --draft-only or --dry-run")
    if args.create_detector and not args.promote_custom:
        parser.error("--create-detector needs --promote-custom")
    if args.interval < 1:
        parser.error("--interval must be at least 1")
    try:
        content = read_content()
        loader = Loader(Client(args), args.dry_run)
        ids = loader.sync_draft(*content, parent=args.parent_decoder)
        if not (args.dry_run or args.draft_only):
            loader.promote("draft", ids, args.include_other_changes)
            if args.promote_custom:
                loader.promote("test", ids, args.include_other_changes)
            if args.create_detector:
                loader.sync_detector(content[0], content[2], args.interval)
    except Error as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
