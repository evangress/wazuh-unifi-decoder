"""Shared code of load.py, logtest.py and the tests: YAML reader, API client, file access.

Python standard library only, which has no YAML parser. parse_yaml() reads the subset the
files in this folder use: block maps and lists, one-line [a, b] lists, plain and quoted
scalars, comments. Anything else raises an error instead of being guessed.
"""
import base64
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
API = "/_plugins/_content_manager"
PASSWORD_VARIABLE = "WAZUH_INDEXER_PASSWORD"
INDEX = {kind: "wazuh-threatintel-" + kind for kind in ("integrations", "decoders", "rules", "policies")}


class Error(Exception):
    """A problem to show to the user without a traceback."""


# --- YAML subset ---

KEY = re.compile(r"([A-Za-z0-9_@][^\s:'\"\[\]{}#]*):(?: +(.*))?$")


def scalar(text, where):
    text = text.strip()
    if text.startswith('"'):
        try:
            value, end = json.JSONDecoder().raw_decode(text)
        except ValueError:
            raise Error(f"{where}: unsupported double-quoted text")
        rest = text[end:]
    elif text.startswith("'"):
        match = re.match(r"'((?:[^']|'')*)'", text)
        if not match:
            raise Error(f"{where}: unterminated quote")
        value, rest = match[1].replace("''", "'"), text[match.end():]
    elif text.startswith("["):
        match = re.match(r"\[([^\[\]'\"{}]*)\]", text)
        if not match:
            raise Error(f"{where}: unsupported inline list")
        value = [scalar(item, where) for item in match[1].split(",") if item.strip()]
        rest = text[match.end():]
    else:
        text = re.split(r"\s#", text)[0].rstrip()
        if re.match(r"[{}&*!|>%@`]", text) or re.search(r":(\s|$)", text):
            raise Error(f"{where}: unsupported YAML: {text[:60]}")
        if text in ("true", "false"):
            return text == "true"
        if text in ("", "null", "~"):
            return None
        return int(text) if re.fullmatch(r"-?(0|[1-9]\d*)", text) else text
    if rest.strip() and not re.match(r"\s+#", rest):
        raise Error(f"{where}: unexpected text after a value: {rest.strip()[:60]}")
    return value


def parse_yaml(text, name="YAML"):
    lines = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            if "\t" in line[:len(line) - len(line.lstrip())]:
                raise Error(f"{name}:{number}: tab in indentation")
            lines.append([len(line) - len(line.lstrip(" ")), line.strip(), f"{name}:{number}"])
    position = 0

    def block(indent):
        nonlocal position
        is_list = lines[position][1].startswith("- ")
        result = [] if is_list else {}
        while position < len(lines) and lines[position][0] == indent:
            _, content, where = lines[position]
            if content.startswith("- ") != is_list:
                break  # Only right for a list level with its parent key; anything else fails below.
            if is_list:
                inner = content[2:].lstrip()
                if KEY.match(inner):
                    # "- key: value" opens a map whose keys line up with the first one.
                    lines[position][0] = indent + len(content) - len(inner)
                    lines[position][1] = inner
                    result.append(block(lines[position][0]))
                else:
                    result.append(scalar(inner, where))
                    position += 1
                continue
            match = KEY.match(content)
            if not match:
                raise Error(f"{where}: expected 'key: value'")
            key, value = match[1], match[2]
            if key in result:
                raise Error(f"{where}: key {key} appears twice")
            position += 1
            if value and not value.startswith("#"):
                result[key] = scalar(value, where)
            elif position < len(lines) and (lines[position][0] > indent or (
                    lines[position][0] == indent and lines[position][1].startswith("- "))):
                result[key] = block(lines[position][0])
            else:
                result[key] = None
        if position < len(lines) and lines[position][0] > indent:
            raise Error(f"{lines[position][2]}: unexpected indentation")
        return result

    if not lines:
        raise Error(f"{name}: empty file")
    result = block(lines[0][0])
    if position != len(lines):
        raise Error(f"{lines[position][2]}: unexpected indentation")
    return result


def read_yaml(path):
    with open(path, encoding="utf-8") as file:
        return parse_yaml(file.read(), os.path.basename(path))


def read_content(folder=os.path.join(HERE, "integration")):
    """Return (integration, [decoders, parents first], {rule file name without .yml: rule})."""
    def folder_files(kind):
        path = os.path.join(folder, kind)
        return {name[:-4]: read_yaml(os.path.join(path, name))
                for name in sorted(os.listdir(path)) if name.endswith(".yml")}

    waiting, decoders = list(folder_files("decoders").values()), []
    names = {decoder["name"] for decoder in waiting}
    while waiting:
        done = {decoder["name"] for decoder in decoders}
        ready = [d for d in waiting if all(p in done or p not in names for p in d.get("parents", []))]
        if not ready:
            raise Error("the decoders' parents form a loop")
        decoders += ready
        waiting = [d for d in waiting if d not in ready]
    return read_yaml(os.path.join(folder, "integration.yml")), decoders, folder_files("rules")


# --- API ---

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # Never carry the password to another address.


class Client:
    def __init__(self, args):
        password = os.environ.get(PASSWORD_VARIABLE)
        if not password:
            raise Error(f"set the password in the environment variable {PASSWORD_VARIABLE}")
        url = urllib.parse.urlsplit(args.url)
        if url.scheme not in ("https", "http") or not url.hostname:
            raise Error("--url must look like https://indexer.example.com:9200")
        if url.scheme == "http" and url.hostname not in ("127.0.0.1", "::1", "localhost"):
            raise Error("refusing to send a password over plain http to another machine")
        self.url = args.url.rstrip("/")
        self.authorization = "Basic " + base64.b64encode(f"{args.user}:{password}".encode()).decode()
        try:
            context = ssl.create_default_context(cafile=args.ca)
        except (OSError, ssl.SSLError) as error:
            raise Error(f"cannot read the CA file {args.ca}: {error}")
        if args.insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect, urllib.request.HTTPSHandler(context=context))

    def call(self, method, path, body=None):
        """Send one request and return the decoded JSON answer. 429 means "busy" and is retried."""
        for attempt in range(6):
            request = urllib.request.Request(
                self.url + path, method=method,
                data=None if body is None else json.dumps(body).encode(),
                headers={"Authorization": self.authorization, "Content-Type": "application/json"})
            try:
                with self.opener.open(request, timeout=120) as response:
                    raw = response.read()
                break
            except urllib.error.HTTPError as error:
                text = error.read().decode(errors="replace")
                if error.code == 429 and attempt < 5:
                    time.sleep(2 ** attempt * 0.5)
                    continue
                raise Error(f"{method} {path} answered {error.code}: {text[:1500]}")
            except (urllib.error.URLError, OSError) as error:
                raise Error(f"{method} {self.url}{path} failed: {getattr(error, 'reason', error)}")
        try:
            return json.loads(raw)
        except ValueError:
            raise Error(f"{method} {path} did not answer with JSON")

    def find(self, kind, space, field=None, values=None):
        """Read content documents of a space from the plugin's index (there is no list endpoint)."""
        filters = [{"term": {"space.name": space}}]
        if field:
            filters.append({"terms": {field: values}})
        answer = self.call("POST", f"/{INDEX[kind]}/_search",
                           {"size": 1000, "query": {"bool": {"filter": filters}}})
        return [hit["_source"]["document"] for hit in answer["hits"]["hits"]]

    def find_integration(self, space, title):
        found = self.find("integrations", space, "document.metadata.title", [title])
        if len(found) > 1:
            raise Error(f"the {space} space holds {len(found)} integrations called {title}")
        return found[0] if found else None


def add_connection_arguments(parser):
    parser.add_argument("--url", default="https://127.0.0.1:9200", help="Wazuh indexer address (default: %(default)s)")
    parser.add_argument("--user", default="admin", help="indexer user (default: %(default)s)")
    parser.add_argument("--ca", metavar="FILE", help="CA certificate that signed the indexer's certificate")
    parser.add_argument("--insecure", action="store_true", help="do not verify the certificate (lab only)")
