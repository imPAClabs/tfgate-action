#!/usr/bin/env python3
"""Turn a COMPLETE gate response into the four local surfaces.

Called by scripts/gate.sh with everything passed through the environment. Writes:

  GATE_REPORT_PATH   the report JSON, as returned by the server
  GATE_SARIF_PATH    the SARIF, location-enriched (see below), still valid 2.1.0
  GATE_CONSOLE       the server's console rendering, byte for byte
  GATE_ANNOTATIONS   ::error workflow commands, one per blocking finding
  GATE_SUMMARY       shell-sourceable verdict/exit_code/counts for gate.sh

Every one of them is written with the credentials the client holds replaced (see Redaction).
`render.py --redact FILE` applies the same redaction to a response file in place; gate.sh runs
it on every response body as it lands.

Exit codes:
  0   files written, GATE_SUMMARY holds a valid verdict
  9   the response is COMPLETE but violates the response contract (gate.sh turns this into the
      fail-closed exit 2). Contract violations are printed to stderr prefixed "MALFORMED:".
  other  unwritable workspace or unparseable JSON — also fail-closed by gate.sh.

WHY FILE:LINE IS RESOLVED HERE AND NOT SERVER-SIDE
--------------------------------------------------
Findings carry no file or line, and they never will: the server evaluates plan JSON and has no
copy of the .tf source the plan was generated from. Terraform's plan JSON does not record the
source file or line of a resource block either. So the only place a source location can be
established is the runner, which is the one participant holding the checkout.

The resolver therefore joins on resource.address, which IS in every finding, by scanning the
workspace for the matching `resource "TYPE" "NAME"` block. That join is the whole mechanism: a
finding whose address does not resolve still annotates, just without a line anchor, because
dropping it would hide a blocking finding from the reviewer who has to act on it.

Other input kinds. A CloudFormation template (iac-kind cloudformation-template) is the source
file itself, so a finding is anchored to the line that declares its logical ID under Resources,
and only when exactly one line does (CloudFormationResolver); a finding on a child record (an
inline security group rule, a detector) takes its parent resource's line. A change set and the
Pulumi kinds have no source file to point at, so their findings are never anchored
(NoSourceResolver).

Python 3 standard library only: jq is not preinstalled on every runner image and installing a
JSON parser inside a security gate is how the gate becomes the flaky step everyone disables.
"""

import decimal
import json
import math
import os
import re
import shlex
import string
import sys
from urllib.parse import quote, quote_plus

# Severity ordering, most severe first, for stable annotation ordering.
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Directories never worth walking: provider mirrors contain thousands of vendored .tf files whose
# resource blocks are not this plan's source, and a false match there would anchor an annotation
# to a file the developer cannot edit.
SKIP_DIRS = {".terraform", ".git", "node_modules", ".venv", "__pycache__", "vendor"}

MAX_SCAN_FILES = 5000        # a safety valve on a pathological monorepo checkout
MAX_REMEDIATION_HINT = 160   # keep an annotation to roughly one screen line


# =================================================================================================
# Source resolution: resource.address -> (relative path, line)
# =================================================================================================

def parse_address(address, terraform_type=""):
    """Reduce a terraform resource address to (type, name).

    Handles the real shapes an address arrives in:

      aws_db_instance.public_db                      -> (aws_db_instance, public_db)
      module.db.aws_db_instance.public_db            -> (aws_db_instance, public_db)
      module.a.module.b.aws_db_instance.public_db    -> (aws_db_instance, public_db)
      aws_db_instance.public_db[0]                   -> (aws_db_instance, public_db)
      aws_db_instance.public_db["primary"]           -> (aws_db_instance, public_db)

    The last two dot-segments are type and name. terraform_type, when present, is authoritative
    and is cross-checked against the parse: a mismatch means the address was shaped in a way this
    parser does not understand, and guessing at that point would anchor an annotation to the wrong
    resource — worse than no anchor at all.
    """
    if not address:
        return "", ""

    # Strip a trailing for_each/count key. Only the LAST bracket group is an index; a quoted key
    # can itself contain a dot, so this runs before any splitting.
    text = re.sub(r'\[[^\]]*\]\s*$', '', address.strip())

    # Drop module.<name>. prefixes, repeatedly for nested modules.
    while True:
        stripped = re.sub(r'^module\.[^.]+\.', '', text)
        if stripped == text:
            break
        text = stripped

    parts = [p for p in text.split(".") if p]
    if len(parts) < 2:
        return "", ""
    rtype, rname = parts[-2], parts[-1]

    if terraform_type and rtype != terraform_type:
        # Trust terraform_type and try to recover the name as the segment following it.
        if terraform_type in parts:
            index = parts.index(terraform_type)
            if index + 1 < len(parts):
                return terraform_type, parts[index + 1]
        return "", ""

    return rtype, rname


def scan_tf_files(root):
    """Every .tf file under root, skipping vendored trees. Returns a list of absolute paths."""
    found = []
    if not root or not os.path.isdir(root):
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".terraform")]
        for filename in filenames:
            if filename.endswith(".tf"):
                found.append(os.path.join(dirpath, filename))
                if len(found) >= MAX_SCAN_FILES:
                    return found
    return found


def build_resource_index(root):
    """Map (type, name) -> list of (relative path, line number).

    One pass over the checkout, because a plan with fifty findings across ten resources would
    otherwise re-read every .tf file fifty times.

    The regex is whitespace-tolerant and quote-tolerant per HCL: `resource "aws_db_instance"
    "public_db" {` with any run of spaces or tabs between tokens. Single quotes are not valid HCL
    string delimiters, so only double quotes are accepted — matching a single-quoted lookalike
    would mean matching something that is not a resource block.
    """
    index = {}
    pattern = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"')
    for path in scan_tf_files(root):
        try:
            with open(path, "r", errors="replace") as fh:
                for lineno, line in enumerate(fh, start=1):
                    match = pattern.match(line)
                    if match:
                        key = (match.group(1), match.group(2))
                        try:
                            rel = os.path.relpath(path, root)
                        except ValueError:
                            rel = path
                        # Forward slashes: SARIF URIs and GitHub annotation paths both want them,
                        # and a Windows runner would otherwise emit backslashes GitHub ignores.
                        index.setdefault(key, []).append((rel.replace(os.sep, "/"), lineno))
        except OSError:
            # An unreadable file is not a reason to fail a gate; it just cannot contribute a match.
            continue
    return index


class Resolver:
    """Resolves resource addresses to source locations, once per address."""

    def __init__(self, root):
        self.root = root
        self.index = build_resource_index(root)
        self.cache = {}

    def resolve(self, address, terraform_type=""):
        """Returns (path, line, ambiguous). path == "" means unresolved."""
        key = (address, terraform_type)
        if key in self.cache:
            return self.cache[key]

        rtype, rname = parse_address(address, terraform_type)
        result = ("", 0, False)
        if rtype and rname:
            matches = self.index.get((rtype, rname)) or []
            if matches:
                # FIRST MATCH WINS, by sorted path so the choice is deterministic across runners
                # rather than dependent on filesystem walk order. Ambiguity is reported in the
                # message instead of being silently resolved.
                ordered = sorted(matches)
                path, line = ordered[0]
                result = (path, line, len(ordered) > 1)
        self.cache[key] = result
        return result


class CloudFormationResolver:
    """Resolves a CloudFormation finding to the line declaring its logical ID in the template.

    The join key is the finding's resource.address, which for a CloudFormation record is the bare
    logical ID. A child record that one resource yields several of (an inline security group rule,
    the default egress rule, a GuardDuty detector record) is addressed <Parent>/<part>, for example
    WebSG/SecurityGroupIngress/0 or Detector/detector. CloudFormation logical IDs are alphanumeric,
    so the parent is exactly the text before the first "/" (never a prefix match: WebSG2/... is
    not WebSG's), and the child is anchored where its parent is. That logical ID is matched WHOLE
    against the keys of the top-level Resources mapping itself (its children, never anything nested
    deeper), never parsed like a Terraform address and never combined with terraform_type (on a
    CloudFormation finding that field names the rule's resource type, not the record's). A finding
    is anchored only when exactly one child of Resources has that key. Zero or several, an address
    that is not a plain logical ID, or a template whose Resources mapping cannot be located this
    way: unanchored, because a wrong anchor puts the reviewer on the wrong resource.

    A template that parses as JSON is scanned token by token, so the children of Resources are found
    wherever the lines break (`"Resources": { "Bucket": {` on one line, minified, braces on their
    own lines). Otherwise it is read as block YAML, line by line (YAML is not in the standard
    library): the `Resources:` key must end its line, and its children are the lines indented like
    the first content line under it, up to the next line indented no deeper than `Resources:`.
    Lines end at CR, LF or CRLF only, as an annotation's line number counts them.
    """

    LOGICAL_ID = re.compile(r'^[A-Za-z0-9]+$')
    KEY = re.compile(r'^([ \t]*)(?:"([^"]*)"\s*:|\'([^\']*)\'\s*:|([A-Za-z0-9]+)\s*:(?=\s|$))')
    # After the YAML `Resources:` key, only whitespace or a comment may follow on its line: anything
    # else is a flow mapping (`Resources: {A: ...}`) whose children this reader cannot place.
    YAML_BLOCK_START = re.compile(r'^\s*(?:"Resources"|\'Resources\'|Resources)\s*:\s*(?:#.*)?$')

    def __init__(self, path, text):
        """path names the template in annotations; text is its contents as validated and uploaded
        (snapshot_document), never a second read of the file. No text: nothing is anchored."""
        self.path = ""
        self.index = {}
        if not path or text is None:
            return
        self.path = display_path(path)
        self.index = self.build_index(text)

    @classmethod
    def build_index(cls, text):
        """Map logical ID -> list of line numbers declaring it as a child of Resources."""
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            return cls.json_index(text)
        # str.splitlines() would also split on form feed, NEL and U+2028/U+2029 inside a string.
        return cls.yaml_index(re.split(r"\r\n|\r|\n", text))

    @staticmethod
    def json_index(text):
        """Token scan of a document already known to be valid JSON."""
        index = {}
        stack = []          # one entry per open container: [kind, key that opened it, pending key]
        tops = 0            # how many top-level Resources keys
        last = None         # (string, line) of the last string token
        line, i, n = 1, 0, len(text)
        while i < n:
            c = text[i]
            if c == '"':
                j = i + 1
                while text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                last = (json.loads(text[i:j + 1]), line)   # JSON strings hold no raw line breaks
                i = j + 1
                continue
            if c == "\n":
                if i == 0 or text[i - 1] != "\r":
                    line += 1
            elif c == "\r":
                line += 1
            elif c in "{[":
                opener = stack[-1][2] if stack and stack[-1][0] == "{" else None
                stack.append([c, opener, None])
            elif c in "}]":
                stack.pop()
            elif c == ":":
                key, key_line = last
                stack[-1][2] = key
                if len(stack) == 1 and key == "Resources":
                    tops += 1
                elif len(stack) == 2 and stack[1][0] == "{" and stack[1][1] == "Resources":
                    index.setdefault(key, []).append(key_line)
            elif c == ",":
                stack[-1][2] = None
            i += 1
        return index if tops == 1 else {}

    @classmethod
    def key_of(cls, line):
        match = cls.KEY.match(line)
        if not match:
            return None, None
        name = next(group for group in match.groups()[1:] if group is not None)
        return match.group(1), name

    @staticmethod
    def is_content(line):
        stripped = line.strip()
        return bool(stripped) and not stripped.startswith("#")

    @classmethod
    def yaml_index(cls, lines):
        # The Resources key: the least indented one, and it must be the only one at that depth.
        candidates = []
        for number, line in enumerate(lines, start=1):
            indent, name = cls.key_of(line)
            if name == "Resources":
                candidates.append((len(indent), number))
        if not candidates:
            return {}
        top = min(depth for depth, _ in candidates)
        tops = [number for depth, number in candidates if depth == top]
        if len(tops) != 1 or not cls.YAML_BLOCK_START.match(lines[tops[0] - 1]):
            return {}
        start = tops[0]

        index = {}
        level = None
        for number in range(start + 1, len(lines) + 1):
            line = lines[number - 1]
            if not cls.is_content(line):
                continue
            depth = len(line) - len(line.lstrip(" \t"))
            if depth <= top:
                break  # the Resources block has ended
            if level is None:
                # The first content line under a block `Resources:` is its first child, whatever
                # that child is (an `Fn::ForEach::Name:` loop counts), so it sets the level. A flow
                # collection or a sequence there is not a mapping of resources: give up.
                if line.lstrip().startswith(("{", "[", "-")):
                    return {}
                level = line[:depth]
            indent, name = cls.key_of(line)
            if name is not None and indent == level:
                index.setdefault(name, []).append(number)
        return index

    def resolve(self, address, terraform_type=""):
        """Same contract as Resolver.resolve: (path, line, ambiguous); path "" means unanchored."""
        logical_id = (address or "").split("/", 1)[0]    # a child record's parent
        if not self.path or not self.LOGICAL_ID.match(logical_id):
            return ("", 0, False)
        lines = self.index.get(logical_id) or []
        if len(lines) != 1:
            return ("", 0, False)
        return (self.path, lines[0], False)


class NoSourceResolver:
    """A change set and the Pulumi kinds have no source file: nothing is ever anchored."""

    def resolve(self, address, terraform_type=""):
        return ("", 0, False)


def display_path(path):
    """The input path as an annotation wants it: relative to the workspace when it is inside it,
    forward slashes always."""
    if os.path.isabs(path):
        try:
            relative = os.path.relpath(path, os.getcwd())
        except ValueError:
            relative = path
        if not relative.startswith(".."):
            path = relative
    return os.path.normpath(path).replace(os.sep, "/")


def snapshot_document(path):
    """The template as gate.sh validated and uploaded it: the document string of the gate input it
    built. The template file itself is not read again, because it can have changed since the
    upload. None when the gate input cannot be read."""
    try:
        with open(path, "rb") as fh:
            document = json.loads(fh.read().decode("utf-8")).get("document")
    except (OSError, ValueError, AttributeError):
        return None
    return document if isinstance(document, str) else None


def resolver_for(kind, source_dir, iac_file, snapshot):
    if kind == "cloudformation-template":
        return CloudFormationResolver(iac_file, snapshot_document(snapshot))
    if kind and kind != "terraform":
        return NoSourceResolver()
    return Resolver(source_dir)


# =================================================================================================
# Annotations
# =================================================================================================

def escape_property(value):
    """Workflow-command property escaping. Inside the property list % \\r \\n : and , are all
    structural, so an unescaped one silently truncates the annotation."""
    return (value.replace("%", "%25")
                 .replace("\r", "%0D")
                 .replace("\n", "%0A")
                 .replace(":", "%3A")
                 .replace(",", "%2C"))


def escape_data(value):
    """Workflow-command message escaping, so the message cannot end the command and start another.
    gate.sh's escape_data applies the same rule to the annotations it writes."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def single_line(value):
    """GitLab parses nothing in the log, but an annotation is still one line: each line break (CRLF,
    CR or LF) becomes a space, so a message cannot print what looks like a second annotation.
    gate.sh's single_line applies the same rule."""
    return re.sub(r"\r\n|\r|\n", " ", value)


def flatten_observed(observed):
    """`{"publicly_accessible": true}` -> `publicly_accessible = true`.

    The observed values are the single most useful thing in the annotation: they tell the developer
    what their plan actually says, not merely which rule fired."""
    if not isinstance(observed, dict) or not observed:
        return ""
    parts = []
    for key in sorted(observed.keys()):
        value = observed[key]
        if value is None:
            rendered = "null"
        elif isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, (int, float)):
            rendered = str(value)
        elif isinstance(value, str):
            rendered = value
        else:
            rendered = json.dumps(value)
        if len(rendered) > 60:
            rendered = rendered[:57] + "..."
        parts.append("{0} = {1}".format(key, rendered))
    return ", ".join(parts)


def first_sentence(text, limit):
    """A remediation excerpt is a paragraph; an annotation has room for a sentence."""
    if not text:
        return ""
    collapsed = " ".join(text.split())
    match = re.match(r'^(.{20,}?[.!?])(\s|$)', collapsed)
    candidate = match.group(1) if match else collapsed
    if len(candidate) > limit:
        candidate = candidate[:limit - 3].rstrip() + "..."
    return candidate


def remediation_hint(remediation):
    """A short, actionable hint. The snippet's `key = value # <- required by this policy` line is
    by far the most useful form when present — it is literally the fix."""
    if not isinstance(remediation, dict):
        return ""
    snippet = remediation.get("snippet")
    if isinstance(snippet, str) and snippet:
        for line in snippet.splitlines():
            if "required by this policy" in line:
                return "fix: " + " ".join(line.split()).replace("# <- required by this policy", "").strip()
    excerpt = remediation.get("text_excerpt")
    if isinstance(excerpt, str) and excerpt:
        hint = first_sentence(excerpt, MAX_REMEDIATION_HINT)
        if hint:
            return hint
    return ""


def finding_sort_key(finding):
    resource = finding.get("resource") or {}
    return (
        SEVERITY_RANK.get(str(finding.get("severity", "")).upper(), 99),
        str(resource.get("address") or ""),
        str(finding.get("rule_name") or finding.get("rule_id") or ""),
    )


def blocking_findings(report):
    """A finding is annotation-worthy IFF blocking is exactly True.

    The report's own `blocking` boolean is the server's decision, already accounting for block_on,
    severity, framework scoping and waivers. Re-deriving it client-side from severity would let the
    action and the platform disagree about what blocks — and the platform is right by definition.
    Anything other than True (False, missing, non-boolean) is not annotated.
    """
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []
    blocking = [f for f in findings if isinstance(f, dict) and f.get("blocking") is True]
    return sorted(blocking, key=finding_sort_key)


def annotation_for(finding, resolver):
    """Render one blocking finding as a CI annotation.

    Returns (line, anchored). `anchored` says whether a real file:line was resolved —
    reported here rather than re-derived from the rendered string, because the two
    providers render differently and only this function knows what it did.
    """
    resource = finding.get("resource") or {}
    address = str(resource.get("address") or "")
    terraform_type = str(resource.get("terraform_type") or "")

    rule = str(finding.get("rule_name") or finding.get("rule_id") or "policy violation")
    severity = str(finding.get("severity") or "").upper()

    path, line, ambiguous = resolver.resolve(address, terraform_type)

    # Message: what fired, how bad, on what, what the plan says, and how to fix it.
    segments = []
    segments.append("{0} [{1}]".format(rule, severity) if severity else rule)
    if address:
        segments.append("on " + address)

    observed = flatten_observed(finding.get("observed"))
    if observed:
        segments.append("observed " + observed)

    expected = finding.get("expected_summary")
    if isinstance(expected, str) and expected.strip():
        segments.append(first_sentence(expected, 200))

    hint = remediation_hint(finding.get("remediation"))
    if hint:
        segments.append(hint)

    message = " -- ".join(s for s in segments if s)

    if ambiguous:
        message += " (NOTE: several .tf files declare this resource; anchored to {0})".format(path)

    props = ["title=imPAC tfgate"]
    if path:
        props.append("file=" + escape_property(path))
        props.append("line=" + str(line))
    else:
        # Unresolved: the address goes in the message so the developer can still find the block by
        # grep, and the annotation lands on the job log rather than the diff.
        if address:
            message += " (source location unresolved for {0}; annotation not anchored to a file)".format(address)
        else:
            message += " (no resource address in the finding; annotation not anchored to a file)"

    anchored = bool(path)

    # GitHub parses ::workflow commands out of the log and hoists them onto the PR diff.
    # GitLab parses nothing, so there the same content is written as a plain prefixed line
    # carrying file:line inline — it lands in the job log, which is where a GitLab reviewer
    # reads it. Deliberately NOT a Code Quality or SAST artifact: those render in the MR
    # widget rather than on the diff, require a per-finding fingerprint, and pin us to their
    # schema versioning. The server-rendered console output is the primary human surface on
    # both providers regardless.
    if os.environ.get("GATE_CI") == "gitlab":
        location = "{0}:{1}: ".format(path, line) if path else ""
        return single_line("imPAC tfgate [error]: {0}{1}".format(location, message)), anchored

    return "::error {0}::{1}".format(",".join(props), escape_data(message)), anchored


# =================================================================================================
# SARIF enrichment
# =================================================================================================

def sarif_address_of(result):
    """The resource address for a SARIF result.

    logicalLocations[].fullyQualifiedName is where the server puts it (kind == "resource"), and
    properties.terraform_type carries the type — a structured join key, so no message parsing.
    """
    address = ""
    for location in result.get("locations") or []:
        if not isinstance(location, dict):
            continue
        for logical in location.get("logicalLocations") or []:
            if isinstance(logical, dict) and isinstance(logical.get("fullyQualifiedName"), str):
                address = logical["fullyQualifiedName"]
                break
        if address:
            break
    if not address:
        props = result.get("properties")
        if isinstance(props, dict) and isinstance(props.get("address"), str):
            address = props["address"]
    return address


def sarif_terraform_type(result):
    props = result.get("properties")
    if isinstance(props, dict) and isinstance(props.get("terraform_type"), str):
        return props["terraform_type"]
    return ""


def enrich_sarif(sarif, resolver):
    """Inject artifactLocation/region into results that lack a real physical location.

    Results that ALREADY carry a usable physicalLocation are left untouched — if a future server
    build learns real locations, this must not overwrite them with a client-side guess.

    A result that resolves to nothing keeps whatever it had. SARIF permits a result with only a
    logicalLocation, so the document stays valid 2.1.0 either way; code scanning simply shows those
    without a line anchor.

    Returns the number of results enriched.
    """
    if not isinstance(sarif, dict):
        return 0
    runs = sarif.get("runs")
    if not isinstance(runs, list):
        return 0

    enriched = 0
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue

            locations = result.get("locations")
            if not isinstance(locations, list) or not locations:
                locations = [{}]
                result["locations"] = locations

            target = locations[0]
            if not isinstance(target, dict):
                continue

            physical = target.get("physicalLocation")
            if isinstance(physical, dict):
                artifact = physical.get("artifactLocation")
                region = physical.get("region")
                has_uri = isinstance(artifact, dict) and bool(artifact.get("uri"))
                has_line = isinstance(region, dict) and isinstance(region.get("startLine"), int) \
                    and region["startLine"] > 0
                if has_uri and has_line:
                    continue  # already located; leave the server's answer alone

            address = sarif_address_of(result)
            if not address:
                continue
            path, line, _ = resolver.resolve(address, sarif_terraform_type(result))
            if not path:
                continue

            target["physicalLocation"] = {
                "artifactLocation": {"uri": path},
                "region": {"startLine": line},
            }
            enriched += 1
    return enriched


# =================================================================================================
# Credentials: the intake contract and the redaction gate.sh's CREDENTIALS block describes.
#
# The redaction replaces each held credential by [REDACTED] in every form a response could echo or
# a reader decode back. The passes on decoded JSON (each response as it lands, and again after each
# decode here) match inside a string that is itself a JSON document, and replace a number that would
# print as a held value; the final pass matches the exact text about to be written.
# =================================================================================================

PLACEHOLDER = "[REDACTED]"
CREDENTIAL_CHARACTERS = frozenset(string.ascii_letters + string.digits + "._~-")
CREDENTIAL_MIN_LENGTH = 16


def header_token(environ):
    """The access token in the header file gate.sh writes, or ""."""
    header = environ.get("GATE_REDACT_HEADER", "")
    if header and os.path.exists(header):
        with open(header) as fh:
            line = fh.read()
        if line.startswith("Authorization: Bearer ") and line.endswith("\n"):
            return line[len("Authorization: Bearer "):-1]
    return ""


def fixed_text(environ):
    """The text this action writes on its own: the whole of gate.sh and render.py (every literal
    either can write is part of it), the GitLab dotenv names gate.sh builds from its output names,
    and this run's stop-commands token, alone and after each word gate.sh writes in front of it."""
    here = os.path.dirname(os.path.abspath(__file__))
    texts = []
    for name in ("gate.sh", "render.py"):
        with open(os.path.join(here, name), encoding="utf-8") as fh:
            texts.append(fh.read())
    texts += ["GATE_" + name.upper().replace("-", "_") for name in re.findall(r'emit_output "([a-z-]+)"', texts[0])]
    token = environ.get("GATE_CMD_TOKEN", "")
    texts += [token] + [word + token for word in re.findall(r"([A-Za-z0-9._~-]*)\$\{CMD_TOKEN\}", texts[0])]
    return "\n".join(texts)


def credential_accepted(value, strict, fixed):
    """The intake contract for one value. strict: the V2 client_id and secret, and the access
    token. Not strict: a V1 key, whose issuance this client cannot see, so only the rules every
    header value meets apply to it, and the collision rule."""
    if strict:
        shaped = len(value) >= CREDENTIAL_MIN_LENGTH and set(value) <= CREDENTIAL_CHARACTERS
    else:
        shaped = not any(c.isspace() or not c.isprintable() for c in value)
    return shaped and value not in fixed


def check_credentials(environ):
    """gate.sh's exit status for the intake contract: 0 when every held value meets it, 3 when the
    key does not, 4 when the access token does not, 5 for a V2 key with an empty part. A key with a
    colon is a V2 key, <client_id>:<secret>, by the rule gate.sh picks the auth mode with."""
    fixed = fixed_text(environ)
    key = environ.get("GATE_REDACT_KEY", "")
    if ":" in key:
        parts = key.split(":", 1)
        if not all(parts):
            return 5
        if not all(credential_accepted(part, True, fixed) for part in parts):
            return 3
    elif key and not credential_accepted(key, False, fixed):
        return 3
    token = header_token(environ)
    if token and not credential_accepted(token, True, fixed):
        return 4
    return 0


def held_values(environ):
    """Every form of every held credential a response could echo or a reader could decode back: as
    written, URL-encoded, JSON-escaped, repr-escaped, and escaped as a workflow-command message or
    property. The held credentials are the key as a whole, a V2 key's secret and the access token;
    a V2 key's client_id on its own is an identifier, not one of them. Longest first, so the whole
    key is replaced before the secret inside it."""
    key = environ.get("GATE_REDACT_KEY", "")
    held = [key, key.split(":", 1)[1] if ":" in key else "", header_token(environ)]
    values = set()
    for value in held:
        if value:
            values.update((value, quote(value, safe=""), quote_plus(value), json.dumps(value)[1:-1],
                           repr(value)[1:-1], escape_data(value), escape_property(value)))
    return sorted(values, key=len, reverse=True)


def number_forms(number):
    """How a JSON number gets written out: repr (Python's str and json.dumps), and for a finite
    float its integer part (int()), fixed point ("%f") and its shortest digits in fixed point (as
    JavaScript and most JSON tools print it). 1.5e3 is 1500.0 in the first form and 1500 in the
    integer and shortest forms."""
    forms = [repr(number)]
    if isinstance(number, float) and math.isfinite(number):
        forms += [str(int(number)), format(number, "f"), format(decimal.Decimal(repr(number)), "f")]
    return forms


class Redactor:
    def __init__(self, values):
        # The intake contract keeps every held value out of the action's own text, the placeholder
        # included; one inside the placeholder could not be hidden by it, so it stops the pass.
        if any(value in PLACEHOLDER for value in values):
            raise ValueError("a held value is part of the placeholder")
        self.values = values

    def text(self, text):
        """The text with every held value replaced. Replaced again while one is left, since a
        placeholder beside the text around it can spell one ("[REDACTED]" then "x" spells a value
        "D]x"); if one is still left after four rounds, the whole text is withheld."""
        for _ in range(4):
            if not any(value in text for value in self.values):
                return text
            for value in self.values:
                text = text.replace(value, PLACEHOLDER)
        return PLACEHOLDER if any(value in text for value in self.values) else text

    def value(self, node):
        """A decoded JSON value, cleaned in every key and string. A string holding a JSON document
        is decoded and cleaned too, and re-encoded only when that changed it. A number that would
        print as a held value becomes the placeholder (a string)."""
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            if any(value in form for form in number_forms(node) for value in self.values):
                return PLACEHOLDER
            return node
        if isinstance(node, str):
            clean = self.text(node)
            if clean.lstrip()[:1] in ("{", "["):
                # The text pass can break the document (a number replaced in place), so the
                # document as sent is decoded when the cleaned text no longer is one.
                for candidate in (clean, node):
                    try:
                        inner = json.loads(candidate)
                    except ValueError:
                        continue
                    cleaned = self.value(inner)
                    return clean if cleaned == inner else self.text(json.dumps(cleaned))
            return clean
        if isinstance(node, list):
            return [self.value(item) for item in node]
        if isinstance(node, dict):
            return {self.text(name): self.value(item) for name, item in node.items()}
        return node

    def document(self, text):
        """JSON text (or any text), cleaned. Unchanged byte for byte when it held no credential."""
        try:
            doc = json.loads(text)
        except ValueError:
            return self.text(text)
        clean = self.value(doc)
        return self.text(text if clean == doc else json.dumps(clean))


def redact_file(path):
    """Clean a response file in place."""
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8", "surrogateescape")
    out = Redactor(held_values(os.environ)).document(text)
    if out != text:
        with open(path, "wb") as fh:
            fh.write(out.encode("utf-8", "surrogateescape"))


def redact_stream(source, sink):
    """The final pass for gate.sh: the exact bytes it is about to write, from source to sink in one
    write. Nothing is written if the redaction fails."""
    text = source.read().decode("utf-8", "surrogateescape")
    out = Redactor(held_values(os.environ)).text(text)
    sink.write(out.encode("utf-8", "surrogateescape"))
    sink.flush()


# =================================================================================================
# Wiring
# =================================================================================================

def write_document(path, value, redact):
    """Write a server-returned document, redacted. Returns the path written, or None when there
    was nothing to write."""
    if value is None or not path:
        return None
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    if isinstance(value, str):
        # Sent as a string: written as it was sent, unless it held a credential.
        text = redact.document(value)
        text = text if text.endswith("\n") else text + "\n"
    else:
        text = json.dumps(value, indent=2) + "\n"
    # The final pass, on the exact text: a change here means the JSON encoding itself spells a held
    # value (a \u escape beside the text after it), so the document is not written at all.
    if redact.text(text) != text:
        refuse("{0} was not written: encoded as JSON it would spell a held credential".format(path))
    with open(path, "w") as fh:
        fh.write(text)
    return path


def as_mapping(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def coerce_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def refuse(message):
    sys.stderr.write("MALFORMED:" + message + "\n")
    sys.exit(9)


def main():
    redact = Redactor(held_values(os.environ))
    with open(os.environ["GATE_STATUS_FILE"]) as fh:
        doc = redact.value(json.load(fh))

    report = redact.value(as_mapping(doc.get("report")))
    sarif = doc.get("sarif")
    if isinstance(sarif, str):
        try:
            sarif = redact.value(json.loads(sarif))
        except ValueError:
            pass

    source_dir = os.environ.get("GATE_SOURCE_DIR") or "."
    resolver = resolver_for(os.environ.get("GATE_IAC_KIND") or "terraform", source_dir,
                            os.environ.get("GATE_IAC_FILE") or "", os.environ.get("GATE_IAC_SNAPSHOT") or "")

    blocking = blocking_findings(report)
    # annotation_for reports whether it anchored, rather than this counting "file=" in the
    # rendered string: that re-parse was provider-specific (it split on "::", which the GitLab
    # plain-text form does not contain) and turned a real BLOCKED verdict into a TOOL ERROR.
    rendered = [annotation_for(f, resolver) for f in blocking]
    lines = [line for line, _ in rendered]
    anchored = sum(1 for _, is_anchored in rendered if is_anchored)

    enriched = enrich_sarif(sarif, resolver) if isinstance(sarif, dict) else 0

    report_path = write_document(os.environ["GATE_REPORT_PATH"], doc.get("report"), redact)
    sarif_path = write_document(os.environ["GATE_SARIF_PATH"], sarif, redact)

    # The console text is the SERVER's rendering, reproduced byte for byte. Each file gets the final
    # pass on its exact text.
    console = doc.get("console")
    with open(os.environ["GATE_CONSOLE"], "w") as fh:
        if isinstance(console, str) and console:
            fh.write(redact.text(console if console.endswith("\n") else console + "\n"))

    with open(os.environ["GATE_ANNOTATIONS"], "w") as fh:
        fh.write(redact.text("".join(line + "\n" for line in lines)))

    # THE VERDICT IS THE SERVER'S and this client refuses to invent one. A COMPLETE response with
    # no verdict, no usable exit_code, or a verdict that contradicts its own exit_code is
    # malformed: fail closed rather than default to zero.
    verdict = doc.get("verdict")
    verdict = verdict.strip().upper() if isinstance(verdict, str) else ""
    exit_code = coerce_int(doc.get("exit_code"))

    if verdict not in ("PASS", "BLOCKED"):
        refuse("COMPLETE response carried verdict {0!r}, expected PASS or BLOCKED".format(doc.get("verdict")))
    if exit_code is None:
        refuse("COMPLETE response carried no numeric exit_code")
    if exit_code not in (0, 1, 2):
        refuse("COMPLETE response carried exit_code {0!r}, outside the frozen 0/1/2 contract".format(exit_code))
    if (verdict == "PASS") != (exit_code == 0):
        refuse("COMPLETE response is self-contradictory: verdict {0} with exit_code {1}".format(verdict, exit_code))

    blocked_count = coerce_int(doc.get("blocked_count"))
    if blocked_count is None:
        decision = report.get("decision")
        if isinstance(decision, dict) and isinstance(decision.get("blocked_by"), list):
            blocked_count = len(decision["blocked_by"])
    findings_count = coerce_int(doc.get("findings_count"))
    if findings_count is None and isinstance(report.get("findings"), list):
        findings_count = len(report["findings"])

    # Sourced by gate.sh, so every value goes through shlex.quote: a path can contain anything (a
    # quote, $(...), a newline), and the shell must read it back as that string and nothing more.
    summary = (
        ("verdict", verdict),
        ("exit_code", exit_code),
        ("blocked_count", blocked_count if blocked_count is not None else len(blocking)),
        ("findings_count", findings_count if findings_count is not None else ""),
        ("annotation_count", len(lines)),
        ("anchored_count", anchored),
        ("sarif_enriched_count", enriched),
        ("report_path", report_path or ""),
        ("sarif_path", sarif_path or ""),
    )
    with open(os.environ["GATE_SUMMARY"], "w") as fh:
        for name, value in summary:
            fh.write("{0}={1}\n".format(name, shlex.quote(str(value))))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--redact"]:
        redact_file(sys.argv[2])
    elif sys.argv[1:] == ["--redact-text"]:
        redact_stream(sys.stdin.buffer, sys.stdout.buffer)
    elif sys.argv[1:] == ["--check-credentials"]:
        sys.exit(check_credentials(os.environ))
    else:
        main()
