"""Offline tests for the client's output and transport boundaries.

gate.sh runs as a subprocess against tests/stub.py (127.0.0.1, random port). Standard library
only. Run from the repository root:

    python3 -m unittest discover -s tests -v

Four boundaries: the verdict summary gate.sh sources is data, not shell; text the client did not
write cannot issue GitHub workflow commands; credentials and plans go only to https (or to a
loopback host over http); and the credentials the client holds never reach its output, which the
intake contract and the final pass on every whole record (gate.sh, CREDENTIALS) guarantee.
"""

import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_gate import GATE, PASS_RECORD, SCRIPTS, V1_KEY, V2_KEY, GateCase, render, stub  # noqa: E402

V2_CLIENT, V2_SECRET = V2_KEY.split(":", 1)
TOKEN = "stub-access-token"          # what the stub's token endpoint issues
PLACEHOLDER = "[REDACTED]"
PLAN = json.dumps({"format_version": "1.2", "resource_changes": []}, indent=1) + "\n"
INJECTED = "\n::error ::injected\n##[error]legacy-injected\n"
KEY_REFUSED = ("pipeline-key was refused before use. A V2 key's client_id and secret must each be at least 16 characters "
               "from A-Z a-z 0-9 . _ ~ -; a V1 key must not hold a space, line break or control character; and no key may "
               "be part of the text this action writes itself. Pass the key exactly as it was issued, with nothing around it")
TOKEN_REFUSED = ("returned an access_token this action does not accept: it must be at least 16 characters from "
                 "A-Z a-z 0-9 . _ ~ - and must not be part of the text this action writes itself")


def github_commands(text):
    """The lines GitHub would run as workflow commands, modelling its parser: a line (split at CR or
    LF) is a command when it starts with "::" after leading whitespace or holds "##[", except
    between ::stop-commands::<token> and ::<token>::. The block markers themselves are left out."""
    commands, token = [], None
    for line in re.split(r"\r\n|\r|\n", text):
        stripped = line.lstrip()
        if token is not None:
            if stripped == "::" + token + "::":
                token = None
            continue
        match = re.match(r"^::stop-commands::(.+)$", stripped)
        if match:
            token = match.group(1)
            continue
        if stripped.startswith("::") or "##[" in line:
            commands.append(line)
    return commands


def github_outputs(text):
    """Parse a GITHUB_OUTPUT file: name=value lines and name<<DELIMITER blocks."""
    outputs, lines, i = {}, text.split("\n"), 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line:
            continue
        if "<<" in line and ("=" not in line or line.index("<<") < line.index("=")):
            name, delimiter = line.split("<<", 1)
            value = []
            while lines[i] != delimiter:
                value.append(lines[i])
                i += 1
            i += 1
            outputs[name] = "\n".join(value)
        else:
            name, value = line.split("=", 1)
            outputs[name] = value
    return outputs


def decoded_strings(text):
    """The text, plus every string in it when it is JSON, decoding strings that are themselves JSON
    documents too, and every number as it would be printed: what a reader of the file can get out
    of it."""
    found, pending = [text], [text]
    while pending:
        current = pending.pop()
        try:
            node = json.loads(current)
        except (ValueError, RecursionError):
            continue
        stack = [node]
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                found.append(item)
                pending.append(item)
            elif isinstance(item, list):
                stack.extend(item)
            elif isinstance(item, dict):
                found.extend(item)
                stack.extend(item.values())
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                found.append(repr(item))
                if isinstance(item, float) and math.isfinite(item):
                    found += [str(int(item)), "%f" % item]
    return found


def escaped(text):
    """JSON text with every "stub-" written as \\u0073tub-: the same document to a JSON reader."""
    return text.replace("stub-", "\\u0073tub-")


def bracketed_lines(text):
    """(lines inside ::stop-commands:: blocks, lines outside them), markers left out."""
    inside, outside, token = [], [], None
    for line in re.split(r"\r\n|\r|\n", text):
        if token is not None:
            if line.strip() == "::" + token + "::":
                token = None
            else:
                inside.append(line)
            continue
        match = re.match(r"^::stop-commands::(.+)$", line.strip())
        if match:
            token = match.group(1)
        else:
            outside.append(line)
    return inside, outside


class SecurityCase(GateCase):
    """test_gate's harness, gating a Terraform plan unless a test names another input."""

    def setUp(self):
        super().setUp()
        self.write("plan.json", PLAN)

    def run_gate(self, server_url, key=V2_KEY, extra_env=None, **inputs):
        if "iac_kind" not in inputs:
            inputs.setdefault("plan_json", "plan.json")
        return super().run_gate(server_url, key=key, extra_env=extra_env, **inputs)

    def proxied(self, server):
        """Route any request to a host other than the stub's through the stub, so a request the
        client should never make is recorded instead of leaving the machine."""
        return {"http_proxy": server.url, "https_proxy": server.url, "no_proxy": "127.0.0.1,localhost"}

    def commands(self, proc):
        return (github_commands(proc.stdout.decode("utf-8", "replace"))
                + github_commands(proc.stderr.decode("utf-8", "replace")))

    def assert_only_own_commands(self, proc):
        """Every command GitHub would run is one of the client's own annotations."""
        for command in self.commands(proc):
            self.assertRegex(command, r"^::(error|warning|notice) title=imPAC tfgate(,file=[^:,\r\n]*,line=[0-9]+)?::")

    def assert_hidden(self, proc, values):
        """Not in stdout or stderr, and not in any file the run left in the workspace, at any level
        of JSON decoding."""
        for value in values:
            self.assertNotIn(value, proc.out)
        for directory, _, names in os.walk(self.dir):
            for name in names:
                path = os.path.join(directory, name)
                with open(path, "rb") as fh:
                    data = fh.read()
                texts = decoded_strings(data.decode("utf-8", "replace"))
                for value in values:
                    self.assertNotIn(value.encode(), data, path)
                    for text in texts:
                        self.assertNotIn(value, text, path)


# =================================================================================================
# 1. the verdict summary is data
# =================================================================================================

class SummaryIsData(SecurityCase):

    PATHS = (
        ("rep'; touch pwned-quote; '.json", "sar$(touch pwned-subst).sarif"),
        ("a\nb;c'd.json", "x`touch pwned-tick`\n$(touch pwned-newline).sarif"),
    )

    def test_report_paths_cannot_run_commands(self):
        for report_path, sarif_path in self.PATHS:
            with self.subTest(report_path=report_path):
                if os.path.exists(self.outputs):
                    os.unlink(self.outputs)
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, report_path=report_path, sarif_path=sarif_path)
                self.assertEqual(proc.returncode, 0, proc.out)
                self.assertEqual([name for name in os.listdir(self.dir) if name.startswith("pwned")], [])
                self.assertTrue(os.path.isfile(os.path.join(self.dir, report_path)))
                self.assertTrue(os.path.isfile(os.path.join(self.dir, sarif_path)))
                with open(self.outputs) as fh:
                    outputs = github_outputs(fh.read())
                self.assertEqual(outputs["report-path"], report_path)
                self.assertEqual(outputs["sarif-path"], sarif_path)
                self.assertEqual(outputs["verdict"], "PASS")
                self.assertEqual(outputs["exit-code"], "0")

    def test_blocked_verdict_still_read(self):
        finding = {"rule_id": "R", "severity": "HIGH", "blocking": True, "resource": {"address": "aws_s3_bucket.b"}}
        with stub.Stub(poll=stub.complete("BLOCKED", 1, [finding])) as server:
            proc = self.run_gate(server.url, report_path="r'$(touch pwned).json")
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "pwned")))
        self.assertIn("BLOCKED (" + stub.UID + ") — 1 blocking finding(s)", proc.out)


# =================================================================================================
# 2. workflow commands
# =================================================================================================

class WorkflowCommands(SecurityCase):

    def test_server_error_cannot_issue_a_command(self):
        routes = {("POST", "/gate/evaluations"): lambda request: (400, {"error": "bad request" + INJECTED})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        commands = self.commands(proc)
        self.assertEqual(len(commands), 1, commands)
        self.assertTrue(commands[0].startswith("::error title=imPAC tfgate::TOOL ERROR — create (POST /api/v4/gate/evaluations) "
                                               "returned HTTP 400. server said: bad request%0A::error ::injected%0A"), commands)
        self.assert_only_own_commands(proc)

    def test_failed_evaluation_reason_cannot_issue_a_command(self):
        poll = {"uid": stub.UID, "status": "FAILED", "error": "worker died\r::warning ::injected"}
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        commands = self.commands(proc)
        self.assertEqual(commands, ["::error title=imPAC tfgate::TOOL ERROR — the server reported evaluation "
                                    + stub.UID + " FAILED: worker died%0D::warning ::injected"])

    def test_console_text_cannot_issue_a_command(self):
        console = "stub console" + INJECTED + "::add-mask::x\n"
        with stub.Stub(poll=stub.complete(console=console)) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 0, proc.out)
        stdout = proc.stdout.decode()
        self.assertEqual(self.commands(proc),
                         ["::notice title=imPAC tfgate::PASS — no blocking findings (evaluation " + stub.UID + ")."])
        # Printed verbatim, inside a block that is closed before the first annotation.
        self.assertIn(console, stdout)
        token = re.search(r"^::stop-commands::([0-9a-f]{32})$", stdout, re.M).group(1)
        lines = stdout.split("\n")
        self.assertLess(lines.index("::" + token + "::"), lines.index(next(l for l in lines if l.startswith("::notice"))))
        self.assertLess(lines.index("::stop-commands::" + token), lines.index("::error ::injected"))

    def test_server_uid_cannot_issue_a_command(self):
        uid = "ev" + INJECTED
        routes = {("POST", "/gate/evaluations"): lambda request: (200, {"data": {"uid": uid, "upload_url": server.url + "/upload/" + stub.UID}})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertEqual(len(self.commands(proc)), 1, self.commands(proc))
        self.assert_only_own_commands(proc)

    def test_render_stderr_cannot_issue_a_command(self):
        poll = stub.complete()
        poll["verdict"] = "MAYBE ##[error]legacy-injected"
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("MALFORMED:COMPLETE response carried verdict", proc.out)
        self.assertEqual(len(self.commands(proc)), 1, self.commands(proc))
        self.assert_only_own_commands(proc)

    def test_fixed_lines_are_printed_as_they_are(self):
        # Only text the client did not write is bracketed: the fixed progress lines are not.
        with stub.Stub() as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 0, proc.out)
        inside, outside = bracketed_lines(proc.stderr.decode())
        self.assertIn("imPAC tfgate: plan uploaded", outside)
        self.assertIn("imPAC tfgate: evaluation dispatched, waiting for the verdict", outside)
        self.assertIn("imPAC tfgate: PASS (" + stub.UID + ")", inside)
        self.assertIn("imPAC tfgate: evaluation " + stub.UID + " created", inside)
        proc = self.run_gate("")
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertNotIn("stop-commands", proc.out)

    def test_fixed_lines_carry_no_outside_text(self):
        # A log_fixed or die_fixed line is printed with command processing on, so it may only
        # interpolate values the script has validated itself.
        validated = {"1", "code", "PLAN_SIZE", "MAX_PLAN_BYTES", "STATUS", "IAC_KIND", "annotation_count"}
        with open(GATE) as fh:
            source = fh.read()
        calls = re.findall(r'(?:log_fixed|die_fixed) "(.*)"', source)
        self.assertGreater(len(calls), 10, calls)
        for call in calls:
            self.assertNotIn("$(", call)
            self.assertLessEqual(set(re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*|[0-9])", call)), validated, call)
        # need's $1 is the command name and refuse_for_kind's the input name, both written by the
        # script; IAC_KIND is checked against the five kinds before any line uses it.
        self.assertEqual(re.findall(r"^need (.*)$", source, re.M), ["curl", "python3"])
        self.assertLessEqual(set(re.findall(r"^\s*refuse_for_kind (\S+) ", source, re.M)),
                             {"cfn-parameters", "aws-account", "aws-region", "aws-partition"})
        self.assertLess(source.index('case "$IAC_KIND" in\n    terraform|cloudformation-template|'),
                        source.index("${IAC_KIND}"))

    def test_one_escaping_rule(self):
        # gate.sh's annotation of an input value equals render.py's formatter applied to the same text.
        value = "x%25 \r\n::error ::injected\r%"
        message = "TOOL ERROR — block-on must be one of critical|high|medium|low, got '{0}'".format(value)
        proc = self.run_gate("http://127.0.0.1:9", block_on=value)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("::error title=imPAC tfgate::" + render.escape_data(message) + "\n", proc.stdout.decode())
        self.assert_only_own_commands(proc)
        proc = self.run_gate("http://127.0.0.1:9", block_on=value, extra_env={"GITLAB_CI": "true",
                                                                         "INPUT_DOTENV_PATH": os.path.join(self.dir, "gate.env")})
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("imPAC tfgate [error]: " + render.single_line(message) + "\n", proc.stdout.decode())
        self.assertNotIn("\n::error ::injected", proc.stdout.decode())

    def test_gitlab_annotations_are_one_line(self):
        routes = {("POST", "/gate/evaluations"): lambda request: (400, {"error": "bad request" + INJECTED})}
        dotenv = os.path.join(self.dir, "gate.env")
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url, extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv})
        self.assertEqual(proc.returncode, 2, proc.out)
        errors = [line for line in proc.stdout.decode().split("\n") if line.startswith("imPAC tfgate [error]")]
        self.assertEqual(errors, ["imPAC tfgate [error]: TOOL ERROR — create (POST /api/v4/gate/evaluations) returned "
                                  "HTTP 400. server said: bad request ::error ::injected ##[error]legacy-injected"])
        # No workflow commands on GitLab: the log line is printed as it is.
        self.assertNotIn("stop-commands", proc.out)

    def test_render_gitlab_annotation_is_one_line(self):
        finding = {"rule_id": "R\n::error ::injected", "severity": "HIGH", "blocking": True,
                   "resource": {"address": "aws_s3_bucket.b"}, "observed": {"acl": "a\r\nb"}}
        dotenv = os.path.join(self.dir, "gate.env")
        with stub.Stub(poll=stub.complete("BLOCKED", 1, [finding])) as server:
            proc = self.run_gate(server.url, extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv})
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assertIn("imPAC tfgate [error]: R ::error ::injected [HIGH] -- on aws_s3_bucket.b -- observed acl = a b", proc.out)


class IacInputs(SecurityCase):
    """The non-Terraform kinds add callers of the same sinks: the rejected kind, the input file's
    name and the template warning."""

    TEMPLATE = "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n"

    def template_run(self, iac_file, address):
        self.write(iac_file, self.TEMPLATE)
        poll = stub.complete("BLOCKED", 1, [{"rule_id": "R", "severity": "HIGH", "blocking": True,
                                             "resource": {"address": address}}])
        with stub.Stub(poll=poll) as server:
            return self.run_gate(server.url, iac_kind="cloudformation-template", iac_file=iac_file,
                                 aws_account="111122223333", aws_region="us-east-1")

    def test_rejected_kind_cannot_issue_a_command(self):
        proc = self.run_gate("http://127.0.0.1:9", iac_kind="terraform" + INJECTED, iac_file="t.yaml")
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertEqual(len(self.commands(proc)), 1, self.commands(proc))
        self.assertIn("got 'terraform%0A::error ::injected%0A##[error]legacy-injected%0A'", self.commands(proc)[0])
        self.assert_only_own_commands(proc)

    def test_input_file_names_cannot_issue_commands(self):
        name = "t" + INJECTED + ".yaml"
        for address, expected in (("Bucket", "::error title=imPAC tfgate,file="), ("Missing", "::warning title=imPAC tfgate::")):
            with self.subTest(address=address):
                proc = self.template_run(name, address)
                self.assertEqual(proc.returncode, 1, proc.out)
                self.assertTrue(any(c.startswith(expected) for c in self.commands(proc)), self.commands(proc))
                self.assert_only_own_commands(proc)
        proc = self.run_gate("http://127.0.0.1:9", iac_kind="pulumi-stack", iac_file="absent" + INJECTED)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("does not exist", self.commands(proc)[0])
        self.assert_only_own_commands(proc)


# =================================================================================================
# 3. URLs
# =================================================================================================

class Urls(SecurityCase):

    def test_token_url_with_userinfo_is_refused_before_any_request(self):
        with stub.Stub() as server:
            proc = self.run_gate(server.url, token_url="http://localhost:80@attacker.example/token",
                                 extra_env=self.proxied(server))
            self.assertEqual(server.requests, [])
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("TOOL ERROR — token-url must not carry a user name or password", proc.out)

    def test_token_urls_refused(self):
        for url in ("http://127.0.0.1.attacker.example/token", "http://[::1]@attacker.example/token",
                    "http://attacker.example/token", "HTTP://attacker.example/token", "ftp://127.0.0.1/token",
                    "http://localhost\\@attacker.example/token", "http://localhost /token",
                    "http://localħhost/token", "//attacker.example/token", "http://127.0.0.1:99999/token"):
            with self.subTest(url=url):
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, token_url=url, extra_env=self.proxied(server))
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("TOOL ERROR — token-url ", proc.out)

    def test_http_api_url_to_another_host_is_refused(self):
        for key in (V2_KEY, V1_KEY):
            with self.subTest(key=key):
                with stub.Stub() as server:
                    proc = self.run_gate("http://gate.example", key=key, extra_env=self.proxied(server))
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("TOOL ERROR — api-url must be https:// (plain http is only allowed to localhost, "
                              "127.0.0.1 or [::1]), got 'http://gate.example'", proc.out)

    def test_api_url_with_userinfo_is_refused_and_not_printed(self):
        with stub.Stub() as server:
            proc = self.run_gate("https://user:pw-in-url@gate.example", extra_env=self.proxied(server))
            self.assertEqual(server.requests, [])
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("TOOL ERROR — api-url must not carry a user name or password", proc.out)
        self.assertNotIn("pw-in-url", proc.out)

    def test_malformed_authority_is_refused_without_echo(self):
        # A URL that does not parse, or carries a password, is never echoed; nothing is sent.
        for url in ("https://user:pw-in-url@gate.example:bad", "https://user:pw-in-url@[gate.example",
                    "https://user:pw-in-url@gate.example:99999", "https://gate.example:pw-in-url",
                    "https://[::1]:pw-in-url/", "https://user:pw-in-url@", "https://user:pw-in-url@h@st:x",
                    # No host part, so the user name and password are not in the netloc.
                    "https:user:pw-in-url@gate.example", "https:/user:pw-in-url@gate.example",
                    "user:pw-in-url@gate.example", "https:///user:pw-in-url@gate.example", "pw-in-url"):
            for name in ("api-url", "token-url"):
                with self.subTest(url=url, input=name):
                    with stub.Stub() as server:
                        if name == "api-url":
                            proc = self.run_gate(url, extra_env=self.proxied(server))
                        else:
                            proc = self.run_gate(server.url, token_url=url, extra_env=self.proxied(server))
                        self.assertEqual(server.requests, [])
                    self.assertEqual(proc.returncode, 2, proc.out)
                    self.assertRegex(proc.out, "TOOL ERROR — " + name + " (is not a valid URL|must not carry a user name or password|must be https://)")
                    self.assertNotIn("pw-in-url", proc.out)
                    with open(self.outputs) as fh:
                        self.assertNotIn("pw-in-url", fh.read())

    def test_upload_url_that_is_not_https_is_refused(self):
        upload = "http://uploads.example/upload/" + stub.UID + "?X-Amz-Signature=sig-in-url"
        routes = {("POST", "/gate/evaluations"): lambda request: (200, {"data": {"uid": stub.UID, "upload_url": upload}})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url, extra_env=self.proxied(server))
            paths = [(r["method"], r["path"]) for r in server.requests]
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertEqual(paths, [("POST", stub.TOKEN_PATH), ("POST", "/api/v4/gate/evaluations")])
        self.assertIn("TOOL ERROR — the upload_url returned by create must be https:// (plain http is only allowed "
                      "to localhost, 127.0.0.1 or [::1]); the plan was not uploaded", proc.out)
        self.assertNotIn("sig-in-url", proc.out)


# =================================================================================================
# 4. credentials never reach the output
# =================================================================================================

class Redaction(SecurityCase):

    HELD = (V2_KEY, V2_SECRET, TOKEN)


    def echo(self, request):
        """An error that quotes every credential the client sent or holds."""
        return (401, {"error": "denied: key {0}, secret {1}, header {2}".format(
            V2_KEY, V2_SECRET, request["headers"].get("Authorization"))})

    def test_server_error_echo(self):
        with stub.Stub(routes={("POST", "/gate/evaluations"): self.echo}) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("server said: denied: key [REDACTED], secret [REDACTED], header Bearer [REDACTED]", proc.out)
        self.assert_hidden(proc, self.HELD)

    def test_escaped_and_url_encoded_forms(self):
        # Only a V1 key can hold characters these encodings rewrite: a V2 key and the access token
        # are made of the characters URL and JSON encoding leave as they are (the intake contract).
        key = "s3c/r+t=1&x'\""
        url_form, repr_form = "s3c%2Fr%2Bt%3D1%26x%27%22", "s3c/r+t=1&x\\'\""
        message = "json {0}, form key={1}, repr {2}".format(key, url_form, repr_form)
        body = json.dumps({"error": message}).replace("s3c", "\\u0073\\u0033c", 1).encode()
        with stub.Stub(routes={("POST", "/gate/evaluations"): lambda request: (400, body)}) as server:
            proc = self.run_gate(server.url, key=key)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("server said: json [REDACTED], form key=[REDACTED], repr [REDACTED]", proc.out)
        self.assert_hidden(proc, (key, url_form, repr_form))

    def test_report_sarif_console_and_annotations(self):
        finding = {"rule_id": "R", "rule_name": "rule " + TOKEN, "severity": "HIGH", "blocking": True,
                   "resource": {"address": "aws_s3_bucket.b"}, "observed": {"password": V2_SECRET, V2_KEY: 1},
                   "remediation": {"text_excerpt": "rotate " + V2_KEY + " now."}}
        sarif = {"ruleId": "R", "message": {"text": "saw Bearer " + TOKEN},
                 "locations": [{"logicalLocations": [{"fullyQualifiedName": "aws_s3_bucket.b"}]}]}
        poll = stub.complete("BLOCKED", 1, [finding], [sarif], console="console " + V2_KEY + " " + TOKEN + "\n")
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assert_hidden(proc, self.HELD)
        self.assertIn("console [REDACTED] [REDACTED]\n", proc.stdout.decode())
        with open(os.path.join(self.dir, "report.json")) as fh:
            report = json.load(fh)
        self.assertEqual(report["findings"][0]["observed"], {"password": PLACEHOLDER, PLACEHOLDER: 1})
        with open(os.path.join(self.dir, "report.sarif")) as fh:
            self.assertEqual(json.load(fh)["runs"][0]["results"][0]["message"]["text"], "saw Bearer [REDACTED]")

    def test_failed_reason_echo(self):
        poll = {"uid": stub.UID, "status": "FAILED", "error": "worker saw Bearer " + TOKEN}
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("FAILED: worker saw Bearer [REDACTED]", proc.out)
        self.assert_hidden(proc, self.HELD)

    def test_upload_error_echo(self):
        routes = {("PUT", "/upload/" + stub.UID): lambda request: (403, b"<Error>" + V2_KEY.encode() + b" " + TOKEN.encode() + b"</Error>")}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("server said: <Error>[REDACTED] [REDACTED]</Error>", proc.out)
        self.assert_hidden(proc, self.HELD)

    def test_token_response_is_never_printed(self):
        # A token response the client cannot use is reported by a fixed message; nothing in it
        # reaches the output, and nothing more is sent.
        injected = "\n##[error]token-parser-injected\n::error ::token-parser-injected"
        not_a_number = "returned an expires_in that is not a number of seconds (a JSON number or a string of digits)"
        cases = (
            ({"access_token": TOKEN, "expires_in": V2_SECRET + injected}, not_a_number),
            ({"access_token": TOKEN, "expires_in": {"s": V2_SECRET}}, not_a_number),
            ({"access_token": TOKEN, "expires_in": "1.5"}, not_a_number),
            (b'{"access_token": "' + TOKEN.encode() + b'", "expires_in": NaN}', not_a_number),
            (b"not json " + V2_SECRET.encode() + injected.encode(), "returned a response that is not a JSON object"),
            ([TOKEN, V2_SECRET], "returned a response that is not a JSON object"),
            ({"access_token": {"t": V2_SECRET + injected}}, TOKEN_REFUSED),
            ({"access_token": TOKEN + "\r\nX-Injected: " + V2_SECRET, "expires_in": 300}, TOKEN_REFUSED),
            ({"expires_in": V2_SECRET + injected}, "returned no access_token"),
        )
        for payload, message in cases:
            with self.subTest(payload=payload):
                routes = {("POST", stub.TOKEN_PATH): lambda request, payload=payload: (200, payload)}
                with stub.Stub(routes=routes) as server:
                    proc = self.run_gate(server.url)
                    paths = [r["path"] for r in server.requests]
                # The leak first: a parser that crashes also fails the message check below.
                self.assertNotIn("token-parser-injected", proc.out)
                self.assertNotIn("X-Injected", proc.out)
                self.assert_hidden(proc, (V2_KEY, V2_SECRET, TOKEN))
                self.assertEqual(len(self.commands(proc)), 1, self.commands(proc))
                self.assert_only_own_commands(proc)
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertEqual(paths, [stub.TOKEN_PATH])
                self.assertIn("TOOL ERROR — the token endpoint " + message + "\n", proc.out)

    def test_token_lifetime_is_scheduled_not_refused(self):
        # Any expires_in that int() reads is accepted, as on main; only the refresh schedule is
        # bounded. A lifetime past the bound is one token for the whole run, a negative one a new
        # token before every call. The value is never printed.
        for lifetime, refresh_every_call in ((1000000001, False), ("9" * 30, False), (1e300, False), (-5, True)):
            with self.subTest(expires_in=lifetime):
                routes = {("POST", stub.TOKEN_PATH): lambda request, lifetime=lifetime: (200, {"access_token": TOKEN, "expires_in": lifetime})}
                with stub.Stub(routes=routes) as server:
                    proc = self.run_gate(server.url)
                    tokens = [r for r in server.requests if r["path"] == stub.TOKEN_PATH]
                    calls = [r for r in server.requests if "/gate/evaluations" in r["path"]]
                self.assertEqual(proc.returncode, 0, proc.out)
                if not refresh_every_call:
                    self.assertNotIn(str(lifetime), proc.out)
                self.assertEqual(len(tokens), len(calls) if refresh_every_call else 1)
                self.assertEqual(len(calls), 3)

    def encoded_poll(self):
        """A COMPLETE response whose report and SARIF are JSON documents sent as strings, with the
        credentials JSON-escaped inside them, and an escaped credential in the console."""
        finding = {"rule_id": "R", "rule_name": "rule " + TOKEN, "severity": "HIGH", "blocking": True,
                   "resource": {"address": "aws_s3_bucket.b"}, "observed": {"password": V2_SECRET},
                   "remediation": {"text_excerpt": "rotate " + V2_KEY + " now."}}
        result = {"ruleId": "R", "message": {"text": "saw Bearer " + TOKEN},
                  "locations": [{"logicalLocations": [{"fullyQualifiedName": "aws_s3_bucket.b"}]}]}
        poll = stub.complete("BLOCKED", 1, [finding], [result], console="console " + V2_KEY + "\n")
        poll["report"] = escaped(json.dumps(poll["report"]))
        poll["sarif"] = escaped(json.dumps(poll["sarif"]))
        return escaped(json.dumps({"data": poll}).replace("console stub-", "console \\u0073tub-")).encode()

    def assert_encoded_sinks_clean(self, proc, stdout):
        self.assertIn("console [REDACTED]\n", stdout)
        annotation = next(c for c in self.commands(proc) if c.startswith("::error") and "aws_s3_bucket.b" in c)
        self.assertIn("rule [REDACTED]", annotation)
        self.assertIn("password = [REDACTED]", annotation)
        with open(os.path.join(self.dir, "report.json")) as fh:
            report = json.load(fh)
        self.assertEqual(report["findings"][0]["observed"], {"password": PLACEHOLDER})
        self.assertEqual(report["findings"][0]["remediation"]["text_excerpt"], "rotate [REDACTED] now.")
        with open(os.path.join(self.dir, "report.sarif")) as fh:
            self.assertEqual(json.load(fh)["runs"][0]["results"][0]["message"]["text"], "saw Bearer [REDACTED]")

    def test_encoded_documents_are_redacted_in_every_sink(self):
        body = self.encoded_poll()
        with stub.Stub(routes={("GET", "/gate/evaluations/" + stub.UID): lambda request: (200, body)}) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assert_hidden(proc, self.HELD)
        self.assert_encoded_sinks_clean(proc, proc.stdout.decode())

    def test_render_redacts_after_its_own_decode(self):
        # render.py on its own, given a response no earlier pass has cleaned: it redacts after each
        # decode and on each file it writes.
        status = os.path.join(self.dir, "status.json")
        with open(status, "wb") as fh:
            fh.write(json.dumps(json.loads(self.encoded_poll())["data"]).encode())
        header = os.path.join(self.dir, "header")
        with open(header, "w") as fh:
            fh.write("Authorization: Bearer " + TOKEN + "\n")
        files = {name: os.path.join(self.dir, name) for name in ("report.json", "report.sarif", "console", "annotations", "summary")}
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GATE_CI": "github", "GATE_STATUS_FILE": status,
               "GATE_REPORT_PATH": files["report.json"], "GATE_SARIF_PATH": files["report.sarif"],
               "GATE_CONSOLE": files["console"], "GATE_ANNOTATIONS": files["annotations"], "GATE_SUMMARY": files["summary"],
               "GATE_REDACT_KEY": V2_KEY, "GATE_REDACT_HEADER": header}
        proc = subprocess.run([sys.executable, os.path.join(os.path.dirname(GATE), "render.py")], env=env, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for name in ("report.json", "report.sarif", "console", "annotations"):
            with open(files[name]) as fh:
                text = fh.read()
            for value in self.HELD:
                for decoded in decoded_strings(text):
                    self.assertNotIn(value, decoded, name)
        with open(files["console"]) as fh:
            self.assertEqual(fh.read(), "console [REDACTED]\n")
        with open(files["annotations"]) as fh:
            self.assertIn("password = [REDACTED]", fh.read())

    def test_encoded_echo_in_the_log_and_the_uid(self):
        # A server error that is itself a JSON document with an escaped secret, and a uid with one.
        error = escaped(json.dumps({"detail": "denied " + V2_KEY}))
        with stub.Stub(routes={("POST", "/gate/evaluations"): lambda request: (400, {"error": error})}) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn('server said: {"detail": "denied [REDACTED]"}', proc.out)
        self.assertNotIn("u0073tub", proc.out)
        self.assert_hidden(proc, self.HELD)

        create = lambda request: (200, escaped(json.dumps({"data": {"uid": "ev-" + V2_SECRET,
                                                                     "upload_url": server.url + "/upload/" + stub.UID}})).encode())
        routes = {("POST", "/gate/evaluations"): create,
                  ("POST", "/start"): lambda request: (200, {"data": {"status": "REQUESTED"}}),
                  ("GET", ""): lambda request: (200, {"data": stub.complete()})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 0, proc.out)
        with open(self.outputs) as fh:
            self.assertEqual(github_outputs(fh.read())["uid"], "ev-" + PLACEHOLDER)
        self.assert_hidden(proc, self.HELD)

    def test_v1_key_echo(self):
        routes = {("POST", "/gate/evaluations"): lambda request: (401, {"error": "bad key " + request["headers"]["Authorization"]})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url, key=V1_KEY)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("server said: bad key [REDACTED]", proc.out)
        self.assert_hidden(proc, (V1_KEY,))

    def test_text_pass_leaves_no_held_value(self):
        # A placeholder beside the text around it can spell a held value; the pass repeats until
        # none is left, or withholds the whole text.
        self.assertEqual(render.Redactor(["D]x"]).text("a D]xx b"), "a [REDACTE[REDACTED] b")
        self.assertEqual(render.Redactor(["D]x"]).text("D]xxxxxx"), PLACEHOLDER)
        self.assertEqual(render.Redactor(["s3cret"]).text("s3cret and s3cret"), "[REDACTED] and [REDACTED]")

    def test_a_value_inside_the_placeholder_stops_the_pass(self):
        # The intake contract refuses such a value; were one held anyway, the pass fails, and gate.sh
        # writes its fixed fallback instead, rather than leave the value in the text.
        for value in ("D", "REDACTED", "[REDACTED]", "ED]"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    render.Redactor([value])
                proc = subprocess.run([sys.executable, os.path.join(SCRIPTS, "render.py"), "--redact-text"],
                                      input=b"echo " + value.encode(), env={"GATE_REDACT_KEY": value}, capture_output=True)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, b"")


# A secret and an access token that are all digits: a server number in exponent, decimal or integer
# form can print as either once it is decoded and formatted. Both are below 2**53, so a float holds
# them exactly.
DIGIT_SECRET = "3141592653589793"
# The workspace is the run's HOME, and a python3 that caches bytecode under HOME would add files
# holding any short value; these runs check every file, so they ask for no cache.
QUIET_PYTHON = {"PYTHONDONTWRITEBYTECODE": "1"}
DIGIT_TOKEN = "2345678901234567"
NUMBER = "@number@"


def number_forms(digits):
    return {"exponent": digits[0] + "." + digits[1:] + "e15", "decimal": digits + ".0", "integer": digits}


def with_number(payload, number):
    """payload as JSON text, with every "@number@" string written as the number literal."""
    return json.dumps(payload).replace('"' + NUMBER + '"', number).encode()


class NumbersAfterRedaction(SecurityCase):
    """Every field a server number can arrive in, as each printed form of a held value, through
    every sink: the log, the annotations, the step outputs, report.json, report.sarif and the next
    request's URL."""

    FINDING = {"rule_id": "R", "severity": "HIGH", "blocking": True, "resource": {"address": "aws_s3_bucket.b"},
               "observed": {"port": NUMBER}}

    def scenarios(self, number, upload_url):
        """name -> (routes, expected exit code)."""
        def poll(payload):
            return {("GET", "/gate/evaluations/" + stub.UID): lambda request: (200, with_number({"data": payload}, number))}

        def complete(**fields):
            payload = stub.complete("BLOCKED", 1, [self.FINDING], [{"ruleId": "R", "properties": {"port": NUMBER}}])
            payload.update(fields)
            return payload

        report_string = json.dumps({"findings": [self.FINDING], "decision": {"blocked_by": ["R"]}}).replace('"' + NUMBER + '"', number)
        return {
            "create error body": ({("POST", "/gate/evaluations"): lambda request: (400, with_number({"detail": NUMBER}, number))}, 2),
            "upload error body": ({("PUT", "/upload/" + stub.UID): lambda request: (400, with_number({"Message": NUMBER}, number))}, 2),
            "uid": ({("POST", "/gate/evaluations"): lambda request: (200, with_number({"data": {"uid": NUMBER, "upload_url": upload_url}}, number))}, 2),
            "FAILED reason": (poll({"uid": stub.UID, "status": "FAILED", "error": NUMBER}), 2),
            "status": (poll({"uid": stub.UID, "status": NUMBER}), 2),
            "verdict": (poll(complete(verdict=NUMBER)), 2),
            "exit_code": (poll(complete(exit_code=NUMBER)), 2),
            "blocked_count, observed, report and SARIF": (poll(complete(blocked_count=NUMBER)), 1),
            "report sent as a string": (poll(complete(report=report_string, blocked_count=NUMBER)), 1),
        }

    def held(self, which):
        """(key, token route, the digits) for an all-digit secret or an all-digit access token."""
        if which == "secret":
            return V2_CLIENT + ":" + DIGIT_SECRET, {}, DIGIT_SECRET
        return V2_KEY, {("POST", stub.TOKEN_PATH): lambda request: (200, {"access_token": DIGIT_TOKEN, "expires_in": 300})}, DIGIT_TOKEN

    def run_numeric(self, which, routes_for, extra_env=None):
        key, token_route, digits = self.held(which)
        self.setUp()    # a fresh workspace for each run
        with stub.Stub() as server:
            server.routes.update(token_route)
            server.routes.update(routes_for(server.url + "/upload/" + stub.UID))
            proc = self.run_gate(server.url, key=key, extra_env=dict(QUIET_PYTHON, **(extra_env or {})))
            paths = [r["path"] for r in server.requests if r["path"] != stub.TOKEN_PATH]
        self.assert_hidden(proc, (digits,))
        for path in paths:
            self.assertNotIn(digits, path)
        return proc

    def test_server_numbers_never_print_a_held_value(self):
        for which in ("secret", "token"):
            digits = self.held(which)[2]
            for form, number in number_forms(digits).items():
                for name in self.scenarios(number, "").keys():
                    with self.subTest(held=which, form=form, field=name):
                        proc = self.run_numeric(which, lambda url: self.scenarios(number, url)[name][0])
                        self.assertEqual(proc.returncode, self.scenarios(number, "")[name][1], proc.out)
                        if name.startswith("blocked_count") or name.startswith("report"):
                            # The number is not a count: the blocked count is the client's own.
                            self.assertIn("BLOCKED (" + stub.UID + ") — 1 blocking finding(s)", proc.out)
                            with open(self.outputs) as fh:
                                self.assertEqual(github_outputs(fh.read())["blocked-count"], "1")
                            with open(os.path.join(self.dir, "report.json")) as fh:
                                self.assertEqual(json.load(fh)["findings"][0]["observed"], {"port": PLACEHOLDER})
                            with open(os.path.join(self.dir, "report.sarif")) as fh:
                                json.load(fh)

    def test_gitlab_dotenv(self):
        for which in ("secret", "token"):
            digits = self.held(which)[2]
            for form, number in number_forms(digits).items():
                with self.subTest(held=which, form=form):
                    name = "blocked_count, observed, report and SARIF"
                    proc = self.run_numeric(which, lambda url: self.scenarios(number, url)[name][0],
                                            extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": "gate.env"})
                    self.assertEqual(proc.returncode, 1, proc.out)
                    with open(os.path.join(self.dir, "gate.env")) as fh:
                        self.assertIn("GATE_BLOCKED_COUNT=1\n", fh.read())

    def test_counts_int_reads_from_a_string(self):
        # int() reads "3_141592653589793" and full-width digits as the number they spell, so the
        # count is only formatted into the held value after every decode: the final pass is what
        # keeps it out of the log and the outputs.
        for which in ("secret", "token"):
            digits = self.held(which)[2]
            for text in (digits[0] + "_" + digits[1:], "".join(chr(0xFF10 + int(d)) for d in digits)):
                with self.subTest(held=which, blocked_count=text):
                    payload = stub.complete("BLOCKED", 1, [{"rule_id": "R", "severity": "HIGH", "blocking": True,
                                                            "resource": {"address": "aws_s3_bucket.b"}}])
                    payload["blocked_count"] = text
                    proc = self.run_numeric(which, lambda url: {("GET", "/gate/evaluations/" + stub.UID): lambda request: (200, {"data": payload})})
                    # The final pass changes the blocked-count record, so it is withheld, visibly, with
                    # every other output, and the step exits 2 with no verdict.
                    self.assertEqual(proc.returncode, 2, proc.out)
                    self.assertFalse(os.path.exists(self.outputs))
                    self.assertIn(WITHHELD_LINE.format("blocked-count"), proc.out)
                    self.assertIn("TOOL ERROR — " + OUTPUT_WITHHELD, proc.out)
                with self.subTest(held=which, exit_code=text):
                    payload = stub.complete("BLOCKED", 1)
                    payload["exit_code"] = text
                    proc = self.run_numeric(which, lambda url: {("GET", "/gate/evaluations/" + stub.UID): lambda request: (200, {"data": payload})})
                    self.assertEqual(proc.returncode, 2, proc.out)
                    self.assertIn("MALFORMED:COMPLETE response carried exit_code [REDACTED], outside the frozen 0/1/2 contract", proc.out)


WITHHELD_LINE = ("imPAC tfgate: step output {0} was withheld: it held a credential, could not be checked for "
                 "one, or could not be written")
OUTPUT_WITHHELD = ("a step output was withheld (named above), so this run wrote none of its step outputs, left the "
                   "outputs file as it was, and reports no verdict")

# python3 for gate.sh, as a test double: every text the final pass returns is recorded, one file
# each, and a text that starts with $SHIM_FAIL (when it is set; "" fails every one) fails the pass.
# Everything else runs as it is.
PYTHON_SHIM = """#!{python}
import os, subprocess, sys
real = {python!r}
if os.environ.get("SHIM_ARGV"):
    with open(os.environ["SHIM_ARGV"], "a") as fh:
        fh.write(" ".join(sys.argv[1:2]) + "\\n")
if sys.argv[-1:] == ["--redact-text"]:
    data = sys.stdin.buffer.read()
    fail = os.environ.get("SHIM_FAIL")
    if fail is not None and data.startswith(fail.encode()):
        sys.exit(1)
    done = subprocess.run([real] + sys.argv[1:], input=data, stdout=subprocess.PIPE)
    log = os.environ["SHIM_LOG"]
    with open(os.path.join(log, "%05d" % len(os.listdir(log))), "wb") as fh:
        fh.write(done.stdout)
    sys.stdout.buffer.write(done.stdout)
    sys.exit(done.returncode)
os.execv(real, [real] + sys.argv[1:])
"""

# Read by the bash that runs gate.sh before the script itself ($BASH_ENV): a DEBUG trap that sets a
# file-size limit, in blocks of 1024 bytes, at the moment gate.sh is about to run {command}, so only
# what is written from then on meets the limit. {ignore} is the command that makes a write past the
# limit return an error, as a write to a full disk does; without it the signal ends the writing
# process.
SIZE_LIMIT = """set -o functrace
trap 'if [ "$BASH_COMMAND" = {command} ]; then trap - DEBUG; set +o functrace; {ignore}ulimit -f {blocks}; fi' DEBUG
"""

# od for gate.sh's stop-commands token, as a test double: each call prints the next line of $OD_TOKENS.
OD_SHIM = """#!/bin/sh
n=$(cat "$OD_STATE" 2>/dev/null || echo 0)
echo $((n + 1)) > "$OD_STATE"
sed -n "$((n + 1))p" "$OD_TOKENS"
"""

# mktemp for gate.sh, as a test double: it fails when its arguments match the shell pattern {refused}.
MKTEMP_SHIM = """#!/bin/sh
case "$*" in {refused}) exit 1 ;; esac
exec {mktemp} "$@"
"""

# cp for gate.sh, as a test double: `cp -p FILE NEW` copies all but the last byte and reports success.
CP_SHIM = """#!{python}
import os, sys
if sys.argv[1] != "-p":
    os.execv({cp!r}, [{cp!r}] + sys.argv[1:])
with open(sys.argv[2], "rb") as fh:
    data = fh.read()
with open(sys.argv[3], "wb") as fh:
    fh.write(data[:-1])
"""


def dotenv(text):
    """Parse a GitLab dotenv file: NAME=value lines, the last value of a name kept."""
    return dict(line.split("=", 1) for line in text.split("\n") if line)


class ShimCase(SecurityCase):

    def shim_dir(self):
        """A directory outside the workspace, first on PATH, for the test doubles."""
        path = tempfile.mkdtemp(prefix="tfgate-shim-")
        self.addCleanup(shutil.rmtree, path, True)
        return path

    def python_shim(self, fail=None):
        """(extra_env, log directory) for a run with the recording python3."""
        bindir = self.shim_dir()
        log = os.path.join(bindir, "log")
        os.mkdir(log)
        with open(os.path.join(bindir, "python3"), "w") as fh:
            fh.write(PYTHON_SHIM.format(python=sys.executable))
        os.chmod(os.path.join(bindir, "python3"), 0o755)
        env = dict(QUIET_PYTHON, PATH=bindir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"), SHIM_LOG=log)
        if fail is not None:
            env["SHIM_FAIL"] = fail
        return env, log

    def od_shim(self, tokens):
        bindir = self.shim_dir()
        with open(os.path.join(bindir, "od"), "w") as fh:
            fh.write(OD_SHIM)
        os.chmod(os.path.join(bindir, "od"), 0o755)
        with open(os.path.join(bindir, "tokens"), "w") as fh:
            fh.write("".join(token + "\n" for token in tokens))
        return {"PATH": bindir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
                "OD_TOKENS": os.path.join(bindir, "tokens"), "OD_STATE": os.path.join(bindir, "state")}

    def double(self, name, text):
        """A directory to put first on PATH, holding the test double `name`."""
        bindir = self.shim_dir()
        with open(os.path.join(bindir, name), "w") as fh:
            fh.write(text)
        os.chmod(os.path.join(bindir, name), 0o755)
        return bindir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")

    def size_limit(self, command, blocks, error=True):
        """extra_env for a run with a file-size limit from the moment gate.sh runs `command`."""
        path = os.path.join(self.shim_dir(), "limit")
        with open(path, "w") as fh:
            fh.write(SIZE_LIMIT.format(command=command, blocks=blocks, ignore='trap "" XFSZ; ' if error else ""))
        return {"BASH_ENV": path}

    def assert_whole_records(self, proc, log, files, unwritten=None):
        """Every byte of stdout, stderr and the files is a text the final pass returned, in order,
        apart from the stop-commands frames. Texts matching `unwritten` (records the pass checked
        that could not be written) need no stream."""
        texts = [self.read(os.path.join(log, name)) for name in sorted(os.listdir(log))]
        texts = [text for text in texts if not (unwritten and re.match(unwritten, text))]
        streams = {"stdout": proc.stdout, "stderr": proc.stderr}
        streams.update({name: self.read(path) for name, path in files.items()})
        for name in ("stdout", "stderr"):
            for token in set(re.findall(rb"^::stop-commands::([0-9a-f]{32})$", streams[name], re.M)):
                streams[name] = streams[name].replace(b"::stop-commands::" + token + b"\n", b"").replace(b"::" + token + b"::\n", b"")
        for text in texts:
            owners = [name for name, rest in streams.items() if text and rest.startswith(text)]
            if text:
                self.assertTrue(owners, (text, streams))
                streams[owners[0]] = streams[owners[0]][len(text):]
        self.assertEqual({name: rest for name, rest in streams.items() if rest}, {}, "written outside the final pass")


class WholeRecords(ShimCase):
    """Every byte the client writes to the job log and the step outputs went through the final pass
    as one whole record: a log line with its newline, an annotation, the console, an output with its
    name, delimiters and newline, a dotenv line. Only the ::stop-commands:: frames are written around
    the pass."""

    def test_every_sink(self):
        anchored = {"rule_id": "R", "rule_name": "rule " + V2_SECRET, "severity": "HIGH", "blocking": True,
                    "resource": {"address": "aws_s3_bucket.b"}, "observed": {"acl": V2_SECRET}}
        unanchored = dict(anchored, resource={"address": "aws_s3_bucket.missing"})
        sarif = {"ruleId": "R", "message": {"text": TOKEN}, "locations": [{"logicalLocations": [{"fullyQualifiedName": "aws_s3_bucket.b"}]}]}
        gitlab = {"GITLAB_CI": "true", "INPUT_DOTENV_PATH": os.path.join(self.dir, "gate.env")}
        rejected = {("POST", stub.TOKEN_PATH): lambda request: (401, {"error": "no"})}
        cases = (
            ("pass", {}, stub.complete(console="console " + TOKEN + "\n"), 0, {}),
            ("blocked, anchored", {}, stub.complete("BLOCKED", 1, [anchored], [sarif], console=V2_KEY), 1, {}),
            ("blocked, nothing anchored", {}, stub.complete("BLOCKED", 1, [unanchored]), 1, {}),
            ("multi-line output", {}, stub.complete(), 0, {"report_path": "r\nx.json"}),
            ("no console", {}, stub.complete(console=""), 0, {}),
            ("FAILED", {}, {"uid": stub.UID, "status": "FAILED", "error": V2_SECRET}, 2, {}),
            ("MALFORMED", {}, dict(stub.complete(), verdict=V2_SECRET), 2, {}),
            ("create error", {("POST", "/gate/evaluations"): lambda request: (400, {"error": V2_KEY})}, None, 2, {}),
            ("upload error", {("PUT", "/upload/" + stub.UID): lambda request: (403, TOKEN.encode())}, None, 2, {}),
            ("refused input", {}, None, 2, {"block_on": "never " + V2_SECRET}),
            ("token rejected", rejected, None, 2, {}),
            ("key refused", {}, None, 2, {"key": V2_CLIENT + ":short"}),
            ("access token refused", {("POST", stub.TOKEN_PATH): lambda request: (200, {"access_token": "=", "expires_in": 300})}, None, 2, {}),
            ("unknown ci-provider", {}, None, 2, {"ci_provider": "jenkins " + V2_SECRET}),
            ("gitlab blocked", {}, stub.complete("BLOCKED", 1, [anchored, unanchored], [sarif], console=V2_KEY), 1, {"extra_env": gitlab}),
            ("gitlab error", {("POST", "/gate/evaluations"): lambda request: (400, {"error": V2_KEY})}, None, 2, {"extra_env": gitlab}),
            ("gitlab refused input", {}, None, 2, {"block_on": "never", "extra_env": gitlab}),
        )
        for name, routes, poll, code, inputs in cases:
            with self.subTest(name):
                self.setUp()
                with open(os.path.join(self.dir, "main.tf"), "w") as fh:
                    fh.write('resource "aws_s3_bucket" "b" {}\n')
                inputs = dict(inputs)
                env, log = self.python_shim()
                env.update(inputs.pop("extra_env", None) or {})
                if "GITLAB_CI" in env:
                    env["INPUT_DOTENV_PATH"] = os.path.join(self.dir, "gate.env")
                key = inputs.pop("key", V2_KEY)
                with stub.Stub(poll=poll, routes=routes) as server:
                    proc = self.run_gate(server.url, key=key, extra_env=env, **inputs)
                self.assertEqual(proc.returncode, code, proc.out)
                self.assert_hidden(proc, (V2_SECRET, TOKEN))
                self.assert_whole_records(proc, log, {"outputs": self.outputs, "dotenv": os.path.join(self.dir, "gate.env")})


    def test_iac_sinks(self):
        # The sinks the other kinds add: the input file's name in the log and in an anchored
        # annotation, the template warning, and the rejected kind.
        name = "t " + V2_SECRET + ".yaml"
        for address in ("Bucket", "Missing"):
            with self.subTest(address=address):
                self.setUp()
                self.write(name, IacInputs.TEMPLATE)
                env, log = self.python_shim()
                poll = stub.complete("BLOCKED", 1, [{"rule_id": "R", "severity": "HIGH", "blocking": True,
                                                     "resource": {"address": address}}])
                with stub.Stub(poll=poll) as server:
                    proc = self.run_gate(server.url, extra_env=env, iac_kind="cloudformation-template", iac_file=name,
                                         aws_account="111122223333", aws_region="us-east-1")
                self.assertEqual(proc.returncode, 1, proc.out)
                self.assertIn("t [REDACTED].yaml", proc.out)
                self.assert_hidden(proc, (V2_SECRET, TOKEN))
                self.assert_whole_records(proc, log, {"outputs": self.outputs})
        with self.subTest("rejected kind"):
            self.setUp()
            env, log = self.python_shim()
            proc = self.run_gate("http://127.0.0.1:9", extra_env=env, iac_kind="never " + V2_SECRET, iac_file=name)
            self.assertEqual(proc.returncode, 2, proc.out)
            self.assertIn("got 'never [REDACTED]'", proc.out)
            self.assert_whole_records(proc, log, {"outputs": self.outputs})


class TextRebuiltOnTheWay(SecurityCase):
    """A held value no response held, spelled by what the client does to the text after the last
    decode, is caught by the final pass where it would be written."""

    def test_text_rebuilt_by_rendering(self):
        # render.py upper-cases the severity, so an annotation can spell an upper-case access token
        # though no response held it. (A key spelled by joining an observed key and value with
        # " = " is no longer possible: the contract keeps spaces and "=" out of every V2 secret.)
        token = "STUB-ACCESS-TOKEN-UPPER"
        finding = {"rule_id": "R", "severity": token.lower(), "blocking": True,
                   "resource": {"address": "aws_s3_bucket.b"}}
        routes = {("POST", stub.TOKEN_PATH): lambda request: (200, {"access_token": token, "expires_in": 300})}
        with stub.Stub(poll=stub.complete("BLOCKED", 1, [finding]), routes=routes) as server:
            proc = self.run_gate(server.url, extra_env=QUIET_PYTHON)
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assert_hidden(proc, (token,))
        self.assertIn("::error title=imPAC tfgate::R [[REDACTED]] -- on aws_s3_bucket.b", proc.out)

    def test_text_escaped_for_an_annotation(self):
        # A V1 key may hold "%". The annotation escapes "%" in the server's text as "%25", so a body
        # "stub-v1-a%b" is written as "stub-v1-a%25b", the key itself, though no response held it.
        key = "stub-v1-a%25b"
        with stub.Stub(routes={("POST", "/gate/evaluations"): lambda request: (400, b"stub-v1-a%b")}) as server:
            proc = self.run_gate(server.url, key=key)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assert_hidden(proc, (key,))
        self.assertIn("::error title=imPAC tfgate::TOOL ERROR — create (POST /it/v3/gate/evaluations) returned HTTP 400. "
                      "server said: [REDACTED]\n", proc.out)


class NothingRaw(ShimCase):
    """No diagnostic of a command gate.sh runs is written raw: each one is discarded or goes through
    the final pass, so an input value it would name (a path, a number) cannot carry a key past it."""

    def test_an_output_that_cannot_be_written(self):
        # The output file's directory does not exist, and its path holds the secret: the "No such
        # file or directory" message of the command that makes the new file would print it.
        for provider in ("github", "gitlab"):
            with self.subTest(provider=provider):
                self.setUp()
                env, log = self.python_shim()
                path = os.path.join(self.dir, "missing", "out-" + V2_SECRET)
                env.update({"GITLAB_CI": "true", "INPUT_DOTENV_PATH": path} if provider == "gitlab" else {"GITHUB_OUTPUT": path})
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env=env)
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn(WITHHELD_LINE.format("verdict"), proc.out)
                self.assertIn("TOOL ERROR — " + OUTPUT_WITHHELD, proc.out)
                self.assertNotIn("No such file", proc.out)
                self.assert_hidden(proc, (V2_SECRET,))
                self.assert_whole_records(proc, log, {}, unwritten=rb"(GATE_[A-Z_]+|[a-z-]+)(=|<<ghadelimiter_)")

    def test_a_key_that_cannot_be_staged_does_not_reach_the_log(self):
        # No byte can be written to a file from the moment the V2 key is staged for the token
        # request (a file-size limit of 0; a full disk fails the same write). The parts of the key
        # that write left unwritten must not turn up in the log, and nor may the outputs that
        # cannot be published after it: stdout is the one annotation.
        for provider in ("github", "gitlab"):
            with self.subTest(provider=provider):
                self.setUp()
                env = self.size_limit("ensure_token", 0)
                if provider == "gitlab":
                    env.update({"GITLAB_CI": "true", "INPUT_DOTENV_PATH": os.path.join(self.dir, "gate.env")})
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env=env)
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                annotation = "imPAC tfgate [error]: " if provider == "gitlab" else "::error title=imPAC tfgate::"
                self.assertEqual(proc.stdout.decode(),
                                 annotation + "TOOL ERROR — could not stage the pipeline key for the token request\n")
                self.assert_hidden(proc, (V2_SECRET, V2_CLIENT))

    def test_a_number_float_refuses(self):
        # Digits and dots that are no number are refused before any request. Here they are also the key.
        key = "9.8.7.6.5"
        for name in ("timeout_minutes", "poll_interval_seconds"):
            with self.subTest(input=name):
                self.setUp()
                env, log = self.python_shim()
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=key, extra_env=env, **{name: key})
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("TOOL ERROR — " + name.replace("_", "-") + " must be a number, got '[REDACTED]'", proc.out)
                self.assertEqual(server.requests, [])
                self.assertNotIn("Traceback", proc.out)
                self.assert_hidden(proc, (key,))
                self.assert_whole_records(proc, log, {"outputs": self.outputs})

    def test_a_timeout_past_the_shells_integers(self):
        # The deadline overflows the shell's test, which would print it on every poll.
        env, log = self.python_shim()
        with stub.Stub() as server:
            proc = self.run_gate(server.url, extra_env=env, timeout_minutes="1" + "0" * 20)
        self.assertEqual(proc.returncode, 0, proc.out)
        self.assertNotIn("integer expression", proc.out)
        self.assert_whole_records(proc, log, {"outputs": self.outputs})


class Withholding(ShimCase):
    """A step output the final pass changes or cannot check is withheld, and none of the run's other
    outputs is written either: a fixed line names it, and the step exits 2 whatever the verdict. A
    run writes one set of outputs, so no name is written twice. A tool error and a server exit_code
    2 still write their set, with an empty verdict and exit-code 2, except the three errors that end
    the run where it stands, which write nothing."""

    def test_a_withheld_output_fails_the_step(self):
        blocked = stub.complete("BLOCKED", 1, [{"rule_id": "R", "severity": "HIGH", "blocking": True,
                                                "resource": {"address": "aws_s3_bucket.b"}}])
        cases = (
            # (provider, the record the pass fails on, the output it names, poll, inputs)
            ("github", "blocked-count=", "blocked-count", blocked, {}),
            ("gitlab", "GATE_BLOCKED_COUNT=", "blocked-count", blocked, {}),
            ("github", "uid=", "uid", stub.complete(), {}),
            ("gitlab", "GATE_UID=", "uid", stub.complete(), {}),
            ("github", "report-path<<", "report-path", stub.complete(), {"report_path": "r\nx.json"}),
        )
        names = {"verdict", "exit-code", "report-path", "sarif-path", "blocked-count", "uid"}
        for provider, fail, output, poll, inputs in cases:
            with self.subTest(provider=provider, output=output, verdict=poll["verdict"]):
                self.setUp()
                env, _ = self.python_shim(fail=fail)
                dotenv_path = os.path.join(self.dir, "gate.env")
                if provider == "gitlab":
                    env.update({"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv_path})
                with stub.Stub(poll=poll) as server:
                    proc = self.run_gate(server.url, extra_env=env, **inputs)
                self.assertEqual(proc.returncode, 2, proc.out)
                inside, outside = bracketed_lines(proc.stderr.decode())
                self.assertIn(WITHHELD_LINE.format(output), outside)
                for other in names - {output}:
                    self.assertNotIn(WITHHELD_LINE.format(other), outside)
                self.assertIn("imPAC tfgate: TOOL ERROR — " + OUTPUT_WITHHELD, outside)
                if provider == "gitlab":
                    self.assertIn("imPAC tfgate [error]: TOOL ERROR — " + OUTPUT_WITHHELD + "\n", proc.stdout.decode())
                else:
                    self.assertIn("::error title=imPAC tfgate::TOOL ERROR — " + OUTPUT_WITHHELD, self.commands(proc))
                self.assert_only_own_commands(proc)
                # None of this run's records: neither verdict nor exit-code, nor any output the pass
                # left alone.
                self.assertEqual(self.read(dotenv_path if provider == "gitlab" else self.outputs), b"")

    def test_a_run_writes_one_set_of_outputs(self):
        # exit_code 2 from the server: the outputs say there is no verdict, and the TOOL ERROR that
        # follows writes no second verdict or exit-code.
        poll = stub.complete("BLOCKED", 2, [{"rule_id": "R", "severity": "HIGH", "blocking": True,
                                             "resource": {"address": "aws_s3_bucket.b"}}])
        for provider in ("github", "gitlab"):
            with self.subTest(provider=provider):
                self.setUp()
                dotenv_path = os.path.join(self.dir, "gate.env")
                env = dict(QUIET_PYTHON)
                if provider == "gitlab":
                    env.update({"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv_path})
                with stub.Stub(poll=poll) as server:
                    proc = self.run_gate(server.url, extra_env=env)
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("with exit_code 2", proc.out)
                text = self.read(dotenv_path if provider == "gitlab" else self.outputs).decode()
                written = [line.split("=", 1)[0] for line in text.split("\n") if line]
                self.assertEqual(len(written), 6, text)
                self.assertEqual(len(set(written)), 6, text)
                records = dotenv(text) if provider == "gitlab" else github_outputs(text)
                verdict, code = ("GATE_VERDICT", "GATE_EXIT_CODE") if provider == "gitlab" else ("verdict", "exit-code")
                self.assertEqual((records[verdict], records[code]), ("", "2"))

    def test_three_errors_exit_without_writing_outputs(self):
        # An unknown ci-provider, no random token and no temporary directory end the run where it
        # stands: unlike every other tool error, they write no verdict and no exit-code.
        cases = (
            ("unknown ci-provider jenkins (expected github or gitlab)", {"INPUT_CI_PROVIDER": "jenkins"}),
            ("could not read a random token from /dev/urandom", self.od_shim([])),
            ("could not create a temporary directory",
             {"PATH": self.double("mktemp", MKTEMP_SHIM.format(mktemp=shutil.which("mktemp"), refused="-d"))}),
        )
        for message, env in cases:
            with self.subTest(error=message):
                self.setUp()
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env=env)
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("::error title=imPAC tfgate::TOOL ERROR — " + message + "\n", proc.stdout.decode())
                self.assertFalse(os.path.exists(self.outputs))
                self.assertNotIn("was withheld", proc.out)

    def test_text_written_when_the_pass_cannot_run_is_the_actions_own(self):
        # With the final pass failing on every record, what is written is the frames and the fixed
        # lines written in its place. Split at whitespace and ":" (no credential holds either: a
        # colon makes a key V2, whose parts and tokens are A-Z a-z 0-9 . _ ~ - only), every word of
        # it is text the intake contract refuses as a credential, so none can be a held one.
        anchored = {"rule_id": "R", "severity": "HIGH", "blocking": True, "resource": {"address": "aws_s3_bucket.b"}}
        unanchored = dict(anchored, resource={"address": "aws_s3_bucket.missing"})
        runs = (
            ("PASS (a notice)", stub.complete(), {}),
            ("BLOCKED, anchored (an error)", stub.complete("BLOCKED", 1, [anchored]), {}),
            ("BLOCKED, nothing anchored (a warning)", stub.complete("BLOCKED", 1, [unanchored]), {}),
            ("FAILED", {"uid": stub.UID, "status": "FAILED", "error": "x"}, {}),
            ("multi-line output", stub.complete(), {"report_path": "r\nx.json"}),
        )
        words = 0
        for provider in ("github", "gitlab"):
            for name, poll, inputs in runs:
                with self.subTest(provider=provider, run=name):
                    self.setUp()
                    with open(os.path.join(self.dir, "main.tf"), "w") as fh:
                        fh.write('resource "aws_s3_bucket" "b" {}\n')
                    env, _ = self.python_shim(fail="")
                    dotenv_path = os.path.join(self.dir, "gate.env")
                    if provider == "gitlab":
                        env.update({"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv_path})
                    with stub.Stub(poll=poll) as server:
                        proc = self.run_gate(server.url, extra_env=env, **inputs)
                    self.assertEqual(proc.returncode, 2, proc.out)
                    self.assertIn("a message was withheld", proc.out)
                    text = proc.out + self.read(self.outputs).decode() + self.read(dotenv_path).decode()
                    tokens = set(re.findall(r"::stop-commands::([0-9a-f]{32})", text)) or {""}
                    self.assertEqual(len(tokens), 1)
                    fixed = render.fixed_text({"GATE_CMD_TOKEN": tokens.pop()})
                    for word in set(re.split(r"[\s:]+", text)) - {""}:
                        words += 1
                        self.assertFalse(render.credential_accepted(word, False, fixed), word)
        self.assertGreater(words, 40)

    def test_dotenv_paths_named_1_and_2_are_files(self):
        for name in ("1", "2"):
            with self.subTest(dotenv_path=name):
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": name})
                self.assertEqual(proc.returncode, 0, proc.out)
                self.assertNotIn("GATE_VERDICT", proc.out)
                records = dotenv(self.read(os.path.join(self.dir, name)).decode())
                self.assertEqual((records["GATE_VERDICT"], records["GATE_EXIT_CODE"]), ("PASS", "0"))


OUTPUT_NAMES = ("verdict", "exit-code", "report-path", "sarif-path", "blocked-count", "uid")


class Publishing(ShimCase):
    """The outputs file is replaced, never appended to: its contents and the run's set go to a new
    file beside it, which is compared with what was meant and renamed over it. Anything that stops
    that leaves the outputs file byte for byte as it was, with no other file beside it, and the step
    exits 2."""

    def outputs_in_a_folder(self, provider, held=None, mode=0o640):
        """(path, extra_env): the outputs file alone in a folder of its own, holding `held`."""
        folder = os.path.join(self.dir, "published")
        os.mkdir(folder)
        path = os.path.join(folder, "outputs")
        if held is not None:
            with open(path, "wb") as fh:
                fh.write(held)
            os.chmod(path, mode)
        if provider == "gitlab":
            return path, {"GITLAB_CI": "true", "INPUT_DOTENV_PATH": path}
        return path, {"GITHUB_OUTPUT": path}

    def assert_nothing_published(self, proc, path, held):
        self.assertEqual(self.read(path), held)
        self.assertEqual(os.listdir(os.path.dirname(path)), [os.path.basename(path)])
        self.assertEqual(proc.returncode, 2, proc.out)
        for name in OUTPUT_NAMES:
            self.assertIn(WITHHELD_LINE.format(name), proc.out)
        self.assertIn("TOOL ERROR — " + OUTPUT_WITHHELD, proc.out)

    def test_the_set_follows_what_the_file_held(self):
        # Earlier records and the file's own mode are kept, the six records follow, and no other
        # file is left beside it. A file that does not exist yet gets the mode an append would have
        # created it with.
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)
        for provider in ("github", "gitlab"):
            for held in (b"earlier=1\n", None):
                with self.subTest(provider=provider, held=held):
                    self.setUp()
                    path, env = self.outputs_in_a_folder(provider, held)
                    with stub.Stub() as server:
                        proc = self.run_gate(server.url, extra_env=env)
                    self.assertEqual(proc.returncode, 0, proc.out)
                    text = self.read(path)
                    self.assertEqual(text[:len(held or b"")], held or b"")
                    added = text[len(held or b""):].decode()
                    records = dotenv(added) if provider == "gitlab" else github_outputs(added)
                    self.assertEqual(len(records), 6, added)
                    verdict, code = ("GATE_VERDICT", "GATE_EXIT_CODE") if provider == "gitlab" else ("verdict", "exit-code")
                    self.assertEqual((records[verdict], records[code]), ("PASS", "0"))
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644 if held is None else 0o640)
                    self.assertEqual(os.listdir(os.path.dirname(path)), [os.path.basename(path)])

    def test_a_write_that_stops_part_way_leaves_the_file_as_it_was(self):
        # A file-size limit of 1024 bytes from the moment the outputs are published, and a set
        # longer than that (two long report paths). An append would stop part-way and leave the
        # earlier record, then a PASS verdict and a 0 exit code, then a cut path, on a run that
        # exits 2. With no limit the same run passes and publishes the whole set.
        deep = "/".join(("a" * 200, "b" * 200, "c" * 180))
        paths = {"report_path": deep + "/report.json", "sarif_path": deep + "/report.sarif"}
        for provider in ("github", "gitlab"):
            for limit in ("an error", "a signal", None):
                with self.subTest(provider=provider, the_limit_is=limit):
                    self.setUp()
                    held = b"EARLIER=1\n" if provider == "gitlab" else b"earlier=1\n"
                    path, env = self.outputs_in_a_folder(provider, held)
                    shim, log = self.python_shim()
                    env.update(shim)
                    if limit:
                        env.update(self.size_limit("write_outputs", 1, error=limit == "an error"))
                    with stub.Stub() as server:
                        proc = self.run_gate(server.url, extra_env=env, **paths)
                    checked = [self.read(os.path.join(log, name)) for name in sorted(os.listdir(log))]
                    records = b"".join(text for text in checked if re.match(rb"(GATE_[A-Z_]+|[a-z-]+)=", text))
                    self.assertGreater(len(held + records), 1024)
                    self.assertIsNotNone(PASS_RECORD.search(records[:1024 - len(held)]))
                    if limit is None:
                        self.assertEqual(proc.returncode, 0, proc.out)
                        self.assertEqual(self.read(path), held + records)
                        continue
                    self.assert_nothing_published(proc, path, held)
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
                    # Nothing the shell or a command said of the failure reached the log.
                    self.assert_whole_records(proc, log, {}, unwritten=rb"(GATE_[A-Z_]+|[a-z-]+)=")

    def test_nothing_is_appended_when_no_new_file_can_be_made(self):
        # The new file cannot be made beside the outputs file, which could still be appended to:
        # mktemp fails for that folder (a test double), or the folder is read-only (a real one,
        # which only stops a user who is not root).
        cases = ["mktemp fails"] + (["read-only folder"] if os.geteuid() else [])
        for provider in ("github", "gitlab"):
            for case in cases:
                with self.subTest(provider=provider, case=case):
                    self.setUp()
                    held = b"earlier=1\n"
                    path, env = self.outputs_in_a_folder(provider, held, 0o644)
                    if case == "mktemp fails":
                        # Every name in the outputs file's folder, and no other.
                        env["PATH"] = self.double("mktemp", MKTEMP_SHIM.format(mktemp=shutil.which("mktemp"),
                                                                               refused='"$MKTEMP_REFUSED"/*'))
                        env["MKTEMP_REFUSED"] = os.path.dirname(path)
                    else:
                        os.chmod(os.path.dirname(path), 0o555)
                        self.addCleanup(os.chmod, os.path.dirname(path), 0o755)
                    with stub.Stub() as server:
                        proc = self.run_gate(server.url, extra_env=env)
                    self.assert_nothing_published(proc, path, held)

    def test_a_copy_that_comes_up_short_is_not_renamed_into_place(self):
        # The copy of what the file held loses its last byte and reports success (a test double):
        # only the comparison with what was meant can tell.
        for provider in ("github", "gitlab"):
            with self.subTest(provider=provider):
                self.setUp()
                held = b"earlier=1\n"
                path, env = self.outputs_in_a_folder(provider, held)
                env["PATH"] = self.double("cp", CP_SHIM.format(python=sys.executable, cp=shutil.which("cp")))
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env=env)
                self.assert_nothing_published(proc, path, held)

    def test_only_a_regular_file_is_replaced(self):
        # /dev/null, the default outside Actions, keeps nothing: the run passes and it is still
        # the device.
        with stub.Stub() as server:
            proc = self.run_gate(server.url, extra_env={"GITHUB_OUTPUT": None})
        self.assertEqual(proc.returncode, 0, proc.out)
        self.assertTrue(stat.S_ISCHR(os.stat(os.devnull).st_mode))
        # A symlink, though to a file the step may write, and a directory are refused: the link,
        # its target and the directory are as they were.
        for provider in ("github", "gitlab"):
            for kind in ("symlink", "directory"):
                with self.subTest(provider=provider, kind=kind):
                    self.setUp()
                    path, env = self.outputs_in_a_folder(provider)
                    target = os.path.join(os.path.dirname(path), "target")
                    if kind == "symlink":
                        with open(target, "wb") as fh:
                            fh.write(b"earlier=1\n")
                        os.symlink(target, path)
                    else:
                        os.mkdir(path)
                    with stub.Stub() as server:
                        proc = self.run_gate(server.url, extra_env=env)
                    if kind == "symlink":
                        self.assertTrue(os.path.islink(path))
                        self.assertEqual(self.read(target), b"earlier=1\n")
                        self.assertEqual(sorted(os.listdir(os.path.dirname(path))), ["outputs", "target"])
                    else:
                        self.assertEqual(os.listdir(path), [])
                        self.assertEqual(os.listdir(os.path.dirname(path)), ["outputs"])
                    self.assertEqual(proc.returncode, 2, proc.out)
                    self.assertIn(WITHHELD_LINE.format("verdict"), proc.out)


class Isolated(ShimCase):
    """Every python3 call gate.sh makes runs with -I, so a module in the working directory or on
    PYTHONPATH is never imported in place of the standard library's."""

    def test_every_python3_call_runs_with_dash_i(self):
        with open(GATE, encoding="utf-8") as fh:
            code = "\n".join(line for line in fh.read().split("\n") if not line.lstrip().startswith("#"))
        self.assertEqual(re.findall(r'python3 (?!-I )[-"$]', code), [])
        self.assertGreaterEqual(len(re.findall(r'python3 -I [-"]', code)), 16)
        env, _ = self.python_shim()
        env["SHIM_ARGV"] = os.path.join(self.shim_dir(), "argv")
        with stub.Stub() as server:
            proc = self.run_gate(server.url, extra_env=env)
        self.assertEqual(proc.returncode, 0, proc.out)
        with open(env["SHIM_ARGV"]) as fh:
            first = fh.read().split("\n")[:-1]
        self.assertGreater(len(first), 10)
        self.assertEqual(set(first), {"-I"})

    def test_a_planted_json_module_is_not_imported(self):
        planted = self.shim_dir()
        marker = os.path.join(planted, "imported")
        source = "open({0!r}, 'w').close()\nraise ImportError('planted')\n".format(marker)
        for where in ("working directory", "PYTHONPATH"):
            with self.subTest(where=where):
                self.setUp()
                env = dict(QUIET_PYTHON)
                if where == "PYTHONPATH":
                    env["PYTHONPATH"] = planted
                with open(os.path.join(self.dir if where == "working directory" else planted, "json.py"), "w") as fh:
                    fh.write(source)
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, extra_env=env)
                self.assertFalse(os.path.exists(marker), "a planted json.py was imported")
                self.assertEqual(proc.returncode, 0, proc.out)


class Intake(ShimCase):
    """The intake contract (gate.sh, CREDENTIALS), from one table: through render.py's check and
    through the gate, for the key and for the access token. Each refused value breaks one rule."""

    # A V2 client_id or secret, or an access token.
    STRICT_REFUSED = {
        "stub-secret-012345678+": "charset",
        "stub-secret-0123456@": "charset",
        "stub-secret-01234é6789": "charset (a non-ASCII letter)",
        "stub-secret-0123456789\n": "charset (a trailing newline)",
        "stub secret 0123456789": "charset (spaces)",
        "stub-secret-0123%41": "charset (%)",
        "stub-secret-012": "length (15)",
        "GATE_REDACT_HEADER": "collision (gate.sh)",
        "CREDENTIAL_MIN_LENGTH": "collision (render.py)",
        "GATE_BLOCKED_COUNT": "collision (a dotenv name gate.sh builds)",
    }
    STRICT_ACCEPTED = ("stub-secret-0123", "impac-pipeline-0123456789abcdef", "Ab3dEf6hIj9lMn2pQr5tUv8xYz1bCd4f",
                       "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln-_~")
    V1_REFUSED = {
        "stubv1token ": "whitespace",
        "stubv1token \n": "whitespace (a space before the trailing newline)",
        "stubv1token\n ": "whitespace (a newline that is not at the end)",
        "stubv1\ntoken": "whitespace (a newline inside)",
        "stubv1\rtoken": "whitespace (a carriage return inside)",
        "\nstubv1token": "whitespace (a leading newline)",
        "stub\tv1token": "whitespace",
        "stubv1 token": "whitespace (no-break space)",
        "stubv1\x01token": "control",
        "stubv1\x7ftoken": "control",
        "REDACTED": "collision (the placeholder)",
        "D": "collision (one character of the placeholder)",
        "=": "collision",
        "report-path": "collision (an output name)",
        "GATE_BLOCKED_COUNT": "collision (a dotenv name gate.sh builds)",
    }
    V1_ACCEPTED = ("stubv1token", "s3c/r+t=1&x'\"", "stub\\v1%token", "é-v1-key")
    # Line breaks at the end of a V1 key, which gate.sh drops before the check. Main sent them on
    # the wire after the key, so the request's header block ended there.
    V1_STRIPPED = ("stubv1token\n", "stubv1token\r\n", "stubv1token\r", "stubv1token\n\n", "stubv1token\r\n\r\n")

    def check(self, key="", token=None, cmd_token=""):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GATE_REDACT_KEY": key, "GATE_CMD_TOKEN": cmd_token}
        if token is not None:
            header = os.path.join(self.dir, "header")
            with open(header, "w") as fh:
                fh.write("Authorization: Bearer " + token + "\n")
            env["GATE_REDACT_HEADER"] = header
        return subprocess.run([sys.executable, os.path.join(SCRIPTS, "render.py"), "--check-credentials"],
                              env=env, capture_output=True).returncode

    def test_the_table_through_the_check(self):
        for value, rule in self.STRICT_REFUSED.items():
            with self.subTest(value=value, rule=rule):
                self.assertEqual(self.check(V2_CLIENT + ":" + value), 3)
                if "\n" not in value:     # a client_id with a newline is the V2 form no longer
                    self.assertEqual(self.check(value + ":" + V2_SECRET), 3)
                self.assertEqual(self.check(V2_KEY, token=value), 4)
        for value in self.STRICT_ACCEPTED:
            with self.subTest(value=value):
                self.assertEqual(self.check(V2_CLIENT + ":" + value), 0)
                self.assertEqual(self.check(value + ":" + V2_SECRET), 0)
                self.assertEqual(self.check(V2_KEY, token=value), 0)
        for value, rule in self.V1_REFUSED.items():
            with self.subTest(v1=value, rule=rule):
                self.assertEqual(self.check(value), 3)
        for value in self.V1_ACCEPTED:
            with self.subTest(v1=value):
                self.assertEqual(self.check(value), 0)
        for key in ("cid:", ":" + V2_SECRET, ":"):
            with self.subTest(v2_shape=key):
                self.assertEqual(self.check(key), 5)
        # The per-run token and the delimiter built from it are part of the action's own text.
        cmd_token = "0123456789abcdef0123456789abcdef"
        for value in (cmd_token, cmd_token[3:22], "elimiter_" + cmd_token[:8]):
            with self.subTest(cmd_token_part=value):
                self.assertEqual(self.check(V2_KEY, token=value, cmd_token=cmd_token), 4)
                self.assertEqual(self.check(V2_KEY, token=value), 0)

    def refusal(self, key=V2_KEY, token=None, ci=None):
        """One gate run that the contract refuses: (normalised stdout, stderr, outputs, request paths)."""
        self.setUp()
        routes = {}
        if token is not None:
            routes[("POST", stub.TOKEN_PATH)] = lambda request: (200, {"access_token": token, "expires_in": 300})
        extra = dict(QUIET_PYTHON, **(ci or {}))
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url, key=key, extra_env=extra)
            paths = [r["path"] for r in server.requests]
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("TOOL ERROR — " + (KEY_REFUSED if token is None else "the token endpoint " + TOKEN_REFUSED) + "\n", proc.out)
        self.assert_only_own_commands(proc)
        records = github_outputs(self.read(self.outputs).decode())
        self.assertEqual(records, {"verdict": "", "exit-code": "2"})
        port = server.url.rsplit(":", 1)[1]
        norm = lambda data: re.sub(r"[0-9a-f]{32}", "TOKEN", data.decode().replace(port, "PORT"))
        return norm(proc.stdout), norm(proc.stderr), paths

    def test_the_table_through_the_gate(self):
        # Every refusal prints the same fixed text, so it says nothing about the value; nothing is
        # sent for a refused key, and nothing after the token request for a refused token.
        keys = [V2_CLIENT + ":" + value for value in self.STRICT_REFUSED]
        keys += [value + ":" + V2_SECRET for value in self.STRICT_REFUSED if "\n" not in value]
        keys += list(self.V1_REFUSED)
        # A V2 secret equal to a word of the placeholder, and a secret stored with a trailing newline.
        keys += ["stub-client:REDACTED", V2_CLIENT + ":" + V2_SECRET + "\n"]
        seen = set()
        for key in keys:
            with self.subTest(key=key):
                stdout, stderr, paths = self.refusal(key=key)
                self.assertEqual(paths, [])
                seen.add((stdout, stderr))
        self.assertEqual(len(seen), 1, seen)
        seen = set()
        for token in list(self.STRICT_REFUSED) + ["=", "report-path"]:
            with self.subTest(token=token):
                stdout, stderr, paths = self.refusal(token=token)
                self.assertEqual(paths, [stub.TOKEN_PATH])
                seen.add((stdout, stderr))
        self.assertEqual(len(seen), 1, seen)
        for key in (V2_CLIENT + ":" + "stub-secret-0123", "stubv1token", "s3c/r+t=1&x'\""):
            with self.subTest(accepted=key):
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=key)
                self.assertEqual(proc.returncode, 0, proc.out)

    def test_a_v1_key_is_sent_without_its_trailing_line_breaks(self):
        for key in self.V1_STRIPPED:
            with self.subTest(key=key):
                self.setUp()
                self.assertEqual(self.check(key), 3)    # render.py's check does not drop them; gate.sh does
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=key, extra_env=QUIET_PYTHON)
                self.assertEqual(proc.returncode, 0, proc.out)
                sent = {r["headers"].get("Authorization") for r in server.requests if "/gate/" in r["path"]}
                self.assertEqual(sent, {"stubv1token"})
                # The header block did not end at the key: the create request kept its type and body.
                create = server.find("POST", "/gate/evaluations")[0]
                self.assertEqual(create["headers"].get("Content-Type"), "application/json")
                self.assertTrue(json.loads(create["body"]))
                self.assert_hidden(proc, ("stubv1token",))
        with self.subTest(key="line breaks only"):
            self.setUp()
            with stub.Stub() as server:
                proc = self.run_gate(server.url, key="\r\n", extra_env=QUIET_PYTHON)
            self.assertEqual(proc.returncode, 2, proc.out)
            self.assertIn("TOOL ERROR — pipeline-key is empty", proc.out)
            self.assertEqual(server.requests, [])

    def test_a_key_equal_to_an_assembled_record_is_caught_by_the_final_pass(self):
        # The intake reads the action's source text and the names built from it, not every record
        # the action assembles from them, so it accepts these keys. The run then sends its requests,
        # the final pass withholds the output the key equals, and the step exits 2 with none of its
        # outputs written.
        for provider, key in (("github", "verdict=PASS"), ("gitlab", "GATE_VERDICT=PASS")):
            with self.subTest(provider=provider, key=key):
                self.setUp()
                self.assertEqual(self.check(key), 0)
                dotenv_path = os.path.join(self.dir, "gate.env")
                env = {"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv_path} if provider == "gitlab" else {}
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=key, extra_env=env)
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertEqual(server.requests[-1]["method"], "GET")      # it ran as far as the poll
                self.assertIn(WITHHELD_LINE.format("verdict"), proc.out)
                self.assertNotIn(WITHHELD_LINE.format("exit-code"), proc.out)
                self.assertIn("TOOL ERROR — " + OUTPUT_WITHHELD, proc.out)
                self.assertEqual(self.read(dotenv_path if provider == "gitlab" else self.outputs), b"")
                self.assert_hidden(proc, (key,))

    def test_gitlab_refusal(self):
        self.setUp()
        dotenv_path = os.path.join(self.dir, "gate.env")
        with stub.Stub() as server:
            proc = self.run_gate(server.url, key="stub-client:REDACTED", extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv_path})
            self.assertEqual(server.requests, [])
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("imPAC tfgate [error]: TOOL ERROR — " + KEY_REFUSED + "\n", proc.stdout.decode())
        self.assertEqual(dotenv(self.read(dotenv_path).decode()), {"GATE_VERDICT": "", "GATE_EXIT_CODE": "2"})

    def test_a_refused_key_is_not_shown_by_another_input(self):
        # A refused key is no longer held, so it is refused before any line that shows an input.
        secret = "stub-secret-012345678+"
        cases = (
            ({"block_on": "never " + secret}, KEY_REFUSED),
            ({"plan_json": "plan-" + secret + ".json"}, KEY_REFUSED),
            ({"timeout_minutes": "x" + V2_CLIENT}, KEY_REFUSED),
            ({"iac_kind": "nope " + secret}, KEY_REFUSED),
            ({"ci_provider": "jenkins " + secret}, "unknown ci-provider (expected github or gitlab)"),
        )
        for inputs, message in cases:
            with self.subTest(**inputs):
                self.setUp()
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=V2_CLIENT + ":" + secret, **inputs)
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("TOOL ERROR — " + message + "\n", proc.out)
                self.assertNotIn(secret, proc.out)
                self.assertNotIn(V2_CLIENT, proc.out)

    def test_empty_and_half_empty_keys_keep_their_messages(self):
        for key, message in (("", "pipeline-key is empty — pass it from a secret, never a literal"),
                             ("cid:", "pipeline-key looks like a V2 key but is not '<client_id>:<secret>'"),
                             (":" + V2_SECRET, "pipeline-key looks like a V2 key but is not '<client_id>:<secret>'")):
            with self.subTest(key=key):
                self.setUp()
                with stub.Stub() as server:
                    proc = self.run_gate(server.url, key=key)
                    self.assertEqual(server.requests, [])
                self.assertEqual(proc.returncode, 2, proc.out)
                self.assertIn("TOOL ERROR — " + message + "\n", proc.out)
                # A tool error writes its one set of two: an empty verdict and exit-code 2.
                self.assertEqual(self.read(self.outputs), b"verdict=\nexit-code=2\n")

    def test_the_stop_commands_token_holds_no_key(self):
        # The frames are written outside the final pass, so a token that holds the key is drawn again.
        key = "9f3e1c7a"
        with stub.Stub() as server:
            proc = self.run_gate(server.url, key=key, extra_env=self.od_shim(["00000000" + key + "0000000000000000", "1" * 32]))
        self.assertEqual(proc.returncode, 0, proc.out)
        self.assertIn("::stop-commands::" + "1" * 32 + "\n", proc.stderr.decode())
        self.assertNotIn(key, proc.out)
        # A key inside every draw is part of the action's own text: refused.
        self.setUp()
        with stub.Stub() as server:
            proc = self.run_gate(server.url, key=key, extra_env=self.od_shim(["00000000" + key + "0000000000000000"] * 8))
            self.assertEqual(server.requests, [])
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("TOOL ERROR — " + KEY_REFUSED + "\n", proc.out)
        self.assertNotIn(key, proc.out)

    def test_an_access_token_equal_to_the_stop_commands_token_is_refused(self):
        cmd_token = "abcdef0123456789abcdef0123456789"
        routes = {("POST", stub.TOKEN_PATH): lambda request: (200, {"access_token": cmd_token, "expires_in": 300})}
        with stub.Stub(routes=routes) as server:
            proc = self.run_gate(server.url, extra_env=self.od_shim([cmd_token]))
            paths = [r["path"] for r in server.requests]
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertEqual(paths, [stub.TOKEN_PATH])
        self.assertIn("TOOL ERROR — the token endpoint " + TOKEN_REFUSED + "\n", proc.out)

    def test_fixed_text_seen_in_real_runs_is_refused(self):
        # Independent of how render.py enumerates the action's own text: every run of 16 or more
        # contract characters these runs wrote to the log and the outputs, less what came from the
        # server, the inputs and the workspace, is refused as a credential.
        finding = {"rule_id": "R", "severity": "HIGH", "blocking": True, "resource": {"address": "aws_s3_bucket.b"}}
        gitlab = {"GITLAB_CI": "true", "INPUT_DOTENV_PATH": "gate.env"}
        runs = (
            ({}, stub.complete("BLOCKED", 1, [finding], console=""), {}),
            ({}, stub.complete(console=""), {"report_path": "r\nx.json"}),
            ({("POST", "/gate/evaluations"): lambda request: (400, {"error": "no"})}, None, {}),
            ({}, None, {"block_on": "never"}),
            ({}, None, {"key": V2_CLIENT + ":short"}),
            ({}, stub.complete("BLOCKED", 1, [finding], console=""), {"extra_env": gitlab}),
        )
        candidates = {}
        for routes, poll, inputs in runs:
            self.setUp()
            with open(os.path.join(self.dir, "main.tf"), "w") as fh:
                fh.write('resource "aws_s3_bucket" "b" {}\n')
            inputs = dict(inputs)
            extra = inputs.pop("extra_env", None)
            key = inputs.pop("key", V2_KEY)
            with stub.Stub(poll=poll, routes=routes) as server:
                proc = self.run_gate(server.url, key=key, extra_env=extra, **inputs)
            text = (proc.out + self.read(self.outputs).decode() + self.read(os.path.join(self.dir, "gate.env")).decode())
            text = text.replace(server.url, " ").replace(self.dir, " ").replace(stub.UID, " ")
            tokens = set(re.findall(r"::stop-commands::([0-9a-f]{32})", text)) or {""}
            for run in re.findall(r"[A-Za-z0-9._~-]{16,}", text):
                candidates[run] = next(iter(tokens))
        self.assertIn("GATE_BLOCKED_COUNT", candidates)
        self.assertTrue(any(run.startswith("ghadelimiter_") for run in candidates), candidates)
        for run, cmd_token in candidates.items():
            with self.subTest(run=run):
                self.assertFalse(render.credential_accepted(run, True, render.fixed_text({"GATE_CMD_TOKEN": cmd_token})))


class SpelledByEncoding(SecurityCase):
    """A credential spelled by an encoding: inside JSON that follows other text, or by a document's
    own JSON syntax. Closed by the contract or by the write-time check."""

    def test_json_embedded_after_other_text(self):
        # A standard JSON encoding leaves a contract value as it is, so it is found inside a document
        # that follows other text. (A \\u escape of an ASCII letter is no standard encoding.)
        error = "denied: " + json.dumps({"client_secret": V2_SECRET, "access": TOKEN})
        with stub.Stub(routes={("POST", "/gate/evaluations"): lambda request: (400, {"error": error})}) as server:
            proc = self.run_gate(server.url)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn('server said: denied: {"client_secret": "[REDACTED]", "access": "[REDACTED]"}', proc.out)
        self.assert_hidden(proc, (V2_SECRET, TOKEN))

    def test_a_document_whose_encoding_spells_a_credential_is_not_written(self):
        # JSON encoding writes a non-ASCII letter as \\uXXXX, and "u00e9" is contract text: a secret
        # that starts with it is spelled by report.json, though no response held it. The document is
        # refused, not written broken; nothing else changes.
        secret = "u00e9stub-secret-0123"
        finding = {"rule_id": "R", "rule_name": "éstub-secret-0123", "severity": "HIGH", "blocking": True,
                   "resource": {"address": "aws_s3_bucket.b"}}
        body = json.dumps({"data": stub.complete("BLOCKED", 1, [finding])}, ensure_ascii=False).encode()
        with stub.Stub(routes={("GET", "/gate/evaluations/" + stub.UID): lambda request: (200, body)}) as server:
            proc = self.run_gate(server.url, key=V2_CLIENT + ":" + secret)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn("MALFORMED:report.json was not written: encoded as JSON it would spell a held credential", proc.out)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "report.json")))
        self.assert_hidden(proc, (secret,))

    def test_a_v1_key_spelled_by_json_syntax(self):
        # A V1 key may hold a quote. One that the response's own syntax spells, next to the server's
        # text, is replaced where the response lands; the response then no longer parses, and the
        # run fails closed without writing it.
        key = '"zq7w'
        finding = {"rule_id": "zq7wR", "severity": "HIGH", "blocking": True, "resource": {"address": "aws_s3_bucket.b"}}
        with stub.Stub(poll=stub.complete("BLOCKED", 1, [finding])) as server:
            proc = self.run_gate(server.url, key=key)
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assert_hidden(proc, (key,))


if __name__ == "__main__":
    unittest.main()
