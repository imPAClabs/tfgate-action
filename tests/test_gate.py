"""Offline tests for scripts/gate.sh and scripts/render.py.

gate.sh runs as a subprocess against tests/stub.py (127.0.0.1, random port). Standard library
only. Run from the repository root:

    python3 -m unittest discover -s tests -v
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, "scripts")
GATE = os.path.join(SCRIPTS, "gate.sh")

# Importing render must not leave a __pycache__ beside the shipped scripts.
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)
import render  # noqa: E402
import stub  # noqa: E402

# Each meets the intake contract (scripts/gate.sh, CREDENTIALS).
V2_KEY = "stub-client-0123456789:stub-secret-0123456789"
V1_KEY = "stubv1token"
# A record that says the gate passed, as a GitHub step output or a GitLab dotenv line.
PASS_RECORD = re.compile(rb"^(verdict=PASS|exit-code=0|GATE_VERDICT=PASS|GATE_EXIT_CODE=0)$", re.M)

# Planted in the inputs. Neither may appear in stdout or stderr on any path: parameter values
# can be NoEcho credentials, and a template literal can be one too.
PARAM_SECRET = "PLANTED-PARAM-VALUE-q7Zx2"
TEMPLATE_SECRET = "PLANTED-TEMPLATE-STRING-k9Wd4"

KINDS = ("cloudformation-template", "cloudformation-change-set", "pulumi-preview", "pulumi-stack")

TEMPLATE_YAML = """AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  DbPassword:
    Type: String
    NoEcho: true
Resources:
  DataBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: {secret}
  LogBucket:
    Type: AWS::S3::Bucket
    Properties:
      Tags:
        - Key: DataBucket
          Value: tagged
  DupBucket:
    Type: AWS::S3::Bucket
  DupBucket:
    Type: AWS::S3::Bucket
  Topic:
    Type: AWS::SNS::Topic
    Properties:
      DataBucket: deeper-key-is-not-resource-level
Outputs:
  LogBucket:
    Value: !Ref LogBucket
""".format(secret=TEMPLATE_SECRET)

# CRLF line endings, non-ASCII text and no trailing newline: the document string must still be
# the file's bytes exactly.
TEMPLATE_JSON_CRLF = (
    '{\r\n'
    '  "Description": "caf\u00e9 \u2713 ' + TEMPLATE_SECRET + '",\r\n'
    '  "Resources": {\r\n'
    '    "WebBucket": {\r\n'
    '      "Type": "AWS::S3::Bucket"\r\n'
    '    }\r\n'
    '  }\r\n'
    '}'
)

PARAMETERS = json.dumps([
    {"ParameterKey": "DbPassword", "ParameterValue": PARAM_SECRET},
    {"ParameterKey": "Env", "UsePreviousValue": True},
], indent=2) + "\n"

CHANGE_SET_PAGE_1 = json.dumps({
    "StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/demo/abc",
    "Status": "CREATE_COMPLETE",
    "Changes": [{"Type": "Resource", "ResourceChange": {"LogicalResourceId": "DataBucket",
                 "AfterContext": json.dumps({"Properties": {"BucketName": TEMPLATE_SECRET}})}}],
    "NextToken": "page-2",
}, indent=2)
CHANGE_SET_PAGE_2 = json.dumps({
    "StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/demo/abc",
    "Changes": [],
}, indent=2)

PULUMI_PREVIEW = json.dumps({"steps": [{"op": "create", "urn": "urn:pulumi:dev::p::aws:s3/bucketV2:BucketV2::b",
                                         "newState": {"inputs": {"bucket": TEMPLATE_SECRET}}}]}, indent=2) + "\n"
PULUMI_STACK = json.dumps({"version": 3, "deployment": {"resources": [{"urn": "urn:pulumi:dev::p::pulumi:pulumi:Stack::p-dev",
                                                                       "outputs": {"x": TEMPLATE_SECRET}}]}}) + "\n"

PLAN = json.dumps({"format_version": "1.2", "terraform_version": "1.9.0", "resource_changes": []}, indent=1) + "\n"

# Child records: a resource the server judges as several records (inline security group rules, the
# default egress rule, a GuardDuty detector record) reports them as <Parent>/<part>.
CHILD_TEMPLATE_YAML = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  WebSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: {secret}
      SecurityGroupIngress:
        - IpProtocol: tcp
          CidrIp: 0.0.0.0/0
  Detector:
    Type: AWS::GuardDuty::Detector
    Properties:
      Enable: false
  DupSG:
    Type: AWS::EC2::SecurityGroup
  DupSG:
    Type: AWS::EC2::SecurityGroup
""".format(secret=TEMPLATE_SECRET)


class GateCase(unittest.TestCase):
    """Runs gate.sh in a fresh workspace per test."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="tfgate-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.outputs = os.path.join(self.dir, "github_output")

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        mode = "wb" if isinstance(content, bytes) else "w"
        kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8", "newline": ""}
        with open(path, mode, **kwargs) as fh:
            fh.write(content)
        return name

    def read_bytes(self, name):
        with open(os.path.join(self.dir, name), "rb") as fh:
            return fh.read()

    def run_gate(self, server_url, key=V2_KEY, extra_env=None, **inputs):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": self.dir,
            "TMPDIR": self.dir,
            "GITHUB_OUTPUT": self.outputs,
            "GATE_SCRIPT_DIR": SCRIPTS,
            "INPUT_API_URL": server_url,
            "INPUT_PIPELINE_KEY": key,
            "INPUT_TIMEOUT_MINUTES": "1",
            "INPUT_POLL_INTERVAL_SECONDS": "1",
        }
        for name, value in inputs.items():
            env["INPUT_" + name.upper()] = value
        env.update(extra_env or {})
        env = {name: value for name, value in env.items() if value is not None}   # None unsets
        files = [os.path.join(self.dir, env.get("GITHUB_OUTPUT", os.devnull)),
                 os.path.join(self.dir, env.get("INPUT_DOTENV_PATH", "gate.env"))]
        before = [self.read(path) for path in files]
        proc = subprocess.run(["bash", GATE], cwd=self.dir, env=env, capture_output=True, timeout=120)
        proc.out = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        # Every run, whatever its outcome: no planted input value may reach the log.
        self.assert_no_leak(proc)
        if proc.returncode == 2:
            # Every run that exits 2, whatever ended it: what the outputs file and the dotenv file
            # held before is still there, and nothing added to it says the gate passed.
            for path, held in zip(files, before):
                now = self.read(path)
                self.assertEqual(now[:len(held)], held, path)
                self.assertIsNone(PASS_RECORD.search(now[len(held):]), (path, now))
        return proc

    def read(self, path):
        try:
            with open(path, "rb") as fh:
                return fh.read()
        except OSError:
            return b""

    def assert_no_leak(self, proc):
        for planted in (PARAM_SECRET, TEMPLATE_SECRET):
            self.assertNotIn(planted, proc.out, "a planted input value reached the log")

    def assert_tool_error(self, proc, fragment):
        self.assertEqual(proc.returncode, 2, proc.out)
        self.assertIn(fragment, proc.out)
        self.assertIn("TOOL ERROR", proc.out)

    def outputs_text(self):
        try:
            with open(self.outputs) as fh:
                return fh.read()
        except OSError:
            return ""


# =================================================================================================
# terraform: unchanged
# =================================================================================================

class TerraformDefault(GateCase):

    def check(self, key, prefix, extra_env=None, **inputs):
        self.write("plan.json", PLAN)
        with stub.Stub() as server:
            proc = self.run_gate(server.url, key=key, extra_env=extra_env, plan_json="plan.json", **inputs)
            self.assertEqual(proc.returncode, 0, proc.out)
            self.assertEqual(server.uploaded(), self.read_bytes("plan.json"))
            self.assertEqual(server.create_body(), {"plan_size": len(PLAN.encode()), "block_on": "high",
                                                   "source": {"ci": "github"}})
            self.assertTrue(server.find("POST", prefix + "/gate/evaluations"))
            put = server.find("PUT", "/upload/" + stub.UID)[0]
            self.assertEqual(put["headers"].get("Content-Type"), "application/json")
        self.assertIn("imPAC tfgate: evaluating 'plan.json' ({0} bytes) on {1}".format(len(PLAN.encode()), server.url), proc.out)
        self.assertIn("imPAC tfgate: plan uploaded", proc.out)
        self.assertIn("verdict=PASS", self.outputs_text())
        return proc

    def test_default_kind_v2(self):
        self.check(V2_KEY, "/api/v4")

    def test_default_kind_v1(self):
        self.check(V1_KEY, "/it/v3")

    def test_explicit_terraform_kind(self):
        self.check(V2_KEY, "/api/v4", iac_kind="terraform")

    def test_blank_new_inputs_are_today(self):
        # The GitLab template passes every new variable, blank by default.
        self.check(V2_KEY, "/api/v4", iac_kind="", iac_file="", cfn_parameters="", aws_account="",
                   aws_region="", aws_partition="")

    def test_provenance_unchanged(self):
        self.write("plan.json", PLAN)
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "org/repo", "GITHUB_SHA": "abc123",
               "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF_NAME": "17/merge", "GITHUB_RUN_ID": "99"}
        with stub.Stub() as server:
            proc = self.run_gate(server.url, extra_env=env, plan_json="plan.json", frameworks="cis, ,nist")
            self.assertEqual(proc.returncode, 0, proc.out)
            self.assertEqual(server.create_body(), {
                "plan_size": len(PLAN.encode()), "block_on": "high", "frameworks": ["cis", "nist"],
                "source": {"repo": "org/repo", "sha": "abc123", "event": "pull_request", "run_id": "99",
                           "ci": "github", "pr": "17"}})


# =================================================================================================
# the envelope, per kind
# =================================================================================================

class Envelope(GateCase):

    def gate_envelope(self, kind, iac_file, **inputs):
        with stub.Stub() as server:
            proc = self.run_gate(server.url, iac_kind=kind, iac_file=iac_file, **inputs)
            self.assertEqual(proc.returncode, 0, proc.out)
            uploaded = server.uploaded()
            create = server.create_body()
        self.assertEqual(create["plan_size"], len(uploaded))
        self.assertEqual(create, {"plan_size": len(uploaded), "block_on": "high", "source": {"ci": "github"}})
        envelope = json.loads(uploaded.decode("utf-8"))
        self.assertIs(type(envelope["impac_gate_input"]), int)
        self.assertEqual(envelope["kind"], kind)
        self.assertEqual(envelope["document"].encode("utf-8"), self.read_bytes(iac_file))
        self.assertIn("as {0} ({1}-byte gate input)".format(kind, len(uploaded)), proc.out)
        return envelope

    def test_template_yaml_with_parameters(self):
        self.write("template.yaml", TEMPLATE_YAML)
        self.write("params.json", PARAMETERS)
        env = self.gate_envelope("cloudformation-template", "template.yaml", cfn_parameters="params.json",
                                 aws_account="111122223333", aws_region="us-east-1")
        self.assertEqual(env, {
            "impac_gate_input": 1,
            "kind": "cloudformation-template",
            "document": TEMPLATE_YAML,
            "parameters": PARAMETERS,
            "context": {"account": "111122223333", "region": "us-east-1", "partition": "aws"},
        })

    def test_template_json_crlf_non_ascii_no_trailing_newline(self):
        self.write("template.json", TEMPLATE_JSON_CRLF)
        self.assertIn(b"\r\n", self.read_bytes("template.json"))
        env = self.gate_envelope("cloudformation-template", "template.json", aws_account="111122223333",
                                 aws_region="cn-north-1", aws_partition="aws-cn")
        self.assertEqual(env, {
            "impac_gate_input": 1,
            "kind": "cloudformation-template",
            "document": TEMPLATE_JSON_CRLF,
            "context": {"account": "111122223333", "region": "cn-north-1", "partition": "aws-cn"},
        })

    def test_change_set_without_context(self):
        self.write("cs.json", CHANGE_SET_PAGE_1 + "\n")
        env = self.gate_envelope("cloudformation-change-set", "cs.json")
        self.assertEqual(env, {"impac_gate_input": 1, "kind": "cloudformation-change-set",
                               "document": CHANGE_SET_PAGE_1 + "\n"})

    def test_change_set_pages_concatenated_with_cross_check(self):
        doc = CHANGE_SET_PAGE_1 + "\n" + CHANGE_SET_PAGE_2 + "\n"
        self.write("cs.json", doc)
        env = self.gate_envelope("cloudformation-change-set", "cs.json", aws_account="111122223333",
                                 aws_region="us-east-1")
        # The partition is not defaulted for a change set: only what was given is cross-checked.
        self.assertEqual(env, {"impac_gate_input": 1, "kind": "cloudformation-change-set", "document": doc,
                               "context": {"account": "111122223333", "region": "us-east-1"}})

    def test_change_set_partition_only(self):
        self.write("cs.json", CHANGE_SET_PAGE_1)
        env = self.gate_envelope("cloudformation-change-set", "cs.json", aws_partition="aws-us-gov")
        self.assertEqual(env["context"], {"partition": "aws-us-gov"})
        self.assertEqual(set(env), {"impac_gate_input", "kind", "document", "context"})

    def test_pulumi_preview(self):
        self.write("preview.json", PULUMI_PREVIEW)
        env = self.gate_envelope("pulumi-preview", "preview.json")
        self.assertEqual(env, {"impac_gate_input": 1, "kind": "pulumi-preview", "document": PULUMI_PREVIEW})

    def test_pulumi_stack(self):
        self.write("stack.json", PULUMI_STACK)
        env = self.gate_envelope("pulumi-stack", "stack.json")
        self.assertEqual(env, {"impac_gate_input": 1, "kind": "pulumi-stack", "document": PULUMI_STACK})

    def test_plan_json_is_ignored_with_one_notice(self):
        # The GitLab template sets IMPAC_PLAN_JSON for every job: with iac-file set, iac-file wins,
        # the plan is never read or uploaded, and exactly one notice says so.
        self.write("plan.json", '{"planted": "' + TEMPLATE_SECRET + '"}\n')
        self.write("template.yaml", TEMPLATE_YAML)
        self.write("cs.json", CHANGE_SET_PAGE_1)
        self.write("preview.json", PULUMI_PREVIEW)
        self.write("stack.json", PULUMI_STACK)
        files = {"cloudformation-template": "template.yaml", "cloudformation-change-set": "cs.json",
                 "pulumi-preview": "preview.json", "pulumi-stack": "stack.json"}
        for ci, prefix in (("github", "::notice title=imPAC tfgate::"), ("gitlab", "imPAC tfgate [notice]: ")):
            for kind in KINDS:
                with self.subTest(ci=ci, kind=kind):
                    extra = {}
                    if kind == "cloudformation-template":
                        extra = {"aws_account": "111122223333", "aws_region": "us-east-1"}
                    env = {"GITLAB_CI": "true", "INPUT_DOTENV_PATH": os.path.join(self.dir, "gate.env")} if ci == "gitlab" else {}
                    with stub.Stub() as server:
                        proc = self.run_gate(server.url, extra_env=env, iac_kind=kind, iac_file=files[kind],
                                             plan_json="plan.json", **extra)
                        self.assertEqual(proc.returncode, 0, proc.out)
                        uploaded = server.uploaded()
                    envelope = json.loads(uploaded.decode("utf-8"))
                    self.assertEqual(envelope["kind"], kind)
                    self.assertEqual(envelope["document"].encode("utf-8"), self.read_bytes(files[kind]))
                    notices = [l for l in proc.out.splitlines() if "plan-json is ignored" in l]
                    self.assertEqual(notices, [prefix + "plan-json is ignored for iac-kind {0}: this kind reads iac-file".format(kind)])

    def test_older_server_refusal_is_exit_2(self):
        # An older V2 server does not know the envelope and fails it at preflight.
        self.write("stack.json", PULUMI_STACK)
        failed = {"uid": stub.UID, "status": "FAILED", "error": "plan preflight: no format_version"}
        with stub.Stub(poll=failed) as server:
            proc = self.run_gate(server.url, iac_kind="pulumi-stack", iac_file="stack.json")
        self.assert_tool_error(proc, "no format_version")
        self.assertNotIn("verdict=PASS", self.outputs_text())


# =================================================================================================
# every exit-2 path before the network
# =================================================================================================

class Refusals(GateCase):

    def refused(self, fragment, key=V2_KEY, **inputs):
        with stub.Stub() as server:
            proc = self.run_gate(server.url, key=key, **inputs)
            self.assertEqual(server.requests, [], "a refused input reached the server")
        self.assert_tool_error(proc, fragment)
        return proc

    def fixtures(self):
        self.write("plan.json", PLAN)
        self.write("template.yaml", TEMPLATE_YAML)
        self.write("params.json", PARAMETERS)
        self.write("cs.json", CHANGE_SET_PAGE_1)
        self.write("preview.json", PULUMI_PREVIEW)
        self.write("empty.yaml", "")
        self.write("blank.yaml", "  \n\n")

    def setUp(self):
        super().setUp()
        self.fixtures()

    def template(self, **extra):
        inputs = {"iac_kind": "cloudformation-template", "iac_file": "template.yaml",
                  "aws_account": "111122223333", "aws_region": "us-east-1"}
        inputs.update(extra)
        return inputs

    # --- item 1: the kind and its inputs ---

    def test_unknown_kind_lists_accepted_values(self):
        proc = self.refused("iac-kind must be one of", iac_kind="cloudformation", iac_file="template.yaml")
        self.assertIn("terraform|cloudformation-template|cloudformation-change-set|pulumi-preview|pulumi-stack", proc.out)

    def test_terraform_without_plan_json(self):
        self.refused("plan-json is empty")

    def test_terraform_with_iac_file(self):
        self.refused("iac-file is for the non-Terraform kinds", plan_json="plan.json", iac_file="template.yaml")

    def test_terraform_refuses_cloudformation_inputs(self):
        for name, value in (("cfn_parameters", "params.json"), ("aws_account", "111122223333"),
                            ("aws_region", "us-east-1"), ("aws_partition", "aws")):
            with self.subTest(name=name):
                self.refused(name.replace("_", "-") + " does not apply to iac-kind terraform",
                             plan_json="plan.json", **{name: value})

    def test_non_terraform_with_plan_json_and_no_iac_file(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                proc = self.refused("iac-kind {0} needs iac-file".format(kind), iac_kind=kind, plan_json="plan.json")
                self.assertNotIn("plan-json is ignored", proc.out)

    def test_non_terraform_without_iac_file(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.refused("iac-kind {0} needs iac-file".format(kind), iac_kind=kind)

    def test_iac_file_missing_or_empty(self):
        self.refused("iac-file 'nope.yaml' does not exist", **self.template(iac_file="nope.yaml"))
        self.refused("iac-file 'empty.yaml' is empty", **self.template(iac_file="empty.yaml"))
        self.refused("the iac-file 'blank.yaml' is empty", **self.template(iac_file="blank.yaml"))

    def test_template_needs_account_and_region(self):
        self.refused("needs aws-account", **self.template(aws_account=""))
        self.refused("needs aws-region", **self.template(aws_region=""))

    def test_parameters_on_a_change_set(self):
        self.refused("cfn-parameters applies to a template", iac_kind="cloudformation-change-set",
                     iac_file="cs.json", cfn_parameters="params.json")

    def test_pulumi_refuses_cloudformation_inputs(self):
        for kind in ("pulumi-preview", "pulumi-stack"):
            for name, value in (("cfn_parameters", "params.json"), ("aws_account", "111122223333"),
                                ("aws_region", "us-east-1"), ("aws_partition", "aws")):
                with self.subTest(kind=kind, name=name):
                    self.refused(name.replace("_", "-") + " does not apply to iac-kind " + kind,
                                 iac_kind=kind, iac_file="preview.json", **{name: value})

    def test_parameters_file_missing_or_empty(self):
        self.refused("cfn-parameters file 'nope.json' does not exist", **self.template(cfn_parameters="nope.json"))
        self.refused("cfn-parameters file 'empty.yaml' is empty", **self.template(cfn_parameters="empty.yaml"))

    # --- item 2: local validation of the bytes ---

    def test_non_utf8_iac_file(self):
        self.write("latin1.yaml", ("Resources:\n  B:\n    Type: x\n    Properties: {N: '" + TEMPLATE_SECRET +
                                   " caf\u00e9'}\n").encode("latin-1"))
        for kind in KINDS:
            with self.subTest(kind=kind):
                inputs = {"iac_kind": kind, "iac_file": "latin1.yaml"}
                if kind == "cloudformation-template":
                    inputs.update(aws_account="111122223333", aws_region="us-east-1")
                self.refused("the iac-file 'latin1.yaml' is not UTF-8 text", **inputs)

    def test_non_utf8_parameters(self):
        self.write("params-latin1.json", ('[{"ParameterKey": "P", "ParameterValue": "' + PARAM_SECRET +
                                          ' \u00e9"}]').encode("latin-1"))
        self.refused("the cfn-parameters file 'params-latin1.json' is not UTF-8 text",
                     **self.template(cfn_parameters="params-latin1.json"))

    def test_invalid_json_for_json_kinds(self):
        self.write("broken.json", '{"steps": [{"newState": "' + TEMPLATE_SECRET + '"}\n')
        for kind in ("cloudformation-change-set", "pulumi-preview", "pulumi-stack"):
            with self.subTest(kind=kind):
                self.refused("iac-file 'broken.json' is not valid JSON, which iac-kind {0} requires".format(kind),
                             iac_kind=kind, iac_file="broken.json")

    def test_pulumi_is_one_document_not_pages(self):
        self.write("two.json", PULUMI_STACK + PULUMI_STACK)
        self.refused("is not valid JSON", iac_kind="pulumi-stack", iac_file="two.json")

    def test_change_set_trailing_garbage(self):
        self.write("cs-junk.json", CHANGE_SET_PAGE_1 + "\n" + TEMPLATE_SECRET + "\n")
        self.refused("is not valid JSON", iac_kind="cloudformation-change-set", iac_file="cs-junk.json")

    def test_parameters_shape(self):
        # The server's checks, entry by entry; every message names the file and a position only.
        v = '"' + PARAM_SECRET + '"'
        cases = [
            ('[{"ParameterKey": "P", "ParameterValue": ' + v, " is not a JSON list of parameter objects"),
            ('{"ParameterKey": "P", "ParameterValue": ' + v + '}', " is not a JSON list of parameter objects"),
            ('[{"ParameterKey": "P", "ParameterValue": NaN}]', " is not a JSON list of parameter objects"),
            ('[{"ParameterKey": "P", "ParameterValue": Infinity}]', " is not a JSON list of parameter objects"),
            ('[{"ParameterKey": "P", "ParameterValue": -Infinity}]', " is not a JSON list of parameter objects"),
            ('[' + v + ']', ", entry 0: must be an object"),
            ('[null]', ", entry 0: must be an object"),
            ('[{"ParameterValue": ' + v + '}]', ", entry 0: ParameterKey must be a non-empty string"),
            ('[{"ParameterKey": "", "ParameterValue": ' + v + '}]', ", entry 0: ParameterKey must be a non-empty string"),
            ('[{"ParameterKey": 7, "ParameterValue": ' + v + '}]', ", entry 0: ParameterKey must be a non-empty string"),
            ('[{"ParameterKey": "A", "ParameterValue": "x"}, {"ParameterKey": "P", "ParameterValue": ' + v +
             ', "' + PARAM_SECRET + '": 1}]', ", entry 1: unexpected field; only ParameterKey, ParameterValue"),
            ('[{"ParameterKey": "P", "ParameterValue": 5}]', ", entry 0: ParameterValue must be a JSON string"),
            ('[{"ParameterKey": "P", "ParameterValue": [' + v + ']}]', ", entry 0: ParameterValue must be a JSON string"),
            ('[{"ParameterKey": "P", "UsePreviousValue": "true"}]', ", entry 0: UsePreviousValue must be true or false"),
            ('[{"ParameterKey": "P", "ParameterValue": ' + v + ', "UsePreviousValue": true}]',
             ", entry 0: ParameterValue and UsePreviousValue=true are both set"),
            ('[{"ParameterKey": "P"}]', ", entry 0: neither ParameterValue nor UsePreviousValue=true is set"),
            ('[{"ParameterKey": "P", "ParameterValue": null, "UsePreviousValue": false}]',
             ", entry 0: neither ParameterValue nor UsePreviousValue=true is set"),
            ('[{"ParameterKey": "P", "ParameterValue": ' + v + '}, {"ParameterKey": "P", "UsePreviousValue": true}]',
             ", entry 1: its ParameterKey appears more than once"),
        ]
        for number, (content, fragment) in enumerate(cases):
            name = "p-{0}.json".format(number)
            self.write(name, content)
            with self.subTest(content=content.replace(PARAM_SECRET, "<planted>")):
                self.refused("cfn-parameters file '{0}'{1}".format(name, fragment), **self.template(cfn_parameters=name))

    def test_parameters_accepted_shapes(self):
        # What the server accepts must pass locally: a null ParameterValue counts as absent, and
        # ResolvedValue is a field describe-stacks output carries.
        content = json.dumps([
            {"ParameterKey": "A", "ParameterValue": PARAM_SECRET},
            {"ParameterKey": "B", "ParameterValue": None, "UsePreviousValue": True},
            {"ParameterKey": "C", "ParameterValue": "x", "UsePreviousValue": False, "ResolvedValue": "y"},
            {"ParameterKey": "D", "ParameterValue": "", "UsePreviousValue": None},
        ])
        self.write("p-ok.json", content)
        with stub.Stub() as server:
            proc = self.run_gate(server.url, **self.template(cfn_parameters="p-ok.json"))
            self.assertEqual(proc.returncode, 0, proc.out)
            self.assertEqual(json.loads(server.uploaded())["parameters"], content)

    def test_non_finite_numbers_are_not_json(self):
        for constant in ("NaN", "Infinity", "-Infinity"):
            self.write("nf.json", '{"steps": [{"x": ' + constant + ', "s": "' + TEMPLATE_SECRET + '"}]}')
            for kind in ("cloudformation-change-set", "pulumi-preview", "pulumi-stack"):
                with self.subTest(constant=constant, kind=kind):
                    self.refused("iac-file 'nf.json' is not valid JSON, which iac-kind {0} requires".format(kind),
                                 iac_kind=kind, iac_file="nf.json")
        # A second concatenated change-set page is held to the same rule.
        self.write("nf-pages.json", CHANGE_SET_PAGE_1 + '\n{"Changes": [], "N": NaN}\n')
        self.refused("is not valid JSON", iac_kind="cloudformation-change-set", iac_file="nf-pages.json")

    def test_envelope_over_the_cap(self):
        # The cap applies to the envelope, not the file: 33 MiB of quote characters escape to 66 MiB.
        size = 33 * 1024 * 1024
        self.write("quotes.yaml", '"' * size)
        proc = self.refused("the gate input built from 'quotes.yaml' is ", **self.template(iac_file="quotes.yaml"))
        match = re.search(r"is (\d+) bytes, over the 67108864-byte server limit", proc.out)
        self.assertIsNotNone(match, proc.out)
        self.assertGreater(int(match.group(1)), 67108864)
        self.assertLess(size, 67108864)

    def test_input_over_the_limit_is_refused_unread(self):
        # Sparse files one byte over the limit: refused from their size, before any read.
        for name in ("big.yaml", "big-params.json"):
            with open(os.path.join(self.dir, name), "wb") as fh:
                fh.truncate(67108864 + 1)
        self.refused("the iac-file 'big.yaml' is 67108865 bytes, over the 67108864-byte server limit",
                     **self.template(iac_file="big.yaml"))
        self.refused("the cfn-parameters file 'big-params.json' is 67108865 bytes, over the 67108864-byte server limit",
                     **self.template(cfn_parameters="big-params.json"))

    def test_builder_crash_names_the_file(self):
        # A nesting depth the parser cannot follow is not a ValueError: it reaches the builder's
        # catch-all, which must name the file being processed and nothing from inside it.
        deep = "[" * 200000 + '"' + TEMPLATE_SECRET + '"' + "]" * 200000
        self.write("deep.json", deep)
        for kind in ("cloudformation-change-set", "pulumi-preview", "pulumi-stack"):
            with self.subTest(kind=kind):
                proc = self.refused("could not build the gate input: processing the iac-file 'deep.json' failed",
                                    iac_kind=kind, iac_file="deep.json")
                self.assertNotIn("Recursion", proc.out)
                self.assertNotIn("Traceback", proc.out)
        self.write("deep-params.json", "[" * 200000 + '"' + PARAM_SECRET + '"' + "]" * 200000)
        proc = self.refused("could not build the gate input: processing the cfn-parameters file 'deep-params.json' failed",
                            **self.template(cfn_parameters="deep-params.json"))
        self.assertNotIn("Traceback", proc.out)

    # --- item 3: V1 keys ---

    def test_v1_key_refuses_every_non_terraform_kind(self):
        for kind, iac_file in (("cloudformation-template", "template.yaml"), ("cloudformation-change-set", "cs.json"),
                               ("pulumi-preview", "preview.json"), ("pulumi-stack", "preview.json")):
            with self.subTest(kind=kind):
                inputs = {"iac_kind": kind, "iac_file": iac_file}
                if kind == "cloudformation-template":
                    inputs.update(aws_account="111122223333", aws_region="us-east-1", cfn_parameters="params.json")
                self.refused("this IaC kind needs a V2 deployment", key=V1_KEY, **inputs)

    def test_no_stray_outputs_on_refusal(self):
        self.refused("needs aws-region", **self.template(aws_region=""))
        self.assertIn("exit-code=2", self.outputs_text())
        self.assertIn("verdict=\n", self.outputs_text())


# =================================================================================================
# anchoring
# =================================================================================================

def cfn_finding(address, rule="AWS-S3-RULE", blocking=True):
    """A finding shaped like the server report's: the record's logical ID in resource.address, and
    terraform_type filled from the rule, which the CloudFormation resolver must ignore."""
    return {
        "rule_id": rule, "rule_name": rule, "severity": "HIGH", "blocking": blocking,
        "provider": "AWS", "service": "S3",
        "resource": {"address": address, "terraform_type": "aws_s3_bucket", "actions": None},
        "observed": {},
    }


def sarif_result(address):
    return {"ruleId": "AWS-S3-RULE", "level": "error", "message": {"text": "x"},
            "locations": [{"logicalLocations": [{"fullyQualifiedName": address, "kind": "resource"}]}],
            "properties": {"terraform_type": "aws_s3_bucket"}}


class Anchoring(GateCase):

    ADDRESSES = ("DataBucket", "LogBucket", "DupBucket", "Missing", "aws_s3_bucket.DataBucket")

    def blocked(self):
        return stub.complete(verdict="BLOCKED", exit_code=1,
                             findings=[cfn_finding(a) for a in self.ADDRESSES],
                             sarif_results=[sarif_result(a) for a in self.ADDRESSES])

    def line_of(self, text, key_line):
        return text.split("\n").index(key_line) + 1

    def annotations(self, proc):
        return [line for line in proc.stdout.decode().splitlines()
                if line.startswith("::error title=imPAC tfgate") and "AWS-S3-RULE" in line]

    def test_template_unique_logical_id_anchored(self):
        self.write("template.yaml", TEMPLATE_YAML)
        with stub.Stub(poll=self.blocked()) as server:
            proc = self.run_gate(server.url, iac_kind="cloudformation-template", iac_file="template.yaml",
                                 aws_account="111122223333", aws_region="us-east-1")
        self.assertEqual(proc.returncode, 1, proc.out)
        by_address = {}
        for line in self.annotations(proc):
            address = re.search(r"-- on (\S+)", line).group(1)
            by_address[address] = line
        self.assertEqual(set(by_address), set(self.ADDRESSES))
        data_line = self.line_of(TEMPLATE_YAML, "  DataBucket:")
        log_line = self.line_of(TEMPLATE_YAML, "  LogBucket:")
        self.assertIn("file=template.yaml,line={0}::".format(data_line), by_address["DataBucket"])
        # LogBucket is also an Outputs key: outside Resources, so still exactly one line.
        self.assertIn("file=template.yaml,line={0}::".format(log_line), by_address["LogBucket"])
        for address in ("DupBucket", "Missing", "aws_s3_bucket.DataBucket"):
            self.assertNotIn("file=", by_address[address], address)
            self.assertIn("source location unresolved", by_address[address])
        self.assertIn("2/5 blocking finding(s) anchored to their logical ID's line in 'template.yaml' "
                      "(2 SARIF result(s) located)", proc.out)

        with open(os.path.join(self.dir, "report.sarif")) as fh:
            results = json.load(fh)["runs"][0]["results"]
        located = {}
        for result in results:
            address = result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]
            located[address] = result["locations"][0].get("physicalLocation")
        self.assertEqual(located["DataBucket"], {"artifactLocation": {"uri": "template.yaml"},
                                                 "region": {"startLine": data_line}})
        self.assertEqual(located["LogBucket"]["region"]["startLine"], log_line)
        for address in ("DupBucket", "Missing", "aws_s3_bucket.DataBucket"):
            self.assertIsNone(located[address], address)

    def test_template_anchoring_on_gitlab(self):
        self.write("template.yaml", TEMPLATE_YAML)
        dotenv = os.path.join(self.dir, "gate.env")
        with stub.Stub(poll=self.blocked()) as server:
            proc = self.run_gate(server.url, extra_env={"GITLAB_CI": "true", "INPUT_DOTENV_PATH": dotenv},
                                 iac_kind="cloudformation-template", iac_file="template.yaml",
                                 aws_account="111122223333", aws_region="us-east-1")
        self.assertEqual(proc.returncode, 1, proc.out)
        data_line = self.line_of(TEMPLATE_YAML, "  DataBucket:")
        self.assertIn("imPAC tfgate [error]: template.yaml:{0}: AWS-S3-RULE [HIGH] -- on DataBucket".format(data_line),
                      proc.out)
        self.assertIn("imPAC tfgate [error]: AWS-S3-RULE [HIGH] -- on DupBucket", proc.out)

    def test_nothing_anchored_warns(self):
        self.write("template.yaml", TEMPLATE_YAML)
        poll = stub.complete(verdict="BLOCKED", exit_code=1, findings=[cfn_finding("DupBucket")])
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url, iac_kind="cloudformation-template", iac_file="template.yaml",
                                 aws_account="111122223333", aws_region="us-east-1")
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assertIn("No finding could be matched to exactly one logical ID under Resources in template.yaml", proc.out)

    CHILDREN_ANCHORED = ("WebSG/SecurityGroupIngress/0", "WebSG/SecurityGroupEgress/0",
                         "WebSG/SecurityGroupEgress/default", "WebSG/SecurityGroupIngress", "Detector/detector",
                         "WebSG")
    CHILDREN_UNANCHORED = ("DupSG/SecurityGroupIngress/0", "WebSG2/SecurityGroupIngress/0")

    def child_blocked(self):
        addresses = self.CHILDREN_ANCHORED + self.CHILDREN_UNANCHORED
        return stub.complete(verdict="BLOCKED", exit_code=1,
                             findings=[cfn_finding(a) for a in addresses],
                             sarif_results=[sarif_result(a) for a in addresses])

    def test_child_findings_anchor_to_the_parent_line(self):
        self.write("sg.yaml", CHILD_TEMPLATE_YAML)
        with stub.Stub(poll=self.child_blocked()) as server:
            proc = self.run_gate(server.url, iac_kind="cloudformation-template", iac_file="sg.yaml",
                                 aws_account="111122223333", aws_region="us-east-1")
        self.assertEqual(proc.returncode, 1, proc.out)
        by_address = {re.search(r"-- on (\S+)", line).group(1): line for line in self.annotations(proc)}
        self.assertEqual(set(by_address), set(self.CHILDREN_ANCHORED + self.CHILDREN_UNANCHORED))
        parent_line = {"WebSG": self.line_of(CHILD_TEMPLATE_YAML, "  WebSG:"),
                       "Detector": self.line_of(CHILD_TEMPLATE_YAML, "  Detector:")}
        for address in self.CHILDREN_ANCHORED:
            line = parent_line[address.split("/")[0]]
            self.assertIn("file=sg.yaml,line={0}::".format(line), by_address[address], address)
        for address in self.CHILDREN_UNANCHORED:
            self.assertNotIn("file=", by_address[address], address)
            self.assertIn("source location unresolved", by_address[address])
        self.assertIn("6/8 blocking finding(s) anchored to their logical ID's line in 'sg.yaml' "
                      "(6 SARIF result(s) located)", proc.out)

        with open(os.path.join(self.dir, "report.sarif")) as fh:
            results = json.load(fh)["runs"][0]["results"]
        located = {r["locations"][0]["logicalLocations"][0]["fullyQualifiedName"]: r["locations"][0].get("physicalLocation")
                   for r in results}
        for address in self.CHILDREN_ANCHORED:
            self.assertEqual(located[address], {"artifactLocation": {"uri": "sg.yaml"},
                                                "region": {"startLine": parent_line[address.split("/")[0]]}}, address)
        for address in self.CHILDREN_UNANCHORED:
            self.assertIsNone(located[address], address)

    def test_change_set_and_pulumi_never_anchor(self):
        # Every source a resolver could use sits beside the input: a matching .tf block, a template
        # naming each top-level finding, and one naming each child finding's parent. None may be used.
        self.write("main.tf", 'resource "aws_s3_bucket" "DataBucket" {}\n')
        self.write("template.yaml", TEMPLATE_YAML)
        self.write("sg.yaml", CHILD_TEMPLATE_YAML)
        self.write("cs.json", CHANGE_SET_PAGE_1)
        self.write("preview.json", PULUMI_PREVIEW)
        addresses = self.ADDRESSES + self.CHILDREN_ANCHORED + self.CHILDREN_UNANCHORED
        poll = stub.complete(verdict="BLOCKED", exit_code=1, findings=[cfn_finding(a) for a in addresses],
                             sarif_results=[sarif_result(a) for a in addresses])
        for kind, iac_file in (("cloudformation-change-set", "cs.json"), ("pulumi-preview", "preview.json")):
            with self.subTest(kind=kind):
                with stub.Stub(poll=poll) as server:
                    proc = self.run_gate(server.url, iac_kind=kind, iac_file=iac_file)
                self.assertEqual(proc.returncode, 1, proc.out)
                annotations = self.annotations(proc)
                self.assertEqual(len(annotations), len(addresses))
                for line in annotations:
                    self.assertNotIn("file=", line)
                self.assertIn("not anchored to source lines: a {0} input has no source file".format(kind), proc.out)

    def test_template_anchors_come_from_the_uploaded_template(self):
        # The template changes after the upload: the anchors must still be the uploaded lines, the
        # ones the server judged, not lines from a second read of the file.
        self.write("template.yaml", TEMPLATE_YAML)

        def rewrite(request):
            self.write("template.yaml", "# added\n# after\n# upload\n" + TEMPLATE_YAML)
            return 200, None

        poll = stub.complete(verdict="BLOCKED", exit_code=1, findings=[cfn_finding("DataBucket")])
        with stub.Stub(poll=poll, routes={("PUT", "/upload/" + stub.UID): rewrite}) as server:
            proc = self.run_gate(server.url, iac_kind="cloudformation-template", iac_file="template.yaml",
                                 aws_account="111122223333", aws_region="us-east-1")
            self.assertEqual(json.loads(server.uploaded())["document"], TEMPLATE_YAML)
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assertTrue(self.read_bytes("template.yaml").startswith(b"# added"))
        line = self.line_of(TEMPLATE_YAML, "  DataBucket:")
        self.assertEqual(len(self.annotations(proc)), 1)
        self.assertIn("file=template.yaml,line={0}::".format(line), self.annotations(proc)[0])

    def test_terraform_anchoring_unchanged(self):
        self.write("plan.json", PLAN)
        self.write("main.tf", 'resource "aws_s3_bucket" "logs" {}\n')
        poll = stub.complete(verdict="BLOCKED", exit_code=1, findings=[cfn_finding("aws_s3_bucket.logs")])
        with stub.Stub(poll=poll) as server:
            proc = self.run_gate(server.url, plan_json="plan.json")
        self.assertEqual(proc.returncode, 1, proc.out)
        self.assertIn("::error title=imPAC tfgate,file=main.tf,line=1::", proc.out)
        self.assertIn("1/1 blocking finding(s) anchored to a source line from '.'", proc.out)


class CloudFormationResolverUnit(unittest.TestCase):

    def resolve(self, text, address, name="t.template"):
        directory = tempfile.mkdtemp(prefix="tfgate-resolver-")
        self.addCleanup(shutil.rmtree, directory, True)
        # The resolver reads the template from the gate input gate.sh built, as in a real run.
        snapshot = os.path.join(directory, "gate-input.json")
        with open(snapshot, "wb") as fh:
            fh.write(json.dumps({"impac_gate_input": 1, "kind": "cloudformation-template", "document": text},
                                ensure_ascii=False).encode("utf-8"))
        old = os.getcwd()
        os.chdir(directory)
        try:
            resolver = render.resolver_for("cloudformation-template", ".", name, snapshot)
            return resolver.resolve(address, "aws_s3_bucket")
        finally:
            os.chdir(old)

    def test_json_pretty(self):
        text = json.dumps({"Resources": {"A": {"Type": "AWS::S3::Bucket", "Properties": {"B": 1}},
                                         "B": {"Type": "AWS::S3::Bucket"}},
                           "Outputs": {"A": {"Value": "x"}}}, indent=2)
        lines = text.splitlines()
        self.assertEqual(self.resolve(text, "A"), ("t.template", lines.index('    "A": {') + 1, False))
        # "B" is also a property key one level deeper: only the resource-level line counts.
        self.assertEqual(self.resolve(text, "B")[1], lines.index('    "B": {') + 1)
        self.assertEqual(self.resolve(text, "C"), ("", 0, False))

    def test_json_crlf(self):
        self.assertEqual(self.resolve(TEMPLATE_JSON_CRLF, "WebBucket"), ("t.template", 4, False))

    def test_json_minified_anchors_to_its_one_line(self):
        text = '{"Resources":{"A":{"Type":"AWS::S3::Bucket","Properties":{"B":1}},"B":{"Type":"x"}}}'
        self.assertEqual(self.resolve(text, "A"), ("t.template", 1, False))
        self.assertEqual(self.resolve(text, "Type"), ("", 0, False))
        self.assertEqual(self.resolve(text, "Properties"), ("", 0, False))

    def test_json_first_child_on_the_resources_line(self):
        # `"Resources": { "Bucket": {` on one line: the children are Bucket and Topic, never the
        # attribute keys on the lines after it.
        text = ('{\n'
                '  "Resources": { "Bucket": {\n'
                '      "Type": "AWS::S3::Bucket",\n'
                '      "Properties": { "BucketName": "b" }\n'
                '    },\n'
                '    "Topic": {\n'
                '      "Type": "AWS::SNS::Topic"\n'
                '    }\n'
                '  },\n'
                '  "Outputs": { "Bucket": { "Value": "x" } }\n'
                '}\n')
        self.assertEqual(self.resolve(text, "Bucket"), ("t.template", 2, False))
        self.assertEqual(self.resolve(text, "Topic"), ("t.template", 6, False))
        for attribute in ("Type", "Properties", "BucketName", "Value"):
            self.assertEqual(self.resolve(text, attribute), ("", 0, False), attribute)

    def test_logical_id_equal_to_an_attribute_key(self):
        # A resource whose logical ID is also an attribute key elsewhere anchors to the resource,
        # in JSON and in YAML.
        text = json.dumps({"Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"Tags": []}},
                                         "Properties": {"Type": "AWS::SNS::Topic"}}}, indent=2)
        self.assertEqual(self.resolve(text, "Properties")[1], text.split("\n").index('    "Properties": {') + 1)
        yaml_text = ("Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      Tags: []\n"
                     "  Properties:\n    Type: AWS::SNS::Topic\n")
        self.assertEqual(self.resolve(yaml_text, "Properties")[1], 6)

    def test_duplicate_top_level_resources_in_json_is_unanchored(self):
        text = '{\n"Resources": {"A": {}},\n"Resources": {"B": {}}\n}\n'
        self.assertEqual(self.resolve(text, "A"), ("", 0, False))
        self.assertEqual(self.resolve(text, "B"), ("", 0, False))

    def test_yaml_flow_or_sequence_under_resources_is_unanchored(self):
        self.assertEqual(self.resolve("Resources: { A: {\n    Type: x },\n  B: { Type: y } }\n", "B"), ("", 0, False))
        self.assertEqual(self.resolve("Resources:\n  - A: 1\n  - B: 2\n", "A"), ("", 0, False))

    def test_yaml_duplicate_and_absent(self):
        self.assertEqual(self.resolve(TEMPLATE_YAML, "DupBucket"), ("", 0, False))
        self.assertEqual(self.resolve(TEMPLATE_YAML, "Missing"), ("", 0, False))
        self.assertEqual(self.resolve(TEMPLATE_YAML, "Topic")[1], TEMPLATE_YAML.splitlines().index("  Topic:") + 1)

    def test_yaml_quoted_keys_and_comments(self):
        text = "Resources:\n  # a comment\n  'Quoted':\n    Type: x\n  \"Double\": # note\n    Type: y\n"
        self.assertEqual(self.resolve(text, "Quoted")[1], 3)
        self.assertEqual(self.resolve(text, "Double")[1], 5)

    def test_yaml_flow_style_is_unanchored(self):
        self.assertEqual(self.resolve("Resources: {A: {Type: x}}\n", "A"), ("", 0, False))

    def test_two_top_level_resources_keys_is_unanchored(self):
        self.assertEqual(self.resolve("Resources:\n  A:\n    Type: x\nResources:\n  B:\n    Type: y\n", "A"),
                         ("", 0, False))

    def test_nested_resources_key_does_not_confuse(self):
        text = "Resources:\n  A:\n    Type: x\n    Properties:\n      Resources:\n        B: 1\n"
        self.assertEqual(self.resolve(text, "A")[1], 2)
        self.assertEqual(self.resolve(text, "B"), ("", 0, False))

    def test_address_must_be_a_plain_logical_id(self):
        text = "Resources:\n  A:\n    Type: x\n"
        for address in ("aws_s3_bucket.A", "module.m.A", "A[0]", "", "A "):
            self.assertEqual(self.resolve(text, address), ("", 0, False), address)

    def test_level_comes_from_the_first_entry_whatever_it_is(self):
        # An Fn::ForEach loop first under Resources: the key pattern cannot read that line, but it
        # still sets resource level, so a deeper property key named like a logical ID never anchors.
        text = ("Transform: AWS::LanguageExtensions\n"
                "Resources:\n"
                "  Fn::ForEach::Buckets:\n"
                "    - Name\n"
                "    - [a, b]\n"
                "    - Bucket${Name}:\n"
                "        Type: AWS::S3::Bucket\n"
                "        Properties:\n"
                "          Logs: x\n"
                "  Logs:\n"
                "    Type: AWS::S3::Bucket\n"
                "  Queue:\n"
                "    Type: AWS::SQS::Queue\n"
                "    Properties:\n"
                "      Topic: y\n")
        self.assertEqual(self.resolve(text, "Logs")[1], 10)
        self.assertEqual(self.resolve(text, "Queue")[1], 12)
        self.assertEqual(self.resolve(text, "Topic"), ("", 0, False))
        nested = "Resources:\n  Fn::ForEach::X:\n    - N\n    - [a]\n    - Q${N}:\n        Topic: y\n"
        self.assertEqual(self.resolve(nested, "Topic"), ("", 0, False))

    def test_only_cr_lf_end_a_line(self):
        # U+2028, NEL and form feed inside a string are not line breaks to the reviewer's diff.
        text = 'Resources:\n  A:\n    Type: x\n    Properties: {D: "a\u2028b\u0085c\x0cd"}\n  B:\n    Type: y\n'
        self.assertEqual(self.resolve(text, "B")[1], 5)
        self.assertEqual(self.resolve(text.replace("\n", "\r"), "B")[1], 5)

    def test_child_forms_anchor_to_the_parent_line(self):
        children = ("WebSG/SecurityGroupIngress/0", "WebSG/SecurityGroupIngress/12", "WebSG/SecurityGroupEgress/0",
                    "WebSG/SecurityGroupEgress/default", "WebSG/SecurityGroupIngress", "WebSG/SecurityGroupEgress")
        web = CHILD_TEMPLATE_YAML.split("\n").index("  WebSG:") + 1
        detector = CHILD_TEMPLATE_YAML.split("\n").index("  Detector:") + 1
        for address in children:
            self.assertEqual(self.resolve(CHILD_TEMPLATE_YAML, address), ("t.template", web, False), address)
        self.assertEqual(self.resolve(CHILD_TEMPLATE_YAML, "Detector/detector"), ("t.template", detector, False))
        # The parent's own finding is unchanged.
        self.assertEqual(self.resolve(CHILD_TEMPLATE_YAML, "WebSG"), ("t.template", web, False))
        text = json.dumps({"Resources": {"WebSG": {"Type": "AWS::EC2::SecurityGroup"},
                                         "Detector": {"Type": "AWS::GuardDuty::Detector"}}}, indent=2)
        lines = text.split("\n")
        self.assertEqual(self.resolve(text, "WebSG/SecurityGroupEgress/default")[1], lines.index('    "WebSG": {') + 1)
        self.assertEqual(self.resolve(text, "Detector/detector")[1], lines.index('    "Detector": {') + 1)

    def test_child_of_a_duplicated_or_absent_parent_is_unanchored(self):
        for address in ("DupSG/SecurityGroupIngress/0", "DupSG/SecurityGroupEgress/default",
                        "Missing/detector", "/SecurityGroupIngress/0", "aws_s3_bucket.WebSG/SecurityGroupIngress/0",
                        "WebSG[0]/SecurityGroupIngress/0"):
            self.assertEqual(self.resolve(CHILD_TEMPLATE_YAML, address), ("", 0, False), address)

    def test_child_parent_is_the_first_segment_not_a_prefix(self):
        # Only WebSG is declared: WebSG2's child must not land on it.
        self.assertEqual(self.resolve(CHILD_TEMPLATE_YAML, "WebSG2/SecurityGroupIngress/0"), ("", 0, False))
        # Both declared: each child lands on its own parent.
        text = ("Resources:\n  WebSG:\n    Type: AWS::EC2::SecurityGroup\n"
                "  WebSG2:\n    Type: AWS::EC2::SecurityGroup\n")
        self.assertEqual(self.resolve(text, "WebSG2/SecurityGroupIngress/0"), ("t.template", 4, False))
        self.assertEqual(self.resolve(text, "WebSG/SecurityGroupIngress/0"), ("t.template", 2, False))

    def test_unreadable_gate_input(self):
        resolver = render.resolver_for("cloudformation-template", ".", "t.yaml", "/nonexistent/gate-input.json")
        self.assertEqual(resolver.resolve("A"), ("", 0, False))


# =================================================================================================
# packaging
# =================================================================================================

class Packaging(unittest.TestCase):

    def test_sha256sums_match_scripts(self):
        with open(os.path.join(SCRIPTS, "SHA256SUMS.txt")) as fh:
            entries = [line.split() for line in fh if line.strip()]
        self.assertEqual(sorted(name for _, name in entries), ["gate.sh", "render.py"])
        for digest, name in entries:
            with open(os.path.join(SCRIPTS, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest, name)

    def test_new_inputs_reach_the_script_through_the_environment(self):
        with open(os.path.join(ROOT, "action.yml")) as fh:
            action = fh.read()
        with open(os.path.join(ROOT, "gitlab", "tfgate.gitlab-ci.yml")) as fh:
            gitlab = fh.read()
        for name in ("iac-kind", "iac-file", "cfn-parameters", "aws-account", "aws-region", "aws-partition"):
            var = "INPUT_" + name.upper().replace("-", "_")
            impac = "IMPAC_" + name.upper().replace("-", "_")
            self.assertIn("        {0}: ${{{{ inputs.{1} }}}}\n".format(var, name), action)
            self.assertIn("      {0}=\"${1}\" \\\n".format(var, impac), gitlab)
            self.assertIn("    {0}: ''".format(impac) if name != "iac-kind" else "    IMPAC_IAC_KIND: 'terraform'", gitlab)
        # No input is interpolated into a command line.
        run_lines = [line for line in action.splitlines() if line.strip().startswith("run:")]
        self.assertEqual(run_lines, ['      run: bash "${GATE_SCRIPT_DIR}/gate.sh"'])

    def test_plan_json_not_required(self):
        with open(os.path.join(ROOT, "action.yml")) as fh:
            action = fh.read()
        block = action.split("  plan-json:\n", 1)[1].split("\n  iac-file:", 1)[0]
        self.assertIn("required: false", block)


if __name__ == "__main__":
    unittest.main()
