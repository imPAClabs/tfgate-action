# imPAC tfgate

Gate infrastructure-as-code changes against the live policies on **your** imPAC deployment: a
Terraform plan, or on a V2 deployment a CloudFormation template or change set, or a Pulumi preview
or stack export ([Other IaC kinds](#other-iac-kinds)).

tfgate is a thin client. It uploads your `terraform show -json` output (or the other kind's file)
to your own imPAC deployment, the deployment evaluates it against the policies currently active
there — the imPAC rule corpus *and* any custom rules your team has written — and the verdict, the
JSON report and the SARIF come back to the pipeline. Nothing about the judgment happens on the runner, so
there is no rule corpus baked into a binary to go stale and no second place to configure severity
floors: the gate and the imPAC console are the same evaluator reading the same rules.

Both GitHub Actions and GitLab CI are supported. Same client, same server, same exit contract —
only the wrapper differs.

---

## Prerequisites

- An **imPAC deployment**, and its base API URL (e.g. `https://api.yourstack.impac.io`).
- A **pipeline key**, minted in the imPAC console under **Admin → Pipeline Keys**. It is scoped
  `CI_SCANNER`: it can submit plans for evaluation and read back its own results, nothing else.
  Store it as a CI secret — a repository/organisation secret on GitHub, a **masked and protected**
  CI/CD variable on GitLab. Never a literal in a pipeline file.
- A runner with `curl` and `python3`. The client is bash plus the Python 3 standard library only
  (and, on GitHub, `od` and `/dev/urandom`, which every hosted runner has).

**V1 and V2 deployments.** The action works with both. A V2 (Keycloak-based) deployment's pipeline
key looks like `<client_id>:<secret>`; the action spots the colon, exchanges the key for a
short-lived access token at `<api-url>/realms/impac/protocol/openid-connect/token` (override with
`token-url` / `IMPAC_TOKEN_URL`), refreshes it if a long poll outlives it, and calls
`/api/v4/gate/*` with a Bearer token. A V1 key has no colon and keeps using `/it/v3/gate/*`
unchanged. On V2 the admin's default *block-on* is a floor: the server applies the stricter of it
and the pipeline's `block-on`, so a pipeline can tighten the gate but never loosen it. If your
deployment restricts inbound traffic by IP (WAF allowlist), your runners' egress IPs must be on it.

**TLS.** `api-url`, `token-url` and the upload URL the server hands back must be `https://`. Plain
`http://` is accepted only to `localhost`, `127.0.0.1` or `[::1]`, for a stack on the runner itself.
A URL carrying a user name or password, or one that does not parse, is refused without being
printed. Any of these is exit 2 before sending to that URL.

**Credentials.** The key is checked before anything is written or sent, and each access token
before it is used. A V2 key's client_id and secret, and the access token, must each be at least 16
characters from `A-Z a-z 0-9 . _ ~ -`, as minted Pipeline Keys and Keycloak tokens are. A V1 key must
not contain a space, a line break or a control character. No credential may be part of the text the
action writes itself (its messages, its output names, `[REDACTED]`). A key or token that fails is
exit 2 with a fixed message that does not show it, and nothing is sent with it. A V1 key is sent
without the line breaks at its end (a secret saved with a final newline). Any other space or line
break fails, and so does a V2 key with a trailing newline: store the key exactly as it was issued.

---

## GitHub Actions

```yaml
name: terraform-gate

on: [pull_request]

permissions:
  contents: read

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false      # the wrapper rewrites stdout and breaks `show -json`
      - run: |
          terraform init -input=false
          terraform plan -out=tfplan.bin -input=false
          terraform show -json tfplan.bin > plan.json

      - uses: imPAClabs/tfgate-action@v1
        with:
          api-url: https://api.yourstack.impac.io
          pipeline-key: ${{ secrets.IMPAC_PIPELINE_KEY }}
          plan-json: plan.json
          source-dir: .                 # scanned to put findings on the right line of the diff
```

To also publish findings to the GitHub **Security** tab, set `upload-sarif: true` and add
`security-events: write` to the job's `permissions`. Code-scanning upload is available on public
repositories, and on private or internal repositories only with GitHub Advanced Security. Without
it the upload step fails while the gate itself is unaffected — the job log and the inline
annotations still carry the whole verdict.

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api-url` | yes | — | Base URL of your imPAC deployment; must be https (see TLS above). The action appends the gate paths itself. |
| `pipeline-key` | yes | — | `CI_SCANNER`-scoped imPAC pipeline key. Pass from a secret. V2 keys are `<client_id>:<secret>`. |
| `token-url` | no | `<api-url>/realms/impac/protocol/openid-connect/token` | V2 only. Token endpoint for the pipeline key; must be https. |
| `iac-kind` | no | `terraform` | What is gated: `terraform`, `cloudformation-template`, `cloudformation-change-set`, `pulumi-preview`, `pulumi-stack`. See [Other IaC kinds](#other-iac-kinds). |
| `plan-json` | with `terraform` | — | Path to `terraform show -json` output. Ignored, with one notice, for any other kind. |
| `iac-file` | with every other kind | — | Path of the input file for the non-Terraform kinds. Refused with `terraform`. |
| `cfn-parameters` | no | — | `cloudformation-template` only: deploy-time parameter values file. Its contents are never in the action's own messages (see [What is printed](#other-iac-kinds)). |
| `aws-account` | with `cloudformation-template` | — | Account the template deploys to. Optional cross-check for a change set; refused for other kinds. |
| `aws-region` | with `cloudformation-template` | — | Region the template deploys to. Optional cross-check for a change set; refused for other kinds. |
| `aws-partition` | no | `aws` for a template | Partition. For a change set it is sent only when set, as a cross-check; refused for other kinds. |
| `source-dir` | no | `.` | Terraform source root, scanned to resolve `file:line` for annotations. Point it at the directory whose `.tf` files produced the plan. |
| `block-on` | no | `high` | Block on findings at or above this severity: `critical`, `high`, `medium`, `low`. |
| `frameworks` | no | — | Comma-separated framework ids to scope the report to. |
| `framework-block-on` | no | — | Severity floor applied to framework-mapped findings. |
| `timeout-minutes` | no | `10` | How long to wait for the verdict. A timeout is exit 2, never a pass. |
| `poll-interval-seconds` | no | `10` | Seconds between status polls. |
| `report-path` | no | `report.json` | Where to write the JSON report. |
| `sarif-path` | no | `report.sarif` | Where to write the SARIF report. |
| `upload-sarif` | no | `false` | Upload the SARIF to GitHub code scanning. |
| `sarif-category` | no | `impac-tfgate` | Code-scanning category for the upload. One category per logical scan — two uploads sharing a category supersede each other. |
| `ci-provider` | no | `auto` | `auto`, `github` or `gitlab`. Autodetected from the runner's own marker variable; set it only for a runner that sets neither. |

Scoping the report never weakens the gate: `frameworks` narrows what the report tallies, but a
blocking finding outside the scoped frameworks still blocks.

### Outputs

| Output | Description |
|---|---|
| `verdict` | `PASS` or `BLOCKED`. Empty when no verdict was rendered (exit 2). Not written, nor is any other output, in the exit-2 cases listed under [Outputs when the step exits 2](#how-failures-are-reported). |
| `exit-code` | `0`, `1` or `2` — see [Exit codes](#exit-codes). Not written in those same cases; the step itself exits 2. |
| `report-path` | Path to the JSON report written into the workspace. |
| `sarif-path` | Path to the SARIF report written into the workspace. |

---

## GitLab CI

Include the template, pinned to a tag, and give it the two values it needs:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/imPAClabs/tfgate-action/v1/gitlab/tfgate.gitlab-ci.yml'

variables:
  IMPAC_API_URL: 'https://api.yourstack.impac.io'
  # IMPAC_PIPELINE_KEY: set as a MASKED, PROTECTED CI/CD variable in project settings.

terraform-plan:
  stage: build
  image:
    name: hashicorp/terraform:1.9
    entrypoint: [""]        # required: this image's ENTRYPOINT is `terraform` itself, so without
                            # the override GitLab's script lines are passed to terraform as
                            # arguments and the job fails before it runs anything
  script:
    - terraform init && terraform plan -out=tfplan
    - terraform show -json tfplan > plan.json
  artifacts:
    paths: ['plan.json']

terraform-gate:
  extends: .impac_tfgate
  needs: ['terraform-plan']
```

### Variables

Set these under `variables:` on your `terraform-gate` job, or globally.

Set `IMPAC_AWS_ACCOUNT`, `IMPAC_AWS_REGION` and `IMPAC_AWS_PARTITION` on the CloudFormation job itself,
never as project or group CI/CD variables: a Terraform job refuses them, so a group-level value
would make every Terraform gate in the group exit 2.

| Variable | Default | Description |
|---|---|---|
| `IMPAC_API_URL` | — | **Required.** Base URL of your imPAC deployment. |
| `IMPAC_PIPELINE_KEY` | — | **Required.** Set as a masked, protected CI/CD variable — never in the YAML. |
| `IMPAC_TOKEN_URL` | — | V2 only. Token endpoint override; blank uses `<api-url>/realms/impac/protocol/openid-connect/token`. |
| `IMPAC_IAC_KIND` | `terraform` | As `iac-kind`. |
| `IMPAC_PLAN_JSON` | `plan.json` | Path to the plan JSON, passed in as an artifact from the plan job. Ignored, with one notice, for any other kind. |
| `IMPAC_IAC_FILE` | — | As `iac-file`. |
| `IMPAC_CFN_PARAMETERS` | — | As `cfn-parameters`. |
| `IMPAC_AWS_ACCOUNT` | — | As `aws-account`. |
| `IMPAC_AWS_REGION` | — | As `aws-region`. |
| `IMPAC_AWS_PARTITION` | — | As `aws-partition`. |
| `IMPAC_SOURCE_DIR` | `.` | Terraform source root, for resolving findings to `file:line`. |
| `IMPAC_BLOCK_ON` | `high` | Severity floor that blocks: `critical`, `high`, `medium`, `low`. |
| `IMPAC_FRAMEWORKS` | — | Comma-separated framework ids to scope the report to. |
| `IMPAC_FRAMEWORK_BLOCK_ON` | — | Severity floor applied to framework-mapped findings. |
| `IMPAC_TIMEOUT_MINUTES` | `10` | How long to wait for the verdict. |
| `IMPAC_POLL_INTERVAL_SECONDS` | `10` | Seconds between status polls. |
| `IMPAC_REPORT_PATH` | `report.json` | Where to write the JSON report. Kept as an artifact. |
| `IMPAC_SARIF_PATH` | `report.sarif` | Where to write the SARIF report. Kept as an artifact. |
| `IMPAC_DOTENV_PATH` | `gate.env` | Dotenv report artifact carrying the outputs. |
| `IMPAC_CLIENT_BASE` | `https://raw.githubusercontent.com/imPAClabs/tfgate-action` | Where the client scripts are fetched from. Repoint at an internal mirror for air-gapped runners. |
| `IMPAC_CLIENT_REF` | `v1` | Ref to fetch the client at. **Pin a tag, not a branch.** |

Outputs land in a dotenv artifact rather than as step outputs, so later jobs read them as ordinary
variables: `GATE_VERDICT`, `GATE_EXIT_CODE`, `GATE_REPORT_PATH`, `GATE_SARIF_PATH`,
`GATE_BLOCKED_COUNT`, `GATE_UID`.

The template's default image is `python:3.12-slim` and it installs `curl` in `before_script`. If
you override `image`, keep `python3` and `curl` available — the client exits with TOOL ERROR
rather than passing when either is missing.

GitLab's `include:` pulls YAML and nothing else, so the template fetches `scripts/gate.sh` and
`scripts/render.py` from the pinned ref and checks them against `scripts/SHA256SUMS.txt` before
running. A digest mismatch is TOOL ERROR (exit 2), never a pass. The manifest comes from the same
place as the scripts, so the check proves the three files belong together (a truncated or mixed
download fails closed), not where they came from: whoever controls what `IMPAC_CLIENT_BASE` serves
at `IMPAC_CLIENT_REF` can replace all three consistently. Pin a tag, and point a mirror only at a
source you control.

---

## Other IaC kinds

`iac-kind` (GitLab: `IMPAC_IAC_KIND`) picks what is gated. Every kind but `terraform` reads its
input from `iac-file` (`IMPAC_IAC_FILE`) and needs it: without one the gate exits 2. `plan-json` is
then ignored, and the log carries one notice saying so (the GitLab template sets `IMPAC_PLAN_JSON`
to `plan.json` for every job, so it is usually present). `terraform` refuses `iac-file`. Any other
input that does not apply to the kind is refused with exit 2 rather than ignored.

The action wraps the file in a small JSON envelope that names the kind and carries the file verbatim,
checks locally what it can (the file exists, is not empty, is at most 64 MiB, is UTF-8, and is JSON
where the kind is JSON; a parameters file is a JSON list of objects with `ParameterKey`), and
uploads that.

**What is printed.** The action never prints the credentials it holds (see
[How failures are reported](#how-failures-are-reported)), and its own messages never print the
input file's contents or parameter values: a local check that fails names the file, not what is in
it. The server's report is another matter. The console text, the annotations, `report.json` and
`report.sarif` show what the server returns, and that can include values from your input (a
finding's observed values, for example), so keep those artifacts where you would keep the input.

**Server version.** These kinds need a V2 deployment (a `<client_id>:<secret>` pipeline key). With
a V1 key the action refuses them before contacting the server. A V2 deployment whose server predates
these kinds refuses the upload at preflight (`no format_version`) and the gate exits 2 — never a
pass. The `pulumi-*` kinds also need a server with Pulumi support; a server without it answers
"not supported in this version", which is exit 2.

| `iac-kind` | `iac-file` holds | Also needs | Refuses | Findings anchored |
|---|---|---|---|---|
| `cloudformation-template` | the template, JSON or YAML | `aws-account`, `aws-region` (`cfn-parameters`, `aws-partition` optional) | — | to the logical ID's line in the template |
| `cloudformation-change-set` | `aws cloudformation describe-change-set --include-property-values --output json` | — (`aws-*` optional, cross-checked against the stack ARN) | `cfn-parameters` | no |
| `pulumi-preview` | `pulumi preview --json` | — | `cfn-parameters`, `aws-*` | no |
| `pulumi-stack` | `pulumi stack export` | — | `cfn-parameters`, `aws-*` | no |

A nested stack (an `AWS::CloudFormation::Stack` resource) is not expanded and its resources are not
judged: gate each nested stack's own template or change set. Produce the Pulumi files without
`--show-secrets`. Recipes, with a GitHub and a GitLab job for each kind:
[docs/IAC_KINDS.md](docs/IAC_KINDS.md).

---

## How failures are reported

**The job log.** tfgate prints the server's own console rendering of the verdict, byte for byte,
so a verdict read in CI is identical to the same plan evaluated in the imPAC console, except that
the pipeline key, its secret and the access token never appear: everything the action
writes to the log, an annotation, `report.json`, `report.sarif`, a step output or the GitLab dotenv
file is checked as the exact text about to be written, and each of them becomes `[REDACTED]`
wherever it would appear, including as a number the server sent (a secret of digits returned as
`1.234567890123456e15`) and inside a report or SARIF sent as a JSON string. A log line that cannot
be checked (`python3` cannot run) is replaced by one saying a message was withheld. A step output
or dotenv line is written only when the check leaves it unchanged; otherwise it is withheld, a fixed
line names it, and the step exits 2 (see the outputs paragraph below). A `report.json` or
`report.sarif` whose JSON encoding would spell a credential is not written, and the step exits 2.
The token endpoint's response is never printed.
And on GitHub, text the action did not write itself (the console rendering, server messages, paths)
is printed with workflow commands switched off (`::stop-commands::`), and annotation messages are
escaped, so a response cannot add annotations or other commands of its own.

**Outputs when the step exits 2.** The outputs are published once per run, whole or not at all: the
outputs file's contents and the new outputs go to a new file beside it, which is compared with what
was meant and then renamed over the outputs file. A run that exits 2 never writes `PASS` or exit
code `0`. It writes one of two things:

- An empty `verdict` and `exit-code` `2`: after a tool error other than those below, and after a
  server `exit_code` of 2 (which writes the other four outputs too).
- Nothing, with the outputs file left exactly as it was: when an output is withheld; when the new
  file cannot be written whole and renamed (a full disk, a file-size limit, a directory the step
  cannot write to); and after three errors on which the action exits without writing outputs, an
  unknown `ci-provider`, no random token from `/dev/urandom` (GitHub), and no temporary directory.

Outputs that were in the file before the run are not removed. The outputs file (the dotenv file on
GitLab) must be a regular file the step can read and write, or not exist yet, in a directory the
step can write to. A symlink, a directory or any other kind of file is refused (exit 2), except
`/dev/null`, to which nothing is written.

**Inline annotations (GitHub).** Every blocking finding is emitted as an `::error` workflow command
with `file=` and `line=`, so findings land on the changed lines of a pull-request diff. Each
annotation carries the rule, the severity, the resource address, the observed values from your
plan, and a one-line fix:

```
::error file=main.tf,line=28::AWS-RDS-INSTANCE-PUBLIC [CRITICAL] -- on aws_db_instance.public_db
  -- observed publicly_accessible = true -- RDS DB Instances should prohibit public access
  -- fix: publicly_accessible = false
```

On GitLab the same content is written as plain `imPAC tfgate [error]: file:line: …` lines in the
job log, since GitLab does not parse workflow commands onto the diff.

**SARIF.** Written to `sarif-path` / `IMPAC_SARIF_PATH`, with file and line locations resolved.
On GitHub it can be uploaded to code scanning with `upload-sarif: true`; on GitLab it is kept as
a job artifact.

Findings identify a **resource address** rather than a file and line — the server evaluates plan
JSON and never sees your `.tf` files, and Terraform's plan JSON does not record source locations.
The runner holds the checkout, so tfgate resolves the address by scanning `source-dir` for the
matching `resource "TYPE" "NAME"` block, stripping module prefixes and `count`/`for_each` index
suffixes. A finding that resolves to nothing still annotates, with the address in the message and
no line anchor.

---

## Exit codes

The exit contract is frozen and is public API.

| Code | Meaning | What your pipeline should do |
|---|---|---|
| **0** | PASS | proceed |
| **1** | BLOCKED | stop — the plan violates policy |
| **2** | TOOL ERROR | stop — **the plan was not judged at all** |

**The gate fails closed.** Exit 0 happens in exactly one circumstance: the server returned a
completed evaluation with a `PASS` verdict. Everything else that is not a clean `BLOCKED` is
exit 2 — a timeout, an unreachable API, a rejected or expired pipeline key, any non-2xx response,
a server-side evaluation failure, a server that does not support the requested `iac-kind`, or a
response that does not satisfy the contract. Each exits
with a message naming what happened.

Never collapse 1 and 2. Treat every non-zero as a policy failure and a corrupt plan file reads as
a blocked deploy — noisy, but safe. Treat every non-zero as a tool flake to retry past and an
unevaluated plan sails through, silently. On GitLab, leave `allow_failure` at its default of
`false` for the same reason.

---

## License

`action.yml`, the GitLab template and the scripts under `scripts/` are licensed under Apache-2.0
(see `LICENSE`). The imPAC platform that performs the evaluation, and the rule corpus it applies,
are not covered by that license and are provided under imPAC's commercial terms. See `NOTICE`.

## Tests

`python3 -m unittest discover -s tests -v` from the repository root. Offline and standard library
only: a local stub server on 127.0.0.1 stands in for the gate API.

## Support

Issues and feature requests: open an issue on this repository. For rule coverage, framework
mappings, or deployment configuration, contact imPAC support through your usual channel.
