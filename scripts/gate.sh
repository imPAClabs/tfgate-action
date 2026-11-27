#!/usr/bin/env bash
#
# imPAC tfgate — the whole client, in one script.
#
# The evaluation happens on your own imPAC deployment. This script only moves bytes: it registers
# an evaluation, uploads the plan to a presigned URL, asks the server to start, polls until the
# server renders a verdict, then reproduces that verdict locally (files, console output,
# annotations, exit code). It decides nothing about policy.
#
# THE EXIT CONTRACT IS PUBLIC API AND IT IS FAIL-CLOSED:
#
#   0  PASS        server returned COMPLETE + PASS. The ONLY zero exit in this file.
#   1  BLOCKED     server returned COMPLETE + BLOCKED. A real policy verdict.
#   2  TOOL ERROR  no verdict was rendered: timeout, auth failure, non-2xx, FAILED status,
#                  malformed JSON, missing plan file. The plan has NOT been judged.
#
# Never collapse 1 and 2. Treat every non-zero as "policy failure" and a corrupt plan reads as a
# blocked deploy (noisy but safe); treat every non-zero as "tool flake" and retry-then-continue
# waves an unevaluated plan through (silent and fatal). Hence: every failure path here routes
# through die(), which exits 2 with a message naming what happened.

set -uo pipefail

# ---------------------------------------------------------------------------------------------
# Inputs (env, never argv — a token in a command line lands in process listings and in any log
# that echoes the command).
# ---------------------------------------------------------------------------------------------
API_URL="${INPUT_API_URL:-}"
PIPELINE_KEY="${INPUT_PIPELINE_KEY:-}"
# V2 only (see AUTH MODE below): OAuth2 token endpoint the pipeline key is exchanged at. Blank
# means <api-url>/realms/impac/protocol/openid-connect/token, which is where every imPAC V2 stack
# routes Keycloak on its public hostname.
TOKEN_URL="${INPUT_TOKEN_URL:-}"
PLAN_JSON="${INPUT_PLAN_JSON:-}"
# Where to look for the .tf source when resolving file:line. Findings carry a resource address but
# no source location — the server evaluates plan JSON and never sees the .tf files — so the runner
# is the only participant that can establish one. See scripts/render.py.
SOURCE_DIR="${INPUT_SOURCE_DIR:-.}"
BLOCK_ON="${INPUT_BLOCK_ON:-high}"
FRAMEWORKS="${INPUT_FRAMEWORKS:-}"
FRAMEWORK_BLOCK_ON="${INPUT_FRAMEWORK_BLOCK_ON:-}"
TIMEOUT_MINUTES="${INPUT_TIMEOUT_MINUTES:-10}"
POLL_INTERVAL_SECONDS="${INPUT_POLL_INTERVAL_SECONDS:-10}"
REPORT_PATH="${INPUT_REPORT_PATH:-report.json}"
SARIF_PATH="${INPUT_SARIF_PATH:-report.sarif}"

# WHICH INPUT. `terraform` (the default) uploads the plan JSON exactly as before. Every other kind
# uploads a gate input envelope instead: one JSON object that names the kind and carries the input
# file's bytes as a string, built below with the Python standard library:
#
#   {"impac_gate_input": 1, "kind": "...", "document": "<file bytes>",
#    "parameters": "<parameters file bytes>",              (cloudformation-template only, optional)
#    "context": {"account": "...", "region": "...", "partition": "..."}}   (CloudFormation only)
#
# A body without impac_gate_input is a Terraform plan, so the Terraform path is untouched by this.
IAC_KIND="${INPUT_IAC_KIND:-terraform}"
# The input file for every kind but terraform (whose input stays plan-json).
IAC_FILE="${INPUT_IAC_FILE:-}"
# cloudformation-template only: deploy-time parameter values, the JSON list of
# {ParameterKey, ParameterValue} objects `aws cloudformation create-stack --parameters` reads.
# NoEcho values travel in this file, so no message below ever prints its contents.
CFN_PARAMETERS="${INPUT_CFN_PARAMETERS:-}"
# Where the template deploys: required for cloudformation-template. A change set names its own
# stack ARN, so for a change set these are an optional cross-check the server applies.
AWS_ACCOUNT="${INPUT_AWS_ACCOUNT:-}"
AWS_REGION="${INPUT_AWS_REGION:-}"
# Blank on purpose: a template defaults it to "aws" below, and a change set sends it only when it
# was set, so a default can never fail the cross-check against a stack in another partition.
AWS_PARTITION="${INPUT_AWS_PARTITION:-}"

# AUTH MODE.
#
# The key's shape picks the platform, so the same action works against both:
#   - V1 (SaaS, rest/v3): the key is a single opaque token, sent as the Authorization header to
#     /it/v3/gate/*.
#   - V2 (self-hosted and SaaS-v4, /api/v4): the key is "<client_id>:<secret>" as the Admin
#     Console's Pipeline Keys tab prints it. It is exchanged for a short-lived access token at the
#     Keycloak token endpoint (client_credentials), and that token goes out as
#     "Authorization: Bearer <token>" to /api/v4/gate/*. V1 keys never contain a colon.
#
# V1 AUTH HEADER SHAPE (the overrides below apply to V1 only; V2 always sends a Bearer token).
#
# The gate API matches the Authorization header value verbatim against the pipeline key, so the
# header must carry the BARE token:
#   Authorization: <token>            (correct)
#   Authorization: Bearer <token>     (401 — the lookup misses)
#
# The two overrides exist so a deployment that fronts the API with a proxy expecting a different
# header name or a prefix can be accommodated without changing this script.
AUTH_HEADER_NAME="${GATE_AUTH_HEADER_NAME:-Authorization}"
AUTH_HEADER_PREFIX="${GATE_AUTH_HEADER_PREFIX:-}"

# Where step outputs go. Outside Actions (local tests) this is a throwaway file.
GITHUB_OUTPUT="${GITHUB_OUTPUT:-/dev/null}"

# ---------------------------------------------------------------------------------------------
# CREDENTIALS
#
# The credentials this script holds (the pipeline key as a whole, a V2 key's secret, the access
# token) never reach what it writes. A V2 key's client_id on its own is not one of them: it is an
# identifier, which the server shows in its own views, and it is written as it is. Two rules, one
# implementation of each in render.py:
#
#   - THE INTAKE CONTRACT (render.py --check-credentials), checked before anything is written or
#     sent, and on each access token before it is used. A V2 client_id and secret and an access
#     token must be at least 16 characters, each one of A-Z a-z 0-9 . _ ~ -; a V1 key, less the line
#     breaks at its end, must hold no whitespace or control character. None may occur in the text
#     this action writes on its own (the text of gate.sh and render.py, the dotenv names built from
#     it, the per-run token below). A key that fails is dropped before the first line is written and
#     refused with a fixed message; so is a token, before it is used. The intake reads that source
#     text and those generated names, not every record this script assembles from them: a key equal
#     to an assembled record (an output's name joined to its value) passes the intake and is caught
#     by the final pass, which withholds that output.
#   - THE FINAL PASS (render.py --redact-text): every byte written to the job log or the step outputs
#     goes through it as the whole record about to be written, newline and framing included. Only
#     the ::stop-commands:: frames are written around it; they hold literals and the per-run token,
#     which is drawn so that it holds no key. A log line the pass cannot check is replaced by a fixed
#     line saying so. A step output it changes or cannot check is withheld, and the run's other
#     outputs with it: the outputs file is left as it was, a fixed line names the output, and the
#     step exits 2 (Step outputs, below).
#
# The responses are also redacted as they land (redact_body), so what is shown and sent back already
# has [REDACTED] in place of a credential.
# ---------------------------------------------------------------------------------------------
# Every python3 call runs with -I: the working directory, the script's own directory, PYTHON*
# variables and the user's site-packages never put a module in front of the standard library's.
RENDER_PY="${GATE_SCRIPT_DIR:-$(dirname "$0")}/render.py"
redact_env() {
    GATE_REDACT_KEY="$PIPELINE_KEY" GATE_REDACT_HEADER="${AUTH_HEADER_FILE:-}" "$@"
}
final_pass() {
    redact_env python3 -I "$RENDER_PY" --redact-text 2>/dev/null
}
check_credentials() {
    # rc 0 accepted, 3 key refused, 4 access token refused, 5 V2 key with an empty part; else unchecked
    GATE_CMD_TOKEN="$CMD_TOKEN" redact_env python3 -I "$RENDER_PY" --check-credentials 2>/dev/null
}
WITHHELD="a message was withheld: python3 could not run to check it for credentials"
redacted() {
    # $1 = the exact text to write, $2 = fixed text written instead when the final pass cannot run
    printf '%s' "$1" | final_pass || printf '%s' "$2"
}

# ---------------------------------------------------------------------------------------------
# CI PROVIDER
#
# One script, two providers. The submit/poll/verdict/fail-closed logic is identical everywhere and
# must stay in ONE place: if it were forked per provider, the half that drifts is the half that
# decides whether a plan was judged at all.
#
# Only three things actually differ, and each is isolated behind a function below:
#   1. where the run's provenance comes from (GITHUB_* vs CI_*)
#   2. how a step output is published  (GITHUB_OUTPUT file vs a dotenv artifact)
#   3. how a log annotation is written (::workflow commands vs plain prefixed lines)
#
# Autodetected, because both runners set an unambiguous marker of their own. The override exists
# for a runner that sets neither (a container invoked by hand) or somehow sets both.
#
# WORKFLOW COMMANDS ARE CODE. GitHub reads a line of the job log (stdout or stderr, split at CR or
# LF) as a command when it starts with "::" (or holds the older "##[" form), so any text this
# script prints that it did not write itself (a server message, the console rendering, a path or
# value from the inputs) could add an annotation or mask a value if printed raw. So:
#   - an annotation's message is escaped by escape_data, the rule render.py applies to the
#     annotations it writes (% -> %25, CR -> %0D, LF -> %0A), so it stays one command;
#   - every other line that carries such text is printed on GitHub between ::stop-commands::<token>
#     and ::<token>::, which turns command processing off for the lines between. The token is random
#     per run, so text inside cannot close the block early. A line built only from literals and
#     validated numbers is printed as it is (log_fixed, die_fixed).
# GitLab interprets nothing in the log, so there text is printed as it is, except that an
# annotation is kept to one line (single_line) so a message cannot fake a second one.
escape_data() {
    local s="$1"
    s="${s//%/%25}"
    s="${s//$'\r'/%0D}"
    s="${s//$'\n'/%0A}"
    printf '%s' "$s"
}
single_line() {
    local s="$1"
    s="${s//$'\r\n'/ }"
    s="${s//$'\r'/ }"
    s="${s//$'\n'/ }"
    printf '%s' "$s"
}

CI_PROVIDER="${INPUT_CI_PROVIDER:-auto}"
if [ "$CI_PROVIDER" = "auto" ]; then
    if [ -n "${GITLAB_CI:-}" ]; then
        CI_PROVIDER="gitlab"
    elif [ -n "${GITHUB_ACTIONS:-}" ]; then
        CI_PROVIDER="github"
    else
        # Not "fail": the gate must still run for someone driving the script directly, and the
        # GitHub emitters degrade to readable plain text anywhere. Provenance is simply absent,
        # which every consumer already tolerates.
        CI_PROVIDER="github"
    fi
fi

# A V1 key (no colon) saved with line breaks at its end, as a secret written with echo is, is sent
# without them: sent as they were, they would end the request's headers early. They are dropped
# here, before the intake contract below. A V2 key keeps them and is refused, as its token endpoint
# would refuse the secret.
case "$PIPELINE_KEY" in
    *:*) ;;
    *) while :; do
           case "$PIPELINE_KEY" in
               *$'\n'|*$'\r') PIPELINE_KEY="${PIPELINE_KEY%?}" ;;
               *) break ;;
           esac
       done ;;
esac

# The stop-commands token (see WORKFLOW COMMANDS ARE CODE above): 128 random bits, GitHub only. Its
# frames are written outside the final pass, so it is drawn again (up to 8 draws) while it holds a
# part of the key; a key still inside it fails the intake contract below.
token_holds_key() {
    local part
    for part in "${PIPELINE_KEY%%:*}" "${PIPELINE_KEY#*:}"; do
        [ -n "$part" ] && case "$CMD_TOKEN" in *"$part"*) return 0 ;; esac
    done
    return 1
}
CMD_TOKEN=""
if [ "$CI_PROVIDER" = "github" ]; then
    for draw in 1 2 3 4 5 6 7 8; do
        CMD_TOKEN=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
        case "$CMD_TOKEN" in
            *[!0-9a-f]*|"") CMD_TOKEN="" ;;
        esac
        token_holds_key || break
    done
fi

# The intake contract (CREDENTIALS, above), before the first line is written. A key that fails it is
# dropped here, so nothing below holds it, and refused before any network call.
CREDENTIAL_RC=0
if [ -n "$PIPELINE_KEY" ]; then
    check_credentials || CREDENTIAL_RC=$?
    [ "$CREDENTIAL_RC" -eq 0 ] || PIPELINE_KEY=""
fi

case "$CI_PROVIDER" in
    github|gitlab) ;;
    *)
        # A key the intake refused is no longer held, so the value is not shown with it.
        shown=" $(escape_data "$CI_PROVIDER")"
        [ "$CREDENTIAL_RC" -eq 0 ] || shown=""
        redacted "::error title=imPAC tfgate::TOOL ERROR — unknown ci-provider${shown} (expected github or gitlab)"$'\n' \
            "::error title=imPAC tfgate::TOOL ERROR — ${WITHHELD}"$'\n'
        exit 2 ;;
esac
if [ "$CI_PROVIDER" = "github" ] && [ "${#CMD_TOKEN}" -ne 32 ]; then
    redacted "::error title=imPAC tfgate::TOOL ERROR — could not read a random token from /dev/urandom"$'\n' \
        "::error title=imPAC tfgate::TOOL ERROR — ${WITHHELD}"$'\n'
    exit 2
fi

# GitLab has no $GITHUB_OUTPUT equivalent. Its idiom is a dotenv report artifact, which the job
# declares as artifacts:reports:dotenv so later jobs can consume the values as variables.
GATE_DOTENV="${INPUT_DOTENV_PATH:-gate.env}"

# Provenance, per provider. One field per call so the mapping reads as a table and a new provider
# is a new case rather than a new copy of the create-request builder.
#
# All best-effort: an absent variable yields an empty string, which the request builder omits
# rather than sending as "". This is DISPLAY CONTEXT ONLY — the server persists it against a
# closed allow-list and never branches on it, because everything here is controlled by whoever
# holds the pipeline key.
gate_prov() {
    if [ "$CI_PROVIDER" = "gitlab" ]; then
        case "$1" in
            # CI_PROJECT_PATH nests: "group/subgroup/project" is ordinary on GitLab.
            repo)        printf '%s' "${CI_PROJECT_PATH:-}" ;;
            ref)         printf '%s' "${CI_COMMIT_REF_NAME:-}" ;;
            sha)         printf '%s' "${CI_COMMIT_SHA:-}" ;;
            ref_name)    printf '%s' "${CI_COMMIT_REF_NAME:-}" ;;
            event)       printf '%s' "${CI_PIPELINE_SOURCE:-}" ;;
            # The user who started the PIPELINE, except on a manual job where GitLab reports
            # whoever started the JOB. Either way it is the human a reviewer wants, which is the
            # question this field answers.
            actor)       printf '%s' "${GITLAB_USER_LOGIN:-}" ;;
            # CI_PIPELINE_NAME is only set when the project defines workflow:name, which most do
            # not, so fall back to the stage rather than sending nothing.
            workflow)    printf '%s' "${CI_PIPELINE_NAME:-${CI_JOB_STAGE:-}}" ;;
            # ID is instance-unique and is what the pipeline URL needs; IID is the per-project
            # number a human recognises. Both are recorded.
            run_id)      printf '%s' "${CI_PIPELINE_ID:-}" ;;
            run_number)  printf '%s' "${CI_PIPELINE_IID:-}" ;;
            # No analogue: a GitLab retry creates a new job rather than incrementing an attempt.
            run_attempt) printf '%s' "" ;;
            job)         printf '%s' "${CI_JOB_NAME:-}" ;;
            # IID, not ID — the per-project number that appears in the MR URL. Set ONLY on
            # merge-request pipelines, so this is legitimately empty on a branch pipeline.
            pr)          printf '%s' "${CI_MERGE_REQUEST_IID:-}" ;;
            # The only reliable link base for a self-managed or Dedicated instance. Sent even on
            # gitlab.com, where it is redundant with repo, so the reader never guesses a host.
            project_url) printf '%s' "${CI_PROJECT_URL:-}" ;;
            *)           printf '%s' "" ;;
        esac
        return
    fi

    case "$1" in
        repo)        printf '%s' "${GITHUB_REPOSITORY:-}" ;;
        ref)         printf '%s' "${GITHUB_REF:-}" ;;
        sha)         printf '%s' "${GITHUB_SHA:-}" ;;
        ref_name)    printf '%s' "${GITHUB_REF_NAME:-}" ;;
        event)       printf '%s' "${GITHUB_EVENT_NAME:-}" ;;
        actor)       printf '%s' "${GITHUB_ACTOR:-}" ;;
        workflow)    printf '%s' "${GITHUB_WORKFLOW:-}" ;;
        run_id)      printf '%s' "${GITHUB_RUN_ID:-}" ;;
        run_number)  printf '%s' "${GITHUB_RUN_NUMBER:-}" ;;
        run_attempt) printf '%s' "${GITHUB_RUN_ATTEMPT:-}" ;;
        job)         printf '%s' "${GITHUB_JOB:-}" ;;
        # GitHub does not expose the PR number directly; it is derived from the ref in the
        # request builder, which sees the event name and the ref together.
        pr)          printf '%s' "" ;;
        # github.com is the only host, so there is no base to record.
        project_url) printf '%s' "" ;;
        *)           printf '%s' "" ;;
    esac
}

MAX_PLAN_BYTES=67108864   # 64 MiB — the server's documented cap. Refuse locally rather than
                          # burn an upload and collect a 400.

# ---------------------------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------------------------

# log is for a line that carries text this script did not write itself: an input path or value, a
# server id or message, render.py's stderr. On GitHub it is printed with command processing off
# (WORKFLOW COMMANDS ARE CODE, above), the block opened and closed in one write, its markers around
# the checked lines (CREDENTIALS, above). log_fixed is for a line built only from literals and
# validated numbers, printed as it is after the final pass; anything else belongs in log. hold_data
# keeps an untrusted line back so it shares one block with the next one; every printer prints what
# is held first, so the order of the log never changes. Nothing this script means as a command ever
# goes to stderr.
HELD_DATA=""
hold_data() {
    if [ -n "$HELD_DATA" ]; then HELD_DATA="${HELD_DATA}"$'\n'"$*"; else HELD_DATA="$*"; fi
}
flush_held() {
    [ -z "$HELD_DATA" ] || log
}
log() {
    local IFS=$'\n' clean
    set -- ${HELD_DATA:+"$HELD_DATA"} "$@"
    HELD_DATA=""
    if [ "$CI_PROVIDER" = "github" ]; then
        # The trailing "." keeps the checked text's own trailing newlines through $(...).
        clean=$(printf '%s\n' "$*" | final_pass && printf '.') && clean="${clean%.}" \
            || clean="imPAC tfgate: ${WITHHELD}"$'\n'
        printf '::stop-commands::%s\n%s::%s::\n' "$CMD_TOKEN" "$clean" "$CMD_TOKEN" >&2
    else
        redacted "$*"$'\n' "imPAC tfgate: ${WITHHELD}"$'\n' >&2
    fi
}
log_fixed() {
    flush_held
    redacted "$*"$'\n' "imPAC tfgate: ${WITHHELD}"$'\n' >&2
}

# Annotations. GitHub parses ::workflow commands out of the log and hoists them into the job
# summary and the PR diff. GitLab parses nothing, so there the same text is written as a plain
# prefixed line — it lands in the job log, which is where a GitLab reviewer reads it.
#
# NOT emitted as a GitLab Code Quality or SAST artifact: those render in the merge-request widget
# rather than on the diff, need a fingerprint per finding, and pin us to their schema versioning.
# The console output the server renders is the primary human surface on both providers anyway.
annotate() {
    # $1 = error|warning|notice, $2 = message. The tag is a literal, so the line written in place of
    # one the final pass cannot check holds only this script's own words (CREDENTIALS, above).
    flush_held
    if [ "$CI_PROVIDER" = "gitlab" ]; then
        local tag
        case "$1" in error) tag="[error]" ;; warning) tag="[warning]" ;; *) tag="[notice]" ;; esac
        redacted "imPAC tfgate ${tag}: $(single_line "$2")"$'\n' "imPAC tfgate ${tag}: ${WITHHELD}"$'\n'
    else
        redacted "::$1 title=imPAC tfgate::$(escape_data "$2")"$'\n' "::$1 title=imPAC tfgate::${WITHHELD}"$'\n'
    fi
}

notice() { annotate notice "$*"; }

# Step outputs. On GitHub these are real step outputs another step can reference; on GitLab they
# are written to a dotenv file the job exposes via artifacts:reports:dotenv. Keys are upper-cased
# and dashes become underscores there, because a dotenv key must be a valid shell identifier —
# "exit-code" would be silently unusable as a variable.
#
# A run publishes one set of outputs, whole or not at all (CREDENTIALS, above). emit_output builds a
# record and puts it through the final pass; write_outputs publishes the set only if the pass
# returned every record unchanged, and only whole (publish_outputs). No name is written twice. What
# a run that exits 2 writes is therefore one of three things, and never a PASS verdict or a 0 exit
# code:
#   - after a tool error that ends in fail_closed: one set of two, an empty verdict and exit-code 2,
#     unless the third case applies to that set;
#   - after a server exit_code 2: one set of six, with an empty verdict and exit-code 2, with the
#     same exception;
#   - nothing, in two cases. After a withheld record, or a set that could not be published, the
#     outputs file is byte for byte what it was, a fixed line names each output not written, and
#     fail_closed adds no set of its own. And the three errors that exit without fail_closed write
#     no output: an unknown ci-provider, no random token, and no temporary directory.
# Records that were in the file before the run stay in it in every case: nothing here removes one.
#
# publish_outputs replaces the outputs file and never appends to it, because an append that stops
# part-way (a full disk, a file-size limit) leaves the first records of a set behind. The file's
# contents and then the set go to a new file beside it, which mktemp makes under a name not in use
# (it refuses a name that exists, a symlink included). The new file is compared byte for byte with
# what was meant, and only then renamed over the outputs file. If any step fails, the new file is
# removed, the outputs file is as it was, and nothing is appended in its place. The file keeps its
# mode; a new one gets the mode an append would have created it with. Only a regular file this step
# may write, or a name not in use, is replaced: a symlink (its target's contents would be copied
# into a new file), a directory, a FIFO or a device is refused. The one exception is /dev/null, the
# default outside Actions: it keeps nothing, so nothing is published to it and the run goes on.
#
# This script's own printf writes to a file in two places (stage_outputs here, the key in
# ensure_token), each time from a subshell whose own output is that file. A write that fails can
# leave its bytes in the output buffer of the shell that made it, and that shell writes them later
# to wherever its output then points; in such a subshell that is still the file, never the job
# log. The signal of a file-size limit ends the subshell too, and not this script.
OUTPUT_WITHHELD=""
OUTPUTS_WRITTEN=""
OUTPUT_SET=""
OUTPUT_NAMES=""
OUTPUT_REFUSED=""
emit_output() {
    [ -z "$OUTPUTS_WRITTEN" ] || return 0
    local record checked
    if [ "$CI_PROVIDER" = "gitlab" ]; then
        record="GATE_$(printf '%s' "$1" | tr '[:lower:]-' '[:upper:]_')=$2"$'\n'
    else
        case "$2" in
            # A value with a line break (a report path can hold one) takes GitHub's multi-line
            # form, so it cannot end its line early and start another output.
            *$'\r'*|*$'\n'*) record="$1<<ghadelimiter_${CMD_TOKEN}"$'\n'"$2"$'\n'"ghadelimiter_${CMD_TOKEN}"$'\n' ;;
            *) record="$1=$2"$'\n' ;;
        esac
    fi
    OUTPUT_NAMES="$OUTPUT_NAMES $1"
    checked=$(printf '%s' "$record" | final_pass && printf '.')
    if [ "$checked" = "${record}." ]; then
        OUTPUT_SET="${OUTPUT_SET}${record}"
    else
        OUTPUT_REFUSED="$OUTPUT_REFUSED $1"
    fi
}
write_outputs() {
    [ -z "$OUTPUTS_WRITTEN" ] || return 0
    OUTPUTS_WRITTEN=1
    local file="$GITHUB_OUTPUT" name
    [ "$CI_PROVIDER" != "gitlab" ] || file="$GATE_DOTENV"
    # What the shell and the commands in publish_outputs say of a failure names the path: discarded.
    if [ -z "$OUTPUT_REFUSED" ] && publish_outputs "$file" 2>/dev/null; then
        return 0
    fi
    OUTPUT_WITHHELD=1
    flush_held
    # Each output the pass refused, or every one when the set could not be published. The name
    # stands between spaces, so the line holds only this script's own words.
    for name in ${OUTPUT_REFUSED:-$OUTPUT_NAMES}; do
        redacted "imPAC tfgate: step output $name was withheld: it held a credential, could not be checked for one, or could not be written"$'\n' \
            "imPAC tfgate: step output $name was withheld: it held a credential, could not be checked for one, or could not be written"$'\n' >&2
    done
}
publish_outputs() {
    # $1 = the outputs file. Returns 0 only when it holds what it held before, then OUTPUT_SET.
    local file="$1" tmp
    [ "$file" != "/dev/null" ] || return 0
    # No operand below starts with a dash.
    case "$file" in -*) file="./$file" ;; esac
    [ ! -L "$file" ] || return 1
    if [ -e "$file" ]; then
        [ -f "$file" ] && [ -w "$file" ] || return 1
    fi
    tmp=$(mktemp "${file}.XXXXXXXX") || return 1
    if stage_outputs "$file" "$tmp" && mv -f "$tmp" "$file"; then
        return 0
    fi
    rm -f "$tmp"
    return 1
}
stage_outputs() {
    # $1 = the outputs file, $2 = the new file. $2 gets $1's contents and mode, then OUTPUT_SET;
    # returns 0 only when $2 then holds exactly those bytes. Where $1 does not exist, $2 gets the
    # mode an append would have created $1 with, once it holds the set.
    if [ -e "$1" ]; then
        cp -p "$1" "$2" && ( printf '%s' "$OUTPUT_SET" ) >> "$2" \
            && { cat < "$1" && printf '%s' "$OUTPUT_SET"; } | same_bytes "$2"
    else
        ( printf '%s' "$OUTPUT_SET" ) >> "$2" && printf '%s' "$OUTPUT_SET" | same_bytes "$2" \
            && chmod "$(printf '%o' "$(( 0666 & ~$(umask) ))")" "$2"
    fi
}
same_bytes() {
    # True when the file $1 holds exactly the bytes on stdin. python3, as cmp is not on every image.
    SB_FILE="$1" python3 -I -c '
import os, sys
with open(os.environ["SB_FILE"], "rb") as fh:
    sys.exit(0 if fh.read() == sys.stdin.buffer.read() else 1)
'
}

# Every abnormal termination goes through here. One place, one exit code, always a reason.
# The log lines go first: GitHub reads stdout and stderr separately, and an annotation must not be
# read while the log's stop-commands block is still open. die is for a message that carries an
# input or server text; die_fixed for one built only from literals and validated numbers.
die() {
    log "imPAC tfgate: TOOL ERROR — $*"
    fail_closed "$*"
}
die_fixed() {
    log_fixed "imPAC tfgate: TOOL ERROR — $*"
    fail_closed "$*"
}
fail_closed() {
    log_fixed "imPAC tfgate: this is NOT a policy verdict. The plan has not been judged; do not merge on the strength of this run."
    annotate error "TOOL ERROR — $1"
    emit_output "verdict" ""
    emit_output "exit-code" "2"
    write_outputs
    exit 2
}

need() {
    command -v "$1" >/dev/null 2>&1 || die_fixed "required command '$1' is not on PATH"
}

# Reads a dotted field out of a JSON file; empty string when absent, rc 3 when unparseable.
# python3 stdlib only: jq is NOT preinstalled on every runner image, and adding an install step
# to a gate is how a gate becomes flaky.
json_get() {
    JG_FILE="$1" JG_PATH="$2" python3 -I -c '
import json, os, sys
try:
    with open(os.environ["JG_FILE"]) as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(3)
cur = doc
for part in os.environ["JG_PATH"].split("."):
    if isinstance(cur, dict) and part in cur:
        cur = cur[part]
    else:
        sys.exit(0)
if cur is None:
    sys.exit(0)
if isinstance(cur, bool):
    sys.stdout.write("true" if cur else "false")
elif isinstance(cur, (dict, list)):
    sys.stdout.write(json.dumps(cur))
else:
    sys.stdout.write(str(cur))
' 2>/dev/null
}

# Best-effort extraction of the server's own error text, truncated so a stray HTML error page
# does not paste a kilobyte into the log.
# True when the body is an API-LEVEL failure: the /it family reports application
# errors with HTTP 200 as {"error": "...", "status": {...}} instead of a 4xx/5xx, so
# a 2xx alone is not proof of success.
#
# This runs AFTER unwrap_envelope (http() unwraps before returning), so a successful
# call has already been reduced to the handler's own payload. That matters for the one
# ambiguous case: a poll of a FAILED evaluation is a SUCCESSFUL call whose payload
# carries an "error" explaining why the worker failed. Post-unwrap both shapes have a
# top-level "error", so the discriminator is whether the body also looks like an
# evaluation row — a row has uid/status, an API error has only error + status object.
has_error_body() {
    HE_FILE="$BODY_FILE" python3 -I -c '
import json, os, sys
try:
    with open(os.environ["HE_FILE"]) as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(1)
if not isinstance(doc, dict):
    sys.exit(1)
if not (isinstance(doc.get("error"), str) and doc["error"]):
    sys.exit(1)
# An evaluation row (uid, or a string status like REQUESTED/RUNNING/FAILED) is a
# successful response whose payload reports a worker-side failure. The poll loop
# renders that with the row own message, so do not intercept it here.
if doc.get("uid") or isinstance(doc.get("status"), str):
    sys.exit(1)
sys.exit(0)
' 2>/dev/null
}

server_error() {
    [ -s "$BODY_FILE" ] || { printf 'no response body.'; return 0; }
    SE_FILE="$BODY_FILE" python3 -I -c '
import json, os
raw = open(os.environ["SE_FILE"], "rb").read()[:4096].decode("utf-8", "replace")
try:
    doc = json.loads(raw)
    msg = None
    if isinstance(doc, dict):
        for key in ("error", "message", "Message", "detail", "errorMessage"):
            if isinstance(doc.get(key), str) and doc[key]:
                msg = doc[key]
                break
    if msg is None:
        msg = json.dumps(doc)[:400]
except Exception:
    msg = " ".join(raw.split())[:400]
print("server said: " + msg)
' 2>/dev/null || printf 'server response was not readable.'
}

# curl wrapper: body to $BODY_FILE, HTTP status to stdout. Deliberately NOT --fail — we want the
# body of a 4xx so the server's error message reaches the user instead of "curl exited 22".
BODY_FILE=""
http() {
    local method="$1" url="$2" data_file="${3:-}"
    local args=(-sS -X "$method" -o "$BODY_FILE" -w '%{http_code}'
                --connect-timeout 15 --max-time 120
                -H 'Accept: application/json')
    if [ "$AUTH_MODE" = v2 ]; then
        # Read from a file (curl -H @file) so the access token never appears in argv.
        args+=(-H "@${AUTH_HEADER_FILE}")
    else
        args+=(-H "${AUTH_HEADER_NAME}: ${AUTH_HEADER_PREFIX}${PIPELINE_KEY}")
    fi
    if [ -n "$data_file" ]; then
        args+=(-H 'Content-Type: application/json' --data-binary "@${data_file}")
    fi
    # Every URL here is under api-url, which check_url has already passed.
    args+=(--proto "$API_PROTO" --proto-redir "$API_PROTO" --globoff)
    local code
    code=$(curl "${args[@]}" "$url" 2>/dev/null || true)
    redact_body "$BODY_FILE"
    unwrap_envelope
    printf '%s' "$code"
}

# A server can echo what it was sent, and its text goes on to every sink and to the next request's
# URL (the uid), so each response is redacted the moment it lands, before anything reads it
# (CREDENTIALS, above). A body that cannot be checked is emptied rather than passed on.
redact_body() {
    # $1 = the response file
    [ -s "$1" ] || return 0
    redact_env python3 -I "$RENDER_PY" --redact "$1" 2>/dev/null || { : > "$1"; } 2>/dev/null
}

# The URLs this script sends anything to (api-url, the token endpoint, the presigned upload URL) are
# parsed here, by urllib.parse rather than by pattern, and must be https, except plain http to a
# loopback host (localhost, 127.0.0.1, [::1]) judged from the parsed host name. A URL with a user
# name or password is refused outright (http://localhost:80@elsewhere/ is a request to elsewhere),
# as is one with whitespace, a control character, a backslash or a non-ASCII character, where
# parsers disagree. Prints the curl --proto value for the URL; on refusal prints the reason and
# returns 3. The reason quotes the URL only when $3 is "show" (a presigned URL carries its
# signature) and the URL parsed with no user name or password.
check_url() {
    # $1 = what the URL is, for the message; $2 = the URL; $3 = show|hide
    CU_NAME="$1" CU_URL="$2" CU_SHOW="${3:-show}" python3 -I -c '
import os, sys
from urllib.parse import urlsplit

name, url = os.environ["CU_NAME"], os.environ["CU_URL"]
shown = " got \x27{0}\x27".format(url) if os.environ["CU_SHOW"] == "show" else ""

def refuse(reason, show=True):
    sys.stdout.write(name + " " + reason + ("," + shown if show and shown else ""))
    sys.exit(3)

if any(ord(c) <= 0x20 or ord(c) >= 0x7f or c == "\\" for c in url):
    refuse("must not contain whitespace, control characters, backslashes or non-ASCII characters", show=False)
# A URL that does not parse, carries a user name or password, or has no host part where one was
# expected (https:user:pw@host) is never echoed: any of them can hold a password. The userinfo
# check runs before the port is read, which is where a malformed authority fails.
try:
    parts = urlsplit(url)
except ValueError:
    refuse("is not a valid URL", show=False)
if "@" in parts.netloc:
    refuse("must not carry a user name or password", show=False)
try:
    parts.port
except ValueError:
    refuse("is not a valid URL", show=False)
shown = shown if parts.netloc else ""
host = parts.hostname or ""
if parts.scheme == "https" and host:
    sys.stdout.write("=https")
elif parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
    sys.stdout.write("=http,https")
else:
    refuse("must be https:// (plain http is only allowed to localhost, 127.0.0.1 or [::1])")
' 2>/dev/null
}

# The API wraps every successful result in an envelope: the payload arrives as
# {"data":{"uid":...},"status":{...}} rather than {"uid":...}. Errors arrive as
# {"error":"...","status":{...}} with the SAME HTTP 200 — the API signals application
# failure in the body rather than in the status line.
#
# Rewrite the body in place to whatever the payload actually is, so every reader
# downstream — json_get here, and render.py, which loads this same file — sees the
# result at the top level and needs to know nothing about the envelope. An unwrapped
# body (a presigned-S3 error, say) is left untouched.
unwrap_envelope() {
    [ -s "$BODY_FILE" ] || return 0
    UE_FILE="$BODY_FILE" python3 -I -c '
import json, os, sys
path = os.environ["UE_FILE"]
try:
    with open(path) as fh:
        doc = json.load(fh)
except Exception:
    sys.exit(0)                      # not JSON: leave it for the caller to report verbatim
if not isinstance(doc, dict):
    sys.exit(0)
# An application error is surfaced, not unwrapped: check_status/server_error read
# "error" from the top level and must keep seeing it.
if "error" in doc:
    sys.exit(0)
if "data" in doc and isinstance(doc["data"], dict):
    with open(path, "w") as fh:
        json.dump(doc["data"], fh)
' 2>/dev/null || true
}

# 401/403 get their own message: an auth failure looks nothing like a policy problem, and telling
# a user "the gate is broken" when their key is wrong wastes an afternoon.
check_status() {
    local code="$1" what="$2"
    # HTTP status is judged FIRST: 401/403 and 5xx have their own diagnostics below,
    # and an auth failure told "the request failed" instead of "your key is wrong"
    # wastes an afternoon. Only a 2xx falls through to the body check.
    case "$code" in
        2??)
            # The API reports APPLICATION failure in the body with HTTP 200, so a
            # 2xx alone is not proof of success — detect errors by body shape, not by
            # status code. Left unchecked, such a body would be
            # read as a valid response and fail further downstream complaining about a
            # missing field, hiding the server's actual message. unwrap_envelope
            # deliberately leaves these bodies alone so the "error" key is still here.
            if [ -s "$BODY_FILE" ] && has_error_body; then
                die "$what failed. $(server_error)"
            fi
            return 0 ;;
        401|403)
            die "$what was rejected with HTTP $code — the pipeline key is missing, revoked, expired, or not scoped CI_SCANNER. $(server_error)" ;;
        413)
            die "$what was refused with HTTP 413 — the plan is larger than the server accepts. $(server_error)" ;;
        000|"")
            die "$what could not reach ${API_URL} (connection failed, DNS, or TLS). $(server_error)" ;;
        *)
            die "$what returned HTTP $code. $(server_error)" ;;
    esac
}

# ---------------------------------------------------------------------------------------------
# Validate inputs before touching the network
# ---------------------------------------------------------------------------------------------

need curl
need python3

[ -n "$API_URL" ]      || die_fixed "api-url is empty"
[ -n "$PIPELINE_KEY" ] || [ "$CREDENTIAL_RC" -ne 0 ] \
    || die_fixed "pipeline-key is empty — pass it from a secret, never a literal"
# The key the intake contract dropped (CREDENTIALS, above) is no longer held, so it is refused
# before any line that shows an input value, and before any network call.
case "$CREDENTIAL_RC" in
    0) ;;
    3) die_fixed "pipeline-key was refused before use. A V2 key's client_id and secret must each be at least 16 characters from A-Z a-z 0-9 . _ ~ -; a V1 key must not hold a space, line break or control character; and no key may be part of the text this action writes itself. Pass the key exactly as it was issued, with nothing around it" ;;
    5) die_fixed "pipeline-key looks like a V2 key but is not '<client_id>:<secret>'" ;;
    *) die_fixed "pipeline-key could not be checked before use: python3 could not run scripts/render.py" ;;
esac

case "$IAC_KIND" in
    terraform|cloudformation-template|cloudformation-change-set|pulumi-preview|pulumi-stack) ;;
    *) die "iac-kind must be one of terraform|cloudformation-template|cloudformation-change-set|pulumi-preview|pulumi-stack, got '$IAC_KIND'" ;;
esac

# Exactly the input the kind needs. An input that does not apply to the kind is refused: the user
# meant something by it, and gating a different file than the one they named is worse than
# stopping. The one exception is plan-json on a non-Terraform kind, which is ignored with a notice
# (below): the GitLab template sets IMPAC_PLAN_JSON for every job, and iac-file names the input.
refuse_for_kind() {
    # $1 = input name, $2 = its value
    [ -z "$2" ] || die_fixed "$1 does not apply to iac-kind ${IAC_KIND}; remove it"
}
if [ "$IAC_KIND" = terraform ]; then
    [ -z "$IAC_FILE" ] || die_fixed "iac-file is for the non-Terraform kinds; with iac-kind terraform the plan goes in plan-json"
    refuse_for_kind cfn-parameters "$CFN_PARAMETERS"
    refuse_for_kind aws-account "$AWS_ACCOUNT"
    refuse_for_kind aws-region "$AWS_REGION"
    refuse_for_kind aws-partition "$AWS_PARTITION"
    [ -n "$PLAN_JSON" ]    || die_fixed "plan-json is empty"
    [ -f "$PLAN_JSON" ]    || die "plan file '$PLAN_JSON' does not exist — did 'terraform show -json' run?"
    [ -s "$PLAN_JSON" ]    || die "plan file '$PLAN_JSON' is empty"
else
    [ -n "$IAC_FILE" ]  || die_fixed "iac-kind ${IAC_KIND} needs iac-file: the path of the input file"
    # iac-file wins. plan-json is ignored rather than refused because the GitLab template defaults
    # IMPAC_PLAN_JSON to plan.json for every job; one notice says so, and the plan is never read.
    if [ -n "$PLAN_JSON" ]; then
        notice "plan-json is ignored for iac-kind ${IAC_KIND}: this kind reads iac-file"
        PLAN_JSON=""
    fi
    [ -f "$IAC_FILE" ]  || die "iac-file '$IAC_FILE' does not exist"
    [ -s "$IAC_FILE" ]  || die "iac-file '$IAC_FILE' is empty"
    case "$IAC_KIND" in
        cloudformation-template)
            [ -n "$AWS_ACCOUNT" ] || die_fixed "iac-kind cloudformation-template needs aws-account: a template does not say which account it deploys to"
            [ -n "$AWS_REGION" ]  || die_fixed "iac-kind cloudformation-template needs aws-region: a template does not say which region it deploys to"
            if [ -n "$CFN_PARAMETERS" ]; then
                [ -f "$CFN_PARAMETERS" ] || die "cfn-parameters file '$CFN_PARAMETERS' does not exist"
                [ -s "$CFN_PARAMETERS" ] || die "cfn-parameters file '$CFN_PARAMETERS' is empty"
            fi ;;
        cloudformation-change-set)
            [ -z "$CFN_PARAMETERS" ] || die_fixed "cfn-parameters applies to a template; a change set already carries the parameter values CloudFormation resolved" ;;
        pulumi-preview|pulumi-stack)
            refuse_for_kind cfn-parameters "$CFN_PARAMETERS"
            refuse_for_kind aws-account "$AWS_ACCOUNT"
            refuse_for_kind aws-region "$AWS_REGION"
            refuse_for_kind aws-partition "$AWS_PARTITION" ;;
    esac
fi

case "$BLOCK_ON" in
    critical|high|medium|low) ;;
    *) die "block-on must be one of critical|high|medium|low, got '$BLOCK_ON'" ;;
esac
if [ -n "$FRAMEWORK_BLOCK_ON" ]; then
    case "$FRAMEWORK_BLOCK_ON" in
        critical|high|medium|low) ;;
        *) die "framework-block-on must be one of critical|high|medium|low, got '$FRAMEWORK_BLOCK_ON'" ;;
    esac
fi
# Digits with at most one dot: what float() reads, so "1.2.3" is refused here, before any request.
case "$TIMEOUT_MINUTES" in ''|.|*[!0-9.]*|*.*.*) die "timeout-minutes must be a number, got '$TIMEOUT_MINUTES'" ;; esac
case "$POLL_INTERVAL_SECONDS" in ''|.|*[!0-9.]*|*.*.*) die "poll-interval-seconds must be a number, got '$POLL_INTERVAL_SECONDS'" ;; esac

# Strip a trailing slash so the URLs below concatenate cleanly whichever way api-url was written.
API_URL="${API_URL%/}"
# The pipeline key (V1) or the access token (V2) and the plan go to this host.
API_PROTO=$(check_url api-url "$API_URL" show) || die "${API_PROTO:-api-url could not be checked}"
case "$PIPELINE_KEY" in
    *:*) AUTH_MODE=v2; GATE_PATH="/api/v4/gate/evaluations" ;;
    *)   AUTH_MODE=v1; GATE_PATH="/it/v3/gate/evaluations" ;;
esac
GATE_BASE="${API_URL}${GATE_PATH}"

# V1 deployments judge Terraform plans only. Refuse here, before any network call, rather than
# upload an envelope a V1 server would read as a malformed plan.
if [ "$AUTH_MODE" = v1 ] && [ "$IAC_KIND" != terraform ]; then
    die_fixed "iac-kind ${IAC_KIND}: this IaC kind needs a V2 deployment (a '<client_id>:<secret>' pipeline key and /api/v4). V1 (/it/v3) deployments gate Terraform plans only"
fi

if [ "$AUTH_MODE" = v2 ]; then
    TOKEN_URL="${TOKEN_URL:-${API_URL}/realms/impac/protocol/openid-connect/token}"
    # The pipeline secret is posted to this URL, so it must be TLS — except to a local stack.
    TOKEN_PROTO=$(check_url token-url "$TOKEN_URL" show) || die "${TOKEN_PROTO:-token-url could not be checked}"
fi

WORK_DIR=$(mktemp -d 2>/dev/null) || { annotate error "TOOL ERROR — could not create a temporary directory"; exit 2; }
# Also removes the request bodies, which is where the presigned URL lives.
trap 'flush_held; rm -rf "$WORK_DIR"' EXIT
BODY_FILE="${WORK_DIR}/body.json"
AUTH_HEADER_FILE="${WORK_DIR}/auth.header"
TOKEN_EXPIRES_AT=0

# V2: exchange the pipeline key for an access token, and again whenever the current one is close
# to expiry — a poll can outlive a short realm token lifespan. Called in THIS shell before each
# API call (never from inside http(), which runs in a $(...) subshell where a refreshed token
# would be lost). The id and secret go to curl through files, never argv.
ensure_token() {
    [ "$AUTH_MODE" = v2 ] || return 0
    local now; now=$(date +%s)
    [ "$now" -lt "$TOKEN_EXPIRES_AT" ] && return 0

    local id_file="${WORK_DIR}/client_id" secret_file="${WORK_DIR}/client_secret"
    local token_body="${WORK_DIR}/token.json" code
    # Each part is written by a subshell whose own output is its file (Step outputs, above), so a
    # write that fails cannot leave the key to be written to the log.
    ( umask 077
      ( printf '%s' "${PIPELINE_KEY%%:*}" ) > "$id_file" \
          && ( printf '%s' "${PIPELINE_KEY#*:}" ) > "$secret_file" ) 2>/dev/null \
        || die_fixed "could not stage the pipeline key for the token request"
    code=$(curl -sS -X POST -o "$token_body" -w '%{http_code}' \
        --connect-timeout 15 --max-time 60 \
        -H 'Accept: application/json' \
        --data-urlencode 'grant_type=client_credentials' \
        --data-urlencode "client_id@${id_file}" \
        --data-urlencode "client_secret@${secret_file}" \
        --proto "$TOKEN_PROTO" --proto-redir "$TOKEN_PROTO" --globoff \
        "$TOKEN_URL" 2>/dev/null || true)
    rm -f "$id_file" "$secret_file"
    case "$code" in
        200) ;;
        000|"") rm -f "$token_body"; die "could not reach the token endpoint ${TOKEN_URL} (connection failed, DNS, or TLS)" ;;
        400|401) rm -f "$token_body"; die_fixed "the token endpoint rejected the pipeline key (HTTP $code) — it is wrong or has been revoked" ;;
        *) rm -f "$token_body"; die "the token endpoint ${TOKEN_URL} returned HTTP $code" ;;
    esac

    # Nothing from the token response is ever printed (it holds the token): a failure is reported
    # by exit status only, and stderr is discarded. The token must be one printable ASCII word to be
    # written into the request header, and then meet the intake contract (CREDENTIALS, above), or
    # the header is removed unused. expires_in is read with int() (absent or 0 meaning 300)
    # and then only bounded for the refresh schedule below, never refused for its size: past 10^9
    # seconds (about 31 years, longer than any run) it is scheduled as 10^9, and below 0 as 0 (a new
    # token before every call), so the shell arithmetic stays in range.
    local lifetime token_rc=0
    lifetime=$( umask 077; TOKEN_BODY="$token_body" HEADER_OUT="$AUTH_HEADER_FILE" python3 -I -c '
import json, os, sys
try:
    with open(os.environ["TOKEN_BODY"], "rb") as fh:
        doc = json.loads(fh.read().decode("utf-8"))
except Exception:
    sys.exit(4)
if not isinstance(doc, dict):
    sys.exit(4)
tok = doc.get("access_token")
if not tok:
    sys.exit(3)
if not isinstance(tok, str) or any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in tok):
    sys.exit(5)
try:
    lifetime = int(doc.get("expires_in") or 300)
except Exception:
    sys.exit(6)
lifetime = max(0, min(lifetime, 10 ** 9))
with open(os.environ["HEADER_OUT"], "w") as fh:
    fh.write("Authorization: Bearer " + tok + "\n")
sys.stdout.write(str(lifetime))
' 2>/dev/null ) || token_rc=$?
    rm -f "$token_body"
    if [ "$token_rc" -eq 0 ]; then
        local check_rc=0
        check_credentials || check_rc=$?
        case "$check_rc" in
            0) ;;
            4) token_rc=5; rm -f "$AUTH_HEADER_FILE" ;;
            *) token_rc=7; rm -f "$AUTH_HEADER_FILE" ;;
        esac
    fi
    case "$token_rc" in
        0) ;;
        3) die_fixed "the token endpoint returned no access_token" ;;
        4) die_fixed "the token endpoint returned a response that is not a JSON object" ;;
        5) die_fixed "the token endpoint returned an access_token this action does not accept: it must be at least 16 characters from A-Z a-z 0-9 . _ ~ - and must not be part of the text this action writes itself" ;;
        6) die_fixed "the token endpoint returned an expires_in that is not a number of seconds (a JSON number or a string of digits)" ;;
        *) die_fixed "the token endpoint's response could not be processed" ;;
    esac
    # Refresh a minute early (never sooner than 30s from now) so a request can't race expiry.
    local margin=60
    [ "$lifetime" -gt 90 ] || margin=$(( lifetime / 2 ))
    TOKEN_EXPIRES_AT=$(( now + lifetime - margin ))
}

# What gets uploaded: the plan file itself for terraform, the envelope for every other kind.
UPLOAD_FILE="$PLAN_JSON"
if [ "$IAC_KIND" != terraform ]; then
    UPLOAD_FILE="${WORK_DIR}/gate-input.json"
    # Build the envelope. Files are read as bytes and decoded as strict UTF-8, so the document
    # string is the file verbatim (no newline translation, no locale encoding). Every failure
    # prints a fixed message naming the file, never its contents: NoEcho parameter values and
    # template literals can be credentials. stderr is discarded so no traceback can quote input.
    ENVELOPE_ERR=$(GE_KIND="$IAC_KIND" \
        GE_FILE="$IAC_FILE" \
        GE_PARAMETERS="$CFN_PARAMETERS" \
        GE_ACCOUNT="$AWS_ACCOUNT" \
        GE_REGION="$AWS_REGION" \
        GE_PARTITION="$AWS_PARTITION" \
        GE_OUT="$UPLOAD_FILE" \
        GE_MAX="$MAX_PLAN_BYTES" \
        python3 -I -c '
import json, os, sys

# What is being processed right now, so that even an unexpected failure names the file that
# caused it. The message never quotes the file: its values can be credentials.
STAGE = ["iac-file", os.environ["GE_FILE"]]

def fail(message):
    sys.stdout.write(message)
    sys.exit(3)

def no_constants(name):
    # NaN, Infinity and -Infinity are not JSON; the server parser refuses them, so refuse here.
    raise ValueError("non-finite number")

MAX_BYTES = int(os.environ["GE_MAX"])

def too_big(what, path, size):
    fail("the {0} \x27{1}\x27 is {2} bytes, over the {3}-byte server limit".format(what, path, size, MAX_BYTES))

def read_text(path, what):
    STAGE[:] = [what, path]
    try:
        with open(path, "rb") as fh:
            # Sized before it is read, and never read past the limit (the file could still grow):
            # the envelope holds the whole file, so a file over the limit can only fail.
            size = os.fstat(fh.fileno()).st_size
            if size > MAX_BYTES:
                too_big(what, path, size)
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        fail("could not read the {0} \x27{1}\x27".format(what, path))
    if len(raw) > MAX_BYTES:
        too_big(what, path, "more than {0}".format(MAX_BYTES))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("the {0} \x27{1}\x27 is not UTF-8 text".format(what, path))
    if not text.strip():
        fail("the {0} \x27{1}\x27 is empty".format(what, path))
    return text

def json_values(text):
    """Parse one or more JSON values written back to back (describe-change-set pages
    concatenated in order). Raises ValueError on anything else."""
    decoder = json.JSONDecoder(parse_constant=no_constants)
    index, count = 0, 0
    while True:
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        if index >= len(text):
            return count
        _, index = decoder.raw_decode(text, index)
        count += 1

PARAMETER_FIELDS = ("ParameterKey", "ParameterValue", "UsePreviousValue", "ResolvedValue")

def parameters_problem(entries):
    """The server checks of a parameters list, as fixed text naming entries by position only.
    A JSON null for ParameterValue or UsePreviousValue counts as absent, as it does there."""
    if not isinstance(entries, list):
        return "is not a JSON list of parameter objects (the shape aws cloudformation create-stack --parameters reads)"
    seen = set()
    for number, entry in enumerate(entries):
        where = "entry {0}: ".format(number)
        if not isinstance(entry, dict):
            return where + "must be an object"
        if any(field not in PARAMETER_FIELDS for field in entry):
            return where + "unexpected field; only ParameterKey, ParameterValue, UsePreviousValue and ResolvedValue are accepted"
        key = entry.get("ParameterKey")
        if not isinstance(key, str) or not key:
            return where + "ParameterKey must be a non-empty string"
        value = entry.get("ParameterValue")
        if value is not None and not isinstance(value, str):
            return where + "ParameterValue must be a JSON string"
        previous = entry.get("UsePreviousValue")
        if previous is not None and not isinstance(previous, bool):
            return where + "UsePreviousValue must be true or false"
        if previous and value is not None:
            return where + "ParameterValue and UsePreviousValue=true are both set"
        if not previous and value is None:
            return where + "neither ParameterValue nor UsePreviousValue=true is set"
        if key in seen:
            return where + "its ParameterKey appears more than once"
        seen.add(key)
    return ""

def main():
    kind = os.environ["GE_KIND"]
    path = os.environ["GE_FILE"]
    document = read_text(path, "iac-file")

    try:
        if kind == "cloudformation-change-set":
            # One describe-change-set document, or its pages concatenated in order.
            json_values(document)
        elif kind in ("pulumi-preview", "pulumi-stack"):
            json.loads(document, parse_constant=no_constants)
    except ValueError:
        fail("iac-file \x27{0}\x27 is not valid JSON, which iac-kind {1} requires".format(path, kind))
    # A template may be JSON or YAML, and YAML is not in the standard library: the server parses it.

    envelope = {"impac_gate_input": 1, "kind": kind, "document": document}

    parameters_path = os.environ.get("GE_PARAMETERS", "")
    if parameters_path:
        parameters = read_text(parameters_path, "cfn-parameters file")
        try:
            entries = json.loads(parameters, parse_constant=no_constants)
        except ValueError:
            entries = None
        problem = parameters_problem(entries)
        if problem:
            separator = " " if problem.startswith("is ") else ", "
            fail("cfn-parameters file \x27{0}\x27{1}{2}".format(parameters_path, separator, problem))
        envelope["parameters"] = parameters

    context = {}
    for key, var in (("account", "GE_ACCOUNT"), ("region", "GE_REGION"), ("partition", "GE_PARTITION")):
        if os.environ.get(var, ""):
            context[key] = os.environ[var]
    if kind == "cloudformation-template":
        context.setdefault("partition", "aws")
    if context:
        envelope["context"] = context

    STAGE[:] = ["gate input", os.environ["GE_OUT"]]
    data = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(os.environ["GE_OUT"], "wb") as fh:
        fh.write(data)

try:
    main()
except SystemExit:
    raise
except BaseException:
    # Anything unforeseen (a nesting depth the parser cannot follow, memory): name the file, not
    # the error, whose text can quote input.
    fail("could not build the gate input: processing the {0} \x27{1}\x27 failed (details withheld: "
         "they can quote the file)".format(*STAGE))
' 2>/dev/null)
    ENVELOPE_RC=$?
    [ "$ENVELOPE_RC" -eq 0 ] || die "${ENVELOPE_ERR:-could not build the gate input from iac-file '${IAC_FILE}'${CFN_PARAMETERS:+ and cfn-parameters file '${CFN_PARAMETERS}'}}"
fi

PLAN_SIZE=$(python3 -I -c 'import os,sys; sys.stdout.write(str(os.path.getsize(sys.argv[1])))' "$UPLOAD_FILE" 2>/dev/null) \
    || die "could not size the plan file '$UPLOAD_FILE'"

if [ "$IAC_KIND" = terraform ]; then
    [ "$PLAN_SIZE" -le "$MAX_PLAN_BYTES" ] \
        || die_fixed "plan file is ${PLAN_SIZE} bytes, over the ${MAX_PLAN_BYTES}-byte server limit"

    # A plan that is not valid JSON would be rejected by the server after a pointless upload, and the
    # resulting 4xx would read like an imPAC outage rather than a broken pipeline step. The usual
    # cause is `terraform show -json` output polluted by the setup-terraform wrapper's stdout.
    python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$PLAN_JSON" 2>/dev/null \
        || die "plan file '$PLAN_JSON' is not valid JSON — if you use hashicorp/setup-terraform, set terraform_wrapper: false"

    log "imPAC tfgate: evaluating '${PLAN_JSON}' (${PLAN_SIZE} bytes) on ${API_URL}"
else
    # The server's size cap applies to the whole upload, so it is checked on the envelope.
    [ "$PLAN_SIZE" -le "$MAX_PLAN_BYTES" ] \
        || die "the gate input built from '${IAC_FILE}' is ${PLAN_SIZE} bytes, over the ${MAX_PLAN_BYTES}-byte server limit"
    log "imPAC tfgate: evaluating '${IAC_FILE}' as ${IAC_KIND} (${PLAN_SIZE}-byte gate input) on ${API_URL}"
fi

# ---------------------------------------------------------------------------------------------
# 1. CREATE — register the evaluation, get a presigned PUT back
# ---------------------------------------------------------------------------------------------

CREATE_REQ="${WORK_DIR}/create.json"
GATE_PLAN_SIZE="$PLAN_SIZE" \
GATE_BLOCK_ON="$BLOCK_ON" \
GATE_FRAMEWORKS="$FRAMEWORKS" \
GATE_FRAMEWORK_BLOCK_ON="$FRAMEWORK_BLOCK_ON" \
GATE_CI="$CI_PROVIDER" \
GATE_REPO="$(gate_prov repo)" \
GATE_REF="$(gate_prov ref)" \
GATE_SHA="$(gate_prov sha)" \
GATE_REF_NAME="$(gate_prov ref_name)" \
GATE_EVENT="$(gate_prov event)" \
GATE_ACTOR="$(gate_prov actor)" \
GATE_WORKFLOW="$(gate_prov workflow)" \
GATE_RUN_ID="$(gate_prov run_id)" \
GATE_RUN_NUMBER="$(gate_prov run_number)" \
GATE_RUN_ATTEMPT="$(gate_prov run_attempt)" \
GATE_JOB="$(gate_prov job)" \
GATE_PR="$(gate_prov pr)" \
GATE_PROJECT_URL="$(gate_prov project_url)" \
GATE_OUT="$CREATE_REQ" \
python3 -I -c '
import json, os

body = {
    "plan_size": int(os.environ["GATE_PLAN_SIZE"]),
    "block_on": os.environ["GATE_BLOCK_ON"],
}

# CSV in, array out. Blank entries are dropped rather than sent as "" — an empty framework id
# would scope the report to nothing and silently produce an empty report.
frameworks = [f.strip() for f in os.environ["GATE_FRAMEWORKS"].split(",") if f.strip()]
if frameworks:
    body["frameworks"] = frameworks

if os.environ["GATE_FRAMEWORK_BLOCK_ON"]:
    body["framework_block_on"] = os.environ["GATE_FRAMEWORK_BLOCK_ON"]

# Provenance, best-effort: absent outside Actions, and omitted rather than sent empty. This is
# DISPLAY CONTEXT ONLY -- the server persists it against a closed allow-list and never branches
# on it, because everything here is controlled by whoever holds the pipeline key.
#
# GATE_ACTOR answers "who triggered this run", which is NOT the same question as "whose key was
# used": one org-wide pipeline key signs every run, so the key owner is constant and useless for
# attribution while the actor is the human a reviewer actually wants to find.
source = {}
for key, var in (
    ("repo", "GATE_REPO"),
    ("ref", "GATE_REF"),
    ("sha", "GATE_SHA"),
    ("actor", "GATE_ACTOR"),
    ("event", "GATE_EVENT"),
    ("workflow", "GATE_WORKFLOW"),
    ("run_id", "GATE_RUN_ID"),
    ("run_number", "GATE_RUN_NUMBER"),
    ("run_attempt", "GATE_RUN_ATTEMPT"),
    ("job", "GATE_JOB"),
    # Which CI system produced this run. The server validates the value and drops an
    # unrecognised one; it also treats ABSENT as github, so an older client stays correct.
    ("ci", "GATE_CI"),
    # Only GitLab sends this. The server requires https and drops anything else.
    ("project_url", "GATE_PROJECT_URL"),
):
    value = os.environ.get(var, "")
    if value:
        source[key] = value

# The change-request number, resolved per provider.
#
# GitLab hands it over directly as CI_MERGE_REQUEST_IID (merge-request pipelines only), so it
# arrives pre-resolved in GATE_PR and needs no parsing. GitHub does NOT expose it as a variable
# at all: on pull_request events GITHUB_REF_NAME is "<number>/merge", so the number has to be
# split out of the ref. Deliberately not applied to GitLab — CI_COMMIT_REF_NAME there is a plain
# branch name, and a branch that happens to contain a slash would yield a garbage MR number.
pr = os.environ.get("GATE_PR", "")
if pr:
    source["pr"] = pr
elif os.environ.get("GATE_CI", "github") == "github":
    ref_name = os.environ["GATE_REF_NAME"]
    if os.environ["GATE_EVENT"].startswith("pull_request") and "/" in ref_name:
        source["pr"] = ref_name.split("/")[0]

if source:
    body["source"] = source

with open(os.environ["GATE_OUT"], "w") as fh:
    json.dump(body, fh)
' 2>/dev/null || die_fixed "could not build the create request body"

ensure_token
CODE=$(http POST "$GATE_BASE" "$CREATE_REQ")
check_status "$CODE" "create (POST ${GATE_PATH})"

EVAL_UID=$(json_get "$BODY_FILE" "uid") || die "create returned a body that is not JSON. $(server_error)"
UPLOAD_URL=$(json_get "$BODY_FILE" "upload_url")
[ -n "$EVAL_UID" ]   || die "create succeeded but returned no uid. $(server_error)"
[ -n "$UPLOAD_URL" ] || die "create succeeded but returned no upload_url. $(server_error)"
# The server names this URL, so it is held to the same rule as api-url before the plan goes to it.
# The URL is never printed: its query string is the upload's credential.
UPLOAD_PROTO=$(check_url "the upload_url returned by create" "$UPLOAD_URL" hide) \
    || die "${UPLOAD_PROTO:-the upload_url returned by create could not be checked}; the plan was not uploaded"

log "imPAC tfgate: evaluation ${EVAL_UID} created"

# ---------------------------------------------------------------------------------------------
# 2. UPLOAD — presigned PUT
#
# The presigned URL carries its own auth in the query string. Sending our Authorization header
# to it as well would make S3 reject the request (SigV4 signs the header set), so this call
# deliberately does NOT reuse http().
# ---------------------------------------------------------------------------------------------

UP_CODE=$(curl -sS -X PUT -T "$UPLOAD_FILE" \
    -H 'Content-Type: application/json' \
    --connect-timeout 15 --max-time 600 \
    -o "$BODY_FILE" -w '%{http_code}' \
    --proto "$UPLOAD_PROTO" --proto-redir "$UPLOAD_PROTO" --globoff \
    "$UPLOAD_URL" 2>/dev/null || true)
# Not through http(), so redacted here: an upload error body is server text like any other.
redact_body "$BODY_FILE"
case "$UP_CODE" in
    2??) ;;
    000|"") die_fixed "the plan upload could not reach the presigned URL (connection failed, DNS, or TLS)" ;;
    403)    die "the plan upload was refused with HTTP 403 — the presigned URL expired (300s TTL) or the content type did not match. $(server_error)" ;;
    *)      die "the plan upload returned HTTP ${UP_CODE}. $(server_error)" ;;
esac

log_fixed "imPAC tfgate: plan uploaded"

# ---------------------------------------------------------------------------------------------
# 3. START
# ---------------------------------------------------------------------------------------------

ensure_token
CODE=$(http POST "${GATE_BASE}/${EVAL_UID}/start")
check_status "$CODE" "start (POST ${GATE_PATH}/${EVAL_UID}/start)"

log_fixed "imPAC tfgate: evaluation dispatched, waiting for the verdict"

# ---------------------------------------------------------------------------------------------
# 4. POLL
#
# A timeout is exit 2, not a pass. The server may well finish afterwards, but this run produced
# no verdict, and "we ran out of patience" must never read as "nothing blocked".
# ---------------------------------------------------------------------------------------------

# float() reads every value the checks above pass, but over about 300 digits it is infinite and
# int() refuses it.
DEADLINE=$(python3 -I -c 'import sys,time; sys.stdout.write(str(int(time.time() + float(sys.argv[1]) * 60)))' "$TIMEOUT_MINUTES" 2>/dev/null) \
    || die "timeout-minutes must be a number, got '$TIMEOUT_MINUTES'"
POLL_SLEEP=$(python3 -I -c 'import sys; sys.stdout.write(str(max(1.0, float(sys.argv[1]))))' "$POLL_INTERVAL_SECONDS" 2>/dev/null) \
    || die "poll-interval-seconds must be a number, got '$POLL_INTERVAL_SECONDS'"
STATUS_FILE="${WORK_DIR}/status.json"
STATUS=""

while :; do
    NOW=$(python3 -I -c 'import sys,time; sys.stdout.write(str(int(time.time())))' 2>/dev/null)
    # A deadline past the shell's integers makes the test print it, so its stderr is discarded.
    if [ "$NOW" -ge "$DEADLINE" ] 2>/dev/null; then
        die "timed out after ${TIMEOUT_MINUTES} minute(s) waiting for evaluation ${EVAL_UID} (last status: ${STATUS:-unknown}). No verdict was rendered."
    fi

    ensure_token
    CODE=$(http GET "${GATE_BASE}/${EVAL_UID}")
    check_status "$CODE" "poll (GET ${GATE_PATH}/${EVAL_UID})"
    cp "$BODY_FILE" "$STATUS_FILE" 2>/dev/null || die_fixed "could not stage the poll response"

    STATUS=$(json_get "$STATUS_FILE" "status") \
        || die "poll returned a body that is not JSON. $(server_error)"
    case "$STATUS" in
        COMPLETE)
            break ;;
        FAILED)
            SERVER_ERR=$(json_get "$STATUS_FILE" "error")
            die "the server reported evaluation ${EVAL_UID} FAILED: ${SERVER_ERR:-no reason given}" ;;
        REQUESTED|RUNNING)
            log_fixed "imPAC tfgate: ${STATUS}…" ;;
        "")
            die "poll response carried no status field. $(server_error)" ;;
        *)
            die "poll returned an unrecognised status '${STATUS}' — this client does not know how to interpret it" ;;
    esac

    sleep "$POLL_SLEEP" 2>/dev/null
done

# ---------------------------------------------------------------------------------------------
# 5. MATERIALISE — report.json, report.sarif, console, annotations, outputs
#
# One python pass writes all the files and composes the workflow commands. Doing it in one place
# means the annotations are derived from exactly the bytes written to disk, so the Security tab,
# the log and the PR diff can never disagree.
# ---------------------------------------------------------------------------------------------

ANNOTATIONS="${WORK_DIR}/annotations.txt"
CONSOLE="${WORK_DIR}/console.txt"
SUMMARY="${WORK_DIR}/summary.txt"
RENDER_ERR="${WORK_DIR}/render.err"

GATE_CI="$CI_PROVIDER" \
GATE_STATUS_FILE="$STATUS_FILE" \
GATE_REPORT_PATH="$REPORT_PATH" \
GATE_SARIF_PATH="$SARIF_PATH" \
GATE_ANNOTATIONS="$ANNOTATIONS" \
GATE_CONSOLE="$CONSOLE" \
GATE_SUMMARY="$SUMMARY" \
GATE_SOURCE_DIR="$SOURCE_DIR" \
GATE_IAC_KIND="$IAC_KIND" \
GATE_IAC_FILE="$IAC_FILE" \
GATE_IAC_SNAPSHOT="$UPLOAD_FILE" \
redact_env python3 -I "$RENDER_PY" 2>"$RENDER_ERR"
PY_RC=$?
# What render.py says on stderr quotes the response, so it goes to the log like any server text.
# Held, so it shares a block with the TOOL ERROR line that usually follows it.
if [ -s "$RENDER_ERR" ]; then
    hold_data "$(cat "$RENDER_ERR" 2>/dev/null)"
fi
if [ "$PY_RC" -eq 9 ]; then
    die_fixed "the server returned COMPLETE but the response did not satisfy the response contract (see the MALFORMED line above)"
elif [ "$PY_RC" -ne 0 ]; then
    die "could not parse the COMPLETE response from evaluation ${EVAL_UID} (malformed JSON or unwritable workspace)"
fi

# render.py writes these; declared here so `set -u` catches a truncated summary rather than
# letting an empty verdict fall through, and so shellcheck can see where they come from.
verdict=""
exit_code=""
report_path=""
sarif_path=""
blocked_count=""
annotation_count=""
anchored_count=""
sarif_enriched_count=""
# shellcheck disable=SC1090  # a generated file; its contents are asserted below, not by shellcheck
. "$SUMMARY" 2>/dev/null || die_fixed "could not read the parsed verdict summary"

# Belt and braces: if the summary was truncated (disk full mid-write), the values above are still
# empty and this must fail closed rather than emit an empty verdict with a zero exit.
[ -n "$verdict" ] && [ -n "$exit_code" ] \
    || die_fixed "the parsed verdict summary was incomplete — refusing to report a verdict this client cannot read"

# THE SERVER'S CONSOLE, VERBATIM, on stdout. It is the primary human surface and it is rendered
# server-side so a cloud verdict reads identically to a local `tfgate` run — output parity is the
# point, so this client never composes its own summary of the findings. Verbatim except that the
# credentials are redacted (CREDENTIALS, above), and on GitHub it is printed with command
# processing off, closed before the first annotation below.
flush_held
if [ -s "$CONSOLE" ]; then
    if [ "$CI_PROVIDER" = "github" ]; then
        printf '::stop-commands::%s\n' "$CMD_TOKEN"
        { final_pass < "$CONSOLE"; } 2>/dev/null || printf '%s\n' "imPAC tfgate: ${WITHHELD}"
        printf '::%s::\n' "$CMD_TOKEN"
    else
        { final_pass < "$CONSOLE"; } 2>/dev/null || printf '%s\n' "imPAC tfgate: ${WITHHELD}"
    fi
else
    log "imPAC tfgate: the server returned no console output for ${EVAL_UID}"
fi

# Annotations after the console: GitHub hoists them into the job summary and the PR diff
# regardless of position, and keeping them last leaves the human-readable block uninterrupted.
if [ -s "$ANNOTATIONS" ]; then
    { final_pass < "$ANNOTATIONS"; } 2>/dev/null || annotate error "$WITHHELD"
fi

# Say plainly how many findings got a source anchor. An annotation with no file:line does not
# appear on the PR diff, so a run where nothing resolved looks — to a reviewer skimming the diff —
# exactly like a run with no findings. That has to be visible in the log. The line is held so it
# shares a block with the verdict line below.
if [ -n "$annotation_count" ] && [ "$annotation_count" != "0" ]; then
    case "$IAC_KIND" in
        terraform)
            hold_data "imPAC tfgate: ${anchored_count}/${annotation_count} blocking finding(s) anchored to a source line from '${SOURCE_DIR}' (${sarif_enriched_count} SARIF result(s) located)"
            if [ "$anchored_count" = "0" ]; then
                annotate warning "No finding could be matched to a .tf file under ${SOURCE_DIR}, so none are anchored. Point source-dir at the terraform directory that produced this plan."
            fi ;;
        cloudformation-template)
            hold_data "imPAC tfgate: ${anchored_count}/${annotation_count} blocking finding(s) anchored to their logical ID's line in '${IAC_FILE}' (${sarif_enriched_count} SARIF result(s) located)"
            if [ "$anchored_count" = "0" ]; then
                annotate warning "No finding could be matched to exactly one logical ID under Resources in ${IAC_FILE}, so none are anchored."
            fi ;;
        *)
            log_fixed "imPAC tfgate: ${annotation_count} blocking finding(s), not anchored to source lines: a ${IAC_KIND} input has no source file to point at" ;;
    esac
fi

# Exit code 2 from the server renders no verdict, so the verdict output is empty, as fail_closed's
# is: this set is the run's only one (Step outputs, above).
case "$exit_code" in 0|1) ;; *) verdict="" ;; esac
emit_output "verdict" "$verdict"
emit_output "exit-code" "$exit_code"
emit_output "report-path" "$report_path"
emit_output "sarif-path" "$sarif_path"
emit_output "blocked-count" "$blocked_count"
emit_output "uid" "$EVAL_UID"
write_outputs
# A withheld step output fails the step, whatever the verdict (CREDENTIALS, above).
[ -z "$OUTPUT_WITHHELD" ] || die_fixed "a step output was withheld (named above), so this run wrote none of its step outputs, left the outputs file as it was, and reports no verdict"

case "$exit_code" in
    0)
        log "imPAC tfgate: PASS (${EVAL_UID})"
        notice "PASS — no blocking findings (evaluation ${EVAL_UID})."
        exit 0 ;;
    1)
        log "imPAC tfgate: BLOCKED (${EVAL_UID}) — ${blocked_count} blocking finding(s)"
        annotate error "BLOCKED — ${blocked_count} blocking finding(s). Evaluation ${EVAL_UID}."
        exit 1 ;;
    *)
        # exit_code 2 from the server means it completed but could not judge. Route it through
        # die() so the fail-closed message is identical wherever it originates.
        die "the server completed evaluation ${EVAL_UID} with exit_code ${exit_code} — it could not render a policy judgment" ;;
esac
