#!/usr/bin/env python3
"""Transfer bounded BuildRelay benchmark inputs and provider artifact references."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import http.client
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib


STATE = "buildrelay-bootstrap"
COLLECTOR = "buildrelay-darwin-arm64"
ARMS = ("baseline", "candidate")
APPROVED_ORIGINS = {"https://staging.buildrelay.sh", "https://api.buildrelay.sh"}
RELEASE_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
UUIDV7 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
GIT_OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DECIMAL = re.compile(r"[1-9][0-9]{0,39}")
TOKEN = re.compile(r"[\x21-\x7e]{1,16384}")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?")
PLAN_LIMIT = 360 * 1024
LEASE_RENEWAL_LIMIT = 16 * 1024
RUNNER_INITIAL_STATE_PROOF = "runner-initial-state.dsse.json"
RUNNER_INITIAL_STATE_PROOF_LIMIT = 6 * 1024
RUNNER_INITIAL_STATE_PAYLOAD_LIMIT = 4 * 1024
RUNNER_INITIAL_STATE_TYPE = "application/vnd.buildrelay.runner-initial-state.v1+json"
SIGNING_KEY_ID = re.compile(r"[!-~]{1,256}", re.ASCII)
PUBLIC_KEY_PEM = re.compile(r"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\s*")
UTC_MILLISECONDS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", re.ASCII)
UTC_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z", re.ASCII)
TRUST_LIMIT = 64 * 1024
PATCH_LIMIT = 1024 * 1024
RESULT_LIMIT = 16 * 1024
METADATA_ARCHIVE_LIMIT = 64 * 1024
PACK_LIMIT = 1024 * 1024 * 1024
BUNDLE_LIMIT = 64 * 1024 * 1024
BUNDLE_ARCHIVE_LIMIT = BUNDLE_LIMIT + 2 * 1024 * 1024
BUNDLE_ENTRIES = 4096
BUNDLE_DEPTH = 16
BUNDLE_MEMBER = re.compile(r"[^./\\\x00-\x1f\x7f][^/\\\x00-\x1f\x7f]{0,254}")
INVENTORY_BYTES = 384 * 1024
REPORT_BYTES = 600 * 1024
INVENTORY_TESTS = 1024
XCODE_VERSION, XCODE_BUILD = "27.2", "27B52"
XCODE_SOURCE = "Xcode 27.2 (27B52), xcresult schema 0.5.0"
DAEMON_STATE_GAPS = ("unobserved", "xcode_build_service_state_unverified")
SIMULATOR_STATE_GAPS = ("unobserved", "simctl_unavailable", "simctl_listing_invalid",
    "simulator_destination_unavailable", "simulator_destination_ambiguous", "simulator_state_unsupported")
CLAIM_LIMIT = 2 * 1024 * 1024
CLAIM_ATTEMPTS = 5
CLAIM_RETRY_DELAY_SECONDS = 3


class HandoffError(Exception):
    """A failure described without customer input, URLs, or credentials."""


class DispatchNotBound(HandoffError):
    """The broker has not yet bound this dispatch and did not issue a claim."""


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise HandoffError("Duplicate JSON member")
    return value


def invalid_constant(_value):
    raise HandoffError("Invalid JSON constant")


def decode_object(payload):
    value = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    if not isinstance(value, dict):
        raise HandoffError("Expected a JSON object")
    return value


def decode_base64(value, maximum):
    if not isinstance(value, str) or len(value) > ((maximum + 2) // 3) * 4:
        raise HandoffError("Encoded benchmark input is oversized or invalid")
    raw = base64.b64decode(value, validate=True)
    if not 0 < len(raw) <= maximum or base64.b64encode(raw).decode("ascii") != value:
        raise HandoffError("Expected bounded canonical Base64")
    return raw


def decode_dsse_base64(value, maximum):
    if not isinstance(value, str) or len(value) > ((maximum + 2) // 3) * 4:
        raise HandoffError("Invalid bounded DSSE encoding")
    normalized = value.replace("-", "+").replace("_", "/").rstrip("=")
    standard = normalized + "=" * (-len(normalized) % 4)
    raw = decode_base64(standard, maximum)
    url = standard.replace("+", "-").replace("/", "_")
    if value not in (standard, url, standard.rstrip("="), url.rstrip("=")):
        raise HandoffError("Invalid bounded DSSE encoding")
    return raw


def write_file(path, data, mode=0o600):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), "wb") as target:
        target.write(data)


def open_regular(path, maximum, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        os.close(fd)
        raise HandoffError("File is outside the benchmark input bounds")
    return os.fdopen(fd, "rb")


def read_regular(path, maximum, *, dir_fd=None):
    with open_regular(path, maximum, dir_fd=dir_fd) as source:
        result = source.read(maximum + 1)
    if not 0 < len(result) <= maximum:
        raise HandoffError("File is outside the benchmark input bounds")
    return result


def state_directory(environ):
    temp = Path(environ["RUNNER_TEMP"])
    workspace = Path(environ["GITHUB_WORKSPACE"])
    if not temp.is_absolute() or not workspace.is_absolute():
        raise HandoffError("Invalid GitHub runner directories")
    temp = temp.resolve(strict=True)
    workspace = workspace.resolve(strict=True)
    state = temp / STATE
    info = state.lstat()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid()
            or workspace == temp or workspace in temp.parents):
        raise HandoffError("Runner state must be private and outside the application checkout")
    return state, workspace


def benchmark_inputs(environ):
    if (environ.get("GITHUB_ACTIONS") != "true" or environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or environ.get("BUILDRELAY_REF_PROTECTED") != "true"
            or not environ.get("BUILDRELAY_APPROVED_WORKFLOW_REF")
            or environ.get("GITHUB_WORKFLOW_REF") != environ["BUILDRELAY_APPROVED_WORKFLOW_REF"]
            or environ.get("GITHUB_RUN_ATTEMPT") != "1"
            or not all(matches(DECIMAL, environ.get(key)) for key in ("GITHUB_REPOSITORY_ID", "GITHUB_RUN_ID"))):
        raise HandoffError("Expected the authorized protected workflow dispatch")
    first = environ.get("BUILDRELAY_FIRST_ARM")
    paired = {arm: (environ.get(f"BUILDRELAY_{arm.upper()}_PLAN_ID"), environ.get(f"BUILDRELAY_{arm.upper()}_DISPATCH_ID"))
              for arm in ARMS}
    identifiers = [value for pair in paired.values() for value in pair]
    if first not in ARMS or not all(matches(UUIDV7, value) for value in identifiers) or len(set(identifiers)) != 4:
        raise HandoffError("Expected distinct plan and dispatch IDs and a registered launch order")
    return first, paired


def oidc_request_url(candidate, audience):
    if not isinstance(candidate, str) or not re.fullmatch(r"[\x21-\x7e]{1,4096}", candidate):
        raise HandoffError("Invalid GitHub OIDC endpoint")
    parts = urlsplit(candidate)
    host = parts.hostname or ""
    query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=64)
    if (parts.scheme != "https" or (host != "actions.githubusercontent.com" and not host.endswith(".actions.githubusercontent.com"))
            or parts.username is not None or parts.password is not None or parts.port not in {None, 443}
            or not parts.path.startswith("/") or parts.fragment or any(key.lower() == "audience" for key, _ in query)):
        raise HandoffError("Unexpected GitHub OIDC endpoint")
    audience_query = f"audience={quote(audience, safe='')}"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, f"{parts.query}&{audience_query}" if parts.query else audience_query, ""))


def https_response(method, url, maximum, headers=None, body=None):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None or parts.fragment:
        raise HandoffError("Expected a direct HTTPS endpoint")
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=15)
    try:
        connection.request(method, path, body=body, headers={"accept-encoding": "identity", **(headers or {})})
        response = connection.getresponse()
        if response.status not in {200, 201, 202, 425}:
            return response.status, response.getheader("Location"), b""
        if response.status == 425:
            maximum = min(maximum, 4096)
        raw = response.read(maximum + 1)
        if len(raw) > maximum or response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise HandoffError("Benchmark transport returned an unsupported response")
        return response.status, None, raw
    finally:
        connection.close()


def authorized_post(environ, path, body, limit):
    origin = environ.get("BUILDRELAY_PUBLIC_ORIGIN")
    request_token = environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if origin not in APPROVED_ORIGINS or not matches(TOKEN, request_token):
        raise HandoffError("Missing protected control-plane identity")
    payload = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if path == "/v1/runner/run-reports":
        key = f"{body['dispatchId']}.{body['resultArtifactId']}"
        if len(payload) > REPORT_BYTES:
            raise HandoffError("Benchmark report exceeds the control-plane request limit")
    elif path.startswith("/v1/runner/leases/"):
        lease_id = path.removeprefix("/v1/runner/leases/").removesuffix("/renew")
        if not matches(UUIDV7, lease_id) or path != f"/v1/runner/leases/{lease_id}/renew":
            raise HandoffError("Unexpected BuildRelay lease endpoint")
        key = lease_id
    else:
        plan_id = path.removeprefix("/v1/runner/plans/").removesuffix("/claim")
        if not matches(UUIDV7, plan_id) or path != f"/v1/runner/plans/{plan_id}/claim":
            raise HandoffError("Unexpected BuildRelay control-plane route")
        key = plan_id
    url = origin + path
    token_url = oidc_request_url(environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), url)
    status, _, raw = https_response("GET", token_url, TRUST_LIMIT, {"authorization": f"Bearer {request_token}"})
    token = decode_object(raw).get("value") if status == 200 else None
    if not isinstance(token, str) or len(token) > 16384 or not matches(JWT, token):
        raise HandoffError("GitHub did not issue the expected control-plane token")
    status, _, raw = https_response("POST", url, limit, {"authorization": f"Bearer {token}",
        "content-type": "application/json", "idempotency-key": key}, payload)
    if status == 425 and path.endswith("/claim") and decode_object(raw).get("reason_code") == "dispatch_not_bound":
        raise DispatchNotBound("Broker has not yet reconciled the dispatch")
    if status not in {200, 201, 202}:
        raise HandoffError("BuildRelay rejected the control-plane request")
    return decode_object(raw)


def untrusted_plan(envelope):
    outer = decode_object(envelope)
    return decode_object(decode_base64(outer.get("payload"), 256 * 1024))


def claim_response(response, plan_id, dispatch_id, arm, folder):
    envelope = decode_base64(response.get("planEnvelopeBase64"), PLAN_LIMIT)
    plan = untrusted_plan(envelope)
    base = response.get("baseCommitSha")
    if (not matches(GIT_OID, base) or plan.get("baseCommitSha") != base or plan.get("planId") != plan_id
            or plan.get("dispatchId") != dispatch_id or plan.get("arm") != arm or not matches(DECIMAL, plan.get("prepareJobId"))):
        raise HandoffError("BuildRelay returned a mismatched signed-plan binding")
    commitment = plan.get("leaseRenewal")
    if commitment is not None or "leaseId" in response:
        lease_id = response.get("leaseId")
        if not isinstance(commitment, dict) or not matches(UUIDV7, lease_id) or commitment.get("leaseId") != lease_id:
            raise HandoffError("BuildRelay returned a mismatched lease binding")
    patch_encoded = response.get("patchBase64")
    if (arm == "baseline" and patch_encoded is not None) or ((patch_encoded is None) != (plan.get("patchDigest") is None)):
        raise HandoffError("Unexpected prepare patch")
    folder.mkdir(mode=0o700)
    write_file(folder / "plan.json", envelope)
    if patch_encoded is not None:
        patch = decode_base64(patch_encoded, PATCH_LIMIT)
        if plan["patchDigest"] != "sha256:" + hashlib.sha256(patch).hexdigest():
            raise HandoffError("Prepare patch digest differs from the signed plan")
        write_file(folder / "source.diff", patch)
    return base, plan["prepareJobId"]


def set_output(environ, name, value):
    with open(environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"{name}={value}\n")


def wait_for_claim(environ, plan_id, dispatch_id, arm):
    endpoint = f"/v1/runner/plans/{plan_id}/claim"
    body = {"dispatchId": dispatch_id, "arm": arm, "role": "prepare"}
    for attempt in range(CLAIM_ATTEMPTS):
        try:
            return authorized_post(environ, endpoint, body, CLAIM_LIMIT)
        except DispatchNotBound:
            if attempt == CLAIM_ATTEMPTS - 1:
                raise
            time.sleep(CLAIM_RETRY_DELAY_SECONDS)


def claim(environ, state, paired):
    claims = state / "claims"
    claims.mkdir(mode=0o700)
    sources = []
    for arm in ARMS:
        plan_id, dispatch_id = paired[arm]
        response = wait_for_claim(environ, plan_id, dispatch_id, arm)
        sources.append(claim_response(response, plan_id, dispatch_id, arm, claims / arm))
    if sources[0] != sources[1]:
        raise HandoffError("The prepare plans must share one checkout and provider job")
    for arm in ARMS:
        folder = claims / arm
        envelope = read_regular(folder / "plan.json", PLAN_LIMIT)
        renewal = renew_prepare_lease(environ, envelope, untrusted_plan(envelope))
        if renewal is not None:
            write_file(folder / "lease-renewal.json", renewal)
    set_output(environ, "base_commit_sha", sources[0][0])


def collect_binary(environ, state):
    version = environ.get("BUILDRELAY_COLLECTOR_VERSION")
    expected = environ.get("BUILDRELAY_COLLECTOR_SHA256")
    if not matches(TAG, version) or len(version) > 128 or not matches(HEX_SHA256, expected):
        raise HandoffError("Expected the approved collector release pins")
    destination = state / COLLECTOR
    if destination.exists():
        if hashlib.sha256(read_regular(destination, 32 * 1024 * 1024)).hexdigest() != expected:
            raise HandoffError("Pinned collector integrity changed")
        return destination
    url = f"https://github.com/unitkeeper/buildrelay-distribution/releases/download/{quote(version, safe='')}/{COLLECTOR}"
    for _ in range(5):
        parts = urlsplit(url)
        if parts.hostname not in RELEASE_HOSTS or parts.port not in {None, 443}:
            raise HandoffError("Collector download left the official release hosts")
        status, location, data = https_response("GET", url, 32 * 1024 * 1024)
        if status == 200 and data and hashlib.sha256(data).hexdigest() == expected:
            write_file(destination, data, 0o700)
            return destination
        if status not in {301, 302, 303, 307, 308} or not isinstance(location, str):
            break
        url = location
    raise HandoffError("Could not verify the pinned collector binary")


def trust_file(environ, state):
    trust = state / "trust.json"
    write_file(trust, decode_base64(environ.get("BUILDRELAY_TRUST_BASE64"), TRUST_LIMIT))
    return trust


def tool_environment(environ):
    # Project sources are executed with no GitHub artifact, SCM, OIDC, or BuildRelay credentials.
    allowed = {"GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_REPOSITORY_ID", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
        "GITHUB_WORKFLOW_REF", "GITHUB_WORKFLOW_SHA", "GITHUB_JOB", "RUNNER_OS", "RUNNER_ARCH", "RUNNER_TEMP",
        "BUILDRELAY_JOB_ROLE", "BUILDRELAY_RUNNER_CLASS", "BUILDRELAY_RUNNER_IMAGE"}
    return {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", **{k: environ[k] for k in allowed if k in environ}}


def renew_prepare_lease(environ, envelope, plan):
    commitment = plan.get("leaseRenewal")
    if commitment is None:
        return None
    if (environ.get("GITHUB_JOB") != "prepare" or not isinstance(commitment, dict)
            or commitment.get("role") != "prepare" or not matches(UUIDV7, commitment.get("leaseId"))
            or not matches(UTC_MILLISECONDS, commitment.get("notAfter"))):
        raise HandoffError("Expected a bounded protected prepare lease")
    expiry = datetime.strptime(commitment["notAfter"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    since_epoch = expiry - datetime(1970, 1, 1, tzinfo=timezone.utc)
    requested_expiry = (since_epoch.days * 86_400 + since_epoch.seconds) * 1000 + since_epoch.microseconds // 1000
    endpoint = f"/v1/runner/leases/{commitment['leaseId']}/renew"
    response = authorized_post(environ, endpoint, {"planId": plan["planId"], "dispatchId": plan["dispatchId"], "arm": plan["arm"],
        "planEnvelopeDigest": "sha256:" + hashlib.sha256(envelope).hexdigest(),
        "requestedExpiresAtMs": requested_expiry}, 24 * 1024)
    return decode_base64(response.get("renewalEnvelopeBase64"), LEASE_RENEWAL_LIMIT)


def prepare(environ, state, workspace):
    collector = collect_binary(environ, state)
    trust = trust_file(environ, state)
    checkout = workspace / "application"
    if checkout.resolve(strict=True) != checkout or not stat.S_ISDIR(checkout.lstat().st_mode):
        raise HandoffError("Expected the approved application checkout")
    for arm in ARMS:
        claim_folder = state / "claims" / arm
        envelope = claim_folder / "plan.json"
        envelope_bytes = read_regular(envelope, PLAN_LIMIT)
        plan = untrusted_plan(envelope_bytes)
        prepare_job = plan.get("prepareJobId")
        if not matches(DECIMAL, prepare_job):
            raise HandoffError("Expected the signed prepare job binding")
        output = state / f"snapshot-{arm}"
        patch = claim_folder / "source.diff"
        command = [str(collector), "prepare", "--plan", str(envelope), "--trust", str(trust),
            "--workspace", str(checkout), "--out", str(output)]
        if patch.exists():
            command.extend(["--patch", str(patch)])
        renewal_path = claim_folder / "lease-renewal.json"
        try:
            renewal = read_regular(renewal_path, LEASE_RENEWAL_LIMIT)
        except FileNotFoundError:
            renewal = None
        if (renewal is not None) != (plan.get("leaseRenewal") is not None):
            raise HandoffError("Cached renewal differs from the signed lease commitment")
        if renewal is not None:
            command.extend(["--lease-renewal", str(renewal_path)])
        subprocess.run(command, cwd=state, env={**tool_environment(environ), "BUILDRELAY_PREPARE_JOB_ID": prepare_job},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=300)
        dispatch = state / f"dispatch-plan-{arm}"
        dispatch.mkdir(mode=0o700)
        write_file(dispatch / "plan.json", envelope_bytes)
        if renewal is not None:
            write_file(dispatch / "lease-renewal.json", renewal)


def prepared_input(directory):
    if not stat.S_ISDIR(directory.lstat().st_mode) or {entry.name for entry in directory.iterdir()} != {"workspace.pack", "prepared.json"}:
        raise HandoffError("Unexpected prepared snapshot inventory")
    return validate_prepared_metadata(decode_object(read_regular(directory / "prepared.json", RESULT_LIMIT)))


def validate_prepared_metadata(prepared):
    if (set(prepared) != {"schemaVersion", "planDigest", "baseCommitSha", "baseTree", "inputTree"}
            or type(prepared["schemaVersion"]) is not int or prepared["schemaVersion"] != 1
            or not matches(DIGEST, prepared["planDigest"])):
        raise HandoffError("Invalid prepared snapshot manifest")
    base = prepared["baseCommitSha"]
    base_tree, tree = prepared["baseTree"], prepared["inputTree"]
    if (not matches(GIT_OID, base) or not isinstance(base_tree, dict) or not isinstance(tree, dict)
            or set(base_tree) != {"objectFormat", "oid"} or set(tree) != {"objectFormat", "oid"}
            or base_tree["objectFormat"] != tree["objectFormat"] or tree["objectFormat"] not in {"sha1", "sha256"}
            or not matches(GIT_OID, base_tree["oid"]) or not matches(GIT_OID, tree["oid"])
            or len(base) != len(base_tree["oid"]) or len(base) != len(tree["oid"])
            or len(base) != (40 if tree["objectFormat"] == "sha1" else 64)):
        raise HandoffError("Invalid prepared Git object bindings")
    return prepared


def reconstruct(directory, prepared, destination):
    destination.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

    def git(*args, stdin=None):
        subprocess.run(["/usr/bin/git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
            stdin=stdin, cwd=destination, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=120)

    git("init", "--template=", "--initial-branch=buildrelay", "--object-format=" + prepared["inputTree"]["objectFormat"])
    write_file(destination / ".git" / "shallow", (prepared["baseCommitSha"] + "\n").encode("ascii"))
    with open_regular(directory / "workspace.pack", PACK_LIMIT) as source:
        git("index-pack", "--stdin", "--strict", stdin=source)
    git("update-ref", "HEAD", prepared["baseCommitSha"])
    git("read-tree", prepared["inputTree"]["oid"])
    git("checkout-index", "--all")


def copy_bundle(source, output, *, dir_fd=None):
    budget = [BUNDLE_ENTRIES, BUNDLE_LIMIT]

    def copy_dir(directory, destination, depth):
        if depth > BUNDLE_DEPTH:
            raise HandoffError("Native bundle exceeds the supported directory depth")
        destination.mkdir(mode=0o700)
        with os.scandir(directory) as items:
            for child in items:
                budget[0] -= 1
                if budget[0] < 0 or not matches(BUNDLE_MEMBER, child.name):
                    raise HandoffError("Native bundle contains an unsupported entry")
                target = destination / child.name
                if child.is_dir(follow_symlinks=False):
                    fd = os.open(child.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                    try:
                        copy_dir(fd, target, depth + 1)
                    finally:
                        os.close(fd)
                else:
                    data = read_regular(child.name, budget[1], dir_fd=directory)
                    budget[1] -= len(data)
                    write_file(target, data)

    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        copy_dir(fd, output, 0)
    finally:
        os.close(fd)
    if budget[1] == BUNDLE_LIMIT:
        raise HandoffError("Native result bundle has no file contents")


def attach_runner_initial_state_proof(raw, observation, state):
    if observation.get("status") != "native_exit" or "runnerInitialStateProofBase64" in observation:
        return raw
    try:
        directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            proof = read_regular(RUNNER_INITIAL_STATE_PROOF, RUNNER_INITIAL_STATE_PROOF_LIMIT, dir_fd=directory)
        finally:
            os.close(directory)
    except (OSError, HandoffError):
        return raw
    # The trusted finalize job and API authenticate the exact bytes carried by the arm.
    result = {**observation, "runnerInitialStateProofBase64": base64.b64encode(proof).decode("ascii")}
    encoded = json.dumps(result, separators=(",", ":")).encode("utf-8")
    return encoded if len(encoded) <= RESULT_LIMIT else raw


def run_arm(environ, state, first, paired):
    role = environ.get("BUILDRELAY_JOB_ROLE")
    if role not in ARMS or environ.get("GITHUB_JOB") != ("first_arm" if role == first else "second_arm"):
        raise HandoffError("Expected an isolated execution arm")
    plan_id, dispatch_id = paired[role]
    collector = collect_binary(environ, state)
    trust = trust_file(environ, state)
    plan_path = state / "signed-plan" / "plan.json"
    manifest = state / "prepared-snapshot"
    renewal_name = "lease-renewal.json"
    if not stat.S_ISDIR(plan_path.parent.lstat().st_mode):
        raise HandoffError("Unexpected signed plan artifact inventory")
    files = {p.name for p in plan_path.parent.iterdir()}
    if files not in ({"plan.json"}, {"plan.json", renewal_name}):
        raise HandoffError("Unexpected signed plan artifact inventory")
    envelope = read_regular(plan_path, PLAN_LIMIT)
    plan = untrusted_plan(envelope)
    prepared = prepared_input(manifest)
    if (plan.get("planId") != plan_id or plan.get("dispatchId") != dispatch_id or plan.get("arm") != role
            or "sha256:" + hashlib.sha256(envelope).hexdigest() != prepared["planDigest"]
            or prepared["baseCommitSha"] != plan.get("baseCommitSha") or prepared["baseTree"] != plan.get("baseTree")
            or prepared["inputTree"] != plan.get("expectedInputTree")):
        raise HandoffError("Prepared snapshot does not match this arm's plan")
    workspace = state / "application"
    reconstruct(manifest, prepared, workspace)
    out = state / "arm-output"
    command = [str(collector), "run", "--plan", str(plan_path), "--trust", str(trust),
        "--prepared", str(manifest / "prepared.json"), "--workspace", str(workspace), "--out", str(out)]
    if renewal_name in files:
        command.extend(["--lease-renewal", str(plan_path.with_name(renewal_name))])
    process = subprocess.run(command, cwd=state,
        env=tool_environment(environ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    publish = state / "publish"
    publish.mkdir(mode=0o700)
    output_directory = os.open(out, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        raw = read_regular("result.json", RESULT_LIMIT, dir_fd=output_directory)
        observation = decode_object(raw)
        write_file(publish / "result.json", attach_runner_initial_state_proof(raw, observation, state))
        set_output(environ, "result_available", "true")
        if observation.get("resultBundle") == "native.xcresult":
            try:
                bundle = publish / "bundle"
                bundle.mkdir(mode=0o700)
                copy_bundle("native.xcresult", bundle / "native.xcresult", dir_fd=output_directory)
            except (OSError, HandoffError):
                # Preserve the bounded result metadata. A partial bundle is never selected for upload.
                print("Native result bundle is unavailable for verification", file=sys.stderr)
            else:
                set_output(environ, "bundle_available", "true")
    finally:
        os.close(output_directory)
    return process.returncode if 0 <= process.returncode <= 255 else 4


def artifact_reference(environ, prefix):
    artifact = environ.get(f"{prefix}_ID")
    digest = environ.get(f"{prefix}_DIGEST")
    if not artifact and not digest:
        return None
    if not matches(DECIMAL, artifact) or not matches(HEX_SHA256, digest):
        raise HandoffError("Invalid provider artifact reference")
    return artifact, f"sha256:{digest}"


def read_metadata_archive(directory, filename, expected_digest):
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise HandoffError("Expected a private provider archive directory")
    files = list(directory.iterdir())
    if len(files) != 1:
        raise HandoffError("Expected exactly one provider archive")
    raw = read_regular(files[0], METADATA_ARCHIVE_LIMIT)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != expected_digest or len(raw) < 22:
        raise HandoffError("Benchmark metadata archive differs from its provider digest")
    end = len(raw) - 22
    signature, disk, start_disk, count, total, central_size, central_offset, comment_length = struct.unpack_from("<4s4H2IH", raw, end)
    # The pinned upload action writes a single-file, non-ZIP64 ZIP for these small documents.
    if ((signature, disk, start_disk, count, total, comment_length) != (b"PK\x05\x06", 0, 0, 1, 1, 0)
            or central_offset + central_size != end or central_size != 46 + len(filename) or central_offset < 30):
        raise HandoffError("Benchmark metadata archive has unsupported ZIP structure")
    try:
        with ZipFile(BytesIO(raw)) as entries:
            member, = entries.infolist()
            mode = stat.S_IFMT(member.external_attr >> 16)
            if (member.orig_filename != filename or member.header_offset != 0 or member.extra or member.comment
                    or mode not in {0, stat.S_IFREG} or not 0 < member.file_size <= RESULT_LIMIT
                    or member.flag_bits & ~0x0808 or member.compress_type not in {ZIP_STORED, ZIP_DEFLATED}):
                raise HandoffError("Benchmark metadata archive has an unsupported member")
            signature, _, flags, method, _, _, crc, compressed, size, name_size, extra_size = struct.unpack_from("<4s5H3I2H", raw)
            if (signature != b"PK\x03\x04" or flags != member.flag_bits or method != member.compress_type
                    or name_size != len(filename) or extra_size or raw[30:30 + name_size] != filename.encode("ascii")):
                raise HandoffError("Benchmark metadata archive has an unsupported local header")
            start = 30 + name_size
            end_data = start + member.compress_size
            actual = member.CRC, member.compress_size, member.file_size
            if flags & 8:
                descriptor = struct.pack("<3I", *actual)
                if (crc, compressed, size) != (0, 0, 0) or raw[end_data:central_offset] not in {descriptor, b"PK\x07\x08" + descriptor}:
                    raise HandoffError("Benchmark metadata archive has an unsupported data descriptor")
            elif end_data != central_offset or (crc, compressed, size) != actual:
                raise HandoffError("Benchmark metadata archive has unexpected data")
            if end_data > central_offset:
                raise HandoffError("Benchmark metadata archive has an overlapping member")
            if method == ZIP_DEFLATED:
                decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                contents = decoder.decompress(raw[start:end_data], RESULT_LIMIT + 1)
                if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or len(contents) != member.file_size:
                    raise HandoffError("Benchmark metadata archive has unexpected compressed data")
            elif member.compress_size != member.file_size:
                raise HandoffError("Benchmark metadata archive has an invalid stored length")
            return decode_object(entries.read(member)), base64.b64encode(raw).decode("ascii")
    except (BadZipFile, ValueError, RuntimeError, zlib.error) as error:
        raise HandoffError("Benchmark metadata archive could not be validated") from error


def trusted_handoff_plan(environ, state, arm, plan_id, dispatch_id):
    if environ.get(f"{arm.upper()}_PLAN_VERIFIED") != "true":
        raise HandoffError("Expected a verified prepare plan for this arm")
    envelope = read_regular(state / f"inspect-plan-{arm}" / "plan.json", PLAN_LIMIT)
    plan = untrusted_plan(envelope)
    run = plan["providerRun"]
    if (plan["planId"] != plan_id or plan["dispatchId"] != dispatch_id or plan["arm"] != arm
            or plan["workflowRef"] != environ["GITHUB_WORKFLOW_REF"] or plan["expectedWorkflowRevision"] != environ["GITHUB_WORKFLOW_SHA"]
            or run["providerRunId"] != environ["GITHUB_RUN_ID"] or run["providerAttemptId"] != environ["GITHUB_RUN_ATTEMPT"]):
        raise HandoffError("Prepare plan differs from the exact benchmark attempt")
    return plan, "sha256:" + hashlib.sha256(envelope).hexdigest()


def integer_observation(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def utc_timestamp_ms(value):
    if not matches(UTC_TIMESTAMP, value):
        raise HandoffError("Invalid benchmark evidence timestamp")
    stamp = datetime.fromisoformat(value[:-1] + "+00:00") - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (stamp.days * 86_400 + stamp.seconds) * 1000 + stamp.microseconds // 1000


def expected_cache_state(plan):
    signed = plan["scenario"]
    cache_scope = json.dumps(["buildrelay_cache_scope_v1", plan["organizationId"], plan["projectId"], plan["experimentId"],
        plan["trialId"], plan["dispatchId"], plan["planId"], plan["arm"], plan["providerRun"]["providerRunId"],
        plan["providerRun"]["providerAttemptId"]], ensure_ascii=False, separators=(",", ":"))
    cache_scope = re.sub(r"[<>&\u2028\u2029]", lambda match: f"\\u{ord(match[0]):04x}", cache_scope)
    return {"scenarioId": signed["scenarioId"], "initialState": signed["initialState"],
        "cacheScope": "sha256:" + hashlib.sha256(cache_scope.encode("utf-8")).hexdigest(), "derivedDataState": "empty",
        "moduleCacheState": "empty", "swiftPackageState": "seeded" if signed["initialState"] == "output_cold" else "empty",
        "remoteBuildCachePolicy": "disabled"}


def scenario_matches(scenario, plan):
    if not isinstance(scenario, dict):
        return False
    signed = plan["scenario"]
    expected = expected_cache_state(plan)
    if signed["initialState"] == "output_cold":
        expected["dependencySeedDigest"] = signed["dependencySeedDigest"]
    observed = {"preparationElapsedMs", "daemonState", "daemonStateReason", "simulatorState", "simulatorStateReason"}
    if (scenario.keys() != expected.keys() | observed or any(scenario[key] != value for key, value in expected.items())
            or not integer_observation(scenario["preparationElapsedMs"], 2**53 - 1)):
        return False
    daemon, daemon_reason = scenario["daemonState"], scenario["daemonStateReason"]
    simulator, simulator_reason = scenario["simulatorState"], scenario["simulatorStateReason"]
    daemon_matches = (
        daemon_reason in DAEMON_STATE_GAPS if daemon is None
        else daemon in ("fresh", "not_applicable") and daemon_reason == "observed"
    )
    simulator_matches = (
        simulator_reason in SIMULATOR_STATE_GAPS if simulator is None
        else simulator in ("booted", "shutdown") and simulator_reason == "simctl_preexecution"
    )
    return daemon_matches and simulator_matches


def runner_initial_state_public_key(environ, key_id):
    trust = decode_object(decode_base64(environ.get("BUILDRELAY_RUNNER_INITIAL_STATE_TRUST_BASE64"), TRUST_LIMIT))
    keys = trust.get("keys")
    if set(trust) != {"keys"} or not isinstance(keys, list) or not 0 < len(keys) <= 16:
        raise HandoffError("Invalid runner initial state trust")
    by_id = {}
    for key in keys:
        if (not isinstance(key, dict) or set(key) != {"keyid", "publicKeyPem"}
                or not matches(SIGNING_KEY_ID, key["keyid"]) or key["keyid"] in by_id
                or not isinstance(key["publicKeyPem"], str) or len(key["publicKeyPem"]) > 2048):
            raise HandoffError("Invalid runner initial state trust")
        pem = PUBLIC_KEY_PEM.fullmatch(key["publicKeyPem"])
        if pem is None:
            raise HandoffError("Invalid runner initial state trust")
        der = decode_base64("".join(pem[1].splitlines()), 256)
        # SubjectPublicKeyInfo for id-ecPublicKey with named prime256v1 parameters.
        uncompressed = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
        compressed = bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200")
        if not ((len(der) == 91 and der.startswith(uncompressed)) or
                (len(der) == 59 and der.startswith(compressed) and der[len(compressed)] in (2, 3))):
            raise HandoffError("Invalid runner initial state trust")
        by_id[key["keyid"]] = key["publicKeyPem"].encode("ascii")
    if key_id not in by_id:
        raise HandoffError("Unknown runner initial state signer")
    return by_id[key_id]


def runner_initial_state_matches(proof, plan, plan_digest, renewal_digest, renewal, origin):
    if (set(proof) != {"schemaVersion", "audience", "subject", "runner", "scenario", "observedAtMs", "nativeStartedAtMs"}
            or type(proof["schemaVersion"]) is not int or proof["schemaVersion"] != 1
            or proof["audience"] != origin + "/v1/runner/run-reports" or proof["runner"] != plan["runnerConstraints"]):
        return False
    subject = proof["subject"]
    provider_ids = ("providerJobId", "providerRunnerId", "providerRunnerGroupId")
    if not isinstance(subject, dict) or not all(matches(DECIMAL, subject.get(key)) for key in provider_ids):
        return False
    expected_subject = {key: plan[key] for key in ("organizationId", "projectId", "planId", "dispatchId", "arm", "providerRun", "workflowRef")}
    expected_subject.update(planDigest=plan_digest, workflowRevision=plan["expectedWorkflowRevision"], leaseRenewalDigest=renewal_digest,
        **{key: subject[key] for key in provider_ids})
    if subject != expected_subject:
        return False
    scenario = proof["scenario"]
    if not isinstance(scenario, dict):
        return False
    expected = expected_cache_state(plan)
    daemon = scenario.get("daemonState")
    simulator = scenario.get("simulatorState")
    if (expected["initialState"] not in ("cold", "output_cold") or
            (daemon != "fresh" and not (expected["initialState"] == "output_cold" and daemon == "warm")) or
            simulator not in ("booted", "shutdown")):
        return False
    expected.update(dependencySeedDigest=plan["scenario"].get("dependencySeedDigest"), daemonState=daemon, simulatorState=simulator)
    if scenario != expected:
        return False
    earliest = 0
    deadline = utc_timestamp_ms(plan["expiresAt"])
    if renewal is not None:
        if (renewal.get("planEnvelopeDigest") != plan_digest or renewal.get("leaseId") != plan["leaseRenewal"]["leaseId"]
                or renewal.get("previousExpiresAt") != plan["expiresAt"]):
            return False
        earliest = utc_timestamp_ms(renewal["issuedAt"])
        renewed_deadline = utc_timestamp_ms(renewal["expiresAt"])
        if not earliest < deadline < renewed_deadline <= utc_timestamp_ms(plan["leaseRenewal"]["notAfter"]):
            return False
        deadline = renewed_deadline
    observed, launch = proof["observedAtMs"], proof["nativeStartedAtMs"]
    return (integer_observation(observed, 2**53 - 1) and integer_observation(launch, 2**53 - 1)
            and earliest <= observed <= launch < deadline and launch <= time.time_ns() // 1_000_000)


def valid_p256_signature(signature):
    if not 8 <= len(signature) <= 72 or signature[0] != 0x30 or signature[1] != len(signature) - 2:
        return False
    offset = 2
    for _ in range(2):
        if offset + 2 >= len(signature) or signature[offset] != 2:
            return False
        length, first = signature[offset + 1], signature[offset + 2]
        if (not 1 <= length <= 33 or offset + length + 2 > len(signature)
                or first >= 128 or (length == 33 and first != 0)
                or (first == 0 and (length == 1 or signature[offset + 3] < 128))):
            return False
        offset += length + 2
    return offset == len(signature)


def verify_runner_initial_state(environ, state, result, plan, plan_digest, renewal_digest, renewal_bytes):
    origin = environ.get("BUILDRELAY_PUBLIC_ORIGIN")
    if environ.get("GITHUB_JOB") != "finalize" or origin not in APPROVED_ORIGINS:
        return False
    envelope = decode_object(decode_base64(result["runnerInitialStateProofBase64"], RUNNER_INITIAL_STATE_PROOF_LIMIT))
    signatures = envelope.get("signatures")
    if (set(envelope) != {"payloadType", "payload", "signatures"} or envelope["payloadType"] != RUNNER_INITIAL_STATE_TYPE
            or not isinstance(signatures, list) or len(signatures) != 1 or not isinstance(signatures[0], dict)
            or set(signatures[0]) != {"keyid", "sig"} or not matches(SIGNING_KEY_ID, signatures[0]["keyid"])):
        return False
    signature = decode_dsse_base64(signatures[0]["sig"], 72)
    payload = decode_dsse_base64(envelope["payload"], RUNNER_INITIAL_STATE_PAYLOAD_LIMIT)
    renewal = untrusted_plan(renewal_bytes) if renewal_bytes is not None else None
    if not valid_p256_signature(signature) or not runner_initial_state_matches(
            decode_object(payload), plan, plan_digest, renewal_digest, renewal, origin):
        return False
    key = runner_initial_state_public_key(environ, signatures[0]["keyid"])
    payload_type = RUNNER_INITIAL_STATE_TYPE.encode("ascii")
    pae = b" ".join((b"DSSEv1", str(len(payload_type)).encode("ascii"), payload_type, str(len(payload)).encode("ascii"), payload))
    with tempfile.TemporaryDirectory(dir=state) as scratch:
        public_key = Path(scratch) / "signer.pem"
        signature_file = Path(scratch) / "signature.der"
        write_file(public_key, key)
        write_file(signature_file, signature)
        # Authenticate before sending the original archive. The API independently checks provider assignments and the validation interval.
        verified = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(public_key), "-signature", str(signature_file)],
            input=pae, cwd=state, env=tool_environment(environ), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    return verified.returncode == 0


def result_metadata_matches(result, plan, plan_digest, renewal_digest=None):
    expected = {"planDigest": plan_digest, "planId": plan["planId"], "arm": plan["arm"], "providerRun": plan["providerRun"],
        "workflowRef": plan["workflowRef"], "workflowRevision": plan["expectedWorkflowRevision"], "baseCommitSha": plan["baseCommitSha"],
        "observedInputTree": plan["expectedInputTree"], "runnerClass": plan["runnerConstraints"]["runnerClass"],
        "executionTuple": plan["runnerConstraints"]["executionTuple"]}
    required = {"schemaVersion", "status", "nativeExitCode", "elapsedMs", "resultBundle", "observedInputTree"}
    if (not required <= result.keys() <= required | expected.keys() | {"scenario", "leaseRenewalDigest", "runnerInitialStateProofBase64"}
            or type(result["schemaVersion"]) is not int or result["schemaVersion"] != 1
            or ("leaseRenewalDigest" in result and (not plan.get("leaseRenewal")
                or not matches(DIGEST, renewal_digest) or result["leaseRenewalDigest"] != renewal_digest))
            or any(key in result and result[key] != value for key, value in expected.items()
                   if key != "observedInputTree" or result.get(key) is not None)
            or ("scenario" in result and not scenario_matches(result["scenario"], plan))):
        return False
    if "runnerInitialStateProofBase64" in result:
        if result["status"] != "native_exit":
            return False
        try:
            decode_base64(result["runnerInitialStateProofBase64"], RUNNER_INITIAL_STATE_PROOF_LIMIT)
        except (HandoffError, ValueError):
            return False
    if result["status"] == "native_exit":
        return (expected.keys() <= result.keys() and result["observedInputTree"] is not None and "scenario" in result
                and integer_observation(result["nativeExitCode"], 2**31 - 1)
                and integer_observation(result["elapsedMs"], 2**53 - 1) and result["resultBundle"] in (None, "native.xcresult"))
    return (result["status"] in ("invalid_input", "unsupported", "collector_error", "cancelled")
            and result["nativeExitCode"] is None and result["elapsedMs"] is None and result["resultBundle"] is None)


def metadata_archive_fields(environ, state, prefix, arm, plan_id, dispatch_id, result_digest):
    try:
        plan, plan_digest = trusted_handoff_plan(environ, state, arm, plan_id, dispatch_id)
    except (HandoffError, OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}
    fields = {}
    if environ.get(f"{prefix}_METADATA_VERIFIED") == "true":
        try:
            result, encoded = read_metadata_archive(state / f"metadata-result-{prefix.lower()}", "result.json", result_digest)
            renewal_digest, renewal = None, None
            if "leaseRenewalDigest" in result:
                renewal = read_regular(state / f"inspect-plan-{arm}" / "lease-renewal.json", LEASE_RENEWAL_LIMIT)
                renewal_digest = "sha256:" + hashlib.sha256(renewal).hexdigest()
            if (result_metadata_matches(result, plan, plan_digest, renewal_digest)
                    and ("runnerInitialStateProofBase64" not in result
                        or verify_runner_initial_state(environ, state, result, plan, plan_digest, renewal_digest, renewal))):
                fields["resultArchiveBase64"] = encoded
        except (HandoffError, OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
            pass
    if environ.get(f"{arm.upper()}_PREPARE_VERIFIED") == "true":
        try:
            prepared = artifact_reference(environ, f"{arm.upper()}_PREPARE")
            if prepared is not None:
                manifest, encoded = read_metadata_archive(state / f"metadata-prepare-{arm}", "prepared.json", prepared[1])
                validate_prepared_metadata(manifest)
                if (manifest["planDigest"] == plan_digest and manifest["baseCommitSha"] == plan["baseCommitSha"]
                        and manifest["baseTree"] == plan["baseTree"] and manifest["inputTree"] == plan["expectedInputTree"]):
                    fields.update(prepareArtifactId=prepared[0], prepareArtifactDigest=prepared[1], prepareArchiveBase64=encoded)
        except (HandoffError, OSError, ValueError, TypeError, KeyError, RecursionError):
            pass
    return fields


def extract_verified_bundle(archive, destination, expected_digest):
    with open_regular(archive, BUNDLE_ARCHIVE_LIMIT) as raw:
        archive_hash = hashlib.sha256()
        for chunk in iter(lambda: raw.read(256 * 1024), b""):
            archive_hash.update(chunk)
        if "sha256:" + archive_hash.hexdigest() != expected_digest:
            raise HandoffError("Result archive differs from its provider digest")
        raw.seek(0)
        with ZipFile(raw) as entries:
            members = entries.infolist()
            if not 0 < len(members) <= BUNDLE_ENTRIES or sum(member.file_size for member in members) > BUNDLE_LIMIT:
                raise HandoffError("Result archive exceeds the native bundle limits")
            paths = set()
            manifest = []
            for member in members:
                directory = member.is_dir()
                segments = tuple((member.filename[:-1] if directory else member.filename).split("/"))
                mode = stat.S_IFMT(member.external_attr >> 16)
                if (member.orig_filename != member.filename or segments in paths or len(segments) > BUNDLE_DEPTH + 1
                        or segments[0] != "native.xcresult" or (len(segments) == 1 and not directory)
                        or not all(matches(BUNDLE_MEMBER, segment) for segment in segments) or member.flag_bits & 1
                        or mode not in {0, stat.S_IFDIR if directory else stat.S_IFREG}):
                    raise HandoffError("Result archive contains an unsupported entry")
                paths.add(segments)
                manifest.append((member, segments, directory))
            if all(directory for _, _, directory in manifest):
                raise HandoffError("Result archive contains no native files")
            destination.mkdir(mode=0o700)
            for member, segments, directory in manifest:
                target = destination.joinpath(*segments)
                if directory:
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with entries.open(member) as entry:
                        data = entry.read(member.file_size + 1)
                    if len(data) != member.file_size:
                        raise HandoffError("Result archive size differs from its inventory")
                    write_file(target, data)
    return destination / "native.xcresult"


def validate_inventory(inventory):
    if (set(inventory) != {"schemaVersion", "sourceVersion", "configurationId", "tests", "retrievalGap"}
            or inventory["schemaVersion"] != 1 or inventory["sourceVersion"] not in {None, XCODE_SOURCE}):
        raise HandoffError("Unrecognized native test inventory")
    tests = inventory["tests"]
    configuration = inventory["configurationId"]
    if tests is None:
        if configuration is not None or not matches(re.compile(r"xcode_[a-z0-9_]{1,95}"), inventory["retrievalGap"]):
            raise HandoffError("Unrecognized native test retrieval gap")
        return inventory
    if (not isinstance(tests, list) or not 0 < len(tests) <= INVENTORY_TESTS or not matches(DIGEST, configuration)
            or inventory["sourceVersion"] != XCODE_SOURCE or inventory["retrievalGap"] is not None):
        raise HandoffError("Native test inventory exceeds the supported contract")
    observed = set()
    for test in tests:
        if (not isinstance(test, dict) or set(test) != {"testId", "destination", "configurationId", "outcome", "retrievalGap"}
                or not matches(DIGEST, test["testId"]) or not matches(DIGEST, test["destination"])
                or test["configurationId"] != configuration or test["outcome"] not in {"pass", "fail", "skip"}
                or test["retrievalGap"] is not None):
            raise HandoffError("Native test inventory contains an invalid observation")
        key = (test["testId"], test["destination"], configuration)
        if key in observed:
            raise HandoffError("Native test inventory contains a duplicate observation")
        observed.add(key)
    return inventory


def unavailable_inventory(reason):
    return {"schemaVersion": 1, "sourceVersion": None, "configurationId": None, "tests": None, "retrievalGap": reason}


def inspect_inventory(environ, state, prefix, arm, plan_id, dispatch_id, bundle_digest):
    if environ.get(f"{prefix}_BUNDLE_VERIFIED") != "true":
        return unavailable_inventory("provider_bundle_unavailable")
    try:
        plan, _ = trusted_handoff_plan(environ, state, arm, plan_id, dispatch_id)
        tuple_versions = plan["runnerConstraints"]["executionTuple"]["toolchainVersions"]
        if tuple_versions.get("xcode") != XCODE_VERSION or tuple_versions.get("xcodeBuild") != XCODE_BUILD:
            return unavailable_inventory("benchmark_decoder_binding_unavailable")
        archive_dir = state / f"inspect-{prefix.lower()}"
        if not stat.S_ISDIR(archive_dir.lstat().st_mode):
            return unavailable_inventory("provider_bundle_unavailable")
        files = list(archive_dir.iterdir())
        if len(files) != 1:
            return unavailable_inventory("provider_bundle_unavailable")
        bundle = extract_verified_bundle(files[0], state / f"decoded-{arm}", bundle_digest)
        collector = collect_binary(environ, state)
        with tempfile.TemporaryFile(dir=state) as output:
            subprocess.run([str(collector), "inspect-tests", "--bundle", str(bundle), "--xcode-version",
                tuple_versions["xcode"], "--xcode-build", tuple_versions["xcodeBuild"]], cwd=state,
                env=tool_environment(environ), stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=90)
            output.seek(0)
            raw = output.read(INVENTORY_BYTES + 1)
        if len(raw) > INVENTORY_BYTES:
            return unavailable_inventory("benchmark_inventory_oversized")
        return validate_inventory(decode_object(raw))
    except (BadZipFile, HandoffError, OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError, zlib.error):
        return unavailable_inventory("benchmark_inventory_unavailable")


def finalize(environ, state, first, paired):
    complete = True
    for prefix, arm in zip(("FIRST", "SECOND"), (first, next(arm for arm in ARMS if arm != first))):
        try:
            result = artifact_reference(environ, f"{prefix}_RESULT")
            bundle = artifact_reference(environ, f"{prefix}_BUNDLE")
            if result is None:
                complete = False
                continue
            plan_id, dispatch_id = paired[arm]
            body = {"kind": "benchmark_receipt_request", "planId": plan_id, "dispatchId": dispatch_id, "arm": arm,
                    "resultArtifactId": result[0], "resultArtifactDigest": result[1]}
            body.update(metadata_archive_fields(environ, state, prefix, arm, plan_id, dispatch_id, result[1]))
            if bundle is not None:
                body.update({"resultBundleArtifactId": bundle[0], "resultBundleArtifactDigest": bundle[1],
                    "bundleInventory": inspect_inventory(environ, state, prefix, arm, plan_id, dispatch_id, bundle[1])})
            response = authorized_post(environ, "/v1/runner/run-reports", body, TRUST_LIMIT)
        except (HandoffError, OSError, ValueError, http.client.HTTPException):
            complete = False
            continue
        if ("resultArchiveBase64" not in body or "prepareArchiveBase64" not in body or bundle is None
                or not body["bundleInventory"]["tests"] or response.get("status") != "complete"):
            complete = False
    if not complete:
        raise HandoffError("Benchmark evidence is incomplete")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("claim", "prepare", "run", "finalize"))
    operation = parser.parse_args().operation
    state, workspace = state_directory(os.environ)
    first, paired = benchmark_inputs(os.environ)
    if operation == "run":
        return run_arm(os.environ, state, first, paired)
    if operation in {"claim", "prepare"} and os.environ.get("GITHUB_JOB") == "prepare":
        if operation == "claim":
            claim(os.environ, state, paired)
        else:
            prepare(os.environ, state, workspace)
    elif operation == "finalize" and os.environ.get("GITHUB_JOB") == "finalize":
        finalize(os.environ, state, first, paired)
    else:
        raise HandoffError("Expected the protected workflow job for this operation")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HandoffError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, RecursionError, http.client.HTTPException, subprocess.SubprocessError):
        print("BuildRelay benchmark handoff failed", file=sys.stderr)
        sys.exit(1)
