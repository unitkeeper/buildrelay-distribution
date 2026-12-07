#!/usr/bin/env python3
"""Prepare and submit one ordinary observation from an enrolled staging job."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit


SESSIONS = "https://staging.buildrelay.sh/v1/runner/sessions"
REPORTS = "https://staging.buildrelay.sh/v1/runner/run-reports"
STATE = "buildrelay-runner-handoff"
RUN_LIMIT = 2 * 1024 * 1024
REPORT_LIMIT = 4 * 1024 * 1024
RESPONSE_LIMIT = 64 * 1024
DECIMAL = re.compile(r"[1-9][0-9]{0,39}")
GIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
UUIDV7 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
DATA_FIELDS = {"measurements", "testResults", "native.configuration", "native.scheme", "native.testPlan", "native.destination"}
OBSERVATION_FIELDS = {"repositoryId", "installationId", "workflowId", "runId", "runAttempt", "jobId", "checkoutSha"}
REPORT_FIELDS = {
    "schemaVersion", "collectorVersion", "provider", "providerInstallationId", "providerProjectId", "repositoryId",
    "workflowId", "providerRunId", "providerAttemptId", "providerJobId", "dispatchId", "eventType", "ref", "sourceSha",
    "targetSha", "checkoutSha", "baseTree", "observedInputTree", "patchDigest", "benchmark", "native", "nativeStatus",
    "nativeResult", "measurements", "artifacts", "testResults", "testResultsGap",
}


class HandoffError(Exception):
    """A failure that can be printed without disclosing input or credentials."""


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return value


def invalid_constant(_value):
    raise ValueError("Invalid JSON number")


def decode_object(payload):
    value = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    if not isinstance(value, dict):
        raise HandoffError("Expected a JSON object")
    return value


def read_private(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_uid != os.geteuid() or info.st_nlink != 1 or not 0 < info.st_size <= limit):
            raise HandoffError("Expected a bounded private runner file")
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise HandoffError("Expected a bounded private runner file")
    return data


def write_private(path, value, limit):
    data = json_bytes(value) + b"\n"
    if len(data) > limit:
        raise HandoffError("Runner file exceeds its size limit")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def temp_directory(environ):
    original_temp = Path(environ["RUNNER_TEMP"])
    if not original_temp.is_absolute():
        raise HandoffError("Expected a GitHub runner temporary directory")
    temp = original_temp.resolve(strict=True)
    if not temp.is_dir():
        raise HandoffError("Expected a GitHub runner temporary directory")
    return original_temp, temp


def layout(environ):
    original_temp, temp = temp_directory(environ)
    original_workspace = Path(environ["GITHUB_WORKSPACE"])
    if not original_workspace.is_absolute():
        raise HandoffError("Expected a GitHub checkout directory")
    workspace = original_workspace.resolve(strict=True)
    if not workspace.is_dir() or temp == workspace or workspace in temp.parents:
        raise HandoffError("Runner state must stay outside the checkout")
    return original_temp, temp, workspace, temp / STATE


def private_state(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
        raise HandoffError("Expected a private handoff directory")


def clear_state(directory):
    try:
        private_state(directory)
    except FileNotFoundError:
        return
    for filename in ("session.json", "policy.json", "run.json"):
        (directory / filename).unlink(missing_ok=True)
    directory.rmdir()


def scope(environ, workspace):
    organization = environ["BUILDRELAY_ORGANIZATION_ID"]
    enrollment = environ["BUILDRELAY_ENROLLMENT_ID"]
    expected = environ["GITHUB_SHA"]
    if (not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", organization) or not matches(UUIDV7, enrollment) or
            not matches(GIT_SHA, expected) or environ["GITHUB_EVENT_NAME"] != "workflow_dispatch" or
            not all(matches(DECIMAL, environ[key]) for key in ("GITHUB_REPOSITORY_ID", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"))):
        raise HandoffError("Expected the approved enrollment and GitHub workflow identity")
    actual = subprocess.run(
        ["/usr/bin/git", "-C", str(workspace), "rev-parse", "--verify", "HEAD"],
        capture_output=True, check=True, timeout=15,
    ).stdout.decode("ascii").strip()
    if actual != expected:
        raise HandoffError("The actual checkout does not match the GitHub run")
    return organization, enrollment


def oidc_url(candidate, audience):
    if not re.fullmatch(r"[\x21-\x7e]{1,4096}", candidate):
        raise HandoffError("GitHub supplied an invalid OIDC request URL")
    parts = urlsplit(candidate)
    host = parts.hostname or ""
    query = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=64)
    if (parts.scheme != "https" or (host != "actions.githubusercontent.com" and not host.endswith(".actions.githubusercontent.com")) or
            parts.username is not None or parts.password is not None or parts.port not in {None, 443} or
            not parts.path.startswith("/") or parts.fragment or any(key.lower() == "audience" for key, _ in query)):
        raise HandoffError("GitHub OIDC request URL is outside the trusted provider")
    field = f"audience={quote(audience, safe='')}"
    query_string = f"{parts.query}&{field}" if parts.query else field
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query_string, ""))


def request_json(method, url, bearer, status, operation, body=None, idempotency=None):
    parts = urlsplit(url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = {"authorization": f"Bearer {bearer}", "accept": "application/json", "accept-encoding": "identity"}
    if body is not None:
        headers["content-type"] = "application/json"
        headers["idempotency-key"] = idempotency
    # Direct TLS uses neither redirects nor proxy credentials.
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=15)
    try:
        connection.request(method, path, body=body, headers=headers)
        reply = connection.getresponse()
        if reply.status != status:
            raise HandoffError(f"{operation} returned HTTP {reply.status}")
        data = reply.read(RESPONSE_LIMIT + 1)
        if len(data) > RESPONSE_LIMIT:
            raise HandoffError(f"{operation} returned an oversized response")
        return decode_object(data)
    except (OSError, ValueError, http.client.HTTPException):
        raise HandoffError(f"{operation} could not complete securely") from None
    finally:
        connection.close()


def session_token(token, expiry):
    if (not matches(TOKEN, token) or
            base64.urlsafe_b64encode(base64.urlsafe_b64decode(token + "=")).decode("ascii").rstrip("=") != token or
            not isinstance(expiry, str) or not expiry.endswith("Z") or
            datetime.fromisoformat(expiry[:-1] + "+00:00") <= datetime.now(timezone.utc)):
        raise HandoffError("The BuildRelay runner credential is invalid or expired")
    return token


def validate_session(response, environ):
    observation, policy = response.get("observation"), response.get("dataPolicy")
    if response.get("tokenType") != "Bearer" or not matches(UUIDV7, response.get("sessionId")):
        raise HandoffError("BuildRelay returned an invalid runner session")
    token = session_token(response.get("accessToken"), response.get("expiresAt"))
    if (not isinstance(observation, dict) or set(observation) != OBSERVATION_FIELDS or
            observation["checkoutSha"] != environ["GITHUB_SHA"] or observation["repositoryId"] != environ["GITHUB_REPOSITORY_ID"] or
            observation["runId"] != environ["GITHUB_RUN_ID"] or type(observation["runAttempt"]) is not int or
            observation["runAttempt"] != int(environ["GITHUB_RUN_ATTEMPT"]) or
            not all(matches(DECIMAL, observation[key]) for key in ("installationId", "workflowId", "jobId"))):
        raise HandoffError("BuildRelay returned a mismatched runner observation")
    fields = policy.get("fields") if isinstance(policy, dict) else None
    if (not isinstance(fields, list) or set(policy) != {"mode", "fields"} or
            any(not isinstance(field, str) or field not in DATA_FIELDS for field in fields) or
            len(set(fields)) != len(fields) or policy["mode"] != ("allowlist" if fields else "metadata")):
        raise HandoffError("BuildRelay returned an unsupported runner data policy")
    return token, observation, policy


def identity(observation, event):
    return {
        "provider": "github_actions", "providerInstallationId": observation["installationId"],
        "providerProjectId": observation["repositoryId"], "repositoryId": observation["repositoryId"],
        "workflowId": observation["workflowId"], "providerRunId": observation["runId"],
        "providerAttemptId": str(observation["runAttempt"]), "providerJobId": observation["jobId"],
        "checkoutSha": observation["checkoutSha"], "eventType": event,
    }


def workflow_identity(environ):
    return {
        "provider": "github_actions", "providerProjectId": environ["GITHUB_REPOSITORY_ID"],
        "repositoryId": environ["GITHUB_REPOSITORY_ID"], "providerRunId": environ["GITHUB_RUN_ID"],
        "providerAttemptId": environ["GITHUB_RUN_ATTEMPT"], "checkoutSha": environ["GITHUB_SHA"],
        "eventType": environ["GITHUB_EVENT_NAME"],
    }


def bind_identity(manifest, bindings):
    for key, value in bindings.items():
        if manifest.get(key) is not None and manifest[key] != value:
            raise HandoffError("The native hook reported a mismatched run identity")
        manifest[key] = value


def bind_run(document, native_path, workspace, exit_code, bindings):
    manifest = document.get("manifest")
    if not isinstance(manifest, dict) or type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 1:
        raise HandoffError("The native hook did not produce a version 1 run file")
    if "workspace" in document and (native_path.parent / document["workspace"]).resolve() != workspace:
        raise HandoffError("The native hook reported a different workspace")
    document["workspace"] = str(workspace)
    bind_identity(manifest, bindings)
    previous = manifest.get("nativeResult")
    outcome = {"kind": "native_exit", "nativeExitCode": exit_code}
    if previous is not None and (not isinstance(previous, dict) or type(previous.get("nativeExitCode")) is not int or previous != outcome):
        raise HandoffError("The native hook reported a different native exit")
    manifest["nativeResult"] = outcome
    xcode = document.get("xcode", {})
    if not isinstance(xcode, dict):
        raise HandoffError("The native hook reported invalid Xcode evidence metadata")
    # The bound run file lives one directory deeper than the hook's run file.
    for field in ("timingOutput", "resultBundle"):
        if field in xcode:
            xcode[field] = str(native_path.parent / xcode[field])


def idempotency(operation, *values):
    return "buildrelay-" + operation + "-" + hashlib.sha256(json_bytes(values)).hexdigest()


def prepare(environ=os.environ, request=request_json):
    _, temp, workspace, state = layout(environ)
    organization, enrollment = scope(environ, workspace)
    native_path = temp / "buildrelay-run.json"
    document = decode_object(read_private(native_path, RUN_LIMIT))
    exit_code = int(environ["BUILDRELAY_NATIVE_EXIT"])
    if not 0 <= exit_code <= 255:
        raise HandoffError("The workflow did not provide the native exit status")
    bind_run(document, native_path, workspace, exit_code, workflow_identity(environ))
    audience = f"{SESSIONS}?organization={quote(organization, safe='')}&enrollment={enrollment}"
    provider_token = environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    if not re.fullmatch(r"[\x21-\x7e]{1,16384}", provider_token):
        raise HandoffError("GitHub did not supply an OIDC request credential")
    state.mkdir(mode=0o700)
    try:
        assertion = request("GET", oidc_url(environ["ACTIONS_ID_TOKEN_REQUEST_URL"], audience),
                            provider_token, 200, "GitHub OIDC request").get("value")
        if not matches(JWT, assertion) or len(assertion) > 8185:
            raise HandoffError("GitHub returned an invalid OIDC assertion")
        response = request("POST", SESSIONS, assertion, 201, "BuildRelay runner session",
                           json_bytes({"organizationId": organization, "enrollmentId": enrollment}),
                           idempotency("exchange", organization, enrollment, environ["GITHUB_RUN_ID"],
                                       environ["GITHUB_RUN_ATTEMPT"], environ["GITHUB_JOB"]))
        token, observation, policy = validate_session(response, environ)
        bindings = identity(observation, environ["GITHUB_EVENT_NAME"])
        bind_identity(document["manifest"], bindings)
        write_private(state / "run.json", document, RUN_LIMIT)
        write_private(state / "policy.json", {"organizationId": organization, "dataPolicy": policy}, RESPONSE_LIMIT)
        write_private(state / "session.json", {
            "token": token, "expiresAt": response["expiresAt"], "identity": bindings,
            "organizationId": organization, "enrollmentId": enrollment, "nativeResult": document["manifest"]["nativeResult"],
        }, RESPONSE_LIMIT)
    except Exception:
        clear_state(state)
        raise


def read_report(path, original_temp, temp):
    relative = path.relative_to(original_temp)
    if (len(relative.parts) != 3 or not re.fullmatch(r"buildrelay\.[A-Za-z0-9]{8}", relative.parts[0]) or
            relative.parts[1:] != ("evidence", "runner-report.json") or path.resolve(strict=True) != temp / relative):
        raise HandoffError("Expected the action's redacted runner report path")
    return read_private(temp / relative, REPORT_LIMIT)


def submit(environ=os.environ, request=request_json):
    original_temp, temp, workspace, state = layout(environ)
    private_state(state)
    credential = state / "session.json"
    try:
        organization, enrollment = scope(environ, workspace)
        session = decode_object(read_private(credential, RESPONSE_LIMIT))
        if (session["organizationId"] != organization or session["enrollmentId"] != enrollment or
                any(session["identity"].get(key) != value for key, value in workflow_identity(environ).items())):
            raise HandoffError("The saved observation does not match this GitHub run")
        token = session_token(session["token"], session["expiresAt"])
        body = read_report(Path(environ["BUILDRELAY_RUNNER_REPORT"]), original_temp, temp)
        envelope = decode_object(body)
        manifest = envelope.get("manifest")
        outcome = manifest.get("nativeResult") if isinstance(manifest, dict) else None
        if (set(envelope) != {"organizationId", "manifest"} or envelope["organizationId"] != organization or
                not isinstance(manifest, dict) or not set(manifest) <= REPORT_FIELDS or
                type(manifest.get("schemaVersion")) is not int or manifest["schemaVersion"] != 1 or
                any(manifest.get(key) != value for key, value in session["identity"].items()) or
                any(manifest.get(key) is not None for key in ("ref", "artifacts", "dispatchId", "benchmark", "patchDigest")) or
                not isinstance(outcome, dict) or type(outcome.get("nativeExitCode")) is not int or outcome != session["nativeResult"]):
            raise HandoffError("The runner report does not match the scoped native observation")
        receipt = request("POST", REPORTS, token, 201, "BuildRelay runner report", body,
                          idempotency("report", organization, enrollment, manifest["providerRunId"],
                                      manifest["providerAttemptId"], manifest["providerJobId"]))
        if set(receipt) != {"reportId"} or not matches(UUIDV7, receipt["reportId"]):
            raise HandoffError("BuildRelay did not return an accepted report ID")
        return receipt["reportId"]
    finally:
        credential.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "submit", "cleanup"))
    phase = parser.parse_args().phase
    os.umask(0o077)
    try:
        if phase == "prepare":
            prepare()
        elif phase == "submit":
            print(f"BuildRelay accepted runner report {submit()}.")
        else:
            _, temp = temp_directory(os.environ)
            clear_state(temp / STATE)
        return 0
    except (HandoffError, OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, HandoffError) else "invalid runner handoff input"
        print(f"BuildRelay runner handoff failed: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
