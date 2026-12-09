#!/usr/bin/env python3
"""Copy one bounded, maintainer-staged diff from the protected checkout."""

from contextlib import ExitStack
import os
from pathlib import Path
import re
import stat
import sys


PATCH_LIMIT = 1024 * 1024
PROPOSAL_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class ProposalError(Exception):
    pass


def stage_proposal(environment, workspace, output):
    proposal = environment.get("BUILDRELAY_PROPOSAL_ID", "")
    workflow = environment.get("BUILDRELAY_APPROVED_PROPOSE_REF")
    if (environment.get("GITHUB_ACTIONS") != "true" or environment.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or environment.get("GITHUB_JOB") != "propose" or environment.get("BUILDRELAY_REF_PROTECTED") != "true"
            or not workflow or environment.get("GITHUB_WORKFLOW_REF") != workflow or not PROPOSAL_ID.fullmatch(proposal)):
        raise ProposalError("Expected an approved protected proposal workflow")

    with ExitStack() as opened:
        folder = os.open(workspace, DIRECTORY_FLAGS)
        opened.callback(os.close, folder)
        for name in (".buildrelay", "proposals"):
            folder = os.open(name, DIRECTORY_FLAGS, dir_fd=folder)
            opened.callback(os.close, folder)
        source = os.open(proposal + ".diff", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        with os.fdopen(source, "rb") as file:
            metadata = os.fstat(file.fileno())
            if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= PATCH_LIMIT:
                raise ProposalError("Expected a regular bounded Git diff")
            patch = file.read(PATCH_LIMIT + 1)
    if len(patch) != metadata.st_size or not patch.startswith(b"diff --git ") or b"\x00" in patch:
        raise ProposalError("Expected a bounded Git diff")

    target = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(target, "wb") as file:
        file.write(patch)


def main():
    try:
        workspace = Path(os.environ["GITHUB_WORKSPACE"])
        output = Path(os.environ["RUNNER_TEMP"]) / "buildrelay-bootstrap" / "proposal.diff"
        stage_proposal(os.environ, workspace, output)
    except (KeyError, OSError, ProposalError):
        print("BuildRelay could not stage a protected proposal", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
