from __future__ import annotations

import os
import shutil
import signal
import subprocess
from dataclasses import dataclass, field
from typing import Any, ClassVar

from ..governance.policy import ActionClass


class ToolUnavailable(Exception):
    """Integration not installed / not configured / not reachable. Never fabricate output."""


class ToolError(Exception):
    pass


@dataclass
class ToolOutput:
    tool: str
    raw: str | bytes
    parsed: Any
    command: str | None = None
    content_type: str = "text/plain"
    notes: list[str] = field(default_factory=list)


@dataclass
class ToolCall:
    targets: list[str]
    options: dict[str, Any]
    engagement_id: str
    rate_limit_rps: float
    timeout: int


# Kinds that represent something the platform will contact and therefore must be in scope.
SCOPED_TARGET_KINDS = {"host", "url", "domain", "aws_account", "azure_subscription", "gcp_project", "ad_domain"}


class Tool:
    name: ClassVar[str]
    description: ClassVar[str]
    action_class: ClassVar[ActionClass]
    target_kind: ClassVar[str]  # host | url | domain | aws_account | ... | artifact | none
    binary: ClassVar[str | None] = None

    def available(self) -> tuple[bool, str]:
        if self.binary and not which(self.binary):
            return False, f"binary '{self.binary}' not found on PATH"
        return True, "ok"

    def execute(self, call: ToolCall) -> ToolOutput:  # pragma: no cover - abstract
        raise NotImplementedError

    def describe(self) -> dict:
        ok, reason = self.available()
        return {"name": self.name, "description": self.description, "action_class": self.action_class.value,
                "target_kind": self.target_kind, "available": ok, "availability_reason": reason}


def which(binary: str) -> str | None:
    override = os.environ.get(f"REDFORGE_BIN_{binary.upper().replace('-', '_')}")
    if override and os.path.isfile(override):
        return override
    return shutil.which(binary)


def run_process(args: list[str], timeout: int, stdin: str | None = None) -> subprocess.CompletedProcess:
    """Run without a shell, in its own process group, killing the whole group on timeout."""
    proc = subprocess.Popen(args, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    try:
        out, err = proc.communicate(input=stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
        raise ToolError(f"{args[0]} exceeded timeout of {timeout}s")
    return subprocess.CompletedProcess(args, proc.returncode, out, err)
