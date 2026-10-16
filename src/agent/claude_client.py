"""Subprocess client for claude -p CLI execution with timeout and structured parsing."""

import json
import logging
import re
import shutil
import subprocess
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class ClaudeClient:
    """Manages claude -p CLI subprocess invocation for Tier 3 cognitive diagnosis."""

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.claude_path = shutil.which("claude")

    def is_available(self) -> bool:
        """Return True if claude executable is discoverable in PATH."""
        return self.claude_path is not None

    def invoke(self, prompt: str) -> Optional[str]:
        """Execute `claude -p` with prompt string."""
        if not self.is_available():
            return None

        try:
            result = subprocess.run(
                [self.claude_path, "-p", prompt],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
            return None
        except (subprocess.TimeoutExpired, subprocess.SubprocessError, OSError) as e:
            logger.warning(f"Claude CLI execution failed: {e}")
            return None

    def invoke_structured(self, prompt: str) -> Optional[Dict[str, Any]]:
        """Invoke Claude and extract structured JSON response."""
        output = self.invoke(prompt)
        if not output:
            return None

        # Extract from markdown block if formatted as ```json ... ```
        match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", output, re.DOTALL)
        raw_json = match.group(1) if match else output

        try:
            return json.loads(raw_json)
        except json.JSONDecodeError:
            start = raw_json.find("{")
            end = raw_json.rfind("}")
            if start != -1 and end != -1:
                try:
                    return json.loads(raw_json[start : end + 1])
                except json.JSONDecodeError:
                    return None
            return None
