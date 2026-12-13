"""Exception types used across xpl-forge.

Every error carries a message that tells the user what is missing and how to
fix it. The CLI prints ``error: <message>`` and exits with status 2.
"""

from __future__ import annotations


class XplForgeError(Exception):
    """Base class for all xpl-forge errors."""


class InvalidBinaryError(XplForgeError):
    """The input file is not a readable PE, Mach-O or ELF binary."""


class ToolNotFoundError(XplForgeError):
    """An external tool (Ghidra, CMake, a C++ compiler, ...) was not found."""


class SDKNotFoundError(XplForgeError):
    """The X-Plane SDK headers or libraries for this platform were not found."""


class ProjectLayoutError(XplForgeError):
    """The project directory is missing files from an earlier pipeline stage."""


class LLMError(XplForgeError):
    """An LLM provider call failed."""


class CompileError(XplForgeError):
    """A build could not be configured or completed."""


class PatchError(XplForgeError):
    """A binary patch is unsafe or invalid."""


class PipelineCancelledError(XplForgeError):
    """The user stopped the running pipeline stage."""

    def __init__(self, message: str = "Pipeline cancelled by user.") -> None:
        super().__init__(message)
