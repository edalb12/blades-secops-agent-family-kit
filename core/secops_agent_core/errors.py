"""Errors a tool returns. The message says how to fix the
call."""


class ToolError(Exception):
    """A rejected call."""


class ReaderError(Exception):
    """Evidence a reader could not read: a failed
    chainsaw dump is reported, never read as no records."""
