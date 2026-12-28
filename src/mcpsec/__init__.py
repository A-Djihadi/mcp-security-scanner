"""mcpsec — static security scanner for MCP servers and AI agent skills."""

from importlib import metadata

try:
    __version__ = metadata.version("mcp-skill-scanner")
except metadata.PackageNotFoundError:  # run from a source tree that is not installed
    __version__ = "0+unknown"
