"""``server.json`` parser: the manifest published to the MCP registry.

Format: https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json

* each entry of ``remotes`` is a remote server; ``headers`` is a list of declared
  inputs, most of them asked to the user (no value) and possibly ``isSecret``;
* each entry of ``packages`` is a command line the client builds, plus a package
  resolved in a public registry.

Other projects also call a file ``server.json``: without a ``remotes`` or
``packages`` list, the file is not a manifest and yields nothing. A missing name
is an error for the registry, not a reason to skip the addresses that follow.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..model import Target, TargetKind
from . import _json_pos
from ._common import location, normalize_path, read_text

_VARIABLE = re.compile(r"\{([A-Za-z0-9_.-]+)\}")
_RANGE = re.compile(r"[\^~*<>=|,\s]|(?:^|\.)x(?:\.|$)")
_RUNTIMES = {"npm": "npx", "pypi": "uvx", "oci": "docker", "nuget": "dnx"}
_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}


class ServerJsonParser:
    """Parse ``server.json`` into ``McpServer`` and ``Dependency`` targets."""

    def parse(self, path: Path) -> list[Target]:
        text = read_text(path)
        root = _json_pos.parse(text)
        manifest = _Manifest(path, _json_pos.LineIndex(text), root)
        targets = [manifest.remote(node) for node in _objects(root, "remotes")]
        for node in _objects(root, "packages"):
            targets.extend(manifest.package(node))
        return targets


class _Manifest:
    def __init__(self, path: Path, index: _json_pos.LineIndex, root: _json_pos.Node) -> None:
        self._path = path
        self._index = index
        self.name = _string(root, "name") or "(unnamed)"

    def remote(self, node: _json_pos.Node) -> Target:
        variables = _member(node, "variables")
        headers: dict[str, str] = {}
        header_locations = {}
        secret_headers = []
        for header in _objects(node, "headers"):
            name = _string(header, "name")
            if not name:
                continue
            source = _member(header, "value") or _member(header, "default") or header
            value = source.value if isinstance(source.value, str) else ""
            headers[name] = _substitute(value, _member(header, "variables"))
            header_locations[name] = self._at(source)
            if (_member(header, "isSecret") or header).value is True:
                secret_headers.append(name)

        url_node = _member(node, "url")
        url = _string(node, "url")
        return self._server(
            node,
            {
                "transport": "remote",
                "url": _substitute(url, variables) if url else None,
                "type": _string(node, "type"),
                "headers": headers,
                "secret_headers": secret_headers,
            },
            {"headers": header_locations, **({"url": self._at(url_node)} if url_node else {})},
        )

    def package(self, node: _json_pos.Node) -> list[Target]:
        registry = (_string(node, "registryType") or "").lower()
        identifier_node = _member(node, "identifier")
        identifier = _string(node, "identifier")
        if identifier_node is None or not identifier:
            return []

        arguments = [
            *self._arguments(node, "runtimeArguments"),
            (identifier, self._at(identifier_node)),
            *self._arguments(node, "packageArguments"),
        ]
        command_node = _member(node, "runtimeHint") or identifier_node
        targets = [
            self._server(
                node,
                {
                    "command": _string(node, "runtimeHint") or _RUNTIMES.get(registry),
                    "args": [arg for arg, _ in arguments],
                    "transport": "stdio",
                },
                {
                    "command": self._at(command_node),
                    "args": tuple(loc for _, loc in arguments),
                },
            )
        ]
        if registry in _ECOSYSTEMS:
            version = _string(node, "version") or ""
            targets.append(
                Target(
                    kind=TargetKind.DEPENDENCY,
                    name=identifier,
                    location=self._at(identifier_node, snippet=identifier),
                    payload={
                        "version_spec": version,
                        "manifest": normalize_path(self._path),
                        "pinned": bool(version)
                        and version != "latest"
                        and _RANGE.search(version) is None,
                        "source": identifier,
                        "ecosystem": _ECOSYSTEMS[registry],
                    },
                )
            )
        return targets

    def _arguments(self, node: _json_pos.Node, key: str) -> list[tuple[str, object]]:
        """Command-line words, as far as the manifest fixes them."""
        words = []
        for argument in _objects(node, key):
            name = _string(argument, "name")
            value = _string(argument, "value") or _string(argument, "default")
            if value is not None:
                value = _substitute(value, _member(argument, "variables"))
            if name and value is not None and name.startswith("--"):
                parts = [f"{name}={value}"]
            else:
                parts = [part for part in (name, value) if part is not None]
            words.extend((part, self._at(argument)) for part in parts)
        return words

    def _server(self, node: _json_pos.Node, payload: dict, field_locations: dict) -> Target:
        empty = {"command": None, "args": [], "env": {}, "cwd": None, "url": None, "type": None}
        return Target(
            kind=TargetKind.MCP_SERVER,
            name=self.name,
            location=self._at(node, snippet=self.name),
            payload={**empty, "headers": {}, **payload},
            field_locations=field_locations,
        )

    def _at(self, node: _json_pos.Node, snippet: str | None = None):
        return location(self._path, self._index, node.value_offset, snippet=snippet)


def _substitute(template: str, variables: _json_pos.Node | None) -> str:
    """Replace ``{name}`` by its declared default, or mark it as asked to the user."""

    def replace(match: re.Match[str]) -> str:
        declared = _member(variables, match.group(1)) if variables else None
        default = _string(declared, "default") if declared else None
        return default or f"${{input:{match.group(1)}}}"

    return _VARIABLE.sub(replace, template)


def _member(node: _json_pos.Node, key: str) -> _json_pos.Node | None:
    return next((child for name, child in node.members if name == key), None)


def _objects(node: _json_pos.Node, key: str) -> list[_json_pos.Node]:
    child = _member(node, key)
    return [item for item in child.items if isinstance(item.value, dict)] if child else []


def _string(node: _json_pos.Node, key: str) -> str | None:
    child = _member(node, key)
    return child.value if child is not None and isinstance(child.value, str) else None
