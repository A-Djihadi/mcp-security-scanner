"""How a URL taken from a scanned file is displayed: never with its secrets.

A password or a key is often written in the URL itself. Reports are published,
errors end up in CI logs, and ``triage`` hands excerpts to a model.
``display_url`` is the only place that decides what may be shown.
"""

from __future__ import annotations

import re

_START = re.compile(r"[\s@]*(?:[\w+.-]{0,30}:)?[\\/]*")
_PLACEHOLDER = re.compile(r"\{[^{}]*\}|\[[^\[\]]*\]")  # ${input:host}, [::1]
_BAD_PORT = re.compile(r":(?!\d*$)")
_PARAMETER = re.compile(r"([^&;=]+)(=?)([^&;]*)")

# In a text, a URL ends at the closing quote when a quote precedes it, else at the
# first space or double quote. A quote or a slash may be escaped (raw JSON). The
# last form has no scheme (``curl bob:password@example.com``); ``npm:react@18`` is
# not one.
_IN_TEXT = re.compile(
    r'(?<=")[\w+.-]{0,30}(?::\\?/|(?:\\?/){2})(?:\\.|[^"\\\n])*(?=")'
    r'|(?:\\?/){2}(?:="[^"\n]*"|\\[^\s]|[^\s"\\])*'
    r'|(?<![^\s"\'=(])(?P<bare>[^\s"\'=(/:@]{1,64}:[^\s"/]{1,256}@'
    r'(?:localhost\b|\d+\.\d+\.\d+\.\d+|[A-Za-z][\w-]*\.[A-Za-z])[^\s"]*)'
)
_CLOSING = ")]},.;'>`"


def display_url(url: str) -> str:
    """``url`` without what precedes ``@``, parameter values, nor fragment.

    Written for hostile and broken URLs, so it never parses nor raises. Parameter
    names stay. A secret placed in the path cannot be told from a normal path.
    """
    match = _START.match(url)
    start = match.end() if match else 0
    prefix, rest = url[:start], url[start:]

    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "@" in authority:
        rest = rest[authority.rindex("@") + 1 :]
    elif "@" in rest and _BAD_PORT.search(_PLACEHOLDER.sub("", authority)):
        # ``bob:pa/ss@host``: not a port, so a password with a character left unescaped.
        rest = rest[rest.rindex("@") + 1 :]

    rest = rest.split("#", 1)[0]
    path, mark, query = rest.partition("?")
    return prefix + path + mark + _PARAMETER.sub(_hide_value, query)


def _hide_value(match: re.Match[str]) -> str:
    name, equals, _ = match.groups()
    return f"{name}=***" if equals else "***"  # ``?abc``: nothing says it is a name


def redact_urls(text: str) -> str:
    """``text`` with every URL it contains shown by :func:`display_url`."""

    def show(match: re.Match[str]) -> str:
        found = match.group()
        quoted = text[match.end() : match.end() + 1] == '"'
        url = found if quoted else found.rstrip(_CLOSING)
        shown = display_url("//" + url)[2:] if match["bare"] else display_url(url)
        return shown + found[len(url) :]

    return _IN_TEXT.sub(show, text)
