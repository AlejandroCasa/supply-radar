"""Fail-closed SVG validation for markup embedded in PR briefs.

SVG is parsed with :mod:`defusedxml` (DTDs, entity declarations and external
references are refused outright, which blocks XXE and billion-laughs payloads)
and then checked against a strict allowlist:

* only static presentational SVG elements in the SVG namespace are accepted
  (``<script>``, ``<foreignObject>``, ``<use>``, animation and any unknown
  element are rejected);
* event-handler attributes (``on*``) are rejected;
* link attributes (``href`` / ``xlink:href``) may only be local fragments;
* no URL-bearing attribute (links, or any value containing ``url(``) may
  smuggle ``javascript:``, ``vbscript:`` or ``data:text/html`` URLs
  (whitespace/control-character obfuscation is normalised away first).

Any violation raises :class:`UnsafeSvgError`; nothing is silently stripped.
Valid markup is returned unchanged so output stays byte-for-byte deterministic.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

SVG_NAMESPACE: Final = "http://www.w3.org/2000/svg"
XLINK_NAMESPACE: Final = "http://www.w3.org/1999/xlink"
ALLOWED_ELEMENTS: Final = frozenset(
    {
        "svg",
        "title",
        "desc",
        "g",
        "rect",
        "line",
        "polyline",
        "polygon",
        "circle",
        "ellipse",
        "path",
        "text",
        "tspan",
    }
)
_LINK_ATTRIBUTES: Final = frozenset({"href", f"{{{XLINK_NAMESPACE}}}href"})
_FORBIDDEN_URL_SCHEMES: Final = ("javascript:", "vbscript:", "data:text/html")
_OBFUSCATION: Final = re.compile(r"[\s\x00-\x1f]+")
_SVG_PREFIX: Final = f"{{{SVG_NAMESPACE}}}"


class UnsafeSvgError(ValueError):
    """Raised when SVG markup fails fail-closed validation."""


def _check_attribute(name: str, value: str) -> None:
    local = name.rpartition("}")[2].lower()
    if local.startswith("on"):
        raise UnsafeSvgError(f"Event-handler attribute is forbidden: {local!r}.")
    normalised = _OBFUSCATION.sub("", value).lower()
    is_link = name in _LINK_ATTRIBUTES
    carries_url = is_link or "url(" in normalised
    if carries_url and any(s in normalised for s in _FORBIDDEN_URL_SCHEMES):
        raise UnsafeSvgError(f"Forbidden URL scheme in attribute {local!r}.")
    if is_link and not normalised.startswith("#"):
        raise UnsafeSvgError(f"Only local fragment links are allowed: {local!r}.")


def _check_element(tag: str, attributes: Mapping[str, str]) -> None:
    if not tag.startswith(_SVG_PREFIX):
        raise UnsafeSvgError(f"Element outside the SVG namespace: {tag!r}.")
    local = tag.removeprefix(_SVG_PREFIX)
    if local not in ALLOWED_ELEMENTS:
        raise UnsafeSvgError(f"Element is not allowlisted: {local!r}.")
    for name, value in attributes.items():
        _check_attribute(name, value)


def sanitize_svg(markup: str) -> str:
    """Validate ``markup`` fail-closed and return it unchanged when safe.

    Raises:
        UnsafeSvgError: On parse errors, DTD/entity/external references, a
            non-``<svg>`` root, or any disallowed element/attribute/URL.
    """
    try:
        root = fromstring(markup, forbid_dtd=True)
    except (DefusedXmlException, ParseError) as exc:
        raise UnsafeSvgError(f"SVG rejected by defusedxml: {exc}") from exc
    if root.tag != f"{_SVG_PREFIX}svg":
        raise UnsafeSvgError(f"Root element must be <svg>, got {root.tag!r}.")
    for element in root.iter():
        _check_element(element.tag, element.attrib)
    return markup
