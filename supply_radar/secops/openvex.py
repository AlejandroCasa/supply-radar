"""Fail-closed OpenVEX v0.2.0 statement parser for TTL-bound CVE suppressions.

Only ``not_affected`` and ``fixed`` statements suppress risk; ``affected`` and
``under_investigation`` are informational and ignored. Each suppressing
statement must name a vulnerability, at least one product package URL, a
justification, and an ``expires`` TTL (a SupplyRadar extension: statement-level
``expires`` or a document-level default). ``not_affected`` statements must use
an OpenVEX justification label. Anything else raises :class:`SuppressionError`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from supply_radar.secops.suppression_rules import (
    ProductMatcher,
    SuppressionError,
    SuppressionRule,
    optional_text,
    parse_expires,
    product_from_purl,
    require_text,
)

OPENVEX_CONTEXT_PREFIX = "https://openvex.dev/ns"
SUPPRESSING_STATUSES = frozenset({"not_affected", "fixed"})
INFORMATIONAL_STATUSES = frozenset({"affected", "under_investigation"})
VEX_JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)

Json = Mapping[str, Any]


def is_openvex(document: object) -> bool:
    """Return whether ``document`` declares an OpenVEX ``@context``."""
    if not isinstance(document, Mapping):
        return False
    context = document.get("@context")
    return isinstance(context, str) and context.startswith(OPENVEX_CONTEXT_PREFIX)


def _vulnerability_ids(value: object, where: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (require_text(value, "vulnerability", where),)
    if not isinstance(value, Mapping):
        raise SuppressionError(f"{where}: missing mandatory 'vulnerability'")
    name = require_text(value.get("name"), "vulnerability.name", where)
    aliases = value.get("aliases") or []
    if not isinstance(aliases, list):
        raise SuppressionError(f"{where}: 'vulnerability.aliases' must be a list")
    extra = (require_text(a, "vulnerability.aliases", where) for a in aliases)
    return (name, *extra)


def _product_purl(product: object, where: str) -> str:
    if isinstance(product, str):
        return product
    if not isinstance(product, Mapping):
        raise SuppressionError(f"{where}: each product must be a purl or object")
    identifiers = product.get("identifiers")
    if isinstance(identifiers, Mapping) and isinstance(identifiers.get("purl"), str):
        return str(identifiers["purl"])
    return require_text(product.get("@id"), "products[].@id", where)


def _products(value: object, where: str) -> tuple[ProductMatcher, ...]:
    if not isinstance(value, list) or not value:
        raise SuppressionError(f"{where}: missing mandatory 'products' (purls)")
    return tuple(product_from_purl(_product_purl(p, where), where) for p in value)


def _justification(statement: Json, status: str, where: str) -> str:
    label = optional_text(statement.get("justification"), "justification", where)
    if status == "not_affected" and label not in VEX_JUSTIFICATIONS:
        raise SuppressionError(
            f"{where}: 'not_affected' requires an OpenVEX justification label "
            f"({', '.join(sorted(VEX_JUSTIFICATIONS))})"
        )
    notes = [
        optional_text(statement.get(key), key, where)
        for key in ("impact_statement", "status_notes")
    ]
    parts = [part for part in (label, *notes) if part]
    if not parts:
        raise SuppressionError(f"{where}: missing mandatory 'justification'")
    return ": ".join(parts)


def _status(statement: Json, where: str) -> str:
    status = require_text(statement.get("status"), "status", where)
    if status not in SUPPRESSING_STATUSES | INFORMATIONAL_STATUSES:
        raise SuppressionError(f"{where}: unknown OpenVEX status {status!r}")
    return status


def parse_statement(
    statement: object, rule_id: str, origin: str, default_expires: object
) -> SuppressionRule | None:
    """Normalize one statement; informational statuses yield ``None``."""
    where = f"{origin}: statement {rule_id}"
    if not isinstance(statement, Mapping):
        raise SuppressionError(f"{where}: must be a JSON object")
    status = _status(statement, where)
    if status in INFORMATIONAL_STATUSES:
        return None
    statement_id = optional_text(statement.get("@id"), "@id", where) or rule_id
    expires = statement.get("expires", default_expires)
    return SuppressionRule(
        rule_id=statement_id,
        source="openvex",
        origin=origin,
        justification=_justification(statement, status, where),
        expires=parse_expires(expires, where),
        vulnerabilities=_vulnerability_ids(statement.get("vulnerability"), where),
        products=_products(statement.get("products"), where),
        status=status,
    )


def parse_openvex(document: object, origin: str) -> tuple[SuppressionRule, ...]:
    """Parse an OpenVEX v0.2.0 document into suppressing rules (fail-closed)."""
    if not is_openvex(document):
        raise SuppressionError(
            f"{origin}: not an OpenVEX document ('@context' must start with "
            f"{OPENVEX_CONTEXT_PREFIX})"
        )
    assert isinstance(document, Mapping)  # narrowed by is_openvex
    statements = document.get("statements")
    if not isinstance(statements, list) or not statements:
        raise SuppressionError(f"{origin}: OpenVEX 'statements' must be non-empty")
    document_id = optional_text(document.get("@id"), "@id", origin) or origin
    default_expires = document.get("expires")
    rules = (
        parse_statement(item, f"{document_id}#{index}", origin, default_expires)
        for index, item in enumerate(statements)
    )
    return tuple(rule for rule in rules if rule is not None)
