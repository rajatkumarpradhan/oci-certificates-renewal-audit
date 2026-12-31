"""Read the certificate inventory and refuse anything it cannot trust."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path


class InventoryError(ValueError):
    """Raised when the certificate inventory cannot be read."""


@dataclass(frozen=True)
class Certificate:
    """One certificate and everything that decides whether it expires quietly."""

    name: str
    issuer: str
    not_before: date
    not_after: date
    key_algorithm: str
    key_bits: int
    auto_renew: bool
    in_use: bool
    chain_complete: bool

    def days_left(self, as_of: date) -> int:
        return (self.not_after - as_of).days

    def lifetime_days(self) -> int:
        return (self.not_after - self.not_before).days

    def expired(self, as_of: date) -> bool:
        return self.not_after <= as_of


@dataclass(frozen=True)
class Estate:
    """Every certificate the run knows about, as of one date."""

    as_of: date
    renewal_lead_days: int
    certificates: tuple[Certificate, ...]

    def certificate(self, name: str) -> Certificate | None:
        for item in self.certificates:
            if item.name == name:
                return item
        return None

    @property
    def expiring(self) -> tuple[Certificate, ...]:
        return tuple(
            item for item in self.certificates
            if 0 <= item.days_left(self.as_of) <= self.renewal_lead_days
        )

    @property
    def expired(self) -> tuple[Certificate, ...]:
        return tuple(item for item in self.certificates if item.expired(self.as_of))


def _require(payload: dict, key: str, where: str):
    if key not in payload:
        raise InventoryError(f"{where} is missing {key}")
    return payload[key]


def _text(value, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"{where} must be a non-empty string")
    return value.strip()


def _whole(value, where: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InventoryError(f"{where} is not a number")
    number = int(value)
    if number != value:
        raise InventoryError(f"{where} must be a whole number")
    if number < minimum:
        raise InventoryError(f"{where} must be at least {minimum}")
    return number


def _flag(value, where: str) -> bool:
    if not isinstance(value, bool):
        raise InventoryError(f"{where} must be true or false")
    return value


def _day(value, where: str) -> date:
    if not isinstance(value, str):
        raise InventoryError(f"{where} must be a date like 2027-01-20")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise InventoryError(f"{where} is not a date like 2027-01-20") from exc


def _certificate(payload: dict, position: int) -> Certificate:
    where = f"certificate {position}"
    if not isinstance(payload, dict):
        raise InventoryError(f"{where} must be a JSON object")
    name = _text(_require(payload, "name", where), f"{where} name")
    not_before = _day(_require(payload, "not_before", f"certificate {name}"), f"{name} not_before")
    not_after = _day(_require(payload, "not_after", f"certificate {name}"), f"{name} not_after")
    if not_after <= not_before:
        raise InventoryError(f"{name} expires before it starts")
    return Certificate(
        name=name,
        issuer=_text(payload.get("issuer", "unknown"), f"{name} issuer"),
        not_before=not_before,
        not_after=not_after,
        key_algorithm=_text(payload.get("key_algorithm", "RSA"), f"{name} key_algorithm").upper(),
        key_bits=_whole(payload.get("key_bits", 2048), f"{name} key_bits", minimum=1),
        auto_renew=_flag(payload.get("auto_renew", False), f"{name} auto_renew"),
        in_use=_flag(payload.get("in_use", True), f"{name} in_use"),
        chain_complete=_flag(payload.get("chain_complete", True), f"{name} chain_complete"),
    )


def load_estate(path: str | Path, today: date | None = None) -> Estate:
    """Read the certificate inventory from a JSON file."""

    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"the inventory is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise InventoryError("the inventory must be a JSON object")

    as_of = _day(payload["as_of"], "as_of") if "as_of" in payload else (today or date.today())
    lead = _whole(payload.get("renewal_lead_days", 30), "renewal_lead_days", minimum=1)
    if lead > 365:
        raise InventoryError("a renewal lead above a year is not a lead time")

    raw = _require(payload, "certificates", "the inventory")
    if not isinstance(raw, list) or not raw:
        raise InventoryError("the inventory needs a non-empty certificates list")

    certificates: list[Certificate] = []
    seen: set[str] = set()
    for position, entry in enumerate(raw, start=1):
        item = _certificate(entry, position)
        if item.name in seen:
            raise InventoryError(f"certificate {item.name} appears twice")
        seen.add(item.name)
        certificates.append(item)

    return Estate(as_of, lead, tuple(certificates))
