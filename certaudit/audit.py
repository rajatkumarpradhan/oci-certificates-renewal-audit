"""Compare every certificate with its expiry and the renewal that should cover it."""

from __future__ import annotations

from dataclasses import dataclass

from .inventory import Estate

SEVERITIES = ("low", "medium", "high")
_RANK = {name: position for position, name in enumerate(SEVERITIES)}

RULES = {
    "CRT001": ("a certificate has expired", "high"),
    "CRT002": ("a certificate expires inside the renewal lead with no automatic renewal", "high"),
    "CRT003": ("the key is weaker than the floor this audit allows", "medium"),
    "CRT004": ("the chain is incomplete", "medium"),
    "CRT005": ("a certificate is not in use", "low"),
    "CRT006": ("the certificate lifetime is longer than the public maximum", "low"),
    "CRT007": ("a certificate expires inside twice the lead with no automatic renewal", "medium"),
}

MIN_RSA_BITS = 2048
MIN_EC_BITS = 256
MAX_LIFETIME_DAYS = 398
WARNING_MULTIPLE = 2


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    subject: str
    message: str

    def as_row(self) -> dict:
        return {"code": self.code, "severity": self.severity, "subject": self.subject, "message": self.message}


@dataclass(frozen=True)
class Audit:
    estate: Estate
    findings: tuple[Finding, ...]

    @property
    def counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    @property
    def soonest(self) -> str | None:
        live = [item for item in self.estate.certificates if not item.expired(self.estate.as_of)]
        if not live:
            return None
        return min(live, key=lambda item: item.not_after).name

    @property
    def unmanaged(self) -> tuple[str, ...]:
        """Certificates that would expire without anyone being told."""

        return tuple(
            item.name for item in self.estate.certificates
            if not item.auto_renew and not item.expired(self.estate.as_of)
        )

    def at_or_above(self, severity: str) -> list[Finding]:
        floor = _RANK[severity]
        return [item for item in self.findings if _RANK[item.severity] >= floor]

    def as_dict(self) -> dict:
        estate = self.estate
        return {
            "as_of": estate.as_of.isoformat(),
            "renewal_lead_days": estate.renewal_lead_days,
            "expiring": [item.name for item in estate.expiring],
            "expired": [item.name for item in estate.expired],
            "unmanaged": list(self.unmanaged),
            "certificates": [
                {
                    "name": item.name,
                    "issuer": item.issuer,
                    "not_after": item.not_after.isoformat(),
                    "days_left": item.days_left(estate.as_of),
                    "key_algorithm": item.key_algorithm,
                    "key_bits": item.key_bits,
                    "auto_renew": item.auto_renew,
                    "in_use": item.in_use,
                    "chain_complete": item.chain_complete,
                }
                for item in estate.certificates
            ],
            "counts": self.counts,
            "findings": [finding.as_row() for finding in self.findings],
        }


def _weak(item) -> bool:
    floor = MIN_EC_BITS if item.key_algorithm == "EC" else MIN_RSA_BITS
    return item.key_bits < floor


def audit(estate: Estate) -> Audit:
    """Check expiry, renewal and key strength, then sort what needs attention."""

    findings: list[Finding] = []
    lead = estate.renewal_lead_days

    for item in estate.certificates:
        days_left = item.days_left(estate.as_of)
        if item.expired(estate.as_of):
            findings.append(
                Finding(
                    "CRT001",
                    RULES["CRT001"][1],
                    item.name,
                    f"expired {-days_left} days ago, on {item.not_after.isoformat()}",
                )
            )
        elif not item.auto_renew and days_left <= lead:
            findings.append(
                Finding(
                    "CRT002",
                    RULES["CRT002"][1],
                    item.name,
                    f"expires in {days_left} days, inside the {lead} day renewal lead, and nothing renews it "
                    f"automatically",
                )
            )
        elif not item.auto_renew and days_left <= lead * WARNING_MULTIPLE:
            findings.append(
                Finding(
                    "CRT007",
                    RULES["CRT007"][1],
                    item.name,
                    f"expires in {days_left} days with no automatic renewal, which is the last window where a "
                    f"renewal is still routine",
                )
            )
        if _weak(item):
            floor = MIN_EC_BITS if item.key_algorithm == "EC" else MIN_RSA_BITS
            findings.append(
                Finding(
                    "CRT003",
                    RULES["CRT003"][1],
                    item.name,
                    f"uses a {item.key_algorithm}-{item.key_bits} key against a floor of {floor} bits",
                )
            )
        if not item.chain_complete:
            findings.append(
                Finding(
                    "CRT004",
                    RULES["CRT004"][1],
                    item.name,
                    "is served without its full chain, so a client that does not already trust the intermediate "
                    "fails the handshake",
                )
            )
        if not item.in_use:
            findings.append(
                Finding(
                    "CRT005",
                    RULES["CRT005"][1],
                    item.name,
                    "is in the inventory but not in use, so it is renewed and counted for nothing",
                )
            )
        if item.lifetime_days() > MAX_LIFETIME_DAYS:
            findings.append(
                Finding(
                    "CRT006",
                    RULES["CRT006"][1],
                    item.name,
                    f"is valid for {item.lifetime_days()} days against the {MAX_LIFETIME_DAYS} a public "
                    f"certificate may last",
                )
            )

    findings.sort(key=lambda finding: (-_RANK[finding.severity], finding.code, finding.subject))
    return Audit(estate, tuple(findings))
