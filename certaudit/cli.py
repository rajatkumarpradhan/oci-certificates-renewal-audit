"""Command line entry point: audit certificate expiry and renewal."""

from __future__ import annotations

import argparse
import json
import sys

from .audit import SEVERITIES, Audit, audit
from .inventory import InventoryError, load_estate

EXIT_CLEAN = 0
EXIT_INPUT_ERROR = 1
EXIT_FINDINGS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="certaudit",
        description="Audit certificates against their expiry date, renewal settings and key strength.",
    )
    parser.add_argument("inventory", help="JSON certificate inventory")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 2 when a finding at or above this severity exists")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    return parser


def render(result: Audit) -> str:
    estate = result.estate
    lines = [
        f"as of {estate.as_of.isoformat()}: {len(estate.certificates)} certificate(s), "
        f"{len(estate.expired)} expired, {len(estate.expiring)} expiring within {estate.renewal_lead_days} days",
        "",
    ]
    for item in sorted(estate.certificates, key=lambda entry: entry.not_after):
        days_left = item.days_left(estate.as_of)
        state = "expired" if days_left < 0 else f"{days_left}d left"
        renews = "auto" if item.auto_renew else "manual"
        chain = "chain ok" if item.chain_complete else "chain short"
        used = "in use" if item.in_use else "unused"
        lines.append(
            f"  {item.name:<20} {state:>12}  {item.key_algorithm}-{item.key_bits:<5} {renews:<7} {chain:<11} "
            f"{used}"
        )
    lines.append("")
    if result.unmanaged:
        lines.append("no automatic renewal: " + ", ".join(result.unmanaged))
        lines.append("")
    if not result.findings:
        lines.append("no findings: every certificate is valid, renews itself, and carries a strong key")
        return "\n".join(lines)
    lines.append(f"{len(result.findings)} finding(s):")
    for finding in result.findings:
        lines.append(f"  {finding.severity:6} {finding.code}  {finding.subject}: {finding.message}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        estate = load_estate(args.inventory)
        result = audit(estate)
    except (InventoryError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(render(result))

    if args.fail_on and result.at_or_above(args.fail_on):
        return EXIT_FINDINGS
    return EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
