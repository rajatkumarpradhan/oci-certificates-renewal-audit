# oci-certificates-renewal-audit

Checks every certificate against its expiry date, its renewal settings and its key, and names the ones that will expire without anyone being told.

A certificate that expires in nineteen days is a scheduling problem. A certificate that expires in nineteen days with no automatic renewal is an outage with a date on it. This tool reads a certificate inventory, works out the days left on each one, and reports what is already expired, what is inside the renewal lead, and what is carrying a key or a chain that will fail a modern client.

## What it reports

```
$ python -m certaudit.cli samples/certificates.json --fail-on high
as of 2027-01-01: 5 certificate(s), 1 expired, 1 expiring within 30 days

  legacy-soap               expired  RSA-2048  manual  chain ok    in use
  api-tls                  19d left  RSA-2048  manual  chain ok    in use
  reporting-ui            151d left  EC-256   auto    chain short in use
  staging-tls             365d left  RSA-2048  auto    chain ok    unused
  internal-mtls           517d left  RSA-1024  auto    chain ok    in use

no automatic renewal: api-tls

7 finding(s):
  high   CRT001  legacy-soap: expired 31 days ago, on 2026-12-01
  high   CRT002  api-tls: expires in 19 days, inside the 30 day renewal lead, and nothing renews it automatically
  medium CRT003  internal-mtls: uses a RSA-1024 key against a floor of 2048 bits
  medium CRT004  reporting-ui: is served without its full chain, so a client that does not already trust the intermediate fails the handshake
  low    CRT005  staging-tls: is in the inventory but not in use, so it is renewed and counted for nothing
  low    CRT006  internal-mtls: is valid for 731 days against the 398 a public certificate may last
  low    CRT006  staging-tls: is valid for 730 days against the 398 a public certificate may last
```

Exit codes: `0` nothing at or above `--fail-on`, `2` something is, `1` the inventory could not be read.

## The arithmetic

```
days_left     = not_after - as_of
lifetime_days = not_after - not_before
```

A certificate expiring inside the renewal lead with automatic renewal on is not a finding: the renewal is the plan working. The same certificate with automatic renewal off is CRT002, and one inside twice the lead is CRT007, which is the last window where a renewal is still routine rather than an incident.

## Rules

| Code | Severity | What it catches |
| --- | --- | --- |
| CRT001 | high | A certificate that has expired |
| CRT002 | high | Expires inside the renewal lead with no automatic renewal |
| CRT003 | medium | An RSA key under 2048 bits or an EC key under 256 bits |
| CRT004 | medium | An incomplete chain |
| CRT005 | low | A certificate in the inventory that is not in use |
| CRT006 | low | A lifetime longer than the 398 days a public certificate may last |
| CRT007 | medium | Expires inside twice the lead with no automatic renewal |

## The input

```json
{
  "as_of": "2027-01-01",
  "renewal_lead_days": 30,
  "certificates": [
    {
      "name": "api-tls",
      "issuer": "Example Public CA",
      "not_before": "2026-04-01",
      "not_after": "2027-01-20",
      "key_algorithm": "RSA",
      "key_bits": 2048,
      "auto_renew": false,
      "in_use": true,
      "chain_complete": true
    }
  ]
}
```

`as_of` pins the run to a date so the answer is reproducible. `--json` prints the whole result. A certificate that expires before it starts, a duplicate name, a zero or fractional key size, a lead above a year, a flag that is not true or false and a date that is not ISO all stop the run.

## Terraform

`terraform/` creates the certificate the audit reads: an imported certificate with its full chain and a renewal rule that starts before the interval ends.

```
cd terraform
terraform init -backend=false
terraform validate
terraform test
```

`terraform test` runs nine cases against a mocked provider: two plans (a ninety-day cycle with a thirty-day advance, and a sixty-day cycle with a seven-day advance) and seven refusals (a name with capitals, a body that is not PEM, a key that is not PEM, an empty chain, a renewal interval written in words, an advance period longer than the renewal, and a compartment that is not an OCID).

## Deployment status

**Not deployed.** Nothing in `terraform/` has been applied to a tenancy. CI plans against a mocked provider only, so there are no credentials and no OCI account involved. The certificate and key in the variables are placeholders that were never issued by anyone, and the inventory in `samples/` is fictional.

## Limits

- The inventory is the source of truth. A certificate reissued in the console still shows with its old expiry here until the inventory is refreshed.
- Expiry is a date comparison. Revocation, OCSP reachability and whether the issuer is trusted at all are outside what this tool reads.
- The key floors are the ones this audit chose: 2048 bits for RSA and 256 for EC. An estate with a different policy needs those numbers changed, not a different answer.
- Chain completeness is a flag. Whether the chain is the right chain for the leaf is not checked.
- The 398 day lifetime is the public certificate rule. An internal CA with a ten-year root will show up under CRT006, which may be exactly what you want it to do.
