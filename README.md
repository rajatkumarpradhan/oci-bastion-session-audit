# oci-bastion-session-audit

Terraform for an OCI Bastion with a scoped session policy, plus a small
stdlib-only auditor that fails a review when the bastion opens more than it
should: an internet-wide client range, an unbounded session lifetime, or a
session type and port that do not belong together.

## What is in here

```
bastion_audit/audit.py                   session policy auditor (stdlib only)
samples/bastion_policy.json              simulated sample document
tests/test_audit.py                      21 unittest cases
terraform/modules/bastion/               bastion + managed SSH session
terraform/environments/dev/              dev wiring, providers, tfvars example
terraform/environments/dev/tests/        terraform test asserting the bastion shape
docs/session-model.md                    the three settings that matter
.github/workflows/ci.yml                 CI: terraform + python 3.10/3.11/3.12
```

## The design

- `oci_bastion_bastion` of type `STANDARD` attached to a private subnet, with
  `client_cidr_block_allow_list` set to an internal range and
  `max_session_ttl_in_seconds` capped at one hour.
- `oci_bastion_session` of type `MANAGED_SSH` targeting port 22 with a
  registered public key, so every connection is tied to a key rather than a
  shared password.
- Variable validation rejects an empty client list and rejects `0.0.0.0/0`
  before apply; `terraform test` asserts the same rules against a mocked
  provider, so a regression fails CI.

## Running it

```bash
python3 -m unittest discover -s tests -v
python3 bastion_audit/audit.py < samples/bastion_policy.json
```

```bash
cd terraform/environments/dev
terraform init -backend=false
terraform validate
terraform test
```

For a real plan, copy `terraform.tfvars.example` to `terraform.tfvars`, fill in
your own OCIDs, and provide credentials through the provider's environment
variables. `terraform.tfvars` is gitignored.

## What the auditor checks

- Client CIDR list: empty, malformed, or `0.0.0.0/0`.
- Session TTL: non-integer, zero or negative, above the 10800 second ceiling,
  or a session TTL above the bastion cap.
- Sessions: unknown or disallowed session type, `MANAGED_SSH` on a port other
  than 22, RDP forwarding, and ports outside 1-65535.

## Deployment status

**Not deployed.** Nothing here has been applied to a real tenancy. The
Terraform is validated and asserted with a mocked provider; the auditor and its
tests run locally and in CI. No bastion, session, or key was created, no
tenancy credentials are included, and nothing here is an export from a live
tenancy. `samples/bastion_policy.json` is a hand-written, simulated document and
is labelled as such.

## Tests

- Python: 21 unittest cases covering CIDR validation, TTL bounds, session type
  and port rules, and malformed input.
- Terraform: 2 `terraform test` runs (an apply with 5 assertions on the bastion
  shape, and a plan that expects the `0.0.0.0/0` validation to fail).

## License

MIT
