# Session model

The bastion is the only way into the private subnet. Three settings decide how
much it opens, and the auditor treats each one as a gate:

1. **Client CIDRs.** `client_cidr_block_allow_list` names the networks that may
   start a session. `0.0.0.0/0` turns the bastion into a public SSH endpoint
   with extra steps, so the auditor fails on it and the Terraform variable
   rejects it before apply.
2. **Session TTL.** `max_session_ttl_in_seconds` caps how long any session can
   live, and each session asks for its own `session_ttl_in_seconds` below that
   cap. OCI allows up to 3 hours (10800 seconds); the auditor enforces the same
   ceiling.
3. **Session type and port.** A `MANAGED_SSH` session targets SSH on port 22 and
   carries an audited key. `PORT_FORWARDING` forwards a single port and is the
   right tool for a database, but forwarding RDP to a Windows host over the
   bastion is a pattern worth questioning, so the auditor flags it.

## Why audit a document instead of reading the plan

The plan shows what will be created, but not whether the shape is acceptable.
The auditor is a small, testable function over the same values the Terraform
uses, so a policy change can be reviewed in a pull request and the reasoning is
visible: every finding names the field and why it matters.
