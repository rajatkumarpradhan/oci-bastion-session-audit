"""Audit an OCI Bastion session policy before anyone connects.

Checks the settings that decide how much a bastion opens: the client CIDRs
allowed to start sessions, the session time-to-live cap, the session types in
use, and the ports each session forwards.

Offline checks on a JSON document; it does not call OCI.

Document shape:

  {"client_cidrs": ["10.20.0.0/16"],
   "max_session_ttl_seconds": 3600,
   "allowed_session_types": ["MANAGED_SSH"],
   "sessions": [{"name": "ops-ssh", "session_type": "MANAGED_SSH", "port": 22, "ttl_seconds": 1800}]}

NOTE: the bundled sample is simulated, hand-written data, not an OCI export.
"""

import json
import sys

INTERNET = "0.0.0.0/0"
SESSION_TYPES = ("MANAGED_SSH", "PORT_FORWARDING")
TTL_CEILING = 10800  # 3 hours, the documented maximum session lifetime
SSH_PORTS = (22,)
RDP_PORTS = (3389,)


def _check_cidr(value):
    """Return True when value looks like an IPv4 CIDR block."""
    if not isinstance(value, str) or value.count("/") != 1:
        return False
    address, _, prefix = value.partition("/")
    parts = address.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or not 0 <= int(part) <= 255:
            return False
    return prefix.isdigit() and 0 <= int(prefix) <= 32


def validate_client_cidrs(client_cidrs):
    """Return problems with the client CIDR list."""
    if not isinstance(client_cidrs, list) or not client_cidrs:
        return ["client_cidrs must be a non-empty list; a bastion with no allowed client range accepts nobody"]
    problems = []
    for cidr in client_cidrs:
        if not _check_cidr(cidr):
            problems.append("client CIDR %r is not a valid IPv4 CIDR block" % (cidr,))
        elif cidr == INTERNET:
            problems.append("client CIDR 0.0.0.0/0 lets the whole internet reach the bastion; scope it to your network")
    return problems


def validate_ttl(ttl, ceiling=TTL_CEILING, label="max_session_ttl_seconds"):
    """Return problems with a session time-to-live value."""
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        return ["%s must be an integer number of seconds" % label]
    if ttl <= 0:
        return ["%s must be greater than zero" % label]
    if ttl > ceiling:
        return ["%s %d exceeds the %d second cap" % (label, ttl, ceiling)]
    return []


def validate_sessions(sessions, allowed_session_types, max_ttl):
    """Return problems with the requested sessions."""
    if not isinstance(sessions, list) or not sessions:
        return ["sessions must be a non-empty list"]
    if not isinstance(allowed_session_types, list) or not allowed_session_types:
        return ["allowed_session_types must be a non-empty list"]
    problems = []
    for session in sessions:
        if not isinstance(session, dict):
            problems.append("every session must be a JSON object")
            continue
        name = session.get("name") or "<unnamed>"
        session_type = session.get("session_type")
        if session_type not in SESSION_TYPES:
            problems.append("session %r has unknown session_type %r" % (name, session_type))
        elif session_type not in allowed_session_types:
            problems.append("session %r uses %s, which is not in the allowed session types" % (name, session_type))
        problems.extend(validate_ttl(session.get("ttl_seconds"), max_ttl, "session %r ttl_seconds" % name))
        port = session.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            problems.append("session %r needs a port between 1 and 65535" % name)
        elif session_type == "MANAGED_SSH" and port not in SSH_PORTS:
            problems.append("session %r is MANAGED_SSH on port %d; managed SSH sessions target SSH on 22" % (name, port))
        elif session_type == "PORT_FORWARDING" and port in RDP_PORTS:
            problems.append("session %r forwards RDP on %d; prefer a managed session with an audited key" % (name, port))
    return problems


def audit_document(doc):
    """Audit a parsed bastion policy document and return a list of findings."""
    findings = []
    findings.extend(validate_client_cidrs(doc.get("client_cidrs")))
    max_ttl = doc.get("max_session_ttl_seconds")
    findings.extend(validate_ttl(max_ttl))
    findings.extend(validate_sessions(doc.get("sessions", []), doc.get("allowed_session_types", []), max_ttl if isinstance(max_ttl, int) else TTL_CEILING))
    return findings


def handle(raw):
    """Entry point: raw JSON text -> result dict."""
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid JSON"}
    if not isinstance(doc, dict):
        return {"ok": False, "error": "document must be a JSON object"}
    findings = audit_document(doc)
    return {"ok": True, "verdict": "pass" if not findings else "fail", "findings": findings}


if __name__ == "__main__":
    print(json.dumps(handle(sys.stdin.read()), indent=2, sort_keys=True))
