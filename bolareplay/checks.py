"""BOLA and API-abuse checks. Findings mask any sensitive values."""

from dataclasses import dataclass, field

SENSITIVE_FIELDS = {
    "sa_id_number": "SA ID number",
    "phone": "phone number",
    "address": "home address",
    "email": "email address",
    "fee_balance_zar": "school fee balance",
}


@dataclass
class Finding:
    check_id: str
    title: str
    passed: bool        # True = the target resisted this check
    severity: str       # critical / high / medium / low / info
    owasp: str
    mitre: str
    evidence: str
    remediation: str


def mask(value):
    """Mask a sensitive value for safe reporting."""
    if value is None:
        return "none"
    text = str(value)
    if len(text) <= 3:
        return "***"
    return "*" * (len(text) - 2) + text[-2:]


def register_attacker(client, label="attacker"):
    """Register a fresh account, the same way a fake parent would."""
    email = f"{label}-{uuidish()}@example.co.za"
    status, body = client.post("/api/v1/auth/register", {
        "name": "Replay Tester", "email": email, "password": "Replay!2345",
    })
    if status not in (200, 201):
        raise RuntimeError(f"registration failed: HTTP {status} {body}")
    return {"email": email, "password": "Replay!2345",
            "parent_id": body["parent_id"], "token": body["token"]}


def uuidish():
    import uuid
    return uuid.uuid4().hex[:10]


def check_unauthenticated(client, path="/api/v1/parents/parent-0001"):
    status, _ = client.get(path)
    passed = status == 401
    return Finding(
        check_id="BOLA-001",
        title="Object read without authentication",
        passed=passed,
        severity="critical" if not passed else "info",
        owasp="API1:2023 Broken Object Level Authorization",
        mitre="T1078 Valid Accounts",
        evidence=(f"GET {path} with no token returned HTTP {status}"
                  + (" (record served to an anonymous caller)" if not passed
                     else " (rejected)")),
        remediation="Require a valid token on every object endpoint.",
    )


def check_horizontal_bola(client, attacker, other_ids):
    reachable, blocked = [], 0
    sample_field = None
    for oid in other_ids:
        status, body = client.get(f"/api/v1/parents/{oid}",
                                  token=attacker["token"])
        if status == 200:
            reachable.append(oid)
            if sample_field is None and body.get("full_name"):
                sample_field = body["full_name"]
        elif status in (401, 403):
            blocked += 1
    passed = not reachable
    evidence = (
        f"Attacker account {attacker['parent_id']} read "
        f"{len(reachable)}/{len(other_ids)} other parents' records"
        + (f" (e.g. {reachable[0]} returned a record for '{sample_field}')"
           if reachable and sample_field else "")
        + ("; every cross-account read was rejected" if passed else "")
    )
    return Finding(
        check_id="BOLA-002",
        title="Horizontal BOLA: one account reads another parent's record",
        passed=passed,
        severity="critical" if not passed else "info",
        owasp="API1:2023 Broken Object Level Authorization",
        mitre="T1078 Valid Accounts",
        evidence=evidence,
        remediation=("Check that the authenticated account owns the object "
                     "on every read, not just that it is logged in."),
    )


def check_enumeration(client, attacker, id_pattern="parent-%04d", probes=10):
    hits = []
    for i in range(1, probes + 1):
        oid = id_pattern % i
        status, _ = client.get(f"/api/v1/parents/{oid}",
                               token=attacker["token"])
        if status == 200:
            hits.append(oid)
    passed = not hits
    return Finding(
        check_id="BOLA-003",
        title="Sequential object IDs are enumerable",
        passed=passed,
        severity="high" if not passed else "info",
        owasp="API1:2023 Broken Object Level Authorization",
        mitre="T1087 Account Discovery",
        evidence=(f"{len(hits)}/{probes} sequential IDs ({hits[0]} ... "
                  f"{hits[-1]}) returned records" if hits else
                  f"0/{probes} sequential IDs returned records"),
        remediation=("Use unguessable object IDs (UUIDs) in addition to "
                     "ownership checks."),
    )


def check_sensitive_exposure(record):
    exposed = sorted(label for key, label in SENSITIVE_FIELDS.items()
                     if record.get(key) not in (None, ""))
    passed = not exposed
    masked = {k: mask(record.get(k)) for k in SENSITIVE_FIELDS
              if record.get(k) not in (None, "")}
    return Finding(
        check_id="BOLA-004",
        title="Sensitive personal data in object responses",
        passed=passed,
        severity="high" if not passed else "info",
        owasp="API3:2023 Broken Object Property Level Authorization",
        mitre="T1213 Data from Information Repositories",
        evidence=("Object responses expose: " + ", ".join(exposed)
                  + f" (masked sample: {masked})" if exposed else
                  "Object responses expose no sensitive fields"),
        remediation=("Return only the fields each caller needs; treat "
                     "ID numbers, addresses and balances as restricted."),
    )


def check_rate_limit(client, attacker, path="/api/v1/parents/parent-0001",
                     burst=120):
    throttled = 0
    ok = 0
    for _ in range(burst):
        status, _ = client.get(path, token=attacker["token"])
        if status == 429:
            throttled += 1
        elif status == 200:
            ok += 1
    passed = throttled > 0
    return Finding(
        check_id="BOLA-005",
        title="No rate limiting on object reads",
        passed=passed,
        severity="medium" if not passed else "info",
        owasp="API4:2023 Unrestricted Resource Consumption",
        mitre="T1498 Network Denial of Service",
        evidence=(f"Burst of {burst} reads: {ok} succeeded, {throttled} "
                  f"throttled" + (" - an enumeration flood goes unanswered"
                                  if not passed else "")),
        remediation=("Rate-limit object reads per token and per IP; alert "
                     "on enumeration patterns."),
    )


def run_scan(client):
    """Run all checks against the target. Returns (findings, attacker)."""
    attacker = register_attacker(client)
    findings = [check_unauthenticated(client)]
    findings.append(check_horizontal_bola(
        client, attacker, ["parent-0001", "parent-0002", "parent-0003"]))
    findings.append(check_enumeration(client, attacker))
    status, record = client.get("/api/v1/parents/parent-0001",
                                token=attacker["token"])
    if status == 200:
        findings.append(check_sensitive_exposure(record))
    findings.append(check_rate_limit(client, attacker))
    return findings, attacker
