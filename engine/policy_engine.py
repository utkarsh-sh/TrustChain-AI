def evaluate_policies(payload):
    violations = []
    passed = []
    unresolved = []

    def check(code, title, result):
        record = {
            "policy_id": code,
            "description": title
        }

        if result is None:
            record["status"] = "UNRESOLVED"
            unresolved.append(record)
        elif result:
            record["status"] = "PASS"
            passed.append(record)
        else:
            record["status"] = "VIOLATION"
            violations.append(record)

    identity = payload.get("identity_verified")
    mfa = payload.get("mfa_enabled")
    device = payload.get("device_trusted")
    sensitivity = payload.get("resource_sensitivity")
    failed = payload.get("failed_logins")
    network = payload.get("network_risk")

    check(
        "POL-001",
        "Identity verification is mandatory.",
        None if identity is None else identity == 1
    )

    check(
        "POL-002",
        "Confidential resources require MFA.",
        None if sensitivity is None else (
            True if sensitivity < 3 else (
                None if mfa is None else mfa == 1
            )
        )
    )

    check(
        "POL-003",
        "Confidential resources require a trusted device.",
        None if sensitivity is None else (
            True if sensitivity < 3 else (
                None if device is None else device == 1
            )
        )
    )

    check(
        "POL-004",
        "Accounts with 10 or more failed logins are blocked.",
        None if failed is None else failed < 10
    )

    check(
        "POL-005",
        "Critical network risk prevents automatic access.",
        None if network is None else network < 0.90
    )

    return {
        "violations": violations,
        "passed": passed,
        "unresolved": unresolved,
        "violation_count": len(violations),
        "policy_compliant": (
            not violations and not unresolved
        )
    }
