from __future__ import annotations

import math

ALLOWED_ACTIONS = frozenset({
    "observe",
    "investigate",
    "notify_admin",
    "recommend_temporary_block",
})

ALLOWED_SEVERITIES = frozenset({
    "low",
    "medium",
    "high",
    "critical",
})

REQUIRED_FIELDS = frozenset({
    "schema_version",
    "severity",
    "confidence",
    "action",
    "reason",
    "evidence_ids",
})


def validate_decision(decision, known_evidence_ids):
    if not isinstance(decision, dict):
        raise ValueError("Decision must be an object")

    if set(decision) != REQUIRED_FIELDS:
        raise ValueError("Invalid decision fields")

    if (
        type(decision["schema_version"]) is not int
        or decision["schema_version"] != 1
    ):
        raise ValueError("Unsupported schema")

    if decision["severity"] not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity")

    if decision["action"] not in ALLOWED_ACTIONS:
        raise ValueError("Unauthorized action")

    confidence = decision["confidence"]

    if (
        type(confidence) not in (int, float)
        or not 0 <= confidence <= 1
        or not math.isfinite(confidence)
    ):
        raise ValueError("Invalid confidence")

    reason = decision["reason"]

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Missing reasoning")

    if len(reason) > 2000:
        raise ValueError("Reason too long")

    evidence = decision["evidence_ids"]

    if not isinstance(evidence, list) or len(evidence) > 100:
        raise ValueError("Invalid evidence list")

    if any(not isinstance(item, str) for item in evidence):
        raise ValueError("Invalid evidence identifier")

    if len(set(evidence)) != len(evidence):
        raise ValueError("Duplicate evidence")

    if not set(evidence).issubset(set(known_evidence_ids)):
        raise ValueError("Unknown evidence")

    if decision["action"] != "observe" and not evidence:
        raise ValueError("Action requires supporting evidence")

    return {
        **decision,
        "mode": "advisory",
        "execution_authorized": False,
    }
