from typing import Any

from inspector import inspect_system
from logger_util import log


def compare_states(
    old_state: dict[str, Any],
    new_state: dict[str, Any],
) -> dict[str, Any]:
    """
    Compare endpoint state before and after remediation.
    """

    changes: dict[str, Any] = {}

    keys = set(old_state) | set(new_state)

    for key in keys:
        before = old_state.get(key)
        after = new_state.get(key)

        if before != after:
            changes[key] = {
                "before": before,
                "after": after,
            }

    return changes


def verify_remediation(
    old_state: dict[str, Any],
) -> dict[str, Any]:
    """
    Run a new inspection and report detected changes.
    """

    log("Remediation verification started")

    new_state = inspect_system()

    changes = compare_states(
        old_state,
        new_state,
    )

    result = {
        "verified": bool(changes),
        "changes_detected": bool(changes),
        "changes": changes,
        "new_state": new_state,
    }

    if changes:
        log(
            "Remediation verification completed "
            "with detected changes"
        )

    else:
        log(
            "Remediation verification completed "
            "without detected changes"
        )

    return result