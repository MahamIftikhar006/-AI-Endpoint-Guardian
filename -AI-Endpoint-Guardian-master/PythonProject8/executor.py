from typing import Any

from remediation import execute_remediation_plan


def execute_remediation(
    recommendation: dict[str, Any],
) -> dict[str, Any]:
    """
    Compatibility wrapper for older project imports.
    """

    actions = recommendation.get(
        "actions",
        [],
    )

    return execute_remediation_plan(
        actions
    )