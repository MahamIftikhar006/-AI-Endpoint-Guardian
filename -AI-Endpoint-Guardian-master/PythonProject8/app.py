import json
import sys

from ai_engine import analyze_security
from config import LIVE_MODE
from inspector import inspect_system
from remediation import execute_remediation_plan


def print_json(data) -> None:
    print(
        json.dumps(
            data,
            indent=2,
            default=str,
        )
    )


def main() -> int:
    print("=" * 60)
    print("AI Endpoint Guardian")
    print("=" * 60)

    print(
        "\nMode:",
        "LIVE" if LIVE_MODE else "SIMULATION",
    )

    print("\nStarting endpoint inspection...\n")

    before_state = inspect_system()

    print("Inspection report:")
    print_json(before_state)

    print("\nAnalyzing endpoint with Groq AI...\n")

    analysis = analyze_security(
        before_state
    )

    print("AI security analysis:")
    print_json({
        "vulnerable": analysis.get(
            "vulnerable"
        ),
        "risk_level": analysis.get(
            "risk_level"
        ),
        "reason": analysis.get(
            "reason"
        ),
        "impact": analysis.get(
            "impact"
        ),
        "explanation": analysis.get(
            "explanation"
        ),
        "actions": analysis.get(
            "actions"
        ),
        "remediation_plan": analysis.get(
            "remediation_plan"
        ),
    })

    actions = analysis.get(
        "actions",
        [],
    )

    if not actions:
        print(
            "\nNo remediation action is required."
        )

        return 0

    print(
        "\nThe following trusted actions are proposed:"
    )

    for index, action in enumerate(
        actions,
        start=1,
    ):
        print(
            f"{index}. "
            f"{action.get('action')}: "
            f"{action.get('reason', '')}"
        )

    choice = input(
        "\nApprove and execute remediation? [Y/N]: "
    ).strip().lower()

    if choice != "y":
        print(
            "\nRemediation rejected. "
            "No changes were made."
        )

        return 0

    print(
        "\nExecuting approved remediation...\n"
    )

    result = execute_remediation_plan(
        actions
    )

    print("Execution result:")
    print_json(result)

    print(
        "\nRunning automatic verification...\n"
    )

    after_state = inspect_system()

    print("Verification state:")
    print_json(after_state)

    return (
        0
        if result.get("success")
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())