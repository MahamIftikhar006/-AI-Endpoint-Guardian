import json
from typing import Any

from groq import Groq

from config import (
    GROQ_API_KEY,
    GROQ_MODEL,
    validate_config,
)
from logger_util import log
from remediation import build_remediation_plan


SUPPORTED_ACTIONS = [

    "ENABLE_FIREWALL",

    "ENABLE_DEFENDER_REALTIME",

    "ENABLE_PUA_PROTECTION",

    "ENABLE_NETWORK_PROTECTION",

    "ENABLE_CLOUD_PROTECTION",

    "UPDATE_DEFENDER_SIGNATURES",

    "START_QUICK_SCAN",
]


def create_client() -> Groq:

    validate_config()

    return Groq(
        api_key=GROQ_API_KEY,
    )


def clean_json_response(
    content: str,
) -> str:

    cleaned = content.strip()


    if cleaned.startswith(
        "```json"
    ):

        cleaned = cleaned[
            len("```json"):
        ]


    elif cleaned.startswith(
        "```"
    ):

        cleaned = cleaned[
            len("```"):
        ]


    if cleaned.endswith(
        "```"
    ):

        cleaned = cleaned[:-3]


    return cleaned.strip()


def validate_ai_result(
    result: Any,
) -> dict[str, Any]:

    if not isinstance(
        result,
        dict,
    ):

        raise ValueError(
            "AI response must be a JSON object."
        )


    valid_risk_levels = {

        "Low",

        "Medium",

        "High",

        "Critical",

        "Unknown",
    }


    risk_level = str(
        result.get(
            "risk_level",
            "Unknown",
        )
    ).strip().title()


    if risk_level not in valid_risk_levels:

        risk_level = "Unknown"


    raw_actions = result.get(
        "actions",
        [],
    )


    valid_actions = []


    if isinstance(
        raw_actions,
        list,
    ):

        for item in raw_actions:


            if isinstance(
                item,
                str,
            ):

                action_name = (
                    item.strip().upper()
                )

                reason = ""


            elif isinstance(
                item,
                dict,
            ):

                action_name = str(
                    item.get(
                        "action",
                        "",
                    )
                ).strip().upper()


                reason = str(
                    item.get(
                        "reason",
                        "",
                    )
                ).strip()


            else:

                continue


            already_added = any(

                existing["action"]
                == action_name

                for existing
                in valid_actions
            )


            if (
                action_name
                in SUPPORTED_ACTIONS

                and not already_added
            ):

                valid_actions.append({

                    "action":
                        action_name,

                    "reason":
                        reason,
                })


    return {

        "vulnerable":
            bool(
                result.get(
                    "vulnerable",
                    False,
                )
            ),

        "risk_level":
            risk_level,

        "reason":
            str(
                result.get(
                    "reason",
                    "",
                )
            ).strip(),

        "impact":
            str(
                result.get(
                    "impact",
                    "",
                )
            ).strip(),

        "explanation":
            str(
                result.get(
                    "explanation",
                    "",
                )
            ).strip(),

        "actions":
            valid_actions,
    }


def analyze_security(
    report: dict[str, Any],
) -> dict[str, Any]:

    supported_actions_text = "\n".join(

        f"- {action}"

        for action
        in SUPPORTED_ACTIONS
    )


    prompt = f"""
You are a senior Windows endpoint security engineer.

Analyze the Windows endpoint inspection report.

Select only the remediation action IDs that are necessary.

Never generate PowerShell commands.

Available action IDs:

{supported_actions_text}

Rules:

1. Select only actions required by the inspection report.
2. Do not select protections that are already enabled.
3. Never invent action IDs.
4. Return only valid JSON.
5. Do not include Markdown or code fences.
6. If no fix is needed, return an empty actions array.
7. Missing inspection data means uncertainty. It does not prove that
   protection is disabled.

Return exactly this structure:

{{
  "vulnerable": true,
  "risk_level": "Low, Medium, High, or Critical",
  "reason": "Overall assessment",
  "impact": "Expected impact of the changes",
  "explanation": "Clear recommendation explanation",
  "actions": [
    {{
      "action": "SUPPORTED_ACTION_ID",
      "reason": "Why the action is required"
    }}
  ]
}}

Inspection report:

{json.dumps(report, indent=2, default=str)}
"""


    try:

        log(
            "Sending endpoint report to Groq AI"
        )


        client = create_client()


        response = (
            client.chat.completions.create(

                model=GROQ_MODEL,

                messages=[

                    {
                        "role":
                            "system",

                        "content":
                            (
                                "Return valid JSON only. "
                                "Never generate executable "
                                "commands."
                            ),
                    },

                    {
                        "role":
                            "user",

                        "content":
                            prompt,
                    },
                ],

                temperature=0,

                response_format={
                    "type":
                        "json_object",
                },
            )
        )


        content = (
            response
            .choices[0]
            .message
            .content
        )


        if not content:

            raise ValueError(
                "Groq returned an empty response."
            )


        cleaned_content = (
            clean_json_response(
                content
            )
        )


        raw_result = json.loads(
            cleaned_content
        )


        analysis = validate_ai_result(
            raw_result
        )


        analysis[
            "remediation_plan"
        ] = build_remediation_plan(

            analysis["actions"]
        )


        log(
            "AI analysis and remediation "
            "planning completed"
        )


        return analysis


    except Exception as error:

        log(
            "AI analysis failed: "
            f"{error}"
        )


        return {

            "vulnerable":
                False,

            "risk_level":
                "Unknown",

            "reason":
                str(error),

            "impact":
                "",

            "explanation":
                (
                    "No remediation was generated "
                    "because the AI analysis failed."
                ),

            "actions":
                [],

            "remediation_plan":
                build_remediation_plan([]),
        }