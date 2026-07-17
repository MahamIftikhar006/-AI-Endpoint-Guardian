import json
from groq import Groq
from config import GROQ_API_KEY
from logger_util import log

client = Groq(api_key=GROQ_API_KEY)


def analyze_security(report):
    prompt = f"""
You are a Senior Windows Endpoint Security Engineer.

Analyze the Windows endpoint inspection report below.

Determine:
1. Whether the endpoint is vulnerable.
2. Risk level (Low, Medium, or High).
3. Reason for the vulnerability.
4. PowerShell command to remediate it.
5. Impact of applying the remediation.
6. Explanation of the remediation.

Return ONLY a valid JSON object.

Do NOT use markdown.
Do NOT use ```json.
Do NOT include any extra text.

Return exactly this structure:

{{
    "vulnerable": true,
    "risk_level": "Low",
    "reason": "...",
    "powershell": "...",
    "impact": "...",
    "explanation": "..."
}}

Inspection Report:

{json.dumps(report, indent=4)}
"""

    try:
        log("Sending inspection report to Groq AI...")

        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0
        )

        result = response.choices[0].message.content.strip()

        if result.startswith("```"):
            result = result.replace("```json", "").replace("```", "").strip()

        log("AI analysis completed.")

        return json.loads(result)

    except Exception as e:
        log(f"AI Error: {e}")
        return {
            "vulnerable": False,
            "risk_level": "Unknown",
            "reason": str(e),
            "powershell": "",
            "impact": "",
            "explanation": ""
        }