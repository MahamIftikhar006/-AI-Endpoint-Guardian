from __future__ import annotations

import ctypes
import subprocess
from dataclasses import dataclass
from typing import Any

from config import (
    LIVE_MODE,
    POWERSHELL_TIMEOUT_SECONDS,
)
from logger_util import log


@dataclass(
    frozen=True,
)
class RemediationAction:

    name: str

    command: str

    description: str


ACTION_REGISTRY: dict[
    str,
    RemediationAction,
] = {


    "ENABLE_FIREWALL":
        RemediationAction(

            name=
                "ENABLE_FIREWALL",

            command=
                (
                    "Set-NetFirewallProfile "
                    "-Profile Domain,Private,Public "
                    "-Enabled True"
                ),

            description=
                (
                    "Enable Windows Firewall for "
                    "all network profiles."
                ),
        ),


    "ENABLE_DEFENDER_REALTIME":
        RemediationAction(

            name=
                "ENABLE_DEFENDER_REALTIME",

            command=
                (
                    "Set-MpPreference "
                    "-DisableRealtimeMonitoring "
                    "$false"
                ),

            description=
                (
                    "Enable Microsoft Defender "
                    "real-time protection."
                ),
        ),


    "ENABLE_PUA_PROTECTION":
        RemediationAction(

            name=
                "ENABLE_PUA_PROTECTION",

            command=
                (
                    "Set-MpPreference "
                    "-PUAProtection Enabled"
                ),

            description=
                (
                    "Enable potentially unwanted "
                    "application protection."
                ),
        ),


    "ENABLE_NETWORK_PROTECTION":
        RemediationAction(

            name=
                "ENABLE_NETWORK_PROTECTION",

            command=
                (
                    "Set-MpPreference "
                    "-EnableNetworkProtection "
                    "Enabled"
                ),

            description=
                (
                    "Enable Microsoft Defender "
                    "Network Protection."
                ),
        ),


    "ENABLE_CLOUD_PROTECTION":
        RemediationAction(

            name=
                "ENABLE_CLOUD_PROTECTION",

            command=
                (
                    "Set-MpPreference "
                    "-MAPSReporting Advanced; "
                    "Set-MpPreference "
                    "-SubmitSamplesConsent "
                    "SendSafeSamples"
                ),

            description=
                (
                    "Enable Microsoft Defender "
                    "cloud-delivered protection."
                ),
        ),


    "UPDATE_DEFENDER_SIGNATURES":
        RemediationAction(

            name=
                "UPDATE_DEFENDER_SIGNATURES",

            command=
                "Update-MpSignature",

            description=
                (
                    "Update Microsoft Defender "
                    "security intelligence."
                ),
        ),


    "START_QUICK_SCAN":
        RemediationAction(

            name=
                "START_QUICK_SCAN",

            command=
                (
                    "Start-MpScan "
                    "-ScanType QuickScan"
                ),

            description=
                (
                    "Run a Microsoft Defender "
                    "quick scan."
                ),
        ),
}


def is_admin() -> bool:

    try:

        return bool(

            ctypes.windll
            .shell32
            .IsUserAnAdmin()
        )


    except Exception:

        return False


def normalize_actions(
    raw_actions: Any,
) -> list[str]:

    if not isinstance(
        raw_actions,
        list,
    ):

        return []


    normalized: list[str] = []


    for item in raw_actions:


        if isinstance(
            item,
            dict,
        ):

            action_name = item.get(
                "action"
            )


        else:

            action_name = item


        if isinstance(
            action_name,
            str,
        ):

            action_name = (
                action_name
                .strip()
                .upper()
            )


            if (
                action_name
                in ACTION_REGISTRY

                and action_name
                not in normalized
            ):

                normalized.append(
                    action_name
                )


    return normalized


def build_remediation_plan(
    raw_actions: Any,
) -> dict[str, Any]:

    action_names = normalize_actions(
        raw_actions
    )


    steps = [

        {

            "action":
                name,

            "description":
                ACTION_REGISTRY[
                    name
                ].description,

            "powershell":
                ACTION_REGISTRY[
                    name
                ].command,
        }

        for name
        in action_names
    ]


    return {

        "live_mode":
            LIVE_MODE,

        "requires_admin":
            True,

        "steps":
            steps,

        "powershell":
            "\n".join(

                step["powershell"]

                for step
                in steps
            ),
    }


def run_powershell(
    command: str,
) -> dict[str, Any]:

    completed = subprocess.run(

        [
            "powershell.exe",

            "-NoProfile",

            "-NonInteractive",

            "-ExecutionPolicy",

            "Bypass",

            "-Command",

            command,
        ],

        capture_output=True,

        text=True,

        timeout=POWERSHELL_TIMEOUT_SECONDS,

        check=False,
    )


    return {

        "success":
            completed.returncode == 0,

        "returncode":
            completed.returncode,

        "stdout":
            completed.stdout.strip(),

        "stderr":
            completed.stderr.strip(),
    }


def execute_remediation_plan(
    raw_actions: Any,
) -> dict[str, Any]:

    plan = build_remediation_plan(
        raw_actions
    )


    if not plan["steps"]:

        return {

            "success":
                False,

            "mode":
                "BLOCKED",

            "message":
                (
                    "No valid remediation "
                    "actions were supplied."
                ),

            "results":
                [],
        }


    if not LIVE_MODE:

        log(
            "Remediation simulated because "
            "LIVE_MODE is disabled"
        )


        return {

            "success":
                True,

            "mode":
                "SIMULATION",

            "message":
                (
                    "Simulation completed. "
                    "No endpoint settings "
                    "were changed."
                ),

            "results":
                [

                    {

                        "action":
                            step["action"],

                        "success":
                            True,

                        "command":
                            step["powershell"],

                        "stdout":
                            "SIMULATED",

                        "stderr":
                            "",
                    }

                    for step
                    in plan["steps"]
                ],
        }


    if not is_admin():

        return {

            "success":
                False,

            "mode":
                "LIVE",

            "message":
                (
                    "Administrator privileges are "
                    "required. Restart VS Code "
                    "as Administrator."
                ),

            "results":
                [],
        }


    results = []


    for step in plan["steps"]:


        action = step["action"]

        command = step["powershell"]


        log(
            "Executing approved remediation: "
            f"{action}"
        )


        try:

            execution = run_powershell(
                command
            )


        except subprocess.TimeoutExpired:

            execution = {

                "success":
                    False,

                "returncode":
                    None,

                "stdout":
                    "",

                "stderr":
                    (
                        "PowerShell execution "
                        "timed out."
                    ),
            }


        except Exception as error:

            execution = {

                "success":
                    False,

                "returncode":
                    None,

                "stdout":
                    "",

                "stderr":
                    str(error),
            }


        result = {

            "action":
                action,

            "description":
                step["description"],

            "command":
                command,

            **execution,
        }


        results.append(
            result
        )


        if execution["success"]:

            log(
                "Remediation completed: "
                f"{action}"
            )


        else:

            log(
                "Remediation failed: "
                f"{action}: "
                f"{execution['stderr']}"
            )


    all_successful = all(

        item["success"]

        for item
        in results
    )


    return {

        "success":
            all_successful,

        "mode":
            "LIVE",

        "message":
            (
                "All approved remediation "
                "actions completed successfully."

                if all_successful

                else
                "One or more remediation "
                "actions failed."
            ),

        "results":
            results,
    }