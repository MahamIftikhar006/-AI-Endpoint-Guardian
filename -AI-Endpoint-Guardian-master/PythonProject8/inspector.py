import json
import subprocess
from typing import Any

from logger_util import log


POWERSHELL_INSPECTION_TIMEOUT = 30


def run_powershell(
    command: str,
) -> dict[str, Any]:

    try:

        completed = subprocess.run(

            [
                "powershell.exe",

                "-NoProfile",

                "-NonInteractive",

                "-Command",

                command,
            ],

            capture_output=True,

            text=True,

            timeout=POWERSHELL_INSPECTION_TIMEOUT,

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


    except subprocess.TimeoutExpired:

        return {

            "success":
                False,

            "returncode":
                None,

            "stdout":
                "",

            "stderr":
                "PowerShell inspection timed out.",
        }


    except Exception as error:

        return {

            "success":
                False,

            "returncode":
                None,

            "stdout":
                "",

            "stderr":
                str(error),
        }


def parse_json_output(
    execution: dict[str, Any],
    default: Any,
) -> Any:

    if not execution["success"]:

        return {

            "error":
                execution["stderr"],
        }


    output = execution["stdout"]


    if not output:

        return default


    try:

        return json.loads(
            output
        )


    except json.JSONDecodeError:

        return {

            "raw_output":
                output,
        }


def get_firewall_status() -> dict[str, Any]:

    command = """

    Get-NetFirewallProfile |

    Select-Object Name, Enabled |

    ConvertTo-Json -Depth 4

    """


    execution = run_powershell(
        command
    )


    profiles = parse_json_output(

        execution,

        default=[],
    )


    if isinstance(
        profiles,
        dict,
    ):

        if "error" in profiles:

            profile_list = []

        else:

            profile_list = [profiles]


    elif isinstance(
        profiles,
        list,
    ):

        profile_list = profiles


    else:

        profile_list = []


    all_enabled = bool(
        profile_list
    ) and all(

        bool(
            profile.get(
                "Enabled"
            )
        )

        for profile
        in profile_list
    )


    return {

        "all_profiles_enabled":
            all_enabled,

        "profiles":
            profile_list,

        "inspection_error":
            (
                execution["stderr"]

                if not execution["success"]

                else ""
            ),
    }


def get_defender_status() -> dict[str, Any]:

    command = """

    Get-MpComputerStatus |

    Select-Object AntivirusEnabled,
                  AMServiceEnabled,
                  AntispywareEnabled,
                  BehaviorMonitorEnabled,
                  IoavProtectionEnabled,
                  NISEnabled,
                  OnAccessProtectionEnabled,
                  RealTimeProtectionEnabled,
                  IsTamperProtected,
                  AntivirusSignatureLastUpdated,
                  QuickScanAge,
                  FullScanAge |

    ConvertTo-Json -Depth 4

    """


    execution = run_powershell(
        command
    )


    result = parse_json_output(

        execution,

        default={},
    )


    if isinstance(
        result,
        dict,
    ):

        return result


    return {

        "data":
            result,
    }


def get_defender_preferences() -> dict[str, Any]:

    command = """

    Get-MpPreference |

    Select-Object MAPSReporting,
                  SubmitSamplesConsent,
                  PUAProtection,
                  EnableNetworkProtection,
                  DisableRealtimeMonitoring,
                  DisableBehaviorMonitoring,
                  DisableIOAVProtection |

    ConvertTo-Json -Depth 4

    """


    execution = run_powershell(
        command
    )


    result = parse_json_output(

        execution,

        default={},
    )


    if isinstance(
        result,
        dict,
    ):

        return result


    return {

        "data":
            result,
    }


def inspect_system() -> dict[str, Any]:

    log(
        "Starting endpoint inspection"
    )


    report = {

        "firewall":
            get_firewall_status(),

        "defender_status":
            get_defender_status(),

        "defender_preferences":
            get_defender_preferences(),
    }


    log(
        "Endpoint inspection completed"
    )


    return report