import subprocess
from logger_util import log


def run_powershell(command):
    """
    Executes a PowerShell command and returns the output.
    """

    try:
        result = subprocess.run(
            ["powershell", "-Command", command],
            capture_output=True,
            text=True
        )

        return result.stdout

    except Exception as e:
        return str(e)


def get_firewall_status():
    command = "(Get-NetFirewallProfile | Where-Object {$_.Name -eq 'Domain'}).Enabled"
    output = run_powershell(command).strip()

    return output == "True"


def get_defender_status():
    command = """
    Get-MpComputerStatus |
    Select-Object AntivirusEnabled,
                  RealTimeProtectionEnabled,
                  IsTamperProtected |
    ConvertTo-Json
    """

    output = run_powershell(command)

    return output


def get_preferences():
    command = """
    Get-MpPreference |
    Select-Object MAPSReporting,
                  PUAProtection,
                  EnableNetworkProtection |
    ConvertTo-Json
    """

    output = run_powershell(command)

    return output


def inspect_system():

    log("Starting endpoint inspection...")

    report = {
        "FirewallEnabled": get_firewall_status(),
        "DefenderStatus": get_defender_status(),
        "Preferences": get_preferences()
    }

    log("Inspection completed.")

    return report