import subprocess
from config import SAFE_MODE
from logger_util import log


def execute_command(command):

    if SAFE_MODE:

        log("Execution Simulated")

        print("\nSAFE MODE ENABLED")
        print("Simulating execution...")

        print("\nCommand:")
        print(command)

        print("\nSimulation completed.")

        return "SIMULATED"


    try:

        log("Executing PowerShell remediation")

        result = subprocess.run(
            ["powershell", "-Command", command],
            capture_output=True,
            text=True
        )

        log("Execution Completed Successfully")

        return result.stdout


    except Exception as e:

        log(f"Execution Failed: {e}")

        return f"Execution failed: {e}"



def approve_remediation(recommendation):

    print("\nRecommended Fix:")
    print(recommendation["powershell"])


    print("\nRisk Level:")
    print(recommendation["risk_level"])


    print("\nReason:")
    print(recommendation["reason"])


    print("\nImpact:")
    print(recommendation["impact"])


    choice = input(
        "\nExecute remediation? [Y/N]: "
    )


    if choice.lower() == "y":

        log("User Approved Remediation")

        return execute_command(
            recommendation["powershell"]
        )


    else:

        log("User Rejected Remediation")

        return "User rejected remediation"



def execute_remediation(recommendation):

    return approve_remediation(recommendation)