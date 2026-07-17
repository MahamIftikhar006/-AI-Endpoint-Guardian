from inspector import inspect_system
from ai_engine import analyze_security
from executor import execute_remediation
from verifier import verify_remediation


print("=" * 60)
print("AI Endpoint Guardian")
print("=" * 60)



# Step 1: Inspect Endpoint

print("\nStarting endpoint inspection...\n")

report = inspect_system()


print("\nInspection Report\n")
print(report)



# Step 2: AI Analysis

print("\nAnalyzing endpoint with AI...\n")

analysis = analyze_security(report)



print("\nAI Security Analysis")
print("-" * 40)

print("Risk Level:",
      analysis["risk_level"])

print("Reason:",
      analysis["reason"])

print("PowerShell:",
      analysis["powershell"])

print("Impact:",
      analysis["impact"])

print("Explanation:",
      analysis["explanation"])



# Step 3: Execute Remediation

print("\nStarting Remediation Process...\n")


execution_result = execute_remediation(
    analysis
)


print("\nExecution Result:")
print(execution_result)



# Skip verification if user rejected

if execution_result == "User rejected remediation":

    print("\nVerification skipped.")
    exit()



# Step 4: Verify

print("\nStarting Verification...\n")


verification = verify_remediation(
    report
)



print("\nVerification Result:")


if verification:

    print(
        "✔ Remediation verified successfully"
    )


else:

    print(
        "⚠ No changes detected or simulation completed"
    )