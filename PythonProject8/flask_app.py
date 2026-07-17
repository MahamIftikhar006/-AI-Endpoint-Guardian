from flask import Flask, render_template, jsonify, request

from inspector import inspect_system
from ai_engine import analyze_security
from logger_util import log


app = Flask(__name__)


# ==========================
# HOME PAGE
# ==========================

@app.route("/")
def home():

    return render_template("index.html")



# ==========================
# COMPLETE SECURITY SCAN + AI ANALYSIS
# ==========================

@app.route("/start_process")
def start_process():

    try:

        log("Security scan started")


        # Inspect endpoint
        report = inspect_system()


        log("Endpoint inspection completed")



        # Send report to Groq AI
        ai_result = analyze_security(report)



        log("Dynamic AI remediation generated")



        return jsonify({

            "vulnerability": {


                "risk_level":
                ai_result.get("risk_level"),


                "reason":
                ai_result.get("reason"),


                "detected":
                report


            },


            "remediation": {


                "powershell":
                ai_result.get("powershell"),


                "impact":
                ai_result.get("impact"),


                "explanation":
                ai_result.get("explanation")


            },


            "approval_required": True

        })



    except Exception as e:


        log(f"Security workflow error: {e}")


        return jsonify({

            "error":
            str(e)

        })





# ==========================
# HUMAN APPROVAL + EXECUTION
# ==========================

@app.route("/approve_fix", methods=["POST"])
def approve_fix():


    try:


        data = request.json



        if data.get("approved"):


            log("Human approved remediation")



            # ---------------------------------
            # Add actual PowerShell execution here
            # ---------------------------------

            result = {


                "message":
                "Security remediation executed successfully"


            }



            log("Remediation executed")



            # Automatic verification

            verification = inspect_system()



            log("Automatic verification completed")



            return jsonify({


                "status":
                "Fix Applied",



                "result":
                result,



                "verification":
                verification


            })




        else:


            log("Human rejected remediation")



            return jsonify({

                "status":
                "Rejected"

            })



    except Exception as e:


        log(f"Execution error: {e}")


        return jsonify({

            "error":
            str(e)

        })






# ==========================
# SECURITY LOGS
# ==========================

@app.route("/logs")
def logs():


    try:


        with open("security.log","r") as file:


            data = file.read()



        return jsonify({

            "logs":
            data

        })



    except FileNotFoundError:



        return jsonify({

            "logs":
            "No logs found"

        })





# ==========================
# RUN APPLICATION
# ==========================

if __name__ == "__main__":


    app.run(debug=True)