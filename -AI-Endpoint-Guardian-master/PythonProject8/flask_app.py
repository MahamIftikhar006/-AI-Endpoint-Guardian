from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
)

from ai_engine import analyze_security
from config import LIVE_MODE, LOG_FILE
from inspector import inspect_system
from logger_util import log
from remediation import execute_remediation_plan


app = Flask(__name__)


pending_remediations: dict[
    str,
    dict[str, Any],
] = {}


pending_lock = Lock()


# ==========================
# HOME PAGE
# ==========================

@app.route("/")
def home():

    return render_template(
        "index.html",
        live_mode=LIVE_MODE,
    )


# ==========================
# SECURITY SCAN
# ==========================

@app.route(
    "/start_process",
    methods=["GET"],
)
def start_process():

    try:

        log(
            "Security workflow started"
        )


        report = inspect_system()


        ai_result = analyze_security(
            report
        )


        remediation_plan = ai_result.get(
            "remediation_plan",
            {},
        )


        remediation_id = str(
            uuid4()
        )


        pending_record = {

            "actions": ai_result.get(
                "actions",
                [],
            ),

            "before_state": report,

            "risk_level": ai_result.get(
                "risk_level",
                "Unknown",
            ),
        }


        with pending_lock:

            pending_remediations[
                remediation_id
            ] = pending_record


        log(
            "Remediation proposal created: "
            f"{remediation_id}"
        )


        return jsonify({

            "success": True,

            "mode": (
                "LIVE"
                if LIVE_MODE
                else "SIMULATION"
            ),

            "remediation_id":
                remediation_id,

            "vulnerability": {

                "vulnerable":
                    ai_result.get(
                        "vulnerable",
                        False,
                    ),

                "risk_level":
                    ai_result.get(
                        "risk_level",
                        "Unknown",
                    ),

                "reason":
                    ai_result.get(
                        "reason",
                        "",
                    ),

                "detected":
                    report,
            },

            "remediation": {

                **remediation_plan,

                "impact":
                    ai_result.get(
                        "impact",
                        "",
                    ),

                "explanation":
                    ai_result.get(
                        "explanation",
                        "",
                    ),

                "selected_actions":
                    ai_result.get(
                        "actions",
                        [],
                    ),
            },

            "approval_required":
                bool(
                    remediation_plan.get(
                        "steps",
                        [],
                    )
                ),

        }), 200


    except Exception as error:

        log(
            f"Security workflow error: {error}"
        )

        return jsonify({

            "success": False,

            "error":
                str(error),

        }), 500


# ==========================
# APPROVE REMEDIATION
# ==========================

@app.route(
    "/approve_fix",
    methods=["POST"],
)
def approve_fix():

    try:

        data = request.get_json(
            silent=True,
        ) or {}


        remediation_id = str(
            data.get(
                "remediation_id",
                "",
            )
        ).strip()


        approved = bool(
            data.get(
                "approved",
                False,
            )
        )


        if not remediation_id:

            return jsonify({

                "success": False,

                "status":
                    "Invalid Request",

                "error":
                    "A remediation ID is required.",

            }), 400


        with pending_lock:

            proposal = (
                pending_remediations.get(
                    remediation_id
                )
            )


        if proposal is None:

            return jsonify({

                "success": False,

                "status":
                    "Not Found",

                "error":
                    (
                        "The remediation proposal was "
                        "not found or was already used."
                    ),

            }), 404


        if not approved:

            with pending_lock:

                pending_remediations.pop(
                    remediation_id,
                    None,
                )


            log(
                "Human rejected remediation: "
                f"{remediation_id}"
            )


            return jsonify({

                "success": True,

                "status":
                    "Rejected",

                "message":
                    (
                        "The remediation was rejected. "
                        "No system changes were made."
                    ),

            }), 200


        actions = proposal.get(
            "actions",
            [],
        )


        if not actions:

            with pending_lock:

                pending_remediations.pop(
                    remediation_id,
                    None,
                )


            return jsonify({

                "success": False,

                "status":
                    "No Actions",

                "error":
                    (
                        "No approved remediation "
                        "actions were available."
                    ),

            }), 400


        log(
            "Human approved remediation: "
            f"{remediation_id}"
        )


        execution_result = (
            execute_remediation_plan(
                actions
            )
        )


        verification_state = (
            inspect_system()
        )


        before_state = proposal.get(
            "before_state",
            {},
        )


        changes = compare_states(
            before_state,
            verification_state,
        )


        with pending_lock:

            pending_remediations.pop(
                remediation_id,
                None,
            )


        log(
            "Automatic verification completed: "
            f"{remediation_id}"
        )


        successful = bool(
            execution_result.get(
                "success",
                False,
            )
        )


        status_code = (
            200
            if successful
            else 500
        )


        return jsonify({

            "success":
                successful,

            "status":
                (
                    "Fix Applied"
                    if successful
                    else "Execution Failed"
                ),

            "result":
                execution_result,

            "verification": {

                "before":
                    before_state,

                "after":
                    verification_state,

                "changes_detected":
                    bool(changes),

                "changes":
                    changes,
            },

        }), status_code


    except Exception as error:

        log(
            "Remediation execution error: "
            f"{error}"
        )

        return jsonify({

            "success": False,

            "status":
                "Error",

            "error":
                str(error),

        }), 500


# ==========================
# REJECT REMEDIATION
# ==========================

@app.route(
    "/reject_fix",
    methods=["POST"],
)
def reject_fix():

    try:

        data = request.get_json(
            silent=True,
        ) or {}


        remediation_id = str(
            data.get(
                "remediation_id",
                "",
            )
        ).strip()


        if not remediation_id:

            return jsonify({

                "success": False,

                "error":
                    "A remediation ID is required.",

            }), 400


        with pending_lock:

            proposal = (
                pending_remediations.pop(
                    remediation_id,
                    None,
                )
            )


        if proposal is None:

            return jsonify({

                "success": False,

                "error":
                    (
                        "The remediation proposal "
                        "was not found."
                    ),

            }), 404


        log(
            "Human rejected remediation: "
            f"{remediation_id}"
        )


        return jsonify({

            "success": True,

            "status":
                "Rejected",

            "message":
                (
                    "No endpoint settings "
                    "were changed."
                ),

        }), 200


    except Exception as error:

        log(
            "Remediation rejection error: "
            f"{error}"
        )

        return jsonify({

            "success": False,

            "error":
                str(error),

        }), 500


# ==========================
# SECURITY LOGS
# ==========================

@app.route(
    "/logs",
    methods=["GET"],
)
def logs():

    try:

        log_path = Path(
            LOG_FILE
        )


        if not log_path.exists():

            return jsonify({

                "logs":
                    "No logs found.",

            }), 200


        data = log_path.read_text(
            encoding="utf-8",
        )


        return jsonify({

            "logs":
                data,

        }), 200


    except OSError as error:

        return jsonify({

            "logs":
                "",

            "error":
                str(error),

        }), 500


# ==========================
# HEALTH CHECK
# ==========================

@app.route(
    "/health",
    methods=["GET"],
)
def health():

    return jsonify({

        "status":
            "healthy",

        "mode":
            (
                "LIVE"
                if LIVE_MODE
                else "SIMULATION"
            ),

    }), 200


def compare_states(
    before: dict[str, Any],
    after: dict[str, Any],
) -> dict[str, Any]:

    changes: dict[str, Any] = {}


    keys = set(
        before
    ) | set(
        after
    )


    for key in keys:

        before_value = before.get(
            key
        )

        after_value = after.get(
            key
        )


        if before_value != after_value:

            changes[key] = {

                "before":
                    before_value,

                "after":
                    after_value,
            }


    return changes


if __name__ == "__main__":

    log(
        "Starting AI Endpoint Guardian in "
        f"{'LIVE' if LIVE_MODE else 'SIMULATION'} "
        "mode"
    )


    app.run(

        host="127.0.0.1",

        port=5000,

        debug=True,
    )