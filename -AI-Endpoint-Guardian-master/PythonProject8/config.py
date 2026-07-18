import os

from dotenv import load_dotenv


load_dotenv()


GROQ_API_KEY = os.getenv(
    "GROQ_API_KEY",
    "",
).strip()


GROQ_MODEL = os.getenv(
    "GROQ_MODEL",
    "llama-3.3-70b-versatile",
).strip()


LIVE_MODE = (
    os.getenv(
        "LIVE_MODE",
        "false",
    ).strip().lower()
    == "true"
)


POWERSHELL_TIMEOUT_SECONDS = int(

    os.getenv(
        "POWERSHELL_TIMEOUT_SECONDS",
        "60",
    )
)


LOG_FILE = os.getenv(
    "LOG_FILE",
    "security.log",
).strip()


def validate_config() -> None:

    if not GROQ_API_KEY:

        raise RuntimeError(

            "GROQ_API_KEY is missing. "
            "Add it to the .env file."
        )


    if POWERSHELL_TIMEOUT_SECONDS <= 0:

        raise RuntimeError(

            "POWERSHELL_TIMEOUT_SECONDS "
            "must be greater than zero."
        )