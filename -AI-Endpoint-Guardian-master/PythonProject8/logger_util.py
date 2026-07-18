from datetime import datetime
from pathlib import Path

from config import LOG_FILE


def log(
    message: str,
) -> None:

    log_path = Path(
        LOG_FILE
    )


    if log_path.parent != Path("."):

        log_path.parent.mkdir(

            parents=True,

            exist_ok=True,
        )


    timestamp = datetime.now().strftime(

        "%Y-%m-%d %H:%M:%S"
    )


    try:

        with log_path.open(

            "a",

            encoding="utf-8",

        ) as file:

            file.write(

                f"[{timestamp}] "
                f"{message}\n"
            )


    except OSError as error:

        print(

            "Could not write to log file: "
            f"{error}"
        )