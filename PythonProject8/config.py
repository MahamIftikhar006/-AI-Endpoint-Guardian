import os
from dotenv import load_dotenv


load_dotenv()


# Prevent real system changes during testing
SAFE_MODE = True



# Groq API Key
GROQ_API_KEY = os.getenv(
    "GROQ_API_KEY"
)



# Log location
LOG_FILE = "logs/activity.log"