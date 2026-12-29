
import os
from pathlib import Path

import mysql.connector
from mysql.connector import Error
from dotenv import load_dotenv

# Load local environment variables without overriding Render variables
ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(ENV_FILE, override=False)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER"),
    "password": os.getenv("DB_PASSWORD"),
    "database": os.getenv("DB_NAME", "phishguard_db"),
    "ssl_disabled": False
}


def get_connection():

    if not DB_CONFIG["user"] or not DB_CONFIG["password"]:
        raise RuntimeError(
            "Database credentials are missing from environment variables."
        )

    try:
        connection = mysql.connector.connect(**DB_CONFIG)

        if connection.is_connected():
            return connection

        connection.close()
        raise RuntimeError("Unable to establish MySQL connection.")

    except Error as error:
        print("MySQL Connection Error:", error)
        raise