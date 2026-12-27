
import os
from pathlib import Path

import mysql.connector
from mysql.connector import Error
from dotenv import load_dotenv

# Load environment variables from backend/.env
ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(ENV_FILE, override=True)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER"),
    "password": os.getenv("DB_PASSWORD"),
    "database": os.getenv("DB_NAME", "phishguard_db")
}

def get_connection():

    if not DB_CONFIG["user"] or not DB_CONFIG["password"]:
        raise RuntimeError(
            "Database credentials are missing from backend/.env"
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