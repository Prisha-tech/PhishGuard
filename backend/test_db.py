
from database import get_connection

try:
    connection = get_connection()

    print("MySQL Database Connected Successfully!")

    cursor = connection.cursor()
    cursor.execute("SELECT DATABASE()")

    print("Connected Database:", cursor.fetchone()[0])

    cursor.execute("SHOW TABLES")

    print("Available Tables:")
    for table in cursor.fetchall():
        print(table[0])

    cursor.close()
    connection.close()

except Exception as error:
    print("Connection Failed:", error)