"""Fixture: SQL injection patterns mixed with a safe parameterized query."""


def run(cursor, user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_id}'")
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
