import sqlite3

conn = sqlite3.connect("app.db")


def find_user(name):
    return conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
