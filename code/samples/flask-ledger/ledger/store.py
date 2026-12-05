"""The service's own database access. Every query in the service goes through run_query()."""

import sqlite3

connection = sqlite3.connect("ledger.db", check_same_thread=False)


def run_query(sql, params=()):
    return connection.execute(sql, params).fetchall()
