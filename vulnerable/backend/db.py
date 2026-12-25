"""
Database helper.

Uses SQLite for zero-setup so the skeleton runs with no DB container.
When the team settles on MySQL/MariaDB, replace get_db() with a pymysql
connection and keep the same row access (rows behave like dicts via Row).
"""
import os
import sqlite3

from flask import g

DB_PATH = os.environ.get("DB_PATH", "hydronet.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row  # rows accessible by column name
    return g.db


def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app):
    app.teardown_appcontext(close_db)


# --- MySQL/MariaDB swap (for reference, enable after the schema call) ---------
# import pymysql
# def get_db():
#     if "db" not in g:
#         g.db = pymysql.connect(
#             host=os.environ.get("DB_HOST", "db"),
#             user=os.environ.get("DB_USER", "hydronet"),
#             password=os.environ.get("DB_PASSWORD", ""),
#             database=os.environ.get("DB_NAME", "hydronet"),
#             cursorclass=pymysql.cursors.DictCursor,
#         )
#     return g.db
# -----------------------------------------------------------------------------
