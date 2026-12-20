from flask import request
from sqlalchemy.sql import text


def find_record_vulnerable(db, user_input):
    # Vulnerable: f-string interpolation into sqlalchemy text()
    query_str = f"SELECT * FROM accounts WHERE name = '{user_input}'"
    # ruleid: custom-sqlalchemy-tainted-text-sqli
    return db.session.execute(text(query_str)).fetchone()


def find_record_from_request_vulnerable(db):
    # Vulnerable: Flask request parameter concatenated into raw SQL
    val = request.args.get("q")
    # ruleid: custom-sqlalchemy-tainted-text-sqli
    return db.session.execute(text("SELECT * FROM items WHERE code = '" + val + "'")).fetchall()


def find_record_safe_parameterized(db, user_input):
    # Fixed version: static SQL template with bind parameters
    stmt = text("SELECT * FROM accounts WHERE name = :name")
    # ok: custom-sqlalchemy-tainted-text-sqli
    return db.session.execute(stmt, {"name": user_input}).fetchone()


def find_record_safe_int_sanitizer(db, user_id):
    # Safe: integer cast breaks SQL string injection taint
    safe_id = int(user_id)
    # ok: custom-sqlalchemy-tainted-text-sqli
    return db.session.execute(text(f"SELECT * FROM accounts WHERE id = {safe_id}")).fetchone()
