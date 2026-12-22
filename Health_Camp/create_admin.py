"""Utility script to securely create or reset an Admin/Doctor/Staff account.

Usage:
    python create_admin.py
    python create_admin.py --name "Admin Name" --email admin@example.com --role admin
"""

import argparse
import getpass
import re
import sys

import mysql.connector
from werkzeug.security import generate_password_hash

from config import Config

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_connection():
    return mysql.connector.connect(
        host=Config.MYSQL_HOST,
        port=Config.MYSQL_PORT,
        user=Config.MYSQL_USER,
        password=Config.MYSQL_PASSWORD,
        database=Config.MYSQL_DATABASE,
    )


def validate_password(password: str) -> list[str]:
    issues = []
    if len(password) < 8:
        issues.append("at least 8 characters")
    if not re.search(r"[A-Z]", password):
        issues.append("one uppercase letter")
    if not re.search(r"[a-z]", password):
        issues.append("one lowercase letter")
    if not re.search(r"\d", password):
        issues.append("one digit")
    return issues


def main():
    parser = argparse.ArgumentParser(description="Create or update a HealthCamp user account.")
    parser.add_argument("--name", help="Full name of the user")
    parser.add_argument("--email", help="Login email address")
    parser.add_argument("--role", choices=["admin", "doctor", "staff"], default=None, help="User role")
    parser.add_argument("--password", help="Password (omit to prompt securely)")
    args = parser.parse_args()

    print("=== Smart Community Health Camp - User Account Setup ===")
    full_name = (args.name or input("Full name: ")).strip()
    email = (args.email or input("Email address: ")).strip().lower()
    role = args.role or (input("Role [admin/doctor/staff] (default: admin): ").strip().lower() or "admin")

    if not full_name:
        print("Error: Full name is required.")
        sys.exit(1)
    if not EMAIL_RE.match(email):
        print("Error: Invalid email address.")
        sys.exit(1)
    if role not in ("admin", "doctor", "staff"):
        print("Error: Role must be admin, doctor, or staff.")
        sys.exit(1)

    password = args.password
    if not password:
        password = getpass.getpass("Password (min 8 chars, upper, lower, digit): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            sys.exit(1)

    issues = validate_password(password)
    if issues:
        print("Error: Password must contain " + ", ".join(issues) + ".")
        sys.exit(1)

    password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
        existing = cursor.fetchone()

        if existing:
            cursor.execute(
                """
                UPDATE users
                SET full_name = %s, password_hash = %s, role = %s, is_active = 1
                WHERE id = %s
                """,
                (full_name, password_hash, role, existing["id"]),
            )
            action = "Updated"
            user_id = existing["id"]
        else:
            cursor.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active)
                VALUES (%s, %s, %s, %s, 1)
                """,
                (full_name, email, password_hash, role),
            )
            action = "Created"
            user_id = cursor.lastrowid

        cursor.execute(
            """
            INSERT INTO audit_logs (user_id, user_name, action, entity_type, entity_id, details, ip_address)
            VALUES (%s, %s, %s, 'user', %s, %s, 'CLI')
            """,
            (user_id, full_name, "CLI_ACCOUNT_SETUP", str(user_id), f"{action} {role} account for {email}"),
        )
        conn.commit()
        print(f"Success: {action} {role} account '{email}' (ID: {user_id}).")
    except mysql.connector.Error as err:
        print(f"Database error: {err}")
        print("Verify MySQL is running, database.sql is imported, and .env credentials match.")
        sys.exit(1)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    main()
