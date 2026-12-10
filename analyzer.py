import math
import re
import sqlite3

from database import is_password_reused

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "monkey", "letmein", "dragon", "111111", "baseball",
    "iloveyou", "trustno1", "sunshine", "master", "welcome",
    "admin", "password123", "qwerty123", "passw0rd", "p@ssw0rd",
}


def calculate_entropy(password: str) -> float:
    """Estimate password entropy in bits based on character pool size and length."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32

    if pool == 0 or not password:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def evaluate_password(
    password: str,
    username: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict:
    """Evaluate password length, complexity, entropy, and uniqueness."""
    feedback = []
    score = 0

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
        feedback.append("Use at least 12 characters for stronger brute-force resistance.")
    else:
        feedback.append("Too short: must be at least 8 characters (12+ recommended).")

    checks = [
        (r"[a-z]", "Add at least one lowercase letter."),
        (r"[A-Z]", "Add at least one uppercase letter."),
        (r"\d", "Add at least one digit."),
        (r"[^a-zA-Z0-9]", "Add at least one special character (e.g., !@#$%^&*)."),
    ]
    for pattern, message in checks:
        if re.search(pattern, password):
            score += 1
        else:
            feedback.append(message)

    is_common = password.lower() in COMMON_PASSWORDS
    if is_common:
        score = min(score, 1)
        feedback.append("This password appears on common breach lists. Choose something unique.")

    if username and username.lower() in password.lower():
        score = max(0, score - 1)
        feedback.append("Avoid including your username inside your password.")

    reused = False
    if conn and username:
        reused = is_password_reused(conn, username, password)
        if reused:
            feedback.append("Password reuse detected: you have used this password before.")

    if reused or is_common or score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Moderate"
    else:
        rating = "Strong"

    return {
        "rating": rating,
        "score": score,
        "max_score": 6,
        "entropy_bits": calculate_entropy(password),
        "reused": reused,
        "feedback": feedback,
    }