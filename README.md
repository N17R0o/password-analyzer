# Password Strength Analyzer

A Python CLI tool that evaluates password strength, calculates entropy, suggests cryptographically secure alternatives, and prevents password reuse with salted PBKDF2-HMAC-SHA256 hashing in SQLite.

## Features
- **Length & Complexity:** Checks length (12+ recommended) and character classes (uppercase, lowercase, digits, symbols).
- **Uniqueness:** Flags common breached passwords, username inclusion, and previously used passwords.
- **Secure Suggestions:** Generates random passwords and Diceware-style passphrases using Python's `secrets` module.
- **Reuse Prevention:** Stores per-password 128-bit salts and PBKDF2-HMAC-SHA256 hashes (600,000 iterations) in SQLite.

## Usage

Run the CLI:
```bash
python main.py