import unittest

from analyzer import evaluate_password
from database import init_db, save_password
from generator import generate_passphrase, generate_strong_password


class TestPasswordAnalyzer(unittest.TestCase):
    def setUp(self):
        # Use an in-memory SQLite DB so tests leave no files behind
        self.conn = init_db(":memory:")

    def tearDown(self):
        self.conn.close()

    def test_weak_short_password(self):
        result = evaluate_password("Ab1!")
        self.assertEqual(result["rating"], "Weak")

    def test_common_password(self):
        result = evaluate_password("password123")
        self.assertEqual(result["rating"], "Weak")

    def test_username_in_password(self):
        result = evaluate_password("alice_2026!Xy", username="alice")
        self.assertTrue(any("username" in msg.lower() for msg in result["feedback"]))

    def test_strong_password(self):
        result = evaluate_password("Timber-Quartz-Velvet#42")
        self.assertEqual(result["rating"], "Strong")

    def test_password_reuse_detection(self):
        pw = "Timber-Quartz-Velvet#42"
        save_password(self.conn, "alice", pw)
        result = evaluate_password(pw, username="alice", conn=self.conn)
        self.assertTrue(result["reused"])
        self.assertEqual(result["rating"], "Weak")

    def test_generators_produce_strong_passwords(self):
        rand_pw = generate_strong_password(16)
        passphrase = generate_passphrase(4)
        self.assertEqual(evaluate_password(rand_pw)["rating"], "Strong")
        self.assertEqual(evaluate_password(passphrase)["rating"], "Strong")


if __name__ == "__main__":
    unittest.main()