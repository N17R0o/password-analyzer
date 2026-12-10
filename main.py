from analyzer import evaluate_password
from database import init_db, save_password
from generator import generate_passphrase, generate_strong_password


def main() -> None:
    conn = init_db()
    print("=== Password Strength Analyzer ===")
    username = input("Enter username: ").strip()

    while True:
        password = input("\nEnter a password to check (or 'q' to quit): ")
        if password.lower() == "q":
            break

        result = evaluate_password(password, username=username, conn=conn)
        print(
            f"\nStrength: {result['rating']} "
            f"({result['score']}/{result['max_score']}) | "
            f"Entropy: {result['entropy_bits']} bits"
        )

        if result["feedback"]:
            print("Issues found:")
            for item in result["feedback"]:
                print(f"  - {item}")

        if result["rating"] != "Strong":
            print("\nStronger alternatives:")
            print(f"  Random password : {generate_strong_password()}")
            print(f"  Passphrase      : {generate_passphrase()}")
        else:
            save_choice = input("Password is strong. Save to history? (y/n): ").strip().lower()
            if save_choice == "y":
                save_password(conn, username, password)
                print("Password hashed with a unique salt and saved.")

    conn.close()


if __name__ == "__main__":
    main()