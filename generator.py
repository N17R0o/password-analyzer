import secrets
import string

WORD_LIST = [
    "amber", "breeze", "canyon", "delta", "ember", "falcon",
    "glacier", "harbor", "ivory", "jasper", "kettle", "lantern",
    "meadow", "nebula", "orchid", "pebble", "quartz", "river",
    "summit", "timber", "umbra", "velvet", "willow", "zenith",
]


def generate_strong_password(length: int = 16) -> str:
    """Generate a high-entropy random password using the secrets module."""
    length = max(length, 12)
    special_chars = "!@#$%^&*()-_=+[]{}?"
    all_chars = string.ascii_letters + string.digits + special_chars

    chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(special_chars),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(num_words: int = 4) -> str:
    """Generate a memorable Diceware-style passphrase with added entropy."""
    words = [secrets.choice(WORD_LIST).capitalize() for _ in range(num_words)]
    number = str(secrets.randbelow(90) + 10)
    symbol = secrets.choice("!@#$%&*?")
    return "-".join(words) + symbol + number