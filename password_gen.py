"""Secure password generator.

Generate random passwords with a chosen length and character sets,
and check how strong a password is.
"""

import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+"
MAX_PASSWORD_LENGTH = 128


def generate_password(length=12, use_upper=True, use_digits=True, use_symbols=True, exclude_ambiguous=False):
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("Password length must be an integer.")
    if length < 4:
        raise ValueError("Password length must be at least 4.")
    if length > MAX_PASSWORD_LENGTH:
        raise ValueError("Password length must be at most 128.")
    for option_name, option in (
        ("use_upper", use_upper),
        ("use_digits", use_digits),
        ("use_symbols", use_symbols),
        ("exclude_ambiguous", exclude_ambiguous),
    ):
        if not isinstance(option, bool):
            raise TypeError(f"{option_name} must be True or False.")
    lower, upper, digits = LOWER, UPPER, DIGITS
    if exclude_ambiguous:
        # Drop look-alike characters (l/I/1 and O/0) that are easy to
        # misread when a password is typed by hand.
        lower = lower.replace("l", "")
        upper = upper.replace("I", "").replace("O", "")
        digits = digits.replace("1", "").replace("0", "")
    chars = lower
    required = [secrets.choice(lower)]
    if use_upper:
        chars += upper
        required.append(secrets.choice(upper))
    if use_digits:
        chars += digits
        required.append(secrets.choice(digits))
    if use_symbols:
        chars += SYMBOLS
        required.append(secrets.choice(SYMBOLS))
    password = required + [secrets.choice(chars) for _ in range(length - len(required))]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def password_strength(password):
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if len(password) < 8:
        return "Weak"
    score = 0
    if len(password) >= 12:
        score += 1
    if any(c.islower() for c in password):
        score += 1
    if any(c.isupper() for c in password):
        score += 1
    if any(c.isdigit() for c in password):
        score += 1
    if any(c in string.punctuation for c in password):
        score += 1
    if score <= 2:
        return "Weak"
    if score <= 4:
        return "Good"
    return "Strong"


def main():
    password = generate_password(16)
    print(f"Generated password: {password}")
    print(f"Strength: {password_strength(password)}")


if __name__ == "__main__":
    main()
