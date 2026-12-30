"""Secure password generator.

Generate random passwords with a chosen length and character sets,
and check how strong a password is.
"""

import math
import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+"
MAX_PASSWORD_LENGTH = 128


def generate_password(length=12, use_upper=True, use_digits=True, use_symbols=True, exclude_ambiguous=False, exclude_characters="", use_lower=True):
    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("Password length must be an integer.")
    if length < 4:
        raise ValueError("Password length must be at least 4.")
    if length > MAX_PASSWORD_LENGTH:
        raise ValueError("Password length must be at most 128.")
    for option_name, option in (
        ("use_lower", use_lower),
        ("use_upper", use_upper),
        ("use_digits", use_digits),
        ("use_symbols", use_symbols),
        ("exclude_ambiguous", exclude_ambiguous),
    ):
        if not isinstance(option, bool):
            raise TypeError(f"{option_name} must be True or False.")
    if not isinstance(exclude_characters, str):
        raise TypeError("exclude_characters must be a string.")
    if not (use_lower or use_upper or use_digits or use_symbols):
        raise ValueError("At least one character type must be enabled.")
    lower, upper, digits, symbols = LOWER, UPPER, DIGITS, SYMBOLS
    if exclude_characters:
        # Drop characters a site does not allow (e.g. quotes or angle
        # brackets) from every pool before generating.
        excluded = set(exclude_characters)
        lower = "".join(c for c in lower if c not in excluded)
        upper = "".join(c for c in upper if c not in excluded)
        digits = "".join(c for c in digits if c not in excluded)
        symbols = "".join(c for c in symbols if c not in excluded)
        if use_lower and not lower:
            raise ValueError("exclude_characters removes every lowercase letter.")
        if use_upper and not upper:
            raise ValueError("exclude_characters removes every uppercase letter.")
        if use_digits and not digits:
            raise ValueError("exclude_characters removes every digit.")
        if use_symbols and not symbols:
            raise ValueError("exclude_characters removes every symbol.")
    if exclude_ambiguous:
        # Drop look-alike characters (l/I/1 and O/0) that are easy to
        # misread when a password is typed by hand.
        lower = lower.replace("l", "")
        upper = upper.replace("I", "").replace("O", "")
        digits = digits.replace("1", "").replace("0", "")
    chars = lower if use_lower else ""
    required = [secrets.choice(lower)] if use_lower else []
    if use_upper:
        chars += upper
        required.append(secrets.choice(upper))
    if use_digits:
        chars += digits
        required.append(secrets.choice(digits))
    if use_symbols:
        chars += symbols
        required.append(secrets.choice(symbols))
    password = required + [secrets.choice(chars) for _ in range(length - len(required))]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def generate_multiple(count, **options):
    """Generate ``count`` different passwords with the same options.

    Useful when several accounts each need their own password. Every
    password in the returned list is unique; ``options`` are passed
    through to :func:`generate_password`.
    """
    if not isinstance(count, int) or isinstance(count, bool):
        raise TypeError("Count must be an integer.")
    if count < 1:
        raise ValueError("Count must be at least 1.")
    if count > 100:
        raise ValueError("Count must be at most 100.")
    passwords = []
    seen = set()
    attempts = 0
    while len(passwords) < count:
        attempts += 1
        if attempts > count * 100:
            raise ValueError("Could not generate that many different passwords with these options.")
        candidate = generate_password(**options)
        if candidate not in seen:
            seen.add(candidate)
            passwords.append(candidate)
    return passwords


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


def password_character_types(password):
    """Report which character types a password contains.

    Returns a dict with ``lower``, ``upper``, ``digit`` and ``symbol``
    keys, so a form can show live feedback about what is still missing.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    return {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(c in string.punctuation for c in password),
    }


def password_entropy(password):
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if not password:
        return 0.0
    types = password_character_types(password)
    pool = 0
    if types["lower"]:
        pool += len(LOWER)
    if types["upper"]:
        pool += len(UPPER)
    if types["digit"]:
        pool += len(DIGITS)
    if types["symbol"]:
        pool += len(SYMBOLS)
    if pool == 0:
        pool = len(set(password))
    return round(len(password) * math.log2(pool), 2)


def has_repeated_characters(password):
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    return len(set(password)) != len(password)


def has_sequential_characters(password):
    """Report whether a password contains a run like abc or 321.

    Sequential runs of three or more letters or digits are easy to
    guess, so a strength form can warn about them. Letters are
    matched case-insensitively; an empty password has no sequence
    and a non-string is rejected.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    lowered = password.lower()
    for index in range(len(lowered) - 2):
        first, second, third = lowered[index:index + 3]
        if not (first.isascii() and second.isascii() and third.isascii() and first.isalnum() and second.isalnum() and third.isalnum()):
            continue
        if ord(second) - ord(first) == 1 and ord(third) - ord(second) == 1:
            return True
        if ord(first) - ord(second) == 1 and ord(second) - ord(third) == 1:
            return True
    return False


    def missing_character_types(password):
        """List character types a password does not contain yet.

        Returns the missing names from ``lower``, ``upper``, ``digit``
        and ``symbol`` in that order, so a signup form can tell the user
        exactly what to add. An empty password is missing all four and
        a non-string is rejected.
        """
        types = password_character_types(password)
        return [name for name in ("lower", "upper", "digit", "symbol") if not types[name]]


def main():
    password = generate_password(16)
    print(f"Generated password: {password}")
    print(f"Strength: {password_strength(password)}")


if __name__ == "__main__":
    main()
