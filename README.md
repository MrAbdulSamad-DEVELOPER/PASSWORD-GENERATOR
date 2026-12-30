# PASSWORD-GENERATOR

A small Python tool that generates secure random passwords and checks password strength.

## Features

- Random passwords with letters, digits and symbols
- Choose the length — must be a whole number, minimum 4, maximum 128
- Guarantees at least one of each selected character type
- The character-type options must be True or False — a truthy value like "no" is rejected instead of silently enabling that character type
- Pass `exclude_ambiguous=True` to leave out look-alike characters (`l`, `I`, `1`, `O`, `0`) that are easy to misread when typing a password by hand
- Pass `exclude_characters` (e.g. `"<>\"'"`) to leave out specific characters a site does not allow; excluding every character of a selected type is rejected with a clear error
- Password strength check: Weak / Good / Strong (must be given a string); passwords shorter than 8 characters are always Weak; any punctuation symbol counts
- Pass `use_lower=False` to leave out lowercase letters (for example, a digits-only PIN-style password with the other types also off); turning every character type off is rejected with a clear error
- `generate_multiple(count, ...)` generates up to 100 different passwords at once (for example, one per account), each guaranteed unique, with the same options as `generate_password`
- `password_character_types(password)` reports which character types a password contains (`lower` / `upper` / `digit` / `symbol`), so a form can show what is still missing; it must be given a string
- `password_entropy(password)` estimates the password's entropy in bits from its length and the character types it uses; an empty password is 0.0 bits and a non-string is rejected
- `has_repeated_characters(password)` reports whether any character appears more than once; an empty password has no repeats and a non-string is rejected
- `has_sequential_characters(password)` reports whether a password contains an easy-to-guess run like `abc` or `321` (letters matched case-insensitively); an empty password has no sequence and a non-string is rejected
- `missing_character_types(password)` lists which of `lower` / `upper` / `digit` / `symbol` a password does not contain yet, so a signup form can say exactly what to add; an empty password is missing all four and a non-string is rejected

## Run it

```bash
python password_gen.py
```

## Run the tests

```bash
python -m unittest test_password_gen.py -v
```

## Project structure

- `password_gen.py` — password generation and strength check
- `test_password_gen.py` — unit tests (32 tests)
