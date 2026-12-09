# PASSWORD-GENERATOR

A small Python tool that generates secure random passwords and checks password strength.

## Features

- Random passwords with letters, digits and symbols
- Choose the length — must be a whole number, minimum 4, maximum 128
- Guarantees at least one of each selected character type
- Password strength check: Weak / Good / Strong (must be given a string); passwords shorter than 8 characters are always Weak; any punctuation symbol counts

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
- `test_password_gen.py` — unit tests (13 tests)
