"""Tests for the password generator."""

import string
import unittest

from password_gen import generate_multiple, generate_password, has_repeated_characters, has_sequential_characters, missing_character_types, password_character_types, password_entropy, password_strength


class TestPasswordGen(unittest.TestCase):
    def test_default_length(self):
        self.assertEqual(len(generate_password()), 12)

    def test_custom_length(self):
        self.assertEqual(len(generate_password(20)), 20)

    def test_too_short_fails(self):
        with self.assertRaises(ValueError):
            generate_password(3)

    def test_too_long_fails(self):
        with self.assertRaises(ValueError):
            generate_password(129)
        self.assertEqual(len(generate_password(128)), 128)
    
    def test_non_integer_length_fails(self):
        with self.assertRaises(TypeError):
            generate_password(12.5)
        with self.assertRaises(TypeError):
            generate_password("12")
        with self.assertRaises(TypeError):
            generate_password(True)

    def test_non_boolean_options_fail(self):
        with self.assertRaises(TypeError):
            generate_password(12, use_upper="no")
        with self.assertRaises(TypeError):
            generate_password(12, use_digits=1)
        with self.assertRaises(TypeError):
            generate_password(12, use_symbols=None)

    def test_contains_upper_digit_symbol(self):
        password = generate_password(16)
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

    def test_only_lowercase_when_options_off(self):
        password = generate_password(10, use_upper=False, use_digits=False, use_symbols=False)
        self.assertTrue(all(c in string.ascii_lowercase for c in password))

    def test_strength_weak(self):
        self.assertEqual(password_strength("abc"), "Weak")

    def test_strength_short_password_always_weak(self):
        self.assertEqual(password_strength("aA1!"), "Weak")
        self.assertEqual(password_strength("Abc12!x"), "Weak")
        self.assertEqual(password_strength("Abc12!xy"), "Good")

    def test_strength_good(self):
        self.assertEqual(password_strength("Abcdef123"), "Good")

    def test_strength_strong(self):
        self.assertEqual(password_strength("Abcdef123!@#x"), "Strong")

    def test_strength_counts_any_punctuation_symbol(self):
        self.assertEqual(password_strength("Abcdefghij1~"), "Strong")
        self.assertEqual(password_strength("Abcdefghij1?"), "Strong")

    def test_strength_non_string_fails(self):
        with self.assertRaises(TypeError):
            password_strength(123)
        with self.assertRaises(TypeError):
            password_strength(None)
        with self.assertRaises(TypeError):
            password_strength(b"Abc123!")

    def test_exclude_ambiguous_characters(self):
        password = generate_password(128, exclude_ambiguous=True)
        self.assertEqual(len(password), 128)
        self.assertTrue(all(c not in "lI1O0" for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

    def test_non_boolean_exclude_ambiguous_fails(self):
        with self.assertRaises(TypeError):
            generate_password(12, exclude_ambiguous="yes")

    def test_exclude_characters_removes_them_from_every_pool(self):
        password = generate_password(128, exclude_characters="abcXYZ019!@#")
        self.assertEqual(len(password), 128)
        self.assertTrue(all(c not in "abcXYZ019!@#" for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))

    def test_exclude_characters_that_empties_a_pool_fails(self):
        with self.assertRaises(ValueError):
            generate_password(12, exclude_characters="abcdefghijklmnopqrstuvwxyz")
        with self.assertRaises(TypeError):
            generate_password(12, exclude_characters=123)

    def test_generate_multiple_returns_unique_passwords(self):
        passwords = generate_multiple(10, length=16)
        self.assertEqual(len(passwords), 10)
        self.assertEqual(len(set(passwords)), 10)
        self.assertTrue(all(len(p) == 16 for p in passwords))

    def test_generate_multiple_rejects_bad_count(self):
        with self.assertRaises(ValueError):
            generate_multiple(0)
        with self.assertRaises(ValueError):
            generate_multiple(101)
        with self.assertRaises(TypeError):
            generate_multiple("5")
        with self.assertRaises(TypeError):
            generate_multiple(True)

    def test_use_lower_false_makes_digits_only_password(self):
        password = generate_password(20, use_lower=False, use_upper=False, use_symbols=False)
        self.assertEqual(len(password), 20)
        self.assertTrue(password.isdigit())

    def test_no_character_type_enabled_fails(self):
        with self.assertRaises(ValueError):
            generate_password(12, use_lower=False, use_upper=False, use_digits=False, use_symbols=False)
        with self.assertRaises(TypeError):
            generate_password(12, use_lower="yes")

    def test_password_character_types_reports_each_type(self):
        self.assertEqual(
            password_character_types("Abc123!"),
            {"lower": True, "upper": True, "digit": True, "symbol": True},
        )
        self.assertEqual(
            password_character_types("abc123"),
            {"lower": True, "upper": False, "digit": True, "symbol": False},
        )
        self.assertEqual(
            password_character_types(""),
            {"lower": False, "upper": False, "digit": False, "symbol": False},
        )

    def test_password_character_types_non_string_fails(self):
        for bad in (123, None, b"Abc123!"):
            with self.assertRaises(TypeError):
                password_character_types(bad)


    def test_entropy_estimates_bits(self):
        self.assertEqual(password_entropy("abcd"), 18.8)
        self.assertEqual(password_entropy("Abc1!xyz"), 49.98)
        self.assertGreater(password_entropy("Abc1!xyz"), password_entropy("abcd"))

    def test_entropy_empty_and_non_string(self):
        self.assertEqual(password_entropy(""), 0.0)
        with self.assertRaises(TypeError):
            password_entropy(12345678)



    def test_repeated_characters_detected(self):
        self.assertTrue(has_repeated_characters("aab"))
        self.assertTrue(has_repeated_characters("Abc1!A"))
        self.assertFalse(has_repeated_characters("Abc1!xyz"))

    def test_repeated_characters_empty_and_non_string(self):
        self.assertFalse(has_repeated_characters(""))
        with self.assertRaises(TypeError):
            has_repeated_characters(112233)

    def test_sequential_characters_detected(self):
        self.assertTrue(has_sequential_characters("xAbc9!"))
        self.assertTrue(has_sequential_characters("pass321word"))
        self.assertFalse(has_sequential_characters("xAbd9!"))
        self.assertFalse(has_sequential_characters("a1b2c3"))

    def test_sequential_characters_empty_and_non_string(self):
        self.assertFalse(has_sequential_characters(""))
        self.assertFalse(has_sequential_characters("ab"))
        with self.assertRaises(TypeError):
            has_sequential_characters(123456)

        def test_missing_character_types_lists_what_is_absent(self):
            self.assertEqual(missing_character_types("Abc123!"), [])
            self.assertEqual(missing_character_types("abc123"), ["upper", "symbol"])
            self.assertEqual(missing_character_types("ABC"), ["lower", "digit", "symbol"])

        def test_missing_character_types_empty_and_non_string(self):
            self.assertEqual(
                missing_character_types(""),
                ["lower", "upper", "digit", "symbol"],
            )
            with self.assertRaises(TypeError):
                missing_character_types(123)


if __name__ == "__main__":
    unittest.main()
