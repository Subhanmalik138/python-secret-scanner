"""Tests for Shannon entropy helpers."""

import string

import pytest

from secretscan.entropy import looks_random, shannon_entropy


def test_empty_string_has_zero_entropy():
    assert shannon_entropy("") == 0.0


def test_single_repeated_character_has_zero_entropy():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_two_symbols_have_one_bit():
    assert shannon_entropy("abababab") == pytest.approx(1.0)


def test_uniform_64_symbol_alphabet_scores_six_bits():
    alphabet = string.ascii_letters + string.digits + "+/"
    assert shannon_entropy(alphabet) == pytest.approx(6.0, abs=1e-9)


def test_english_text_scores_below_threshold():
    assert shannon_entropy("the quick brown fox jumps over the lazy dog") < 4.5


def test_random_base64_looks_random():
    assert looks_random("xK9mQ2vL8pR4tY7wZ1aB3cD5eF6gH0jN")


def test_short_token_is_not_random():
    assert not looks_random("abc123")


def test_english_word_is_not_random():
    assert not looks_random("configuration")


def test_git_sha_is_not_a_secret():
    assert not looks_random("da39a3ee5e6b4b0d3255bfef95601890afd80709")


def test_repeated_character_is_not_random():
    assert not looks_random("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")


def test_hex_only_long_string_without_mixed_case():
    # 20 hex chars, single character class, low entropy — not a secret.
    assert not looks_random("0123456789abcdef0123")
