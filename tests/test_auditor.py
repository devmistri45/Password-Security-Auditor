import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from auditor import PasswordAuditor


def make_auditor():
    return PasswordAuditor()


def test_common_password_flagged():
    a = make_auditor()
    report = a.audit("password")
    assert report["checks"]["common_password"]["passed"] is False
    assert report["rating"] in ("Very Weak", "Weak")


def test_common_password_with_leet_substitution_flagged():
    a = make_auditor()
    report = a.audit("p@ssw0rd")
    assert report["checks"]["common_password"]["passed"] is False


def test_short_password_flagged():
    a = make_auditor()
    report = a.audit("Ab1!")
    assert report["checks"]["length"]["passed"] is False


def test_sequential_pattern_flagged():
    a = make_auditor()
    report = a.audit("abcd1234EFGH")
    assert report["checks"]["patterns"]["passed"] is False


def test_repeated_characters_flagged():
    a = make_auditor()
    report = a.audit("aaaa1111BBBB")
    assert report["checks"]["patterns"]["passed"] is False


def test_keyboard_walk_flagged():
    a = make_auditor()
    report = a.audit("qwertyASDF12")
    assert report["checks"]["patterns"]["passed"] is False


def test_dictionary_word_flagged():
    a = make_auditor()
    report = a.audit("Summer2024!!")
    assert report["checks"]["dictionary_words"]["passed"] is False


def test_strong_random_password_passes_all():
    a = make_auditor()
    report = a.audit("xK9$mQ2#vL7&pR4z")
    assert report["rating"] == "Strong"
    for name, result in report["checks"].items():
        assert result["passed"] is True, f"{name} unexpectedly failed for a strong password"


def test_empty_password():
    a = make_auditor()
    report = a.audit("")
    assert report["score"] == 0
    assert report["rating"] == "Invalid"


def test_entropy_increases_with_variety_and_length():
    a = make_auditor()
    low = a.calculate_entropy("aaaaaaaa")
    high = a.calculate_entropy("aB3$fG7!kL2@")
    assert high > low


def test_score_is_within_bounds():
    a = make_auditor()
    for pw in ["123456", "Tr0ub4dor&3", "xK9$mQ2#vL7&pR4z", "aaaa1111"]:
        report = a.audit(pw)
        assert 0 <= report["score"] <= 100
