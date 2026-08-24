"""
Password Security Auditor
--------------------------
Core engine that checks password strength, common patterns, and
common-password risk, without ever storing or transmitting the
plaintext password anywhere.

Security notes:
- Passwords are only ever held in memory for the duration of the check.
- Nothing is written to disk, logged, or sent over a network.
- All reference data (common passwords, dictionary words) is loaded
  from local files only.
"""

import math
import os
import re
import string

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
]

LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a",
    "5": "s", "7": "t", "@": "a", "$": "s",
})


def _load_wordset(filename):
    path = os.path.join(DATA_DIR, filename)
    try:
        with open(path, "r", encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


class PasswordAuditor:
    """Audits a single password for strength, common-password risk,
    and predictable patterns. Stateless aside from the loaded
    reference word lists."""

    def __init__(self, common_list="common_passwords.txt",
                 dictionary_list="dictionary_words.txt"):
        self.common_passwords = _load_wordset(common_list)
        self.dictionary_words = _load_wordset(dictionary_list)

    # ---------- individual checks ----------

    def check_length(self, password):
        length = len(password)
        if length < 8:
            return False, f"Too short ({length} characters). Use at least 12."
        if length < 12:
            return True, f"Acceptable length ({length}), but 12+ is safer."
        return True, f"Good length ({length} characters)."

    def check_char_variety(self, password):
        has_lower = any(c in string.ascii_lowercase for c in password)
        has_upper = any(c in string.ascii_uppercase for c in password)
        has_digit = any(c in string.digits for c in password)
        has_special = any(c in string.punctuation for c in password)
        variety_count = sum([has_lower, has_upper, has_digit, has_special])

        missing = []
        if not has_lower:
            missing.append("lowercase letters")
        if not has_upper:
            missing.append("uppercase letters")
        if not has_digit:
            missing.append("numbers")
        if not has_special:
            missing.append("special characters")

        if variety_count == 4:
            return True, "Uses all four character types (upper, lower, digit, special)."
        return False, f"Missing: {', '.join(missing)}."

    def calculate_entropy(self, password):
        """Estimate entropy in bits, based on the character pool implied
        by the password's contents. This is a standard, well-known
        approximation (not a cryptographic guarantee)."""
        pool = 0
        if any(c in string.ascii_lowercase for c in password):
            pool += 26
        if any(c in string.ascii_uppercase for c in password):
            pool += 26
        if any(c in string.digits for c in password):
            pool += 10
        if any(c in string.punctuation for c in password):
            pool += len(string.punctuation)

        if pool == 0 or len(password) == 0:
            return 0.0

        entropy = len(password) * math.log2(pool)
        return round(entropy, 1)

    def check_common_password(self, password):
        if password.lower() in self.common_passwords:
            return False, "This is one of the most commonly used passwords in the world."
        # also check the "leet-speak normalized" version
        normalized = password.lower().translate(LEET_MAP)
        if normalized in self.common_passwords:
            return False, "This is a common password with simple character substitutions (e.g. @ for a)."
        return True, "Not found in the common password list."

    def check_dictionary_words(self, password):
        lower = password.lower()
        normalized = lower.translate(LEET_MAP)
        found = [w for w in self.dictionary_words
                 if len(w) >= 4 and (w in lower or w in normalized)]
        if found:
            return False, f"Contains dictionary word(s): {', '.join(sorted(set(found))[:3])}."
        return True, "No common dictionary words detected."

    def check_patterns(self, password):
        issues = []
        lower = password.lower()

        # Sequential characters, e.g. abcd, 1234
        if self._has_sequential(lower, 4):
            issues.append("sequential characters (e.g. 1234, abcd)")

        # Repeated characters, e.g. aaaa, 1111
        if re.search(r"(.)\1{3,}", password):
            issues.append("repeated characters (e.g. aaaa, 1111)")

        # Keyboard walk patterns, e.g. qwerty, asdf
        if self._has_keyboard_walk(lower, 4):
            issues.append("keyboard walk pattern (e.g. qwerty, asdf)")

        if issues:
            return False, "Predictable pattern(s) found: " + "; ".join(issues) + "."
        return True, "No obvious predictable patterns detected."

    # ---------- pattern helpers ----------

    @staticmethod
    def _has_sequential(text, min_run):
        run = 1
        for i in range(1, len(text)):
            if ord(text[i]) - ord(text[i - 1]) == 1:
                run += 1
                if run >= min_run:
                    return True
            else:
                run = 1
        return False

    @staticmethod
    def _has_keyboard_walk(text, min_run):
        for row in KEYBOARD_ROWS:
            for i in range(len(row) - min_run + 1):
                if row[i:i + min_run] in text:
                    return True
        return False

    # ---------- scoring & orchestration ----------

    def audit(self, password):
        """Run all checks and return a structured report."""
        if not password:
            return {
                "score": 0,
                "rating": "Invalid",
                "entropy_bits": 0.0,
                "checks": {},
                "suggestions": ["Password cannot be empty."],
            }

        checks = {
            "length": self.check_length(password),
            "character_variety": self.check_char_variety(password),
            "common_password": self.check_common_password(password),
            "dictionary_words": self.check_dictionary_words(password),
            "patterns": self.check_patterns(password),
        }

        entropy = self.calculate_entropy(password)

        # Scoring: start from entropy-derived base, then penalize hard fails.
        score = 0
        score += min(40, entropy / 2)          # up to 40 pts from entropy
        score += 15 if checks["length"][0] else 0
        score += 15 if checks["character_variety"][0] else 0
        score += 15 if checks["dictionary_words"][0] else 0
        score += 15 if checks["patterns"][0] else 0

        # A known common password is an automatic critical fail.
        if not checks["common_password"][0]:
            score = min(score, 10)

        score = round(max(0, min(100, score)))

        if score >= 80:
            rating = "Strong"
        elif score >= 60:
            rating = "Moderate"
        elif score >= 35:
            rating = "Weak"
        else:
            rating = "Very Weak"

        suggestions = [msg for ok, msg in checks.values() if not ok]
        if not suggestions:
            suggestions = ["No major issues found. Consider a password manager for even stronger, unique credentials."]

        return {
            "score": score,
            "rating": rating,
            "entropy_bits": entropy,
            "checks": {name: {"passed": ok, "detail": msg} for name, (ok, msg) in checks.items()},
            "suggestions": suggestions,
        }
