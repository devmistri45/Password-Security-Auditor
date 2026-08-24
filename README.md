# Password Security Auditor

A command-line tool that checks password strength, detects common-password
and predictable-pattern risks, and gives specific, actionable feedback —
built as a CyArt Cyber Security Capstone project.

## What it does

For any password, the tool checks:

- **Length** — flags anything under 8 characters, recommends 12+.
- **Character variety** — checks for uppercase, lowercase, digits, and special characters.
- **Entropy** — estimates brute-force resistance in bits, based on the character pool implied by the password.
- **Common password matches** — checks against a local list of widely-used/breached passwords, including simple leetspeak substitutions (e.g. `p@ssw0rd`).
- **Dictionary words** — flags plain English words hidden in the password (with or without substitutions).
- **Predictable patterns** — detects sequential characters (`1234`, `abcd`), repeated characters (`aaaa`), and keyboard walks (`qwerty`, `asdf`).

It then produces a **0–100 score**, a **rating** (Very Weak / Weak / Moderate / Strong), and a list of **specific suggestions** for improvement — not just a pass/fail.

## Security features

- **No plaintext storage or logging.** Passwords are only held in memory for the duration of a single check and are never written to disk.
- **Fully offline.** All checks run against local word lists — nothing is sent over a network, ever.
- **Masked output.** In batch mode, passwords are masked in the console output (e.g. `p******d`) so results can be reviewed without exposing the original values.
- **No plaintext argument use recommended.** The `--password` flag is provided for convenience/demo purposes but the tool warns that it may be visible in shell history; interactive hidden-input mode is the recommended way to check a real password.

## Project structure

```
password_auditor/
├── auditor.py                  # Core audit engine (checks + scoring)
├── cli.py                      # Command-line interface
├── data/
│   ├── common_passwords.txt        # Local common/breached password list
│   ├── dictionary_words.txt        # Local word list for dictionary-word detection
│   ├── sample_test_passwords.txt   # Synthetic passwords used for test results
│   └── sample_run_output.txt       # Captured output from a demo batch run
├── tests/
│   └── test_auditor.py         # Unit test suite (pytest)
└── README.md
```

## How to run it

Requires Python 3.8+. No external dependencies for the core tool.

**Interactive mode** (hidden input, recommended for real passwords):
```bash
python cli.py
```

**Single password, direct** (for quick testing only — visible in shell history):
```bash
python cli.py --password "ExamplePassword123!"
```

**Batch mode** (for testing against a list — use synthetic/sample data only):
```bash
python cli.py --file data/sample_test_passwords.txt
```

## Running the tests

```bash
pip install pytest
python -m pytest tests/ -v
```

11 unit tests cover: common-password detection, leetspeak-substitution detection,
short-password flagging, sequential/repeated/keyboard-walk pattern detection,
dictionary-word detection, entropy calculation, score bounds, and edge cases
(empty password, strong random password).

## Example output

See `data/sample_run_output.txt` for a full captured run against 10 synthetic
sample passwords, ranging from `123456` (score: 10, Very Weak) to a fully
random 16-character password (score: 100, Strong).

## Scope and limitations (for the record)

- The dictionary and common-password lists included here are small, curated
  samples for demonstration. A production deployment would use a larger,
  regularly-updated word list.
- This tool does not check passwords against live breach databases (e.g. Have
  I Been Pwned) — that was intentionally left out of this MVP to keep all
  checks fully offline and avoid transmitting any password data externally.
  A k-anonymity-based HIBP lookup (which never sends the full password or
  hash) would be a natural next step.
- Entropy is calculated using the standard character-pool estimation method,
  which is a reasonable approximation, not a cryptographic guarantee.

## Testing approach

This tool was tested only against synthetic/example passwords (see
`data/sample_test_passwords.txt`), never against real user credentials, in
line with the requirement to work only with authorized systems or synthetic
data.
