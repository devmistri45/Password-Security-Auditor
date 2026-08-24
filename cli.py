#!/usr/bin/env python3
"""
Password Security Auditor - CLI

Usage:
    python cli.py                      Interactive single-password audit (hidden input)
    python cli.py --file passwords.txt Batch audit from a file (one password per line)
    python cli.py --password "abc123"  Audit a single password passed directly (not recommended
                                        for real passwords, since it may appear in shell history)

Security note: this tool never writes plaintext passwords to disk or
sends them over a network. Batch mode is intended for testing with
synthetic/sample password lists only.
"""

import argparse
import getpass
import sys

from auditor import PasswordAuditor

BAR_WIDTH = 30


def print_report(password_label, report):
    filled = int(BAR_WIDTH * report["score"] / 100)
    bar = "#" * filled + "-" * (BAR_WIDTH - filled)

    print(f"\n=== Audit: {password_label} ===")
    print(f"Score:   {report['score']}/100  [{bar}]")
    print(f"Rating:  {report['rating']}")
    print(f"Entropy: {report['entropy_bits']} bits")
    print("Checks:")
    for name, result in report["checks"].items():
        status = "PASS" if result["passed"] else "FAIL"
        label = name.replace("_", " ").title()
        print(f"  [{status}] {label}: {result['detail']}")
    print("Suggestions:")
    for s in report["suggestions"]:
        print(f"  - {s}")


def run_single(password, label="password"):
    auditor = PasswordAuditor()
    report = auditor.audit(password)
    print_report(label, report)
    return report


def run_batch(filepath):
    auditor = PasswordAuditor()
    results = []
    with open(filepath, "r", encoding="utf-8") as f:
        passwords = [line.rstrip("\n") for line in f if line.strip()]

    for i, pw in enumerate(passwords, start=1):
        report = auditor.audit(pw)
        results.append(report)
        masked = pw[0] + "*" * (len(pw) - 2) + pw[-1] if len(pw) > 2 else "*" * len(pw)
        print_report(f"entry {i} ({masked})", report)

    if results:
        avg_score = sum(r["score"] for r in results) / len(results)
        ratings = {}
        for r in results:
            ratings[r["rating"]] = ratings.get(r["rating"], 0) + 1
        print("\n=== Batch Summary ===")
        print(f"Total passwords tested: {len(results)}")
        print(f"Average score: {avg_score:.1f}/100")
        for rating, count in ratings.items():
            print(f"  {rating}: {count}")


def main():
    parser = argparse.ArgumentParser(description="Password Security Auditor")
    parser.add_argument("--file", help="Path to a file of passwords, one per line (for testing with synthetic data)")
    parser.add_argument("--password", help="Audit a single password directly (not recommended for real passwords)")
    args = parser.parse_args()

    if args.file:
        run_batch(args.file)
    elif args.password:
        run_single(args.password)
    else:
        try:
            pw = getpass.getpass("Enter a password to audit (input hidden): ")
        except Exception:
            pw = input("Enter a password to audit: ")
        run_single(pw)


if __name__ == "__main__":
    sys.exit(main())
