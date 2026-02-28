import argparse
from pathlib import Path

from detector import analyze_email, format_report


def main() -> None:
    parser = argparse.ArgumentParser(description="Classify possible phishing emails")
    parser.add_argument("--input", required=True, help="Path to raw email text")
    args = parser.parse_args()

    raw = Path(args.input).read_text(encoding="utf-8")
    report = analyze_email(raw)
    print(format_report(report))


if __name__ == "__main__":
    main()
