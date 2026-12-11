#!/usr/bin/env python3
"""
LLM-SAST — CLI Entry Point.

Static Analysis Framework for detecting security misconfigurations
in Python applications that integrate Large Language Model APIs.

Usage:
    python main.py ./project_path
    python main.py ./project_path --json --html --verbose
    python main.py ./project_path --output-dir ./reports
"""

import argparse
import sys
from pathlib import Path

# Add parent directory to path for module resolution
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from llm_sast.config import ScanConfig
from llm_sast.scanner import Scanner


def build_argument_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="llm-sast",
        description=(
            "LLM-SAST: Static Analysis Framework for detecting security "
            "misconfigurations in LLM API integrations."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py ./my_project\n"
            "  python main.py ./my_project --json --html\n"
            "  python main.py ./my_project --verbose --output-dir ./reports\n"
        ),
    )

    parser.add_argument(
        "target",
        type=str,
        help="Path to the Python project or file to scan.",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Generate a JSON report.",
    )

    parser.add_argument(
        "--html",
        action="store_true",
        default=False,
        help="Generate an HTML report.",
    )

    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        default=False,
        help="Enable verbose output with debug-level logging.",
    )

    parser.add_argument(
        "--output-dir",
        type=str,
        default="./llm_sast_reports",
        help="Directory for report output files (default: ./llm_sast_reports).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Main entry point for the LLM-SAST CLI.

    Args:
        argv: Command-line arguments. Defaults to sys.argv[1:].

    Returns:
        Exit code (0 = no critical/high findings, 1 = findings found,
        2 = error).
    """
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    # Validate target path
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: Target path does not exist: {target}", file=sys.stderr)
        return 2

    # Build config
    config = ScanConfig(
        target_path=str(target),
        output_dir=args.output_dir,
        generate_json=args.json,
        generate_html=args.html,
        verbose=args.verbose,
    )

    # Run scanner
    try:
        scanner = Scanner(config)
        result = scanner.run()
    except Exception as e:
        print(f"Error during scan: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 2

    if result.parse_errors or result.detection_result.errors or not result.files_parsed:
        print("Incomplete analysis. Review parse and detection errors and confirm the target contains Python files.", file=sys.stderr)
        return 2

    # Exit code: 1 if critical/high findings found, else 0
    from llm_sast.severity import SeverityLevel
    counts = result.severity_counts()
    critical_high = counts.get(SeverityLevel.CRITICAL, 0) + counts.get(SeverityLevel.HIGH, 0)

    return 1 if critical_high > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
