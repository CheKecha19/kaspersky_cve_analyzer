# cve_analyzer.py
"""CVE Analyzer 18.1. Start directly or pass CLI options."""

import importlib.util
import subprocess
import sys
from pathlib import Path


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Требуется Python 3.11 или новее.")
    libraries = ("requests", "pandas", "openpyxl", "urllib3", "rich", "xlrd")
    if any(importlib.util.find_spec(lib) is None for lib in libraries):
        requirements = Path(__file__).with_name("requirements.txt")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", str(requirements)],
            check=True,
        )
    from analyzer.cli import main as start

    start()


if __name__ == "__main__":
    main()
