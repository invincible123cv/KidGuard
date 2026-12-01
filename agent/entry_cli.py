"""PyInstaller entry point for openguard-agent.exe (command line: enroll, configure, restore-dns, ...)."""
import sys

from openguard_agent.cli import main

if __name__ == "__main__":
    sys.exit(main())
