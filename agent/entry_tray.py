"""PyInstaller entry point for openguard-tray.exe (windowed)."""
import sys
from pathlib import Path

from openguard_agent.config import default_data_dir
from openguard_agent.tray.app import main

if __name__ == "__main__":
    sys.exit(main(Path(default_data_dir())))
