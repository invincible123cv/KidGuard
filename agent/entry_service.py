"""PyInstaller entry point for openguard-service.exe (relative imports do not work in a top-level script)."""
from openguard_agent.service import main

if __name__ == "__main__":
    main()
