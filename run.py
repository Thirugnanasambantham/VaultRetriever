#!/usr/bin/env python3
"""
Entry point for VaultRetriever.
Run: python run.py [--config config.yaml] [--skip-cyberark] [--skip-vault] [--skip-db]
"""

from src.main import main

if __name__ == "__main__":
    exit(main())
