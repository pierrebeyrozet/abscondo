"""Convenience entry point so `python app.py pack|unpack` keeps working.

The real CLI lives in abscondo/cli.py; you can also run `python -m abscondo`.
"""
import sys

from abscondo.cli import main

if __name__ == '__main__':
    sys.exit(main())
