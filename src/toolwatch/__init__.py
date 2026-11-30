"""Toolwatch: a local, deliberately small CLI observability application."""

import os

__version__ = "0.1.0"
APP_NAME = os.environ.get("TOOLWATCH_NAME", "Toolwatch")
