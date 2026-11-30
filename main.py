"""Convenience launcher; install the package first (uv sync --locked)."""

from toolwatch.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
