"""Run crimson-recon as a module: ``python -m crimson_recon --help``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
