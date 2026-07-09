"""Enable ``python -m vestige`` — launches the CLI (wizard when no args)."""

import sys

from vestige.cli import main

if __name__ == "__main__":
    sys.exit(main())
