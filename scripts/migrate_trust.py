"""Move the user trust list without replacing an existing destination."""

import argparse
import stat
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--rollback", action="store_true", help="Restore the previous location")
config = Path.home() / ".config"
source = config / "model-quarantine/trust.json"
target = config / "yororaji/model-quarantine/trust.json"
if parser.parse_args().rollback:
    source, target = target, source

try:
    mode = source.lstat().st_mode
except FileNotFoundError:
    print("No trust.json to move.")
    raise SystemExit(0)
if not stat.S_ISREG(mode):
    raise SystemExit("Expected a regular trust.json file. Move it manually.")

target.parent.mkdir(parents=True, exist_ok=True)
try:
    target.hardlink_to(source)
except FileExistsError:
    raise SystemExit("Both trust files exist. Compare them before moving either.") from None
source.unlink()
print("Moved trust.json.")
