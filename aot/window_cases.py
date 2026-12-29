"""Win64 USER32 imports and host-independent window fixtures."""
from pathlib import Path
import re

_header = Path(__file__).with_name("window.h").read_text(encoding="ascii")
WINDOW = tuple(re.findall(r"^static int win_(\w+)\(", _header, re.M))
