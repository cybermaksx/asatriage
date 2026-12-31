from pathlib import Path
from parser import parse_show_version

for path in sorted(Path("samples").glob("*.txt")):
    text = path.read_text(encoding="utf-8")
    print(path.name, parse_show_version(text))
