from pathlib import Path
from parser import parse_show_version

text = Path("samples/asa_9-9-2-32.txt").read_text()
print(parse_show_version(text))
