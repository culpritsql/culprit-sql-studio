"""Temporary: one list of all parts and of the last turn, only of rules with the hash of their file."""
import json, sys
from pathlib import Path
done = {}
for path in sorted(Path("parts").rglob("*.json")):
    kept = json.loads(path.read_text(encoding="utf-8"))["done"]
    new = {rule: file for rule, file in kept.items() if file}
    print(path, len(new)); done |= new
Path(sys.argv[1] + ".json").write_text(json.dumps({"done": done}, indent=1, sort_keys=True), encoding="utf-8"); print("together", len(done))
