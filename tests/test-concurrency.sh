#!/bin/bash
# Independent sibling commits must all survive concurrent checks of the same cache.
set -euo pipefail
tool=$(cd "$(dirname "$0")/.." && pwd)/commit_trust.py
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export COMMIT_TRUST_STATE="$work/state" COMMIT_TRUST_CONFIG="$work/config.json"
echo '{}' > "$COMMIT_TRUST_CONFIG"
cd "$work"
git init -q
git config user.name Lab
git config user.email lab@example.invalid
tree=$(git mktree </dev/null)
base=$(git commit-tree "$tree" -m base)
for i in {1..16}; do
  git commit-tree "$tree" -p "$base" -m "sibling $i" >> heads
done
pids=()
while read -r head; do
  (python3 -I "$tool" check "$head" --base "$base" --json > "$head.json" || test "$?" = 1) &
  pids+=("$!")
done < heads
for pid in "${pids[@]}"; do wait "$pid"; done
python3 -I - <<'PY'
import json, pathlib
root = pathlib.Path("state/commits")
expected = set(pathlib.Path("heads").read_text().split())
actual = json.loads((root / "local.json").read_text())
assert set(actual) == expected, f"retained {len(actual)} of {len(expected)} siblings"
for sha in expected:
    result = json.loads(pathlib.Path(sha + ".json").read_text())["commits"]
    assert [actual[sha]["r"]] == result and actual[sha]["cleared"]
assert not list(root.glob("*.tmp"))
print("All 16 sibling verdicts retained")
PY
