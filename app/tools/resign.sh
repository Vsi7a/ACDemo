#!/bin/sh
# re-sign both lists into github/ (bumps ver automatically). usage: tools/resign.sh [days]
cd "$(dirname "$0")/.." || exit 1
D=${1:-60}
python3 tools/ac_tool.py sign apps tools/lists/apps.src.json github/apps.json --days "$D" &&
python3 tools/ac_tool.py sign libs tools/lists/libs.src.json github/libs.json --days "$D"
