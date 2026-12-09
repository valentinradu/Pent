#!/usr/bin/env bash
# Find the Rust files over the line limit of the workspace. No source file
# can be over it: split a file by the problem that it solves, one concern
# in each module. Unit tests go in their own file (`mod tests;`).
#
# The script counts all lines, with the comments and the tests: they make
# a file hard to read. git gives the list of files: the tracked files, and
# the new files that git does not ignore. So the output of a build in
# target/ never counts, and no ignore list is necessary.
#
# Usage:
#   loc.sh          # the limit of 500 lines
#   loc.sh 400      # also list the files near that limit

set -euo pipefail

limit="${1:-500}"

files=()
while IFS= read -r -d '' path; do
    # The index still lists a file that the working tree deleted. Count
    # the files on the disk now, because a reviewer reads those.
    [ -f "$path" ] && files+=("$path")
done < <(git ls-files --cached --others --exclude-standard -z -- '*.rs')

if [ ${#files[@]} -eq 0 ]; then
    echo "loc: no source files to measure"
    exit 0
fi

over=$(wc -l "${files[@]}" | awk -v limit="$limit" '
    {
        path = $0
        sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", path)
        if (path != "total" && $1 > limit) printf "%6d  %s\n", $1, path
    }
' | sort -rn)

if [ -z "$over" ]; then
    echo "loc: all ${#files[@]} source files are within $limit lines"
    exit 0
fi

echo "loc: $(printf '%s\n' "$over" | wc -l | tr -d ' ') file(s) over $limit lines"
printf '%s\n' "$over"
exit 1
