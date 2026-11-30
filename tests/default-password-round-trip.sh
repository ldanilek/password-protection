#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/password-protection.XXXXXX")
trap 'rm -rf "$work_dir"' EXIT

cd "$work_dir"
printf '%s\n' 'Default password round-trip.' > input.txt
"$repo_dir/encrypt" -i archive input.txt
mv input.txt expected.txt
"$repo_dir/decrypt" -i archive
cmp expected.txt input.txt
printf '%s\n' 'Default password round-trip passed.'
