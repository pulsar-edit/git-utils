#!/bin/bash
# Regenerates spec/fixtures/sha256.git, a repository that uses Git's SHA-256
# object format. Needs Git 2.29 or later.
#
# History (author and commit dates are fixed, so object IDs are stable):
#
#   C1 --- C2 --- C3   master (HEAD)
#     \
#      D1              refs/remotes/origin/master (upstream of master)
#
# so master is 2 ahead of and 1 behind its upstream. The working tree at C3,
# which specs write out themselves, is:
#
#   .gitignore   "ignored.txt\n"
#   a.txt        "first line\nsecond line\nthird line\n"
#   dir/b.txt    "b\n"
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT="$HERE/sha256.git"
WORK=$(mktemp -d)
trap 'command rm -rf "$WORK"' EXIT

export GIT_AUTHOR_NAME='Fixture' GIT_AUTHOR_EMAIL='fixture@example.com'
export GIT_COMMITTER_NAME='Fixture' GIT_COMMITTER_EMAIL='fixture@example.com'
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null

commit () {
  export GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1"
  git -C "$WORK" add -A
  git -C "$WORK" commit -q -m "$2"
}

git init -q --object-format=sha256 --initial-branch=master --template= "$WORK"

printf 'ignored.txt\n' > "$WORK/.gitignore"
printf 'first line\nsecond line\n' > "$WORK/a.txt"
mkdir "$WORK/dir"
printf 'b0\n' > "$WORK/dir/b.txt"
commit '2026-01-01T00:00:00Z' 'C1'

git -C "$WORK" checkout -q -b upstream
printf 'upstream\n' > "$WORK/upstream.txt"
commit '2026-01-02T00:00:00Z' 'D1'

git -C "$WORK" checkout -q master
printf 'first line\nsecond line\nthird line\n' > "$WORK/a.txt"
commit '2026-01-03T00:00:00Z' 'C2'
printf 'b\n' > "$WORK/dir/b.txt"
commit '2026-01-04T00:00:00Z' 'C3'

git -C "$WORK" update-ref refs/remotes/origin/master upstream
git -C "$WORK" branch -q -D upstream
git -C "$WORK" config remote.origin.url https://example.com/sha256.git
git -C "$WORK" config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'
git -C "$WORK" config branch.master.remote origin
git -C "$WORK" config branch.master.merge refs/heads/master
# `git init` records these on case-insensitive or macOS filesystems. Drop them
# so the fixture behaves the same on every platform.
git -C "$WORK" config --unset core.ignorecase || true
git -C "$WORK" config --unset core.precomposeunicode || true

command rm -rf "$WORK/.git/logs" "$WORK/.git/COMMIT_EDITMSG" "$WORK/.git/ORIG_HEAD"
command rm -rf "$OUT"
command cp -R "$WORK/.git" "$OUT"

echo "master:        $(git -C "$WORK" rev-parse master)"
echo "origin/master: $(git -C "$WORK" rev-parse origin/master)"
git -C "$WORK" rev-list --left-right --count master...origin/master
