#!/usr/bin/env bash
# verify-release-tag.sh <fork checkout> -- the release run's check that the release tag on HEAD was signed by the release key.
#
# WHY. release-or-not.sh decides "this is a release" from a tag name pointing at HEAD (version.sh --is-release), which anyone
# who can push a vX.Y.Z-cove.N tag to the fork can satisfy. The release run therefore verifies, before it builds or publishes
# anything, that every release tag on HEAD is an annotated tag object, that it points at HEAD's commit, and that its signature
# is a good one by the release key. This is the same test release-cut.sh applies to the tag it has just made (its step 5), read
# the same way: gpg's machine-readable status lines, exactly one VALIDSIG whose PRIMARY key is the pinned fingerprint, a GOODSIG,
# and no sign of a bad, expired, revoked, unknown or errored signature. Exit 0 from git verify-tag alone is never believed.
#
# WHAT IT TRUSTS, and where it reads it. Both come from the checkout this file lives in (runcove main's copy in the forge's release
# run, never the fork tree being built): the pinned fingerprint is RELEASE_TAG_SIGNING_FPR in release-cut.sh beside this file (one
# place, so the two cannot drift), and the public key is .forgejo/warpgate-release-signing-key.asc (a test pins its primary
# fingerprint to that constant).
#
# THE GITHUB RELEASE RUN uses a byte-identical copy of this file under the fork's .github/cove-ci/ (warpgate-ci/github-copies.txt),
# where release-cut.sh is not carried. With no release-cut.sh beside it the script reads release-signing-fpr.txt (one line, the
# same constant: a test pins it to release-cut.sh's) and warpgate-release-signing-key.asc (the same bytes as the .forgejo key),
# both beside it and both copies whose sync the copy checks enforce. Everything after those two reads is the same code. There
# the check is only as strong as the tagged commit's own workflow (GitHub runs the workflow from the tagged commit), so the
# GitHub tag ruleset stays the primary control; this stops a forge-side tag that the mirror carried over. The key is imported into a throwaway GNUPGHOME that holds nothing else, so a key already in
# the runner's keyring never vouches for a tag. The fork checkout's own git config is overridden on the command line (gpg.program,
# gpg.format) and the caller's and the system's are not read.
#
# NOT DONE HERE: the release gate (release_gate.py check). That is a separate step.
#
# Exit codes: 0 every release tag on HEAD is signed by the release key; 3 REFUSED (a lightweight tag, a tag that does not point
# at HEAD, a tag object whose own `tag` header is not the ref's name, no good signature, a different signer, an expired or revoked key or signature, or no release tag on HEAD at all);
# 93 no verdict (a bad argument, the pinned fingerprint or the key file unreadable or not matching, git or version.sh gave no
# answer); 97 gpg or another tool is not installed.
set -uo pipefail
case "$-" in *x*) echo "verify-release-tag: refusing to run with xtrace" >&2; exit 93 ;; esac
refuse() { echo "verify-release-tag: REFUSED -- $1" >&2; exit 3; }
cannot() { echo "verify-release-tag: CANNOT CHECK -- $1 (exit 93)" >&2; exit 93; }
for t in git gpg grep sed mktemp head tr dirname awk; do
  command -v "$t" >/dev/null 2>&1 || { echo "verify-release-tag: $t is not installed (exit 97)" >&2; exit 97; }
done
for v in $(compgen -e); do case "$v" in GIT_*|GNUPGHOME) unset "$v" ;; esac; done

SRC="${1:-}"
[ "$#" -eq 1 ] && [ -n "$SRC" ] || cannot "usage: verify-release-tag.sh <fork checkout>"
HERE="$(cd "$(dirname "$0")" && pwd -P)"
CUT="$HERE/release-cut.sh"
if [ -e "$CUT" ] || [ -L "$CUT" ]; then
  # runcove's own layout (the forge release run): the constant in release-cut.sh and the key under .forgejo/.
  KEY="$HERE/../../.forgejo/warpgate-release-signing-key.asc"
  [ -f "$CUT" ] && [ ! -L "$CUT" ] || cannot "no release-cut.sh beside this script"
  [ -f "$KEY" ] && [ ! -L "$KEY" ] || cannot "no release signing key file at .forgejo/warpgate-release-signing-key.asc"
  fprs=$(sed -n "s/^RELEASE_TAG_SIGNING_FPR='\\([0-9A-F]\\{40\\}\\)'\$/\\1/p" "$CUT")
  [ "$(printf '%s\n' "$fprs" | grep -c .)" -eq 1 ] || cannot "release-cut.sh does not name exactly one RELEASE_TAG_SIGNING_FPR of 40 upper-case hex"
else
  # The fork's .github/cove-ci layout (the GitHub release run), where release-cut.sh is not carried: a one-line fingerprint file
  # and the key file, both byte-identical copies of runcove's (warpgate-ci/github-copies.txt). A tree with neither is "no verdict".
  FPRF="$HERE/release-signing-fpr.txt"
  KEY="$HERE/warpgate-release-signing-key.asc"
  [ -f "$FPRF" ] && [ ! -L "$FPRF" ] || cannot "neither release-cut.sh nor release-signing-fpr.txt beside this script"
  [ -f "$KEY" ] && [ ! -L "$KEY" ] || cannot "no warpgate-release-signing-key.asc beside this script"
  fprs=$(sed -n 's/^\([0-9A-F]\{40\}\)$/\1/p' "$FPRF")
  [ "$(grep -c '' "$FPRF")" -eq 1 ] && [ "$(printf '%s\n' "$fprs" | grep -c .)" -eq 1 ] || cannot "release-signing-fpr.txt is not exactly one line of 40 upper-case hex"
fi
FPR="$fprs"
git -C "$SRC" rev-parse --verify -q HEAD >/dev/null 2>&1 || cannot "$SRC is not a git checkout with a HEAD"
HEAD_SHA=$(git -C "$SRC" rev-parse --verify -q 'HEAD^{commit}') || cannot "HEAD is not a commit"

G=$(mktemp -d "${TMPDIR:-/var/tmp}/verify-release-tag.XXXXXX") || cannot "cannot make a private work directory"
chmod 700 "$G"
trap 'GNUPGHOME="$G" gpgconf --kill all >/dev/null 2>&1; rm -rf "$G"' EXIT
export GNUPGHOME="$G"
gpg --batch --quiet --import "$KEY" >/dev/null 2>&1 || cannot "the release signing key file does not import"
pubs=$(gpg --batch --with-colons --list-keys 2>/dev/null | grep -c '^pub:')
[ "$pubs" -eq 1 ] || cannot "the release signing key file holds $pubs public keys, not exactly one"
primary=$(gpg --batch --with-colons --list-keys 2>/dev/null | sed -n '/^pub:/{n;/^fpr:/{s/^fpr:::::::::\([0-9A-Fa-f]*\):.*/\1/p;q}}' | tr a-f A-F)
[ "$primary" = "$FPR" ] || cannot "the key file's primary key is ${primary:-<none>}, not the pinned $FPR"
# Read whole, then matched without a pipe: under pipefail a consumer that stops at its first match can let gpg die of SIGPIPE,
# and the failed pipeline would then skip this refusal (fail open). A listing that fails is a refusal too.
seckeys=$(gpg --batch --list-secret-keys --with-colons 2>/dev/null) || cannot "could not list the secret keys the key file imported"
case $'\n'"$seckeys" in
  *$'\n'sec:*) cannot "the release signing key file carries a secret key" ;;
esac

# git: nothing of the caller's or the system's, and the fork checkout's own config cannot choose the program or the format.
GITV=(env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -c gpg.program=gpg -c gpg.format=openpgp -C "$SRC")
# Every tag whose object peels to HEAD, however deep: `git tag --points-at` peels nested tags only from git 2.42, so on an older
# git a tag of a tag was never listed and refused as "no release tag" rather than by the check below that names it. One
# batch-check peels each ref with ^{commit}; %(rest) carries the tag name, which holds no whitespace.
refs=$("${GITV[@]}" for-each-ref --format='refs/tags/%(refname:strip=2)^{commit} %(refname:strip=2)' refs/tags) || cannot "could not list the tags"
peeled=$("${GITV[@]}" cat-file --batch-check='%(objectname) %(rest)' <<<"$refs") || cannot "could not peel the tags"
tags=$(awk -v h="$HEAD_SHA" '$1 == h && NF == 2 {print $2}' <<<"$peeled")
n=0
while IFS= read -r t; do
  [ -n "$t" ] || continue
  vrc=0; bash "$HERE/version.sh" --is-release "$t" >/dev/null 2>&1 || vrc=$?
  case "$vrc" in
    0) ;;
    1) continue ;;
    *) cannot "version.sh gave no answer for tag '$t' (exit $vrc)" ;;
  esac
  n=$((n + 1))
  [[ "$t" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-cove\.[0-9]+$ ]] || refuse "tag '$t' is not vX.Y.Z-cove.N"
  kind=$("${GITV[@]}" cat-file -t "refs/tags/$t" 2>/dev/null) || cannot "cannot read the tag $t"
  [ "$kind" = tag ] || refuse "$t is a $kind (a lightweight tag), not a signed annotated tag"
  target=$("${GITV[@]}" cat-file tag "refs/tags/$t" 2>/dev/null | sed -n '1,2p' | tr '\n' ' ')
  [[ "$target" =~ ^object\ ([0-9a-f]{40})\ type\ commit\  ]] || refuse "$t does not point straight at a commit"
  [ "${BASH_REMATCH[1]}" = "$HEAD_SHA" ] || refuse "$t points at ${BASH_REMATCH[1]}, not at HEAD $HEAD_SHA"
  # The signature covers the tag object, which names itself in its own `tag` header; the ref name is only a label anyone can
  # move. A signed old release re-pointed under a newer ref name would verify, so the header must be exactly this ref's name.
  hdr=$("${GITV[@]}" cat-file tag "refs/tags/$t" 2>/dev/null | sed '/^$/q') || cannot "cannot read the tag $t"
  [ "$(grep -c '^tag ' <<<"$hdr")" -eq 1 ] && grep -qxF "tag $t" <<<"$hdr" || refuse "the tag object under $t names itself otherwise (its own tag header is not exactly '$t')"
  vrc=0; vt=$("${GITV[@]}" verify-tag --raw "refs/tags/$t" </dev/null 2>&1) || vrc=$?
  if grep -qE '^\[GNUPG:\] (BADSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|ERRSIG|NO_PUBKEY) ' <<<"$vt"; then
    refuse "the signature on $t is bad, expired, revoked or by an unknown key"
  fi
  [ "$vrc" -eq 0 ] || refuse "the signature on $t does not verify (git verify-tag exit $vrc)"
  grep -q '^\[GNUPG:\] GOODSIG ' <<<"$vt" || refuse "the signature on $t is not a GOODSIG"
  [ "$(grep -c '^\[GNUPG:\] VALIDSIG ' <<<"$vt")" -eq 1 ] || refuse "$t does not carry exactly one valid signature"
  read -ra vf <<<"$(grep '^\[GNUPG:\] VALIDSIG ' <<<"$vt")"   # ... VALIDSIG <signing key> ... <primary key>: the last field
  signer="${vf[${#vf[@]}-1]^^}"
  [ "$signer" = "$FPR" ] || refuse "$t is signed by key ${signer:-<none>}, not by the release key $FPR"
  echo "verify-release-tag: $t is a good signature by the release key $FPR on $HEAD_SHA"
done <<<"$tags"
[ "$n" -ge 1 ] || refuse "no release tag points at HEAD, so there is nothing signed to publish"
exit 0
