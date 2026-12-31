#!/usr/bin/env bash
# test-release-workflow.sh -- cove-release.yml's triggers and its check of the
# previous release's checkpoint attestation, without GitHub.
#
# Reads the workflow with python3's yaml. Checks that only a v*-cove.* tag push
# and workflow_dispatch start it, and that every gh attestation verify pins
# the signer workflow, a GitHub-hosted runner and a source ref, and every one
# that decides pins the source and signer digest. Then runs the smoke job's
# "Fetch the previous release's checkpoint" step against a temp repo (GitHub's
# URL rewritten to it) and a stub gh whose one attestation has a given source
# ref and digest: the push shape and the dispatch shape pass, anything else
# fails. A refused case also has to have reached gh attestation verify and the
# step's own refusal text, so a step that stops earlier (a missing helper, a
# failed fetch) is not counted as a refusal.
#
# The release job's notes step is run the same way, against tags made in that
# temp repo: the notes are the tag's message without its title line and
# signature block, then the attestation line, whatever the message holds, and
# the Create the Release step hands them to gh as a file.
#
# Usage: bash .github/cove-ci/tests/test-release-workflow.sh   (exit 0: all passed)
set -uo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
WF="$ROOT/.github/workflows/cove-release.yml"
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export HOME="$T/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$T/home/.gitconfig"
mkdir -p "$HOME"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

pass=0 failed=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failed=$((failed + 1)); echo "FAIL $1"; shift; printf '     %s\n' "$@"; }

# --- static checks -----------------------------------------------------------
STEP="$T/step.sh" NOTES_STEP="$T/notes-step.sh" CREATE_STEP="$T/create-step.sh"
if out=$(python3 -I - "$WF" "$STEP" "$NOTES_STEP" "$CREATE_STEP" <<'EOF' 2>&1
import re, sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
on = wf.get("on", wf.get(True))
errs = []
if sorted(on) != ["push", "workflow_dispatch"]:
    errs.append(f"triggers are {sorted(on)}, not push and workflow_dispatch")
if on["push"] != {"tags": ["v*-cove.*"]}:
    errs.append(f"push trigger is {on['push']}, not tags: [v*-cove.*]")
if "ci-test" in yaml.safe_dump(on):
    errs.append("a trigger names ci-test")
if wf.get("permissions") != {}:
    errs.append("workflow-level permissions are not {}")
for name, job in wf["jobs"].items():
    perms = job.get("permissions") or {}
    writes = sorted(k for k, v in perms.items() if v == "write")
    if writes and name != "release":
        errs.append(f"job {name} holds {writes}")
rel = wf["jobs"]["release"]["if"]
if "startsWith(github.ref, 'refs/tags/v')" not in rel or "startsWith(inputs.tag, 'v')" not in rel:
    errs.append(f"release job condition is {rel!r}")
step = [s for s in wf["jobs"]["smoke"]["steps"] if s.get("name") == "Fetch the previous release's checkpoint"]
if len(step) != 1:
    errs.append("no single smoke step fetching the previous checkpoint")
else:
    run = step[0]["run"]
    open(sys.argv[2], "w").write(run)
    joined = re.sub(r"\\\n\s*", " ", run)
    pin = re.search(r"pin=\(([^)]*)\)", joined, re.S)
    pin = pin.group(1) if pin else ""
    for flag in ("--repo", "--signer-workflow", "--deny-self-hosted-runners"):
        if flag not in pin:
            errs.append(f"pin lacks {flag}")
    if '.github/workflows/cove-release.yml"' not in pin:
        errs.append("pin's --signer-workflow is not this workflow")
    calls = [l for l in joined.splitlines() if "gh attestation verify" in l]
    if len(calls) < 2:
        errs.append(f"{len(calls)} gh attestation verify calls")
    for c in calls:
        if '"${pin[@]}"' not in c or "--source-ref" not in c:
            errs.append(f"unpinned call: {c.strip()}")
        if "--format json" not in c and not ("--source-digest" in c and "--signer-digest" in c):
            errs.append(f"call without both digests: {c.strip()}")
steps = wf["jobs"]["release"]["steps"]
names = [s.get("name") for s in steps]
notes = [s for s in steps if s.get("name") == "Write the Release's notes from the tag's message"]
create = [s for s in steps if s.get("name") == "Create the Release"]
if len(notes) != 1 or len(create) != 1:
    errs.append("the release job lacks a single notes step or a single Create the Release step")
else:
    open(sys.argv[3], "w").write(notes[0]["run"])
    open(sys.argv[4], "w").write(create[0]["run"])
    if not (names.index("Check the tag still names the built commit") < names.index(notes[0]["name"]) < names.index("Create the Release")):
        errs.append("the notes step is not between the tag check and Create the Release")
    for st in (notes[0], create[0]):
        if "${{" in st["run"]:
            errs.append(f"step {st['name']!r} puts an expression in its script")
    if "--notes-file" not in create[0]["run"] or re.search(r"--notes(?![-\w])", create[0]["run"]):
        errs.append("Create the Release does not pass its notes only as --notes-file")
text = open(sys.argv[1]).read()
other = [l for l in text.splitlines() if "ci-test" in l and "git tag -l 'ci-test-*'" not in l and not l.lstrip().startswith("#")]
if other:
    errs.append(f"ci-test outside comments and the tag drop: {other}")
print("\n".join(errs))
sys.exit(1 if errs else 0)
EOF
); then
  ok "triggers are a v*-cove.* tag push and dispatch; only release writes; every verify is pinned; notes go in as a file after the tag check"
else
  bad "static checks of cove-release.yml" "$out"
fi
[ -s "$STEP" ] && [ -s "$NOTES_STEP" ] && [ -s "$CREATE_STEP" ] || { echo "no step to run"; echo "passed $pass, failed $((failed + 1))"; exit 1; }

# --- the step, run --------------------------------------------------------------
# History: c0 - c1 (tag v54.1-cove.5) - c2 (cove-patches-v54.1); c3 on c1 off the
# branch, with tag v54.1-cove.7 on c3 (a tag whose commit is not on the branch).
R="$T/gh-repo"
g() { git -C "$R" -c commit.gpgsign=false -c tag.gpgsign=false -c user.name=t -c user.email=t@t "$@"; }
git init -q -b cove-patches-v54.1 "$R"
step_commit() { echo "$1" > "$R/f"; g add f; g commit -q -m "c$1"; g rev-parse HEAD; }
c0=$(step_commit 0)
c1=$(step_commit 1)
g tag -a -m v54.1-cove.5 v54.1-cove.5
c2=$(step_commit 2)
g checkout -q -b other "$c1"; echo 3 > "$R/f"; g commit -q -am c3; c3=$(g rev-parse HEAD)
g tag -a -m v54.1-cove.7 v54.1-cove.7
g checkout -q cove-patches-v54.1
git config --global url."file://$R".insteadOf "https://github.com/runcove/cloud-hypervisor.git"

# The stub gh: one release below (REL_TAG), its checkpoint, and one attestation whose
# certificate has source ref ATT_REF and source and signer digest ATT_DIGEST.
mkdir -p "$T/bin" "$T/assets"
printf 'checkpoint\n' > "$T/assets/ch-smoke-checkpoint.tar.gz"
(cd "$T/assets" && sha256sum ch-smoke-checkpoint.tar.gz > ch-smoke-checkpoint.tar.gz.sha256)
cat > "$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "gh $*" >> "$GH_LOG"
case "$1 $2" in
  "release list") echo "$REL_TAG"; exit 0 ;;
  "release view") printf '%s\n' ch-smoke-checkpoint.tar.gz ch-smoke-checkpoint.tar.gz.sha256; exit 0 ;;
  "release download")
    shift 3; dir=''
    while [ $# -gt 0 ]; do case "$1" in --dir) dir=$2; shift 2 ;; *) shift ;; esac; done
    cp "$ASSETS"/* "$dir"/; exit 0 ;;
  "release create")
    shift 2; file=''
    while [ $# -gt 0 ]; do case "$1" in --notes-file) file=$2; shift 2 ;; *) shift ;; esac; done
    [ -n "$file" ] && cp "$file" "$NOTES_OUT"; exit 0 ;;
  "attestation verify")
    shift 3; json=false
    while [ $# -gt 0 ]; do
      case "$1" in
        --repo) [ "$2" = runcove/cloud-hypervisor ] || exit 1; shift 2 ;;
        --signer-workflow) [ "$2" = runcove/cloud-hypervisor/.github/workflows/cove-release.yml ] || exit 1; shift 2 ;;
        --source-ref) [ "$2" = "$ATT_REF" ] || { echo "ref mismatch" >&2; exit 1; }; shift 2 ;;
        --source-digest|--signer-digest) [ "$2" = "$ATT_DIGEST" ] || { echo "digest mismatch" >&2; exit 1; }; shift 2 ;;
        --deny-self-hosted-runners) shift ;;
        --format) json=true; shift 2 ;;
        --jq) shift 2 ;;
        *) echo "unknown $1" >&2; exit 2 ;;
      esac
    done
    if $json; then echo "$ATT_DIGEST"; fi
    exit 0 ;;
esac
exit 2
EOF
chmod +x "$T/bin/gh"

# case NAME WANT(pass|fail) ATT_REF ATT_DIGEST [RELEASE_TAGS [VERSION [PREVIOUS]]]
# RELEASE_TAGS is what gh release list returns (newline-separated); PREVIOUS,
# if given, is the release the step must pick and wake.
run_case() {
  local name=$1 want=$2 d="$T/case-$1" rel=${5:-v54.1-cove.5} ver=${6:-v54.1-cove.6} prev=${7:-}
  mkdir -p "$d/rt/smoke/in" "$d/wd"
  ln -s "$ROOT" "$d/wd/src"
  local rc=0
  (cd "$d/wd" && env PATH="$T/bin:$PATH" GH_LOG="$d/gh.log" ASSETS="$T/assets" ATT_REF="$3" ATT_DIGEST="$4" \
    REL_TAG="$rel" VERSION="$ver" GH_TOKEN=x GH_REPO=runcove/cloud-hypervisor GITHUB_REPOSITORY=runcove/cloud-hypervisor \
    RUNNER_TEMP="$d/rt" bash -e "$STEP") > "$d/out" 2>&1 || rc=$?
  local got=fail
  [ "$rc" = 0 ] && [ -f "$d/rt/smoke/in/previous.tar.gz" ] && got=pass
  local unpinned
  unpinned=$(grep '^gh attestation verify' "$d/gh.log" | grep -v -- '--deny-self-hosted-runners' || true)
  # A refusal counts only if the stub gh was asked to verify an attestation and
  # the step then said it found none it accepts.
  local why=''
  if [ -n "$prev" ]; then
    grep -qF "step 5 will wake $prev's checkpoint" "$d/out" || why="the step did not pick $prev as the previous release"
  fi
  if [ "$want" = fail ]; then
    grep -q '^gh attestation verify' "$d/gh.log" 2>/dev/null || why="the stub gh was never asked to verify an attestation"
    grep -qF "has no attestation from its tag's push or its branch's dispatch" "$d/out" || why="${why:+$why; }the step did not end in its attestation refusal"
  fi
  if [ "$got" = "$want" ] && [ -z "$unpinned" ] && [ -z "$why" ]; then
    ok "$name: $want"
  else
    bad "$name: want $want, got $got (rc $rc)" "$(tail -n 8 "$d/out")" ${why:+"not as expected: $why"} ${unpinned:+"unpinned: $unpinned"}
  fi
}

run_case push-shape            pass refs/tags/v54.1-cove.5      "$c1"
run_case dispatch-shape        pass refs/heads/cove-patches-v54.1 "$c2"
run_case dispatch-at-tag       pass refs/heads/cove-patches-v54.1 "$c1"
run_case tag-ref-other-digest  fail refs/tags/v54.1-cove.5      "$c2"
run_case other-branch          fail refs/heads/other            "$c3"
run_case other-ref-tag-digest  fail refs/heads/other            "$c1"
run_case dispatch-off-branch   fail refs/heads/cove-patches-v54.1 "$c3"
run_case dispatch-before-tag   fail refs/heads/cove-patches-v54.1 "$c0"
run_case other-tag             fail refs/tags/ci-test-1         "$c1"
# A push-shape attestation for a tag whose commit is not on the release branch.
run_case push-shape-off-branch fail refs/tags/v54.1-cove.7      "$c3" v54.1-cove.7 v54.1-cove.8
# The previous release is on another patch line: v55.0-cove.1 is the first
# release of its line, the newest release below it is v54.1-cove.5, and the
# step takes that one (not the older v54.1-cove.4, not the higher
# v55.0-cove.2) and checks its attestation against its own line's branch
# (cove-patches-v54.1, the only branch the temp repo has).
run_case previous-on-other-line pass refs/tags/v54.1-cove.5     "$c1" \
  $'v54.1-cove.4\nv54.1-cove.5\nv55.0-cove.2' v55.0-cove.1 v54.1-cove.5

# --- the Release's notes -----------------------------------------------------
# Tags in the temp repo, all on c2. --cleanup=verbatim keeps the message as
# written, and a PGP block written into it is the bytes a signed tag has.
ATT='Both binaries and the smoke checkpoint carry a build provenance attestation: gh attestation verify FILE --repo runcove/cloud-hypervisor'
SIG='-----BEGIN PGP SIGNATURE-----

iHUEABYKAB0WIQR6Z8J7wt0G/lu2PzTswYy4niAiIQUCawwvjQAKCRDswYy4niAi
IZc7AQDoDicVZMGb7gfQbzOMcLBQiZLfJgRSAJiEn9AWfd9OIgEAhBkSX4iR1bQo
=WCf8
-----END PGP SIGNATURE-----'
mktag() { printf '%s\n' "$2" > "$T/msg-$1"; g tag -a --cleanup=verbatim -F "$T/msg-$1" "$1" "${3:-$c2}"; }
ADVISORY='Hardening: migration worker seccomp filter (low severity).
In v55.0-cove.3 and earlier, the filter allowed any ioctl request.
Impact: none on its own.

Credit: the runcove security office.

Also: the boot test gets busybox from a pinned package (CI only).'
# shellcheck disable=SC2016  # the dollar signs are the point
METAS='Quotes " and '"'"', a `backtick`, $(touch "$SENTINEL"), ${HOME}, $HOME, \n, \\, %s, !!
-n
--notes pwned
; touch "$SENTINEL" #
 indented	tab line'
mktag v55.0-cove.91 "cloud-hypervisor v55.0-cove.91

$ADVISORY
$SIG"
mktag v55.0-cove.92 "cloud-hypervisor v55.0-cove.92
$SIG"
mktag v55.0-cove.93 "cloud-hypervisor v55.0-cove.93

$METAS
$SIG"
mktag v55.0-cove.94 "cloud-hypervisor v55.0-cove.94"
g tag v55.0-cove.95 "$c2"                      # lightweight
mktag v55.0-cove.96 "cloud-hypervisor v55.0-cove.96

Advice." "$c1"                                  # names c1, not the built c2

# notes_case NAME TAG BUILT_SHA EXPECTED_BODY(or the word REFUSE) [REFUSAL_TEXT]
# Runs the notes step for TAG, then compares release-notes.md with EXPECTED_BODY,
# a blank line and the attestation line (or the attestation line alone when
# EXPECTED_BODY is empty). A refused case must say REFUSAL_TEXT and leave no
# notes file.
notes_case() {
  local name=$1 tag=$2 sha=$3 want=$4 said=${5:-} d="$T/notes-$1" rc=0
  mkdir -p "$d/rt"
  (cd "$d" && env PATH="$T/bin:$PATH" SENTINEL="$d/pwned" TAG="$tag" FORK_SHA="$sha" \
    GITHUB_REPOSITORY=runcove/cloud-hypervisor RUNNER_TEMP="$d/rt" bash -e "$NOTES_STEP") > "$d/out" 2>&1 || rc=$?
  local expect="$d/expect" why=''
  if [ "$want" = REFUSE ]; then
    [ "$rc" != 0 ] || why="the step passed"
    [ ! -e "$d/rt/release-notes.md" ] || why="${why:+$why; }it left a notes file"
    grep -qF "$said" "$d/out" || why="${why:+$why; }it did not say: $said"
  else
    if [ -n "$want" ]; then printf '%s\n\n%s\n' "$want" "$ATT" > "$expect"; else printf '%s\n' "$ATT" > "$expect"; fi
    [ "$rc" = 0 ] || why="rc $rc"
    cmp -s "$expect" "$d/rt/release-notes.md" || why="${why:+$why; }notes differ from the expected text"
  fi
  [ ! -e "$d/pwned" ] || why="${why:+$why; }the tag text ran a command"
  if [ -z "$why" ]; then
    ok "notes $name"
  else
    bad "notes $name: $why" "$(tail -n 5 "$d/out")" "$(cat "$d/rt/release-notes.md" 2>/dev/null | head -n 20)"
  fi
}

notes_case advisory-body        v55.0-cove.91 "$c2" "$ADVISORY"
notes_case empty-body           v55.0-cove.94 "$c2" ''
notes_case metacharacters       v55.0-cove.93 "$c2" "$METAS"
# The title line and the signature block are not in the notes, whatever the body.
notes_case signature-title-gone v55.0-cove.92 "$c2" ''
notes_case lightweight-tag      v55.0-cove.95 "$c2" REFUSE "is not an annotated tag"
notes_case tag-names-other-commit v55.0-cove.96 "$c2" REFUSE "now names $c1, but $c2 was built"

# The Create the Release step hands gh the notes as a file, and the file
# is what the notes step wrote for a tag whose text is all metacharacters.
d="$T/create"; mkdir -p "$d/out" "$d/smoke"
for f in SHA256SUMS cloud-hypervisor-static-x86_64 cloud-hypervisor-static-aarch64 BUILDINFO THIRD-PARTY-NOTICES.txt; do : > "$d/out/$f"; done
: > "$d/smoke/ch-smoke-checkpoint.tar.gz"; : > "$d/smoke/ch-smoke-checkpoint.tar.gz.sha256"
rc=0
(cd "$d/out" && env PATH="$T/bin:$PATH" GH_LOG="$d/gh.log" NOTES_OUT="$d/gh-notes" GH_TOKEN=x GH_REPO=runcove/cloud-hypervisor \
  TAG=v55.0-cove.93 RUNNER_TEMP="$T/notes-metacharacters/rt" bash -e "$CREATE_STEP") > "$d/out.log" 2>&1 || rc=$?
if [ "$rc" = 0 ] && cmp -s "$T/notes-metacharacters/rt/release-notes.md" "$d/gh-notes" \
   && grep -q -- '--verify-tag' "$d/gh.log" && ! grep -qF 'touch' "$d/gh.log"; then
  ok "Create the Release passes the notes as --notes-file, and no tag text is on gh's command line"
else
  bad "Create the Release's notes" "rc $rc" "$(cat "$d/gh.log" 2>/dev/null)" "$(tail -n 5 "$d/out.log")"
fi

# The count of cases this file runs. A case deleted (or added without raising
# this) makes the run fail, so a missing case cannot go unnoticed.
EXPECTED_CASES=19
ran=$((pass + failed))
echo "passed $pass, failed $failed (ran $ran of $EXPECTED_CASES expected cases)"
if [ "$ran" -ne "$EXPECTED_CASES" ]; then
  echo "FAIL ran $ran cases, expected $EXPECTED_CASES: a case was removed or added without updating EXPECTED_CASES"
  exit 1
fi
[ "$failed" -eq 0 ]
