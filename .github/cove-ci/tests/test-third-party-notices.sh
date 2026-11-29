#!/usr/bin/env bash
# test-third-party-notices.sh -- the notices writer's licence-expression reading
# and its list of crates with native code, without cargo-about, a toolchain or
# a build. It runs the writer's own `satisfied` and reads its NATIVE_CODE table.
#
# What it guards: v55's Cargo.lock has rustix 1.1.6 and linux-raw-sys 0.12.1,
# both 'Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT'. A writer that
# refuses WITH stops the whole release build (v55.0-cove.1's GitHub run did).
#
# Usage: bash .github/cove-ci/tests/test-third-party-notices.sh   (exit 0: all passed)
set -uo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WRITER="$(cd "$HERE/.." && pwd)/third-party-notices.py"
[ -r "$WRITER" ] || { echo "test-third-party-notices: no $WRITER" >&2; exit 93; }
T=$(mktemp -d) || exit 93
trap 'rm -rf -- "$T"' EXIT

cat >"$T/check.py" <<'PY'
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("notices", sys.argv[1])
n = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n)

passed = failed = 0


def ok(name, cond):
    """cond is a function, so a writer that raises fails this case, not the run."""
    global passed, failed
    try:
        good = cond()
    except Exception as error:
        print(f"FAIL {name} ({type(error).__name__}: {error})")
        failed += 1
        return
    if good:
        passed += 1
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name}")


def refuses(expression, have):
    try:
        n.satisfied(expression, have)
    except ValueError:
        return True
    return False


LLVM = "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
ok("WITH: a plain alternative that is held meets it", lambda: n.satisfied(LLVM, {"MIT"}))
ok("WITH: the Apache-2.0 alternative meets it", lambda: n.satisfied(LLVM, {"Apache-2.0"}))
ok("WITH: with no alternative held it is not met", lambda: not n.satisfied(LLVM, {"BSD-3-Clause"}))
ok("WITH: a bare Apache-2.0 never meets 'Apache-2.0 WITH LLVM-exception'",
   lambda: not n.satisfied("Apache-2.0 WITH LLVM-exception", {"Apache-2.0"}))
ok("WITH: the exact 'A WITH B' id meets it",
   lambda: n.satisfied("Apache-2.0 WITH LLVM-exception", {"Apache-2.0 WITH LLVM-exception"}))
ok("WITH: inside brackets and an AND",
   lambda: n.satisfied("MIT AND (Apache-2.0 WITH LLVM-exception OR ISC)", {"MIT", "ISC"}))
ok("plain: 'MIT OR Apache-2.0' with MIT", lambda: n.satisfied("MIT OR Apache-2.0", {"MIT"}))
ok("plain: 'MIT AND ISC' needs both", lambda: not n.satisfied("MIT AND ISC", {"MIT"}))
ok("plain: '/' is OR", lambda: n.satisfied("MIT/Apache-2.0", {"Apache-2.0"}))
for bad in ("WITH MIT", "MIT WITH", "MIT WITH WITH X", "MIT WITH A WITH B", "(WITH X)", "MIT WITH )", "MIT WITH OR ISC", ""):
    ok(f"refused, not guessed: {bad!r}", lambda bad=bad: refuses(bad, {"MIT"}))

for name, version in (("linux-raw-sys", "0.12.1"), ("signal-hook", "0.4.6"), ("signal-hook", "0.4.5")):
    ok(f"NATIVE_CODE lists {name} {version}",
       lambda name=name, version=version: any(e[0] == version for e in n.NATIVE_CODE.get(name, ())))

print(f"passed {passed}, failed {failed}")
sys.exit(1 if failed else 0)
PY
python3 -I "$T/check.py" "$WRITER"
