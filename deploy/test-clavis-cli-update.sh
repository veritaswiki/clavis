#!/usr/bin/env bash
# ==============================================================================
# Offline Sandbox Deterministic Test Suite for deploy/clavis-cli-update.sh
#
# Runs entirely inside an isolated /tmp sandbox (auto-cleaned on EXIT).
# Requires no network access and never touches $HOME or systemd user units.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPDATER="${SCRIPT_DIR}/clavis-cli-update.sh"

if [[ ! -x "$UPDATER" ]]; then
  printf 'ERROR: updater script not found or not executable: %s\n' "$UPDATER" >&2
  exit 1
fi

SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/clavis-cli-update-test.XXXXXX")"
cleanup() {
  rm -rf "$SANDBOX"
}
trap cleanup EXIT

INSTALL_DIR="${SANDBOX}/install"
BIN_DIR="${SANDBOX}/bin"
BUNDLES_DIR="${SANDBOX}/bundles"
mkdir -p "$BUNDLES_DIR"

PASS_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS %02d] %s\n' "$PASS_COUNT" "$*"
}

fail() {
  printf '[FAIL] %s\n' "$*" >&2
  exit 1
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$expected" != "$actual" ]]; then
    fail "${label}: expected '${expected}', got '${actual}'"
  fi
}

# Helper: build a realistic ESM Node bundle (dist/bin.js or package/dist/bin.js)
make_esm_bundle() {
  local ver="$1"
  local layout="$2"      # "flat" or "npm-pack"
  local exit_code="$3"   # 0 for healthy, 1 for broken
  local out_tar="$4"
  local work="${SANDBOX}/build-${ver}-${RANDOM}"
  local root="$work"
  if [[ "$layout" == "npm-pack" ]]; then
    root="${work}/package"
  fi
  mkdir -p "${root}/dist"

  cat <<PKG > "${root}/package.json"
{
  "name": "clavis-cli",
  "version": "${ver}",
  "type": "module",
  "bin": { "clavis": "dist/bin.js" }
}
PKG

  cat <<CHUNK > "${root}/dist/version-chunk.js"
export const VERSION = "${ver}";
export const EXIT_CODE = ${exit_code};
CHUNK

  cat <<'BIN' > "${root}/dist/bin.js"
#!/usr/bin/env node
import { VERSION, EXIT_CODE } from "./version-chunk.js";
if (EXIT_CODE !== 0) {
  process.stderr.write("corrupted clavis bundle\n");
  process.exit(EXIT_CODE);
}
if (process.argv.includes("--version")) {
  process.stdout.write(`${VERSION}\n`);
  process.exit(0);
}
process.stdout.write(`clavis ${VERSION}\n`);
BIN
  chmod 0755 "${root}/dist/bin.js"

  if [[ "$layout" == "npm-pack" ]]; then
    tar -czf "$out_tar" -C "$work" package
  else
    tar -czf "$out_tar" -C "$work" package.json dist
  fi
  (cd "$(dirname "$out_tar")" && sha256sum "$(basename "$out_tar")" > "${out_tar}.sha256")
  rm -rf "$work"
}

# 1. --help and --dry-run (zero filesystem mutation)
"$UPDATER" --help >/dev/null
BUNDLE_025="${BUNDLES_DIR}/clavis-cli-0.2.5.tar.gz"
make_esm_bundle "0.2.5" "flat" 0 "$BUNDLE_025"

"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_025" \
  --sha256-file "${BUNDLE_025}.sha256" \
  --dry-run >/dev/null

[[ ! -e "$INSTALL_DIR" ]] || fail "dry-run must not create install-dir"
[[ ! -e "$BIN_DIR" ]] || fail "dry-run must not create bin-dir"
pass "--help and --dry-run perform validation with zero filesystem mutation"

# 2. First-time install (also exercises version auto-inference from bundle filename)
"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_025" \
  --sha256-file "${BUNDLE_025}.sha256" \
  --keep 3 >/dev/null

assert_eq "0.2.5" "$("${BIN_DIR}/clavis" --version)" "initial install version"
assert_eq "${INSTALL_DIR}/releases/0.2.5" "$(readlink -f "${INSTALL_DIR}/current")" "current symlink target"
[[ -L "${BIN_DIR}/clavis" ]] || fail "bin/clavis must be a symlink"
pass "first-time isolated install switches current & bin/clavis atomically and passes --version smoke test"

# 3. Same-version idempotent skip + --force reinstall
touch "${INSTALL_DIR}/releases/0.2.5/.idempotent-marker"
skip_out="$("$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_025" \
  --sha256-file "${BUNDLE_025}.sha256" \
  --version 0.2.5)"
[[ -f "${INSTALL_DIR}/releases/0.2.5/.idempotent-marker" ]] || fail "idempotent skip should not re-extract release"
[[ "$skip_out" == *"skipping (idempotent)"* ]] || fail "expected idempotent skip message"

"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_025" \
  --sha256-file "${BUNDLE_025}.sha256" \
  --version 0.2.5 \
  --force >/dev/null
[[ ! -f "${INSTALL_DIR}/releases/0.2.5/.idempotent-marker" ]] || fail "--force should re-extract release"
assert_eq "0.2.5" "$("${BIN_DIR}/clavis" --version)" "post-force version"
pass "same-version idempotent skip preserves immutable release and --force reinstalls cleanly"

# 4. Incremental upgrade (0.2.5 -> 0.2.6 using npm-pack package/dist/bin.js layout + bare 64-hex sha256)
BUNDLE_026="${BUNDLES_DIR}/clavis-cli-0.2.6.tgz"
make_esm_bundle "0.2.6" "npm-pack" 0 "$BUNDLE_026"
BARE_SHA_026="${BUNDLES_DIR}/bare-0.2.6.sha256"
awk '{print $1}' "${BUNDLE_026}.sha256" > "$BARE_SHA_026"

"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_026" \
  --sha256-file "$BARE_SHA_026" \
  --version 0.2.6 \
  --keep 3 >/dev/null

assert_eq "0.2.6" "$("${BIN_DIR}/clavis" --version)" "upgraded version"
assert_eq "${INSTALL_DIR}/releases/0.2.6" "$(readlink -f "${INSTALL_DIR}/current")" "upgraded current symlink"
assert_eq "0.2.5" "$(tr -d '[:space:]' < "${INSTALL_DIR}/previous_version")" "recorded previous_version"
pass "incremental upgrade 0.2.5 -> 0.2.6 (npm-pack layout) updates symlinks and records previous_version"

# 5. Tampered SHA-256 & malformed checksum fail-closed
TAMPERED_SHA="${BUNDLES_DIR}/tampered.sha256"
printf '0000000000000000000000000000000000000000000000000000000000000000  clavis-cli-0.2.6.tgz\n' > "$TAMPERED_SHA"
if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_026" \
  --sha256-file "$TAMPERED_SHA" \
  --version 0.2.6-tampered >/dev/null 2>&1; then
  fail "tampered SHA-256 must fail-closed"
fi

MALFORMED_SHA="${BUNDLES_DIR}/malformed.sha256"
printf 'not-a-valid-64-hex-checksum  clavis-cli-0.2.6.tgz\n' > "$MALFORMED_SHA"
if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_026" \
  --sha256-file "$MALFORMED_SHA" \
  --version 0.2.6-malformed >/dev/null 2>&1; then
  fail "malformed non-64-hex SHA-256 must fail-closed"
fi
assert_eq "0.2.6" "$("${BIN_DIR}/clavis" --version)" "version unchanged after SHA-256 rejection"
pass "tampered and malformed SHA-256 checksums fail-closed without mutating active release"

# 6. Tar path-traversal & symlink escape fail-closed
TRAVERSAL_TAR="${BUNDLES_DIR}/clavis-cli-0.2.7-traversal.tar.gz"
python3 - "$TRAVERSAL_TAR" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    data = b"pwned\n"
    info = tarfile.TarInfo(name="../escaped.txt")
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))
PY
(cd "$BUNDLES_DIR" && sha256sum "$(basename "$TRAVERSAL_TAR")" > "${TRAVERSAL_TAR}.sha256")
if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$TRAVERSAL_TAR" \
  --sha256-file "${TRAVERSAL_TAR}.sha256" \
  --version 0.2.7-traversal >/dev/null 2>&1; then
  fail "tar path traversal archive must fail-closed"
fi
[[ ! -e "${INSTALL_DIR}/escaped.txt" ]] || fail "path traversal wrote outside staging dir"

SYMLINK_TAR="${BUNDLES_DIR}/clavis-cli-0.2.7-symlink.tar.gz"
python3 - "$SYMLINK_TAR" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    info = tarfile.TarInfo(name="evil-link")
    info.type = tarfile.SYMTYPE
    info.linkname = "/etc/passwd"
    tf.addfile(info)
PY
(cd "$BUNDLES_DIR" && sha256sum "$(basename "$SYMLINK_TAR")" > "${SYMLINK_TAR}.sha256")
if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$SYMLINK_TAR" \
  --sha256-file "${SYMLINK_TAR}.sha256" \
  --version 0.2.7-symlink >/dev/null 2>&1; then
  fail "tar symlink archive must fail-closed"
fi
assert_eq "0.2.6" "$("${BIN_DIR}/clavis" --version)" "version unchanged after tar security rejection"
pass "tar path-traversal (../) and symlink-escape archives rejected fail-closed before extraction"

# 7. Corrupted binary smoke-test failure triggers automatic atomic rollback
BUNDLE_027_BROKEN="${BUNDLES_DIR}/clavis-cli-0.2.7.tar.gz"
make_esm_bundle "0.2.7" "flat" 1 "$BUNDLE_027_BROKEN"

if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_027_BROKEN" \
  --sha256-file "${BUNDLE_027_BROKEN}.sha256" \
  --version 0.2.7 \
  --keep 3 >/dev/null 2>&1; then
  fail "corrupted binary upgrade must fail smoke test"
fi

assert_eq "0.2.6" "$("${BIN_DIR}/clavis" --version)" "auto-rolled-back version"
assert_eq "${INSTALL_DIR}/releases/0.2.6" "$(readlink -f "${INSTALL_DIR}/current")" "auto-rolled-back current symlink"
[[ ! -d "${INSTALL_DIR}/releases/0.2.7" ]] || fail "broken release dir 0.2.7 must be cleaned up after auto-rollback"
assert_eq "0.2.5" "$(tr -d '[:space:]' < "${INSTALL_DIR}/previous_version")" "previous_version must remain intact after failed upgrade"
pass "corrupted binary smoke-test failure triggers automatic atomic rollback to 0.2.6 and removes broken release"

# 8. Manual --rollback (0.2.6 -> 0.2.5)
"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --rollback >/dev/null
assert_eq "0.2.5" "$("${BIN_DIR}/clavis" --version)" "manual rollback version"
assert_eq "${INSTALL_DIR}/releases/0.2.5" "$(readlink -f "${INSTALL_DIR}/current")" "manual rollback current symlink"
pass "manual --rollback switches atomically back to 0.2.5 and passes smoke test"

# 9. --keep 2 retention pruning across multiple upgrades (0.2.5 -> 0.2.8 -> 0.2.9)
BUNDLE_028="${BUNDLES_DIR}/clavis-cli-0.2.8.tar.gz"
BUNDLE_029="${BUNDLES_DIR}/clavis-cli-0.2.9.tar.gz"
make_esm_bundle "0.2.8" "flat" 0 "$BUNDLE_028"
make_esm_bundle "0.2.9" "flat" 0 "$BUNDLE_029"

"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_028" \
  --sha256-file "${BUNDLE_028}.sha256" \
  --version 0.2.8 \
  --keep 2 >/dev/null

"$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_029" \
  --sha256-file "${BUNDLE_029}.sha256" \
  --version 0.2.9 \
  --keep 2 >/dev/null

assert_eq "0.2.9" "$("${BIN_DIR}/clavis" --version)" "post-pruning active version"
remaining_count="$(find "${INSTALL_DIR}/releases" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d '[:space:]')"
assert_eq "2" "$remaining_count" "remaining release count with --keep 2"
[[ -d "${INSTALL_DIR}/releases/0.2.9" ]] || fail "active release 0.2.9 must be retained"
[[ -d "${INSTALL_DIR}/releases/0.2.8" ]] || fail "previous release 0.2.8 must be retained"
[[ ! -d "${INSTALL_DIR}/releases/0.2.5" && ! -d "${INSTALL_DIR}/releases/0.2.6" ]] || fail "older releases must be pruned"
pass "--keep 2 retains active (0.2.9) and previous (0.2.8) while pruning older releases"

# 10. flock concurrency mutual exclusion
exec 8>"${INSTALL_DIR}/.update.lock"
flock -n 8 || fail "test harness could not acquire lock"
if "$UPDATER" \
  --install-dir "$INSTALL_DIR" \
  --bin-dir "$BIN_DIR" \
  --local-bundle "$BUNDLE_029" \
  --sha256-file "${BUNDLE_029}.sha256" \
  --version 0.2.9 \
  --force >/dev/null 2>&1; then
  fail "concurrent invocation must fail-fast when flock is held"
fi
flock -u 8
exec 8>&-
pass "flock mutual exclusion rejects concurrent updater invocation"

printf '\nALL %d OFFLINE SANDBOX TESTS PASSED (sandbox %s will auto-clean on exit)\n' "$PASS_COUNT" "$SANDBOX"
