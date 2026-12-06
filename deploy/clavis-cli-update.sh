#!/usr/bin/env bash
# ==============================================================================
# Clavis CLI Isolated Installer, Auto-Updater & Atomic Rollback
#
# Installs immutable versioned Clavis CLI bundles into an isolated directory
# (<install-dir>/releases/<ver>), physically decoupled from any dev checkout.
# Verifies 64-hex SHA-256 checksums and tar path safety fail-closed, switches
# `current` and `<bin-dir>/clavis` symlinks atomically, smoke-tests
# `<bin-dir>/clavis --version`, and automatically rolls back on failure.
# ==============================================================================
set -euo pipefail
umask 0077

REPO="${CLAVIS_CLI_REPO:-veritaswiki/clavis}"
INSTALL_DIR="${CLAVIS_CLI_INSTALL_DIR:-${HOME}/.local/share/clavis-cli}"
BIN_DIR="${CLAVIS_CLI_BIN_DIR:-${HOME}/.local/bin}"
LOCAL_BUNDLE=""
SHA256_FILE=""
VERSION="latest"
KEEP_RELEASES=3
DO_ROLLBACK=0
DRY_RUN=0
FORCE=0

usage() {
  cat <<'USAGE'
Usage: clavis-cli-update.sh [OPTIONS]

Options:
  --repo <owner/repo>       GitHub repository for releases (default: veritaswiki/clavis)
  --install-dir <dir>       Isolated install root (default: $HOME/.local/share/clavis-cli)
  --bin-dir <dir>           Executable symlink dir (default: $HOME/.local/bin)
  --local-bundle <path>     Install from a local .tar.gz/.tgz/.tar.zst bundle (offline)
  --sha256-file <path>      SHA-256 checksum file (fail-closed; defaults to <bundle>.sha256 or SHA256SUMS)
  --version <ver|latest>    Target release version/tag (default: latest)
  --keep <N>                Number of historical releases to retain (default: 3, min: 1)
  --rollback                Atomically roll back to the previous installed release
  --dry-run                 Validate inputs and print planned actions without mutating filesystem
  --force                   Reinstall even when target version matches active release
  -h, --help                Show this help message
USAGE
}

log() {
  printf '[clavis-cli-update] %s\n' "$*"
}

err() {
  printf '[clavis-cli-update] ERROR: %s\n' "$*" >&2
}

require_arg() {
  if [[ "$#" -lt 2 || -z "$2" ]]; then
    err "missing value for $1"
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) require_arg "$@"; REPO="$2"; shift 2 ;;
    --install-dir) require_arg "$@"; INSTALL_DIR="$2"; shift 2 ;;
    --bin-dir) require_arg "$@"; BIN_DIR="$2"; shift 2 ;;
    --local-bundle) require_arg "$@"; LOCAL_BUNDLE="$2"; shift 2 ;;
    --sha256-file) require_arg "$@"; SHA256_FILE="$2"; shift 2 ;;
    --version) require_arg "$@"; VERSION="$2"; shift 2 ;;
    --keep) require_arg "$@"; KEEP_RELEASES="$2"; shift 2 ;;
    --rollback) DO_ROLLBACK=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "unknown option: $1"; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  err "invalid --repo value (expected owner/repo): ${REPO}"
  exit 2
fi

if [[ ! "$KEEP_RELEASES" =~ ^[1-9][0-9]*$ ]]; then
  err "invalid --keep value (expected positive integer >= 1): ${KEEP_RELEASES}"
  exit 2
fi

RELEASES_DIR="${INSTALL_DIR}/releases"
CURRENT_LINK="${INSTALL_DIR}/current"
PREV_FILE="${INSTALL_DIR}/previous_version"
HISTORY_FILE="${INSTALL_DIR}/.release_history"
LOCK_FILE="${INSTALL_DIR}/.update.lock"
BIN_LINK="${BIN_DIR}/clavis"

WORK_TMP=""
STAGE_DIR=""
BACKUP_EXISTING_DIR=""

cleanup() {
  if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
  if [[ -n "$BACKUP_EXISTING_DIR" && -d "$BACKUP_EXISTING_DIR" ]]; then
    rm -rf "$BACKUP_EXISTING_DIR"
  fi
  if [[ -n "$WORK_TMP" && -d "$WORK_TMP" ]]; then
    rm -rf "$WORK_TMP"
  fi
}
trap cleanup EXIT

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

validate_version_id() {
  local ver="$1"
  if [[ -z "$ver" || ! "$ver" =~ ^v?[0-9A-Za-z._-]+$ || "$ver" == *".."* ]]; then
    err "invalid version identifier: ${ver}"
    return 1
  fi
}

current_version() {
  if [[ -L "$CURRENT_LINK" ]]; then
    local target
    target="$(readlink -f "$CURRENT_LINK" 2>/dev/null || true)"
    if [[ -n "$target" && -d "$target" ]]; then
      basename "$target"
      return 0
    fi
  fi
  printf ''
}

acquire_lock() {
  mkdir -p "$INSTALL_DIR"
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    err "another clavis-cli-update instance is already running (lock: ${LOCK_FILE})"
    exit 1
  fi
}

compute_sha256() {
  local file_path="$1"
  local out
  if command -v sha256sum >/dev/null 2>&1; then
    out="$(sha256sum "$file_path")"
  elif command -v shasum >/dev/null 2>&1; then
    out="$(shasum -a 256 "$file_path")"
  else
    err "neither sha256sum nor shasum is available"
    return 1
  fi
  printf '%s' "${out%%[[:space:]]*}"
}

verify_sha256_entry() {
  local archive_path="$1"
  local sums_path="$2"
  local allow_bare_hash="${3:-0}"
  local archive_base expected="" actual line hash fname non_empty_lines=0 bare_candidate=""

  if [[ ! -f "$sums_path" ]]; then
    err "checksum file not found (fail-closed): ${sums_path}"
    return 1
  fi

  archive_base="$(basename "$archive_path")"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    non_empty_lines=$((non_empty_lines + 1))

    hash="${line%%[[:space:]]*}"
    if [[ "$line" == "$hash" ]]; then
      bare_candidate="$hash"
      continue
    fi

    fname="${line#*"${hash}"}"
    fname="${fname#"${fname%%[![:space:]]*}"}"
    fname="${fname#\*}"
    fname="${fname#./}"
    if [[ "$fname" == "$archive_base" || "$(basename "$fname")" == "$archive_base" ]]; then
      expected="$hash"
      break
    fi
  done < "$sums_path"

  if [[ -z "$expected" && "$allow_bare_hash" -eq 1 && "$non_empty_lines" -eq 1 && -n "$bare_candidate" ]]; then
    expected="$bare_candidate"
  fi

  if [[ -z "$expected" ]]; then
    err "archive '${archive_base}' missing from checksum file (fail-closed): ${sums_path}"
    return 1
  fi
  if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
    err "malformed 64-hex SHA-256 entry for '${archive_base}' (fail-closed)"
    return 1
  fi

  actual="$(compute_sha256 "$archive_path")"
  if [[ "$(to_lower "$actual")" != "$(to_lower "$expected")" ]]; then
    err "SHA-256 mismatch for ${archive_base}: expected=${expected} actual=${actual}"
    return 1
  fi
  log "SHA-256 verified: ${archive_base}"
}

validate_tar_entries() {
  local archive_path="$1"
  local names_listing verbose_listing entry line mode_char

  case "$archive_path" in
    *.tar.zst)
      if ! command -v zstd >/dev/null 2>&1; then
        err "zstd is required to extract ${archive_path}"
        return 1
      fi
      names_listing="$(zstd -dc "$archive_path" | tar -tf -)"
      verbose_listing="$(zstd -dc "$archive_path" | tar -tvf -)"
      ;;
    *)
      names_listing="$(tar -tzf "$archive_path")"
      verbose_listing="$(tar -tvzf "$archive_path")"
      ;;
  esac

  if [[ -z "$names_listing" ]]; then
    err "archive is empty (fail-closed): ${archive_path}"
    return 1
  fi

  while IFS= read -r entry; do
    [[ -z "$entry" ]] && continue
    if [[ "$entry" == /* || "$entry" == ".." || "$entry" == ../* || "$entry" == */.. || "$entry" == */../* || "$entry" == *\\* ]]; then
      err "unsafe tar entry path rejected (fail-closed): ${entry}"
      return 1
    fi
  done <<< "$names_listing"

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    mode_char="${line:0:1}"
    if [[ "$mode_char" != "-" && "$mode_char" != "d" ]]; then
      err "unsafe non-regular tar entry type '${mode_char}' rejected (fail-closed): ${line}"
      return 1
    fi
  done <<< "$verbose_listing"
}

resolve_release_entrypoint() {
  local release_dir="$1"
  local candidate
  for candidate in "bin/clavis" "clavis" "dist/bin.js" "package/dist/bin.js"; do
    if [[ -f "${release_dir}/${candidate}" && ! -L "${release_dir}/${candidate}" ]]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  err "no valid CLI entrypoint found in ${release_dir} (expected bin/clavis, clavis, dist/bin.js, or package/dist/bin.js)"
  return 1
}

atomic_switch_release() {
  local release_dir="$1"
  local rel_entry tmp_current tmp_bin

  rel_entry="$(resolve_release_entrypoint "$release_dir")"
  chmod 0755 "${release_dir}/${rel_entry}"

  mkdir -p "$INSTALL_DIR" "$BIN_DIR"

  tmp_current="${INSTALL_DIR}/.current.tmp.$$"
  ln -sfn "$release_dir" "$tmp_current"
  mv -Tf "$tmp_current" "$CURRENT_LINK"

  tmp_bin="${BIN_DIR}/.clavis.tmp.$$"
  ln -sfn "${CURRENT_LINK}/${rel_entry}" "$tmp_bin"
  mv -Tf "$tmp_bin" "$BIN_LINK"
}

run_smoke_test() {
  local output
  if [[ ! -x "$BIN_LINK" ]]; then
    err "smoke test failed: ${BIN_LINK} is not executable"
    return 1
  fi
  if ! output="$("$BIN_LINK" --version 2>&1)"; then
    err "smoke test failed: ${BIN_LINK} --version exited non-zero (${output})"
    return 1
  fi
  output="$(printf '%s' "$output" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  if [[ -z "$output" ]]; then
    err "smoke test failed: ${BIN_LINK} --version returned empty output"
    return 1
  fi
  log "smoke test passed: ${BIN_LINK} --version => ${output}"
}

record_history() {
  local ver="$1"
  local tmp_hist="${INSTALL_DIR}/.release_history.tmp.$$"
  local line
  : > "$tmp_hist"
  if [[ -f "$HISTORY_FILE" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" || "$line" == "$ver" ]] && continue
      printf '%s\n' "$line" >> "$tmp_hist"
    done < "$HISTORY_FILE"
  fi
  printf '%s\n' "$ver" >> "$tmp_hist"
  mv -f "$tmp_hist" "$HISTORY_FILE"
}

prune_old_releases() {
  local active_ver="$1"
  local prev_ver="$2"
  local keep="$KEEP_RELEASES"
  [[ ! -d "$RELEASES_DIR" ]] && return 0

  local ordered=()
  local seen="|"
  local d

  # Prefer explicit release history (newest first) for deterministic ordering
  if [[ -f "$HISTORY_FILE" ]]; then
    local hist_lines=()
    while IFS= read -r d || [[ -n "$d" ]]; do
      [[ -n "$d" ]] && hist_lines+=("$d")
    done < "$HISTORY_FILE"
    local i
    for (( i=${#hist_lines[@]}-1; i>=0; i-- )); do
      d="${hist_lines[$i]}"
      if [[ -d "${RELEASES_DIR}/${d}" && "$seen" != *"|${d}|"* ]]; then
        ordered+=("$d")
        seen="${seen}${d}|"
      fi
    done
  fi

  # Append any untracked directories sorted by mtime descending
  local ls_out
  ls_out="$(ls -1t "$RELEASES_DIR" 2>/dev/null || true)"
  while IFS= read -r d; do
    [[ -z "$d" ]] && continue
    if [[ -d "${RELEASES_DIR}/${d}" && "$seen" != *"|${d}|"* ]]; then
      ordered+=("$d")
      seen="${seen}${d}|"
    fi
  done <<< "$ls_out"

  local protected="|"
  local kept=0
  if [[ -n "$active_ver" && -d "${RELEASES_DIR}/${active_ver}" ]]; then
    protected="${protected}${active_ver}|"
    kept=$((kept + 1))
  fi
  if (( keep >= 2 )) && [[ -n "$prev_ver" && "$prev_ver" != "$active_ver" && -d "${RELEASES_DIR}/${prev_ver}" ]]; then
    protected="${protected}${prev_ver}|"
    kept=$((kept + 1))
  fi

  for d in "${ordered[@]}"; do
    if [[ "$protected" == *"|${d}|"* ]]; then
      continue
    fi
    if (( kept < keep )); then
      kept=$((kept + 1))
      continue
    fi
    log "pruning old release: ${d}"
    rm -rf "${RELEASES_DIR:?}/${d}"
  done

  # Clean pruned entries out of history file
  if [[ -f "$HISTORY_FILE" ]]; then
    local tmp_hist="${INSTALL_DIR}/.release_history.tmp.$$"
    : > "$tmp_hist"
    while IFS= read -r d || [[ -n "$d" ]]; do
      [[ -z "$d" ]] && continue
      if [[ -d "${RELEASES_DIR}/${d}" ]]; then
        printf '%s\n' "$d" >> "$tmp_hist"
      fi
    done < "$HISTORY_FILE"
    mv -f "$tmp_hist" "$HISTORY_FILE"
  fi
}

# Handle explicit --rollback
if [[ "$DO_ROLLBACK" -eq 1 ]]; then
  if [[ ! -f "$PREV_FILE" ]]; then
    err "no previous release recorded in ${PREV_FILE}"
    exit 1
  fi
  prev_ver="$(tr -d '[:space:]' < "$PREV_FILE")"
  validate_version_id "$prev_ver"
  prev_dir="${RELEASES_DIR}/${prev_ver}"
  if [[ ! -d "$prev_dir" ]]; then
    err "recorded previous release '${prev_ver}' does not exist under ${RELEASES_DIR}"
    exit 1
  fi
  active_before="$(current_version)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would roll back current from '${active_before:-none}' -> ${prev_dir}"
    exit 0
  fi

  acquire_lock
  atomic_switch_release "$prev_dir"
  if ! run_smoke_test; then
    err "smoke test failed after manual rollback to ${prev_ver}"
    if [[ -n "$active_before" && "$active_before" != "$prev_ver" && -d "${RELEASES_DIR}/${active_before}" ]]; then
      atomic_switch_release "${RELEASES_DIR}/${active_before}" || true
      err "restored active release ${active_before}"
    fi
    exit 1
  fi
  if [[ -n "$active_before" && "$active_before" != "$prev_ver" && -d "${RELEASES_DIR}/${active_before}" ]]; then
    printf '%s\n' "$active_before" > "$PREV_FILE"
  fi
  record_history "$prev_ver"
  log "rolled back atomically to ${prev_ver}"
  exit 0
fi

ARCHIVE_PATH=""
SUMS_PATH=""
ALLOW_BARE_HASH=0

if [[ -n "$LOCAL_BUNDLE" ]]; then
  if [[ ! -f "$LOCAL_BUNDLE" ]]; then
    err "local bundle not found: ${LOCAL_BUNDLE}"
    exit 1
  fi
  ARCHIVE_PATH="$LOCAL_BUNDLE"
  if [[ -n "$SHA256_FILE" ]]; then
    SUMS_PATH="$SHA256_FILE"
    ALLOW_BARE_HASH=1
  elif [[ -f "${LOCAL_BUNDLE}.sha256" ]]; then
    SUMS_PATH="${LOCAL_BUNDLE}.sha256"
    ALLOW_BARE_HASH=1
  else
    SUMS_PATH="$(dirname "$LOCAL_BUNDLE")/SHA256SUMS"
  fi
  if [[ "$VERSION" == "latest" ]]; then
    base="$(basename "$LOCAL_BUNDLE")"
    if [[ "$base" =~ ^clavis(-cli)?-(v?[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._-]*)\.(tar\.gz|tgz|tar\.zst)$ ]]; then
      VERSION="${BASH_REMATCH[2]}"
    else
      err "cannot infer --version from bundle name '${base}'; pass --version explicitly"
      exit 1
    fi
  fi
else
  if [[ "$VERSION" == "latest" ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      log "[dry-run] repo=${REPO} version=latest install_dir=${INSTALL_DIR} bin_dir=${BIN_DIR} keep=${KEEP_RELEASES}"
      exit 0
    fi
    api_json="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest")"
    VERSION="$(printf '%s\n' "$api_json" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | sed -n '1p')"
    if [[ -z "$VERSION" ]]; then
      err "failed to resolve latest release tag from ${REPO}"
      exit 1
    fi
  fi
  validate_version_id "$VERSION"
  base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  ARCHIVE_NAME="clavis-cli-${VERSION}.tar.gz"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    log "[dry-run] would download ${base_url}/${ARCHIVE_NAME} and ${base_url}/SHA256SUMS into ${RELEASES_DIR}/${VERSION}"
    exit 0
  fi
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/clavis-cli-update.XXXXXX")"
  ARCHIVE_PATH="${WORK_TMP}/${ARCHIVE_NAME}"
  SUMS_PATH="${WORK_TMP}/SHA256SUMS"
  log "downloading ${VERSION} checksums and bundle from ${REPO}..."
  curl -fsSL "${base_url}/SHA256SUMS" -o "$SUMS_PATH"
  curl -fsSL "${base_url}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH"
fi

validate_version_id "$VERSION"

PREV_VERSION="$(current_version)"
if [[ "$PREV_VERSION" == "$VERSION" && "$FORCE" -ne 1 ]]; then
  log "already at version ${VERSION}; skipping (idempotent)"
  exit 0
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  verify_sha256_entry "$ARCHIVE_PATH" "$SUMS_PATH" "$ALLOW_BARE_HASH"
  validate_tar_entries "$ARCHIVE_PATH"
  log "[dry-run] would install ${VERSION} from ${ARCHIVE_PATH} into ${RELEASES_DIR}/${VERSION} (prev=${PREV_VERSION:-none}, keep=${KEEP_RELEASES})"
  exit 0
fi

acquire_lock
mkdir -p "$RELEASES_DIR" "$BIN_DIR"

verify_sha256_entry "$ARCHIVE_PATH" "$SUMS_PATH" "$ALLOW_BARE_HASH"
validate_tar_entries "$ARCHIVE_PATH"

# Stage inside INSTALL_DIR so final move into releases/<ver> is same-FS atomic
STAGE_DIR="${INSTALL_DIR}/.stage.$$"
mkdir -p "$STAGE_DIR"
case "$ARCHIVE_PATH" in
  *.tar.zst) zstd -dc "$ARCHIVE_PATH" | tar -xf - -C "$STAGE_DIR" ;;
  *) tar -xzf "$ARCHIVE_PATH" -C "$STAGE_DIR" ;;
esac

STAGE_ENTRY="$(resolve_release_entrypoint "$STAGE_DIR")"
chmod 0755 "${STAGE_DIR}/${STAGE_ENTRY}"

TARGET_RELEASE_DIR="${RELEASES_DIR}/${VERSION}"
if [[ -d "$TARGET_RELEASE_DIR" ]]; then
  BACKUP_EXISTING_DIR="${INSTALL_DIR}/.backup.$$"
  mv "$TARGET_RELEASE_DIR" "$BACKUP_EXISTING_DIR"
fi

mv "$STAGE_DIR" "$TARGET_RELEASE_DIR"
STAGE_DIR=""
atomic_switch_release "$TARGET_RELEASE_DIR"

if ! run_smoke_test; then
  err "post-switch smoke test failed for ${VERSION}; initiating automatic atomic rollback..."
  if [[ "$PREV_VERSION" == "$VERSION" && -n "$BACKUP_EXISTING_DIR" && -d "$BACKUP_EXISTING_DIR" ]]; then
    rm -rf "$TARGET_RELEASE_DIR"
    mv "$BACKUP_EXISTING_DIR" "$TARGET_RELEASE_DIR"
    BACKUP_EXISTING_DIR=""
    atomic_switch_release "$TARGET_RELEASE_DIR"
    run_smoke_test || true
    log "rolled back atomically to previous copy of ${VERSION}"
  elif [[ -n "$PREV_VERSION" && -d "${RELEASES_DIR}/${PREV_VERSION}" ]]; then
    atomic_switch_release "${RELEASES_DIR}/${PREV_VERSION}"
    rm -rf "$TARGET_RELEASE_DIR"
    if [[ -n "$BACKUP_EXISTING_DIR" && -d "$BACKUP_EXISTING_DIR" ]]; then
      mv "$BACKUP_EXISTING_DIR" "$TARGET_RELEASE_DIR"
      BACKUP_EXISTING_DIR=""
    fi
    run_smoke_test || true
    log "rolled back atomically to ${PREV_VERSION}"
  else
    rm -f "$BIN_LINK" "$CURRENT_LINK"
    rm -rf "$TARGET_RELEASE_DIR"
    err "no previous release available; cleaned up broken initial installation"
  fi
  exit 1
fi

if [[ -n "$PREV_VERSION" && "$PREV_VERSION" != "$VERSION" ]]; then
  printf '%s\n' "$PREV_VERSION" > "$PREV_FILE"
fi
record_history "$VERSION"
prune_old_releases "$VERSION" "$PREV_VERSION"
log "successfully updated clavis CLI to ${VERSION} (prev=${PREV_VERSION:-none})"
