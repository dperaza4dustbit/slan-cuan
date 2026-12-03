#!/usr/bin/env bash
# Shared helpers for npm pulp release scripts. Source from other scripts:
#   # shellcheck source=npm-common.sh
#   source "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/npm-common.sh"
# Prefer sibling when running from a checkout; fall back to PATH install:
#   source "$(command -v npm-common.sh)"

# Write ERROR status for Tekton results.status (do not write Success — that
# belongs to record-success after create-trusted-artifact).
write_status_error() {
  local detail="${1:-unknown error}"
  if [[ -n "${STATUS_PATH:-}" ]]; then
    printf 'ERROR: %s\n' "${detail}" > "${STATUS_PATH}"
  fi
}

# Fail with stderr + optional STATUS_PATH update.
fail_with_status() {
  local detail="${1:-unknown error}"
  echo "ERROR: ${detail}" >&2
  write_status_error "${detail}"
  exit 1
}

# Strip :tag / @digest from an image prefix → registry/repo base for labels.
normalize_oci_registry_base() {
  local prefix="$1"
  local base
  if [[ "${prefix}" == *"@"* ]] && [[ "${prefix}" != *"@" ]]; then
    base="${prefix%%@*}"
  else
    base="${prefix}"
  fi
  if [[ "${base##*/}" == *:* ]]; then
    base="${base%:*}"
  fi
  printf '%s' "${base}"
}

# SLSA predicate type embedded in DSSE (--type=) and recorded on Pulp labels.
# Keep generate-and-sign-npm-attestations and npm-attestation-publish in sync via
# this constant (override with ATTESTATION_PREDICATE_TYPE in the environment).
DEFAULT_ATTESTATION_PREDICATE_TYPE="https://slsa.dev/provenance/v1"

# Mutable Quay tag for a package OCI (writer-only; not a Pulp label).
# Scoped names replace "/" with "--" so @a/b and unscoped a-b cannot collide.
# Remaining characters outside the OCI tag charset ([A-Za-z0-9._-], max 128,
# first char [A-Za-z0-9_]) are replaced with "-" so npm build metadata like
# 2.1.0+build.42 does not break oras push. suffix is "att" or "sbom".
_oci_package_tag() {
  local name="$1"
  local version="$2"
  local suffix="$3"
  local raw
  if [[ "${name}" == @* ]]; then
    local tag="${name#@}"
    raw="${tag//\//--}-${version}-${suffix}"
  else
    raw="${name}-${version}-${suffix}"
  fi
  local sanitized
  sanitized="$(printf '%s' "${raw}" | sed 's/[^A-Za-z0-9._-]/-/g')"
  if [[ ! "${sanitized}" =~ ^[A-Za-z0-9_] ]]; then
    sanitized="_${sanitized}"
  fi
  if [[ ${#sanitized} -gt 128 ]]; then
    sanitized="${sanitized:0:128}"
  fi
  printf '%s' "${sanitized}"
}

attestation_oci_tag() {
  _oci_package_tag "$1" "$2" "att"
}

sbom_oci_tag() {
  _oci_package_tag "$1" "$2" "sbom"
}

# DSSE attestation of the CycloneDX document (same cosign path as .tgz .att).
sbom_attestation_oci_tag() {
  _oci_package_tag "$1" "$2" "sbom-att"
}

# Resolve cosign keyfile/KMS args into NPM_COSIGN_* globals.
# Returns 0 when signing material is available, 1 otherwise.
# Uses COSIGN_SECRET_DIR (default /etc/cosign-secret) and optional COSIGN_KEY_PATH.
resolve_npm_cosign_sign_mode() {
  local secret_dir="${COSIGN_SECRET_DIR:-/etc/cosign-secret}"
  local key_path="${COSIGN_KEY_PATH:-${secret_dir}/cosign.key}"
  NPM_COSIGN_SIGN_MODE=""
  NPM_COSIGN_KEY_ARGS=()
  NPM_COSIGN_REKOR_ARGS=()

  if [[ -f "${key_path}" ]]; then
    NPM_COSIGN_SIGN_MODE="keyfile"
    NPM_COSIGN_KEY_ARGS=(--key "${key_path}")
    if [[ -s "${secret_dir}/REKOR_URL" ]]; then
      NPM_COSIGN_REKOR_ARGS=(--rekor-url="$(cat "${secret_dir}/REKOR_URL")")
    else
      echo "WARNING: keyfile signing without ${secret_dir}/REKOR_URL;" \
        "using --tlog-upload=false (dev/offline only)" >&2
      NPM_COSIGN_REKOR_ARGS=("--tlog-upload=false")
    fi
    return 0
  fi

  if [[ -f "${secret_dir}/SIGN_KEY" ]]; then
    NPM_COSIGN_SIGN_MODE="kms"
    local key
    for key in AWS_DEFAULT_REGION AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do
      if [[ -f "${secret_dir}/${key}" ]]; then
        export "${key}=$(cat "${secret_dir}/${key}")"
      fi
    done
    NPM_COSIGN_KEY_ARGS=(--key "$(cat "${secret_dir}/SIGN_KEY")")
    if [[ ! -s "${secret_dir}/REKOR_URL" ]]; then
      echo "ERROR: KMS signing requires non-empty ${secret_dir}/REKOR_URL" \
        "for transparency-log upload (found SIGN_KEY but no Rekor URL)" >&2
      return 1
    fi
    NPM_COSIGN_REKOR_ARGS=(--rekor-url="$(cat "${secret_dir}/REKOR_URL")")
    return 0
  fi

  return 1
}

# Sign a blob with cosign attest-blob (DSSE via --output-signature).
# Requires resolve_npm_cosign_sign_mode to have succeeded.
# Usage: npm_cosign_attest_blob BLOB_PATH OUT_DSSE_PATH
npm_cosign_attest_blob() {
  local blob_path="${1:?blob path required}"
  local out_dsse="${2:?output DSSE path required}"
  local predicate_type="${ATTESTATION_PREDICATE_TYPE:-${DEFAULT_ATTESTATION_PREDICATE_TYPE}}"
  local build_type="${BUILD_TYPE:-https://konflux-ci.dev/NpmPackageBuild@v1}"
  local builder_id="${BUILDER_ID:-https://konflux-ci.dev/calunga}"
  local predicate_file dsse_file
  local -a cosign_bundle_args=()

  if [[ -z "${NPM_COSIGN_SIGN_MODE:-}" ]]; then
    echo "ERROR: npm_cosign_attest_blob called without resolve_npm_cosign_sign_mode" >&2
    return 1
  fi
  if ! command -v cosign >/dev/null 2>&1; then
    echo "ERROR: cosign not found on PATH (expected in the release image)" >&2
    return 1
  fi

  predicate_file="$(mktemp)"
  dsse_file="$(mktemp)"
  jq -n \
    --arg release_time "${RELEASE_TIME:-}" \
    --arg build_type "${build_type}" \
    --arg builder_id "${builder_id}" \
    '{
      buildDefinition: {
        buildType: $build_type,
        externalParameters: {},
        resolvedDependencies: []
      },
      runDetails: {
        builder: { id: $builder_id },
        metadata: (if $release_time == "" then {} else { finishedOn: $release_time } end)
      }
    }' > "${predicate_file}"

  if cosign attest-blob --help 2>&1 | grep -q -- '--use-signing-config'; then
    cosign_bundle_args=(--use-signing-config=false)
  fi

  # ${arr[@]+"${arr[@]}"} keeps set -u happy when the array is empty.
  if ! cosign attest-blob "${blob_path}" \
    --predicate="${predicate_file}" \
    --type="${predicate_type}" \
    ${NPM_COSIGN_KEY_ARGS[@]+"${NPM_COSIGN_KEY_ARGS[@]}"} \
    --yes \
    ${NPM_COSIGN_REKOR_ARGS[@]+"${NPM_COSIGN_REKOR_ARGS[@]}"} \
    ${cosign_bundle_args[@]+"${cosign_bundle_args[@]}"} \
    --output-signature="${dsse_file}"
  then
    echo "ERROR: Failed to sign ${blob_path} with cosign (${NPM_COSIGN_SIGN_MODE})" >&2
    rm -f "${predicate_file}" "${dsse_file}"
    return 1
  fi

  if ! jq -e '
      (.payload | type == "string" and length > 0)
      and (.signatures | type == "array" and length > 0)
    ' "${dsse_file}" >/dev/null 2>&1; then
    echo "ERROR: cosign wrote non-DSSE attestation output for ${blob_path}" \
      "(expected payload+signatures via --output-signature)" >&2
    jq -c 'keys' "${dsse_file}" 2>/dev/null >&2 || true
    rm -f "${predicate_file}" "${dsse_file}"
    return 1
  fi

  cp "${dsse_file}" "${out_dsse}"
  rm -f "${predicate_file}" "${dsse_file}"
}

# Normalize an OCI/content digest to lowercase sha256:<64 hex>.
# Bare 64-char strings must be hex (same rule as update-npm-closure); otherwise
# return empty so callers fail closed instead of stamping sha256: on garbage.
# Prefixed values are re-validated the same way.
normalize_digest() {
  local digest="$1"
  digest="$(printf '%s' "${digest}" | tr -d '[:space:]')"
  [[ -n "${digest}" ]] || {
    printf ''
    return 0
  }
  local hex="${digest}"
  local looked_like_digest=0
  # Accept sha256: prefix case-insensitively (oras / tooling vary).
  if [[ "${digest}" =~ ^[Ss][Hh][Aa]256: ]]; then
    hex="${digest#*:}"
    looked_like_digest=1
  elif [[ ${#digest} -eq 64 ]]; then
    looked_like_digest=1
  fi
  hex="$(printf '%s' "${hex}" | tr '[:upper:]' '[:lower:]')"
  if [[ ${#hex} -eq 64 && "${hex}" =~ ^[0-9a-f]{64}$ ]]; then
    printf 'sha256:%s' "${hex}"
    return 0
  fi
  # Digest-shaped but invalid → empty (fail closed). Other strings pass through.
  if [[ "${looked_like_digest}" -eq 1 ]]; then
    printf ''
    return 0
  fi
  printf '%s' "${digest}"
}

# Set a Pulp content label when the value differs from current.
# Usage: pulp_set_label CONTENT_HREF KEY VALUE [CURRENT]
# When CURRENT is omitted, fetch pulp_labels from CONTENT_HREF first.
# Requires: PULP_BASE_URL, AUTH (curl -u array), optional CURL_RETRY /
# CURL_MAX_TIME_QUERY_SECONDS.
pulp_set_label() {
  local content_href="${1:?content href required}"
  local key="${2:?label key required}"
  local value="${3:?label value required}"
  local current=""
  local have_current=0
  local curl_retry="${CURL_RETRY:-3}"
  local curl_max="${CURL_MAX_TIME_QUERY_SECONDS:-30}"

  if [[ $# -ge 4 ]]; then
    current="${4}"
    have_current=1
  fi

  if [[ "${have_current}" -eq 0 ]]; then
    local response
    response="$(curl --fail-with-body --silent \
      --retry "${curl_retry}" \
      --max-time "${curl_max}" \
      "${AUTH[@]}" \
      "${PULP_BASE_URL}${content_href}")" || return 1
    current="$(jq -r --arg k "${key}" '.pulp_labels[$k] // empty' <<<"${response}")"
  fi

  if [[ "${current}" == "${value}" ]]; then
    echo "  Label ${key}=${value} already set"
    return 0
  fi

  echo "  Setting ${key}=${value} on ${content_href}"
  curl --fail-with-body --silent \
    --retry "${curl_retry}" \
    --max-time "${curl_max}" \
    "${AUTH[@]}" \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$(jq -nc --arg k "${key}" --arg v "${value}" '{key: $k, value: $v}')" \
    "${PULP_BASE_URL}${content_href}set_label/"
}

# Fail if the named tar member is missing, empty, or larger than max_bytes.
# Probes with head -c so we never buffer more than max+1 bytes.
assert_tar_member_size() {
  local archive="${1}"
  local member="${2}"
  local max_bytes="${3}"
  local tmp size
  tmp="$(mktemp)"
  # Process substitution avoids a pipefail-sensitive tar|head pipeline:
  # head closes early on truncate; tar's SIGPIPE stays in the subshell.
  head -c "$((max_bytes + 1))" \
    < <(tar -xOf "${archive}" "${member}" 2>/dev/null) \
    > "${tmp}" || true
  size="$(wc -c < "${tmp}" | tr -d ' ')"
  rm -f "${tmp}"
  if [[ -z "${size}" || "${size}" -eq 0 ]]; then
    return 1
  fi
  if [[ "${size}" -gt "${max_bytes}" ]]; then
    echo "ERROR: ${member} in $(basename "${archive}") exceeds" \
      "${max_bytes} bytes" >&2
    return 1
  fi
  return 0
}
