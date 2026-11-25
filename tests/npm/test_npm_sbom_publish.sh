#!/usr/bin/env bash
# npm-sbom-publish: discover a CycloneDX referrer, sign it, push CDX + DSSE, label Pulp.
# Missing referrers fail (SBOM required). Stubs: oras/curl/select-oci-auth/cosign.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${ROOT}/scripts/npm/npm-sbom-publish"
HEX64="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
REF64="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
REF2_64="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
PUSH64="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
IMAGE="quay.io/example/snapshot@sha256:${HEX64}"
PREFIX="quay.io/example/compliance"
REPO_URL="https://example.test/npm/validated"
fail=0

assert_eq() {
  local got="$1" want="$2" msg="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL: ${msg}: got='${got}' want='${want}'" >&2
    fail=1
  else
    echo "ok: ${msg}"
  fi
}

assert_ok() {
  local msg="$1"
  shift
  if "$@"; then
    echo "ok: ${msg}"
  else
    echo "FAIL: ${msg} (exit $?)" >&2
    fail=1
  fi
}

assert_fail() {
  local msg="$1"
  shift
  if "$@"; then
    echo "FAIL: ${msg}: expected non-zero" >&2
    fail=1
  else
    echo "ok: ${msg}"
  fi
}

write_cdx() {
  local path="$1" name="$2" version="$3"
  local purl="pkg:npm/${name}@${version}?repository_url=$(
    jq -rn --arg u "${REPO_URL}" '$u|@uri'
  )"
  if [[ "${name}" == @*/* ]]; then
    purl="pkg:npm/%40${name#@}@${version}?repository_url=$(
      jq -rn --arg u "${REPO_URL}" '$u|@uri'
    )"
  fi
  jq -n --arg name "${name}" --arg version "${version}" --arg purl "${purl}" \
    '{bomFormat: "CycloneDX", specVersion: "1.7",
      metadata: {component: {name: $name, version: $version, purl: $purl}}}' \
    > "${path}"
}

# Real oras 1.2 discover --format json shape (task-runner / Homebrew today).
write_discover_manifests() {
  local path="$1" ref="$2" digest="$3"
  jq -n --arg ref "${ref}" --arg digest "${digest}" \
    '{manifests: [{
      reference: $ref,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      digest: $digest,
      size: 738,
      annotations: {"org.opencontainers.image.created": "2026-12-01T00:00:00Z"},
      artifactType: "application/vnd.cyclonedx+json"
    }]}' > "${path}"
}

# Newer oras discover --format json shape (referrers + subject fields).
write_discover_referrers() {
  local path="$1" ref="$2" digest="$3"
  jq -n --arg subject "${IMAGE}" --arg ref "${ref}" --arg digest "${digest}" \
    --arg subj_digest "sha256:${HEX64}" \
    '{
      reference: $subject,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      digest: $subj_digest,
      size: 1234,
      referrers: [{
        reference: $ref,
        mediaType: "application/vnd.oci.image.manifest.v1+json",
        digest: $digest,
        size: 738,
        artifactType: "application/vnd.cyclonedx+json"
      }]
    }' > "${path}"
}

install_stubs() {
  local bin="$1"
  mkdir -p "${bin}"
  cat > "${bin}/oras" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${ORAS_LOG}"
# ORAS_OPTIONS is prepended, so flags can precede the subcommand.
cmd=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --registry-config)
      shift 2
      ;;
    --registry-config=*)
      shift
      ;;
    discover|pull|push|resolve)
      cmd="$1"
      shift
      break
      ;;
    *)
      echo "unexpected oras $1" >&2
      exit 1
      ;;
  esac
done
case "${cmd}" in
  discover)
    if [[ "${DISCOVER_FAIL:-}" == "1" ]]; then
      echo "discover failed" >&2
      exit 1
    fi
    cat "${DISCOVER_JSON}"
    ;;
  pull)
    out=""
    prev=""
    for arg in "$@"; do
      if [[ "${prev}" == "-o" ]]; then
        out="${arg}"
      fi
      prev="${arg}"
    done
    mkdir -p "${out}"
    src="${CDX_FILE}"
    if [[ "$*" == *"sha256:${REF2_64}"* && -n "${CDX_FILE_2:-}" ]]; then
      src="${CDX_FILE_2}"
    fi
    cp "${src}" "${out}/pkg.bom.json"
    ;;
  push)
    echo "Digest: sha256:${PUSH64}"
    ;;
  resolve)
    echo "sha256:${PUSH64}"
    ;;
  *)
    echo "unexpected oras ${cmd}" >&2
    exit 1
    ;;
esac
EOF
  cat > "${bin}/curl" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${CURL_LOG}"
url="${*: -1}"
if [[ "${url}" == *set_label/* ]]; then
  exit 0
fi
printf '%s\n' '{"pulp_labels":{}}'
EOF
  cat > "${bin}/select-oci-auth" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${AUTH_LOG}"
if [[ "${AUTH_EMPTY:-}" == "1" ]]; then
  printf '%s\n' '{"auths":{}}'
  exit 0
fi
printf '%s\n' '{"auths":{"quay.io":{"auth":"dXNlcjpwYXNz"}}}'
EOF
  cat > "${bin}/cosign" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${COSIGN_LOG}"
if [[ "${1:-}" == "version" ]]; then
  echo "cosign stub"
  exit 0
fi
if [[ "${1:-}" == "attest-blob" && "${2:-}" == "--help" ]]; then
  echo "Usage: cosign attest-blob"
  exit 0
fi
out=""
prev=""
for arg in "$@"; do
  if [[ "${prev}" == "--output-signature" ]]; then
    out="${arg}"
  elif [[ "${arg}" == --output-signature=* ]]; then
    out="${arg#--output-signature=}"
  fi
  prev="${arg}"
done
if [[ -z "${out}" ]]; then
  echo "cosign stub: missing --output-signature" >&2
  exit 1
fi
# Minimal DSSE envelope shape accepted by npm_cosign_attest_blob.
printf '%s\n' '{"payload":"cGF5bG9hZA==","signatures":[{"sig":"c2ln"}]}' > "${out}"
EOF
  chmod +x "${bin}/oras" "${bin}/curl" "${bin}/select-oci-auth" "${bin}/cosign"
}

prepare_tree() {
  local work="$1"
  mkdir -p "${work}/files/sha256_${HEX64}" "${work}/secret" "${work}/cosign-secret"
  printf 'user\n' > "${work}/secret/username"
  printf 'pass\n' > "${work}/secret/password"
  # Dummy keyfile so resolve_npm_cosign_sign_mode succeeds (cosign is stubbed).
  printf 'dummy-cosign-key\n' > "${work}/cosign-secret/cosign.key"
  printf '%s\n' "${IMAGE}" > "${work}/images.txt"
  : > "${work}/files/sha256_${HEX64}/bluebird-3.7.2.tgz"
  install_stubs "${work}/bin"
}

run_publish() {
  local work="$1"
  shift
  PATH="${work}/bin:${PATH}" \
    FILES_DIR="${work}/files" \
    IMAGES_TXT="${work}/images.txt" \
    SBOM_IMAGE_PREFIX="${PREFIX}" \
    SBOM_CACHE_DIR="${work}/cache" \
    SBOM_REPOSITORY_URL="${SBOM_REPOSITORY_URL-${REPO_URL}}" \
    PULP_BASE_URL="https://pulp.example" \
    SECRET_DIR="${work}/secret" \
    COSIGN_SECRET_DIR="${work}/cosign-secret" \
    ORAS_OPTIONS="--registry-config ${work}/push-auth.json" \
    ORAS_LOG="${work}/oras.log" \
    CURL_LOG="${work}/curl.log" \
    AUTH_LOG="${work}/auth.log" \
    COSIGN_LOG="${work}/cosign.log" \
    DISCOVER_JSON="${work}/discover.json" \
    CDX_FILE="${work}/cdx.json" \
    CDX_FILE_2="${work}/cdx-2.json" \
    REF2_64="${REF2_64}" \
    PUSH64="${PUSH64}" \
    AUTH_EMPTY="${AUTH_EMPTY:-}" \
    DISCOVER_FAIL="${DISCOVER_FAIL:-}" \
    "${SCRIPT}" \
      "${work}/files/sha256_${HEX64}/bluebird-3.7.2.tgz" \
      "/pulp/api/v3/content/npm/packages/1/" \
      "bluebird" \
      "3.7.2" \
      "$@"
}

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
prepare_tree "${work}"

# No image list: fail (SBOM required).
rm -f "${work}/images.txt"
: > "${work}/oras.log"
assert_fail "missing images.txt fails" run_publish "${work}"
assert_eq "$(wc -l < "${work}/oras.log" | tr -d ' ')" "0" \
  "missing images.txt does not call oras"
printf '%s\n' "${IMAGE}" > "${work}/images.txt"

# Empty SBOM_REPOSITORY_URL fails fast (required).
SBOM_REPOSITORY_URL="" assert_fail "missing SBOM_REPOSITORY_URL fails" \
  run_publish "${work}"

# No signing material: fail before discover.
rm -f "${work}/cosign-secret/cosign.key"
: > "${work}/oras.log"
assert_fail "missing cosign key fails" run_publish "${work}"
printf 'dummy-cosign-key\n' > "${work}/cosign-secret/cosign.key"

# Referrer for a different package: fail (no matching SBOM).
write_cdx "${work}/cdx.json" "other" "1.0.0"
write_discover_manifests "${work}/discover.json" \
  "quay.io/example/snapshot@sha256:${REF64}" "sha256:${REF64}"
: > "${work}/oras.log"
assert_fail "unmatched referrer fails" run_publish "${work}"
if grep -q '^push ' "${work}/oras.log"; then
  echo "FAIL: unmatched referrer pushed an OCI" >&2
  fail=1
else
  echo "ok: unmatched referrer does not push"
fi

# Empty referrer list (oras 1.2 manifests shape): fail.
rm -rf "${work}/cache"
printf '%s\n' '{"manifests":[]}' > "${work}/discover.json"
: > "${work}/oras.log"
assert_fail "empty manifests list fails" run_publish "${work}"
if grep -q 'pull \|push ' "${work}/oras.log"; then
  echo "FAIL: empty manifests list pulled or pushed" >&2
  cat "${work}/oras.log" >&2
  fail=1
else
  echo "ok: empty manifests list does not pull or push"
fi

# Empty referrer list (newer referrers shape): fail.
rm -rf "${work}/cache"
jq -n --arg subject "${IMAGE}" --arg digest "sha256:${HEX64}" \
  '{reference:$subject, mediaType:"application/vnd.oci.image.manifest.v1+json",
    digest:$digest, size:1, referrers:[]}' > "${work}/discover.json"
: > "${work}/oras.log"
assert_fail "empty referrers list fails" run_publish "${work}"
if grep -q 'pull \|push ' "${work}/oras.log"; then
  echo "FAIL: empty referrers list pulled or pushed" >&2
  cat "${work}/oras.log" >&2
  fail=1
else
  echo "ok: empty referrers list does not pull or push"
fi

# Matching referrer via real oras 1.2 manifests shape: sign, push CDX + DSSE, label.
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
write_discover_manifests "${work}/discover.json" \
  "quay.io/example/snapshot@sha256:${REF64}" "sha256:${REF64}"
: > "${work}/oras.log"
: > "${work}/curl.log"
: > "${work}/auth.log"
: > "${work}/cosign.log"
assert_ok "matching manifests referrer publishes" run_publish "${work}"
if grep '^discover ' "${work}/oras.log" | grep -q -- "${IMAGE}" \
  && grep '^discover ' "${work}/oras.log" | grep -q -- '--registry-config'; then
  echo "ok: discover uses snapshot image with select-oci-auth registry config"
else
  echo "FAIL: discover command was unexpected" >&2
  cat "${work}/oras.log" >&2
  fail=1
fi
if grep -q "${IMAGE}" "${work}/auth.log"; then
  echo "ok: select-oci-auth consulted for the snapshot image"
else
  echo "FAIL: select-oci-auth was not called" >&2
  cat "${work}/auth.log" >&2
  fail=1
fi
if grep -q 'attest-blob ' "${work}/cosign.log"; then
  echo "ok: cosign attest-blob signed the SBOM"
else
  echo "FAIL: cosign attest-blob was not called" >&2
  cat "${work}/cosign.log" >&2
  fail=1
fi
if grep -q "push ${PREFIX}:bluebird-3.7.2-sbom " "${work}/oras.log" \
  && grep 'push ' "${work}/oras.log" | grep -q -- '--registry-config' \
  && grep 'push ' "${work}/oras.log" | grep -q 'application/vnd.cyclonedx+json'; then
  echo "ok: push targets the sbom tag with the compliance registry config"
else
  echo "FAIL: SBOM push command was unexpected" >&2
  cat "${work}/oras.log" >&2
  fail=1
fi
if grep -q "push ${PREFIX}:bluebird-3.7.2-sbom-att " "${work}/oras.log" \
  && grep 'push ' "${work}/oras.log" | grep -q 'application/vnd.in-toto.dsse+json'; then
  echo "ok: push targets the sbom-att tag with DSSE artifact type"
else
  echo "FAIL: SBOM attestation push command was unexpected" >&2
  cat "${work}/oras.log" >&2
  fail=1
fi
for key in lw.oci_registry_base lw.sbom_oci_digest lw.sbom_artifact_type \
  lw.sbom_attestation_oci_digest lw.sbom_attestation_predicate_type; do
  if grep -q "\"key\":\"${key}\"" "${work}/curl.log"; then
    echo "ok: set ${key}"
  else
    echo "FAIL: missing Pulp label ${key}" >&2
    cat "${work}/curl.log" >&2
    fail=1
  fi
done
if grep -q "\"value\":\"${PREFIX}\"" "${work}/curl.log" \
  && grep -q "\"value\":\"sha256:${PUSH64}\"" "${work}/curl.log" \
  && grep -q '"value":"application/vnd.cyclonedx+json"' "${work}/curl.log" \
  && grep -q '"value":"https://slsa.dev/provenance/v1"' "${work}/curl.log"; then
  echo "ok: label values are the registry base, digests, artifact type, and predicate"
else
  echo "FAIL: unexpected Pulp label values" >&2
  cat "${work}/curl.log" >&2
  fail=1
fi

# Matching referrer via newer referrers JSON shape.
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
write_discover_referrers "${work}/discover.json" \
  "quay.io/example/snapshot@sha256:${REF64}" "sha256:${REF64}"
: > "${work}/oras.log"
assert_ok "matching referrers shape publishes" run_publish "${work}"
echo "ok: newer referrers JSON shape publishes"

# Wrong discover JSON shape fails closed (does not silently skip).
rm -rf "${work}/cache"
printf '%s\n' '{"not_referrers":[]}' > "${work}/discover.json"
assert_fail "wrong discover JSON shape fails" run_publish "${work}"

# Purl base mismatch (even when name/version match) fails — no matching SBOM.
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
jq '.metadata.component.purl = "pkg:npm/other@9.9.9?repository_url=https%3A%2F%2Fx"' \
  "${work}/cdx.json" > "${work}/cdx.json.tmp"
mv "${work}/cdx.json.tmp" "${work}/cdx.json"
write_discover_manifests "${work}/discover.json" \
  "quay.io/example/snapshot@sha256:${REF64}" "sha256:${REF64}"
: > "${work}/oras.log"
assert_fail "purl base mismatch fails" run_publish "${work}"
if grep -q '^push ' "${work}/oras.log"; then
  echo "FAIL: purl base mismatch pushed" >&2
  fail=1
else
  echo "ok: purl base mismatch does not push"
fi

# repository_url mismatch fails when SBOM_REPOSITORY_URL is set.
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
jq --arg bad "https://evil.example/npm" \
  '.metadata.component.purl =
    ("pkg:npm/bluebird@3.7.2?repository_url=" + ($bad|@uri))' \
  "${work}/cdx.json" > "${work}/cdx.json.tmp"
mv "${work}/cdx.json.tmp" "${work}/cdx.json"
: > "${work}/oras.log"
assert_fail "repository_url mismatch fails" run_publish "${work}"
if grep -q '^push ' "${work}/oras.log"; then
  echo "FAIL: repository_url mismatch pushed" >&2
  fail=1
else
  echo "ok: repository_url mismatch does not push"
fi

# Prefix / substring repository_url must not match (exact qualifier compare).
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
jq --arg evil "${REPO_URL}-evil" \
  '.metadata.component.purl =
    ("pkg:npm/bluebird@3.7.2?repository_url=" + ($evil|@uri))' \
  "${work}/cdx.json" > "${work}/cdx.json.tmp"
mv "${work}/cdx.json.tmp" "${work}/cdx.json"
: > "${work}/oras.log"
assert_fail "repository_url prefix must not match" run_publish "${work}"
if grep -q '^push ' "${work}/oras.log"; then
  echo "FAIL: repository_url prefix match pushed" >&2
  fail=1
else
  echo "ok: repository_url prefix does not match"
fi

# Two different matching documents fail.
rm -rf "${work}/cache"
write_cdx "${work}/cdx.json" "bluebird" "3.7.2"
write_cdx "${work}/cdx-2.json" "bluebird" "3.7.2"
jq -n --arg ref "quay.io/example/snapshot@sha256:${REF64}" \
  --arg digest "sha256:${REF64}" \
  --arg ref2 "quay.io/example/snapshot@sha256:${REF2_64}" \
  --arg digest2 "sha256:${REF2_64}" \
  '{manifests: [
      {reference: $ref, digest: $digest, artifactType: "application/vnd.cyclonedx+json"},
      {reference: $ref2, digest: $digest2, artifactType: "application/vnd.cyclonedx+json"}
    ]}' > "${work}/discover.json"
# Make the second document differ by an extra field so the file hash changes.
jq '.metadata.component.extra = "second"' "${work}/cdx-2.json" > "${work}/cdx-2.json.tmp"
mv "${work}/cdx-2.json.tmp" "${work}/cdx-2.json"
assert_fail "two matching SBOMs fail" run_publish "${work}"

# Discover failure fails the package (not a soft skip).
rm -rf "${work}/cache"
write_discover_manifests "${work}/discover.json" \
  "quay.io/example/snapshot@sha256:${REF64}" "sha256:${REF64}"
export DISCOVER_FAIL=1
assert_fail "discover error fails" run_publish "${work}"
unset DISCOVER_FAIL

# Missing select-oci-auth fails before discover.
rm -rf "${work}/cache" "${work}/bin/select-oci-auth"
assert_fail "missing select-oci-auth fails" run_publish "${work}"
install_stubs "${work}/bin"

# Cosign missing from PATH fails (keep work/bin first, no system cosign).
rm -f "${work}/bin/cosign"
PATH="${work}/bin" \
  FILES_DIR="${work}/files" \
  IMAGES_TXT="${work}/images.txt" \
  SBOM_IMAGE_PREFIX="${PREFIX}" \
  SBOM_CACHE_DIR="${work}/cache" \
  SBOM_REPOSITORY_URL="${REPO_URL}" \
  PULP_BASE_URL="https://pulp.example" \
  SECRET_DIR="${work}/secret" \
  COSIGN_SECRET_DIR="${work}/cosign-secret" \
  ORAS_OPTIONS="--registry-config ${work}/push-auth.json" \
  ORAS_LOG="${work}/oras.log" \
  CURL_LOG="${work}/curl.log" \
  AUTH_LOG="${work}/auth.log" \
  COSIGN_LOG="${work}/cosign.log" \
  DISCOVER_JSON="${work}/discover.json" \
  CDX_FILE="${work}/cdx.json" \
  REF2_64="${REF2_64}" \
  PUSH64="${PUSH64}" \
  assert_fail "missing cosign fails" \
    "${SCRIPT}" \
      "${work}/files/sha256_${HEX64}/bluebird-3.7.2.tgz" \
      "/pulp/api/v3/content/npm/packages/1/" \
      "bluebird" \
      "3.7.2"
install_stubs "${work}/bin"

if [[ "${fail}" -ne 0 ]]; then
  exit 1
fi
echo "All npm SBOM publish checks passed"
