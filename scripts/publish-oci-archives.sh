#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Linux Foundation
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "Usage: bash scripts/publish-oci-archives.sh AMD64.tar ARM64.tar" >&2
  exit 2
fi

: "${IMAGE_TAGS:?IMAGE_TAGS must contain one target tag per line}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT must be set by the workflow runner}"

temporary_directory="$(mktemp -d)"
trap 'rm -rf "${temporary_directory}"' EXIT

amd64_layout="${temporary_directory}/amd64"
arm64_layout="${temporary_directory}/arm64"
mkdir -p "${amd64_layout}" "${arm64_layout}"
tar -xf "$1" -C "${amd64_layout}"
tar -xf "$2" -C "${arm64_layout}"

archive_info() {
  local layout="$1"
  local architecture="$2"
  local output="$3"

  python3 - "${layout}" "${architecture}" > "${output}" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

layout = Path(sys.argv[1])
architecture = sys.argv[2]
index_path = layout / "index.json"
root_index = json.loads(index_path.read_bytes())
if root_index.get("schemaVersion") != 2:
    raise SystemExit(f"{index_path} is not an OCI image index")

root_manifests = root_index.get("manifests")
if not isinstance(root_manifests, list) or len(root_manifests) != 1:
    raise SystemExit(f"{index_path} must reference one exported image index")
root_descriptor = root_manifests[0]
index_digest = root_descriptor.get("digest", "")
if (
    root_descriptor.get("mediaType") != "application/vnd.oci.image.index.v1+json"
    or not re.fullmatch(r"sha256:[0-9a-f]{64}", index_digest)
):
    raise SystemExit(f"{index_path} has an invalid image-index descriptor")
index_blob = layout / "blobs" / "sha256" / index_digest.removeprefix("sha256:")
index_bytes = index_blob.read_bytes()
if (
    root_descriptor.get("size") != len(index_bytes)
    or "sha256:" + hashlib.sha256(index_bytes).hexdigest() != index_digest
):
    raise SystemExit("The exported image-index blob does not match its descriptor")

index = json.loads(index_bytes)
if index.get("schemaVersion") != 2:
    raise SystemExit(f"{index_blob} is not an OCI image index")

manifests = index.get("manifests")
if not isinstance(manifests, list) or len(manifests) != 2:
    raise SystemExit(f"{index_blob} must contain one image and one attestation")

platforms = [
    manifest
    for manifest in manifests
    if manifest.get("platform", {}).get("os") == "linux"
    and manifest.get("platform", {}).get("architecture") == architecture
]
attestations = [
    manifest
    for manifest in manifests
    if manifest.get("annotations", {}).get("vnd.docker.reference.type")
    == "attestation-manifest"
]
if len(platforms) != 1 or len(attestations) != 1:
    raise SystemExit(
        f"{index_blob} lacks its linux/{architecture} image or attestation"
    )

platform_digest = platforms[0].get("digest", "")
attestation = attestations[0]
attestation_platform = attestation.get("platform", {})
attestation_digest = attestation.get("annotations", {}).get(
    "vnd.docker.reference.digest"
)
attestation_manifest_digest = attestation.get("digest", "")
if (
    attestation_platform.get("os") != "unknown"
    or attestation_platform.get("architecture") != "unknown"
):
    raise SystemExit("The archive attestation has an unexpected platform")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", platform_digest):
    raise SystemExit(f"Invalid platform manifest digest: {platform_digest}")
if not re.fullmatch(r"sha256:[0-9a-f]{64}", attestation_manifest_digest):
    raise SystemExit(f"Invalid attestation manifest digest: {attestation_manifest_digest}")
if attestation_digest != platform_digest:
    raise SystemExit("The archive attestation does not reference its platform image")

print(index_digest, platform_digest, attestation_manifest_digest)
PY
}

archive_info "${amd64_layout}" amd64 "${temporary_directory}/amd64.info"
archive_info "${arm64_layout}" arm64 "${temporary_directory}/arm64.info"
read -r amd64_index_digest amd64_manifest_digest amd64_attestation_digest \
  < "${temporary_directory}/amd64.info"
read -r arm64_index_digest arm64_manifest_digest arm64_attestation_digest \
  < "${temporary_directory}/arm64.info"

mapfile -t image_tags <<< "${IMAGE_TAGS}"
tag_arguments=()
expected_tags=()
image_repository=''
first_tag=''
for tag in "${image_tags[@]}"; do
  [[ -z "${tag}" ]] && continue
  repository="${tag%:*}"
  tag_name="${tag##*:}"
  if [[ "${repository}" == "${tag}" || -z "${tag_name}" ]]; then
    echo "Invalid image tag: ${tag}" >&2
    exit 1
  fi
  if [[ -z "${image_repository}" ]]; then
    image_repository="${repository}"
  elif [[ "${repository}" != "${image_repository}" ]]; then
    echo "All image tags must use the same repository" >&2
    exit 1
  fi
  tag_arguments+=(--tag "${tag}")
  expected_tags+=("${tag_name}")
  [[ -n "${first_tag}" ]] || first_tag="${tag}"
done
if [[ "${#tag_arguments[@]}" -eq 0 ]]; then
  echo "IMAGE_TAGS did not contain any tags" >&2
  exit 1
fi

docker buildx imagetools create \
  "${tag_arguments[@]}" \
  "oci-layout://${amd64_layout}@${amd64_index_digest}" \
  "oci-layout://${arm64_layout}@${arm64_index_digest}"

published_index="${temporary_directory}/published-index.json"
docker buildx imagetools inspect --raw "${first_tag}" > "${published_index}"
python3 - "${published_index}" "${amd64_manifest_digest}" \
  "${arm64_manifest_digest}" "${amd64_attestation_digest}" \
  "${arm64_attestation_digest}" <<'PY'
import json
import re
import sys
from pathlib import Path

index = json.loads(Path(sys.argv[1]).read_bytes())
expected = {
    "linux/amd64": sys.argv[2],
    "linux/arm64": sys.argv[3],
}
expected_attestations = {
    sys.argv[2]: sys.argv[4],
    sys.argv[3]: sys.argv[5],
}
manifests = index.get("manifests")
if not isinstance(manifests, list):
    raise SystemExit("Published image is not a multi-platform index")

platform_digests = {}
attestations = {}
for manifest in manifests:
    annotations = manifest.get("annotations", {})
    if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
        platform = manifest.get("platform", {})
        if (
            platform.get("os") != "unknown"
            or platform.get("architecture") != "unknown"
        ):
            raise SystemExit("Published attestation has an unexpected platform")
        reference = annotations.get("vnd.docker.reference.digest")
        if reference in attestations:
            raise SystemExit("Published index contains duplicate attestations")
        attestations[reference] = manifest.get("digest")
        continue

    platform = manifest.get("platform", {})
    key = f"{platform.get('os')}/{platform.get('architecture')}"
    if key not in expected or key in platform_digests:
        raise SystemExit(f"Unexpected platform manifest: {key}")
    platform_digests[key] = manifest.get("digest")

if platform_digests != expected:
    raise SystemExit(
        f"Published platform digests differ from verified archives: "
        f"{platform_digests}"
    )
if attestations != expected_attestations:
    raise SystemExit("Published index does not contain the verified attestations")
if len(manifests) != 4:
    raise SystemExit("Published index contains unexpected manifests")
if any(
    not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or "")
    for digest in platform_digests.values()
):
    raise SystemExit("Published index contains an invalid platform digest")

print("Published index contains only the verified images and attestations")
PY

index_digest="sha256:$(sha256sum "${published_index}" | cut -d' ' -f1)"
printf 'digest=%s\n' "${index_digest}" >> "${GITHUB_OUTPUT}"
echo "Published index digest: ${index_digest}"

if [[ "${CHECK_REGISTRY_TAGS:-false}" == 'true' ]]; then
  repository_path="${image_repository#*/}"
  tags_file="${temporary_directory}/registry-tags.json"
  curl --fail --silent --show-error \
    "${CHECK_REGISTRY_API}/v2/${repository_path}/tags/list" \
    > "${tags_file}"
  python3 - "${tags_file}" "${expected_tags[@]}" <<'PY'
import json
import sys
from pathlib import Path

document = json.loads(Path(sys.argv[1]).read_bytes())
actual = sorted(document.get("tags") or [])
expected = sorted(sys.argv[2:])
if actual != expected:
    raise SystemExit(
        f"Registry tags differ from the requested tags: {actual}"
    )
print(f"Registry contains only the requested tags: {', '.join(actual)}")
PY
fi
