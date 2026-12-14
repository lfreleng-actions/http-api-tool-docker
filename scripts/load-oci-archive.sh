#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

# Load a BuildKit OCI archive into Docker without changing any blob.
#
# Usage: bash scripts/load-oci-archive.sh <archive.tar> <name:tag>
#
# Docker's classic image store cannot load BuildKit's nested OCI index.
# Load a copy with the Docker-format manifest.json instead, leaving the
# original archive for publication.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <archive.tar> <name:tag>" >&2
  exit 2
fi

archive="$1"
name="$2"

work="$(mktemp -d)"
trap 'rm -rf "${work}" "${work}.tar"' EXIT
tar -xf "${archive}" -C "${work}"

blob() {
  printf '%s/blobs/sha256/%s' "${work}" "${1#sha256:}"
}

root="$(jq -r '.manifests
  | if length == 1 then .[0].digest
    else error("expected one root descriptor") end' "${work}/index.json")"
jq -e '.mediaType == "application/vnd.oci.image.index.v1+json"' \
  "$(blob "${root}")" > /dev/null
image="$(jq -r '[.manifests[]
    | select(.annotations["vnd.docker.reference.type"]
      != "attestation-manifest")]
  | if length == 1 then .[0].digest
    else error("expected one platform image manifest") end' \
  "$(blob "${root}")")"
config="$(jq -r '.config.digest' "$(blob "${image}")")"

jq --arg n "${name}" '[{
    Config: ("blobs/sha256/" + (.config.digest | ltrimstr("sha256:"))),
    RepoTags: [$n],
    Layers: [.layers[].digest | "blobs/sha256/" + ltrimstr("sha256:")]
  }]' "$(blob "${image}")" > "${work}/manifest.json"
tar -cf "${work}.tar" -C "${work}" .
docker load -i "${work}.tar"

loaded="$(docker image inspect --format '{{.Id}}' "${name}")"
echo "Root index:        ${root}"
echo "Platform manifest: ${image}"
echo "Config:            ${config}"
echo "Loaded image ID:   ${loaded}"
if [ "${loaded}" != "${config}" ] && [ "${loaded}" != "${root}" ]; then
  echo "::error::The loaded image is not the image in ${archive}" >&2
  exit 1
fi
