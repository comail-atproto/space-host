#!/usr/bin/env bash
# Uses synthetic accounts and an isolated Docker network. No ports are published.
set -euo pipefail
umask 077

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"
lock_file="${repo_root}/providers/official-spaces-client-20261124.lock"
for tool in awk docker go mktemp npm openssl shasum; do
  command -v "${tool}" >/dev/null || {
    printf 'required tool is missing: %s\n' "${tool}" >&2
    exit 1
  }
done

lock_value() {
  awk -v wanted="$1" '$1 == wanted { print $2; found=1; exit } END { if (!found) exit 1 }' "${lock_file}"
}
image_name="$(lock_value pds_image)"
digest="$(lock_value pds_manifest_digest)"
platform="$(lock_value pds_platform)"
commit="$(lock_value pds_commit)"
image="${image_name}@${digest}"
docker_host="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
case "${docker_host}" in
  unix:///*) ;;
  *) printf 'proof requires a local Unix-socket Docker context\n' >&2; exit 1 ;;
esac

runtime_dir="$(mktemp -d /tmp/comail-atmail.XXXXXX)"
run_id="${runtime_dir##*.}"
container="comail-atmail-${run_id}"
network="comail-atmail-net-${run_id}"
volume="comail-atmail-data-${run_id}"
resource_label="comail.proof.run=${run_id}"
mkdir -p "${runtime_dir}/docker-config" "${runtime_dir}/proof"
export DOCKER_HOST="${docker_host}"
export DOCKER_CONFIG="${runtime_dir}/docker-config"

remove_owned() {
  local kind="$1" name="$2" label
  if ! docker "${kind}" inspect "${name}" >/dev/null 2>&1; then return 0; fi
  if [[ "${kind}" == container ]]; then
    label="$(docker container inspect --format '{{ index .Config.Labels "comail.proof.run" }}' "${name}")"
  else
    label="$(docker "${kind}" inspect --format '{{ index .Labels "comail.proof.run" }}' "${name}")"
  fi
  if [[ "${label}" != "${run_id}" ]]; then
    printf 'refusing to remove unowned %s\n' "${kind}" >&2
    return 1
  fi
  case "${kind}" in
    container) docker rm -f "${name}" >/dev/null ;;
    network) docker network rm "${name}" >/dev/null ;;
    volume) docker volume rm "${name}" >/dev/null ;;
  esac
  if docker "${kind}" inspect "${name}" >/dev/null 2>&1; then return 1; fi
}

cleanup() {
  local status=$? failed=0
  trap - EXIT INT TERM
  set +e
  remove_owned container "${container}" || failed=1
  remove_owned network "${network}" || failed=1
  remove_owned volume "${volume}" || failed=1
  case "${runtime_dir}" in
    /tmp/comail-atmail.*) rm -rf -- "${runtime_dir}" || failed=1 ;;
    *) failed=1 ;;
  esac
  if (( failed != 0 )); then printf 'Atmail proof cleanup failed\n' >&2; fi
  if (( status != 0 )); then exit "${status}"; fi
  exit "${failed}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# These shared inputs also serve the older mailbox proof.
for key in container_runner plc_mock tls_proxy bearer_helper; do
  path="$(awk -F= -v key="${key}" '$1 == key {print $2}' providers/official-spaces-alpha-mailbox-validation.lock)"
  expected="$(awk -F= -v key="${key}_sha256" '$1 == key {print $2}' providers/official-spaces-alpha-mailbox-validation.lock)"
  actual="$(shasum -a 256 "${path}" | awk '{print $1}')"
  if [[ -z "${expected}" || "${actual}" != "${expected}" ]]; then
    printf 'shared proof input hash mismatch: %s\n' "${key}" >&2
    exit 1
  fi
done
cp scripts/testdata/official-spaces-alpha-plc-mock.mjs "${runtime_dir}/proof/plc-mock.mjs"
cp scripts/testdata/official-spaces-alpha-run-with-plc.sh "${runtime_dir}/proof/run-with-plc.sh"
cp scripts/testdata/official-spaces-alpha-tls-proxy.mjs "${runtime_dir}/proof/tls-proxy.mjs"
cp scripts/testdata/atmail-prepare-proof.mjs "${runtime_dir}/proof/prepare.mjs"
npm --prefix internal/spacesdk run build >&2
# An arm64 host runs a native proof binary inside the amd64 container.
CGO_ENABLED=0 GOOS=linux GOARCH="${PROOF_GOARCH:-amd64}" go build -buildvcs=false -trimpath \
  -o "${runtime_dir}/proof/atmail-proof" ./scripts/testdata/atmail-mailbox-proof
chmod 700 "${runtime_dir}/proof/atmail-proof"

docker pull --platform "${platform}" "${image}" >/dev/null
if [[ "$(docker image inspect --format '{{.Descriptor.digest}}' "${image}")" != "${digest}" || \
      "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "${image}")" != "${platform}" || \
      "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "${image}")" != "${commit}" ]]; then
  printf 'pinned PDS image identity drifted\n' >&2
  exit 1
fi

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${runtime_dir}/tls-key.pem" -out "${runtime_dir}/tls-cert.pem" \
  -days 1 -subj '/CN=pds-proof.test' \
  -addext 'subjectAltName=DNS:pds-proof.test' \
  -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1
docker network create --internal --subnet 198.18.42.0/24 --label "${resource_label}" "${network}" >/dev/null
docker volume create --label "${resource_label}" "${volume}" >/dev/null
docker run --rm --platform "${platform}" --user root --entrypoint sh \
  -v "${volume}:/data" "${image}" \
  -c 'mkdir -p /data/blobs /data/actors && chown -R node:node /data'

rotation_key="$(openssl rand -hex 32)"
dpop_secret="$(openssl rand -hex 32)"
jwt_secret="$(openssl rand -hex 32)"
admin_password="$(openssl rand -hex 32)"
docker create --platform "${platform}" --name "${container}" --user root \
  --label "${resource_label}" --network "${network}" --ip 198.18.42.2 \
  --add-host pds-proof.test:198.18.42.2 --add-host plc-proof.test:127.0.0.1 -v "${volume}:/data" \
  -e PDS_HOSTNAME=pds-proof.test -e PDS_PORT=2583 -e PDS_DEV_MODE=true \
  -e PDS_DATA_DIRECTORY=/data -e PDS_BLOBSTORE_DISK_LOCATION=/data/blobs \
  -e "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX=${rotation_key}" \
  -e "PDS_DPOP_SECRET=${dpop_secret}" -e "PDS_JWT_SECRET=${jwt_secret}" \
  -e "PDS_ADMIN_PASSWORD=${admin_password}" \
  -e PDS_INVITE_REQUIRED=false -e PDS_RATE_LIMITS_ENABLED=false \
  -e PDS_DISABLE_SSRF_PROTECTION=true -e PDS_DID_PLC_URL=http://plc-proof.test:3001 \
  -e PDS_PROOF_SERVICE_ENTRY=/app/services/pds/index.ts \
  -e TLS_KEY_FILE=/tmp/comail-tls-key.pem -e TLS_CERT_FILE=/tmp/comail-tls-cert.pem \
  -e SSL_CERT_FILE=/tmp/comail-tls-cert.pem \
  --entrypoint dumb-init "${image}" -- /bin/sh -c \
  'chmod -R a+rX /proof && chmod 644 /tmp/comail-tls-*.pem && exec su node -s /bin/sh -c "exec /bin/sh /proof/run-with-plc.sh"' >/dev/null
docker cp "${runtime_dir}/proof/." "${container}:/proof" >/dev/null
docker cp "${runtime_dir}/tls-key.pem" "${container}:/tmp/comail-tls-key.pem" >/dev/null
docker cp "${runtime_dir}/tls-cert.pem" "${container}:/tmp/comail-tls-cert.pem" >/dev/null
docker start "${container}" >/dev/null

ready=false
for ((attempt=0; attempt<90; attempt++)); do
  if docker exec "${container}" node -e \
    'const r=await fetch("http://127.0.0.1:2583/xrpc/com.atproto.server.describeServer"); if(!r.ok) process.exit(1)' >/dev/null 2>&1; then
    ready=true
    break
  fi
  if [[ "$(docker container inspect --format '{{.State.Running}}' "${container}")" != true ]]; then break; fi
  sleep 1
done
if [[ "${ready}" != true ]]; then
  printf 'disposable PDS did not become ready\n' >&2
  exit 1
fi
docker exec "${container}" node /proof/prepare.mjs /tmp
docker exec "${container}" /proof/atmail-proof \
  --origin=https://pds-proof.test --plc-origin=http://127.0.0.1:3001 \
  --sender-file=/tmp/sender.json --recipient-file=/tmp/recipient.json --third-file=/tmp/third.json
