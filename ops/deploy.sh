set -euo pipefail
umask 077

ssh_tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$ssh_tmp_dir"' EXIT

printf '%s\n' "$SSH_PRIVATE_KEY" |
  tr -d '\r' > "$ssh_tmp_dir/key"

printf '%s\n' "$SSH_KNOWN_HOSTS" |
  tr -d '\r' > "$ssh_tmp_dir/known_hosts"
  
ssh_vps() {
  ssh -T \
    -i "$ssh_tmp_dir/key" \
    -p "$SSH_PORT" \
    -o BatchMode=yes \
    -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=yes \
    -o "UserKnownHostsFile=$ssh_tmp_dir/known_hosts" \
    -o ConnectTimeout=15 \
    "$SSH_USER@$SSH_HOST" "$@"
}

ssh_vps "whoami"
ssh_vps "docker compose version"

: "${PRODUCTION_ENV:?Create PRODUCTION_ENV in the production environment}"

printf '%s\n' "$PRODUCTION_ENV" |
  tr -d '\r' > "$ssh_tmp_dir/.env"

docker compose --env-file "$ssh_tmp_dir/.env" \
  -f compose.yaml -f compose.prod.yaml config --quiet

release_dir="/opt/vibestation/releases/${GITHUB_SHA}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"

ssh_vps "install -d -m 700 '$release_dir'"

tar -czf - \
  compose.yaml compose.prod.yaml litellm.yaml librechat.yaml mongo-init.js conf ops/create-vibe-user.py \
  -C "$ssh_tmp_dir" .env |
  ssh_vps "tar -xzf - --no-same-owner --same-permissions -C '$release_dir'"

ssh_vps "bash -s -- '$release_dir'" <<'REMOTE'
set -euo pipefail

cd "$1"
chmod 600 .env

dc() {
  docker compose -p vibestation --env-file .env \
    -f compose.yaml -f compose.prod.yaml "$@"
}

dc config --quiet
dc pull
dc up -d --wait --wait-timeout 600
REMOTE

ssh_vps 'curl --fail --silent --show-error \
  --retry 150 --retry-all-errors --retry-delay 2 \
  --retry-max-time 300 --max-time 5 \
  http://127.0.0.1:4000/health/readiness' |
  jq -e '.status == "healthy" and .db == "connected"'

curl --fail --silent --show-error \
  --retry 60 --retry-all-errors --retry-delay 2 \
  --retry-max-time 180 --max-time 10 \
  --output /dev/null \
  https://vibe-chat.thedivazo.dev/readyz

api_status="$(curl --silent --show-error \
  --retry 60 --retry-all-errors --retry-delay 2 \
  --retry-max-time 180 --max-time 10 \
  --output /dev/null --write-out '%{http_code}' \
  https://vibe-station.thedivazo.dev/v1/models)"

if [ "$api_status" != "401" ]; then
  printf 'Unexpected LiteLLM HTTP status: %s\n' "$api_status"
  exit 1
fi

ssh_vps "ln -sfnT '$release_dir' /opt/vibestation/current"

printf 'Deployment completed\n'