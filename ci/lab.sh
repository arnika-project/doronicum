#!/bin/bash
# lab.sh <command>: runs <command> (bash) in /lab of a container with its own Docker daemon and a
# copy of this checkout. CI uses it so the Compose setups behave the same on every runner: their
# bind mounts (../pki/certs, network-*.json, caddy/) and published ports (127.0.0.1:8081…) resolve
# inside the lab, not on a Docker host that has no checkout and is not the job's 127.0.0.1
# (Gitea act_runner jobs run in containers; act --bind on a Mac runs on the host).
#   lab.sh logs   copies /lab/build/logs to build/logs
#   lab.sh down   removes the lab
set -euo pipefail
LAB=doronicum-lab${GITHUB_RUN_ID:+-$GITHUB_RUN_ID} # one per CI run: parallel runs share the Docker host
IMAGE=docker:29-dind
cd "$(dirname "$0")/.."

case "${1:-}" in
down) docker rm -f "$LAB" >/dev/null 2>&1 || true; exit 0 ;;
logs) mkdir -p build; docker cp "$LAB:/lab/build/logs" build/ 2>/dev/null || true; exit 0 ;;
esac

if [[ "$(docker inspect -f '{{.State.Running}}' "$LAB" 2>/dev/null)" != true ]]; then
  docker rm -f "$LAB" >/dev/null 2>&1 || true
  # A runner behind an HTTP proxy: the lab's Docker daemon, image builds (build args, not kept in
  # the images) and make pki use it; the KMEs never do (their calls to each other stay direct).
  export HTTP_PROXY="${HTTP_PROXY:-${http_proxy:-}}" HTTPS_PROXY="${HTTPS_PROXY:-${https_proxy:-}}" NO_PROXY="${NO_PROXY:-${no_proxy:-}}"
  [[ -z "$HTTP_PROXY$HTTPS_PROXY" ]] || NO_PROXY="${NO_PROXY:+$NO_PROXY,}localhost,127.0.0.1,::1" # the tests' curl
  pass=()
  for v in HTTP_PROXY HTTPS_PROXY NO_PROXY GOPROXY; do [[ -z "${!v:-}" ]] || pass+=(-e "$v"); done
  echo "lab.sh: settings passed on from the runner: ${pass[*]:-none}" | sed 's/-e //g'
  curl -s -m 10 -o /dev/null https://proxy.golang.org/ && echo "lab.sh: internet from the job: yes" || echo "lab.sh: internet from the job: NO" >&2
  docker run -d --privileged --name "$LAB" ${pass[@]+"${pass[@]}"} "$IMAGE" >/dev/null # privileged: dockerd, WireGuard in Arnika
  docker exec "$LAB" apk add --no-cache -q bash make curl openssl git coreutils grep sed gawk
  docker exec "$LAB" mkdir /lab
  COPYFILE_DISABLE=1 tar -c --exclude=./build --exclude=./.git/fsmonitor--daemon.ipc . | docker exec -i "$LAB" tar -x -C /lab
  docker exec "$LAB" git config --global --add safe.directory /lab # owned by another uid than root
  for _ in $(seq 60); do docker exec "$LAB" docker info >/dev/null 2>&1 && break; sleep 1; done
  docker exec "$LAB" docker info >/dev/null || { docker logs "$LAB" | tail -20; echo "lab.sh: dockerd did not start" >&2; exit 1; }
  for net in host bridge; do # diagnosis only: builds use host (BUILD_NETWORK below)
    if docker exec "$LAB" docker run --rm --network $net -e HTTPS_PROXY -e NO_PROXY alpine:latest wget -q -T 10 -O /dev/null https://proxy.golang.org/ 2>/dev/null
    then echo "lab.sh: internet from lab containers, network $net: yes"
    else echo "lab.sh: internet from lab containers, network $net: NO" >&2; fi
  done
fi
exec docker exec -w /lab -e BUILD_NETWORK=host -e DEBUG -e CADDY_LOG_LEVEL -e ARNIKA_VERSION "$LAB" bash -euo pipefail -c "$*"
