#!/usr/bin/env bash
# Run as the normal user in a dedicated Ubuntu/Debian lab VM.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
MODE="${1:-install}"
[[ "$MODE" == install || "$MODE" == --check ]] || { echo "Usage: bash lab/setup.sh [--check]" >&2; exit 2; }
fail() { echo "ERROR: $*" >&2; exit 1; }
[[ $EUID != 0 ]] || fail "Run as your normal VM user, not as root."
source /etc/os-release
case "$ID:$VERSION_ID" in
  ubuntu:26.04|ubuntu:24.04|debian:13) ;;
  *) fail "Expected Ubuntu 26.04/24.04 or Debian 13 in a dedicated VM." ;;
esac

[[ "$(uname -m)" == x86_64 ]] || fail "Expected amd64 architecture."
LAB_HOME="${CVE2PATCH_LAB_HOME:-$HOME/CVE2Patch-lab}"
REPO="$LAB_HOME/vulhub"
# Packages already present are never upgraded by this script.
missing=()
for pkg in ca-certificates curl gnupg git python3; do
  if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then missing+=("$pkg"); fi
done
if (("${#missing[@]}")); then
  [[ "$MODE" != --check ]] || fail "Missing packages: ${missing[*]}"
  sudo apt-get update
  sudo apt-get install -y "${missing[@]}"
fi
read -r SHA DVER CVER FVER < <(python3 -c 'import json; d=json.load(open("lab_config.json")); print(*(d[k] for k in ("vulhub_commit", "docker_version", "compose_version", "falco_version")))')
version_of() {
  case "$1" in
    docker) docker --version | sed -E 's/^Docker version ([^,]+),.*/\1/' ;;
    compose) docker compose version --short | sed 's/^v//' ;;
    falco) falco --version 2>/dev/null | awk '/^Falco version:/ && !found {print $3; found=1}' ;;
  esac
}
require_version() {
  local actual
  actual="$(version_of "$1")" || fail "Cannot read $1 version"
  [[ "$actual" == "$2" ]] || fail "$1: found $actual, expected $2. Existing installation left unchanged."
  echo "OK $1 $actual"
}
apt_version() {
  local result
  result="$(apt-cache madison "$1" | awk -F'|' -v want="$2" '{v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); x=v; sub(/^[0-9]+:/,"",x); if(x==want || index(x,want"-")==1 || index(x,want"~")==1 || index(x,want"+")==1){print v; exit}}')"
  [[ -n "$result" ]] || fail "Reference version $2 of $1 unavailable in APT; no automatic fallback."
  printf '%s' "$result"
}
if command -v docker >/dev/null; then require_version docker "$DVER"; fi
if docker compose version >/dev/null 2>&1; then require_version compose "$CVER"; fi
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  [[ "$MODE" != --check ]] || fail "Docker or Compose missing."
  # Do not silently replace packages installed from a different distribution.
  for pkg in docker.io docker-compose docker-compose-v2 podman-docker containerd runc; do
    if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then
      fail "Conflicting package $pkg; review manually."
    fi
  done
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${UBUNTU_CODENAME:-$VERSION_CODENAME} stable" | sudo tee /etc/apt/sources.list.d/cve2patch-docker.list >/dev/null
  sudo chmod 0644 /etc/apt/sources.list.d/cve2patch-docker.list
  sudo apt-get update
  if ! command -v docker >/dev/null; then
    dv="$(apt_version docker-ce "$DVER")"; cv="$(apt_version docker-ce-cli "$DVER")"; cpv="$(apt_version docker-compose-plugin "$CVER")"
    sudo apt-get install -y "docker-ce=$dv" "docker-ce-cli=$cv" containerd.io "docker-compose-plugin=$cpv"
  else
    cpv="$(apt_version docker-compose-plugin "$CVER")"
    sudo apt-get install -y "docker-compose-plugin=$cpv"
  fi
fi
require_version docker "$DVER"
require_version compose "$CVER"
if ! command -v falco >/dev/null; then
  [[ "$MODE" != --check ]] || fail "Falco missing."
  key="$(mktemp)"; trap 'rm -f "$key" "$key.gpg"' EXIT
  curl -fsSL https://falco.org/repo/falcosecurity-packages.asc -o "$key"
  gpg --batch --yes --dearmor --output "$key.gpg" "$key"
  sudo install -m 0644 "$key.gpg" /usr/share/keyrings/cve2patch-falco.gpg
  echo 'deb [signed-by=/usr/share/keyrings/cve2patch-falco.gpg] https://download.falco.org/packages/deb stable main' | sudo tee /etc/apt/sources.list.d/cve2patch-falco.list >/dev/null
  sudo chmod 0644 /etc/apt/sources.list.d/cve2patch-falco.list
  sudo apt-get update
  fv="$(apt_version falco "$FVER")"
  sudo env FALCO_DRIVER_CHOICE=modern_ebpf FALCOCTL_ENABLED=no apt-get install -y "falco=$fv"
fi
require_version falco "$FVER"
if [[ "$MODE" == install ]]; then
  for service in docker falco-modern-bpf.service; do
    if systemctl is-enabled --quiet "$service" && systemctl is-active --quiet "$service"; then
      echo "OK $service already enabled and active"
    else
      sudo systemctl enable --now "$service"
    fi
  done
fi
systemctl is-active --quiet docker || fail "Docker service inactive."
systemctl is-active --quiet falco-modern-bpf.service || fail "Falco modern eBPF service inactive."
if [[ ! -d "$REPO/.git" ]]; then
  [[ "$MODE" != --check ]] || fail "Vulhub checkout missing in $REPO."
  [[ ! -e "$REPO" ]] || fail "$REPO exists but is not a Git checkout."
  mkdir -p "$LAB_HOME"
  git clone --no-checkout --depth 1 https://github.com/vulhub/vulhub.git "$REPO"
  if [[ "$(git -C "$REPO" rev-parse HEAD)" != "$SHA" ]]; then
    git -C "$REPO" fetch --depth 1 origin "$SHA"
  fi
  git -C "$REPO" checkout --detach "$SHA"
fi
[[ "$(git -C "$REPO" rev-parse HEAD)" == "$SHA" ]] || fail "Vulhub commit differs. Existing checkout left unchanged; use a separate LAB_HOME."
# Local untracked lab/ results are allowed; reviewed tracked changes are not.
git -C "$REPO" diff --quiet HEAD -- || fail "Vulhub tracked files modified; review first."
echo "OK Vulhub $SHA"
echo "OS: $PRETTY_NAME | kernel: $(uname -r)"
echo "Lab home: $LAB_HOME"
echo "Setup/check complete. Run: python3 lab/lab.py list (from project root)."
