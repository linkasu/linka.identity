#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

dropin=/etc/systemd/system/docker.service.d/90-linka-registry-ssh.conf
target=linka-registry-ci@linka.su
proxy=socks5h://127.0.0.1:18443
directory=

fail() {
  printf '%s\n' "registry SSH proxy: $1" >&2
  exit 1
}

[[ $# == 1 && ( $1 == start || $1 == stop ) ]] || fail 'expected start or stop'
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]] ||
  fail 'requires GitHub-hosted Linux'
[[ -n ${RUNNER_TEMP:-} && -d $RUNNER_TEMP ]] || fail 'missing runner temp'
runner_temp=$(cd -- "$RUNNER_TEMP" && pwd -P)
[[ $runner_temp != *$'\n'* && $runner_temp != *$'\r'* ]] || fail 'invalid runner temp'

public_config() {
  printf '# Owned registry SSH proxy: %s\n' "$directory"
  printf '%s\n' '[Service]' \
    'Environment="HTTP_PROXY=socks5h://127.0.0.1:18443"' \
    'Environment="HTTPS_PROXY=socks5h://127.0.0.1:18443"' \
    'Environment="NO_PROXY=ghcr.io,.githubusercontent.com,.github.com"'
}

validate_directory() {
  [[ $directory == "$runner_temp"/registry-ssh.* &&
     ${directory##*/} =~ ^registry-ssh\.[a-zA-Z0-9]+$ &&
     ${directory%/*} == "$runner_temp" && ! -L $directory ]] || return 1
  [[ -e $directory ]] || return 0
  [[ -d $directory && -O $directory &&
     $(cd -- "$directory" && pwd -P) == "$directory" &&
     $(stat -c %a -- "$directory") == 700 ]]
}

cleanup() {
  local status=0 name master_status master_pid master_pending=0
  local master_pattern='^Master running \(pid=([1-9][0-9]*)\)[[:space:]]*$'
  validate_directory || { printf '%s\n' 'registry SSH proxy: unsafe cleanup directory' >&2; return 1; }
  [[ -d $directory ]] || return 0
  if [[ -S $directory/control && ! -L $directory/control && -O $directory/control ]]; then
    if master_status=$(timeout 30 ssh -F /dev/null -S "$directory/control" \
      -o IdentityAgent=none -o BatchMode=yes -O check "$target" 2>&1) &&
      [[ $master_status =~ $master_pattern ]] &&
      master_pid=${BASH_REMATCH[1]} && [[ $master_pid != 1 ]] &&
      timeout 30 ssh -F /dev/null -S "$directory/control" -o IdentityAgent=none \
        -o BatchMode=yes -O exit "$target" >/dev/null 2>&1 &&
      timeout 30 tail --pid="$master_pid" -f /dev/null >/dev/null 2>&1; then
      if [[ -S $directory/control && ! -L $directory/control && -O $directory/control ]]; then
        rm -- "$directory/control" || status=1
      elif [[ -e $directory/control || -L $directory/control ]]; then
        status=1
      fi
    else
      status=1
      master_pending=1
    fi
  elif [[ -e $directory/control || -L $directory/control ]]; then
    status=1
  fi
  # Compare freshly generated public bytes, never trust a stored cleanup command.
  if [[ -e $dropin || -L $dropin ]]; then
    if public_config | sudo -n timeout 30 sh -c '
      test -f "$1" && test ! -L "$1" &&
      cmp -s -- "$1" - && rm -- "$1"
    ' sh "$dropin" >/dev/null 2>&1; then
      sudo -n timeout 30 systemctl daemon-reload >/dev/null 2>&1 || status=1
      sudo -n timeout 30 systemctl restart docker >/dev/null 2>&1 || status=1
    else
      status=1
    fi
  fi
  # Keep unknown files and failed control sockets, but always attempt secret cleanup.
  for name in key known_hosts config target; do
    if [[ -f $directory/$name && ! -L $directory/$name && -O $directory/$name ]]; then
      rm -- "$directory/$name" || status=1
    elif [[ -e $directory/$name || -L $directory/$name ]]; then
      status=1
    fi
  done
  if [[ $master_pending == 0 ]]; then
    rmdir -- "$directory" 2>/dev/null || status=1
  fi
  if [[ $status != 0 ]]; then
    printf '%s\n' 'registry SSH proxy: cleanup incomplete; owned state retained' >&2
  fi
  return "$status"
}

if [[ $1 == stop ]]; then
  unset REGISTRY_SSH_PRIVATE_KEY REGISTRY_SSH_KNOWN_HOSTS
  directory=${REGISTRY_SSH_DIRECTORY:-}
  [[ -n $directory ]] || exit 0
  cleanup
  exit
fi

[[ -n ${GITHUB_ENV:-} && -f $GITHUB_ENV && -w $GITHUB_ENV ]] || fail 'missing GitHub environment file'
[[ -n ${REGISTRY_SSH_PRIVATE_KEY:-} && -n ${REGISTRY_SSH_KNOWN_HOSTS:-} ]] ||
  fail 'missing dedicated SSH secrets'
private_key=$REGISTRY_SSH_PRIVATE_KEY
host_pins=$REGISTRY_SSH_KNOWN_HOSTS
unset REGISTRY_SSH_PRIVATE_KEY REGISTRY_SSH_KNOWN_HOSTS
containers=$(docker ps -q 2>/dev/null) || fail 'cannot inspect running containers'
[[ -z $containers ]] || fail 'running containers forbid daemon restart'
[[ ! -e $dropin && ! -L $dropin ]] || fail 'task drop-in already exists'
[[ -z ${REGISTRY_SSH_DIRECTORY:-} ]] || fail 'transport already has runner state'

directory=$(mktemp -d "$runner_temp/registry-ssh.XXXXXXXX")
trap 'result=$?; if [[ $result != 0 ]]; then cleanup || :; printf "%s\n" "registry SSH proxy: start failed" >&2; fi; exit "$result"' EXIT
trap 'exit 1' HUP INT TERM
printf 'REGISTRY_SSH_DIRECTORY=%s\n' "$directory" >> "$GITHUB_ENV"
printf '%s\n' "$private_key" > "$directory/key"
printf '%s\n' "$host_pins" > "$directory/known_hosts"
unset private_key host_pins
chmod 600 "$directory/key" "$directory/known_hosts"
public_config > "$directory/config"

ssh -F /dev/null -M -fN -S "$directory/control" -D 127.0.0.1:18443 \
  -p 22 -i "$directory/key" \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$directory/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -o ExitOnForwardFailure=yes \
  -o PreferredAuthentications=publickey -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no -o ConnectTimeout=15 \
  -o ServerAliveInterval=15 -o ServerAliveCountMax=2 \
  "$target" >/dev/null 2>&1
sudo -n timeout 30 mkdir -p -- "${dropin%/*}" >/dev/null 2>&1
sudo -n timeout 30 sh -c 'set -C; umask 022; cat > "$1"' sh "$dropin" \
  < "$directory/config" >/dev/null 2>&1
sudo -n timeout 30 systemctl daemon-reload >/dev/null 2>&1
sudo -n timeout 30 systemctl restart docker >/dev/null 2>&1
actual=$(docker info --format '{{.HTTPProxy}} {{.HTTPSProxy}}' 2>/dev/null)
[[ $actual == "$proxy $proxy" ]] || fail 'daemon proxy validation failed'
