#!/usr/bin/env bash
# CVE-2026-125812 lab control script
#   ./lab.sh up          start + install the lab  (http://127.0.0.1:8181)
#   ./lab.sh down        stop the lab (keeps volumes)
#   ./lab.sh reset       wipe everything (db + wp files) and rebuild
#   ./lab.sh status      show stack + current emulated variant
#   ./lab.sh vuln        emulate vulnerable WP Rocket 3.24.1  (default)
#   ./lab.sh patched     emulate patched   WP Rocket 3.24.2
#   ./lab.sh logs        tail the vulnerable-plugin optimisation log
#   ./lab.sh shell       shell inside the wordpress container
set -uo pipefail

cd "$(dirname "$0")"

LAB_URL="http://127.0.0.1:8181"
VARIANT_FILE="lab/mu-plugins/.variant"
VARIANT_IN_CONTAINER="/var/www/html/wp-content/mu-plugins/.variant"

c_g() { printf '\033[1;32m%s\033[0m\n' "$*"; }
c_y() { printf '\033[1;33m%s\033[0m\n' "$*"; }
c_r() { printf '\033[1;31m%s\033[0m\n' "$*"; }

wait_http() {
  local url="$1" tries="${2:-60}"
  for ((i = 1; i <= tries; i++)); do
    if curl -fsS -o /dev/null -m 3 "$url" 2>/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}

cmd_up() {
  # Apache runs as www-data inside the container: the bind-mounted plugin must
  # be world-readable or it silently fails to load.
  chmod 755 lab/mu-plugins 2>/dev/null
  chmod 644 lab/mu-plugins/*.php 2>/dev/null

  c_y "[*] starting docker compose stack"
  docker compose up -d || { c_r "[!] compose up failed"; exit 1; }

  c_y "[*] waiting for WordPress to answer on ${LAB_URL}"
  wait_http "${LAB_URL}/wp-login.php" 60 || { c_r "[!] WordPress never answered"; docker compose logs --tail 30 wordpress; exit 1; }

  c_y "[*] installing WordPress (non-interactive)"
  docker compose cp lab/install.php wordpress:/tmp/install.php >/dev/null
  docker compose exec -T wordpress php /tmp/install.php "${LAB_URL}" || { c_r "[!] install failed"; exit 1; }

  # The installer runs as root; Apache needs to own wp-content (this is exactly
  # the directory the traversal writes into).
  c_y "[*] normalising wp-content ownership"
  docker compose exec -T --user root wordpress \
    sh -c 'chown -R www-data:www-data /var/www/html/wp-content' \
    || c_r "[!] chown failed - the exploit write may be refused"

  # A queued beacon URL survives in a transient, so a later page rebuild would
  # re-drop the shell from a previous run. Start every `up` from a clean slate.
  c_y "[*] clearing stale beacon queue and dropped shells"
  docker compose exec -T wordpress php -r \
    'require "/var/www/html/wp-load.php"; delete_transient("wpr_sim_beacon_queue");' >/dev/null 2>&1 || true
  docker compose exec -T --user root wordpress sh -c \
    'rm -f /var/www/html/wp-content/wprsim-log.txt /var/www/html/wp-content/wp-rocket-config/shell.php' || true

  c_y "[*] warming the front page"
  curl -fsS -o /dev/null "${LAB_URL}/" || true

  echo
  c_g "[+] lab ready"
}

# The plugin directory is a docker bind mount; depending on the host setup it
# may not be writable from the host shell, so all writes go through the
# container (as root) - the file is the same inode either way.
set_variant() {
  local want="$1"
  if [[ "$want" == "patched" ]]; then
    docker compose exec -T --user root wordpress sh -c "echo patched > ${VARIANT_IN_CONTAINER}" 2>/dev/null \
      || { echo patched > "$VARIANT_FILE"; } 
  else
    docker compose exec -T --user root wordpress sh -c "rm -f ${VARIANT_IN_CONTAINER}" 2>/dev/null \
      || rm -f "$VARIANT_FILE"
  fi
  docker compose exec -T --user root wordpress sh -c "chmod 644 ${VARIANT_IN_CONTAINER} 2>/dev/null; true"
}

current_variant() {
  if [[ -r "$VARIANT_FILE" ]] && [[ "$(tr -d '[:space:]' < "$VARIANT_FILE" | tr 'A-Z' 'a-z')" == "patched" ]]; then
    echo "patched (WP Rocket 3.24.2 behaviour - traversal refused)"
  else
    echo "vulnerable (WP Rocket 3.24.1 behaviour)"
  fi
}

case "${1:-}" in
  up)      cmd_up ;;
  down)    docker compose down ;;
  reset)
    c_y "[*] destroying lab (volumes included)"
    docker compose down -v --remove-orphans
    rm -f "$VARIANT_FILE" 2>/dev/null || true
    cmd_up
    ;;
  status)
    docker compose ps
    echo
    echo "variant: $(current_variant)"
    echo "shell state: $(curl -s -o /dev/null -w '%{http_code}' "${LAB_URL}/wp-content/wp-rocket-config/shell.php" 2>/dev/null) (200 = webshell present)"
    ;;
  vuln)
    set_variant vuln
    c_g "[+] variant -> vulnerable (3.24.1)"
    ;;
  patched)
    set_variant patched
    c_g "[+] variant -> patched (3.24.2): traversal refused, nothing written"
    ;;
  logs)
    docker compose exec -T wordpress sh -c 'cat /var/www/html/wp-content/wprsim-log.txt 2>/dev/null || echo "(no optimisation log yet)"'
    ;;
  shell)
    docker compose exec wordpress bash ;;
  *)
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    ;;
esac
