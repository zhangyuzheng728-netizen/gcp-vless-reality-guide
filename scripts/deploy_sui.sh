#!/usr/bin/env bash
# Generic sanitized S-UI deployment script for Docker Compose.
# Supports default port 443 and Nginx/Caddy coexistence ports (e.g., --port 8443),
# strictly binds the S-UI panel to 127.0.0.1, enforces ./db:/app/db and ./cert:/app/cert
# persistence mounts, runs preflight port conflict checks, and verifies post-deploy health.

set -euo pipefail

DEFAULT_PORT="443"
DEFAULT_PANEL_PORT="2095"
DEFAULT_DEPLOY_DIR="/opt/s-ui"
DEFAULT_IMAGE="alireza7/s-ui:1.7.0"
CONTAINER_NAME="s-ui"
CONTAINER_PANEL_PORT="2095"

VLESS_PORT="${DEFAULT_PORT}"
PANEL_PORT="${DEFAULT_PANEL_PORT}"
DEPLOY_DIR="${DEFAULT_DEPLOY_DIR}"
IMAGE="${DEFAULT_IMAGE}"
DRY_RUN="false"

log_info() {
  printf '[INFO] %s\n' "$*"
}

log_warn() {
  printf '[WARN] %s\n' "$*" >&2
}

log_error() {
  printf '[ERROR] %s\n' "$*" >&2
}

usage() {
  cat <<'EOF'
Usage: deploy_sui.sh [OPTIONS]

Deploy S-UI (alireza7/s-ui) via Docker Compose with loopback-only panel binding
and explicit persistent storage mounts (./db:/app/db and ./cert:/app/cert).

Options:
  --port <port>          Public VLESS + Reality port (1-65535, default: 443).
                         Use --port 8443 if port 443 is occupied by Nginx/Caddy.
  --panel-port <port>    Host loopback port for S-UI web panel (1-65535, default: 2095).
                         Always bound strictly to 127.0.0.1:<panel-port>:2095.
  --deploy-dir <dir>     Deployment directory on host (default: /opt/s-ui).
  --image <image>        Docker image reference (default: alireza7/s-ui:1.7.0).
  --dry-run              Run argument validation and preflight port checks, then
                         print the generated docker-compose.yml without writing
                         files or calling Docker.
  -h, --help             Show this help message and exit.

Environment overrides:
  PORT_CHECK_CMD         Optional shell command used to list listening host sockets
                         for deterministic preflight conflict testing (defaults to
                         'ss -tulnp' / 'ss -tuln' / 'netstat -tulnp').

Examples:
  ./scripts/deploy_sui.sh --dry-run
  ./scripts/deploy_sui.sh --port 8443 --panel-port 2095 --deploy-dir /opt/s-ui
EOF
}

validate_port() {
  local label="$1"
  local value="$2"
  if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]]; then
    log_error "Invalid ${label} '${value}': must be an integer between 1 and 65535."
    exit 1
  fi
  if (( value < 1 || value > 65535 )); then
    log_error "Invalid ${label} '${value}': must be between 1 and 65535."
    exit 1
  fi
}

validate_deploy_dir() {
  local dir="$1"
  if [[ -z "${dir}" ]]; then
    log_error "Invalid --deploy-dir: path must not be empty."
    exit 1
  fi
  if [[ "${dir}" == "/" ]]; then
    log_error "Invalid --deploy-dir '/': refusing to deploy directly into filesystem root."
    exit 1
  fi
  if [[ "${dir}" =~ [[:cntrl:]] ]]; then
    log_error "Invalid --deploy-dir: path must not contain control characters."
    exit 1
  fi
}

validate_image() {
  local img="$1"
  if [[ -z "${img}" ]]; then
    log_error "Invalid --image: image reference must not be empty."
    exit 1
  fi
  if [[ "${img}" =~ [[:space:][:cntrl:]\"\'] ]]; then
    log_error "Invalid --image '${img}': must not contain whitespace, quotes, or control characters."
    exit 1
  fi
}

require_option_value() {
  local opt="$1"
  local remaining="$2"
  if (( remaining < 2 )); then
    log_error "Option '${opt}' requires a value."
    exit 1
  fi
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --port)
        require_option_value "$1" "$#"
        VLESS_PORT="$2"
        shift 2
        ;;
      --port=*)
        VLESS_PORT="${1#*=}"
        shift
        ;;
      --panel-port)
        require_option_value "$1" "$#"
        PANEL_PORT="$2"
        shift 2
        ;;
      --panel-port=*)
        PANEL_PORT="${1#*=}"
        shift
        ;;
      --deploy-dir)
        require_option_value "$1" "$#"
        DEPLOY_DIR="$2"
        shift 2
        ;;
      --deploy-dir=*)
        DEPLOY_DIR="${1#*=}"
        shift
        ;;
      --image)
        require_option_value "$1" "$#"
        IMAGE="$2"
        shift 2
        ;;
      --image=*)
        IMAGE="${1#*=}"
        shift
        ;;
      --dry-run)
        DRY_RUN="true"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        log_error "Unknown argument: '$1'. Run with --help for usage."
        exit 1
        ;;
    esac
  done
}

collect_listening_sockets() {
  if [[ -n "${PORT_CHECK_CMD:-}" ]]; then
    bash -c "${PORT_CHECK_CMD}"
    return $?
  fi

  if command -v ss >/dev/null 2>&1; then
    ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true
    return 0
  fi

  if command -v netstat >/dev/null 2>&1; then
    netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null || true
    return 0
  fi

  if command -v lsof >/dev/null 2>&1; then
    lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null || true
    return 0
  fi

  log_warn "Neither 'ss', 'netstat', nor 'lsof' is installed; skipping automatic host port scan."
  return 0
}

find_port_conflict_line() {
  local snapshot="$1"
  local port="$2"
  if [[ -z "${snapshot}" ]]; then
    return 1
  fi
  # Match exact :<port> token boundary (e.g. 0.0.0.0:443 or [::]:443) without matching :4430.
  # Use -m 1 to stop on first match without triggering SIGPIPE under pipefail.
  printf '%s\n' "${snapshot}" | grep -E -m 1 "(^|[[:space:]])[^[:space:]]*:${port}([[:space:]]|$)"
}

preflight_port_checks() {
  local snapshot
  if ! snapshot="$(collect_listening_sockets)"; then
    log_error "Port conflict check command failed."
    exit 1
  fi

  local conflict_line=""
  if conflict_line="$(find_port_conflict_line "${snapshot}" "${VLESS_PORT}")" && [[ -n "${conflict_line}" ]]; then
    if [[ "${VLESS_PORT}" == "443" ]]; then
      log_error "Host port 443 is already occupied (${conflict_line}). Re-run with an alternative port such as --port 8443 (e.g. when coexisting with Nginx/Caddy)."
    else
      local alt_ports=()
      local candidate
      for candidate in 8443 2053 2083 2087; do
        if [[ "${candidate}" != "${VLESS_PORT}" && "${candidate}" != "${PANEL_PORT}" ]]; then
          alt_ports+=("${candidate}")
          if (( ${#alt_ports[@]} == 2 )); then
            break
          fi
        fi
      done
      log_error "Host VLESS port ${VLESS_PORT} is already occupied (${conflict_line}). Choose a free port via --port <port> (for example, --port ${alt_ports[0]} or --port ${alt_ports[1]})."
    fi
    exit 1
  fi

  if conflict_line="$(find_port_conflict_line "${snapshot}" "${PANEL_PORT}")" && [[ -n "${conflict_line}" ]]; then
    local suggested_panel_port
    if (( PANEL_PORT < 65535 )); then
      suggested_panel_port="$(( PANEL_PORT + 1 ))"
    else
      suggested_panel_port="2096"
    fi
    log_error "Host panel port ${PANEL_PORT} is already occupied (${conflict_line}). Re-run with --panel-port ${suggested_panel_port}."
    exit 1
  fi
}

render_compose() {
  cat <<EOF
# Generated by scripts/deploy_sui.sh
services:
  s-ui:
    image: ${IMAGE}
    container_name: ${CONTAINER_NAME}
    hostname: "${CONTAINER_NAME}"
    restart: unless-stopped
    tty: true
    ports:
      - "127.0.0.1:${PANEL_PORT}:${CONTAINER_PANEL_PORT}"
      - "${VLESS_PORT}:${VLESS_PORT}"
    volumes:
      - "./db:/app/db"
      - "./cert:/app/cert"
    healthcheck:
      test: ["CMD-SHELL", "nc -z 127.0.0.1 ${CONTAINER_PANEL_PORT} || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
EOF
}

verify_docker_prereqs() {
  if ! command -v docker >/dev/null 2>&1; then
    log_error "Docker CLI not found. Install Docker Engine before deploying S-UI."
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    log_error "Docker Compose v2 ('docker compose') not available. Install docker-compose-plugin."
    exit 1
  fi
}

probe_loopback_panel() {
  local port="$1"
  if command -v curl >/dev/null 2>&1; then
    # Any HTTP response from the loopback panel proves the listener is accepting connections.
    curl -sS --max-time 3 -o /dev/null "http://127.0.0.1:${port}/" >/dev/null 2>&1 && return 0
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "${port}" >/dev/null 2>&1 && return 0
  fi
  if (exec 3<>"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then
    exec 3>&-
    return 0
  fi
  return 1
}

post_deploy_health_checks() {
  local attempts=15
  local delay_sec=2
  local running="false"
  local panel_ready="false"

  log_info "Running post-deploy container and loopback panel health checks..."
  for (( i = 1; i <= attempts; i++ )); do
    running="$(docker inspect -f '{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null || echo "false")"
    if [[ "${running}" == "true" ]] && probe_loopback_panel "${PANEL_PORT}"; then
      panel_ready="true"
      break
    fi
    sleep "${delay_sec}"
  done

  if [[ "${running}" != "true" ]]; then
    log_error "Container '${CONTAINER_NAME}' is not running. Inspect logs with: docker logs ${CONTAINER_NAME}"
    exit 1
  fi

  if [[ "${panel_ready}" != "true" ]]; then
    log_error "Loopback panel check failed on 127.0.0.1:${PANEL_PORT}. Inspect logs with: docker logs ${CONTAINER_NAME}"
    exit 1
  fi

  log_info "Container '${CONTAINER_NAME}' is running and panel is reachable on 127.0.0.1:${PANEL_PORT}."
}

main() {
  parse_args "$@"

  validate_port "--port" "${VLESS_PORT}"
  validate_port "--panel-port" "${PANEL_PORT}"
  if [[ "${VLESS_PORT}" == "${PANEL_PORT}" ]]; then
    log_error "--port (${VLESS_PORT}) and --panel-port (${PANEL_PORT}) must be different."
    exit 1
  fi
  validate_deploy_dir "${DEPLOY_DIR}"
  validate_image "${IMAGE}"

  preflight_port_checks

  local compose_content
  compose_content="$(render_compose)"

  if [[ "${DRY_RUN}" == "true" ]]; then
    log_info "[DRY-RUN] Target directory: ${DEPLOY_DIR} (no files or directories created)"
    log_info "[DRY-RUN] VLESS port: ${VLESS_PORT} | Panel binding: 127.0.0.1:${PANEL_PORT}:${CONTAINER_PANEL_PORT} | Image: ${IMAGE}"
    printf '%s\n' "${compose_content}"
    exit 0
  fi

  verify_docker_prereqs

  mkdir -p "${DEPLOY_DIR}/db" "${DEPLOY_DIR}/cert"
  local compose_file="${DEPLOY_DIR}/docker-compose.yml"
  local tmp_compose="${compose_file}.tmp.$$"
  printf '%s\n' "${compose_content}" > "${tmp_compose}"
  mv -f "${tmp_compose}" "${compose_file}"

  log_info "Wrote ${compose_file} with persistent mounts ./db:/app/db and ./cert:/app/cert."
  log_info "Starting S-UI via docker compose..."
  docker compose -f "${compose_file}" up -d

  post_deploy_health_checks

  log_info "Deployment complete. Access the panel securely via SSH tunnel:"
  log_info "  ssh -N -L ${PANEL_PORT}:127.0.0.1:${PANEL_PORT} <user>@<server-ip>"
  log_info "Then open http://127.0.0.1:${PANEL_PORT}/app/ in your local browser and change the default admin password immediately."
}

main "$@"
