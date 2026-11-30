#!/usr/bin/env bash
# install.sh — install systemcore on this host: the programs, this host's
# params file, the systemd unit (enabled), systemcorectl on the PATH and the
# log rotation, and start it. Once it starts, systemcore takes the network
# over: what [network.takeover] names stops configuring the NICs, and the
# setting's addresses and routes are put on them.
#
# Usage (as root, from the unpacked release):
#   ./install.sh [--prefix DIR] [--config FILE] [--setting FILE] [--no-start] [--allow-disconnect] [--yes]
#
# Options:
#   --prefix DIR        where to install (default /opt/systemcore)
#   --config FILE       this host's params file (default: the release's
#                       conf/systemcore.toml.example, whose NIC is eth0)
#   --setting FILE      the setting to start with (default: none; the first
#                       start writes [default_setting] of the params file)
#   --no-start          install and enable, but do not start: it starts at
#                       the next boot
#   --allow-disconnect  go on although the SSH connection this runs over
#                       would be cut when systemcore starts
#   --yes               answer yes to every question
#   -h, --help          this text
#
# Before the unit is installed, the installation is checked (systemcore
# -check) and what systemcore will manage is shown: the units it takes over,
# the interfaces, their addresses and the routes. Over SSH, the connection is
# checked too: an address it comes in on that the start removes, or a peer
# no route leads back to after the start, stops the install unless
# --allow-disconnect. Packages are not installed: a missing one is named.
#
# Safe to run again after it stopped part way; an installation that finished
# (the systemd unit is there) is left alone: upgrade with update.sh.

set -euo pipefail
# shellcheck source=lib/common.sh
source "$(dirname "$0")/lib/common.sh"

CONFIG_FILE=""
SETTING_FILE=""
NO_START=0
ALLOW_DISCONNECT=0
STARTED_AT=0
# CONNECTION_NOTE goes into the question before the unit is installed, when
# the connection could not be checked.
CONNECTION_NOTE=""

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) PREFIX="${2:?--prefix needs a value}"; shift ;;
            --config) CONFIG_FILE="${2:?--config needs a value}"; shift ;;
            --setting) SETTING_FILE="${2:?--setting needs a value}"; shift ;;
            --no-start) NO_START=1 ;;
            --allow-disconnect) ALLOW_DISCONNECT=1 ;;
            --yes) ASSUME_YES=1 ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1" "./install.sh --help lists them." ;;
        esac
        shift
    done
    check_prefix
    local f
    for f in "${CONFIG_FILE}" "${SETTING_FILE}"; do
        if [ -n "${f}" ] && [ ! -f "${f}" ]; then
            die "${f}: no such file"
        fi
    done
    # Copied from elsewhere, the files are read from there.
    if [ -n "${CONFIG_FILE}" ]; then CONFIG_FILE="$(realpath "${CONFIG_FILE}")"; fi
    if [ -n "${SETTING_FILE}" ]; then SETTING_FILE="$(realpath "${SETTING_FILE}")"; fi
}

# check_not_installed stops when an installation finished here (its unit is
# there). A tree without the unit is an install that stopped part way, and
# is carried on.
check_not_installed() {
    if [ -e "${UNIT_FILE}" ]; then
        die "already installed (${UNIT_FILE})" \
            "Upgrade: update.sh. Install again from scratch: uninstall.sh first."
    fi
    if [ -e "${DAEMON_DIR}/${NAME}" ]; then
        info "${PREFIX} is there without the unit: carrying on an install that stopped part way"
    fi
}

# source_config is the params file the installation will have.
source_config() {
    if [ -n "${CONFIG_FILE}" ]; then
        printf '%s\n' "${CONFIG_FILE}"
    elif [ -f "${CONF}" ]; then
        printf '%s\n' "${CONF}"
    else
        printf '%s\n' "${RELEASE_DIR}/conf/${NAME}.toml.example"
    fi
}

copy_programs() {
    mkdir -p "${DAEMON_DIR}/conf"
    replace_file "${RELEASE_DIR}/${NAME}" "${DAEMON_DIR}/${NAME}"
    replace_file "${RELEASE_DIR}/systemcorectl" "${DAEMON_DIR}/systemcorectl"
    replace_dir "${RELEASE_DIR}/template" "${DAEMON_DIR}/template"
    cp "${RELEASE_DIR}/conf/${NAME}.toml.example" "${DAEMON_DIR}/conf/"
    info "${DAEMON_DIR}: ${NAME}, systemcorectl, template/, conf/${NAME}.toml.example"
}

# place_config puts the params file and the setting in place: the ones
# given, else what an earlier run put there, else the release's example (its
# paths changed to PREFIX) and no setting.
place_config() {
    mkdir -p "$(dirname "${SETTING}")" "$(dirname "${LOG_FILE}")"
    if [ -n "${CONFIG_FILE}" ]; then
        install -m 0644 "${CONFIG_FILE}" "${CONF}"
        info "${CONF}: ${CONFIG_FILE}"
    elif [ -f "${CONF}" ]; then
        info "${CONF}: kept from the earlier run"
    else
        sed "s#/opt/systemcore/#${PREFIX}/#g" "${RELEASE_DIR}/conf/${NAME}.toml.example" >"${CONF}"
        chmod 0644 "${CONF}"
        info "${CONF}: the release's example — its NIC ([network.physical]) and the addresses of [default_setting] are most likely not this host's"
    fi
    if [ -n "${SETTING_FILE}" ]; then
        install -m 0644 "${SETTING_FILE}" "${SETTING}"
        info "${SETTING}: ${SETTING_FILE}"
    elif [ -f "${SETTING}" ]; then
        info "${SETTING}: kept from the earlier run"
    else
        info "no setting: the first start writes [default_setting] of the params file to ${SETTING}"
    fi
}

check_config() {
    run_check "${DAEMON_DIR}" "${CONF}" "${SETTING}" -ssh-connection "${SSH_CONNECTION:-}" ||
        die "the check failed (above): nothing was started" \
            "Fix ${CONF} or the setting (or give others: --config, --setting), then run install.sh again."
}

# check_connection reads the session lines of the check: what the start does
# to the SSH connection this runs over. An address the start removes, or a
# peer no route leads back to, stops unless --allow-disconnect; what the
# check could not tell is said, and asked about.
check_connection() {
    local addr="" dev="" state="" peer="" peer_state="" cut=()
    if [ -z "${SSH_CONNECTION:-}" ]; then
        warn "cannot tell which address you are connected through (no SSH_CONNECTION: a console, or sudo, which drops it): check the interfaces, addresses and routes above keep you on the network"
        CONNECTION_NOTE=" (your connection could not be checked)"
        return 0
    fi
    read -r _ _ addr dev state <<<"$(printf '%s\n' "${CHECK_OUTPUT}" | awk '$1 == "session" && $2 == "local"')" || true
    read -r _ _ peer peer_state <<<"$(printf '%s\n' "${CHECK_OUTPUT}" | awk '$1 == "session" && $2 == "peer"')" || true
    case "${state}" in
        kept) info "you are connected to ${addr} on ${dev}, which stays" ;;
        unmanaged) info "you are connected to ${addr} on ${dev}, which systemcore does not manage: it leaves the address as it is" ;;
        removed) cut+=("you are connected to ${addr} on ${dev}: systemcore removes it when it starts (the setting does not have it there)") ;;
        *)
            warn "cannot tell what the start does to ${addr:-the address you are connected to} (it is not on this host as such)"
            CONNECTION_NOTE=" (what it does to your connection is not known)"
            ;;
    esac
    case "${peer_state}" in
        onlink) info "you are connected from ${peer}, in the network of an address that stays" ;;
        routed) info "you are connected from ${peer}, which a route that stays leads to" ;;
        unmanaged) info "you are connected from ${peer} through a device systemcore does not manage" ;;
        unrouted) cut+=("you are connected from ${peer}: after the start no route leads back to it (no address that stays is in its network, and no route of the setting covers it)") ;;
        *)
            warn "cannot tell whether a route leads back to ${peer:-where you are connected from} after the start"
            CONNECTION_NOTE=" (what it does to your connection is not known)"
            ;;
    esac
    if [ ${#cut[@]} -eq 0 ]; then
        return 0
    fi
    local line
    for line in "${cut[@]}"; do
        warn "${line}"
    done
    if [ "${ALLOW_DISCONNECT}" = 1 ]; then
        warn "--allow-disconnect: going on; this connection is cut when systemcore starts"
        return 0
    fi
    die "starting systemcore would cut the connection this runs over (above); nothing was started" \
        "Keep it: put the address and a route back to you in the setting (--setting), or connect through an address the setting has." \
        "Go on all the same (from a console, or with another way in): --allow-disconnect."
}

confirm_install() {
    if [ "${NO_START}" = 1 ]; then
        confirm "Install systemcore, to start at the next boot, with the interfaces and routes above${CONNECTION_NOTE}?"
    else
        confirm "Install and start systemcore with the interfaces and routes above${CONNECTION_NOTE}?"
    fi
}

enable_unit() {
    install_unit
    systemctl enable "${UNIT}" >/dev/null 2>&1
    info "${UNIT_FILE}, enabled (starts at boot)"
    link_ctl
    install_logrotate
}

start_service() {
    if [ "${NO_START}" = 1 ]; then
        info "--no-start: it starts at the next boot, or now: systemctl start ${UNIT}"
        return 0
    fi
    STARTED_AT="$(log_size)"
    info "starting: systemcore takes the network over"
    systemctl start "${UNIT}"
    if ! wait_healthy; then
        show_failure "${STARTED_AT}"
        die "systemcore did not come up within ${HEALTH_WAIT} seconds (above)" \
            "systemd starts it again every 10 seconds. Fix what the log says, then: systemctl restart ${UNIT}." \
            "Or take it off again, giving the network back: ./uninstall.sh"
    fi
}

print_summary() {
    if [ "${NO_START}" = 0 ]; then
        report_startup "${STARTED_AT}"
    fi
    info "installed $(service_version "${DAEMON_DIR}") in ${PREFIX}"
    info "the log: ${LOG_FILE}; the state: systemcorectl status"
    info "update.sh, update.sh --rollback and uninstall.sh run from this release, or a later one."
}

main() {
    parse_args "$@"
    set_paths
    STEPS=8

    step "Check this host"
    check_root
    check_systemd
    check_arch
    check_not_installed
    check_tools "$(source_config)"
    step "Copy the programs"
    copy_programs
    step "The params file and the setting"
    place_config
    step "Check the installation"
    check_config
    step "Your connection"
    check_connection
    confirm_install
    step "Install the systemd unit"
    enable_unit
    step "Start the service"
    start_service
    step "Done"
    print_summary
}

main "$@"
