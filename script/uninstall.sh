#!/usr/bin/env bash
# uninstall.sh — remove systemcore from this host, and give the network back
# to what configured it before (systemcore -release).
#
# Usage (as root, from an unpacked release):
#   ./uninstall.sh [--prefix DIR] [--no-backup] [--keep-takeover] [--yes]
#
# Options:
#   --prefix DIR      the installation (default /opt/systemcore)
#   --no-backup       do not pack the params file, the setting and the
#                     takeover record into /root/backup/ (once confirmed)
#   --keep-takeover   do not give the network back: the network managers
#                     systemcore turned off stay off, and after a reboot
#                     nothing configures the network unless something else
#                     has been set up to. The takeover record stays, and the
#                     end says what is still taken over and how to give it
#                     back later. The NIC record (nics.toml) is removed
#                     either way
#   --yes             answer yes to every question
#   -h, --help        this text
#
# Giving the network back changes only what configures it at the next boot:
# the units systemcore masked or disabled are unmasked and enabled again, and
# resolv.conf links to where it linked before; nothing is started. Until the
# reboot the addresses, routes, firewall rules and kernel parameters
# systemcore set stay as they are; after it, the network is what the managers
# given back configure from their own files — not what systemcore last set.
# The host name, the time zone, the managed services' files and whether they
# run, and what resolv.conf says, stay as they are.

set -euo pipefail
# shellcheck source=lib/common.sh
source "$(dirname "$0")/lib/common.sh"

NO_BACKUP=0
KEEP_TAKEOVER=0
STATE_DIR=""
# The record of this host's NICs in the state directory (systemcore keeps it
# to tell a copied disk from the machine it was made on).
NIC_RECORD="nics.toml"

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) PREFIX="${2:?--prefix needs a value}"; shift ;;
            --no-backup) NO_BACKUP=1 ;;
            --keep-takeover) KEEP_TAKEOVER=1 ;;
            --yes) ASSUME_YES=1 ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1" "./uninstall.sh --help lists them." ;;
        esac
        shift
    done
    check_prefix
}

check_uninstallable() {
    installed || die "not installed in ${PREFIX} (no ${DAEMON_DIR}/${NAME}, no ${UNIT_FILE})" "Another place: --prefix."
    if [ -f "${CONF}" ]; then
        STATE_DIR="$(state_dir "${CONF}")"
    else
        STATE_DIR="/var/lib/systemcore"
    fi
    if [ "${KEEP_TAKEOVER}" = 0 ] && { [ ! -x "${DAEMON_DIR}/${NAME}" ] || [ ! -f "${CONF}" ]; }; then
        die "${DAEMON_DIR}/${NAME} or ${CONF} is not there, and giving the network back needs both" \
            "Put them back (install.sh, then uninstall.sh), or remove it keeping the takeover: --keep-takeover."
    fi
}

backup_config() {
    if [ "${NO_BACKUP}" = 1 ]; then
        info "--no-backup: not kept"
        return 0
    fi
    local file
    file="${BACKUP_ROOT}/${NAME}-$(date +%Y%m%d-%H%M%S).tar.gz"
    mkdir -p "${BACKUP_ROOT}"
    if ! pack "${file}" "${CONF}" "${SETTING}" "${STATE_DIR}/takeover.toml"; then
        info "no params file, setting or takeover record to keep"
        return 0
    fi
    info "${file} (the params file, the setting and the takeover record, those that are there)"
}

confirm_removal() {
    local record="${STATE_DIR}/takeover.toml" also=""
    if [ -f "${record}" ] && [ "${KEEP_TAKEOVER}" = 0 ]; then
        also=", the takeover record ${record}"
    fi
    if [ -f "${STATE_DIR}/${NIC_RECORD}" ]; then
        also="${also}, the NIC record ${STATE_DIR}/${NIC_RECORD}"
    fi
    info "removes: ${UNIT}, ${UNIT_FILE}, ${PREFIX}/running and ${PREFIX}/.prev (the programs, the params file, the setting, the log),"
    info "  ${BIN_DIR}/systemcorectl, ${LOGROTATE_FILE}${also}"
    if [ "${NO_BACKUP}" = 1 ]; then
        info "backup: none (--no-backup)"
    else
        info "backup: first the params file, the setting and the takeover record, those that are there, into ${BACKUP_ROOT}/"
    fi
    if [ "${KEEP_TAKEOVER}" = 1 ]; then
        warn "--keep-takeover: the network is not given back; after a reboot nothing configures it unless something else has been set up to"
        if [ -f "${record}" ]; then
            info "the takeover record ${record} stays, for giving it back later; the end lists what it holds"
        else
            info "there is no takeover record (${record}) to keep"
        fi
    else
        info "the network: given back to what configured it before systemcore, at the next boot (nothing is started now);"
        info "  until the reboot the addresses, routes, firewall rules and kernel parameters stay as systemcore set them,"
        info "  and after it they are what that configures from its own files, not what systemcore last set"
    fi
    info "stays: the host name, the time zone, the managed services' files and whether they run, what resolv.conf says"
    confirm "Remove systemcore?"
}

stop_service() {
    systemctl disable --now "${UNIT}" >/dev/null 2>&1 || true
    info "stopped and disabled"
}

# release_network runs systemcore -release. When it does not finish,
# systemcore is started again, so the host is not left with nothing to
# configure its network at the next boot, and nothing is removed.
release_network() {
    if [ "${KEEP_TAKEOVER}" = 1 ]; then
        info "--keep-takeover: not given back"
        return 0
    fi
    local out status=0
    out="$(cd "${DAEMON_DIR}" && "./${NAME}" -release --config "${CONF}" 2>&1)" || status=$?
    printf '%s\n' "${out}" | quote
    if [ "${status}" = 0 ]; then
        return 0
    fi
    systemctl enable --now "${UNIT}" >/dev/null 2>&1 || true
    die "systemcore -release did not finish (above): systemcore was enabled and started again, and nothing was removed" \
        "Fix what failed, then run uninstall.sh again; or remove it keeping the takeover: --keep-takeover."
}

remove_files() {
    rm -f "${UNIT_FILE}"
    systemctl daemon-reload
    info "removed ${UNIT_FILE}"
    if [ "$(readlink "${BIN_DIR}/systemcorectl" 2>/dev/null || true)" = "${DAEMON_DIR}/systemcorectl" ]; then
        rm -f "${BIN_DIR}/systemcorectl"
        info "removed ${BIN_DIR}/systemcorectl"
    fi
    if [ -e "${LOGROTATE_FILE}" ]; then
        rm -f "${LOGROTATE_FILE}"
        info "removed ${LOGROTATE_FILE}"
    fi
    # The NIC record is of no use without systemcore, so it goes whether or
    # not the takeover is kept; an install after this one starts without.
    if [ -e "${STATE_DIR}/${NIC_RECORD}" ]; then
        rm -f "${STATE_DIR}/${NIC_RECORD}"
        info "removed ${STATE_DIR}/${NIC_RECORD}"
    fi
    if [ "${KEEP_TAKEOVER}" = 1 ]; then
        if [ -e "${STATE_DIR}/takeover.toml" ]; then
            info "kept ${STATE_DIR}/takeover.toml (--keep-takeover)"
        fi
    else
        if [ -e "${STATE_DIR}/takeover.toml" ]; then
            rm -f "${STATE_DIR}/takeover.toml"
            info "removed ${STATE_DIR}/takeover.toml"
        fi
        rmdir "${STATE_DIR}" 2>/dev/null || true
    fi
    rm -rf "${PREFIX:?}/running" "${PREFIX:?}/.prev" "${PREFIX:?}/.prev.new" "${PREFIX:?}"/.rollback.*
    if rmdir "${PREFIX}" 2>/dev/null; then
        info "removed ${PREFIX}"
    else
        info "removed ${PREFIX}/running and ${PREFIX}/.prev; ${PREFIX} has other things in it, and stays"
    fi
}

# takeover_entries prints what the takeover record $1 holds, a line each:
# "unit <unit> mask|disable", and "resolv_conf <path> <target>".
takeover_entries() {
    awk '
        function value(line) {
            sub(/^[^=]*=[ \t]*/, "", line)
            sub(/[ \t]*$/, "", line)
            if (line ~ /^["\047]/) line = substr(line, 2, length(line) - 2)
            return line
        }
        /^\[unit\./ {
            unit = $0
            sub(/^\[unit\.[ \t]*["\047]?/, "", unit)
            sub(/["\047]?[ \t]*\][ \t]*$/, "", unit)
            section = "unit"
            next
        }
        /^\[resolv_conf\]/ { section = "resolv"; next }
        /^\[/ { section = ""; next }
        section == "unit" && /^[ \t]*action[ \t]*=/ { print "unit " unit " " value($0) }
        section == "resolv" && /^[ \t]*path[ \t]*=/ { path = value($0) }
        section == "resolv" && /^[ \t]*target[ \t]*=/ { target = value($0) }
        END { if (path != "") print "resolv_conf " path " " target }
    ' "$1"
}

# print_kept_takeover: with --keep-takeover, what the record says is still
# taken over, and how to give it back later.
print_kept_takeover() {
    local record="${STATE_DIR}/takeover.toml" kind name what
    info "systemcore is removed; what it took over stays taken over."
    if [ ! -f "${record}" ]; then
        info "There is no takeover record (${record}): what systemcore turned off is not known;"
        info "  [network.takeover] of its params file lists the units it may have masked or disabled."
        return 0
    fi
    info "The takeover record stays in ${record}:"
    quote <"${record}"
    info "Still taken over, and what gives each back:"
    while read -r kind name what; do
        case "${kind}:${what}" in
            unit:mask) info "  ${name}: masked by systemcore — systemctl unmask ${name}" ;;
            unit:disable) info "  ${name}: disabled by systemcore — systemctl enable ${name}" ;;
            resolv_conf:*) info "  ${name}: a link to ${what} before systemcore made it a file — ln -sfn ${what} ${name} (names do not resolve until the reboot when it points into /run)" ;;
        esac
    done < <(takeover_entries "${record}")
    info "To give the network back later: install systemcore again and run uninstall.sh, or systemcore -release --config <its params file>;"
    info "  or by hand, with the commands above; then reboot."
}

print_reboot() {
    if [ "${KEEP_TAKEOVER}" = 1 ]; then
        print_kept_takeover
        return 0
    fi
    info "Reboot to hand the network back: systemctl reboot."
    info "Before that, check that what configures the network at boot (/etc/network/interfaces, netplan, NetworkManager)"
    info "has this host's addresses: after the reboot they are what it configures, not what systemcore set."
}

main() {
    parse_args "$@"
    set_paths
    STEPS=7

    step "Check this host"
    check_root
    check_systemd
    check_uninstallable
    step "Confirm"
    confirm_removal
    step "Back up the params file and the setting"
    backup_config
    step "Stop the service"
    stop_service
    step "Give the network back"
    release_network
    step "Remove the files"
    remove_files
    step "Done"
    print_reboot
}

main "$@"
