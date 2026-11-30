#!/usr/bin/env bash
# update.sh — upgrade the systemcore installed on this host to this release,
# or go back to the version before the last upgrade.
#
# Usage (as root, from the unpacked release):
#   ./update.sh [--prefix DIR] [--backup DIR] [--yes]
#   ./update.sh [--prefix DIR] --rollback [--yes]
#
# Options:
#   --prefix DIR   the installation (default /opt/systemcore)
#   --backup DIR   first pack the params file and the setting into
#                  DIR/systemcore-<date>.tar.gz
#   --rollback     go back to the version in <prefix>/.prev/ (the one the
#                  last upgrade replaced); the version running now takes its
#                  place there
#   --yes          answer yes to every question
#   -h, --help     this text
#
# The programs, template/, the example params file and the unit are
# replaced; the params file in use (conf/systemcore.toml), the setting and
# the log are not. The running version — its programs, template/ and unit,
# with copies of the params file and the setting — is kept in
# <prefix>/.prev.new/ while the upgrade runs, and becomes <prefix>/.prev/
# once the new version is up, until the next upgrade. The new version checks
# the installation (-check) before anything restarts: when it does not
# accept it, the running version is put back, having never stopped, and what
# to change is listed. A params file a newer version changed the format of
# is not rewritten: README's 「升級注意」 lists the changes.
#
# The restart drops the management connections for a moment, and the startup
# converge runs again: addresses and routes already as the setting has them
# are not touched; the firewall's chains are built again, all of them in one
# transaction, so there is no moment without them, and their counters start
# from zero. When the new version does not come up within 30 seconds, the
# previous one is put back (programs, unit, and the setting as it was before
# the upgrade) and started again. An upgrade that does not go through leaves
# <prefix>/.prev/ as it was, so --rollback still goes back to what it did.

set -euo pipefail
# shellcheck source=lib/common.sh
source "$(dirname "$0")/lib/common.sh"

BACKUP_DIR=""
ROLLBACK=0
# STAGE_DIR holds the running version while the upgrade runs.
STAGE_DIR=""
STARTED_AT=0
OLD_VERSION=""
NEW_VERSION=""

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) PREFIX="${2:?--prefix needs a value}"; shift ;;
            --backup) BACKUP_DIR="${2:?--backup needs a value}"; shift ;;
            --rollback) ROLLBACK=1 ;;
            --yes) ASSUME_YES=1 ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1" "./update.sh --help lists them." ;;
        esac
        shift
    done
    check_prefix
    if [ "${ROLLBACK}" = 1 ] && [ -n "${BACKUP_DIR}" ]; then
        die "--backup goes with an upgrade, not --rollback"
    fi
}

check_unit_installed() {
    [ -f "${UNIT_FILE}" ] || die "${UNIT_FILE} is not there: the install stopped part way" "Finish it: install.sh (run again)."
}

# show_versions prints the running and the new version; the same version, or
# an older one, is asked about.
show_versions() {
    OLD_VERSION="$(service_version "${DAEMON_DIR}")"
    NEW_VERSION="$(service_version "${RELEASE_DIR}")"
    [ -n "${OLD_VERSION}" ] || die "cannot read the version of ${DAEMON_DIR}/${NAME}"
    info "${OLD_VERSION} -> ${NEW_VERSION}"
    if [ "${OLD_VERSION}" = "${NEW_VERSION}" ]; then
        confirm "It is the same version. Install it again?"
    elif older "${NEW_VERSION% (*}" "${OLD_VERSION% (*}"; then
        warn "the new version is older than the running one"
        confirm "Go back to ${NEW_VERSION% (*}?"
    fi
}

# backup packs the params file and the setting into BACKUP_DIR.
backup() {
    if [ -z "${BACKUP_DIR}" ]; then
        info "no --backup: the params file and the setting are not packed anywhere; their only copies go with the running version kept, in ${PREV_DIR}/ once the upgrade goes through"
        return 0
    fi
    local file
    file="${BACKUP_DIR}/${NAME}-$(date +%Y%m%d-%H%M%S).tar.gz"
    mkdir -p "${BACKUP_DIR}"
    pack "${file}" "${CONF}" "${SETTING}"
    info "${file}"
}

# keep_version copies the version installed now into directory $1: the
# programs, template/, the example params file, the unit, and copies of the
# params file and the setting.
keep_version() {
    local dir="$1" f
    rm -rf "${dir}"
    mkdir -p "${dir}"
    for f in "${NAME}" systemcorectl template "conf/${NAME}.toml.example"; do
        if [ -e "${DAEMON_DIR}/${f}" ]; then
            cp -a "${DAEMON_DIR}/${f}" "${dir}/"
        fi
    done
    cp -a "${UNIT_FILE}" "${dir}/${UNIT}"
    cp -a "${CONF}" "${dir}/${NAME}.toml"
    if [ -f "${SETTING}" ]; then
        cp -a "${SETTING}" "${dir}/${NAME}-setting.toml"
    fi
}

# keep_running keeps the running version in STAGE_DIR, which becomes
# PREV_DIR only once the new version is up: an upgrade that does not go
# through leaves PREV_DIR as it was. What an upgrade that stopped half way
# left there goes first.
keep_running() {
    keep_version "${STAGE_DIR}"
    info "${STAGE_DIR}/: ${NAME}, systemcorectl, template/, the unit, and copies of the params file and the setting;"
    info "  it becomes ${PREV_DIR}/ once the new version is up"
}

# clear_stage removes what an upgrade that stopped half way left in
# STAGE_DIR, saying what it was.
clear_stage() {
    if [ ! -e "${STAGE_DIR}" ]; then
        return 0
    fi
    warn "an earlier upgrade stopped half way and left ${STAGE_DIR}/ ($(service_version "${STAGE_DIR}")); removed it"
    rm -rf "${STAGE_DIR}"
}

# put_back_running puts the programs kept in STAGE_DIR back, and drops
# STAGE_DIR; PREV_DIR is untouched.
put_back_running() {
    put_back "${STAGE_DIR}"
    rm -rf "${STAGE_DIR}"
}

# promote_running makes STAGE_DIR the PREV_DIR, for --rollback.
promote_running() {
    rm -rf "${PREV_DIR}"
    mv "${STAGE_DIR}" "${PREV_DIR}"
}

# put_back puts the version kept in directory $1 in place: the programs,
# template/ and the example params file; the unit with the unit, and the
# setting with the setting.
put_back() {
    local dir="$1" what f
    for f in "${NAME}" systemcorectl; do
        if [ -e "${dir}/${f}" ]; then
            replace_file "${dir}/${f}" "${DAEMON_DIR}/${f}"
        fi
    done
    if [ -d "${dir}/template" ]; then
        replace_dir "${dir}/template" "${DAEMON_DIR}/template"
    fi
    if [ -e "${dir}/${NAME}.toml.example" ]; then
        cp -a "${dir}/${NAME}.toml.example" "${DAEMON_DIR}/conf/"
    fi
    for what in "${@:2}"; do
        case "${what}" in
            unit)
                cp -a "${dir}/${UNIT}" "${UNIT_FILE}.new"
                mv -f "${UNIT_FILE}.new" "${UNIT_FILE}"
                systemctl daemon-reload
                ;;
            config) replace_file "${dir}/${NAME}.toml" "${CONF}" ;;
            setting)
                if [ -f "${dir}/${NAME}-setting.toml" ]; then
                    replace_file "${dir}/${NAME}-setting.toml" "${SETTING}"
                fi
                ;;
        esac
    done
}

copy_new_version() {
    replace_file "${RELEASE_DIR}/${NAME}" "${DAEMON_DIR}/${NAME}"
    replace_file "${RELEASE_DIR}/systemcorectl" "${DAEMON_DIR}/systemcorectl"
    replace_dir "${RELEASE_DIR}/template" "${DAEMON_DIR}/template"
    cp "${RELEASE_DIR}/conf/${NAME}.toml.example" "${DAEMON_DIR}/conf/"
    info "${NAME}, systemcorectl, template/, conf/${NAME}.toml.example; ${CONF}, the setting and the log untouched"
}

# check_new_version runs the new version's -check on the installation; when
# it fails, the running version is put back.
check_new_version() {
    if run_check "${DAEMON_DIR}" "${CONF}" "${SETTING}"; then
        return 0
    fi
    put_back_running
    die "the new version does not accept this installation (above): the running version was put back, and never stopped" \
        "Change what the check lists — README's 「升級注意」 has each version's format changes — then run update.sh again." \
        "$(prev_left)"
}

install_new_unit() {
    install_unit
    info "${UNIT_FILE}"
    link_ctl
    install_logrotate
}

# restart_service restarts on the new version; when it does not come up, the
# previous one is put back and started.
restart_service() {
    STARTED_AT="$(log_size)"
    info "restarting: the management connections drop for a moment"
    systemctl restart "${UNIT}"
    if wait_healthy; then
        promote_running
        return 0
    fi
    local failed_log
    failed_log="$(log_since "${STARTED_AT}")"
    warn "the new version did not come up within ${HEALTH_WAIT} seconds: going back to ${OLD_VERSION}"
    systemctl stop "${UNIT}" || true
    put_back "${STAGE_DIR}" unit setting
    STARTED_AT="$(log_size)"
    systemctl start "${UNIT}"
    if ! wait_healthy; then
        show_failure "${STARTED_AT}"
        die "the previous version did not come up either (above)" \
            "It is in place, and what it was is still in ${STAGE_DIR}/ (its programs, template/, unit, and the params file and setting from before the upgrade)." \
            "Fix what its log says, then: systemctl restart ${UNIT}. The new version's own log is in ${LOG_FILE} too."
    fi
    rm -rf "${STAGE_DIR}"
    info "${OLD_VERSION} runs again; the new version's log when it did not come up:"
    printf '%s\n' "${failed_log}" | tail -n 40 | quote
    die "the new version did not come up (its log above): ${OLD_VERSION} was put back and runs" \
        "Fix what the log says, then run update.sh again." "$(prev_left)"
}

# prev_left says what PREV_DIR holds after an upgrade that did not go
# through.
prev_left() {
    if [ -x "${PREV_DIR}/${NAME}" ]; then
        printf '%s\n' "${PREV_DIR}/ is as it was before ($(service_version "${PREV_DIR}")): update.sh --rollback still goes back to it."
    else
        printf '%s\n' "There was no ${PREV_DIR}/ before, and there is none now."
    fi
}

print_summary() {
    report_startup "${STARTED_AT}"
    info "running $(service_version "${DAEMON_DIR}")"
    info "the previous version stays in ${PREV_DIR}/ until the next upgrade: update.sh --rollback goes back to it"
}

# --- --rollback --------------------------------------------------------------

check_previous() {
    [ -x "${PREV_DIR}/${NAME}" ] || die "nothing to go back to: no ${PREV_DIR}/${NAME}" \
        "${PREV_DIR}/ holds the version the last upgrade replaced; there has been none since the install, or it did not finish."
}

# USE_PREVIOUS_FILES: the previous version is given back the params file
# and the setting as they were before the upgrade.
USE_PREVIOUS_FILES=0

# check_previous_version runs the previous version's -check on the
# installation as it is, and when it does not accept it, on the copies from
# before the upgrade.
check_previous_version() {
    if run_check "${PREV_DIR}" "${CONF}" "${SETTING}"; then
        return 0
    fi
    local setting="${PREV_DIR}/${NAME}-setting.toml"
    [ -f "${setting}" ] || setting="${PREV_DIR}/none.toml"
    warn "${OLD_VERSION% (*} does not accept the installation as it is now (above); trying the copies from before the upgrade"
    run_check "${PREV_DIR}" "${PREV_DIR}/${NAME}.toml" "${setting}" ||
        die "${OLD_VERSION% (*} accepts neither the installation as it is now nor the copies from before the upgrade (above): nothing was changed"
    warn "going back gives it the params file and the setting from before the upgrade: what was changed in them since is lost (the files of now go into ${PREV_DIR}/)"
    confirm "Go back with the params file and the setting from before the upgrade?"
    USE_PREVIOUS_FILES=1
}

# swap_versions puts the previous version in place, and the running one in
# PREV_DIR, for another --rollback to come back to.
swap_versions() {
    local now
    now="$(mktemp -d "${PREFIX}/.rollback.XXXXXX")"
    keep_version "${now}"
    if [ "${USE_PREVIOUS_FILES}" = 1 ]; then
        put_back "${PREV_DIR}" unit config setting
    else
        put_back "${PREV_DIR}" unit
    fi
    rm -rf "${PREV_DIR}"
    mv "${now}" "${PREV_DIR}"
    info "${OLD_VERSION% (*} in place; ${NEW_VERSION% (*} in ${PREV_DIR}/"
}

rollback() {
    STEPS=6
    step "Check this host"
    check_root
    check_systemd
    check_installed
    check_unit_installed
    check_previous
    step "Versions"
    NEW_VERSION="$(service_version "${DAEMON_DIR}")"
    OLD_VERSION="$(service_version "${PREV_DIR}")"
    info "${NEW_VERSION} -> ${OLD_VERSION} (the version before the last upgrade)"
    confirm "Go back to ${OLD_VERSION% (*}?"
    step "Check ${OLD_VERSION% (*} against this installation"
    check_previous_version
    step "Swap the versions"
    swap_versions
    step "Restart the service"
    STARTED_AT="$(log_size)"
    info "restarting: the management connections drop for a moment"
    systemctl restart "${UNIT}"
    if ! wait_healthy; then
        show_failure "${STARTED_AT}"
        die "${OLD_VERSION% (*} did not come up within ${HEALTH_WAIT} seconds (above)" \
            "${NEW_VERSION% (*} is in ${PREV_DIR}/: update.sh --rollback again goes back to it."
    fi
    step "Done"
    report_startup "${STARTED_AT}"
    info "running $(service_version "${DAEMON_DIR}")"
    info "${NEW_VERSION% (*} stays in ${PREV_DIR}/: update.sh --rollback goes back to it"
}

main() {
    parse_args "$@"
    set_paths
    STAGE_DIR="${PREFIX}/.prev.new"
    if [ "${ROLLBACK}" = 1 ]; then
        rollback
        return 0
    fi
    STEPS=9

    step "Check this host"
    check_root
    check_systemd
    check_installed
    check_unit_installed
    check_arch
    clear_stage
    step "Versions"
    show_versions
    step "Backup"
    backup
    step "Keep the running version"
    keep_running
    step "Copy the new version"
    copy_new_version
    step "Check the new version against this installation"
    check_new_version
    step "Install the systemd unit"
    install_new_unit
    step "Restart the service"
    restart_service
    step "Done"
    print_summary
}

main "$@"
