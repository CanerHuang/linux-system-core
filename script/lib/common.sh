# shellcheck shell=bash
# lib/common.sh — the functions install.sh, update.sh and uninstall.sh share.
#
# Sourced by the scripts, never run. Each function does one thing; the
# scripts' main() calls them one after the other.

# The unpacked release: the scripts, lib/, the programs, conf/, template/,
# the unit and the log rotation file.
RELEASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="systemcore"
UNIT="systemcore.service"
PREFIX="/opt/systemcore"
# Where the scripts put things outside PREFIX. The tests move them.
UNIT_DIR="${SYSTEMCORE_UNIT_DIR:-/etc/systemd/system}"
BIN_DIR="${SYSTEMCORE_BIN_DIR:-/usr/local/bin}"
LOGROTATE_DIR="${SYSTEMCORE_LOGROTATE_DIR:-/etc/logrotate.d}"
# shellcheck disable=SC2034 # uninstall.sh's
BACKUP_ROOT="${SYSTEMCORE_BACKUP_ROOT:-/root/backup}"
UNIT_FILE="${UNIT_DIR}/${UNIT}"
LOGROTATE_FILE="${LOGROTATE_DIR}/${NAME}"
# How long wait_healthy waits, and for how many seconds in a row the daemon
# must be running under the same pid to count as up. The daemon says it is
# ready at the latest 60 seconds after its start, so a start that is slow but
# goes well is never taken for one that does not come up. The tests shorten
# them.
HEALTH_WAIT="${SYSTEMCORE_HEALTH_WAIT:-75}"
HEALTH_STEADY="${SYSTEMCORE_HEALTH_STEADY:-5}"
ASSUME_YES=0

STEP=0
STEPS=0

# set_paths sets the paths of the installation under PREFIX; call it once
# --prefix is known.
set_paths() {
    PREFIX="${PREFIX%/}"
    DAEMON_DIR="${PREFIX}/running/daemon/${NAME}"
    CONF="${DAEMON_DIR}/conf/${NAME}.toml"
    # shellcheck disable=SC2034 # the scripts'
    SETTING="${PREFIX}/running/config/${NAME}-setting.toml"
    LOG_FILE="${PREFIX}/running/log/${NAME}.log"
    # shellcheck disable=SC2034 # update.sh's and uninstall.sh's
    PREV_DIR="${PREFIX}/.prev"
}

# --- output ------------------------------------------------------------------

# step prints the title of the next step: [n/STEPS] title.
step() {
    STEP=$((STEP + 1))
    printf '\n[%d/%d] %s\n' "${STEP}" "${STEPS}" "$*"
}

info() {
    printf '      %s\n' "$*"
}

warn() {
    printf '      warning: %s\n' "$*" >&2
}

# quote prints each line of stdin indented, as what a program said.
quote() {
    sed 's/^/      | /'
}

# die prints why it stopped, then each further argument as a line on what to
# do, and exits 1.
die() {
    printf '\nerror: %s\n' "$1" >&2
    shift
    local line
    for line in "$@"; do
        printf '       %s\n' "${line}" >&2
    done
    exit 1
}

# confirm asks before going on (--yes answers yes). Without a terminal and
# without --yes it stops rather than guess.
confirm() {
    [ "${ASSUME_YES}" = 1 ] && return 0
    [ -t 0 ] || die "$1: there is no terminal to answer on" "Run it again with --yes to go on."
    local answer
    read -r -p "      $1 [y/N] " answer
    case "${answer}" in
        y | Y | yes | YES) return 0 ;;
    esac
    die "stopped: not confirmed"
}

# --- checks ------------------------------------------------------------------

check_root() {
    [ "$(id -u)" = 0 ] || die "must run as root" "Run it again as root, or with sudo."
}

check_systemd() {
    if ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
        die "this host does not run systemd" "systemcore is a systemd unit; other init systems are not supported."
    fi
}

# check_arch runs the release's systemcore: a release built for another
# architecture does not run.
check_arch() {
    "${RELEASE_DIR}/${NAME}" -version >/dev/null 2>&1 ||
        die "this release does not run on this host ($(uname -m))" \
            "Build one for it on the development machine: ./build.sh --tar (amd64) or ./build.sh --arm64 --tar."
}

# check_prefix stops on a --prefix that is not a plain absolute path: it
# goes into the unit, and uninstall.sh removes what is under it.
check_prefix() {
    if [[ ! "${PREFIX}" =~ ^/[A-Za-z0-9._/-]*[A-Za-z0-9._-]$ ]] || [[ "${PREFIX}" =~ (^|/)\.\.?(/|$) ]]; then
        die "--prefix ${PREFIX}: must be an absolute path of letters, digits and . _ - /, not / itself"
    fi
}

# installed says whether PREFIX has the program or the unit exists.
installed() {
    [ -e "${DAEMON_DIR}/${NAME}" ] || [ -e "${UNIT_FILE}" ]
}

check_installed() {
    [ -e "${DAEMON_DIR}/${NAME}" ] || die "not installed in ${PREFIX} (no ${DAEMON_DIR}/${NAME})" \
        "A new installation: install.sh. Another place: --prefix."
}

# check_tools stops when a program the params file $1 names is not on this
# host; the scripts install no packages, they say which. ip6tables missing
# only turns IPv6 filtering off, so it is a warning.
check_tools() {
    local key path missing=()
    for key in iptables iptables_restore; do
        path="$(toml_get "$1" firewall "${key}")"
        if [ -n "${path}" ] && [ ! -x "${path}" ]; then
            missing+=("${path}")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        die "${missing[*]}: not on this host, and systemcore does not start without iptables" \
            "Install it (Debian, Ubuntu: apt-get install iptables), then run this again."
    fi
    for key in ip6tables ip6tables_restore; do
        path="$(toml_get "$1" firewall "${key}")"
        if [ -n "${path}" ] && [ ! -x "${path}" ]; then
            warn "${path}: not on this host; IPv6 is not firewalled until it is (it comes with the iptables package)"
        fi
    done
}

# --- versions ----------------------------------------------------------------

# service_version prints the version of the systemcore in directory $1:
# "v0.3.0 (719a206, 261129)".
service_version() {
    "$1/${NAME}" -version 2>/dev/null |
        awk '/^version:/ { v = $2 } /^commit:/ { c = $2 } /^date:/ { d = $2 } END { if (v != "") print v " (" c ", " d ")" }'
}

# older says whether version $1 sorts before $2.
older() {
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]
}

# --- the params file ---------------------------------------------------------

# toml_get prints the value of key $3 in section [$2] of file $1, without a
# string's quotes or a comment after it.
toml_get() {
    SECTION="$2" KEY="$3" awk '
        /^[ \t]*\[/ {
            name = $0
            sub(/^[ \t]*\[[ \t]*/, "", name)
            sub(/[ \t]*\].*$/, "", name)
            in_section = (name == ENVIRON["SECTION"])
        }
        in_section && $0 ~ "^[ \t]*" ENVIRON["KEY"] "[ \t]*=" {
            value = $0
            sub(/^[^=]*=[ \t]*/, "", value)
            if (value !~ /^["\047]/) {
                sub(/[ \t]*#.*$/, "", value)
                print value
                exit
            }
            # A string: up to the closing quote; in a basic one, \" and \\
            # unescaped.
            q = substr(value, 1, 1)
            out = ""
            for (i = 2; i <= length(value); i++) {
                c = substr(value, i, 1)
                if (c == "\\" && q == "\"") {
                    i++
                    out = out substr(value, i, 1)
                } else if (c == q) {
                    break
                } else {
                    out = out c
                }
            }
            print out
            exit
        }' "$1"
}

# state_dir prints [paths] state_dir of the params file $1, or the default.
state_dir() {
    local dir
    dir="$(toml_get "$1" paths state_dir)"
    printf '%s\n' "${dir:-/var/lib/systemcore}"
}

# --- running the program -----------------------------------------------------

# run_check runs "$1/systemcore -check" on params $2 and setting $3 from
# directory $1, where the templates are, with the further arguments, and
# prints its output; the output is kept in CHECK_OUTPUT. It fails when the
# check does.
CHECK_OUTPUT=""
run_check() {
    local dir="$1" conf="$2" setting="$3" status=0
    shift 3
    CHECK_OUTPUT="$(cd "${dir}" && "./${NAME}" -check --config "${conf}" --setting "${setting}" "$@" 2>&1)" || status=$?
    printf '%s\n' "${CHECK_OUTPUT}" | quote
    return "${status}"
}

# --- installing --------------------------------------------------------------

# install_unit copies the release's unit file, its paths changed to PREFIX,
# to UNIT_FILE, and reloads systemd.
install_unit() {
    mkdir -p "${UNIT_DIR}"
    sed "s#/opt/systemcore/#${PREFIX}/#g" "${RELEASE_DIR}/${UNIT}" >"${UNIT_FILE}.new"
    chmod 0644 "${UNIT_FILE}.new"
    mv "${UNIT_FILE}.new" "${UNIT_FILE}"
    systemctl daemon-reload
}

# install_logrotate puts the release's log rotation file in place, its path
# changed to PREFIX, when this host has logrotate.
install_logrotate() {
    if ! command -v logrotate >/dev/null 2>&1; then
        info "no logrotate on this host: ${LOG_FILE} is not rotated (apt-get install logrotate, then update.sh puts the rotation in place)"
        return 0
    fi
    mkdir -p "${LOGROTATE_DIR}"
    sed "s#/opt/systemcore/#${PREFIX}/#g" "${RELEASE_DIR}/${NAME}.logrotate" >"${LOGROTATE_FILE}"
    chmod 0644 "${LOGROTATE_FILE}"
    info "${LOGROTATE_FILE}: ${LOG_FILE} is rotated weekly, and at 50 MB, 8 kept"
}

# link_ctl puts systemcorectl on the PATH.
link_ctl() {
    mkdir -p "${BIN_DIR}"
    ln -sfn "${DAEMON_DIR}/systemcorectl" "${BIN_DIR}/systemcorectl"
    info "${BIN_DIR}/systemcorectl -> ${DAEMON_DIR}/systemcorectl"
}

# replace_file puts file $1 at $2 by a rename, so a running program at $2
# keeps running from the file it started from.
replace_file() {
    cp -a "$1" "$2.new"
    mv -f "$2.new" "$2"
}

# replace_dir puts directory $1 at $2.
replace_dir() {
    rm -rf "$2.new"
    cp -a "$1" "$2.new"
    rm -rf "$2"
    mv "$2.new" "$2"
}

# pack writes those of the files given that are there into the tar.gz $1,
# by their paths from /, readable by root only. It fails when none is there.
pack() {
    local out="$1" f rel=()
    shift
    for f in "$@"; do
        if [ -e "${f}" ]; then
            rel+=("${f#/}")
        fi
    done
    [ ${#rel[@]} -gt 0 ] || return 1
    (umask 077 && tar -czf "${out}" -C / "${rel[@]}")
}

# --- the running service -----------------------------------------------------

# log_size prints how long the log is now: what the daemon writes after it
# is log_since's.
log_size() {
    if [ -f "${LOG_FILE}" ]; then
        wc -c <"${LOG_FILE}" | tr -d ' '
    else
        echo 0
    fi
}

# log_since prints the log from byte $1 on (a rotation in between: all of
# it).
log_since() {
    [ -f "${LOG_FILE}" ] || return 0
    if [ "$(log_size)" -lt "$1" ]; then
        cat "${LOG_FILE}"
    else
        tail -c +"$(($1 + 1))" "${LOG_FILE}"
    fi
}

# unix_socket prints [server.grpc] unix_socket of the installed params file.
unix_socket() {
    toml_get "${CONF}" server.grpc unix_socket
}

# CONVERGE is what the daemon said of its last full converge when
# wait_healthy found it up: SERVING, NOT_SERVING, or "" (no unix socket to
# ask on).
CONVERGE=""

# NOT_UP is why bring_up failed, for the message: what the daemon did.
# shellcheck disable=SC2034 # the scripts'
NOT_UP=""

# HEALTH_RESTARTS is how many times systemd may have started the daemon again
# before wait_healthy takes it for one that keeps exiting. A start that fails
# comes 10 seconds after the last, so it is told apart from a slow one long
# before HEALTH_WAIT.
HEALTH_RESTARTS=2

# restarts prints how many times systemd started the unit again by itself
# since the last start asked for; 0 when it cannot tell.
restarts() {
    local n
    n="$(systemctl show -p NRestarts --value "${UNIT}" 2>/dev/null || true)"
    printf '%s\n' "${n:-0}"
}

# start_service_unit asks systemd to $1 (start or restart) the unit, and does
# not wait for it: the daemon is ready when it has set the network up, and
# wait_healthy waits for that with a limit of its own. It fails when systemd
# does not take the job.
start_service_unit() {
    systemctl --no-block "$1" "${UNIT}"
}

# wait_healthy waits up to HEALTH_WAIT seconds for the daemon to be up: the
# unit active — which it is once the daemon said it is ready — under the same
# pid for HEALTH_STEADY seconds in a row, and, when the params file has a
# unix socket, answering on it. It fails, with why in NOT_UP, when the daemon
# is not up in time, and when it keeps exiting: systemd starts it again under
# a new pid, more than HEALTH_RESTARTS times.
wait_healthy() {
    local i pid last="" steady=0 socket now base=""
    socket="$(unix_socket)"
    CONVERGE=""
    # shellcheck disable=SC2034 # the scripts'
    NOT_UP="did not come up within ${HEALTH_WAIT} seconds"
    for ((i = 1; i <= HEALTH_WAIT; i++)); do
        # systemd may start the count from zero with the start.
        now="$(restarts)"
        if [ -z "${base}" ] || [ "${now}" -lt "${base}" ]; then base="${now}"; fi
        if [ $((now - base)) -ge "${HEALTH_RESTARTS}" ]; then
            # shellcheck disable=SC2034 # the scripts'
            NOT_UP="keeps exiting (systemd has started it again $((now - base)) times)"
            return 1
        fi
        pid="$(systemctl show -p MainPID --value "${UNIT}" 2>/dev/null || true)"
        if systemctl is-active --quiet "${UNIT}" && [ -n "${pid}" ] && [ "${pid}" != 0 ] && [ "${pid}" = "${last}" ]; then
            steady=$((steady + 1))
        else
            steady=0
        fi
        last="${pid}"
        if [ "${steady}" -ge "${HEALTH_STEADY}" ]; then
            if [ -z "${socket}" ]; then
                info "running (pid ${pid}, ${i}s); no unix socket in the params file to ask it on"
                return 0
            fi
            # The listeners are up before the startup converge, and a call
            # waits for it to finish.
            if CONVERGE="$("${DAEMON_DIR}/systemcorectl" --unix "${socket}" --timeout "$((HEALTH_WAIT - i + 5))s" --json status 2>/dev/null |
                sed -n 's/^ *"converge": *"\([A-Z_]*\)".*/\1/p')" && [ -n "${CONVERGE}" ]; then
                info "running (pid ${pid}, ${i}s), answering on ${socket}"
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

# bring_up asks systemd to $1 (start or restart) the unit and waits for it to
# be up. It fails, with why in NOT_UP, when it is not — the job refused by
# systemd as well as a daemon that does not come up.
bring_up() {
    if ! start_service_unit "$1"; then
        # shellcheck disable=SC2034 # the scripts'
        NOT_UP="could not be started: systemd did not take the job"
        return 1
    fi
    wait_healthy
}

# show_failure prints what the daemon logged from byte $1 on, and what
# systemd says of the unit.
show_failure() {
    info "the daemon's log (${LOG_FILE}) since the start:"
    log_since "$1" | tail -n 40 | quote
    info "systemd:"
    systemctl status --no-pager --lines=0 "${UNIT}" 2>&1 | quote || true
    journalctl -u "${UNIT}" -n 10 --no-pager 2>&1 | quote || true
}

# report_startup shows what the daemon said from byte $1 on that is worth a
# look — the start, every warning and error, the end of the startup
# converge — and the converge state wait_healthy read.
report_startup() {
    log_since "$1" | grep -E 'systemcore starting| (WRN|ERR|FTL) |startup converge|daemon: serving' | quote || true
    case "${CONVERGE}" in
        SERVING) info "converged: yes" ;;
        NOT_SERVING)
            warn "converged: no — a step of the startup converge failed (the ERR lines above); the daemon serves, so it can be fixed over gRPC: systemcorectl status"
            ;;
    esac
}
