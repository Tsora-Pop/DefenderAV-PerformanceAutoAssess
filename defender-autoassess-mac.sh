#!/bin/bash
# ==============================================================================
# defender-autoassess-mac.sh
#
# Microsoft Defender for Endpoint (macOS) performance assessor, exclusion advisor,
# and before/after verifier. The macOS counterpart of Defender-AutoAssess.ps1.
#
# macOS has no New-MpPerformanceRecording / Get-MpPerformanceReport, so this script
# builds the same operation from parts that ARE available on every Mac:
#
#   1. Real-time protection statistics  (mdatp diagnostic real-time-protection-statistics)
#      -> scans per process. These counters are cumulative since the Defender daemon
#         started, so a snapshot is taken at the start AND end of the window and only
#         the difference is used.
#   2. fs_usage file-system trace (built into macOS)
#      -> which files the Defender processes actually opened to scan, giving the
#         "top paths / top files / top extensions" view.
#   3. ps (CPU time deltas) + top (system CPU and memory), sampled every second
#      -> Total System CPU/Memory (all programs) and the COMBINED CPU/Memory of every
#         Defender process.
#
# Then, like the Windows version:
#   - Recommends an exclusion only when combined Defender CPU crosses the thresholds
#     AND one target accounts for enough of the scan work.
#   - High-risk targets (startup disk, home folders, Downloads, script interpreters,
#     risky file types, name-only process exclusions...) are still shown, but rated
#     CRITICAL with a plain-language reason, unselected by default, and need a second
#     explicit acceptance. Only exclusions that are impossible to add are hidden.
#   - Offers a lower-risk SCOPED alternative (folder + file type pattern) when one file
#     type in one folder drives most of the scanning.
#   - Executive-level risk blurbs, apply, verify, re-measure, answer
#     "Is performance better?" from TOTAL system CPU and memory, offer rollback.
#   - Audit log + --show-log. Console mode or a guided dialog UI (--ui).
#
# Requirements: macOS 11+, Defender for Endpoint 100.90.70+, run as root (auto sudo).
# Compatible with the stock /bin/bash 3.2 on macOS. No Python/Homebrew needed
# (JSON analysis uses JavaScript for Automation, which ships with macOS).
#
# Usage:
#   sudo ./defender-autoassess-mac.sh                # asks: guided UI or console
#   sudo ./defender-autoassess-mac.sh --ui
#   sudo ./defender-autoassess-mac.sh --console --seconds 60 --min-avg-cpu 10
#   ./defender-autoassess-mac.sh --show-log [--log-date 2026-11-25 | --all-logs]
#   ./defender-autoassess-mac.sh --help
# ==============================================================================

set -u

# ------------------------------------------------------------------------------
# Defaults (all overridable with flags)
# ------------------------------------------------------------------------------
WINDOW_SECONDS=30
MIN_AVG_CPU=15          # combined Defender CPU, % of whole machine (all cores)
MIN_PEAK_CPU=30
MIN_SCAN_SHARE=20       # one target must cause >= this % of the scan work
MIN_SCAN_COUNT=200      # ...and at least this many scans in the window
MIN_CONTEXT_SHARE=60    # one file type must be >= this % of a folder's scans for a scoped option
MIN_CPU_IMPROVE_PTS=5   # "better" = total CPU drops >= this many points...
MIN_CPU_IMPROVE_PCT=15  # ...or >= this % (relative)
MAX_MEM_REGRESS_PTS=5   # ...and total memory does not rise >= this many points
LOG_DIR="/Library/Logs/DefenderAutoAssess"
MODE=""                 # ui | console
KEEP_TRACE=0
SHOW_LOG=0
LOG_DATE=""
ALL_LOGS=0
# Any process whose path/name matches this (extended regex) counts as "Defender"
DEFENDER_REGEX='(/Microsoft/Defender/|Microsoft Defender\.app|(^|/)(wdavdaemon[^/]*|telemetryd_v[0-9]+|com\.microsoft\.wdav[^/]*|mdatp)$)'

SCRIPT_PATH="$0"
ORIG_ARGS=("$@")

usage() {
    cat <<EOF
Defender for Endpoint (macOS) Auto-Assessor

  --ui | --console              Guided dialogs or terminal prompts (asks if omitted)
  --seconds N                   Recording window (default $WINDOW_SECONDS)
  --min-avg-cpu N               Combined Defender avg CPU gate, % (default $MIN_AVG_CPU)
  --min-peak-cpu N              Combined Defender peak CPU gate, % (default $MIN_PEAK_CPU)
  --min-scan-share N            Min % of scan work for one target (default $MIN_SCAN_SHARE)
  --min-scan-count N            Min scans for one target (default $MIN_SCAN_COUNT)
  --min-context-share N         Min file-type dominance for a scoped option (default $MIN_CONTEXT_SHARE)
  --min-cpu-improvement-pts N   Verdict: total CPU drop in points (default $MIN_CPU_IMPROVE_PTS)
  --min-cpu-improvement-pct N   Verdict: total CPU drop in % (default $MIN_CPU_IMPROVE_PCT)
  --max-mem-regression-pts N    Verdict: allowed memory rise in points (default $MAX_MEM_REGRESS_PTS)
  --defender-regex REGEX        Which processes count as Defender
  --log-dir DIR                 Audit log folder (default $LOG_DIR)
  --keep-trace                  Keep raw traces (RTP JSON, fs_usage events, samples) in the log folder
  --show-log                    Print the newest audit log and exit
     --log-date YYYY-MM-DD      ...a specific day
     --all-logs                 ...every log, oldest first
  -h | --help
EOF
}

is_num() { printf '%s' "$1" | grep -Eq '^[0-9]+([.][0-9]+)?$'; }

while [ $# -gt 0 ]; do
    case "$1" in
        --ui)                       MODE="ui" ;;
        --console)                  MODE="console" ;;
        --seconds)                  WINDOW_SECONDS="${2:-}"; shift ;;
        --min-avg-cpu)              MIN_AVG_CPU="${2:-}"; shift ;;
        --min-peak-cpu)             MIN_PEAK_CPU="${2:-}"; shift ;;
        --min-scan-share)           MIN_SCAN_SHARE="${2:-}"; shift ;;
        --min-scan-count)           MIN_SCAN_COUNT="${2:-}"; shift ;;
        --min-context-share)        MIN_CONTEXT_SHARE="${2:-}"; shift ;;
        --min-cpu-improvement-pts)  MIN_CPU_IMPROVE_PTS="${2:-}"; shift ;;
        --min-cpu-improvement-pct)  MIN_CPU_IMPROVE_PCT="${2:-}"; shift ;;
        --max-mem-regression-pts)   MAX_MEM_REGRESS_PTS="${2:-}"; shift ;;
        --defender-regex)           DEFENDER_REGEX="${2:-}"; shift ;;
        --log-dir)                  LOG_DIR="${2:-}"; shift ;;
        --keep-trace)               KEEP_TRACE=1 ;;
        --show-log)                 SHOW_LOG=1 ;;
        --log-date)                 LOG_DATE="${2:-}"; shift ;;
        --all-logs)                 ALL_LOGS=1 ;;
        -h|--help)                  usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

for v in WINDOW_SECONDS MIN_AVG_CPU MIN_PEAK_CPU MIN_SCAN_SHARE MIN_SCAN_COUNT MIN_CONTEXT_SHARE \
         MIN_CPU_IMPROVE_PTS MIN_CPU_IMPROVE_PCT MAX_MEM_REGRESS_PTS; do
    eval "val=\${$v}"
    if ! is_num "$val"; then echo "Invalid number for $v: '$val'" >&2; exit 2; fi
done
if [ "${WINDOW_SECONDS%.*}" -lt 10 ]; then echo "--seconds must be at least 10" >&2; exit 2; fi

# ------------------------------------------------------------------------------
# Colors
# ------------------------------------------------------------------------------
if [ -t 1 ]; then
    C_RESET=$'\033[0m'; C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
    C_CYAN=$'\033[36m'; C_MAGENTA=$'\033[35m'; C_GRAY=$'\033[90m'; C_BOLD=$'\033[1m'; C_DYELLOW=$'\033[33;2m'
else
    C_RESET=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_MAGENTA=""; C_GRAY=""; C_BOLD=""; C_DYELLOW=""
fi
say()  { printf '%s\n' "$*"; }
info() { printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
fail() { printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

# ------------------------------------------------------------------------------
# --show-log (no root needed)
# ------------------------------------------------------------------------------
show_log() {
    local files sel f
    files=$(ls -1 "$LOG_DIR"/DefenderAssess_*.log 2>/dev/null | sort)
    if [ -z "$files" ]; then say "No audit logs found in $LOG_DIR"; return; fi
    if [ "$ALL_LOGS" -eq 1 ]; then
        sel="$files"
    elif [ -n "$LOG_DATE" ]; then
        f="$LOG_DIR/DefenderAssess_$(printf '%s' "$LOG_DATE" | tr -d '-').log"
        if [ ! -f "$f" ]; then
            say "No audit log for $LOG_DATE. Available:"
            printf '%s\n' "$files" | sed 's#.*/#  #'
            return
        fi
        sel="$f"
    else
        sel=$(printf '%s\n' "$files" | tail -1)
    fi
    printf '%s\n' "$sel" | while IFS= read -r f; do
        printf '\n%s##### %s #####%s\n' "$C_BOLD" "$f" "$C_RESET"
        awk -v R="$C_RESET" -v RED="$C_RED" -v G="$C_GREEN" -v Y="$C_YELLOW" -v CY="$C_CYAN" \
            -v M="$C_MAGENTA" -v GR="$C_GRAY" -v DY="$C_DYELLOW" '
            /^[=-]{20,}$/                              { print GR $0 R; next }
            /^\[[0-9]{4}-[0-9]{2}-[0-9]{2} .*ROLLED BACK/ { print CY $0 R; next }
            /^\[[0-9]{4}-[0-9]{2}-[0-9]{2} .*APPLIED/  { print Y $0 R; next }
            /^\[[0-9]{4}-[0-9]{2}-[0-9]{2} /           { print CY $0 R; next }
            /IS PERFORMANCE BETTER.*YES/               { print G $0 R; next }
            /IS PERFORMANCE BETTER.*NO/                { print RED $0 R; next }
            /^(RECOMMENDED|BETTER:)/                   { print G $0 R; next }
            /CRITICAL/                                 { print RED $0 R; next }
            /^(HIDDEN|WORSE:|NO MEANINGFUL)/           { print DY $0 R; next }
            /Business Risk:/                           { print M $0 R; next }
                                                       { print }' "$f"
    done
}

if [ "$SHOW_LOG" -eq 1 ]; then show_log; exit 0; fi

# ------------------------------------------------------------------------------
# Elevate
# ------------------------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    say "Administrator rights are needed (fs_usage tracing and Defender configuration). Re-running with sudo..."
    exec sudo /bin/bash "$SCRIPT_PATH" "${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}"
fi

# ------------------------------------------------------------------------------
# Prerequisites
# ------------------------------------------------------------------------------
[ "$(uname -s)" = "Darwin" ] || fail "This script is for macOS."
MDATP="$(command -v mdatp 2>/dev/null || true)"
[ -n "$MDATP" ] || MDATP="/usr/local/bin/mdatp"
[ -x "$MDATP" ] || fail "mdatp CLI not found. Is Microsoft Defender for Endpoint installed?"
[ -x /usr/bin/fs_usage ] || fail "/usr/bin/fs_usage not found."
command -v osascript >/dev/null 2>&1 || fail "osascript not found."

NCPU="$(sysctl -n hw.logicalcpu 2>/dev/null || echo 1)"
HOSTNAME_FRIENDLY="$(scutil --get ComputerName 2>/dev/null || hostname)"
RUN_USER="${SUDO_USER:-root}"
CONSOLE_USER="$(stat -f %Su /dev/console 2>/dev/null || echo root)"

MDATP_VERSION="$("$MDATP" version 2>/dev/null | awk -F': *' '/[Pp]roduct version/ {print $2; exit}')"
TAMPER_MODE="$("$MDATP" health --field tamper_protection 2>/dev/null | tr -d '"' | head -1)"
RTP_ENABLED="$("$MDATP" health --field real_time_protection_enabled 2>/dev/null | head -1)"

now_ts() { perl -MTime::HiRes=time -e 'printf("%.3f\n", time)' 2>/dev/null || date +%s; }
fcalc() { awk "BEGIN { printf \"%s\", ($1) }"; }   # float math helper: fcalc "1.5 + 2"
fcmp()  { awk "BEGIN { exit !($1) }"; }             # float compare: fcmp "1.5 > 1"

# ------------------------------------------------------------------------------
# Work area
# ------------------------------------------------------------------------------
WORK="$(mktemp -d /tmp/defender-autoassess.XXXXXX)" || fail "Cannot create temp folder"
chmod 711 "$WORK"
mkdir -p "$WORK/ui" && chmod 755 "$WORK/ui"
FS_PID=""

cleanup() {
    if [ -n "$FS_PID" ] && kill -0 "$FS_PID" 2>/dev/null; then kill -INT "$FS_PID" 2>/dev/null; fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'echo; warn "Interrupted."; exit 130' INT TERM

mkdir -p "$LOG_DIR" 2>/dev/null && chmod 755 "$LOG_DIR" 2>/dev/null

# ------------------------------------------------------------------------------
# Audit log
# ------------------------------------------------------------------------------
LOG_FILE="$LOG_DIR/DefenderAssess_$(date +%Y%m%d).log"
audit_log() {   # audit_log "TITLE"  (body on stdin)
    local title="$1" body
    body="$(cat)"
    if ! {
        printf '%s\n' "================================================================================"
        printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$title"
        printf 'Machine: %s | User: %s | Defender: %s\n' "$HOSTNAME_FRIENDLY" "$RUN_USER" "${MDATP_VERSION:-unknown}"
        printf '%s\n' "--------------------------------------------------------------------------------"
        printf '%s\n' "$body"
        printf '%s\n\n' "================================================================================"
    } >> "$LOG_FILE" 2>/dev/null; then
        warn "Could not write the audit log to $LOG_FILE"
        return 1
    fi
    chmod 644 "$LOG_FILE" 2>/dev/null
    return 0
}

# ==============================================================================
# Helper programs written into the work area
# ==============================================================================

# ---- fs_usage filter: keep file opens/execs, aggregate "count<TAB>pid<TAB>proc<TAB>path" ----
cat > "$WORK/fsfilter.awk" <<'AWK'
{
    op = $2
    if (op !~ /^(open|openat|open_nocancel|openat_nocancel|open_dprotected_np|open_extended|exec|execve|posix_spawn)/) next
    ti = 0
    for (i = NF - 1; i > 2; i--) if ($i ~ /^[0-9]+\.[0-9]+$/) { ti = i; break }
    if (!ti) next
    ps = 0
    for (i = 3; i < ti; i++) if (substr($i, 1, 1) == "/") { ps = i; break }
    if (!ps) next
    for (i = 3; i < ps; i++) if ($i ~ /^\[/) next      # failed call (e.g. [  2] = not found): nothing was scanned
    path = $ps
    for (i = ps + 1; i < ti; i++) path = path " " $i
    last = $NF; pid = last; sub(/.*\./, "", pid)
    if (pid !~ /^[0-9]+$/) next
    proc = ""
    for (i = ti + 1; i <= NF; i++) { if ($i == "W") continue; proc = proc (proc == "" ? "" : " ") $i }
    sub(/\.[0-9]+$/, "", proc)
    gsub(/\t/, " ", path); gsub(/\t/, " ", proc)
    cnt[pid "\t" proc "\t" path]++
}
END {
    for (k in cnt) print cnt[k] "\t" k
    if (ENVIRON["DONEFILE"] != "") print "done" > ENVIRON["DONEFILE"]
}
AWK

# ---- one sampling tick: Defender CPU% (from cumulative CPU-time deltas), memory, breakdown ----
cat > "$WORK/tick.awk" <<'AWK'
function tosec(t,   d, a, n, i, s) {
    d = 0
    if (index(t, "-") > 0) { split(t, a, "-"); d = a[1] + 0; t = a[2] }
    n = split(t, a, ":"); s = 0
    for (i = 1; i <= n; i++) s = s * 60 + a[i]
    return d * 86400 + s
}
function getcomm(line) { sub(/^[ \t]*[0-9]+[ \t]+[^ \t]+[ \t]+[0-9]+[ \t]+/, "", line); return line }
FNR == NR { prevt[$1] = tosec($2); prevc[$1] = getcomm($0); next }
{
    pid = $1; comm = getcomm($0)
    if (comm !~ ENVIRON["DEFRX"]) next
    seen = 1
    name = comm; sub(/.*\//, "", name)
    mem += $3
    print pid >> ENVIRON["PIDFILE"]
    if ((pid in prevt) && prevc[pid] == comm) {
        d = tosec($2) - prevt[pid]; if (d < 0) d = 0
        cpu += d; by[name] += d
    }
}
END {
    denom = wall * ncpu; if (denom <= 0) denom = 1
    if (!seen) { printf "NA\tNA\t\n"; exit }
    bd = ""
    for (n in by) bd = bd (bd == "" ? "" : ";") n "=" sprintf("%.2f", by[n] / denom * 100)
    printf "%.2f\t%.1f\t%s\n", cpu / denom * 100, mem / 1024, bd
}
AWK

# ---- system CPU% / memory% from `top -l 2 -n 0 -s 1` (second sample) ----
cat > "$WORK/topparse.awk" <<'AWK'
function mb(v,   u, n) {
    u = substr(v, length(v)); n = substr(v, 1, length(v) - 1) + 0
    if (u == "T") return n * 1048576
    if (u == "G") return n * 1024
    if (u == "M") return n
    if (u == "K") return n / 1024
    if (u == "B") return n / 1048576
    return (v + 0) / 1048576
}
/CPU usage/ { cl = $0 }
/PhysMem/   { ml = $0 }
END {
    cpu = "NA"; mem = "NA"
    if (match(cl, /[0-9.]+% idle/)) { v = substr(cl, RSTART, RLENGTH); sub(/% idle/, "", v); cpu = sprintf("%.2f", 100 - v) }
    n = split(ml, a, /[ ,()]+/); used = -1; un = -1
    for (i = 2; i <= n; i++) {
        if (a[i] == "used") used = mb(a[i - 1])
        if (a[i] == "unused" || a[i] == "unused.") un = mb(a[i - 1])
    }
    if (used >= 0 && un >= 0 && (used + un) > 0) mem = sprintf("%.2f", used / (used + un) * 100)
    printf "%s\t%s\n", cpu, mem
}
AWK

# ---- Analyzer (JavaScript for Automation; also runs under node for testing) ----
cat > "$WORK/analyzer.js" <<'JS'
'use strict';
var IS_JXA = (typeof ObjC !== 'undefined');
if (IS_JXA) { ObjC.import('Foundation'); }

function readText(p) {
    if (IS_JXA) {
        var s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null);
        if (!s || s.isNil()) { return null; }
        return ObjC.unwrap(s);
    }
    try { return require('fs').readFileSync(p, 'utf8'); } catch (e) { return null; }
}
function writeText(p, t) {
    if (IS_JXA) { $(String(t)).writeToFileAtomicallyEncodingError(p, true, $.NSUTF8StringEncoding, null); return; }
    require('fs').writeFileSync(p, String(t));
}
function num(x, d) { var n = parseFloat(x); return isFinite(n) ? n : (d === undefined ? 0 : d); }
function round(n, p) { var f = Math.pow(10, p === undefined ? 2 : p); return Math.round(n * f) / f; }
function pad(s, n) { s = String(s); while (s.length < n) { s += ' '; } return s; }
function lpad(s, n) { s = String(s); while (s.length < n) { s = ' ' + s; } return s; }
function clean(s) { return String(s === undefined || s === null ? '' : s).replace(/[\t\r\n]+/g, ' '); }
function stats(arr) {
    if (!arr.length) { return { avg: 0, peak: 0, n: 0 }; }
    var s = 0, m = -Infinity;
    arr.forEach(function (v) { s += v; if (v > m) { m = v; } });
    return { avg: round(s / arr.length), peak: round(m), n: arr.length };
}
function dirname(p) { var i = p.lastIndexOf('/'); return i <= 0 ? '/' : p.substring(0, i); }
function basename(p) { var i = p.lastIndexOf('/'); return i < 0 ? p : p.substring(i + 1); }
function extOf(p) {
    var b = basename(p), i = b.lastIndexOf('.');
    if (i <= 0 || i === b.length - 1) { return null; }
    var e = b.substring(i + 1).toLowerCase();
    return (e.length <= 10 && /^[a-z0-9_+-]+$/.test(e)) ? e : null;
}
function isAbs(p) { return typeof p === 'string' && p.charAt(0) === '/' && p.length > 1; }
function validName(n) {
    return typeof n === 'string' && n.length > 0 && ['none', 'null', '(null)', 'unknown', 'na', 'n/a'].indexOf(n.toLowerCase()) < 0;
}
function params(argv) {
    var P = {};
    argv.forEach(function (a) { var i = a.indexOf('='); if (i > 0) { P[a.substring(0, i)] = num(a.substring(i + 1)); } });
    return P;
}

// ---------------------------------------------------------------- risk ratings
var PATH_RULES = [
    [/^\/$/, 'This is the ENTIRE startup disk. It effectively turns antivirus off for the whole Mac.'],
    [/^\/(system|usr|bin|sbin|etc|private\/etc|cores)(\/|$)/i, 'This is a core macOS system area. Attackers hide malware among system files because they look legitimate.'],
    [/^\/library\/?$/i, 'This covers all shared app support, settings and auto-start items for every user.'],
    [/^\/library\/(launchagents|launchdaemons|startupitems|privilegedhelpertools)(\/|$)/i, 'This is an auto-start location. Malware uses it to survive restarts.'],
    [/^\/applications\/?$/i, 'This covers EVERY installed application at once, not just the one causing the slowdown.'],
    [/^\/users\/?$/i, 'This covers EVERY user home folder, including all downloads, email attachments and documents.'],
    [/^\/users\/[^\/]+\/?$/i, "This covers a person's entire home folder: downloads, email attachments, desktop and documents - where most attacks land first."],
    [/^\/users\/[^\/]+\/library\/?$/i, "This covers all of a user's app data, where malware commonly installs itself without admin rights."],
    [/^\/users\/[^\/]+\/library\/launchagents(\/|$)/i, "This is a user auto-start location. Malware uses it to survive restarts."],
    [/^\/users\/shared(\/|$)/i, 'Any user or app can drop files here without admin rights. It is a common staging spot for malware.'],
    [/\/downloads(\/|$)/i, 'Everything downloaded from the internet lands here. This is one of the most common ways malware arrives.'],
    [/\/desktop(\/|$)/i, 'Users save and open untrusted files here every day, including email attachments.'],
    [/^\/users\/[^\/]+\/documents\/?$/i, "This covers all of a person's documents, including attachments they save from email."],
    [/^\/(private\/)?tmp(\/|$)/i, 'Anyone can write to this temporary folder without admin rights. It is a top malware landing zone.'],
    [/^\/(private\/)?var\/(folders|tmp)(\/|$)/i, 'These are temporary folders where downloads and attachments are unpacked and run. A top malware landing zone.'],
    [/\/\.trash(\/|$)/i, 'Malware sometimes hides in the Trash because people rarely look there.'],
    [/^\/volumes\/[^\/]+\/?$/i, 'This covers an ENTIRE external or network drive, including anything copied onto it from elsewhere.']
];
var SCRIPT_HOSTS = ['sh', 'bash', 'zsh', 'dash', 'csh', 'tcsh', 'ksh', 'fish', 'python', 'python2', 'python3', 'perl', 'ruby',
    'osascript', 'node', 'php', 'java', 'curl', 'wget', 'launchctl', 'sudo', 'env', 'xargs', 'open', 'terminal', 'iterm2', 'automator', 'script editor'];
var CONTENT_HANDLERS = ['safari', 'google chrome', 'firefox', 'microsoft edge', 'mail', 'microsoft outlook', 'microsoft word',
    'microsoft excel', 'microsoft powerpoint', 'preview', 'messages', 'slack', 'microsoft teams', 'zoom.us', 'acrobat', 'adobe acrobat'];
var CORE_SYSTEM = ['launchd', 'kernel_task', 'finder', 'xpcproxy', 'mds', 'mds_stores', 'mdworker', 'mdworker_shared', 'windowserver',
    'loginwindow', 'syspolicyd', 'trustd', 'installd', 'softwareupdated', 'cfprefsd', 'backupd', 'spotlight'];
var RISKY_EXT = ['sh', 'command', 'tool', 'zsh', 'bash', 'py', 'pl', 'rb', 'js', 'scpt', 'applescript', 'app', 'pkg', 'mpkg', 'dmg',
    'dylib', 'so', 'kext', 'plugin', 'bundle', 'jar', 'zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'iso', 'doc', 'docm', 'xls',
    'xlsm', 'ppt', 'pptm', 'rtf', 'pdf', 'htm', 'html', 'webloc', 'terminal', 'workflow', 'plist', 'exe', 'dll', 'msi', 'ps1', 'bat', 'vbs'];

function pathRisk(p) {
    for (var i = 0; i < PATH_RULES.length; i++) { if (PATH_RULES[i][0].test(p)) { return PATH_RULES[i][1]; } }
    return null;
}
function highRiskReason(type, target, byName) {
    var t = String(target);
    if (type === 'Extension') {
        var e = t.replace(/^\./, '').toLowerCase();
        if (RISKY_EXT.indexOf(e) >= 0) { return 'Files ending in .' + e + ' can carry or run malicious code. Attackers routinely deliver malware as this file type.'; }
        return null;
    }
    if (type === 'Process') {
        var leaf = basename(t).toLowerCase();
        if (/^wdavdaemon/.test(leaf)) { return 'This is part of Defender itself. Excluding it can blind the antivirus to everything it touches.'; }
        if (SCRIPT_HOSTS.indexOf(leaf) >= 0 || /^python[0-9.]*$/.test(leaf)) { return leaf + ' can run any script or command it is given. Attackers use it constantly, so excluding it lets them act through it unseen.'; }
        if (CONTENT_HANDLERS.indexOf(leaf) >= 0) { return leaf + ' opens email, web pages and documents from outside the organization - the most common way malware gets in.'; }
        if (CORE_SYSTEM.indexOf(leaf) >= 0) { return leaf + ' is a core macOS program that attackers routinely impersonate or hijack.'; }
        if (byName) { return 'This exclusion matches ANY program with this name in ANY location. An attacker only has to name their malware the same to be ignored.'; }
        var pr = pathRisk(dirname(t));
        if (pr) { return 'This program runs from a location where untrusted files can be placed. ' + pr; }
        return null;
    }
    var r = pathRisk(t);
    if (r) { return r; }
    if (type === 'File') {
        var fe = extOf(t);
        if (fe && RISKY_EXT.indexOf(fe) >= 0) { return 'This file can run code (.' + fe + '). If it is ever replaced with malware, Defender will never check it.'; }
    }
    return null;
}
function criticalAddendum(reason) {
    return '\n*** ELEVATED RISK - Business Risk raised to CRITICAL ***\n' +
        'Why: ' + reason + '\n' +
        'Recommendation: Prefer a narrower or scoped option, or fix the workload, before accepting this exclusion.';
}
function standardBlurb(type, target, byName) {
    if (type === 'File') {
        return 'FILE EXCLUSION: ' + target + '\nBusiness Risk: Low to Moderate.\n' +
            'What this means: Defender will stop checking this one file. It is a narrow exception, but if someone later tampers with or replaces this file with harmful code, Defender will not inspect it.';
    }
    if (type === 'Folder') {
        return 'FOLDER EXCLUSION: ' + target + '/\nBusiness Risk: Moderate to High.\n' +
            'What this means: Defender will create a permanent blind spot for this folder and every folder inside it. Any file saved or downloaded here, by any app, goes unchecked.';
    }
    if (type === 'Process') {
        if (byName) {
            return 'PROCESS EXCLUSION (BY NAME ONLY): ' + target + '\nBusiness Risk: High.\n' +
                "What this means: Defender will stop checking any file opened by any program named '" + target + "', anywhere on this Mac. The full program location was not available, so this cannot be limited to the real app.";
        }
        return 'PROCESS EXCLUSION: ' + target + '\nBusiness Risk: High.\n' +
            'What this means: Defender will stop checking any file this app opens, anywhere on the Mac. If an attacker hijacks or abuses this trusted app, they can read, write or launch harmful files without Defender noticing.';
    }
    return 'EXTENSION EXCLUSION: .' + String(target).replace(/^\./, '') + '\nBusiness Risk: Very High.\n' +
        'What this means: Defender will stop checking EVERY file on this Mac ending with this file type, anywhere on disk. An attacker can bypass protection simply by renaming a harmful file to this extension.';
}
function scopedBlurb(folder, ext, fromType) {
    var was = fromType === 'Extension' ? 'Very High' : 'Moderate to High';
    return 'SCOPED FILE-TYPE EXCLUSION - LOWER-RISK ALTERNATIVE\nPattern: ' + folder + '/*.' + ext + '\n' +
        'Business Risk: Low to Moderate (instead of ' + was + ').\n' +
        'What this means: Defender skips only .' + ext + ' files sitting directly in this one folder. Every other file type in the folder, ' +
        'and .' + ext + ' files anywhere else on the Mac, are still checked. Remaining risk: a harmful file disguised with this extension and placed in this exact folder would go unchecked.';
}

// ---------------------------------------------------------------- inputs
function parseSamples(text) {
    var r = { sys: [], mem: [], def: [], defMem: [], nonDef: [], by: {}, n: 0 };
    text.split('\n').forEach(function (line, i) {
        if (i === 0 || !line) { return; }
        var p = line.split('\t');
        if (p.length < 5) { return; }
        var sys = num(p[1], NaN), mem = num(p[2], NaN), def = num(p[3], NaN), dm = num(p[4], NaN);
        if (isFinite(sys)) { r.sys.push(Math.min(100, Math.max(0, sys))); }
        if (isFinite(mem)) { r.mem.push(Math.min(100, Math.max(0, mem))); }
        if (isFinite(def)) {
            def = Math.min(100, Math.max(0, def));
            r.def.push(def); r.n++;
            if (isFinite(sys)) { r.nonDef.push(Math.max(0, sys - def)); }
            (p[5] || '').split(';').forEach(function (kv) {
                var j = kv.lastIndexOf('=');
                if (j > 0) { var k = kv.substring(0, j); r.by[k] = (r.by[k] || 0) + num(kv.substring(j + 1)); }
            });
        }
        if (isFinite(dm)) { r.defMem.push(dm); }
    });
    return r;
}
function parseRtp(text) {
    if (!text) { return null; }
    var j;
    try { j = JSON.parse(text); } catch (e) { return null; }
    var c = j && (j.counters || j.Counters);
    return Array.isArray(c) ? c : null;
}
function rtpCount(e) { return num(e.totalFilesScanned !== undefined ? e.totalFilesScanned : e.total_files_scanned); }
function rtpKey(e) { return String(e.id) + '|' + String(e.path || '') + '|' + String(e.name || ''); }
function rtpDelta(start, end) {
    var base = {};
    (start || []).forEach(function (e) { base[rtpKey(e)] = rtpCount(e); });
    var res = [];
    end.forEach(function (e) {
        var k = rtpKey(e), c = rtpCount(e);
        var d = (k in base) ? c - base[k] : c;
        if (d < 0) { d = c; }                       // daemon restarted during the window
        if (d > 0) { res.push({ id: e.id, name: e.name, path: e.path, count: d }); }
    });
    return res;
}
var IGNORE_PREFIXES = ['/dev/', '/Library/Application Support/Microsoft/Defender/', '/Applications/Microsoft Defender.app/',
    '/Library/Logs/Microsoft/', '/Library/Logs/DefenderAutoAssess/', '/private/tmp/defender-autoassess.', '/tmp/defender-autoassess.'];
function parseEvents(text, defPids) {
    var r = { scanner: {}, app: {}, sT: 0, aT: 0 };
    text.split('\n').forEach(function (line) {
        if (!line) { return; }
        var p = line.split('\t');
        if (p.length < 4) { return; }
        var c = num(p[0]), pid = p[1], path = p.slice(3).join(' ');
        if (!c || path.charAt(0) !== '/') { return; }
        for (var i = 0; i < IGNORE_PREFIXES.length; i++) { if (path.indexOf(IGNORE_PREFIXES[i]) === 0) { return; } }
        if (defPids[pid]) { r.scanner[path] = (r.scanner[path] || 0) + c; r.sT += c; }
        else { r.app[path] = (r.app[path] || 0) + c; r.aT += c; }
    });
    return r;
}

// ---------------------------------------------------------------- analyze
function analyze(dir, P) {
    var S = parseSamples(readText(dir + '/samples.tsv') || '');
    var sys = stats(S.sys), mem = stats(S.mem), def = stats(S.def), defMem = stats(S.defMem), nonDef = stats(S.nonDef);
    var breakdown = Object.keys(S.by).sort(function (a, b) { return S.by[b] - S.by[a]; })
        .map(function (k) { return k + ' ' + round(S.by[k] / Math.max(1, S.n)) + '%'; }).join(', ') || 'none sampled';

    var defPids = {};
    (readText(dir + '/defender_pids.txt') || '').split('\n').forEach(function (l) { l = l.trim(); if (l) { defPids[l] = true; } });

    // Process view: real-time protection statistics delta
    var rtpEnd = parseRtp(readText(dir + '/rtp_end.json'));
    var rtpAvailable = !!rtpEnd;
    var deltas = rtpAvailable ? rtpDelta(parseRtp(readText(dir + '/rtp_start.json')), rtpEnd) : [];
    var procCounts = {}, procByName = {}, procTotal = 0, unattributed = 0;
    deltas.forEach(function (d) {
        procTotal += d.count;
        var target = null, byName = false;
        if (isAbs(d.path)) { target = d.path; }
        else if (validName(d.name)) { target = d.name; byName = true; }
        if (!target) { unattributed += d.count; return; }
        procCounts[target] = (procCounts[target] || 0) + d.count;
        procByName[target] = byName;
    });

    // Path view: files the Defender processes opened (fs_usage)
    var ev = parseEvents(readText(dir + '/events.tsv') || '', defPids);
    var proxy = (ev.sT === 0 && ev.aT > 0);
    var fileCounts = proxy ? ev.app : ev.scanner;
    var pathTotal = proxy ? ev.aT : ev.sT;
    var folderCounts = {}, extCounts = {};
    Object.keys(fileCounts).forEach(function (f) {
        var c = fileCounts[f], d = dirname(f);
        while (true) { folderCounts[d] = (folderCounts[d] || 0) + c; if (d === '/') { break; } d = dirname(d); }
        var e = extOf(f);
        if (e) { extCounts[e] = (extCounts[e] || 0) + c; }
    });

    var avgCpu = def.avg, peakCpu = def.peak;
    var impactful = def.n > 0 && (avgCpu >= P.minAvgCpu || peakCpu >= P.minPeakCpu);
    var thr = P.minScanShare, minCount = P.minScanCount;
    var recs = [], hidden = [];
    function share(c, total) { return total > 0 ? round(c / total * 100, 1) : 0; }

    if (impactful) {
        // Processes
        Object.keys(procCounts).forEach(function (t) {
            var c = procCounts[t], sh = share(c, procTotal);
            if (sh >= thr && c >= minCount) { recs.push({ type: 'Process', target: t, count: c, share: sh, byName: procByName[t] }); }
        });
        if (share(unattributed, procTotal) >= thr && unattributed >= minCount) {
            hidden.push({ type: 'Process', target: '(no program identified)', share: share(unattributed, procTotal),
                reason: 'Scans not tied to any program, usually Defender\'s own scheduled or background scanning. There is nothing to exclude.' });
        }
        // Folders: narrowest folders that still carry >= threshold of the scan work
        var qual = {}, hasQualChild = {};
        Object.keys(folderCounts).forEach(function (f) {
            if (share(folderCounts[f], pathTotal) >= thr && folderCounts[f] >= minCount) { qual[f] = true; }
        });
        Object.keys(qual).forEach(function (f) { var d = f; while (d !== '/') { d = dirname(d); hasQualChild[d] = true; } });
        Object.keys(qual).forEach(function (f) {
            if (!hasQualChild[f]) { recs.push({ type: 'Folder', target: f, count: folderCounts[f], share: share(folderCounts[f], pathTotal) }); }
        });
        // Files
        Object.keys(fileCounts).forEach(function (f) {
            var c = fileCounts[f], sh = share(c, pathTotal);
            if (sh >= thr && c >= minCount) { recs.push({ type: 'File', target: f, count: c, share: sh }); }
        });
        // Extensions
        Object.keys(extCounts).forEach(function (e) {
            var c = extCounts[e], sh = share(c, pathTotal);
            if (sh >= thr && c >= minCount) { recs.push({ type: 'Extension', target: '.' + e, count: c, share: sh }); }
        });
    }

    // Risk, scoped alternatives, blurbs
    recs.forEach(function (r) {
        r.highRisk = highRiskReason(r.type, r.target, r.byName);
        r.estCpu = round(r.share / 100 * avgCpu);
        r.blurb = standardBlurb(r.type, r.target, r.byName) + (r.highRisk ? criticalAddendum(r.highRisk) : '');
        if (r.type === 'Folder') { r.stdKind = 'folder'; r.stdValue = r.target === '/' ? '/' : r.target + '/'; }
        else if (r.type === 'File') { r.stdKind = 'file'; r.stdValue = r.target; }
        else if (r.type === 'Extension') { r.stdKind = 'extension'; r.stdValue = r.target; }
        else { r.stdKind = r.byName ? 'process-name' : 'process-path'; r.stdValue = r.target; }

        r.scoped = null;
        var folder = null, ext = null;
        if (r.type === 'Folder') {
            var direct = 0, de = {};
            Object.keys(fileCounts).forEach(function (f) {
                if (dirname(f) === r.target) { direct += fileCounts[f]; var e = extOf(f); if (e) { de[e] = (de[e] || 0) + fileCounts[f]; } }
            });
            var topE = Object.keys(de).sort(function (a, b) { return de[b] - de[a]; })[0];
            if (topE && direct / r.count >= 0.5 && de[topE] / direct * 100 >= P.minContextShare) { folder = r.target; ext = topE; }
        } else if (r.type === 'Extension') {
            var e2 = r.target.replace(/^\./, ''), pc = {}, tot = 0;
            Object.keys(fileCounts).forEach(function (f) {
                if (extOf(f) === e2) { var d = dirname(f); pc[d] = (pc[d] || 0) + fileCounts[f]; tot += fileCounts[f]; }
            });
            var topD = Object.keys(pc).sort(function (a, b) { return pc[b] - pc[a]; })[0];
            if (topD && tot > 0 && pc[topD] / tot * 100 >= P.minContextShare) { folder = topD; ext = e2; }
        }
        if (folder && ext) {
            var sr = highRiskReason('Folder', folder, false) || highRiskReason('Extension', ext, false);
            r.scoped = {
                kind: 'file', value: (folder === '/' ? '' : folder) + '/*.' + ext, highRisk: sr,
                blurb: scopedBlurb(folder === '/' ? '' : folder, ext, r.type) + (sr ? criticalAddendum(sr) : '')
            };
        }
        var why = (r.highRisk ? 'CRITICAL RISK - ' : '');
        if (r.type === 'Process') {
            why += r.share + '% of Defender real-time scans (' + r.count + ' files scanned because of this app).';
        } else {
            why += r.share + '% of files Defender scanned (' + r.count + ' scan reads)' + (proxy ? ' [estimated from app file activity]' : '') + '.';
        }
        why += ' Est. ~' + r.estCpu + '% of total CPU attributable (Defender avg ' + avgCpu + '%, peak ' + peakCpu + '%).';
        if (r.scoped) { why += ' One file type dominates here, so a lower-risk scoped option is available.'; }
        r.why = why;
    });

    // Drop file recommendations already covered by a recommended (non-CRITICAL) folder
    var coverFolders = recs.filter(function (r) { return r.type === 'Folder' && !r.highRisk; })
        .map(function (r) { return r.target === '/' ? '/' : r.target + '/'; });
    recs = recs.filter(function (r) {
        if (r.type !== 'File') { return true; }
        return !coverFolders.some(function (f) { return r.target.indexOf(f) === 0; });
    });
    recs.sort(function (a, b) { return b.share - a.share; });

    // Summary
    var summary;
    if (def.n === 0) {
        summary = 'WARNING: No Defender process CPU could be sampled. Check --defender-regex and that Defender is running.';
    } else if (!impactful) {
        summary = 'No exclusions needed. Combined Defender CPU (all Defender processes - Avg: ' + avgCpu + '%, Peak: ' + peakCpu +
            '%) stayed below the impact thresholds (Avg >= ' + P.minAvgCpu + '% or Peak >= ' + P.minPeakCpu + '%).';
    } else if (recs.length > 0) {
        var crit = recs.filter(function (r) { return r.highRisk; }).length;
        summary = 'CPU impact detected (all Defender processes Avg: ' + avgCpu + '%, Peak: ' + peakCpu + '% | System CPU Avg: ' + sys.avg +
            '%, Mem Avg: ' + mem.avg + '%). ' + recs.length + ' exclusion(s) warrant review' + (crit ? ' (' + crit + ' rated CRITICAL)' : '') + '.';
    } else if (hidden.length > 0) {
        summary = 'CPU impact detected (all Defender processes Avg: ' + avgCpu + '%, Peak: ' + peakCpu +
            '%), but the heaviest scan activity is not tied to any program, so there is nothing that can be excluded.';
    } else {
        summary = 'CPU impact detected (all Defender processes Avg: ' + avgCpu + '%, Peak: ' + peakCpu +
            '%), but scan load is spread across many targets - no single exclusion is justified.';
    }
    var notes = [];
    if (!rtpAvailable) { notes.push('Real-time protection statistics were unavailable (statistics disabled, Tamper Protection in block mode, or managed policy) - process recommendations are not possible this run.'); }
    if (proxy) { notes.push('Defender\'s own file reads were not visible in fs_usage; path recommendations are estimated from application file activity.'); }
    if (pathTotal === 0) { notes.push('No file-system scan activity was captured - path, file and extension recommendations are not possible this run.'); }

    // Persist
    var topFiles = {};
    Object.keys(fileCounts).sort(function (a, b) { return fileCounts[b] - fileCounts[a]; }).slice(0, 20000)
        .forEach(function (f) { topFiles[f] = fileCounts[f]; });
    var result = {
        sysCpu: sys, sysMem: mem, defCpu: def, defMem: defMem, nonDefCpu: nonDef, breakdown: breakdown,
        samples: S.n, procTotal: procTotal, pathTotal: pathTotal, proxy: proxy, rtpAvailable: rtpAvailable,
        procCounts: procCounts, fileCounts: topFiles, summary: summary, notes: notes, impactful: impactful
    };
    writeText(dir + '/result.json', JSON.stringify(result));

    var tsv = [];
    recs.forEach(function (r, i) {
        var id = i + 1;
        writeText(dir + '/rec_' + id + '_std.txt', r.blurb);
        if (r.scoped) { writeText(dir + '/rec_' + id + '_scoped.txt', r.scoped.blurb); }
        tsv.push([id, r.type, r.highRisk ? 1 : 0, r.share, r.count, clean(r.target), r.stdKind, clean(r.stdValue),
            r.scoped ? r.scoped.kind : '', r.scoped ? clean(r.scoped.value) : '', (r.scoped && r.scoped.highRisk) ? 1 : 0,
            clean(r.why), clean(r.highRisk || '')].join('\t'));
    });
    writeText(dir + '/recs.tsv', tsv.join('\n') + (tsv.length ? '\n' : ''));

    var lines = [summary, ''];
    lines.push('Total System CPU : Avg ' + sys.avg + '% | Peak ' + sys.peak + '%');
    lines.push('Total System Mem : Avg ' + mem.avg + '% | Peak ' + mem.peak + '%');
    lines.push('Defender CPU     : Avg ' + def.avg + '% | Peak ' + def.peak + '%  (all Defender processes combined)');
    lines.push('  Breakdown      : ' + breakdown);
    lines.push('Non-Defender CPU : Avg ' + nonDef.avg + '% | Peak ' + nonDef.peak + '%');
    lines.push('Defender Memory  : Avg ' + defMem.avg + ' MB | Peak ' + defMem.peak + ' MB');
    lines.push('Scans in window  : ' + procTotal + ' real-time scans (RTP statistics), ' + pathTotal + ' scan reads (fs_usage), ' + S.n + ' samples');
    notes.forEach(function (n) { lines.push('NOTE: ' + n); });
    lines.push('');
    recs.forEach(function (r, i) {
        lines.push('RECOMMENDED #' + (i + 1) + ' [' + r.type + '] ' + r.target + ' - ' + r.why);
        if (r.highRisk) { lines.push('   CRITICAL RISK: ' + r.highRisk); }
        if (r.scoped) { lines.push('   Scoped option: ' + r.scoped.value); }
    });
    hidden.forEach(function (h) { lines.push('HIDDEN [' + h.type + '] ' + h.target + ' (' + h.share + '% of scans) - ' + h.reason); });
    writeText(dir + '/assessment.txt', lines.join('\n'));
    return summary;
}

// ---------------------------------------------------------------- compare
function targetCount(res, type, target) {
    if (type === 'Process') { return res.procCounts[target] || 0; }
    var total = 0, files = res.fileCounts;
    Object.keys(files).forEach(function (f) {
        if (type === 'File' && f === target) { total += files[f]; }
        else if (type === 'Folder' && (target === '/' || f.indexOf(target + '/') === 0)) { total += files[f]; }
        else if (type === 'Extension' && extOf(f) === target.replace(/^\./, '').toLowerCase()) { total += files[f]; }
    });
    return total;
}
function fmtDelta(d, unit) { return (d > 0 ? '+' : '') + d.toFixed(2) + unit; }
function relDrop(o, n) { return o > 0 ? round((o - n) / o * 100, 1) : 0; }

function compare(beforeFile, afterFile, appliedFile, P) {
    var B = JSON.parse(readText(beforeFile)), A = JSON.parse(readText(afterFile));
    var items = (readText(appliedFile) || '').split('\n').filter(Boolean).map(function (l) {
        var p = l.split('\t'); return { mode: p[0], kind: p[1], value: p[2], type: p[3], target: p[4] };
    });
    var bT = 0, aT = 0;
    items.forEach(function (it) { bT += targetCount(B, it.type, it.target); aT += targetCount(A, it.type, it.target); });

    var sysDropPts = round(B.sysCpu.avg - A.sysCpu.avg), sysDropPct = relDrop(B.sysCpu.avg, A.sysCpu.avg);
    var memRise = round(A.sysMem.avg - B.sysMem.avg);
    var defDropPts = round(B.defCpu.avg - A.defCpu.avg), defDropPct = relDrop(B.defCpu.avg, A.defCpu.avg);
    var nonDefRise = round(A.nonDefCpu.avg - B.nonDefCpu.avg);
    var targetDrop = relDrop(bT, aT);

    var cpuBetter = sysDropPts >= P.minCpuImprovePts || (sysDropPct >= P.minCpuImprovePct && sysDropPts >= 1);
    var cpuWorse = sysDropPts <= -P.minCpuImprovePts;
    var memWorse = memRise >= P.maxMemRegressPts;
    var answer, verdict, better;
    if (cpuBetter && !memWorse) {
        better = true; answer = 'YES';
        verdict = 'BETTER: Total CPU of all programs dropped ' + sysDropPts + ' points (' + sysDropPct + '%) and total memory did not regress.';
    } else if (cpuWorse || memWorse) {
        better = false; answer = 'NO';
        verdict = 'WORSE: Total CPU of all programs or total memory got worse after the exclusions. Rollback recommended.';
    } else {
        better = false; answer = 'NO';
        verdict = 'NO MEANINGFUL CHANGE: Total CPU of all programs changed by ' + round(-sysDropPts) + ' points, within normal variation (needs a drop of >= ' +
            P.minCpuImprovePts + ' pts or >= ' + P.minCpuImprovePct + '%). Rollback recommended.';
    }
    var ctx = "Defender's own CPU changed by " + round(-defDropPts) + ' points (' + defDropPct + '% lower) - expected after any exclusion and NOT counted toward the verdict.';
    if (defDropPts > 0 && nonDefRise > 0 && !better) {
        ctx += ' Non-Defender CPU rose ' + nonDefRise + ' points, so most of Defender\'s savings were absorbed by other programs (or the workload was not identical).';
    }
    var evidence;
    if (bT <= 0) { evidence = 'Excluded targets were not in the baseline data; cannot confirm the exclusion effect directly.'; }
    else if (targetDrop >= 80) { evidence = 'Excluded targets are no longer being scanned (scans on them fell ' + targetDrop + '%) - the exclusions are working.'; }
    else if (targetDrop >= 30) { evidence = 'Scans on excluded targets fell ' + targetDrop + '% - partially effective (expected for scoped exclusions, since other files are still checked).'; }
    else { evidence = 'Scans on excluded targets fell only ' + targetDrop + '% - the exclusion may not be taking effect (managed policy, Tamper Protection, wildcard/path mismatch), or the workload was not repeated.'; }

    function row(name, b, a, chg) { return pad(name, 26) + '| ' + lpad(b, 14) + ' | ' + lpad(a, 14) + ' | ' + chg; }
    var rows = [
        row('Metric', 'Before', 'After', 'Change (After - Before)'),
        new Array(27).join('-') + '+' + new Array(17).join('-') + '+' + new Array(17).join('-') + '+' + new Array(27).join('-'),
        row('Total System CPU (Avg)', B.sysCpu.avg + '%', A.sysCpu.avg + '%', fmtDelta(A.sysCpu.avg - B.sysCpu.avg, ' pts')),
        row('Total System CPU (Peak)', B.sysCpu.peak + '%', A.sysCpu.peak + '%', fmtDelta(A.sysCpu.peak - B.sysCpu.peak, ' pts')),
        row('Total System Mem (Avg)', B.sysMem.avg + '%', A.sysMem.avg + '%', fmtDelta(A.sysMem.avg - B.sysMem.avg, ' pts')),
        row('Total System Mem (Peak)', B.sysMem.peak + '%', A.sysMem.peak + '%', fmtDelta(A.sysMem.peak - B.sysMem.peak, ' pts')),
        '-- context only (not used for the verdict) --',
        row('All Defender CPU (Avg)', B.defCpu.avg + '%', A.defCpu.avg + '%', fmtDelta(A.defCpu.avg - B.defCpu.avg, ' pts')),
        row('All Defender CPU (Peak)', B.defCpu.peak + '%', A.defCpu.peak + '%', fmtDelta(A.defCpu.peak - B.defCpu.peak, ' pts')),
        row('Non-Defender CPU (Avg)', B.nonDefCpu.avg + '%', A.nonDefCpu.avg + '%', fmtDelta(A.nonDefCpu.avg - B.nonDefCpu.avg, ' pts')),
        row('All Defender Mem (Avg)', B.defMem.avg + ' MB', A.defMem.avg + ' MB', fmtDelta(A.defMem.avg - B.defMem.avg, ' MB')),
        row('Real-time scans', B.procTotal, A.procTotal, relDrop(B.procTotal, A.procTotal) + '% lower'),
        row('Excluded target scans', bT, aT, targetDrop + '% lower')
    ];
    return [
        'ANSWER\t' + answer,
        'IS PERFORMANCE BETTER AFTER THE EXCLUSIONS?  ' + answer,
        verdict,
        'Rule: YES only if TOTAL CPU of all programs drops >= ' + P.minCpuImprovePts + ' pts (or >= ' + P.minCpuImprovePct +
            '%) and total memory rises < ' + P.maxMemRegressPts + ' pts.',
        '',
        rows.join('\n'),
        '',
        'Defender breakdown before: ' + B.breakdown,
        'Defender breakdown after : ' + A.breakdown,
        '',
        'Context: ' + ctx,
        'Evidence: ' + evidence,
        '',
        'Exclusions evaluated:',
        items.map(function (it) { return '  [' + it.mode + '] ' + it.kind + ': ' + it.value; }).join('\n'),
        '',
        'Note: Results are only valid if the same workload was repeated during both ' + B.samples + '-sample windows.'
    ].join('\n');
}

function run(argv) {
    var cmd = argv[0];
    if (cmd === 'analyze') { return analyze(argv[1], params(argv.slice(2))); }
    if (cmd === 'compare') { return compare(argv[1], argv[2], argv[3], params(argv.slice(4))); }
    return 'usage: analyze <dir> k=v... | compare <before.json> <after.json> <applied.tsv> k=v...';
}
if (!IS_JXA) { var __r = run(process.argv.slice(2)); if (__r) { console.log(__r); } }
JS

# ---- UI helper (dialogs), run as the logged-in user ----
cat > "$WORK/ui/ui.js" <<'JS'
'use strict';
function run(argv) {
    var app = Application.currentApplication();
    app.includeStandardAdditions = true;
    try { app.activate(); } catch (e) {}
    var cmd = argv[0], title = argv[1] || 'Defender AV Auto-Assessor';
    try {
        if (cmd === 'alert') {
            app.displayDialog(argv[2], { withTitle: title, buttons: ['OK'], defaultButton: 'OK', withIcon: argv[3] || 'note' });
            return 'OK';
        }
        if (cmd === 'buttons') {          // title text defaultButton icon b1 [b2] [b3]
            var r = app.displayDialog(argv[2], { withTitle: title, buttons: argv.slice(5), defaultButton: argv[3], withIcon: argv[4] || 'note' });
            return r.buttonReturned;
        }
        if (cmd === 'choose') {           // title prompt defaults(newline-separated) multi(1/0) items...
            var items = argv.slice(5), defs = argv[3] ? argv[3].split('\n').filter(function (d) { return items.indexOf(d) >= 0; }) : [];
            var opts = { withTitle: title, withPrompt: argv[2], multipleSelectionsAllowed: argv[4] === '1', emptySelectionAllowed: argv[4] === '1' };
            if (defs.length) { opts.defaultItems = defs; }
            var c = app.chooseFromList(items, opts);
            if (c === false) { return '__CANCEL__'; }
            return c.join('\n');
        }
        if (cmd === 'ask') {
            var a = app.displayDialog(argv[2], { withTitle: title, defaultAnswer: '', buttons: ['Cancel', 'OK'], defaultButton: 'OK', withIcon: 'stop' });
            return a.textReturned;
        }
        if (cmd === 'notify') { app.displayNotification(argv[2], { withTitle: title }); return 'OK'; }
    } catch (e) { return '__CANCEL__'; }
    return '__CANCEL__';
}
JS
chmod 644 "$WORK/ui/ui.js"

# Run a UI dialog / open a file as the logged-in user (GUI calls from root are unreliable)
as_console_user() {
    if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then
        launchctl asuser "$(id -u "$CONSOLE_USER")" sudo -u "$CONSOLE_USER" "$@"
    else
        "$@"
    fi
}
ui() { as_console_user osascript -l JavaScript "$WORK/ui/ui.js" "$@" 2>/dev/null; }

ANALYZER_PARAMS=(
    "minAvgCpu=$MIN_AVG_CPU" "minPeakCpu=$MIN_PEAK_CPU" "minScanShare=$MIN_SCAN_SHARE" "minScanCount=$MIN_SCAN_COUNT"
    "minContextShare=$MIN_CONTEXT_SHARE" "minCpuImprovePts=$MIN_CPU_IMPROVE_PTS" "minCpuImprovePct=$MIN_CPU_IMPROVE_PCT"
    "maxMemRegressPts=$MAX_MEM_REGRESS_PTS"
)
analyzer() { osascript -l JavaScript "$WORK/analyzer.js" "$@" 2>&1; }

# ==============================================================================
# Recording: the macOS equivalent of New-MpPerformanceRecording
# ==============================================================================
LIVE=1   # print live samples (console)

record_window() {   # record_window <label>
    local label="$1" dir="$WORK/$1"
    rm -rf "$dir"; mkdir -p "$dir"
    : > "$dir/defender_pids.txt"
    printf 't\tsys_cpu\tsys_mem\tdef_cpu\tdef_mem_mb\tbreakdown\n' > "$dir/samples.tsv"

    # 1) Real-time protection statistics: start snapshot (cumulative counters)
    "$MDATP" diagnostic real-time-protection-statistics --output json > "$dir/rtp_start.json" 2>/dev/null || : > "$dir/rtp_start.json"

    # 2) File-system trace: which files are opened, and by which process
    rm -f "$dir/fs.done"
    DONEFILE="$dir/fs.done" /usr/bin/fs_usage -w -f filesys 2>/dev/null \
        > >(DONEFILE="$dir/fs.done" awk -f "$WORK/fsfilter.awk" > "$dir/events.tsv") &
    FS_PID=$!
    sleep 1

    # 3) CPU / memory sampling (ps CPU-time deltas + top), once per second
    local prev="$dir/ps.prev" cur="$dir/ps.cur" start t_prev t_now wall elapsed=0 sysmem defline sys mem
    ps -axo pid=,time=,rss=,comm= > "$prev" 2>/dev/null
    start=$(now_ts); t_prev=$start
    while fcmp "$elapsed < $WINDOW_SECONDS"; do
        sysmem=$(top -l 2 -n 0 -s 1 2>/dev/null | awk -f "$WORK/topparse.awk")
        ps -axo pid=,time=,rss=,comm= > "$cur" 2>/dev/null
        t_now=$(now_ts)
        wall=$(fcalc "$t_now - $t_prev")
        defline=$(DEFRX="$DEFENDER_REGEX" PIDFILE="$dir/defender_pids.txt" \
                  awk -v wall="$wall" -v ncpu="$NCPU" -f "$WORK/tick.awk" "$prev" "$cur")
        elapsed=$(fcalc "$t_now - $start")
        sys=$(printf '%s' "$sysmem" | cut -f1); mem=$(printf '%s' "$sysmem" | cut -f2)
        printf '%s\t%s\t%s\n' "$(fcalc "int($elapsed)")" "$sysmem" "$defline" >> "$dir/samples.tsv"
        if [ "$LIVE" -eq 1 ]; then
            printf '\r    %s[%3ss] SysCPU %6s%% | SysMem %6s%% | Defender CPU (all) %6s%% | Defender Mem (all) %8s MB   %s' \
                "$C_GRAY" "$(fcalc "int($elapsed)")" "$sys" "$mem" "$(printf '%s' "$defline" | cut -f1)" \
                "$(printf '%s' "$defline" | cut -f2)" "$C_RESET"
        fi
        mv -f "$cur" "$prev"; t_prev=$t_now
    done
    [ "$LIVE" -eq 1 ] && printf '\n'

    # Stop the trace and wait for the filter to flush
    kill -INT "$FS_PID" 2>/dev/null; wait "$FS_PID" 2>/dev/null; FS_PID=""
    local w=0
    while [ ! -f "$dir/fs.done" ] && [ $w -lt 30 ]; do sleep 0.5; w=$((w + 1)); done
    [ -f "$dir/events.tsv" ] || : > "$dir/events.tsv"

    # Real-time protection statistics: end snapshot
    "$MDATP" diagnostic real-time-protection-statistics --output json > "$dir/rtp_end.json" 2>/dev/null || : > "$dir/rtp_end.json"

    sort -u "$dir/defender_pids.txt" -o "$dir/defender_pids.txt"

    if [ "$KEEP_TRACE" -eq 1 ]; then
        local keep="$LOG_DIR/trace_$(date +%Y%m%d_%H%M%S)_$label"
        mkdir -p "$keep" && cp "$dir"/rtp_*.json "$dir"/events.tsv "$dir"/samples.tsv "$dir"/defender_pids.txt "$keep"/ 2>/dev/null
    fi
}

# Loads recommendations from <dir>/recs.tsv into parallel arrays
load_recs() {
    local dir="$1"
    R_ID=(); R_TYPE=(); R_CRIT=(); R_SHARE=(); R_COUNT=(); R_TARGET=(); R_SKIND=(); R_SVAL=()
    R_CKIND=(); R_CVAL=(); R_CCRIT=(); R_WHY=(); R_REASON=()
    [ -s "$dir/recs.tsv" ] || return 0
    while IFS=$'\t' read -r id type crit share count target skind sval ckind cval ccrit why reason; do
        [ -n "$id" ] || continue
        R_ID+=("$id"); R_TYPE+=("$type"); R_CRIT+=("$crit"); R_SHARE+=("$share"); R_COUNT+=("$count")
        R_TARGET+=("$target"); R_SKIND+=("$skind"); R_SVAL+=("$sval"); R_CKIND+=("$ckind"); R_CVAL+=("$cval")
        R_CCRIT+=("$ccrit"); R_WHY+=("$why"); R_REASON+=("$reason")
    done < "$dir/recs.tsv"
}

# approve <index> <standard|scoped>  -> appends to $WORK/applied.tsv and $WORK/risk.txt
approve() {
    local i="$1" mode="$2" dir="$WORK/baseline" id kind value crit blurbfile
    id="${R_ID[$i]}"
    if [ "$mode" = "scoped" ]; then
        kind="${R_CKIND[$i]}"; value="${R_CVAL[$i]}"; crit="${R_CCRIT[$i]}"; blurbfile="$dir/rec_${id}_scoped.txt"
    else
        kind="${R_SKIND[$i]}"; value="${R_SVAL[$i]}"; crit="${R_CRIT[$i]}"; blurbfile="$dir/rec_${id}_std.txt"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$kind" "$value" "${R_TYPE[$i]}" "${R_TARGET[$i]}" "$crit" >> "$WORK/applied.tsv"
    {
        cat "$blurbfile"
        if [ "$mode" = "standard" ] && [ -n "${R_CKIND[$i]}" ]; then
            printf '\nNOTE: A lower-risk scoped option was available for this target and was NOT selected.'
        fi
        printf '\n\n----------------------------------------\n\n'
    } >> "$WORK/risk.txt"
}

critical_count() { awk -F'\t' '$6 == 1' "$WORK/applied.tsv" 2>/dev/null | wc -l | tr -d ' '; }
drop_critical() {
    awk -F'\t' '$6 != 1' "$WORK/applied.tsv" > "$WORK/applied.tmp" && mv "$WORK/applied.tmp" "$WORK/applied.tsv"
}
applied_list() { awk -F'\t' '{ printf "  [%s] %s: %s%s\n", $1, $2, $3, ($6 == 1 ? "   <-- CRITICAL" : "") }' "$WORK/applied.tsv"; }

# ==============================================================================
# Apply / verify / rollback (mdatp exclusion ...)
# ==============================================================================
mdatp_exclusion() {   # mdatp_exclusion add|remove <kind> <value>
    local action="$1" kind="$2" value="$3"
    case "$kind" in
        folder)       "$MDATP" exclusion folder "$action" --path "$value" ;;
        file)         "$MDATP" exclusion file "$action" --path "$value" ;;
        extension)    "$MDATP" exclusion extension "$action" --name "$value" ;;
        process-path) "$MDATP" exclusion process "$action" --path "$value" 2>/dev/null \
                        || "$MDATP" exclusion process "$action" --name "$value" ;;
        process-name) "$MDATP" exclusion process "$action" --name "$value" ;;
        *) echo "unknown exclusion kind $kind"; return 1 ;;
    esac
}

apply_exclusions() {   # prints failures, one per line
    local mode kind value type target crit outp
    while IFS=$'\t' read -r mode kind value type target crit; do
        [ -n "$kind" ] || continue
        if ! outp=$(mdatp_exclusion add "$kind" "$value" 2>&1); then
            printf '%s %s: %s\n' "$kind" "$value" "$(printf '%s' "$outp" | tr '\n' ' ')"
        fi
    done < "$WORK/applied.tsv"
}

verify_exclusions() {  # prints exclusions that do not show up in `mdatp exclusion list`
    local list mode kind value type target crit
    sleep 2
    list="$("$MDATP" exclusion list 2>/dev/null)"
    while IFS=$'\t' read -r mode kind value type target crit; do
        [ -n "$kind" ] || continue
        if ! printf '%s' "$list" | grep -Fq -- "${value%/}"; then printf '%s: %s\n' "$kind" "$value"; fi
    done < "$WORK/applied.tsv"
}

rollback_exclusions() {
    local mode kind value type target crit
    while IFS=$'\t' read -r mode kind value type target crit; do
        [ -n "$kind" ] || continue
        mdatp_exclusion remove "$kind" "$value" >/dev/null 2>&1
    done < "$WORK/applied.tsv"
}

applied_values_text() { awk -F'\t' '{ printf "  [%s] %s: %s\n", $1, $2, $3 }' "$WORK/applied.tsv"; }

# ==============================================================================
# Shared steps
# ==============================================================================
preflight_notes() {
    local n=""
    case "$TAMPER_MODE" in
        *block*) n="${n}Tamper Protection is in BLOCK mode: real-time protection statistics may return nothing and exclusion changes may be refused. Use Troubleshooting mode for the test.\n" ;;
    esac
    [ "$RTP_ENABLED" = "true" ] || n="${n}Real-time protection does not report as enabled - Defender may not be scanning at all.\n"
    if ! "$MDATP" config real-time-protection-statistics --value enabled >/dev/null 2>&1; then
        n="${n}Could not enable real-time protection statistics (managed setting?). Process-level recommendations may be unavailable.\n"
    fi
    printf '%b' "$n"
}

run_assessment() {   # run_assessment <label>   -> analysis in $WORK/<label>
    record_window "$1"
    analyzer analyze "$WORK/$1" "${ANALYZER_PARAMS[@]}" > "$WORK/$1/summary.txt"
}

run_compare() {
    analyzer compare "$WORK/baseline/result.json" "$WORK/after/result.json" "$WORK/applied.tsv" "${ANALYZER_PARAMS[@]}" > "$WORK/compare.txt"
    COMPARE_ANSWER="$(awk -F'\t' '/^ANSWER\t/ { print $2; exit }' "$WORK/compare.txt")"
    sed '1{/^ANSWER\t/d;}' "$WORK/compare.txt" > "$WORK/compare_report.txt"
}

# ==============================================================================
# MODE B: CONSOLE
# ==============================================================================
console_main() {
    LIVE=1
    say ""
    say "${C_BOLD}Defender for Endpoint (macOS) Auto-Assessor - console mode${C_RESET}"
    say "${C_GRAY}Defender ${MDATP_VERSION:-unknown} | Tamper Protection: ${TAMPER_MODE:-unknown} | ${NCPU} logical CPUs${C_RESET}"
    local pf; pf="$(preflight_notes)"; [ -n "$pf" ] && printf '%s%s%s\n' "$C_YELLOW" "$pf" "$C_RESET"
    say "Reproduce the slow workload as soon as recording starts."
    read -r -p "Press Enter to start the ${WINDOW_SECONDS}-second baseline recording " _

    info "Recording Defender scan activity and sampling System + Defender CPU/Memory..."
    run_assessment baseline
    audit_log "BASELINE ASSESSMENT" < "$WORK/baseline/assessment.txt"

    say ""
    say "${C_YELLOW}=== Baseline Assessment ===${C_RESET}"
    awk '/^(RECOMMENDED|HIDDEN| +CRITICAL| +Scoped)/ { exit } { print }' "$WORK/baseline/assessment.txt"

    if grep -q '^HIDDEN' "$WORK/baseline/assessment.txt"; then
        say "${C_DYELLOW}Hidden - cannot be excluded:${C_RESET}"
        grep '^HIDDEN' "$WORK/baseline/assessment.txt" | sed 's/^HIDDEN /  /'
    fi

    load_recs "$WORK/baseline"
    local n=${#R_ID[@]}
    [ "$n" -gt 0 ] || { say ""; say "No exclusions to review."; return 0; }

    say ""
    say "${C_GREEN}Recommended exclusions:${C_RESET}"
    printf '  %-3s %-10s %-9s %7s %8s  %-8s %s\n' "#" "Type" "Risk" "Share" "Scans" "Scoped" "Target"
    local i risk
    for ((i = 0; i < n; i++)); do
        risk="Normal"; [ "${R_CRIT[$i]}" = "1" ] && risk="CRITICAL"
        printf '  %-3s %-10s %s%-9s%s %6s%% %8s  %-8s %s\n' "${R_ID[$i]}" "${R_TYPE[$i]}" \
            "$([ "$risk" = CRITICAL ] && printf '%s' "$C_RED")" "$risk" "$C_RESET" "${R_SHARE[$i]}" "${R_COUNT[$i]}" \
            "$([ -n "${R_CKIND[$i]}" ] && echo yes || echo -)" "${R_TARGET[$i]}"
    done

    read -r -p $'\nReview the executive risk acceptance details for these recommendations? (Y/N) ' ans
    [[ "$ans" =~ ^[Yy] ]] || return 0

    : > "$WORK/applied.tsv"; : > "$WORK/risk.txt"
    for ((i = 0; i < n; i++)); do
        say ""
        say "${C_RED}================ RECOMMENDATION $((i + 1)) of $n ================${C_RESET}"
        say "${C_BOLD}${R_TYPE[$i]}: ${R_TARGET[$i]}${C_RESET}"
        [ "${R_CRIT[$i]}" = "1" ] && say "${C_RED}!!! CRITICAL RISK: ${R_REASON[$i]}${C_RESET}"
        say "${C_GRAY}Why: ${R_WHY[$i]}${C_RESET}"
        say ""
        say "${C_YELLOW}--- OPTION S: STANDARD EXCLUSION ---${C_RESET}"
        printf '%s%s%s\n' "$C_YELLOW" "$(cat "$WORK/baseline/rec_${R_ID[$i]}_std.txt")" "$C_RESET"
        if [ -n "${R_CKIND[$i]}" ]; then
            say ""
            say "${C_GREEN}--- OPTION C: SCOPED EXCLUSION (LOWER RISK, RECOMMENDED) ---${C_RESET}"
            printf '%s%s%s\n' "$C_GREEN" "$(cat "$WORK/baseline/rec_${R_ID[$i]}_scoped.txt")" "$C_RESET"
            read -r -p $'\nChoose: [C] Scoped (recommended), [S] Standard, [N] Skip ' ans
        else
            read -r -p $'\nChoose: [S] Apply standard exclusion, [N] Skip ' ans
        fi
        if [[ "$ans" =~ ^[Cc] ]] && [ -n "${R_CKIND[$i]}" ]; then approve "$i" scoped
        elif [[ "$ans" =~ ^[Ss] ]]; then approve "$i" standard
        else say "${C_GRAY}Skipped.${C_RESET}"; fi
    done

    [ -s "$WORK/applied.tsv" ] || { say "${C_GRAY}[-] No exclusions were selected. Nothing applied.${C_RESET}"; return 0; }

    say ""
    say "${C_RED}================ FINAL EXECUTIVE RISK ACCEPTANCE ================${C_RESET}"
    printf '%s%s%s\n' "$C_YELLOW" "$(cat "$WORK/risk.txt")" "$C_RESET"
    read -r -p "Do you accept these risks and want to apply these $(wc -l < "$WORK/applied.tsv" | tr -d ' ') exclusion(s) now? (Y/N) " ans
    [[ "$ans" =~ ^[Yy] ]] || { say "${C_GRAY}[-] Risk not accepted. No exclusions were applied.${C_RESET}"; return 0; }

    local crit; crit=$(critical_count)
    if [ "$crit" -gt 0 ]; then
        say "${C_RED}$crit of these exclusion(s) are rated CRITICAL risk:${C_RESET}"
        awk -F'\t' '$6 == 1 { printf "  [%s] %s: %s\n", $1, $2, $3 }' "$WORK/applied.tsv"
        read -r -p "Type ACCEPT to approve the CRITICAL items too, or anything else to drop them and continue with the rest: " ans
        if [ "$ans" != "ACCEPT" ]; then
            drop_critical
            say "${C_GRAY}[-] CRITICAL items dropped.${C_RESET}"
            [ -s "$WORK/applied.tsv" ] || { say "${C_GRAY}[-] Nothing left to apply.${C_RESET}"; return 0; }
        fi
    fi

    local errs miss
    errs="$(apply_exclusions)"
    { cat "$WORK/risk.txt"; printf '\nApplied values:\n'; applied_values_text; [ -n "$errs" ] && printf '\nFailures:\n%s\n' "$errs"; } \
        | audit_log "EXCLUSIONS APPLIED (RISK ACCEPTED)"
    [ -n "$errs" ] && warn "Some exclusions failed to apply:"$'\n'"$errs"
    say "${C_GREEN}[+] Exclusions submitted via mdatp.${C_RESET}"
    miss="$(verify_exclusions)"
    [ -n "$miss" ] && warn "These exclusions could not be confirmed in 'mdatp exclusion list' (managed policy may not allow local exclusions):"$'\n'"$miss"

    read -r -p $'\nMeasure whether performance is better now? Repeat the exact same workload right after pressing Y (Y/N) ' ans
    [[ "$ans" =~ ^[Yy] ]] || return 0

    info "[Verify] Recording the same window after the exclusions..."
    run_assessment after
    run_compare
    audit_log "BEFORE VS AFTER VERIFICATION" < "$WORK/compare_report.txt"
    say ""
    if [ "$COMPARE_ANSWER" = "YES" ]; then printf '%s' "$C_GREEN"; else printf '%s' "$C_YELLOW"; fi
    cat "$WORK/compare_report.txt"; printf '%s\n' "$C_RESET"
    say "${C_GRAY}Audit log: $LOG_FILE${C_RESET}"

    if [ "$COMPARE_ANSWER" != "YES" ]; then
        read -r -p $'\nPerformance did not measurably improve. Roll back these exclusions now? (Y/N) ' ans
        if [[ "$ans" =~ ^[Yy] ]]; then
            rollback_exclusions
            applied_values_text | audit_log "EXCLUSIONS ROLLED BACK"
            say "${C_CYAN}[+] Exclusions rolled back via mdatp exclusion ... remove.${C_RESET}"
        fi
    fi
}

# ==============================================================================
# MODE A: GUIDED UI (native macOS dialogs)
# ==============================================================================
T="Defender AV Auto-Assessor"

ui_view_logs() {
    local files items sel
    files=$(ls -1 "$LOG_DIR"/DefenderAssess_*.log 2>/dev/null | sort -r)
    if [ -z "$files" ]; then ui alert "$T" "No audit logs found yet in $LOG_DIR." >/dev/null; return; fi
    items=(); while IFS= read -r f; do items+=("$(basename "$f")"); done <<< "$files"
    sel=$(ui choose "$T - Audit Logs" "Choose a log to open in Console:" "${items[0]}" 0 "${items[@]}")
    [ "$sel" = "__CANCEL__" ] || [ -z "$sel" ] && return
    as_console_user open -a Console "$LOG_DIR/$sel"
}

ui_run_assessment() {
    LIVE=0
    local pf ans; pf="$(preflight_notes)"
    ans=$(ui buttons "$T" "Click Start, then immediately reproduce the slow workload.

Recording lasts ${WINDOW_SECONDS} seconds while Defender scan activity, total CPU/memory and Defender CPU/memory are sampled.
${pf:+
Notes:
$pf}" "Start" "note" "Cancel" "Start")
    [ "$ans" = "Start" ] || return

    ui notify "$T" "Recording for ${WINDOW_SECONDS} seconds - reproduce the slow workload now." >/dev/null
    run_assessment baseline
    audit_log "BASELINE ASSESSMENT" < "$WORK/baseline/assessment.txt"
    ui notify "$T" "Recording complete. Analyzing..." >/dev/null

    local metrics; metrics="$(awk '/^(RECOMMENDED|HIDDEN| +CRITICAL| +Scoped)/ { exit } { print }' "$WORK/baseline/assessment.txt")"
    load_recs "$WORK/baseline"
    local n=${#R_ID[@]} i
    if [ "$n" -eq 0 ]; then
        ui alert "$T - Assessment Result" "$metrics" >/dev/null
        return
    fi

    # Pick recommendations (CRITICAL ones are listed but not pre-selected)
    local items=() defaults="" label
    for ((i = 0; i < n; i++)); do
        label="#${R_ID[$i]}  $([ "${R_CRIT[$i]}" = 1 ] && echo '[CRITICAL] ')${R_TYPE[$i]} - ${R_SHARE[$i]}% - ${R_TARGET[$i]}$([ -n "${R_CKIND[$i]}" ] && echo '  (scoped option)')"
        items+=("$label")
        [ "${R_CRIT[$i]}" = 1 ] || defaults="${defaults}${label}"$'\n'
    done
    local picked
    picked=$(ui choose "$T - Recommendations" "$metrics

Select the exclusions to review. CRITICAL items are not pre-selected." "$defaults" 1 "${items[@]}")
    [ "$picked" = "__CANCEL__" ] || [ -z "$picked" ] && return

    : > "$WORK/applied.tsv"; : > "$WORK/risk.txt"
    local id idx std scoped choice
    while IFS= read -r label; do
        id="${label#\#}"; id="${id%% *}"
        idx=-1; for ((i = 0; i < n; i++)); do [ "${R_ID[$i]}" = "$id" ] && idx=$i; done
        [ "$idx" -ge 0 ] || continue
        std="$(cat "$WORK/baseline/rec_${id}_std.txt")"
        if [ -n "${R_CKIND[$idx]}" ]; then
            scoped="$(cat "$WORK/baseline/rec_${id}_scoped.txt")"
            choice=$(ui buttons "$T - Executive Risk ($((idx + 1)) of $n)" "${R_WHY[$idx]}

OPTION 1 - STANDARD:
$std

OPTION 2 - SCOPED (LOWER RISK, RECOMMENDED):
$scoped" "Scoped (lower risk)" "caution" "Skip" "Standard" "Scoped (lower risk)")
            case "$choice" in
                "Scoped (lower risk)") approve "$idx" scoped ;;
                "Standard")            approve "$idx" standard ;;
            esac
        else
            choice=$(ui buttons "$T - Executive Risk ($((idx + 1)) of $n)" "${R_WHY[$idx]}

$std" "Skip" "caution" "Skip" "Apply")
            [ "$choice" = "Apply" ] && approve "$idx" standard
        fi
    done <<< "$picked"

    [ -s "$WORK/applied.tsv" ] || { ui alert "$T" "No exclusions were selected. Nothing was applied." >/dev/null; return; }

    ans=$(ui buttons "$T - Executive Risk Acceptance" "You are about to add these antivirus exclusions:

$(applied_list)

By continuing you confirm you understand the business risks shown for each one and approve adding them." \
        "Cancel" "stop" "Cancel" "I Accept the Risk")
    [ "$ans" = "I Accept the Risk" ] || { ui alert "$T" "Risk not accepted. No exclusions were applied." >/dev/null; return; }

    local crit; crit=$(critical_count)
    if [ "$crit" -gt 0 ]; then
        ans=$(ui ask "$T - CRITICAL Risk" "$crit of these exclusion(s) are rated CRITICAL and create a major blind spot:

$(awk -F'\t' '$6 == 1 { printf "  [%s] %s: %s\n", $1, $2, $3 }' "$WORK/applied.tsv")

Type ACCEPT to approve them too. Anything else drops the CRITICAL items and continues with the rest.")
        if [ "$ans" != "ACCEPT" ]; then
            drop_critical
            [ -s "$WORK/applied.tsv" ] || { ui alert "$T" "CRITICAL items dropped. Nothing left to apply." >/dev/null; return; }
        fi
    fi

    local errs miss msg
    errs="$(apply_exclusions)"
    { cat "$WORK/risk.txt"; printf '\nApplied values:\n'; applied_values_text; [ -n "$errs" ] && printf '\nFailures:\n%s\n' "$errs"; } \
        | audit_log "EXCLUSIONS APPLIED (RISK ACCEPTED)"
    miss="$(verify_exclusions)"
    msg="Exclusions submitted."
    [ -n "$errs" ] && msg="$msg

Some failed to apply:
$errs"
    [ -n "$miss" ] && msg="$msg

Could not be confirmed in 'mdatp exclusion list' (managed policy may not allow local exclusions):
$miss"

    ans=$(ui buttons "$T - Is Performance Better?" "$msg

Measure whether performance is better now? Click Measure Now, then immediately repeat the exact same slow workload for ${WINDOW_SECONDS} seconds." \
        "Measure Now" "note" "Skip" "Measure Now")
    [ "$ans" = "Measure Now" ] || return

    ui notify "$T" "Verification recording for ${WINDOW_SECONDS} seconds - repeat the same workload now." >/dev/null
    run_assessment after
    run_compare
    audit_log "BEFORE VS AFTER VERIFICATION" < "$WORK/compare_report.txt"

    local report_file="$LOG_DIR/BeforeAfter_$(date +%Y%m%d_%H%M%S).txt"
    cp "$WORK/compare_report.txt" "$report_file" 2>/dev/null && chmod 644 "$report_file"
    ans=$(ui buttons "$T - Is Performance Better? $COMPARE_ANSWER" "$(head -3 "$WORK/compare_report.txt")

$(grep -E '^(Context|Evidence):' "$WORK/compare_report.txt")" "OK" \
        "$([ "$COMPARE_ANSWER" = YES ] && echo note || echo caution)" "Open Full Report" "OK")
    [ "$ans" = "Open Full Report" ] && as_console_user open -e "$report_file"

    if [ "$COMPARE_ANSWER" != "YES" ]; then
        ans=$(ui buttons "$T - Rollback Recommended" "Performance did not measurably improve. Roll back (remove) the exclusions you just added?

$(applied_list)" "Roll Back" "caution" "Keep Them" "Roll Back")
        if [ "$ans" = "Roll Back" ]; then
            rollback_exclusions
            applied_values_text | audit_log "EXCLUSIONS ROLLED BACK"
            ui alert "$T" "Exclusions rolled back via mdatp exclusion ... remove." >/dev/null
        fi
    fi
}

ui_main() {
    local choice
    while true; do
        choice=$(ui choose "$T" "Defender ${MDATP_VERSION:-unknown} | Tamper Protection: ${TAMPER_MODE:-unknown}

What would you like to do?" "Run Assessment" 0 "Run Assessment" "View Audit Logs" "Open Log Folder" "Quit")
        case "$choice" in
            "Run Assessment")  ui_run_assessment ;;
            "View Audit Logs") ui_view_logs ;;
            "Open Log Folder") as_console_user open "$LOG_DIR" ;;
            *) break ;;
        esac
    done
}

# ==============================================================================
# Main
# ==============================================================================
if [ -z "$MODE" ]; then
    if [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then
        a=$(ui buttons "$T" "Would you like to walk through the Defender AV assessment using the Guided UI?

Choose Guided UI, or Console to continue in Terminal." "Guided UI" "note" "Console" "Guided UI")
        if [ "$a" = "Guided UI" ]; then MODE="ui"; else MODE="console"; fi
    else
        MODE="console"
    fi
fi

if [ "$MODE" = "ui" ]; then ui_main; else console_main; fi
