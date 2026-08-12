#!/usr/bin/env bash
# Fall back to the manifest beside this script rather than a fixed
# /hive/miners/custom/<name> path: mmpOS installs elsewhere, and the absolute
# form breaks silently whenever CUSTOM_NAME moves -- as it just did.
# BASH_SOURCE, not $0 -- the agent sources this file. HIVE_MANIFEST stays as the
# override hook test-h-stats.sh uses.
. "${HIVE_MANIFEST:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/h-manifest.conf}"

# zig-miner has no HTTP stats API; it prints a live status line to the log via
# newline records (or carriage-return updates on an interactive terminal):
#   [DIRTYBIRD] <X.XX> KH/s (<Y.YY> KH/s avg) | Height:<n> |
#   Miniblocks:<accepted> | Blocks:<n> | REJ:<rejected> | Diff:<n> | HH:MM:SS
# We scrape the freshest canonical record for the HiveOS dashboard.

LOG="${CUSTOM_LOG_BASENAME}.log"

khs=0
uptime=0
acc=0
rej=0

if [[ -f $LOG ]]; then
    # `|| true`: the log can exist with no status line yet (startup, or a
    # reconnect), which makes grep exit 1 and would abort the whole hook if the
    # agent ever sources it under `set -e`.
    line=$(tail -c 8192 "$LOG" 2>/dev/null | tr '\r' '\n' | grep -F '[DIRTYBIRD]' | tail -n1 | sed $'s/\x1b\\[[0-9;]*[mK]//g' || true)
    if [[ -n $line ]]; then
        khs=$(echo "$line" | grep -oE '[0-9]+(\.[0-9]+)? KH/s' | head -n1 | grep -oE '^[0-9]+(\.[0-9]+)?' || true)
        acc=$(echo "$line" | grep -oE 'Miniblocks:[0-9]+' | head -n1 | grep -oE '[0-9]+' || true)
        rej=$(echo "$line" | grep -oE 'REJ:[0-9]+' | head -n1 | grep -oE '[0-9]+' || true)
        hms=$(echo "$line" | grep -oE '[0-9]+:[0-9]{2}:[0-9]{2}' | tail -n1 || true)
        if [[ -n $hms ]]; then
            h=${hms%%:*}; rest=${hms#*:}; m=${rest%%:*}; s=${rest#*:}
            uptime=$(( 10#$h * 3600 + 10#$m * 60 + 10#$s ))
        fi
    fi
fi

[[ -z $khs ]] && khs=0
[[ -z $acc ]] && acc=0
[[ -z $rej ]] && rej=0
[[ -z $uptime ]] && uptime=0

stats=$(cat <<-END
{
    "hs": [$khs],
    "hs_units": "khs",
    "uptime": $uptime,
    "ar": [$acc, $rej],
    "algo": "ASTROBWT",
    "ver": "${CUSTOM_VERSION:-dev}"
}
END
)
