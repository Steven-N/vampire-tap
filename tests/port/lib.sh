# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What the scripts of tests/port share. Read with ". lib.sh"; it is not a program.
#
# The corpus is $VT_REF/corpus. All programs run inside it with relative paths, because tshark prints
# the paths it was given.
#
#   cap/SET/NAME               a capture
#   ref/SET/NAME/runs.tsv      one line for each run of tshark: mode, status, records, seconds, processor
#                              seconds, flags, arguments
#   ref/SET/NAME/MODE.gz       what it printed; MODE.err has its messages, if there were any
#   ref/SET/NAME/info.tsv      packets, bytes, protocols
#   ref/SET/NAME/fields.gz     how many packets have each field
#   captures.tsv, runs.tsv     all of these in one file each

VT_REF=${VT_REF:-$HOME/Library/Caches/vampire-tap}
CORPUS=${CORPUS:-$VT_REF/corpus}
# Seconds of processor time that a run may take.
LIMIT=${LIMIT:-60}
TZ=UTC
LC_ALL=en_US.UTF-8
export TZ LC_ALL VT_REF CORPUS LIMIT

# A mode is a way to run tshark. mode_args MODE prints its arguments; the capture comes in place of {}.
# list    the packet list              V      all details
# list2   the same in two passes       V2     the same in two passes
# json    -T json                      Vx     details and bytes
# pdml    -T pdml
MODES="list V json list2 V2 Vx pdml"
mode_args() {
  case $1 in
    list) echo "-n -r {}" ;;
    V) echo "-n -r {} -V" ;;
    json) echo "-n -r {} -T json" ;;
    list2) echo "-n -2 -r {}" ;;
    V2) echo "-n -2 -r {} -V" ;;
    Vx) echo "-n -r {} -V -x" ;;
    pdml) echo "-n -r {} -T pdml" ;;
    *) echo "There is no mode $1. Modes: $MODES" >&2; return 1 ;;
  esac
}

# The settings directory must be empty, or the settings of this machine's user change the output.
fresh_config() {
  WIRESHARK_CONFIG_DIR=$1/config
  export WIRESHARK_CONFIG_DIR
  mkdir -p "$WIRESHARK_CONFIG_DIR"
}

# Takes out what changes from run to run: the date and the place of the program in PDML's first lines,
# process numbers and times in messages of the libraries.
steady_pdml='1,5{
/^<!-- You can find pdml2html/d
s/ time="[^"]*"//
s/ creator="[^"]*"//
}'
steady() {
  case $1 in
    pdml) LC_ALL=C sed "$steady_pdml" ;;
    sorted) LC_ALL=C sort ;;
    *) cat ;;
  esac
}
steady_messages() {
  LC_ALL=C sed -e '/^ \*\* (/d' -e '/^$/d'
}

# parallel JOBS EACH FILE COMMAND [ARGUMENT...]: runs COMMAND with EACH lines of FILE as further
# arguments, JOBS at a time, until all lines are used. The order is that of the file.
parallel() {
  p_jobs=$1 p_each=$2 p_file=$3
  shift 3
  p_dir=$(mktemp -d) || return 1
  LC_ALL=C awk -v n="$p_each" -v d="$p_dir" '(NR - 1) % n == 0 { if (f) close(f); f = sprintf("%s/%07d", d, NR) } { print > f }' "$p_file"
  p_pids= p_k=0
  while [ $p_k -lt "$p_jobs" ]; do
    (
      for p_g in "$p_dir"/???????; do
        # Whoever makes the directory does the group.
        mkdir "$p_g.taken" 2> /dev/null || continue
        ( while IFS= read -r p_line; do set -- "$@" "$p_line"; done < "$p_g"; exec "$@" < /dev/null )
      done
    ) &
    p_pids="$p_pids $!"
    p_k=$((p_k + 1))
  done
  # shellcheck disable=SC2086
  wait $p_pids
  rm -rf "$p_dir"
}
