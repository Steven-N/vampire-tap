# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Finds what a session must have asked for before an answer can be read. For dict.sh, which makes
# names.tsv of it: kind, source file, number or name.
#
#   giop   operations of CORBA modules, each with "@" and its interface
#   ceph   types of messages
#   json   members of 3GPP's JSON
#   path   paths of 3GPP's services
#   ain    numbers of its operations
#   mbim   services of mobile broadband modems, 16 bytes
#   ncp    functions of NetWare: function, subfunction, whether it has one (2: with a length)

function out(kind, v) { if (!((kind f v) in had)) { had[kind f v] = 1; print kind "\t" f "\t" v } }
FNR == 1 { f = FILENAME; sub(/^.*\//, "", f); table = 0 }
/strcmp\(operation, "/ { split($0, w, "\""); op = w[2] }
/strcmp\(idlname, "/ { split($0, w, "\""); out("giop", op "@" w[2]) }
f == "packet-ceph.c" && /V\(C_[A-Z_]*MSG[A-Z0-9_]*,[ \t]*0x/ { split($0, w, /0x|, *"/); out("ceph", tolower(w[2])) }
f == "packet-json_3gpp.c" && /\{"[A-Za-z0-9]+", "json\.3gpp\./ { split($0, w, "\""); out("json", w[2]) }
f == "packet-json_3gpp.c" && /^#define N[A-Z_]+[ \t]+"\// { split($0, w, "\""); out("path", w[2]) }
f == "packet-ain.c" && /^    case [0-9]+:/ { k = $2; sub(/:.*/, "", k); if (!ain[k]++) out("ain", k) }
f == "packet-mbim.c" && /\{ *UUID_[A-Z_]+, *\{0x/ && !/UUID_CONTEXT/ {
  s = $0; sub(/^[^,]*,/, "", s); n = split(s, w, ","); v = ""
  for (i = 1; i <= n; i++) { gsub(/[^0-9a-fx]/, "", w[i]); sub(/^0x/, "", w[i]); v = v w[i] }
  if (length(v) == 32) out("mbim", v)
}
/^static const ncp_record ncp_packets\[\]/ { table = 1 }
table && /^    \{ 0x/ { split($0, w, /[{, ]+/); out("ncp", substr(w[2], 3) " " substr(w[3], 3) " " (w[4] ~ /NO_SUBFUNC/ ? 0 : w[4] ~ /WITH_LENGTH/ ? 2 : 1)) }
