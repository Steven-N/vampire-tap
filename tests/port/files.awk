# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Finds which C file registers a protocol, a dissector or a heuristic dissector. For dict.sh. The calls
# often go over several lines.

FNR == 1 { call = ""; f = FILENAME; sub(/^.*\//, "", f) }
call != "" { call = call " " $0 }
call == "" && $0 !~ /register_dissector_(table|preference)/ &&
  match($0, /(proto_register_protocol[a-z_]*|register_dissector[a-z_]*|create_dissector_handle_with_name[a-z_]*|heur_dissector_add)[ \t]*\(/) {
  call = substr($0, RSTART)
}
call != "" && (call ~ /;/ || length(call) > 600) {
  kind = call
  sub(/[ \t]*\(.*/, "", kind)
  n = split(call, w, "\"")
  if (kind == "register_dissector" || kind == "register_dissector_with_description") name = w[2]
  else if (kind == "heur_dissector_add") name = w[6]
  else name = w[n - 1]
  if (n > 2 && name ~ /^[A-Za-z0-9_.\/-]+$/) print name "\t" f
  call = ""
}
