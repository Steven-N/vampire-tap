# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Reads the sources of the dissectors and prints the protocols that no statement there uses to show
# anything: they are registered only to give a table, a setting or a heuristic a name. A protocol that is
# not in this list and that no packet reaches can be shown, but needs a packet that nobody has made yet.
# coverage.sh -n prints the reasons.
#
#   protocol TAB reason

function finish(   i) {
  for (i = 1; i <= n; i++) if (id[i] != "" && !(var[i] in used))
    print id[i] "\tonly a name: nothing in " file " adds a line for it" (kind[i] ? " (registered in name only)" : "")
  n = 0; text = ""; split("", used)
}

function statement(s,   v, q, m) {
  if (s ~ /proto_register_protocol(_in_name_only)?[ \t]*\(/ && match(s, /[A-Za-z0-9_]+[ \t]*=[ \t]*proto_register_protocol/)) {
    v = substr(s, RSTART, RLENGTH); sub(/[ \t]*=.*/, "", v)
    n++; var[n] = v; kind[n] = s ~ /protocol_in_name_only/; id[n] = ""
    # The third text; if one of them is not written out here, the protocol is left out.
    s = substr(s, RSTART + RLENGTH); m = 0
    while (match(s, /"([^"\\]|\\.)*"/)) { q = substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH); if (++m == 3) id[n] = q }
    return
  }
  # What only tells the rest of the program about the protocol, or keeps notes of a packet under its number
  if (s ~ /^[ \t]*(static|extern)?[ \t]*int[ \t]+proto_/) return
  if (s ~ /(register_dissector|create_dissector_handle|dissector_add|dissector_handle_with|expert_register|prefs_register|add_dependency|register_field_array|register_[a-z_]*table|register_[a-z_]*tap|_proto_data|proto_is_protocol_enabled|proto_set_|register_decode_as|dcerpc_init_uuid|rpc_init_prog|proto_disable|register_giop|reassembly_table_register)[a-z_]*[ \t]*\(/) return
  while (match(s, /proto_[A-Za-z0-9_]+/)) { used[substr(s, RSTART, RLENGTH)] = 1; s = substr(s, RSTART + RLENGTH) }
}

FNR == 1 { finish(); file = FILENAME; sub(/.*\//, "", file) }
/^[ \t]*(\/\*|\*|\/\/|#)/ && text == "" { next }
{
  if (text == "" && $0 !~ /proto_|^[ \t]*[a-z_0-9]+[ \t]*\(|dissector|register/) next
  text = text " " $0
  if ($0 !~ /[;{}]/) next
  if (text ~ /proto_/) statement(text)
  text = ""
}
END { finish() }
