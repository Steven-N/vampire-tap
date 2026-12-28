# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Writes a C program of random calculations that prints what it gets: awk -v seed=7 -f random.awk
#
# It holds only what gives the same on 32 and 64 bits: no `long`, no pointers as numbers. Shifts stay
# below the width, divisors are never 0 or -1, and floating numbers become integers only when they are
# small. Signed overflow wraps (-fwrapv).

function pick(n) { return int(rand() * n) }
function chance(p) { return rand() < p }

# the variables of a type: parameters and locals of the function, globals, fields, elements
function lvalue(t, d,    r) {
	r = pick(10)
	if (r < 4) return "l_" name[t] pick(2)
	if (r < 6) return "g_" name[t]
	if (r < 7) return "p->" name[t]
	if (r < 8) return "s." name[t]
	if (d > 0) return "a_" name[t] "[(" expr(pick(8), d - 1) ") & 3]"
	return "a_" name[t] "[" pick(4) "]"
}
function field(    r) { r = pick(8); return (chance(0.5) ? "p->" : "s.") "b" r }

function number(t,    v, r) {
	if (t == 8) return pick(2) ? "true" : "false"

	r = pick(6)
	if (r < 3) return pick(12) ""
	if (r == 3) return "(" pick(400) - 200 ")"
	if (t < 4) return pick(65536) ""
	if (t == 4) return "(" (pick(2) ? "-" : "") pick(2147483647) ")"
	if (t == 5) return pick(2147483647) "u"
	return "0x" sprintf("%x%07x", pick(268435456), pick(268435456)) (t == 6 ? "ll" : "ull")
}
# floating literals need a point
function real(t,    v) {
	v = (t == 9 ? (pick(2000) - 1000) / 8 : (pick(200000) - 100000) / 16) ""
	if (v !~ /\./) v = v ".0"
	if (t == 9) v = v "f"
	return v ~ /^-/ ? "(" v ")" : v
}

# an expression of any type, near to type t
function expr(t, d,    r, u) {
	if (t == 9 || t == 10) return freal(t, d)
	if (d <= 0) {
		r = pick(8)
		if (r < 2) return number(t)
		if (r == 2) return field()
		return lvalue(chance(0.7) ? t : pick(9), 0)
	}
	r = pick(26); u = chance(0.6) ? t : pick(9)
	if (r < 6) return "(" expr(u, d - 1) " " substr("+-*&|^", r + 1, 1) " " expr(pick(9), d - 1) ")"
	if (r == 6) return "(" expr(u, d - 1) " / ((" expr(pick(8), d - 1) " & 15) + 1))"
	if (r == 7) return "(" expr(u, d - 1) " % ((" expr(pick(8), d - 1) " & 63) + 2))"
	if (r == 8) return "((" type[u] ")" expr(u, d - 1) " << (" expr(pick(8), d - 1) " & " (size[u] == 8 ? 63 : 31) "))"
	if (r == 9) return "((" type[u] ")" expr(u, d - 1) " >> (" expr(pick(8), d - 1) " & " (size[u] == 8 ? 63 : 31) "))"
	if (r == 10) return "(" type[u] ")" "(" expr(pick(9), d - 1) ")"
	if (r == 11) return "(-" expr(u, d - 1) ")"
	if (r == 12) return "(~" expr(u, d - 1) ")"
	if (r == 13) return "(!" expr(u, d - 1) ")"
	if (r < 17) return "(" expr(u, d - 1) " " substr("< > <=>===!=", pick(6) * 2 + 1, 2) " " expr(pick(9), d - 1) ")"
	if (r == 17) return "(" expr(pick(9), d - 1) " && " expr(pick(9), d - 1) ")"
	if (r == 18) return "(" expr(pick(9), d - 1) " || " expr(pick(9), d - 1) ")"
	if (r == 19) return "(" expr(pick(9), d - 1) " ? " expr(u, d - 1) " : " expr(pick(9), d - 1) ")"
	if (r == 20) return "(" freal(9 + pick(2), d - 1) " " substr("< > <=>===!=", pick(6) * 2 + 1, 2) " " freal(9 + pick(2), d - 1) ")"
	if (r == 21) return "(int)small(" freal(10, d - 1) ")"
	if (r == 22 && made > 0) return call(d - 1)
	if (r == 23) return "(" expr(u, d - 1) ", " expr(t, d - 1) ")"
	return lvalue(chance(0.7) ? t : pick(9), d - 1)
}
function freal(t, d,    r) {
	if (d <= 0) return chance(0.3) ? real(t) : lvalue(chance(0.7) ? t : 9 + pick(2), 0)
	r = pick(9)
	if (r < 4) return "(" freal(t, d - 1) " " substr("+-*/", r + 1, 1) " " freal(9 + pick(2), d - 1) ")"
	if (r == 4) return "(" type[t] ")" expr(pick(9), d - 1)
	if (r == 5) return "(" expr(pick(9), d - 1) " ? " freal(t, d - 1) " : " freal(t, d - 1) ")"
	if (r == 6) return "(-" freal(t, d - 1) ")"
	if (r == 7) return "(" freal(t, d - 1) " + " expr(pick(9), d - 1) ")"
	return "(" type[t] ")" freal(9 + pick(2), d - 1)
}
function call(d,    k) { k = pick(made); return "f" k "(" expr(4, d) ", " expr(kind[k], d) ", p)" }

function tabs(n,    s) { while (n-- > 0) s = s "\t"; return s }
# an assignment that does not depend on the order in which C leaves its parts open
function assign(d,    t, r, v) {
	t = pick(11); r = pick(12); v = "l_" name[t] pick(2)
	if (chance(0.4)) v = "g_" name[t]; else if (chance(0.3)) v = "a_" name[t] "[" (chance(0.5) ? pick(4) : "k++ & 3") "]"
	if (t < 9 && chance(0.2)) { v = field(); t = 4 }
	if (r == 0 && t != 8) return v (pick(2) ? "++" : "--")
	if (r < 5 || t == 8) return v " = " expr(t, d)
	if (t > 8) return v " " substr("+-*", pick(3) + 1, 1) "= " freal(t, d)
	if (r == 5) return v " /= (" expr(pick(8), d) " & 7) + 1"
	if (r == 6) return v " %= (" expr(pick(8), d) " & 7) + 2"
	if (r == 7) return v " " (pick(2) ? "<<" : ">>") "= " expr(pick(8), d) " & 7"
	return v " " substr("+-*&|^", pick(6) + 1, 1) "= " expr(pick(9), d)
}
function stmt(n, d, loop,    r, i, m) {
	r = pick(14)
	if (d <= 0 || r < 7) { print tabs(n) assign(2) ";"; return }
	if (r < 10) {
		print tabs(n) "if (" expr(pick(9), 2) ") {"; stmt(n + 1, d - 1, loop)
		if (pick(2)) { print tabs(n) "} else {"; stmt(n + 1, d - 1, loop); stmt(n + 1, d - 1, loop) }
		print tabs(n) "}"; return
	}
	if (r < 12) {
		loops++; i = "i" loops
		print tabs(n) "for (int " i " = 0; " i " < " 2 + pick(5) "; " i "++) {"
		stmt(n + 1, d - 1, 1); if (pick(2)) print tabs(n + 1) "if (" expr(pick(9), 1) ") " (pick(2) ? "continue" : "break") ";"
		stmt(n + 1, d - 1, 1); print tabs(n) "}"; return
	}
	print tabs(n) "switch (" expr(pick(8), 1) " & 7) {"
	m = 2 + pick(4)
	for (i = 0; i < m; i++) {
		print tabs(n) "case " i * 2 (pick(3) ? "" : " ... " i * 2 + 1) ":"; stmt(n + 1, d - 1, loop)
		if (pick(4)) print tabs(n + 1) (loop && !pick(4) ? "continue;" : "break;")
	}
	if (pick(2)) { print tabs(n) "default:"; stmt(n + 1, d - 1, loop) }
	print tabs(n) "}"
}

BEGIN {
	srand(seed)
	split("int8_t uint8_t int16_t uint16_t int32_t uint32_t int64_t uint64_t bool float double", ty, " ")
	split("i8 u8 i16 u16 i32 u32 i64 u64 b f d", nm, " ")
	split("1 1 2 2 4 4 8 8 1 4 8", sz, " ")
	for (i = 0; i < 11; i++) { type[i] = ty[i + 1]; name[i] = nm[i + 1]; size[i] = sz[i + 1] }
	print "// Written by tests/port/random.awk with seed " seed "."
	print "#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <string.h>\n"
	print "struct all {"
	for (i = 10; i >= 0; i--) print "\t" type[i] " " name[i] ";"
	split("uint8_t:3 uint8_t:7 uint16_t:9 uint32_t:17 int32_t:11 int32_t:26 uint64_t:37 int64_t:45", bf, " ")
	for (i = 0; i < 8; i++) { split(bf[i + 1], q, ":"); print "\t" q[1] " b" i " : " q[2] ";" }
	print "};\nstatic struct all s, other;\nstatic unsigned k;"
	for (i = 0; i < 11; i++) print "static " type[i] " g_" name[i] " = " (i > 8 ? real(i) : number(i)) ", a_" name[i] "[4] = { " (i > 8 ? real(i) ", " real(i) : number(i) ", " number(i)) " };"
	print "\nstatic int calls;"
	print "static double small(double v) { return v > -1e6 && v < 1e6 ? v : 1.5; }"
	print "static uint64_t bits(double v) { uint64_t u; if (v != v) return 1; memcpy(&u, &v, 8); return u; }"
	print "static uint64_t sum;\nstatic void mix(uint64_t v) { sum = (sum ^ v) * 0x100000001b3ull; sum ^= sum >> 29; }"
	print "static void state(void)\n{"
	for (i = 0; i < 11; i++) {
		w = i > 8 ? "bits(%s)" : "(uint64_t)%s"
		for (j = 0; j < 4; j++) printf "\tmix(" w ");\n", "a_" name[i] "[" j "]"
		printf "\tmix(" w "); mix(" w "); mix(" w ");\n", "g_" name[i], "s." name[i], "other." name[i]
	}
	for (i = 0; i < 8; i++) print "\tmix((uint64_t)s.b" i "); mix((uint64_t)other.b" i ");"
	print "\tmix(k);\n}\n"
	n = 14
	for (f = 0; f < n; f++) {
		kind[f] = pick(11); ret = pick(9)
		print "static " type[ret] " f" f "(int32_t x, " type[kind[f]] " y, struct all *p)\n{"
		for (i = 0; i < 11; i++) print "\t" type[i] " l_" name[i] "0 = " (pick(2) ? "x" : i < 9 && kind[f] > 8 ? "(int)y" : "y") ", l_" name[i] "1 = " (i > 8 ? real(i) : number(i)) ";"
		# a float that is too large for an integer has no value in C
		if (kind[f] > 8) print "\ty = small(y);"
		print "\tif (calls++ > 3000) return x;"
		m = 5 + pick(6)
		for (i = 0; i < m; i++) stmt(1, 2, 0)
		print "\treturn " expr(ret, 3) ";\n}\n"
		made++
	}
	print "int main(void)\n{\n\tfor (int i = 0; i < 6; i++) {"
	for (f = 0; f < n; f++) print "\t\tcalls = 0; mix((uint64_t)f" f "(i * " pick(100000) " - 7, i - " pick(5) ", i & 1 ? &s : &other)); state();\n\t\tprintf(\"" f " %d %016llx\\n\", i, (unsigned long long)sum);"
	print "\t}\n\treturn 0;\n}"
}
