#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# needed.sh: deterministically computes the reachable subset of third-party
# library units (units.lib) from units.lib.all via BFS closure over external
# symbol references.
#
# Supports four input sources:
#   --parts DIR   Translated port .link files (exact, including static relocs)
#   --raw DIR     AST scan records in inventory/raw format (F/V/E/f/v)
#   --ws DIR      Checked-in src/ws/*.blood call graph (+ g.blood / f.blood)
#   --scan        Scan C ASTs directly via ast.sh (clang -ast-dump=json)
set -eu

C=$(cd "$(dirname "$0")/.." && pwd)
MODE=""
SOURCE_DIR=""
UNITS_OWN=""
UNITS_LIB_ALL=""
OUT_FILE=""
INV_DIR=""
VERIFY_FILE=""
STRICT=0
JOBS=${JOBS:-8}
SCAN_ONE=""

usage() {
  cat <<'EOF'
Usage: sh port/cenv/tools/needed.sh [options]

Computes the reachable subset of third-party library units (units.lib) from
units.lib.all via deterministic BFS closure over external symbol references.

Source modes (auto-detects inventory/raw if omitted):
  --parts <DIR>          Read translated port .link files in DIR
  --raw <DIR>            Read AST scan files (F/V/E/f/v) in DIR
  --ws <DIR>             Read checked-in src/ws/*.blood (+ g.blood, f.blood)
  --scan                 Scan C ASTs via ast.sh into a staging directory

Input lists:
  --units-own <FILE>     Wireshark own units TSV (default: <cenv>/units.txt)
  --units-lib-all <FILE> Candidate library units TSV (default: <cenv>/units.lib.all)

Output & verification:
  --out <FILE>           Write computed units.lib to FILE (default: <cenv>/units.lib)
  --inventory <DIR>      Also write needed.txt and not-needed-units.txt to DIR
  --verify <FILE>        Compare output against reference units.lib; exit 1 on diff
  --diff <FILE>          Show unified diff against reference units.lib (exit 0 unless --strict)
  --strict               Exit non-zero when --diff finds differences
  --jobs <N>             Parallel clang workers for --scan (default: $JOBS or 8)
  --help, -h             Show this help and exit
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --parts) MODE=parts; SOURCE_DIR=${2:?missing argument for --parts}; shift 2 ;;
    --raw) MODE=raw; SOURCE_DIR=${2:?missing argument for --raw}; shift 2 ;;
    --ws) MODE=ws; SOURCE_DIR=${2:?missing argument for --ws}; shift 2 ;;
    --scan) MODE=scan; shift ;;
    --units-own) UNITS_OWN=${2:?missing argument for --units-own}; shift 2 ;;
    --units-lib-all) UNITS_LIB_ALL=${2:?missing argument for --units-lib-all}; shift 2 ;;
    --out) OUT_FILE=${2:?missing argument for --out}; shift 2 ;;
    --inventory) INV_DIR=${2:?missing argument for --inventory}; shift 2 ;;
    --verify) VERIFY_FILE=${2:?missing argument for --verify}; STRICT=1; shift 2 ;;
    --diff) VERIFY_FILE=${2:?missing argument for --diff}; shift 2 ;;
    --strict) STRICT=1; shift ;;
    --jobs) JOBS=${2:?missing argument for --jobs}; shift 2 ;;
    --_scan-one) SCAN_ONE=${2:?}; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "needed.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Internal helper invoked by xargs in --scan mode.
if [ -n "$SCAN_ONE" ]; then
  u=$SCAN_ONE
  key=$(printf '%s' "$u" | tr '/' '%')
  out_raw="$NEEDED_SCAN_RAW/$key"
  tmp_ast=$(mktemp "$NEEDED_SCAN_TMP/ast.XXXXXX")
  rc=0
  sh "$C/ast.sh" "$u" > "$tmp_ast" 2>/dev/null || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -f "$tmp_ast"
    echo "needed.sh: ast.sh failed for $u (exit $rc)" >&2
    exit 1
  fi
  "$NEEDED_SCAN_BIN" < "$tmp_ast" > "$out_raw.new$$" || rc=$?
  rm -f "$tmp_ast"
  if [ "$rc" -ne 0 ]; then
    rm -f "$out_raw.new$$"
    echo "needed.sh: scanner failed for $u (exit $rc)" >&2
    exit 1
  fi
  mv "$out_raw.new$$" "$out_raw"
  printf '%s\n' "$u"
  exit 0
fi

UNITS_OWN=${UNITS_OWN:-$C/units.txt}
UNITS_LIB_ALL=${UNITS_LIB_ALL:-$C/units.lib.all}

[ -f "$UNITS_LIB_ALL" ] || { echo "needed.sh: missing units.lib.all: $UNITS_LIB_ALL" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vt-needed.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

if [ ! -f "$UNITS_OWN" ]; then
  if [ -x "$C/tools/mkunits.sh" ] || [ -f "$C/tools/mkunits.sh" ]; then
    sh "$C/tools/mkunits.sh" --own > "$WORK/own.txt"
    UNITS_OWN="$WORK/own.txt"
  else
    echo "needed.sh: missing units list: $UNITS_OWN" >&2
    exit 1
  fi
fi

# Auto-detect source mode when omitted.
if [ -z "$MODE" ]; then
  if [ -d "$C/inventory/raw" ] && [ -n "$(find "$C/inventory/raw" -maxdepth 1 -type f 2>/dev/null | head -n 1)" ]; then
    MODE=raw
    SOURCE_DIR="$C/inventory/raw"
  elif [ -n "${PARTS:-}" ] && [ -d "$PARTS" ]; then
    MODE=parts
    SOURCE_DIR="$PARTS"
  elif [ -d "$(dirname "$C")/parts" ] && [ -n "$(find "$(dirname "$C")/parts" -maxdepth 1 -name '*.link' 2>/dev/null | head -n 1)" ]; then
    MODE=parts
    SOURCE_DIR="$(dirname "$C")/parts"
  else
    echo "needed.sh: no symbol source found; pass --parts DIR, --raw DIR, --ws DIR, or --scan" >&2
    exit 2
  fi
fi

# Optional --scan mode: compile a tiny portable C99 clang-AST symbol extractor and scan all units.
if [ "$MODE" = scan ]; then
  [ -f "$C/ast.sh" ] || { echo "needed.sh: --scan requires $C/ast.sh" >&2; exit 1; }
  mkdir -p "$WORK/raw" "$WORK/tmp"
  cat > "$WORK/scan.c" <<'CEOF'
/* Minimal C99 clang -ast-dump=json symbol extractor (F/V/E/f/v) for needed.sh --scan. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char **k; int *v; int n, cap; } Map;
static uint32_t hs(const char *s) {
  uint32_t h = 2166136261u;
  while (*s) h = (h ^ (unsigned char)*s++) * 16777619u;
  return h;
}
static int *slot(Map *m, const char *s, int add) {
  if (m->n * 2 >= m->cap) {
    Map o = *m;
    m->cap = o.cap ? o.cap * 2 : 1024;
    m->k = calloc((size_t)m->cap, sizeof *m->k);
    m->v = calloc((size_t)m->cap, sizeof *m->v);
    m->n = 0;
    for (int i = 0; i < o.cap; i++) {
      if (o.k[i]) {
        uint32_t h = hs(o.k[i]) & (uint32_t)(m->cap - 1);
        while (m->k[h]) h = (h + 1u) & (uint32_t)(m->cap - 1);
        m->k[h] = o.k[i];
        m->v[h] = o.v[i];
        m->n++;
      }
    }
    free(o.k);
    free(o.v);
  }
  uint32_t h = hs(s) & (uint32_t)(m->cap - 1);
  while (m->k[h]) {
    if (!strcmp(m->k[h], s)) return &m->v[h];
    h = (h + 1u) & (uint32_t)(m->cap - 1);
  }
  if (!add) return NULL;
  m->k[h] = strdup(s);
  m->v[h] = -1;
  m->n++;
  return &m->v[h];
}

typedef struct { char *name; int fn, def, ext, live, *ref, nref, cref; } Sym;
static Sym *sy;
static int nsy, csy;
static Map names, ids;

static int sym(const char *name, int fn) {
  int *p = slot(&names, name, 1);
  if (*p < 0) {
    if (nsy == csy) sy = realloc(sy, (size_t)(csy = csy ? csy * 2 : 4096) * sizeof *sy);
    memset(&sy[nsy], 0, sizeof *sy);
    sy[nsy].name = strdup(name);
    sy[nsy].fn = fn;
    *p = nsy++;
  }
  return *p;
}
static void addref(int a, int b) {
  Sym *s = &sy[a];
  for (int i = s->nref - 1; i >= 0 && i > s->nref - 64; i--)
    if (s->ref[i] == b) return;
  if (s->nref == s->cref) s->ref = realloc(s->ref, (size_t)(s->cref = s->cref ? s->cref * 2 : 8) * sizeof(int));
  s->ref[s->nref++] = b;
}

typedef struct {
  int ind, isext, isstatic, isinline, hasinit, owner, state;
  char id[32], name[256], kindn[48];
} Node;
static Node st[4096];
static int sp;
static char rid[32], rkind[32], rname[512];

static void cpy(char *d, size_t n, const char *s, const char *e) {
  size_t l = (size_t)(e - s);
  if (l >= n) l = n - 1;
  memcpy(d, s, l);
  d[l] = 0;
}
static void val(char *d, size_t n, const char *s, const char *e) {
  if (e > s && e[-1] == ',') e--;
  if (e > s && *s == '"') { s++; if (e > s) e--; }
  cpy(d, n, s, e);
}
static int is_pfx(const char *s, const char *e, const char *lit) {
  size_t n = strlen(lit);
  return (size_t)(e - s) >= n && !memcmp(s, lit, n);
}
static int owner(void) { return sp ? st[sp - 1].owner : -1; }

static void settle(Node *n) {
  if (n->state & 256) return;
  n->state |= 256;
  if (!strcmp(n->kindn, "VarDecl")) {
    int file = sp >= 2 && !strcmp(st[sp - 2].kindn, "TranslationUnitDecl");
    if (file || n->isext) {
      int s = sym(n->name, 0);
      int *p = slot(&ids, n->id, 1);
      *p = s;
      sy[s].ext = n->isstatic ? 0 : 1;
      if (file && (!n->isext || n->hasinit)) sy[s].def = 1;
      if (file) n->owner = s;
    }
  } else if (!strcmp(n->kindn, "FunctionDecl")) {
    int *p = slot(&names, n->name, 0);
    int s = p ? *p : sym(n->name, 1);
    sy[s].live |= n->isstatic ? 2 : (n->isinline && !n->isext ? 4 : 8);
    n->owner = s;
  }
}

static void handle_line(char *s, char *e) {
  char *b = s;
  while (s < e && *s == ' ') s++;
  int ind = (int)(s - b);
  if (s == e) return;
  if (*s == '{') {
    if (e - s > 1 && s[1] == '}') return;
    if (sp) settle(&st[sp - 1]);
    if (sp >= 4095) { fprintf(stderr, "needed-scan: nesting too deep\n"); exit(1); }
    Node *n = &st[sp];
    int o = owner();
    memset(n, 0, sizeof *n);
    n->ind = ind;
    n->owner = o;
    sp++;
    return;
  }
  if (!sp) return;
  Node *n = &st[sp - 1];
  if (*s == '}') {
    if (ind == n->ind) { settle(n); sp--; return; }
    if (ind == n->ind + 2) {
      if ((n->state & 255) == 3) {
        int o = n->owner;
        if (!strcmp(rkind, "FunctionDecl")) {
          int t = sym(rname, 1);
          if (o >= 0) addref(o, t);
        } else if (!strcmp(rkind, "VarDecl")) {
          int *p = slot(&ids, rid, 0);
          if (p && *p >= 0 && o >= 0) addref(o, *p);
        }
      }
      n->state &= ~255;
    } else if (ind == n->ind + 4 && (n->state & 255) == 4) {
      n->state = (n->state & ~255) | 3;
    }
    return;
  }
  if (*s != '"') return;
  if (ind == n->ind + 2) {
    s++;
    if (is_pfx(s, e, "kind\": ")) {
      val(n->kindn, sizeof n->kindn, s + 7, e);
      if (sp >= 2 && !strcmp(n->kindn, "CompoundStmt") && !strcmp(st[sp - 2].kindn, "FunctionDecl"))
        sy[st[sp - 2].owner].def = 1;
    } else if (is_pfx(s, e, "id\": ")) {
      val(n->id, sizeof n->id, s + 5, e);
    } else if (is_pfx(s, e, "name\": ")) {
      val(n->name, sizeof n->name, s + 7, e);
    } else if (is_pfx(s, e, "storageClass\": \"extern\"")) {
      n->isext = 1;
    } else if (is_pfx(s, e, "storageClass\": \"static\"")) {
      n->isstatic = 1;
    } else if (is_pfx(s, e, "inline\": true")) {
      n->isinline = 1;
    } else if (is_pfx(s, e, "init\": ")) {
      n->hasinit = 1;
    } else if (is_pfx(s, e, "referencedDecl\": {")) {
      rid[0] = rkind[0] = rname[0] = 0;
      n->state = (n->state & ~255) | 3;
    } else if (is_pfx(s, e, "inner\": [")) {
      settle(n);
    }
  } else if (ind == n->ind + 4 && (n->state & 255) == 3) {
    s++;
    if (is_pfx(s, e, "id\": ")) val(rid, sizeof rid, s + 5, e);
    else if (is_pfx(s, e, "kind\": ")) val(rkind, sizeof rkind, s + 7, e);
    else if (is_pfx(s, e, "name\": ")) val(rname, sizeof rname, s + 7, e);
    else if (is_pfx(s, e, "type\": {")) n->state = (n->state & ~255) | 4;
  }
}

int main(void) {
  size_t cap = 1 << 16;
  char *buf = malloc(cap);
  size_t nread = 0, used = 0;
  for (;;) {
    nread = fread(buf + used, 1, cap - used, stdin);
    used += nread;
    char *p = buf, *end = buf + used;
    for (;;) {
      char *nl = memchr(p, '\n', (size_t)(end - p));
      if (!nl) break;
      handle_line(p, nl);
      p = nl + 1;
    }
    used = (size_t)(end - p);
    if (used == cap) { cap *= 2; buf = realloc(buf, cap); }
    else if (used && p != buf) memmove(buf, p, used);
    if (!nread) { if (used) handle_line(buf, buf + used); break; }
  }
  int *q = malloc((size_t)(nsy + 1) * sizeof(int));
  unsigned char *vis = calloc((size_t)(nsy + 1), 1);
  unsigned char *live = calloc((size_t)(nsy + 1), 1);
  for (int i = 0; i < nsy; i++) {
    if (sy[i].def && (sy[i].fn ? (!(sy[i].live & 2) && (sy[i].live & 8)) : sy[i].ext)) {
      sy[i].ext = 1;
      printf("%c\t%s\n", sy[i].fn ? 'F' : 'V', sy[i].name);
      int qh = 0, qt = 0;
      memset(vis, 0, (size_t)nsy);
      q[qt++] = i;
      vis[i] = 1;
      while (qh < qt) {
        int u = q[qh++];
        live[u] = 1;
        for (int j = 0; j < sy[u].nref; j++) {
          int v = sy[u].ref[j];
          if (!vis[v]) {
            vis[v] = 1;
            if (!sy[v].def) printf("E\t%s\t%s\n", sy[i].name, sy[v].name);
            else q[qt++] = v;
          }
        }
      }
    }
  }
  for (int i = 0; i < nsy; i++) {
    if (!sy[i].def && sy[i].name[0]) {
      for (int k = 0; k < nsy; k++) {
        if (!live[k]) continue;
        for (int j = 0; j < sy[k].nref; j++) {
          if (sy[k].ref[j] == i) {
            printf("%c\t%s\n", sy[i].fn ? 'f' : 'v', sy[i].name);
            k = nsy;
            break;
          }
        }
      }
    }
  }
  free(q); free(vis); free(live); free(buf);
  return 0;
}
CEOF
  cc -O2 -w -o "$WORK/needed-scan" "$WORK/scan.c"
  {
    awk -F'\t' '$2 ~ /^(wireshark|wiretap|wsutil|ui|plugin|tool:.*)$/ { print $1 }' "$UNITS_OWN"
    cut -f1 "$UNITS_LIB_ALL"
  } | LC_ALL=C sort -u > "$WORK/scan.list"
  NEEDED_SCAN_RAW="$WORK/raw" NEEDED_SCAN_TMP="$WORK/tmp" NEEDED_SCAN_BIN="$WORK/needed-scan" \
    export NEEDED_SCAN_RAW NEEDED_SCAN_TMP NEEDED_SCAN_BIN
  xargs -P "$JOBS" -n 1 sh "$0" --_scan-one < "$WORK/scan.list" | LC_ALL=C sort > "$WORK/scan.ok"
  LC_ALL=C comm -23 "$WORK/scan.list" "$WORK/scan.ok" > "$WORK/scan.fail"
  if [ -s "$WORK/scan.fail" ]; then
    echo "needed.sh: scan failed for $(wc -l < "$WORK/scan.fail" | tr -d ' ') unit(s):" >&2
    head -n 20 "$WORK/scan.fail" >&2
    exit 1
  fi
  MODE=raw
  SOURCE_DIR="$WORK/raw"
fi

[ -d "$SOURCE_DIR" ] || { echo "needed.sh: source directory does not exist: $SOURCE_DIR" >&2; exit 1; }

OUT_TMP="$WORK/units.lib"
NEEDED_TMP="$WORK/needed.txt"
NOT_NEEDED_TMP="$WORK/not-needed-units.txt"

python3 -I - "$MODE" "$SOURCE_DIR" "$UNITS_OWN" "$UNITS_LIB_ALL" "$OUT_TMP" "$NEEDED_TMP" "$NOT_NEEDED_TMP" <<'PYEOF'
import collections
import os
import re
import sys

mode, src_dir, own_path, lib_all_path, out_path, needed_path, not_needed_path = sys.argv[1:8]

OWN_RE = re.compile(r"^(wireshark|wiretap|wsutil|ui|plugin|tool:.*)$")


def unit_to_blood_name(u: str) -> str:
    s = re.sub(r"^epan/dissectors/", "", u)
    s = re.sub(r"\.[a-z]*$", "", s)
    return re.sub(r"[^A-Za-z0-9]", "_", s)


# Load candidate library units preserving exact order and full TSV lines.
lib_rows = []
lib_map = {}
with open(lib_all_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        raw = line.rstrip("\n")
        if not raw.strip():
            continue
        parts = raw.split("\t")
        u = parts[0]
        lib = parts[1] if len(parts) > 1 else ""
        lib_rows.append((u, lib, raw))
        lib_map[u] = lib

# Load Wireshark own units.
own_units = []
own_seen = set()
with open(own_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        raw = line.rstrip("\n")
        if not raw.strip():
            continue
        parts = raw.split("\t")
        u = parts[0]
        if len(parts) >= 2:
            if not OWN_RE.match(parts[1]):
                continue
        elif u in lib_map:
            continue
        if u not in own_seen:
            own_seen.add(u)
            own_units.append(u)

mine = set()         # external symbols defined by Wireshark's own units
def_lib = {}         # (lib, sym) -> unit
any_lib = {}         # sym -> lib
root_refs = set()    # external symbols referenced by Wireshark's own units
unit_refs = {}       # lib_unit -> set(sym)
sym_edges = {}       # (lib, sym) -> set(sym) (populated in raw mode)
forced_units = set() # relocation-referenced library units (ws mode)
missing_files = []


def add_lib_def(lib: str, u: str, sym: str) -> None:
    def_lib[(lib, sym)] = u
    any_lib[sym] = lib


if mode == "raw":
    # Match exact deterministic raw-file processing order (`inventory/raw/*`).
    needed_units = sorted(own_seen | set(lib_map.keys()), key=lambda u: u.replace("/", "%"))
    for u in needed_units:
        p = os.path.join(src_dir, u.replace("/", "%"))
        if not os.path.isfile(p):
            missing_files.append(u)
            continue
        is_own = u in own_seen
        lib = lib_map.get(u, "")
        refs = set()
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 2:
                    continue
                tag, name = parts[0], parts[1]
                if tag in ("F", "V"):
                    if is_own:
                        mine.add(name)
                    else:
                        add_lib_def(lib, u, name)
                elif tag == "E" and not is_own and len(parts) >= 3:
                    sym_edges.setdefault((lib, name), set()).add(parts[2])
                elif tag in ("f", "v"):
                    if is_own:
                        root_refs.add(name)
                    else:
                        refs.add(name)
        if not is_own:
            unit_refs[u] = refs
    if missing_files:
        sys.stderr.write(
            f"needed.sh: {len(missing_files)} unit(s) missing in {src_dir} (first: {missing_files[0]})\n"
        )
        sys.exit(1)

elif mode == "parts":
    def parse_link(path: str):
        defs, refs = set(), set()
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                w = line.rstrip("\n").split(" ")
                if not w or not w[0]:
                    continue
                k = w[0]
                if k in ("fn", "var") and len(w) >= 2:
                    defs.add(w[1])
                elif k == "want" and len(w) >= 3:
                    refs.add(w[2])
                elif k == "take" and len(w) >= 3:
                    refs.add(w[2])
                elif k == "reloc" and len(w) >= 6 and w[3] in ("3", "4"):
                    refs.add(w[5])
        return defs, refs

    for u in sorted(own_units):
        p = os.path.join(src_dir, unit_to_blood_name(u) + ".link")
        if not os.path.isfile(p):
            missing_files.append(u)
            continue
        defs, refs = parse_link(p)
        mine |= defs
        root_refs |= refs

    for u, lib, _ in sorted(lib_rows, key=lambda r: r[0]):
        p = os.path.join(src_dir, unit_to_blood_name(u) + ".link")
        if not os.path.isfile(p):
            missing_files.append(u)
            continue
        defs, refs = parse_link(p)
        for d in sorted(defs):
            add_lib_def(lib, u, d)
        unit_refs[u] = refs

    if missing_files:
        sys.stderr.write(
            f"needed.sh: warning: {len(missing_files)} .link file(s) not present in {src_dir} (first: {missing_files[0]})\n"
        )

elif mode == "ws":
    re_fn_def = re.compile(r"^(?:@overflow\(wrap\)\s+)?pub fn rt\.Cx\.([A-Za-z_][A-Za-z0-9_]*)\(")
    re_var_def = re.compile(r"^pub const ([A-Za-z_][A-Za-z0-9_]*): u32 = [SD] \+")
    re_call = re.compile(r"\bc\.([A-Za-z_][A-Za-z0-9_]*)\(")
    re_wsfg = re.compile(r"\bws\.[fg]\.([A-Za-z_][A-Za-z0-9_]*)")
    re_g_at = re.compile(r"^pub const [A-Za-z0-9_]+: u32 = ws\.at\.([A-Za-z0-9_]+)_(ro|rw) \+")
    re_f_const = re.compile(r"^pub const ([A-Za-z_][A-Za-z0-9_]*): u32 = ")

    name_to_lib_unit = {unit_to_blood_name(u): u for u, _, _ in lib_rows}

    def scan_blood(path: str):
        defs, refs = set(), set()
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re_fn_def.match(line)
                if m:
                    defs.add(m.group(1))
                    continue
                m = re_var_def.match(line)
                if m:
                    n = m.group(1)
                    defs.add(n)
                    if n.endswith("_data"):
                        defs.add(n[:-5])
                    continue
                for x in re_call.findall(line):
                    refs.add(x)
                for x in re_wsfg.findall(line):
                    refs.add(x)
        return defs, refs

    for u in sorted(own_units):
        p = os.path.join(src_dir, unit_to_blood_name(u) + ".blood")
        if os.path.isfile(p):
            defs, refs = scan_blood(p)
            mine |= defs
            root_refs |= refs

    for u, lib, _ in sorted(lib_rows, key=lambda r: r[0]):
        p = os.path.join(src_dir, unit_to_blood_name(u) + ".blood")
        if os.path.isfile(p):
            defs, refs = scan_blood(p)
            for d in sorted(defs):
                add_lib_def(lib, u, d)
            unit_refs[u] = refs

    f_blood = os.path.join(src_dir, "f.blood")
    if os.path.isfile(f_blood):
        with open(f_blood, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re_f_const.match(line)
                if m:
                    root_refs.add(m.group(1))

    g_blood = os.path.join(src_dir, "g.blood")
    if os.path.isfile(g_blood):
        with open(g_blood, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re_g_at.match(line)
                if m and m.group(1) in name_to_lib_unit:
                    forced_units.add(name_to_lib_unit[m.group(1)])
else:
    sys.stderr.write(f"needed.sh: unsupported mode: {mode}\n")
    sys.exit(2)


def find_sym(cur_lib: str, x: str):
    if (cur_lib, x) in def_lib:
        return (cur_lib, x)
    if x in any_lib and x not in mine:
        return (any_lib[x], x)
    return None


kept_units = set()
reached_syms = set()
file_q = collections.deque()

if sym_edges:
    # Fine-grained symbol BFS (records exact symbol-level inventory/needed.txt),
    # followed by whole-file closure so no kept file has unresolved intra-library deps.
    sym_q = collections.deque()
    for x in sorted(root_refs):
        w = find_sym("", x)
        if w is not None and w not in reached_syms:
            reached_syms.add(w)
            sym_q.append(w)
    while sym_q:
        k = sym_q.popleft()
        u = def_lib[k]
        if u not in kept_units:
            kept_units.add(u)
            file_q.append(u)
        for nxt in sorted(sym_edges.get(k, ())):
            w = find_sym(k[0], nxt)
            if w is not None and w not in reached_syms:
                reached_syms.add(w)
                sym_q.append(w)
else:
    for x in sorted(root_refs):
        w = find_sym("", x)
        if w is not None:
            reached_syms.add(w)
            u = def_lib[w]
            if u not in kept_units:
                kept_units.add(u)
                file_q.append(u)
    for u in sorted(forced_units):
        if u not in kept_units:
            kept_units.add(u)
            file_q.append(u)

# Whole-file transitive closure over every symbol referenced by any kept library unit.
while file_q:
    u = file_q.popleft()
    cur_lib = lib_map[u]
    for x in sorted(unit_refs.get(u, ())):
        w = find_sym(cur_lib, x)
        if w is not None:
            if not sym_edges:
                reached_syms.add(w)
            u2 = def_lib[w]
            if u2 not in kept_units:
                kept_units.add(u2)
                file_q.append(u2)

kept_lines = [raw for u, _, raw in lib_rows if u in kept_units]
dropped_lines = [raw for u, _, raw in lib_rows if u not in kept_units]

with open(out_path, "w", encoding="utf-8") as f:
    for raw in kept_lines:
        f.write(raw + "\n")

with open(needed_path, "w", encoding="utf-8") as f:
    for lib, sym in sorted(reached_syms, key=lambda kv: (kv[0], def_lib[kv], kv[1])):
        f.write(f"{lib}\t{def_lib[(lib, sym)]}\t{sym}\n")

with open(not_needed_path, "w", encoding="utf-8") as f:
    for raw in dropped_lines:
        f.write(raw + "\n")

sys.stderr.write(f"needed.sh ({mode}): {len(kept_lines)} of {len(lib_rows)} library units are kept ({len(dropped_lines)} pruned)\n")
PYEOF

if [ -n "$INV_DIR" ]; then
  mkdir -p "$INV_DIR"
  sh "$C/tools/put.sh" "$NEEDED_TMP" "$INV_DIR/needed.txt"
  sh "$C/tools/put.sh" "$NOT_NEEDED_TMP" "$INV_DIR/not-needed-units.txt"
elif [ -d "$C/inventory" ] && [ -z "$OUT_FILE" ]; then
  sh "$C/tools/put.sh" "$NEEDED_TMP" "$C/inventory/needed.txt"
  sh "$C/tools/put.sh" "$NOT_NEEDED_TMP" "$C/inventory/not-needed-units.txt"
fi

if [ -n "$OUT_FILE" ]; then
  sh "$C/tools/put.sh" "$OUT_TMP" "$OUT_FILE"
elif [ -z "$VERIFY_FILE" ]; then
  sh "$C/tools/put.sh" "$OUT_TMP" "$C/units.lib"
fi

if [ -n "$VERIFY_FILE" ]; then
  [ -f "$VERIFY_FILE" ] || { echo "needed.sh: reference file not found: $VERIFY_FILE" >&2; exit 1; }
  if diff -u "$VERIFY_FILE" "$OUT_TMP"; then
    echo "needed.sh: exact match with $VERIFY_FILE ($(wc -l < "$OUT_TMP" | tr -d ' ') library units)"
  else
    echo "needed.sh: computed units.lib differs from $VERIFY_FILE" >&2
    [ "$STRICT" -eq 0 ] || exit 1
  fi
fi
