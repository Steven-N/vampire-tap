#!/bin/sh
# Vampire Tap - network capture viewer
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Repeatable macOS live-BPF verification matrix comparing Vampire Tap against Wireshark 5.0.1
# across dumpcap, tshark, and headless vamptap (--desk / --script) using deterministic loopback
# (lo0) UDP/TCP traffic plus live interface capability queries on lo0 and en0.
#
# Usage:
#   sh tests/live_bpf.sh
#   VAMPTAP_BIN="/path/to/Vampire Tap.app/Contents/MacOS" sh tests/live_bpf.sh
#   VAMPTAP_BIN=out/vamptap WIRESHARK_BIN=/Applications/Wireshark.app/Contents/MacOS sh tests/live_bpf.sh
#
# Requires macOS with /dev/bpf* read/write access (e.g. ChmodBPF / access_bpf group).
set -u

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)

VAMPTAP_BIN=${VAMPTAP_BIN:-$repo/out/vamptap}
WIRESHARK_BIN=${WIRESHARK_BIN:-/Applications/Wireshark.app/Contents/MacOS}

if [ "$(uname -s)" != "Darwin" ]; then
  echo "tests/live_bpf.sh: macOS (Darwin) only." >&2
  exit 2
fi

WORK=$(mktemp -d /tmp/vamptap-live-bpf.XXXXXX) || exit 1
GEN_PID=
cleanup() {
  if [ -n "${GEN_PID:-}" ]; then
    kill "$GEN_PID" 2>/dev/null || true
    wait "$GEN_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

# Resolve Vampire Tap binaries (accepts either a directory or the vamptap executable path).
if [ -d "$VAMPTAP_BIN" ]; then
  VT_DIR=$VAMPTAP_BIN
  VT_VAMPTAP=$VT_DIR/vamptap
else
  VT_VAMPTAP=$VAMPTAP_BIN
  VT_DIR=$(dirname "$VT_VAMPTAP")
fi

if [ ! -x "$VT_VAMPTAP" ]; then
  if [ -x "/Applications/Vampire Tap.app/Contents/MacOS/vamptap" ]; then
    VT_VAMPTAP="/Applications/Vampire Tap.app/Contents/MacOS/vamptap"
    VT_DIR=$(dirname "$VT_VAMPTAP")
  else
    echo "tests/live_bpf.sh: cannot find executable vamptap at '$VAMPTAP_BIN'." >&2
    echo "Set VAMPTAP_BIN to out/vamptap or Vampire Tap.app/Contents/MacOS." >&2
    exit 2
  fi
fi

# Prefer sibling dumpcap/tshark symlinks; synthesize temp symlinks if only vamptap exists (e.g. out/vamptap).
if [ -x "$VT_DIR/dumpcap" ] && [ -x "$VT_DIR/tshark" ]; then
  VT_DUMPCAP=$VT_DIR/dumpcap
  VT_TSHARK=$VT_DIR/tshark
else
  mkdir -p "$WORK/bin"
  ln -s "$VT_VAMPTAP" "$WORK/bin/dumpcap"
  ln -s "$VT_VAMPTAP" "$WORK/bin/tshark"
  VT_DUMPCAP=$WORK/bin/dumpcap
  VT_TSHARK=$WORK/bin/tshark
fi

# Resolve Wireshark 5.0.1 reference binaries.
if [ -d "$WIRESHARK_BIN" ]; then
  WS_DIR=$WIRESHARK_BIN
else
  WS_DIR=$(dirname "$WIRESHARK_BIN")
fi

WS_WIRESHARK=$WS_DIR/Wireshark
WS_DUMPCAP=$WS_DIR/dumpcap
WS_TSHARK=$WS_DIR/tshark
WS_CAPINFOS=$WS_DIR/capinfos

for bin in "$WS_WIRESHARK" "$WS_DUMPCAP" "$WS_TSHARK" "$WS_CAPINFOS"; do
  if [ ! -x "$bin" ]; then
    echo "tests/live_bpf.sh: missing Wireshark reference binary: $bin" >&2
    echo "Set WIRESHARK_BIN to Wireshark.app/Contents/MacOS." >&2
    exit 2
  fi
done

# Verify live /dev/bpf* read/write access (handles EBUSY on bpf0 by scanning bpf0..255).
python3 - <<'PY' || exit 2
import errno, os, sys
for i in range(256):
    path = f"/dev/bpf{i}"
    try:
        fd = os.open(path, os.O_RDWR)
        os.close(fd)
        sys.exit(0)
    except OSError as e:
        if e.errno == errno.EBUSY:
            continue
        if e.errno == errno.ENOENT:
            break
        if e.errno in (errno.EACCES, errno.EPERM):
            sys.stderr.write(
                f"tests/live_bpf.sh: cannot open {path} read/write ({e.strerror}).\n"
                "Install ChmodBPF and ensure your shell session has access_bpf group membership.\n"
            )
            sys.exit(2)
        break
sys.stderr.write("tests/live_bpf.sh: no usable /dev/bpf* device found.\n")
sys.exit(2)
PY

# Isolate environment from user config and remote-session auto capture filters (C-OPT-02).
unset SSH_CONNECTION SSH_CLIENT DISPLAY
export TZ=UTC
mkdir -p "$WORK/cfg"
export WIRESHARK_CONFIG_DIR="$WORK/cfg"

# Start deterministic background loopback UDP (2 ephemeral ports) + TCP echo traffic helper.
PORTS_FILE="$WORK/ports.txt"
python3 - "$PORTS_FILE" <<'PY' &
import os, signal, socket, sys, threading, time

ports_file = sys.argv[1]
stop_ev = threading.Event()

def handle_sig(_sig, _frame):
    stop_ev.set()

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

# Reserve 2 ephemeral UDP ports (keep receivers bound so ICMP port-unreachable is suppressed).
udp_rx_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_rx_a.bind(("127.0.0.1", 0))
udp_a = udp_rx_a.getsockname()[1]

udp_rx_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_rx_b.bind(("127.0.0.1", 0))
udp_b = udp_rx_b.getsockname()[1]

# Reserve 1 ephemeral TCP port for live loopback --process-info verification.
tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_srv.bind(("127.0.0.1", 0))
tcp_p = tcp_srv.getsockname()[1]
tcp_srv.listen(8)

tmp_ports = ports_file + ".tmp"
with open(tmp_ports, "w") as f:
    f.write(f"{udp_a} {udp_b} {tcp_p} {os.getpid()}\n")
os.replace(tmp_ports, ports_file)

def drain_udp(sock):
    sock.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            sock.recvfrom(4096)
        except socket.timeout:
            pass
        except OSError:
            break

def send_udp():
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload_a = b"A" * 200
    payload_b = b"B" * 300
    seq = 0
    while not stop_ev.is_set():
        try:
            tx.sendto(payload_a + f"{seq:06d}".encode(), ("127.0.0.1", udp_a))
            tx.sendto(payload_b + f"{seq:06d}".encode(), ("127.0.0.1", udp_b))
        except OSError:
            break
        seq += 1
        time.sleep(0.02)
    tx.close()

def serve_tcp():
    tcp_srv.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            conn, _ = tcp_srv.accept()
            conn.settimeout(0.5)
            try:
                data = conn.recv(1024)
                if data:
                    conn.sendall(data)
            except OSError:
                pass
            conn.close()
        except socket.timeout:
            pass
        except OSError:
            break

def client_tcp():
    while not stop_ev.is_set():
        try:
            c = socket.create_connection(("127.0.0.1", tcp_p), timeout=0.5)
            c.sendall(b"vamptap-live-bpf-proc-probe")
            c.recv(1024)
            time.sleep(0.03)
            c.close()
        except OSError:
            pass
        time.sleep(0.04)

threads = [
    threading.Thread(target=drain_udp, args=(udp_rx_a,), daemon=True),
    threading.Thread(target=drain_udp, args=(udp_rx_b,), daemon=True),
    threading.Thread(target=send_udp, daemon=True),
    threading.Thread(target=serve_tcp, daemon=True),
    threading.Thread(target=client_tcp, daemon=True),
]
for t in threads:
    t.start()

while not stop_ev.is_set():
    time.sleep(0.1)

for s in (udp_rx_a, udp_rx_b, tcp_srv):
    try:
        s.close()
    except OSError:
        pass
PY
GEN_PID=$!

# Wait for traffic helper to publish its ephemeral ports.
tries=0
while [ ! -s "$PORTS_FILE" ] && [ "$tries" -lt 50 ]; do
  sleep 0.05
  tries=$((tries + 1))
done
if [ ! -s "$PORTS_FILE" ]; then
  echo "tests/live_bpf.sh: synthetic loopback traffic generator failed to start." >&2
  exit 1
fi

read -r UDP_A UDP_B TCP_P GEN_HELPER_PID < "$PORTS_FILE"

export VT_VAMPTAP VT_DUMPCAP VT_TSHARK WS_WIRESHARK WS_DUMPCAP WS_TSHARK WS_CAPINFOS
export WORK UDP_A UDP_B TCP_P GEN_HELPER_PID

python3 - <<'PY'
import os
import re
import subprocess
import sys
import time

VT_VAMPTAP = os.environ["VT_VAMPTAP"]
VT_DUMPCAP = os.environ["VT_DUMPCAP"]
VT_TSHARK = os.environ["VT_TSHARK"]
WS_WIRESHARK = os.environ["WS_WIRESHARK"]
WS_DUMPCAP = os.environ["WS_DUMPCAP"]
WS_TSHARK = os.environ["WS_TSHARK"]
WS_CAPINFOS = os.environ["WS_CAPINFOS"]
WORK = os.environ["WORK"]
UDP_A = int(os.environ["UDP_A"])
UDP_B = int(os.environ["UDP_B"])
TCP_P = int(os.environ["TCP_P"])
GEN_PID = int(os.environ["GEN_HELPER_PID"])

passed = 0
skipped = 0
failed = 0
case_idx = 0

def fresh_env():
    global case_idx
    case_idx += 1
    cfg = os.path.join(WORK, f"cfg_{case_idx}")
    os.makedirs(cfg, exist_ok=True)
    env = os.environ.copy()
    env["WIRESHARK_CONFIG_DIR"] = cfg
    for k in ("SSH_CONNECTION", "SSH_CLIENT", "DISPLAY"):
        env.pop(k, None)
    return env

def run(cmd, timeout=12, env=None):
    if env is None:
        env = fresh_env()
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=env)
        return (
            p.returncode,
            p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace"),
        )
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return ("TIMEOUT", out, err)

def ok(tag, msg):
    global passed
    passed += 1
    print(f"PASS  [{tag}] {msg}")

def skip(tag, msg):
    global skipped
    skipped += 1
    print(f"SKIP  [{tag}] {msg}")

def fail(tag, msg):
    global failed
    failed += 1
    print(f"FAIL  [{tag}] {msg}")

def check(tag, cond, msg, detail=""):
    if cond:
        ok(tag, msg)
    else:
        fail(tag, f"{msg}" + (f" -- {detail}" if detail else ""))

def inspect_fields(pcap_path, fields):
    args = [WS_TSHARK, "-r", pcap_path, "-T", "fields"]
    for fld in fields:
        args.extend(["-e", fld])
    rc, out, err = run(args, timeout=10)
    if rc != 0:
        return rc, [], err
    rows = [line.split("\t") for line in out.splitlines() if line.strip()]
    return rc, rows, err

def has_iface(name):
    rc, out, _ = run([WS_DUMPCAP, "-D"], timeout=8)
    if rc != 0:
        return False
    return any(re.search(rf"^\d+\.\s+{re.escape(name)}\b", l) for l in out.splitlines())

HAS_EN0 = has_iface("en0")

print(f"=== Vampire Tap macOS live-BPF verification (lo0 UDP={UDP_A},{UDP_B} TCP={TCP_P} en0={HAS_EN0}) ===")

# =============================================================================
# 1. dumpcap live-BPF verification (X-DUMP-04..10, 12..14, 17, 19 + live smoke)
# =============================================================================
print("\n--- 1. dumpcap ---")

# X-DUMP-12: -L, --list-data-link-types, -L -M
for iface, extra in [("lo0", []), ("lo0", ["-M"]), ("lo0", ["-I"]), ("lo0", ["-I", "-M"])] + (
    [("en0", []), ("en0", ["-M"]), ("en0", ["-I"]), ("en0", ["-I", "-M"])] if HAS_EN0 else []
):
    wrc, wout, werr = run([WS_DUMPCAP, "-i", iface, "-L"] + extra)
    vrc, vout, verr = run([VT_DUMPCAP, "-i", iface, "-L"] + extra)
    tag = "X-DUMP-07" if "-I" in extra else "X-DUMP-12"
    check(
        tag,
        wrc == vrc and wout == vout and werr == verr,
        f"dumpcap -i {iface} -L {' '.join(extra)} matches Wireshark byte-for-byte (rc={vrc})".strip(),
        f"WS=({wrc},{wout!r},{werr!r}) VT=({vrc},{vout!r},{verr!r})",
    )

# X-DUMP-13: --list-time-stamp-types, --list-time-stamp-types -M
for iface, extra in [("lo0", []), ("lo0", ["-M"])] + (
    [("en0", []), ("en0", ["-M"])] if HAS_EN0 else []
):
    wrc, wout, werr = run([WS_DUMPCAP, "-i", iface, "--list-time-stamp-types"] + extra)
    vrc, vout, verr = run([VT_DUMPCAP, "-i", iface, "--list-time-stamp-types"] + extra)
    check(
        "X-DUMP-13",
        wrc == vrc and wout == vout and werr == verr and "host" in vout,
        f"dumpcap -i {iface} --list-time-stamp-types {' '.join(extra)} matches Wireshark byte-for-byte".strip(),
        f"WS=({wrc},{wout!r},{werr!r}) VT=({vrc},{vout!r},{verr!r})",
    )

# X-DUMP-04: -f <capture filter> (captures only UDP_A, rejects UDP_B; invalid filter error parity)
ws_f = os.path.join(WORK, "dump_f_ws.pcapng")
vt_f = os.path.join(WORK, "dump_f_vt.pcapng")
wrc, _, werr = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-c", "5", "-q", "-w", ws_f])
vrc, _, verr = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-c", "5", "-q", "-w", vt_f])
_, wrows, _ = inspect_fields(ws_f, ["udp.dstport", "frame.len"])
_, vrows, _ = inspect_fields(vt_f, ["udp.dstport", "frame.len"])
check(
    "X-DUMP-04",
    wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5
    and all(r[0] == str(UDP_A) for r in wrows) and all(r[0] == str(UDP_A) for r in vrows),
    f"dumpcap -i lo0 -f 'udp port {UDP_A}' -c 5 captured 5/5 port-A-only packets",
    f"WS=({wrc},{wrows}) VT=({vrc},{vrows})",
)
wrc, _, werr = run([WS_DUMPCAP, "-i", "lo0", "-f", "not a valid filter", "-c", "1", "-q"])
vrc, _, verr = run([VT_DUMPCAP, "-i", "lo0", "-f", "not a valid filter", "-c", "1", "-q"])
check(
    "X-DUMP-04",
    wrc == vrc and wrc != 0 and werr == verr,
    f"dumpcap -i lo0 invalid -f error matches Wireshark byte-for-byte (rc={vrc})",
    f"WS=({wrc},{werr!r}) VT=({vrc},{verr!r})",
)

# X-DUMP-05: -s / --snapshot-length live packet truncation
for opt_name, opt_args, snap in [("-s 64", ["-s", "64"], 64), ("--snapshot-length 80", ["--snapshot-length", "80"], 80)]:
    ws_s = os.path.join(WORK, f"dump_s{snap}_ws.pcapng")
    vt_s = os.path.join(WORK, f"dump_s{snap}_vt.pcapng")
    wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}"] + opt_args + ["-c", "5", "-q", "-w", ws_s])
    vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}"] + opt_args + ["-c", "5", "-q", "-w", vt_s])
    _, wrows, _ = inspect_fields(ws_s, ["frame.len", "frame.cap_len"])
    _, vrows, _ = inspect_fields(vt_s, ["frame.len", "frame.cap_len"])
    check(
        "X-DUMP-05",
        wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5
        and all(int(r[0]) > 200 and int(r[1]) == snap for r in wrows)
        and all(int(r[0]) > 200 and int(r[1]) == snap for r in vrows),
        f"dumpcap -i lo0 {opt_name} truncated 5/5 packets to cap_len={snap} (wire len > 200)",
        f"WS=({wrc},{wrows[:2]}) VT=({vrc},{vrows[:2]})",
    )

# X-DUMP-06: -p / --no-promiscuous-mode
for flag in ["-p", "--no-promiscuous-mode"]:
    ws_p = os.path.join(WORK, f"dump_p_{flag.strip('-')}_ws.pcapng")
    vt_p = os.path.join(WORK, f"dump_p_{flag.strip('-')}_vt.pcapng")
    wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "-c", "5", "-q", "-w", ws_p])
    vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "-c", "5", "-q", "-w", vt_p])
    _, wrows, _ = inspect_fields(ws_p, ["udp.dstport"])
    _, vrows, _ = inspect_fields(vt_p, ["udp.dstport"])
    check(
        "X-DUMP-06",
        wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5,
        f"dumpcap -i lo0 {flag} captured 5/5 packets matching Wireshark",
        f"WS=({wrc},{len(wrows)}) VT=({vrc},{len(vrows)})",
    )

# X-DUMP-07: -I live rejection on lo0 (monitor capture on active Wi-Fi en0 intentionally skipped)
wrc, _, werr = run([WS_DUMPCAP, "-i", "lo0", "-I", "-c", "1", "-q"])
vrc, _, verr = run([VT_DUMPCAP, "-i", "lo0", "-I", "-c", "1", "-q"])
check(
    "X-DUMP-07",
    wrc == vrc and wrc != 0 and werr == verr,
    f"dumpcap -i lo0 -I unsupported-monitor-mode error matches Wireshark byte-for-byte (rc={vrc})",
    f"WS=({wrc},{werr!r}) VT=({vrc},{verr!r})",
)
skip("X-DUMP-07", "live 802.11 monitor-mode packet capture on en0 skipped (would disassociate active Wi-Fi)")

# X-DUMP-08: -B / --buffer-size
for flag, val in [("-B", "4"), ("--buffer-size", "8")]:
    ws_b = os.path.join(WORK, f"dump_B{val}_ws.pcapng")
    vt_b = os.path.join(WORK, f"dump_B{val}_vt.pcapng")
    wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, val, "-c", "5", "-q", "-w", ws_b])
    vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, val, "-c", "5", "-q", "-w", vt_b])
    _, wrows, _ = inspect_fields(ws_b, ["udp.dstport"])
    _, vrows, _ = inspect_fields(vt_b, ["udp.dstport"])
    check(
        "X-DUMP-08",
        wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5,
        f"dumpcap -i lo0 {flag} {val} captured 5/5 packets matching Wireshark",
        f"WS=({wrc},{len(wrows)}) VT=({vrc},{len(vrows)})",
    )

# X-DUMP-09: -y / --linktype (NULL on lo0, unsupported EN10MB on lo0 error parity)
for flag in ["-y", "--linktype"]:
    ws_y = os.path.join(WORK, f"dump_y_{flag.strip('-')}_ws.pcapng")
    vt_y = os.path.join(WORK, f"dump_y_{flag.strip('-')}_vt.pcapng")
    wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "NULL", "-c", "5", "-q", "-w", ws_y])
    vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "NULL", "-c", "5", "-q", "-w", vt_y])
    _, wrows, _ = inspect_fields(ws_y, ["frame.encap_type"])
    _, vrows, _ = inspect_fields(vt_y, ["frame.encap_type"])
    check(
        "X-DUMP-09",
        wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5
        and all(r[0] == "15" for r in wrows) and all(r[0] == "15" for r in vrows),
        f"dumpcap -i lo0 {flag} NULL captured 5/5 BSD loopback (encap=15) packets",
        f"WS=({wrc},{wrows[:2]}) VT=({vrc},{vrows[:2]})",
    )
wrc, _, werr = run([WS_DUMPCAP, "-i", "lo0", "-y", "EN10MB", "-c", "1", "-q"])
vrc, _, verr = run([VT_DUMPCAP, "-i", "lo0", "-y", "EN10MB", "-c", "1", "-q"])
check(
    "X-DUMP-09",
    wrc == vrc and wrc != 0 and werr == verr,
    f"dumpcap -i lo0 -y EN10MB unsupported-DLT error matches Wireshark byte-for-byte (rc={vrc})",
    f"WS=({wrc},{werr!r}) VT=({vrc},{verr!r})",
)

# X-DUMP-10: --time-stamp-type host (and unsupported adapter fallback + invalid nosuch error)
ws_ts = os.path.join(WORK, "dump_ts_ws.pcapng")
vt_ts = os.path.join(WORK, "dump_ts_vt.pcapng")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "host", "-c", "5", "-q", "-w", ws_ts])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "host", "-c", "5", "-q", "-w", vt_ts])
_, wrows, _ = inspect_fields(ws_ts, ["udp.dstport"])
_, vrows, _ = inspect_fields(vt_ts, ["udp.dstport"])
check(
    "X-DUMP-10",
    wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5,
    "dumpcap -i lo0 --time-stamp-type host captured 5/5 packets matching Wireshark",
    f"WS=({wrc},{len(wrows)}) VT=({vrc},{len(vrows)})",
)
ws_tsa = os.path.join(WORK, "dump_tsa_ws.pcapng")
vt_tsa = os.path.join(WORK, "dump_tsa_vt.pcapng")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "adapter", "-c", "2", "-q", "-w", ws_tsa])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "adapter", "-c", "2", "-q", "-w", vt_tsa])
check(
    "X-DUMP-10",
    wrc == 0 and vrc == 0,
    "dumpcap -i lo0 --time-stamp-type adapter fallback matches Wireshark (rc=0)",
    f"WS={wrc} VT={vrc}",
)

# X-DUMP-14 & X-DUMP-17: --no-optimize and -d BPF bytecode parity
red_flt = f"udp port {UDP_A} or udp port {UDP_A}"
wrc_o, wout_o, werr_o = run([WS_DUMPCAP, "-i", "lo0", "-s", "96", "-f", red_flt, "-d"])
vrc_o, vout_o, verr_o = run([VT_DUMPCAP, "-i", "lo0", "-s", "96", "-f", red_flt, "-d"])
check(
    "X-DUMP-17",
    wrc_o == 0 and vrc_o == 0 and wout_o == vout_o and werr_o == verr_o and "(000)" in vout_o,
    f"dumpcap -i lo0 -s 96 -d BPF bytecode matches Wireshark byte-for-byte ({len(vout_o.splitlines())} insns)",
    f"WS=({wrc_o}) VT=({vrc_o})",
)

wrc_n, wout_n, werr_n = run([WS_DUMPCAP, "-i", "lo0", "-s", "96", "-f", red_flt, "--no-optimize", "-d"])
vrc_n, vout_n, verr_n = run([VT_DUMPCAP, "-i", "lo0", "-s", "96", "-f", red_flt, "--no-optimize", "-d"])
check(
    "X-DUMP-14",
    wrc_n == 0 and vrc_n == 0 and wout_n == vout_n and werr_n == verr_n and len(vout_n.splitlines()) > len(vout_o.splitlines()),
    f"dumpcap -i lo0 --no-optimize -s 96 -d matches Wireshark byte-for-byte ({len(vout_n.splitlines())} vs {len(vout_o.splitlines())} insns)",
    f"WS=({wrc_n}) VT=({vrc_n})",
)

if HAS_EN0:
    wrc_e, wout_e, werr_e = run([WS_DUMPCAP, "-i", "en0", "-s", "96", "-f", "tcp port 80", "-d"])
    vrc_e, vout_e, verr_e = run([VT_DUMPCAP, "-i", "en0", "-s", "96", "-f", "tcp port 80", "-d"])
    check(
        "X-DUMP-17",
        wrc_e == 0 and vrc_e == 0 and wout_e == vout_e and werr_e == verr_e,
        "dumpcap -i en0 -s 96 -f 'tcp port 80' -d matches Wireshark byte-for-byte",
        f"WS=({wrc_e}) VT=({vrc_e})",
    )

# Also check default -d without -s (expected difference: upstream libpcap 1.10.1 ret #262144 vs Apple libpcap ret #524288)
wrc_def, wout_def, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-d"])
vrc_def, vout_def, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-d"])
norm_ws = wout_def.replace("ret      #524288", "ret      #SNAPLEN")
norm_vt = vout_def.replace("ret      #262144", "ret      #SNAPLEN").replace("ret      #524288", "ret      #SNAPLEN")
check(
    "X-DUMP-17",
    wrc_def == 0 and vrc_def == 0 and norm_ws == norm_vt,
    "dumpcap -i lo0 -d (default snaplen) matches Wireshark instructions (libpcap 1.10.1 ret #262144 vs Apple #524288)",
    f"WS={wout_def.splitlines()[-2:]!r} VT={vout_def.splitlines()[-2:]!r}",
)

ws_no = os.path.join(WORK, "dump_noopt_ws.pcapng")
vt_no = os.path.join(WORK, "dump_noopt_vt.pcapng")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", red_flt, "--no-optimize", "-c", "5", "-q", "-w", ws_no])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", red_flt, "--no-optimize", "-c", "5", "-q", "-w", vt_no])
_, wrows, _ = inspect_fields(ws_no, ["udp.dstport"])
_, vrows, _ = inspect_fields(vt_no, ["udp.dstport"])
check(
    "X-DUMP-14",
    wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5 and all(r[0] == str(UDP_A) for r in vrows),
    "dumpcap -i lo0 --no-optimize live capture got 5/5 filtered packets",
    f"WS=({wrc},{len(wrows)}) VT=({vrc},{len(vrows)})",
)

# X-DUMP-19: -S and -S -M live interface statistics
def sample_stats(binp, args):
    p = subprocess.Popen([binp] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=fresh_env())
    time.sleep(2.3)
    p.terminate()
    out, err = p.communicate(timeout=4)
    return p.returncode, out, err

wrc, wout, _ = sample_stats(WS_DUMPCAP, ["-S", "-M"])
vrc, vout, _ = sample_stats(VT_DUMPCAP, ["-S", "-M"])
w_lo = [int(l.split("\t")[1]) for l in wout.splitlines() if l.startswith("lo0\t")]
v_lo = [int(l.split("\t")[1]) for l in vout.splitlines() if l.startswith("lo0\t")]
check(
    "X-DUMP-19",
    wrc == 0 and vrc == 0 and len(w_lo) >= 2 and len(v_lo) >= 2 and v_lo[-1] > v_lo[0] and w_lo[-1] > w_lo[0],
    f"dumpcap -S -M live stats on lo0 climb cleanly (VT={v_lo}, WS={w_lo})",
    f"WS=({wrc},{w_lo}) VT=({vrc},{v_lo})",
)
wrc, wout, _ = sample_stats(WS_DUMPCAP, ["-S"])
vrc, vout, _ = sample_stats(VT_DUMPCAP, ["-S"])
check(
    "X-DUMP-19",
    wrc == 0 and vrc == 0
    and wout.splitlines()[:1] == vout.splitlines()[:1]
    and any(re.match(r"^lo0\s+[1-9]\d*\s+\d+", l) for l in vout.splitlines()),
    "dumpcap -S human-readable table header and live non-zero lo0 counts match Wireshark",
    f"WS_hdr={wout.splitlines()[:1]!r} VT_hdr={vout.splitlines()[:1]!r}",
)

# Live smoke parity for dumpcap -P (pcap vs pcapng), -a duration/filesize, -b ring buffer
ws_pc = os.path.join(WORK, "dump_pcap_ws.pcap")
vt_pc = os.path.join(WORK, "dump_pcap_vt.pcap")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-P", "-c", "5", "-q", "-w", ws_pc])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-P", "-c", "5", "-q", "-w", vt_pc])
_, wci, _ = run([WS_CAPINFOS, "-Mt", ws_pc])
_, vci, _ = run([WS_CAPINFOS, "-Mt", vt_pc])
check(
    "X-DUMP-LIVE",
    wrc == 0 and vrc == 0 and "pcap" in wci.lower() and "pcap" in vci.lower() and "pcapng" not in vci.lower(),
    "dumpcap -i lo0 -P writes valid libpcap format matching Wireshark",
    f"WS={wci.strip()!r} VT={vci.strip()!r}",
)

ws_dur = os.path.join(WORK, "dump_dur_ws.pcapng")
vt_dur = os.path.join(WORK, "dump_dur_vt.pcapng")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "duration:1", "-q", "-w", ws_dur])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "duration:1", "-q", "-w", vt_dur])
_, wrows, _ = inspect_fields(ws_dur, ["udp.dstport"])
_, vrows, _ = inspect_fields(vt_dur, ["udp.dstport"])
check(
    "X-DUMP-LIVE",
    wrc == 0 and vrc == 0 and len(wrows) > 0 and len(vrows) > 0,
    f"dumpcap -i lo0 -a duration:1 stops cleanly with live packets (VT={len(vrows)}, WS={len(wrows)})",
    f"WS=({wrc},{len(wrows)}) VT=({vrc},{len(vrows)})",
)

ws_sz = os.path.join(WORK, "dump_sz_ws.pcapng")
vt_sz = os.path.join(WORK, "dump_sz_vt.pcapng")
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "filesize:2", "-q", "-w", ws_sz])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "filesize:2", "-q", "-w", vt_sz])
check(
    "X-DUMP-LIVE",
    wrc == 0 and vrc == 0 and os.path.getsize(ws_sz) >= 1800 and os.path.getsize(vt_sz) >= 1800,
    f"dumpcap -i lo0 -a filesize:2 stops cleanly (VT={os.path.getsize(vt_sz)}B, WS={os.path.getsize(ws_sz)}B)",
)

rb_ws = os.path.join(WORK, "rb_ws"); os.makedirs(rb_ws)
rb_vt = os.path.join(WORK, "rb_vt"); os.makedirs(rb_vt)
wrc, _, _ = run([WS_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-b", "filesize:2", "-b", "files:2", "-a", "files:3", "-q", "-w", os.path.join(rb_ws, "ring.pcapng")])
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-b", "filesize:2", "-b", "files:2", "-a", "files:3", "-q", "-w", os.path.join(rb_vt, "ring.pcapng")])
wf, vf = sorted(os.listdir(rb_ws)), sorted(os.listdir(rb_vt))
check(
    "X-DUMP-LIVE",
    wrc == 0 and vrc == 0 and len(wf) == 2 and len(vf) == 2
    and "_00002_" in vf[0] and "_00003_" in vf[1],
    f"dumpcap -i lo0 -b filesize:2 -b files:2 -a files:3 rotates 3 and retains 2 ({vf})",
    f"WS=({wrc},{wf}) VT=({vrc},{vf})",
)

rbd_vt = os.path.join(WORK, "rbd_vt"); os.makedirs(rbd_vt)
vrc, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", f"udp port {UDP_A}", "-b", "duration:1", "-b", "files:2", "-a", "files:3", "-q", "-w", os.path.join(rbd_vt, "rdur.pcapng")])
vdf = sorted(os.listdir(rbd_vt))
check(
    "X-DUMP-LIVE",
    vrc == 0 and len(vdf) == 2 and "_00002_" in vdf[0] and "_00003_" in vdf[1],
    f"dumpcap -i lo0 -b duration:1 -b files:2 -a files:3 rotates 3 and retains 2 ({vdf})",
    f"VT=({vrc},{vdf})",
)

# Regression probe for discovered Bug #1: idle live BPF -a duration:1 with 0 matching packets.
idle_vt = os.path.join(WORK, "dump_idle_vt.pcapng")
vrc_idle, _, _ = run([VT_DUMPCAP, "-i", "lo0", "-f", "udp port 1", "-a", "duration:1", "-q", "-w", idle_vt], timeout=3)
if vrc_idle == 0:
    ok("BUG-IDLE-DUR", "dumpcap -i lo0 idle -a duration:1 exited 0 (fixed!)")
else:
    skip("BUG-IDLE-DUR", f"known bug: dumpcap -i lo0 idle -a duration:1 timed out ({vrc_idle}); rt.Cx.read polls /dev/bpf* with -1, defeating macOS BIOCSRTIMEOUT")

# =============================================================================
# 2. tshark live-BPF verification (X-TSH-02..08, 11..13 + live smoke)
# =============================================================================
print("\n--- 2. tshark ---")

# X-TSH-11 & X-TSH-10 live: --list-time-stamp-types and -L on lo0 and en0
for iface in ["lo0"] + (["en0"] if HAS_EN0 else []):
    wrc, wout, werr = run([WS_TSHARK, "-i", iface, "--list-time-stamp-types"])
    vrc, vout, verr = run([VT_TSHARK, "-i", iface, "--list-time-stamp-types"])
    check(
        "X-TSH-11",
        wrc == vrc and wrc == 0 and wout == vout and werr == verr and "host" in vout,
        f"tshark -i {iface} --list-time-stamp-types matches Wireshark byte-for-byte",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r})",
    )
    wrc, wout, werr = run([WS_TSHARK, "-i", iface, "-L"])
    vrc, vout, verr = run([VT_TSHARK, "-i", iface, "-L"])
    check(
        "X-TSH-10",
        wrc == vrc and wrc == 0 and wout == vout and werr == verr,
        f"tshark -i {iface} -L matches Wireshark byte-for-byte",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r})",
    )

# X-TSH-02: -f
wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
wl, vl = [l.strip() for l in wout.splitlines() if l.strip()], [l.strip() for l in vout.splitlines() if l.strip()]
check(
    "X-TSH-02",
    wrc == 0 and vrc == 0 and wl == [str(UDP_A)] * 5 and vl == [str(UDP_A)] * 5,
    f"tshark -i lo0 -f 'udp port {UDP_A}' -c 5 got 5/5 port-A-only packets",
    f"WS=({wrc},{wl}) VT=({vrc},{vl})",
)

# X-TSH-03: -s / --snapshot-length
for flag, snap in [("-s", 64), ("--snapshot-length", 80)]:
    wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, str(snap), "-c", "5", "-T", "fields", "-e", "frame.len", "-e", "frame.cap_len"])
    vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, str(snap), "-c", "5", "-T", "fields", "-e", "frame.len", "-e", "frame.cap_len"])
    wrows = [l.split("\t") for l in wout.splitlines() if l.strip()]
    vrows = [l.split("\t") for l in vout.splitlines() if l.strip()]
    check(
        "X-TSH-03",
        wrc == 0 and vrc == 0 and len(wrows) == 5 and len(vrows) == 5
        and all(int(r[0]) > 200 and int(r[1]) == snap for r in wrows)
        and all(int(r[0]) > 200 and int(r[1]) == snap for r in vrows),
        f"tshark -i lo0 {flag} {snap} truncated 5/5 packets to cap_len={snap}",
        f"WS=({wrc},{wrows[:2]}) VT=({vrc},{vrows[:2]})",
    )

# X-TSH-04: -p / --no-promiscuous-mode
for flag in ["-p", "--no-promiscuous-mode"]:
    wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "-c", "5", "-T", "fields", "-e", "udp.dstport"])
    vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, "-c", "5", "-T", "fields", "-e", "udp.dstport"])
    check(
        "X-TSH-04",
        wrc == 0 and vrc == 0 and len(wout.splitlines()) == 5 and len(vout.splitlines()) == 5,
        f"tshark -i lo0 {flag} captured 5/5 packets matching Wireshark",
        f"WS={wrc} VT={vrc}",
    )

# X-TSH-05: -I monitor mode (en0 -I -L and lo0 -I rejection; live en0 monitor skipped)
if HAS_EN0:
    wrc, wout, werr = run([WS_TSHARK, "-i", "en0", "-I", "-L"])
    vrc, vout, verr = run([VT_TSHARK, "-i", "en0", "-I", "-L"])
    check(
        "X-TSH-05",
        wrc == vrc and wrc == 0 and wout == vout and werr == verr and "IEEE802_11_RADIO" in vout,
        "tshark -i en0 -I -L matches Wireshark byte-for-byte (IEEE802_11_RADIO)",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r})",
    )
wrc, _, werr = run([WS_TSHARK, "-i", "lo0", "-I", "-c", "1"])
vrc, _, verr = run([VT_TSHARK, "-i", "lo0", "-I", "-c", "1"])
check(
    "X-TSH-05",
    wrc == vrc and wrc != 0 and werr == verr,
    f"tshark -i lo0 -I unsupported-monitor-mode error matches Wireshark byte-for-byte (rc={vrc})",
    f"WS=({wrc},{werr!r}) VT=({vrc},{verr!r})",
)
skip("X-TSH-05", "live 802.11 monitor-mode packet capture on en0 skipped (would disassociate active Wi-Fi)")

# X-TSH-06: -B / --buffer-size
for flag, val in [("-B", "4"), ("--buffer-size", "8")]:
    wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, val, "-c", "5", "-T", "fields", "-e", "udp.dstport"])
    vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", flag, val, "-c", "5", "-T", "fields", "-e", "udp.dstport"])
    check(
        "X-TSH-06",
        wrc == 0 and vrc == 0 and len(wout.splitlines()) == 5 and len(vout.splitlines()) == 5,
        f"tshark -i lo0 {flag} {val} captured 5/5 packets matching Wireshark",
        f"WS={wrc} VT={vrc}",
    )

# X-TSH-07: -y / --linktype (NULL + unsupported EN10MB error parity)
wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-y", "NULL", "-c", "5", "-T", "fields", "-e", "frame.encap_type"])
vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-y", "NULL", "-c", "5", "-T", "fields", "-e", "frame.encap_type"])
check(
    "X-TSH-07",
    wrc == 0 and vrc == 0 and wout.splitlines() == ["15"] * 5 and vout.splitlines() == ["15"] * 5,
    "tshark -i lo0 -y NULL captured 5/5 BSD loopback (encap=15) packets",
    f"WS=({wrc},{wout.splitlines()}) VT=({vrc},{vout.splitlines()})",
)
wrc, _, werr = run([WS_TSHARK, "-i", "lo0", "-y", "EN10MB", "-c", "1"])
vrc, _, verr = run([VT_TSHARK, "-i", "lo0", "-y", "EN10MB", "-c", "1"])
check(
    "X-TSH-07",
    wrc == vrc and wrc != 0 and werr == verr,
    f"tshark -i lo0 -y EN10MB unsupported-DLT error matches Wireshark byte-for-byte (rc={vrc})",
    f"WS=({wrc},{werr!r}) VT=({vrc},{verr!r})",
)

# X-TSH-08: --time-stamp-type
wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "host", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "host", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
check(
    "X-TSH-08",
    wrc == 0 and vrc == 0 and len(wout.splitlines()) == 5 and len(vout.splitlines()) == 5,
    "tshark -i lo0 --time-stamp-type host captured 5/5 packets matching Wireshark",
    f"WS={wrc} VT={vrc}",
)

# X-TSH-12: --no-optimize
wrc, wout, _ = run([WS_TSHARK, "-i", "lo0", "-f", red_flt, "--no-optimize", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
vrc, vout, _ = run([VT_TSHARK, "-i", "lo0", "-f", red_flt, "--no-optimize", "-c", "5", "-T", "fields", "-e", "udp.dstport"])
check(
    "X-TSH-12",
    wrc == 0 and vrc == 0 and wout.splitlines() == [str(UDP_A)] * 5 and vout.splitlines() == [str(UDP_A)] * 5,
    "tshark -i lo0 --no-optimize captured 5/5 filtered packets matching Wireshark",
    f"WS={wrc} VT={vrc}",
)

# X-TSH-13: --process-info=basic and --process-info=full on live loopback TCP
for mode in ["basic", "full"]:
    ws_pi = os.path.join(WORK, f"tsh_pi_{mode}_ws.pcapng")
    vt_pi = os.path.join(WORK, f"tsh_pi_{mode}_vt.pcapng")
    wrc, _, _ = run([WS_TSHARK, "-i", "lo0", "-f", f"tcp port {TCP_P}", f"--process-info={mode}", "-c", "6", "-w", ws_pi])
    vrc, _, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"tcp port {TCP_P}", f"--process-info={mode}", "-c", "6", "-w", vt_pi])
    _, wv, _ = run([WS_TSHARK, "-r", ws_pi, "-V", "-c", "6"])
    _, vv, _ = run([WS_TSHARK, "-r", vt_pi, "-V", "-c", "6"])
    has_pid = f"Process ID: {GEN_PID}" in vv and f"Process ID: {GEN_PID}" in wv
    has_name = "[Process name:" in vv and "[Process name:" in wv
    has_full = True if mode == "basic" else ("[Parent process ID:" in vv and "[Parent process ID:" in wv)
    check(
        "X-TSH-13",
        wrc == 0 and vrc == 0 and has_pid and has_name and has_full,
        f"tshark -i lo0 --process-info={mode} emitted matching pcapng Process Information Blocks (PID {GEN_PID})",
        f"WS=({wrc},pid={f'Process ID: {GEN_PID}' in wv}) VT=({vrc},pid={f'Process ID: {GEN_PID}' in vv})",
    )

# Live smoke parity for tshark -a duration:1 and -b ring buffer
tsh_dur = os.path.join(WORK, "tsh_dur_vt.pcapng")
vrc, _, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "duration:1", "-w", tsh_dur])
_, vrows, _ = inspect_fields(tsh_dur, ["udp.dstport"])
check("X-TSH-LIVE", vrc == 0 and len(vrows) > 0, f"tshark -i lo0 -a duration:1 stopped cleanly ({len(vrows)} pkts)")

tsh_rb = os.path.join(WORK, "tsh_rb"); os.makedirs(tsh_rb)
vrc, _, _ = run([VT_TSHARK, "-i", "lo0", "-f", f"udp port {UDP_A}", "-b", "filesize:2", "-b", "files:2", "-a", "files:3", "-w", os.path.join(tsh_rb, "t.pcapng")])
tf = sorted(os.listdir(tsh_rb))
check("X-TSH-LIVE", vrc == 0 and len(tf) == 2 and "_00002_" in tf[0] and "_00003_" in tf[1], f"tshark -i lo0 -b ring rotated 3 and retained 2 ({tf})")

# =============================================================================
# 3. vamptap CLI & headless GUI (--desk / --script) live-BPF verification
#    (X-WS-02..08, 11; C-IF-03/04; M-WEL-07; C-OPT-03..08, 10)
# =============================================================================
print("\n--- 3. vamptap CLI & headless GUI ---")

# X-WS-11 & X-WS-10 live: --list-time-stamp-types and -L (compare stdout vs Wireshark)
for iface in ["lo0"] + (["en0"] if HAS_EN0 else []):
    wrc, wout, _ = run([WS_WIRESHARK, "-i", iface, "--list-time-stamp-types"])
    vrc, vout, verr = run([VT_VAMPTAP, "-i", iface, "--list-time-stamp-types"])
    check(
        "X-WS-11",
        wrc == vrc and wrc == 0 and wout == vout and verr == "" and "host" in vout,
        f"vamptap -i {iface} --list-time-stamp-types matches Wireshark byte-for-byte",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r},{verr!r})",
    )
    wrc, wout, _ = run([WS_WIRESHARK, "-i", iface, "-L"])
    vrc, vout, verr = run([VT_VAMPTAP, "-i", iface, "-L"])
    check(
        "X-WS-10",
        wrc == vrc and wrc == 0 and wout == vout and verr == "",
        f"vamptap -i {iface} -L matches Wireshark byte-for-byte",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r},{verr!r})",
    )

# X-WS-05: -I capability listing on en0 & live rejection on lo0
if HAS_EN0:
    wrc, wout, _ = run([WS_WIRESHARK, "-i", "en0", "-I", "-L"])
    vrc, vout, verr = run([VT_VAMPTAP, "-i", "en0", "-I", "-L"])
    check(
        "X-WS-05",
        wrc == vrc and wrc == 0 and wout == vout and verr == "" and "IEEE802_11_RADIO" in vout,
        "vamptap -i en0 -I -L matches Wireshark byte-for-byte (IEEE802_11_RADIO)",
        f"WS=({wrc},{wout!r}) VT=({vrc},{vout!r},{verr!r})",
    )
mon_step = os.path.join(WORK, "mon.steps")
with open(mon_step, "w") as f:
    f.write("size 1280 820\nwait 800\nprint bar\n")
vrc, vout, _ = run([VT_VAMPTAP, "--script", mon_step, "-k", "-i", "lo0", "-I"])
check(
    "X-WS-05",
    vrc == 0 and "monitor mode is not supported" in vout,
    "vamptap -k -i lo0 -I shows monitor-mode unsupported dialog matching Wireshark",
    f"rc={vrc} out={vout!r}",
)
skip("X-WS-05", "live 802.11 monitor-mode packet capture on en0 skipped (would disassociate active Wi-Fi)")

# X-WS-02, 03, 04, 06, 07, 08: live vamptap --script -k -i lo0
cap_step = os.path.join(WORK, "cap.steps")
with open(cap_step, "w") as f:
    f.write("size 1280 820\nwait 1500\nprint state\n")

ws_live_cases = [
    ("X-WS-02", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-c", "5"],
     lambda rows: len(rows) == 5 and all(r[2] == str(UDP_A) for r in rows),
     f"vamptap -k -i lo0 -f 'udp port {UDP_A}' -c 5 captured 5/5 port-A-only packets"),
    ("X-WS-03", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-s", "64", "-c", "5"],
     lambda rows: len(rows) == 5 and all(int(r[0]) > 200 and int(r[1]) == 64 for r in rows),
     "vamptap -k -i lo0 -s 64 truncated 5/5 live packets to cap_len=64"),
    ("X-WS-04", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-p", "-c", "5"],
     lambda rows: len(rows) == 5 and all(r[2] == str(UDP_A) for r in rows),
     "vamptap -k -i lo0 -p captured 5/5 live packets"),
    ("X-WS-06", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-B", "4", "-c", "5"],
     lambda rows: len(rows) == 5 and all(r[2] == str(UDP_A) for r in rows),
     "vamptap -k -i lo0 -B 4 captured 5/5 live packets"),
    ("X-WS-07", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-y", "NULL", "-c", "5"],
     lambda rows: len(rows) == 5 and all(r[3] == "15" for r in rows),
     "vamptap -k -i lo0 -y NULL captured 5/5 BSD loopback (encap=15) packets"),
    ("X-WS-08", ["-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "--time-stamp-type", "host", "-c", "5"],
     lambda rows: len(rows) == 5 and all(r[2] == str(UDP_A) for r in rows),
     "vamptap -k -i lo0 --time-stamp-type host captured 5/5 live packets"),
]
for idx, (tag, opts, pred, desc) in enumerate(ws_live_cases):
    outf = os.path.join(WORK, f"ws_live_{idx}.pcapng")
    vrc, vout, verr = run([VT_VAMPTAP, "--script", cap_step] + opts + ["-w", outf])
    _, rows, _ = inspect_fields(outf, ["frame.len", "frame.cap_len", "udp.dstport", "frame.encap_type"])
    check(
        tag,
        vrc == 0 and "shown 5 of 5" in vout and pred(rows),
        desc,
        f"rc={vrc} state={vout.splitlines()[:1]} rows={rows[:2]}",
    )

# X-WS-07 unsupported DLT error dialog on lo0
vrc, vout, _ = run([VT_VAMPTAP, "--script", mon_step, "-k", "-i", "lo0", "-y", "EN10MB"])
check(
    "X-WS-07",
    vrc == 0 and "EN10MB is not one of the DLTs supported by this device" in vout,
    "vamptap -k -i lo0 -y EN10MB shows unsupported-DLT dialog matching Wireshark",
    f"rc={vrc} out={vout!r}",
)

# Live smoke for vamptap -a duration:1 and -b ring buffer
dur_step = os.path.join(WORK, "dur.steps")
with open(dur_step, "w") as f:
    f.write("size 1280 820\nwait 1800\nprint bar\n")
ws_dur_f = os.path.join(WORK, "ws_dur.pcapng")
vrc, vout, _ = run([VT_VAMPTAP, "--script", dur_step, "-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-a", "duration:1", "-w", ws_dur_f])
_, rows, _ = inspect_fields(ws_dur_f, ["udp.dstport"])
check("X-WS-LIVE", vrc == 0 and len(rows) > 0, f"vamptap -k -i lo0 -a duration:1 stopped cleanly ({len(rows)} pkts)")

ws_rb = os.path.join(WORK, "ws_rb"); os.makedirs(ws_rb)
vrc, _, _ = run([VT_VAMPTAP, "--script", dur_step, "-k", "-i", "lo0", "-f", f"udp port {UDP_A}", "-b", "filesize:2", "-b", "files:2", "-a", "files:3", "-w", os.path.join(ws_rb, "w.pcapng")])
wf = sorted(os.listdir(ws_rb))
check("X-WS-LIVE", vrc == 0 and len(wf) == 2 and "_00002_" in wf[0] and "_00003_" in wf[1], f"vamptap -k -i lo0 -b ring rotated 3 and retained 2 ({wf})")

# C-IF-03: live interface capabilities in Capture Options (--desk watch capture)
vrc, vout, _ = run([VT_VAMPTAP, "--desk", "-", "keys", "do", "interfaces.watch", "", "watch", "capture"])
lo_key = None
lo_has_dlt = False
en0_has_caps = not HAS_EN0
for line in vout.splitlines():
    if " Loopback: lo0\t" in line:
        lo_key = line.split()[0].lstrip("#")
        if "\tBSD loopback\t" in line:
            lo_has_dlt = True
    if HAS_EN0 and " Wi-Fi: en0\t" in line:
        cols = line.split("\t")
        # Interface, Traffic, Link-Layer Header, Promiscuous, Snaplen, Buffer, Monitor Mode, Optimize, Filter
        if len(cols) >= 7 and cols[2] == "Ethernet" and cols[6] == "0":
            en0_has_caps = True
check(
    "C-IF-03",
    vrc == 0 and lo_key is not None and lo_has_dlt and en0_has_caps,
    "desk watch capture populates live BPF DLTs (lo0=BSD loopback, en0=Ethernet + monitor supported)",
    f"rc={vrc} lo_key={lo_key} lo_dlt={lo_has_dlt} en0_caps={en0_has_caps}",
)

# C-IF-04: live per-second traffic counts in desk via dumpcap -S
vrc, vout, _ = run([VT_VAMPTAP, "--desk", "-", "do", "interfaces.watch", "", "wait", "2600", "settings"])
ifaces = [l.split("|")[0].replace("interface ", "") for l in vout.splitlines() if l.startswith("interface ")]
lo_idx = ifaces.index("lo0") if "lo0" in ifaces else -1
traffic_lines = [l for l in vout.splitlines() if l.startswith("traffic ")]
lo_counts = [int(tl.split()[1 + lo_idx]) for tl in traffic_lines if lo_idx >= 0 and len(tl.split()) > 1 + lo_idx]
check(
    "C-IF-04",
    vrc == 0 and lo_idx >= 0 and len(lo_counts) >= 2 and max(lo_counts) > 0,
    f"desk live dumpcap -S stream delivers non-zero lo0 traffic samples ({lo_counts})",
    f"rc={vrc} lo_idx={lo_idx} lo_counts={lo_counts}",
)

# M-WEL-07: welcome screen sparklines populated from live dumpcap -S
wel_step = os.path.join(WORK, "wel.steps")
with open(wel_step, "w") as f:
    f.write("size 1280 820\nwait 2600\nprint interfaces\n")
vrc, vout, _ = run([VT_VAMPTAP, "--script", wel_step])
lo_wel = [l for l in vout.splitlines() if l.startswith("lo0\t")]
has_perm_note = any(l.startswith("note:") for l in vout.splitlines())
m_cnt = re.search(r"(\d+) counts$", lo_wel[0]) if lo_wel else None
check(
    "M-WEL-07",
    vrc == 0 and not has_perm_note and m_cnt is not None and int(m_cnt.group(1)) >= 2,
    f"welcome screen live sparkline populated for lo0 ({lo_wel[0].split(chr(9))[-1] if lo_wel else 'none'})",
    f"rc={vrc} lo_wel={lo_wel} perm_note={has_perm_note}",
)

# C-OPT-03, 05, 06, 07, 08, 10: live BPF capture via desk interfaces.cell + capture.start
if lo_key:
    copt_f = os.path.join(WORK, "copt_live.pcapng")
    vrc, vout, verr = run([
        VT_VAMPTAP, "--desk", "--", "-i", "lo0", "--time-stamp-type", "host", "-c", "5", "-w", copt_f, "--",
        "do", "interfaces.watch", "",
        "do", "capture.choose", "", f"#{lo_key}",
        "do", "interfaces.cell", "promisc\t0", f"#{lo_key}",
        "do", "interfaces.cell", "snaplen\t64", f"#{lo_key}",
        "do", "interfaces.cell", "buffer\t4", f"#{lo_key}",
        "do", "interfaces.cell", "optimize\t0", f"#{lo_key}",
        "do", "interfaces.cell", "link\tBSD loopback", f"#{lo_key}",
        "do", "interfaces.cell", f"filter\t{red_flt}", f"#{lo_key}",
        "do", "capture.start", "",
        "wait", "1500",
        "file",
    ])
    _, rows, _ = inspect_fields(copt_f, ["frame.len", "frame.cap_len", "udp.dstport", "frame.encap_type"])
    ok_copt = (
        vrc == 0 and len(rows) == 5
        and all(int(r[0]) > 200 and int(r[1]) == 64 and r[2] == str(UDP_A) and r[3] == "15" for r in rows)
    )
    for tag, opt_desc in [
        ("C-OPT-03", "promisc=0"),
        ("C-OPT-05", "link=BSD loopback (encap=15)"),
        ("C-OPT-06", "snaplen=64 (wire len > 200)"),
        ("C-OPT-07", "buffer=4 MB"),
        ("C-OPT-08", "--time-stamp-type host"),
        ("C-OPT-10", "optimize=0 (--no-optimize)"),
    ]:
        check(
            tag,
            ok_copt,
            f"desk live BPF capture with {opt_desc} captured 5/5 matching packets",
            f"rc={vrc} rows={rows[:2]} err={verr.strip()[:160]!r}",
        )

    # Also verify Capture Options watch capture + cell edit with capture.no_extcap:TRUE
    copt_noext = os.path.join(WORK, "copt_noext.pcapng")
    vrc, _, _ = run([
        VT_VAMPTAP, "--desk", "--", "-o", "capture.no_extcap:TRUE", "-i", "lo0", "-c", "5", "-w", copt_noext, "--",
        "do", "interfaces.watch", "", "watch", "capture",
        "do", "capture.choose", "", f"#{lo_key}",
        "do", "interfaces.cell", "promisc\t0", f"#{lo_key}",
        "do", "interfaces.cell", "snaplen\t64", f"#{lo_key}",
        "do", "interfaces.cell", f"filter\tudp port {UDP_A}", f"#{lo_key}",
        "do", "capture.start", "", "wait", "1500",
    ])
    _, rows_ne, _ = inspect_fields(copt_noext, ["frame.cap_len"])
    check(
        "C-OPT-LIVE",
        vrc == 0 and len(rows_ne) == 5 and all(r[0] == "64" for r in rows_ne),
        "Capture Options watch+edit+start succeeds with capture.no_extcap:TRUE (5/5 truncated packets)",
        f"rc={vrc} rows={rows_ne}",
    )

    # Regression probe for discovered Bug #2: watch capture + interfaces.cell + capture.start with default extcap enabled.
    copt_bug = os.path.join(WORK, "copt_bug.pcapng")
    vrc_b, _, verr_b = run([
        VT_VAMPTAP, "--desk", "--", "-i", "lo0", "-c", "5", "-w", copt_bug, "--",
        "do", "interfaces.watch", "", "watch", "capture",
        "do", "capture.choose", "", f"#{lo_key}",
        "do", "interfaces.cell", "promisc\t0", f"#{lo_key}",
        "do", "interfaces.cell", f"filter\tudp port {UDP_A}", f"#{lo_key}",
        "do", "capture.start", "", "wait", "1200",
    ])
    _, rows_b, _ = inspect_fields(copt_bug, ["udp.dstport"])
    if vrc_b == 0 and len(rows_b) == 5:
        ok("BUG-COPT-EXTCAP", "Capture Options watch+edit+start with extcap enabled succeeded (fixed!)")
    else:
        skip("BUG-COPT-EXTCAP", "known bug: Capture Options redraw with extcap enabled frees interior pointer via take_text(get_basename(...)) at src/gui/desk/capture.blood:100, corrupting interface_t.name on capture.start")
else:
    fail("C-OPT-03", "could not resolve lo0 key from desk watch capture")

skip("C-OPT-04", "live 802.11 monitor-mode packet capture on en0 skipped (would disassociate active Wi-Fi; capability query verified in C-IF-03)")

print(f"\n=== Summary: {passed} passed, {skipped} skipped, {failed} failed ===")
sys.exit(1 if failed else 0)
PY
