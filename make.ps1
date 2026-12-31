# Vampire Tap - native Windows build, test, and packaging script
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   .\make.ps1                  builds out\vamptap_engine.dll, out\vamptap.exe, out\vamptap-dumpcap.exe, share\vamptap\epan.snap
#   .\make.ps1 dev              builds GUI and vamptap-dumpcap with --dev --symbols
#   .\make.ps1 engine           rebuilds only out\vamptap_engine.dll if engine sources changed
#   .\make.ps1 dumpcap          rebuilds engine if needed, then builds out\vamptap-dumpcap.exe
#   .\make.ps1 snapshot         regenerates share\vamptap\epan.snap under an isolated environment
#   .\make.ps1 stage-engine     stages .engine\ without building
#   .\make.ps1 stage-engine-test stages .dist\.engine-test\ without building
#   .\make.ps1 test             builds engine if needed, then runs GUI/window unit tests
#   .\make.ps1 test-engine      stages .dist\.engine-test\ and runs runtime/desk unit tests
#   .\make.ps1 pgo-check        verifies port\profile.profdata with host clang
#   .\make.ps1 pack             packs dist\vamptap-VERSION-windows-x86_64.zip + .sha256
#   .\make.ps1 dist             builds everything and packs dist\

param(
    [Parameter(Position = 0)]
    [string]$Command = "build",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Links = @("tshark", "capinfos", "captype", "editcap", "mergecap", "reordercap", "text2pcap", "randpkt", "rawshark", "sharkd", "dftest", "mmdbresolve")
$Catchers = @("androiddump", "ciscodump", "randpktdump", "sshdump", "udpdump", "wifidump")
$EngineShared = @(
    "src/gui/data.blood",
    "src/gui/block/table_sheet.blood",
    "src/gui/block/filter_names.blood",
    "src/gui/block/filter_complete.blood",
    "src/gui/block/range.blood",
    "src/gui/block/files_list.blood",
    "src/gui/block/form_value.blood",
    "src/gui/block/paper.blood",
    "src/gui/block/paper_file.blood",
    "src/gui/block/paper_font.blood",
    "src/gui/block/paper_width.blood",
    "src/gui/screen/export_paper.blood"
)

function Say([string]$Msg) {
    $ts = (Get-Date).ToString("HH:mm:ss")
    Write-Host "[$ts] $Msg"
}

function Find-Tool([string[]]$Candidates) {
    foreach ($c in $Candidates) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        if (Test-Path $c) { return (Resolve-Path $c).Path }
    }
    return $null
}

function Ensure-ToolchainPath {
    $extra = @(
        "$env:LOCALAPPDATA\Programs\Blood\bin",
        "$env:LOCALAPPDATA\Programs\Python\Python312",
        "C:\Program Files\LLVM\bin"
    )
    foreach ($d in $extra) {
        if ((Test-Path $d) -and ($env:PATH -notlike "*$d*")) {
            $env:PATH = "$d;$env:PATH"
        }
    }
}

Ensure-ToolchainPath
if (-not $env:BLOOD_CACHE_MAX_GB) { $env:BLOOD_CACHE_MAX_GB = "20" }

$BloodExe = Find-Tool @("blood", "$env:LOCALAPPDATA\Programs\Blood\bin\blood.exe")
if (-not $BloodExe) { throw "blood.exe not found in PATH or $env:LOCALAPPDATA\Programs\Blood\bin" }

$PythonExe = Find-Tool @("python", "python3", "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe")
if (-not $PythonExe) { throw "python.exe not found in PATH" }

function Run-Checked([string]$Exe, [string[]]$ArgList, [string]$WorkDir = $Root) {
    Push-Location $WorkDir
    try {
        & $Exe @ArgList
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed with exit code ${LASTEXITCODE}: $Exe $($ArgList -join ' ')"
        }
    } finally {
        Pop-Location
    }
}

function Unpack-Image {
    $img = Join-Path $Root "share\vamptap\image.bin"
    $gz  = "$img.gz"
    if (-not (Test-Path $gz)) { return }
    if (-not (Test-Path $img) -or ((Get-Item $gz).LastWriteTimeUtc -gt (Get-Item $img).LastWriteTimeUtc)) {
        Say "[image] unpacking share\vamptap\image.bin..."
        $part = "$img.part"
        & $PythonExe -c "import gzip, shutil, sys; shutil.copyfileobj(gzip.open(sys.argv[1], 'rb'), open(sys.argv[2], 'wb'))" $gz $part
        if ($LASTEXITCODE -ne 0) { throw "Failed to unpack $gz" }
        Move-Item -Force $part $img
    }
}

function Get-EngineKey {
    $sharedStr = $EngineShared -join " "
    $bloodVer = (& $BloodExe --version 2>$null | Select-Object -First 1)
    if (-not $bloodVer) { $bloodVer = "unknown" }
    $noPgo = if ($env:VT_NO_PGO -eq "1") { "1" } else { "0" }
    $cpu = if ($env:BLOOD_CPU) { $env:BLOOD_CPU } else { "default" }
    $py = @'
import hashlib, os, sys
root = sys.argv[1]
shared = [x.strip() for x in sys.argv[2].split() if x.strip()]
meta = sys.argv[3:]
h = hashlib.sha256()
for item in meta:
    h.update(item.encode() + b"\0")
h.update(b"\n")
def add_file(rel):
    p = os.path.join(root, rel)
    if not os.path.exists(p): return
    h.update(rel.encode() + b"\0")
    with open(p, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk: break
            h.update(chunk)
    h.update(b"\0")
for rel in ("assets/engine.package.in", "assets/engine_ui_stub.in", "assets/engine_graph_stub.in", "assets/engine_talk_stub.in", "assets/engine_train_main.in", "port/profile.proftext.gz", "port/profile.profdata.gz", "src/native/rt_win.c", "src/native/npcap_win.c"):
    add_file(rel)
for rel in sorted(shared):
    add_file(rel)
src_dir = os.path.join(root, "src")
for fn in sorted(os.listdir(src_dir)):
    if fn.endswith(".blood") and fn != "main.blood":
        add_file(f"src/{fn}")
for sub in ("src/ws", "src/rt", "src/over", "src/gui/desk"):
    base = os.path.join(root, sub)
    if not os.path.isdir(base): continue
    for dp, dns, fns in os.walk(base):
        dns.sort()
        for fn in sorted(fns):
            if not fn.endswith(".blood"): continue
            if sub == "src/gui/desk" and fn == "client.blood": continue
            rel = os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/")
            add_file(rel)
print(h.hexdigest()[:24])
'@
    return ($py | & $PythonExe - $Root $sharedStr "windows-x86_64" "cdylib" $cpu $noPgo $bloodVer).Trim()
}

function Get-RtKey {
    $py = @'
import hashlib, os, sys
base = sys.argv[1]
h = hashlib.sha256()
for sub in ("src/rt", "src/over"):
    d = os.path.join(base, sub)
    if not os.path.isdir(d): continue
    for name in sorted(os.listdir(d)):
        if not name.endswith(".blood"): continue
        p = os.path.join(d, name)
        st = os.stat(p)
        h.update(f"{sub}/{name}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
for rel in ("src/ws/at.blood", "src/ws/at_of.blood", "src/ws/f.blood", "src/ws/g.blood", "src/native/rt_win.c", "src/native/npcap_win.c"):
    p = os.path.join(base, rel)
    if os.path.exists(p):
        st = os.stat(p)
        h.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
print(h.hexdigest())
'@
    return ($py | & $PythonExe - $Root).Trim()
}

function Reset-EngineK2Cache {
    $cacheRoot = if ($env:BLOOD_CACHE_DIR) { $env:BLOOD_CACHE_DIR } else { Join-Path $env:LOCALAPPDATA "blood\cache" }
    $wsRoot = Join-Path $cacheRoot "v1\ws"
    if (-not (Test-Path $wsRoot)) { return }
    $engPath = (Join-Path $Root ".engine").Replace("\", "\\")
    Get-ChildItem -Path $wsRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $orig = Join-Path $_.FullName "origin"
        if (Test-Path $orig) {
            $txt = Get-Content -Raw $orig -ErrorAction SilentlyContinue
            if ($txt -and ($txt.Contains($engPath) -or $txt.Contains((Join-Path $Root ".engine").Replace("\", "/")))) {
                Get-ChildItem -Path $_.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    $kc = Join-Path $_.FullName "k2-cache"
                    if (Test-Path $kc) {
                        Say "  src/rt/ changed: clearing stale k2-cache (keeping .o cache)"
                        Remove-Item -Recurse -Force $kc
                    }
                }
            }
        }
    }
}

function Stage-Engine {
    $sharedStr = $EngineShared -join " "
    $py = @'
import hashlib, os, shutil, sys

root = sys.argv[1]
shared = [x.strip() for x in sys.argv[2].split() if x.strip()]
eng = os.path.join(root, ".engine")
cache = os.path.join(root, ".dist", ".cache")
for sub in ("src/gui/block", "src/gui/screen", "src/ws", "src/rt", "src/over", "src/gui/desk", "src/native", "tests"):
    os.makedirs(os.path.join(eng, sub), exist_ok=True)
os.makedirs(cache, exist_ok=True)

def copy_if_changed(src, dst):
    if os.path.exists(dst):
        s1, s2 = os.stat(src), os.stat(dst)
        if s1.st_size == s2.st_size and int(s1.st_mtime) == int(s2.st_mtime):
            return
    shutil.copy2(src, dst)

def sync_dir(src_rel, dst_rel, ext=".blood", exclude=()):
    sdir = os.path.join(root, src_rel)
    ddir = os.path.join(eng, dst_rel)
    os.makedirs(ddir, exist_ok=True)
    want = set()
    for fn in os.listdir(sdir):
        if fn.endswith(ext) and fn not in exclude:
            want.add(fn)
            copy_if_changed(os.path.join(sdir, fn), os.path.join(ddir, fn))
    for fn in os.listdir(ddir):
        if fn.endswith(ext) and fn not in want:
            os.remove(os.path.join(ddir, fn))

for src, dst in (
    ("assets/engine.package.in", "package.blood"),
    ("assets/engine_ui_stub.in", "src/ui_stub.blood"),
    ("assets/engine_graph_stub.in", "src/graph_stub.blood"),
    ("assets/engine_talk_stub.in", "src/talk_stub.blood"),
    ("assets/engine_train_main.in", "src/engine_train_main.blood"),
):
    copy_if_changed(os.path.join(root, src), os.path.join(eng, dst))

# Fingerprint src/ws to skip scanning/copying 3,195 files when unchanged
ws_dir = os.path.join(root, "src", "ws")
h = hashlib.sha256()
for fn in sorted(os.listdir(ws_dir)):
    if fn.endswith(".blood"):
        st = os.stat(os.path.join(ws_dir, fn))
        h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)}\n".encode())
wk = h.hexdigest()[:24]
wk_file = os.path.join(cache, "engine.ws.key")
prev_wk = open(wk_file).read().strip() if os.path.exists(wk_file) else ""
if prev_wk != wk or not os.path.exists(os.path.join(eng, "src", "ws", "call.blood")):
    sync_dir("src/ws", "src/ws")
    open(wk_file, "w").write(wk + "\n")

sync_dir("src/rt", "src/rt")
sync_dir("src/over", "src/over")
sync_dir("src/gui/desk", "src/gui/desk", exclude=("client.blood",))
sync_dir("src/native", "src/native", ext=".c")

for fn in os.listdir(os.path.join(root, "src")):
    if fn.endswith(".blood") and fn != "main.blood":
        copy_if_changed(os.path.join(root, "src", fn), os.path.join(eng, "src", fn))

for rel in shared:
    copy_if_changed(os.path.join(root, rel), os.path.join(eng, rel))
'@
    $py | & $PythonExe - $Root $sharedStr
    if ($LASTEXITCODE -ne 0) { throw "Failed to stage .engine" }
}

function Stage-EngineTest {
    $sharedStr = $EngineShared -join " "
    $py = @'
import glob, hashlib, os, re, shutil, sys

root = sys.argv[1]
shared = [x.strip() for x in sys.argv[2].split() if x.strip()]
T = os.path.join(root, ".dist", ".engine-test")
cache = os.path.join(root, ".dist", ".cache")
for sub in ("src/gui/block", "src/gui/screen", "src/ws", "src/rt", "src/over", "src/gui/desk", "src/native", "tests"):
    os.makedirs(os.path.join(T, sub), exist_ok=True)
os.makedirs(cache, exist_ok=True)

def copy_if_changed(src, dst):
    if os.path.exists(dst):
        s1, s2 = os.stat(src), os.stat(dst)
        if s1.st_size == s2.st_size and int(s1.st_mtime) == int(s2.st_mtime):
            return
    shutil.copy2(src, dst)

for src, dst in (
    ("assets/engine.package.in", "package.blood"),
    ("assets/engine_ui_stub.in", "src/ui_stub.blood"),
    ("assets/engine_graph_stub.in", "src/graph_stub.blood"),
    ("assets/engine_talk_stub.in", "src/talk_stub.blood"),
    ("assets/engine_train_main.in", "src/engine_train_main.blood"),
):
    copy_if_changed(os.path.join(root, src), os.path.join(T, dst))

over_cx = set()
for p in glob.glob(os.path.join(root, "src", "over", "*.blood")):
    for line in open(p, encoding="utf-8"):
        m = re.match(r"^pub fn rt\.Cx\.([A-Za-z0-9_]*)\(", line)
        if m: over_cx.add(m.group(1))

h = hashlib.sha256()
ws_dir = os.path.join(root, "src", "ws")
for fn in sorted(os.listdir(ws_dir)):
    if fn.endswith(".blood"):
        st = os.stat(os.path.join(ws_dir, fn))
        h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)}\n".encode())
h.update(",".join(sorted(over_cx)).encode())
wk = h.hexdigest()[:24]
wk_file = os.path.join(cache, "engine-test.ws.key")
prev_wk = open(wk_file).read().strip() if os.path.exists(wk_file) else ""

if prev_wk != wk or not os.path.exists(os.path.join(T, "src", "ws", "call.blood")):
    for p in glob.glob(os.path.join(T, "src", "ws", "*.blood")):
        os.remove(p)
    for fn in ("at.blood", "at_of.blood", "f.blood", "g.blood"):
        shutil.copy2(os.path.join(ws_dir, fn), os.path.join(T, "src", "ws", fn))
    stubs = {}
    n = 0
    over_cx.add("except_throw")
    for p in sorted(glob.glob(os.path.join(ws_dir, "*.blood"))):
        for line in open(p, encoding="utf-8"):
            m = re.match(r"^pub fn rt\.Cx\.([A-Za-z0-9_]*)\(", line)
            if not m or m.group(1) in over_cx: continue
            raw = line.rstrip("\r\n")
            s = raw
            matched = False
            for pat, repl in (
                (r" fails \{ rt\.Thrown \} \{.*$", " fails { rt.Thrown } {"),
                (r" needs \{ rt\.World \} \{.*$", " needs { rt.World } {"),
                (r" needs \{ rt\.Calls \} \{.*$", " needs { rt.Calls } {"),
                (r" \{.*$", " {"),
            ):
                ns, cnt = re.subn(pat, repl, s)
                if cnt:
                    s = ns
                    matched = True
                    break
            if matched and s.endswith("{"):
                k = n // 1000
                n += 1
                rm = re.search(r"\) -> ([a-z0-9]+)", s)
                r = rm.group(1) if rm else ""
                v = "" if r == "" else " false" if r == "bool" else " 0.0" if r in ("f64", "f32") else " 0"
                stubs.setdefault(k, []).append(f"{s}{v} }}\n")
    for k, lines in stubs.items():
        with open(os.path.join(T, "src", "ws", f"stub{k}.blood"), "w", encoding="utf-8", newline="\n") as f:
            f.write("/// Empty stubs for engine unit tests.\nnamespace ws.stub\n")
            f.writelines(lines)
    with open(os.path.join(T, "src", "ws", "call.blood"), "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "/// Empty calls layer and test exception stub for engine unit tests.\n"
            "namespace ws.call\n\n"
            "pub layer All: rt.Calls needs { rt.Os, std.tasks.Tasks } {\n"
            "    fn call(mut c: rt.Cx, fs: u64, a: [u64]) -> u64 fails { rt.Thrown } { let _ = a; c.bad_call((fs & 0xffffffffu64).to_u32())? }\n"
            "    fn call6(mut c: rt.Cx, fs: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 fails { rt.Thrown } { let _ = (a0, a1, a2, a3, a4, a5); c.bad_call((fs & 0xffffffffu64).to_u32())? }\n"
            "}\n\n"
            "pub fn rt.Cx.except_throw(mut c: rt.Cx, a0: i64, a1: i64, a2: u32) needs { rt.World } fails { rt.Thrown } {\n"
            "    c.exc_group = a0.to_u32()\n"
            "    c.exc_code = a1.to_u32()\n"
            "    c.exc_msg = a2\n"
            "    c.exc_data = 0u32\n"
            "    fail rt.Thrown {}\n"
            "}\n"
        )
    open(wk_file, "w").write(wk + "\n")

def sync_dir(src_rel, dst_rel, ext=".blood", exclude=()):
    sdir = os.path.join(root, src_rel)
    ddir = os.path.join(T, dst_rel)
    want = set()
    for fn in os.listdir(sdir):
        if fn.endswith(ext) and fn not in exclude:
            want.add(fn)
            copy_if_changed(os.path.join(sdir, fn), os.path.join(ddir, fn))
    for fn in os.listdir(ddir):
        if fn.endswith(ext) and fn not in want:
            os.remove(os.path.join(ddir, fn))

sync_dir("src/rt", "src/rt")
sync_dir("src/over", "src/over")
sync_dir("src/gui/desk", "src/gui/desk", exclude=("client.blood",))
sync_dir("src/native", "src/native", ext=".c")

for fn in os.listdir(os.path.join(root, "src")):
    if fn.endswith(".blood") and fn != "main.blood":
        copy_if_changed(os.path.join(root, "src", fn), os.path.join(T, "src", fn))

for rel in shared:
    copy_if_changed(os.path.join(root, rel), os.path.join(T, rel))

tdir = os.path.join(root, "tests")
tdst = os.path.join(T, "tests")
want_t = set()
for fn in os.listdir(tdir):
    if (fn.startswith("rt_") or fn in ("desk_tests.blood", "settings_desk_tests.blood")) and fn.endswith(".blood"):
        want_t.add(fn)
        copy_if_changed(os.path.join(tdir, fn), os.path.join(tdst, fn))
for fn in os.listdir(tdst):
    if fn.endswith(".blood") and fn not in want_t:
        os.remove(os.path.join(tdst, fn))
'@
    $py | & $PythonExe - $Root $sharedStr
    if ($LASTEXITCODE -ne 0) { throw "Failed to stage .dist\.engine-test" }
}

function Unpack-Pgo {
    $clang = Find-Tool @($env:BLOOD_CC, "clang", "C:\Program Files\LLVM\bin\clang.exe")
    $profdataTool = Find-Tool @("llvm-profdata", "C:\Program Files\LLVM\bin\llvm-profdata.exe")
    $proftextGz = Join-Path $Root "port\profile.proftext.gz"
    $profdata = Join-Path $Root "port\profile.profdata"
    if (-not $clang -or -not $profdataTool -or -not (Test-Path $proftextGz)) { return $false }

    New-Item -ItemType Directory -Force -Path (Join-Path $Root ".dist\.cache") | Out-Null
    $ccVer = (& $clang --version 2>$null | Select-Object -First 1)
    $hash = (Get-FileHash $proftextGz -Algorithm SHA256).Hash.Substring(0, 16)
    $key = "$hash-$ccVer"
    $keyFile = Join-Path $Root ".dist\.cache\pgo.key"

    if ((Test-Path $profdata) -and (Test-Path $keyFile) -and ((Get-Content -Raw $keyFile).Trim() -eq $key)) {
        return $true
    }

    $partText = Join-Path $Root "port\profile.proftext.part"
    $partData = Join-Path $Root "port\profile.profdata.part"
    try {
        & $PythonExe -c "import gzip, shutil, sys; shutil.copyfileobj(gzip.open(sys.argv[1], 'rb'), open(sys.argv[2], 'wb'))" $proftextGz $partText
        if ($LASTEXITCODE -ne 0) { return $false }
        & $profdataTool merge $partText -o $partData 2>$null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $partData)) { return $false }
        # Probe clang with the generated profile
        $probeC = Join-Path $Root ".dist\.cache\pgo_probe.c"
        $probeO = Join-Path $Root ".dist\.cache\pgo_probe.obj"
        Set-Content -Path $probeC -Value "int vt_pgo_probe(void){return 0;}"
        & $clang -O2 "-fprofile-use=$partData" -c $probeC -o $probeO 2>$null
        $ok = ($LASTEXITCODE -eq 0)
        Remove-Item -Force -ErrorAction SilentlyContinue $probeC, $probeO
        if (-not $ok) { return $false }
        Move-Item -Force $partData $profdata
        Set-Content -Path $keyFile -Value $key
        return $true
    } finally {
        Remove-Item -Force -ErrorAction SilentlyContinue $partText, $partData
    }
}

function Format-WinArgs([string[]]$ArgList) {
    return ($ArgList | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join " "
}

function Run-EngineWithProgress([string]$Exe, [string[]]$ArgList, [string]$WorkDir, [System.Diagnostics.Stopwatch]$Stopwatch) {
    $cacheRoot = if ($env:BLOOD_CACHE_DIR) { $env:BLOOD_CACHE_DIR } else { Join-Path $env:LOCALAPPDATA "blood\cache" }
    $objsDir = Join-Path $cacheRoot "objs"
    $startUtc = [DateTime]::UtcNow

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = Format-WinArgs $ArgList
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc) { throw "Failed to start $Exe" }

    while (-not $proc.WaitForExit(15000)) {
        $elapsed = $Stopwatch.Elapsed
        $mm = [int][math]::Floor($elapsed.TotalMinutes)
        $ss = $elapsed.Seconds
        $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(blood|clang|lld-link)$' })
        $clangCount = 0
        $lldCount = 0
        [int64]$rssBytes = 0
        [int64]$commitBytes = 0
        foreach ($p in $procs) {
            if ($p.ProcessName -eq "clang") { $clangCount++ }
            elseif ($p.ProcessName -eq "lld-link") { $lldCount++ }
            try { $rssBytes += $p.WorkingSet64 } catch {}
            try { $commitBytes += $p.PrivateMemorySize64 } catch {}
        }
        $objs = 0
        if (Test-Path $objsDir) {
            $objs = @(Get-ChildItem -Path $objsDir -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $startUtc }).Count
        }
        $phase = if ($lldCount -gt 0) {
            if ($objs -gt 0) { "lld-link ($objs .o cached)" } else { "lld-link" }
        } elseif ($clangCount -gt 0) {
            if ($objs -gt 0) { "clang x$clangCount ($objs .o cached)" } else { "clang x$clangCount" }
        } elseif ($objs -gt 0) {
            "codegen/linking ($objs .o cached)"
        } else {
            "blood frontend/emit"
        }
        $rssGb = $rssBytes / 1GB
        $commitGb = $commitBytes / 1GB
        Say ("  engine build: {0}m{1:D2}s | {2} | RSS {3:N1} GB | commit {4:N1} GB" -f $mm, $ss, $phase, $rssGb, $commitGb)
    }
    if ($proc.ExitCode -ne 0) {
        throw "Command failed with exit code $($proc.ExitCode): $Exe $($ArgList -join ' ')"
    }
}

function Build-Engine {
    Unpack-Image
    New-Item -ItemType Directory -Force -Path (Join-Path $Root "out"), (Join-Path $Root ".dist\.cache") | Out-Null
    $ek = Get-EngineKey
    $ekFile = Join-Path $Root ".dist\.cache\engine.key"
    $dllPath = Join-Path $Root "out\vamptap_engine.dll"
    $libPath = Join-Path $Root "out\vamptap_engine.lib"
    $dllLibPath = Join-Path $Root "out\vamptap_engine.dll.lib"
    if ((Test-Path $dllPath) -and ((Test-Path $libPath) -or (Test-Path $dllLibPath)) -and (Test-Path $ekFile) -and ((Get-Content -Raw $ekFile).Trim() -eq $ek)) {
        Say "[engine] up to date (out\vamptap_engine.dll)"
        return
    }
    Say "[engine] staging .engine..."
    Stage-Engine
    $rk = Get-RtKey
    $rkFile = Join-Path $Root ".dist\.cache\rt.key"
    if (-not (Test-Path $rkFile) -or ((Get-Content -Raw $rkFile).Trim() -ne $rk)) {
        Reset-EngineK2Cache
    }

    $ramGb = [math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
    if (-not $env:BLOOD_QUERY_CACHE_MB) {
        if ($ramGb -ge 24) { $env:BLOOD_QUERY_CACHE_MB = "4096" }
        elseif ($ramGb -ge 12) { $env:BLOOD_QUERY_CACHE_MB = "1024" }
        else { $env:BLOOD_QUERY_CACHE_MB = "256" }
    }
    if (-not $env:BLOOD_JOBS) {
        if ($ramGb -lt 12) { $env:BLOOD_JOBS = "1" }
        elseif ($ramGb -lt 24) { $env:BLOOD_JOBS = "2" }
    }

    $usePgo = ($env:VT_NO_PGO -ne "1") -and (Unpack-Pgo)
    $buildArgs = @("build", "vamptap_engine", "--emit", "cdylib", "--opt", "2", "--rt-prefix", "vt_eng")
    if ($usePgo) {
        $buildArgs += @("--pgo", "use=$(Join-Path $Root 'port\profile.profdata')")
    } else {
        Say "[engine] building without --pgo"
    }
    $buildArgs += @("-o", $dllPath)

    $jobsLabel = if ($env:BLOOD_JOBS) { $env:BLOOD_JOBS } else { "auto" }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Say "[engine] building out\vamptap_engine.dll (RAM=${ramGb}GB, BLOOD_QUERY_CACHE_MB=$($env:BLOOD_QUERY_CACHE_MB), BLOOD_JOBS=$jobsLabel, PGO=$(if ($usePgo) {'on'} else {'off'}))..."
    Run-EngineWithProgress $BloodExe $buildArgs (Join-Path $Root ".engine") $sw
    $sw.Stop()
    Say ("[engine] done in {0}m{1:D2}s" -f [int][math]::Floor($sw.Elapsed.TotalMinutes), $sw.Elapsed.Seconds)
    Set-Content -Path $ekFile -Value $ek
    Set-Content -Path $rkFile -Value $rk
}

function Get-WindowsLibEnv([string]$OutDir) {
    if ($env:LIB) {
        if ($env:LIB -like "*$OutDir*") { return $env:LIB }
        return "$OutDir;$env:LIB"
    }
    $dirs = New-Object System.Collections.Generic.List[string]
    $dirs.Add($OutDir)
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Select-Object -First 1)
        if ($vsPath) {
            $msvcDir = Get-ChildItem (Join-Path $vsPath "VC\Tools\MSVC") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($msvcDir) {
                $mlib = Join-Path $msvcDir.FullName "lib\x64"
                if (Test-Path $mlib) { $dirs.Add($mlib) }
            }
        }
    }
    $kitsLib = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib"
    if (Test-Path $kitsLib) {
        $verDir = Get-ChildItem $kitsLib -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if ($verDir) {
            foreach ($sub in @("um\x64", "ucrt\x64")) {
                $p = Join-Path $verDir.FullName $sub
                if (Test-Path $p) { $dirs.Add($p) }
            }
        }
    }
    return ($dirs -join ";")
}

function Build-Dumpcap([bool]$DevMode = $false) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root "out") | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Say "[dumpcap] building out\vamptap-dumpcap.exe..."
    $outDir = Join-Path $Root "out"
    $prevLibPath = $env:LIBRARY_PATH
    $prevLib = $env:LIB
    $env:LIBRARY_PATH = if ($prevLibPath) { "$outDir;$prevLibPath" } else { $outDir }
    $env:LIB = Get-WindowsLibEnv $outDir
    try {
        $argsList = if ($DevMode) {
            @("build", "vamptap_dumpcap.main", "--dev", "--symbols", "-o", (Join-Path $outDir "vamptap-dumpcap.exe"))
        } else {
            @("build", "vamptap_dumpcap.main", "--opt", "2", "-o", (Join-Path $outDir "vamptap-dumpcap.exe"))
        }
        Run-Checked $BloodExe $argsList (Join-Path $Root "pkg\dumpcap")
    } finally {
        $env:LIBRARY_PATH = $prevLibPath
        $env:LIB = $prevLib
    }
    $sw.Stop()
    Say ("[dumpcap] done in {0}m{1:D2}s" -f [int][math]::Floor($sw.Elapsed.TotalMinutes), $sw.Elapsed.Seconds)
}

function Make-Snapshot {
    if ($env:VT_NO_SNAPSHOT -eq "1") { return }
    $exe = Join-Path $Root "out\vamptap.exe"
    $img = Join-Path $Root "share\vamptap\image.bin"
    if (-not (Test-Path $exe) -or -not (Test-Path $img)) { return }

    New-Item -ItemType Directory -Force -Path (Join-Path $Root ".dist\.cache") | Out-Null
    $snapPath = Join-Path $Root "share\vamptap\epan.snap"
    $skeyFile = Join-Path $Root ".dist\.cache\snap.key"
    $py = @'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
ek = os.path.join(root, ".dist", ".cache", "engine.key")
if os.path.exists(ek): h.update(open(ek, "rb").read().strip() + b"\n")
for rel in ("share/vamptap/image.bin", "out/vamptap.exe"):
    p = os.path.join(root, rel)
    if os.path.exists(p):
        st = os.stat(p)
        h.update(f"{rel}:{st.st_size}:{int(st.st_mtime)}\n".encode())
for sub in ("dtds", "diameter", "radius", "wimaxasncp", "tpncp", "trdp", "json", "protobuf"):
    d = os.path.join(root, "share", "vamptap", sub)
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                st = os.stat(p)
                h.update(f"{sub}/{fn}:{st.st_size}:{int(st.st_mtime)}\n".encode())
print(h.hexdigest()[:24])
'@
    $skey = ($py | & $PythonExe - $Root).Trim()
    if ((Test-Path $snapPath) -and (Test-Path $skeyFile) -and ((Get-Content -Raw $skeyFile).Trim() -eq $skey)) {
        Say "[snapshot] up to date (share\vamptap\epan.snap)"
        return
    }
    Say "[snapshot] building share\vamptap\epan.snap..."
    $snapTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("vt-snap-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path "$snapTmp\home", "$snapTmp\tmp", "$snapTmp\config", "$snapTmp\data" | Out-Null
    try {
        # Copy share/vamptap data excluding image.bin* and epan.snap
        Get-ChildItem -Path (Join-Path $Root "share\vamptap") | Where-Object {
            $_.Name -notlike "image.bin*" -and $_.Name -ne "epan.snap" -and $_.Name -notlike "*.part"
        } | ForEach-Object {
            Copy-Item -Recurse -Force $_.FullName (Join-Path "$snapTmp\data" $_.Name)
        }
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exe
        $psi.Arguments = "--make-snapshot `"$snapPath`""
        $psi.WorkingDirectory = "$snapTmp\home"
        $psi.UseShellExecute = $false
        $psi.EnvironmentVariables["HOME"] = "$snapTmp\home"
        $psi.EnvironmentVariables["USERPROFILE"] = "$snapTmp\home"
        $psi.EnvironmentVariables["TEMP"] = "$snapTmp\tmp"
        $psi.EnvironmentVariables["TMP"] = "$snapTmp\tmp"
        $psi.EnvironmentVariables["WIRESHARK_CONFIG_DIR"] = "$snapTmp\config"
        $psi.EnvironmentVariables["WIRESHARK_DATA_DIR"] = "$snapTmp\data"
        $psi.EnvironmentVariables["VAMPTAP_SHARE"] = (Join-Path $Root "share\vamptap")
        $psi.EnvironmentVariables["PATH"] = "$(Join-Path $Root 'out');$env:SystemRoot\System32;$env:SystemRoot"
        $proc = [System.Diagnostics.Process]::Start($psi)
        if (-not $proc.WaitForExit(180000)) {
            try { $proc.Kill() } catch {}
            throw "Snapshot generation timed out after 180s"
        }
        if ($proc.ExitCode -ne 0) { throw "Snapshot generation failed with exit code $($proc.ExitCode)" }
        Set-Content -Path $skeyFile -Value $skey
        Say "[snapshot] done (share\vamptap\epan.snap)"
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $snapTmp
    }
}

function Build-All([bool]$DevMode = $false) {
    Build-Engine
    $outDir = Join-Path $Root "out"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Say "[gui] building out\vamptap.exe..."
    $prevLibPath = $env:LIBRARY_PATH
    $prevLib = $env:LIB
    $env:LIBRARY_PATH = if ($prevLibPath) { "$outDir;$prevLibPath" } else { $outDir }
    $env:LIB = Get-WindowsLibEnv $outDir
    try {
        $guiArgs = if ($DevMode) {
            @("build", "vamptap.main", "--dev", "--symbols", "-o", (Join-Path $outDir "vamptap.exe"))
        } else {
            @("build", "vamptap.main", "--opt", "2", "-o", (Join-Path $outDir "vamptap.exe"))
        }
        Run-Checked $BloodExe $guiArgs $Root
    } finally {
        $env:LIBRARY_PATH = $prevLibPath
        $env:LIB = $prevLib
    }
    $sw.Stop()
    Say ("[gui] done in {0}m{1:D2}s" -f [int][math]::Floor($sw.Elapsed.TotalMinutes), $sw.Elapsed.Seconds)
    Build-Dumpcap $DevMode
    if (-not $DevMode) { Make-Snapshot }
}

function Build-Shim([string]$OutPath) {
    $clang = Find-Tool @($env:BLOOD_CC, "clang", "C:\Program Files\LLVM\bin\clang.exe")
    if (-not $clang) { throw "clang.exe is required to compile packaging\windows\shim.c" }
    $src = Join-Path $Root "packaging\windows\shim.c"
    Say "[pack] compiling Windows trampoline shim..."
    Run-Checked $clang @("-Os", "-std=c23", "-DWIN32_LEAN_AND_MEAN", "-DNOMINMAX", "-DUNICODE", "-D_UNICODE", $src, "-o", $OutPath)
}

function Find-InnoSetup {
    return Find-Tool @(
        $env:INNO_ISCC,
        "ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
    )
}

function Build-Installer([string]$StageRoot, [string]$Version) {
    $iscc = Find-InnoSetup
    if (-not $iscc) {
        if ($env:VT_REQUIRE_INSTALLER -eq "1") {
            throw "Inno Setup compiler (ISCC.exe) not found and VT_REQUIRE_INSTALLER=1"
        }
        Say "[pack] ISCC.exe not found; skipping Windows setup .exe (install Inno Setup 6 to build it)"
        return
    }
    $iss = Join-Path $Root "packaging\windows\vampire-tap.iss"
    $distDir = Join-Path $Root "dist"
    $baseName = "vamptap-$Version-windows-x86_64-setup"
    $exePath = Join-Path $distDir "$baseName.exe"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    if (Test-Path $exePath) { Remove-Item -Force $exePath }
    Say "[pack] building Windows installer dist\$baseName.exe..."
    Run-Checked $iscc @(
        "/Qp",
        "/DMyAppVersion=$Version",
        "/DMyRepoRoot=$Root",
        "/DMySourceDir=$StageRoot",
        "/DMyOutputDir=$distDir",
        "/DMyOutputBase=$baseName",
        $iss
    ) $Root
    if (-not (Test-Path $exePath)) { throw "Inno Setup did not produce $exePath" }
    $sha = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path "$exePath.sha256" -Value "$sha  $baseName.exe"
    Write-Host "dist\$baseName.exe"
}

function Pack-Release {
    Unpack-Image
    $pkgTxt = Get-Content -Raw (Join-Path $Root "package.blood")
    $m = [regex]::Match($pkgTxt, '(?m)^\s*version:\s*"([^"]+)"')
    $version = if ($m.Success) { $m.Groups[1].Value } else { "0.2.0" }
    $name = "vamptap-$version-windows-x86_64"
    $distDir = Join-Path $Root "dist"
    $stageRoot = Join-Path $Root ".dist\$name"
    New-Item -ItemType Directory -Force -Path $distDir, (Join-Path $Root ".dist\.cache") | Out-Null
    if (Test-Path $stageRoot) { Remove-Item -Recurse -Force $stageRoot }
    New-Item -ItemType Directory -Force -Path "$stageRoot\bin", "$stageRoot\libexec\extcap", "$stageRoot\share\vamptap" | Out-Null

    Copy-Item -Force (Join-Path $Root "out\vamptap.exe") "$stageRoot\bin\vamptap.exe"
    Copy-Item -Force (Join-Path $Root "out\vamptap-dumpcap.exe") "$stageRoot\bin\vamptap-dumpcap.exe"
    Copy-Item -Force (Join-Path $Root "out\vamptap_engine.dll") "$stageRoot\bin\vamptap_engine.dll"

    $shimExe = Join-Path $Root ".dist\.cache\shim.exe"
    Build-Shim $shimExe
    foreach ($tool in $Links) {
        Copy-Item -Force $shimExe "$stageRoot\bin\$tool.exe"
    }
    Copy-Item -Force $shimExe "$stageRoot\bin\dumpcap.exe"
    foreach ($catcher in $Catchers) {
        Copy-Item -Force $shimExe "$stageRoot\libexec\extcap\$catcher.exe"
    }

    Get-ChildItem -Path (Join-Path $Root "share\vamptap") | Where-Object {
        $_.Name -ne "image.bin.gz" -and $_.Name -notlike "*.part"
    } | ForEach-Object {
        Copy-Item -Recurse -Force $_.FullName (Join-Path "$stageRoot\share\vamptap" $_.Name)
    }
    $ico = Join-Path $Root "assets\windows\vamptap.ico"
    if (Test-Path $ico) { Copy-Item -Force $ico "$stageRoot\share\vamptap\vamptap.ico" }

    foreach ($doc in @("README.md", "LICENSE", "THIRD_PARTY_LICENSES.md")) {
        if (Test-Path (Join-Path $Root $doc)) { Copy-Item -Force (Join-Path $Root $doc) "$stageRoot\$doc" }
    }
    if (Test-Path (Join-Path $Root "LICENSES")) {
        Copy-Item -Recurse -Force (Join-Path $Root "LICENSES") "$stageRoot\LICENSES"
    }

    $zipPath = Join-Path $distDir "$name.zip"
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path $stageRoot -DestinationPath $zipPath -CompressionLevel Optimal
    $sha = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path "$zipPath.sha256" -Value "$sha  $name.zip"
    Write-Host "dist\$name.zip"

    Build-Installer $stageRoot $version
}

switch ($Command) {
    "build" { Build-All $false }
    "dev" { Build-All $true }
    "engine" { Build-Engine }
    "engine-key" { Write-Output (Get-EngineKey) }
    "stage-engine" { Stage-Engine; Say "[engine] staged .engine\" }
    "stage-engine-test" { Stage-EngineTest; Say "[engine-test] staged .dist\.engine-test\" }
    "dumpcap" { Build-Engine; Build-Dumpcap $false }
    "snapshot" { Unpack-Image; Make-Snapshot }
    "pgo-check" {
        if (Unpack-Pgo) { Say "[pgo] verified port\profile.profdata" }
        else { throw "[pgo] failed to verify port\profile.profdata" }
    }
    "test" {
        Build-Engine
        $outDir = Join-Path $Root "out"
        $env:PATH = "$outDir;$env:PATH"
        $env:LIBRARY_PATH = if ($env:LIBRARY_PATH) { "$outDir;$env:LIBRARY_PATH" } else { $outDir }
        $env:LIB = Get-WindowsLibEnv $outDir
        Run-Checked $BloodExe (@("test") + $ExtraArgs) $Root
    }
    "test-engine" {
        Stage-EngineTest
        Run-Checked $BloodExe (@("test") + $ExtraArgs) (Join-Path $Root ".dist\.engine-test")
    }
    "pack" { Pack-Release }
    "installer" {
        $pkgTxt = Get-Content -Raw (Join-Path $Root "package.blood")
        $m = [regex]::Match($pkgTxt, '(?m)^\s*version:\s*"([^"]+)"')
        $version = if ($m.Success) { $m.Groups[1].Value } else { "0.2.2" }
        $stageRoot = Join-Path $Root ".dist\vamptap-$version-windows-x86_64"
        if (-not (Test-Path (Join-Path $stageRoot "bin\vamptap.exe"))) {
            Pack-Release
        } else {
            Build-Installer $stageRoot $version
        }
    }
    "dist" { Build-All $false; Pack-Release }
    default {
        Write-Host "Usage: .\make.ps1 [build|dev|engine|dumpcap|snapshot|stage-engine|stage-engine-test|test|test-engine|pgo-check|pack|installer|dist]"
        exit 2
    }
}
