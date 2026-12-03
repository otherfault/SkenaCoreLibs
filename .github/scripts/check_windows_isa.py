#!/usr/bin/env python3
"""Reject Windows x64 archives that need instructions newer than AVX.

The Windows SDK is compiled with /arch:SSE2 so it can run on older x64
CPUs (for example an Ivy Bridge i3-3217U, which has AVX but no AVX2/BMI2).
A few libraries ship runtime-dispatched SIMD kernels; those are allowed:

  * Skia:  src/opts/*_ml3.obj (AVX2), *_ml4.obj (AVX-512), and the
           skcms AVX2/AVX-512 transform units. They are only called after
           SkOpts/skcms CPU feature detection.
  * Box2D: contact_solver_w8.obj is /arch:AVX2, gated by b2HasAVX2().
  * SDL3:  blitters named *AVX2* are selected through SDL_HasAVX2_REAL().

Everything else (including all generic Skia, FreeType, QuickJS and SQLite
code) must stay within the x86-64 baseline.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

# VEX/EVEX instructions. A handful of non-AVX instructions also start with
# 'v' (virtualization and the verr/verw system instructions).
NOT_AVX = {
    "verr",
    "verw",
    "vmcall",
    "vmclear",
    "vmfunc",
    "vmlaunch",
    "vmload",
    "vmmcall",
    "vmptrld",
    "vmptrst",
    "vmread",
    "vmresume",
    "vmrun",
    "vmsave",
    "vmwrite",
    "vmxoff",
    "vmxon",
}

# BMI1/BMI2/ABM/LZCNT and other post-Ivy-Bridge scalar instructions.
POST_BASELINE = {
    "adcx",
    "adox",
    "andn",
    "bextr",
    "blsi",
    "blsmsk",
    "blsr",
    "bzhi",
    "lzcnt",
    "mulx",
    "pdep",
    "pext",
    "rdseed",
    "rorx",
    "sarx",
    "shlx",
    "shrx",
    "tzcnt",
}

MEMBER_RE = re.compile(r"^[^(]+\((.+)\):\s+file format")
SECTION_RE = re.compile(r"^Disassembly of section")
FUNC_RE = re.compile(r"^[0-9a-fA-F]+ <(.+)>:$")
INSN_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s+([a-z][a-z0-9_.]*)")

REQUIRED = (
    "SDL3-static.lib",
    "box2d.lib",
    "freetype2.lib",
    "qjs.lib",
    "skia.lib",
    "sqlite3.lib",
)

SKIA_GL_STARTUP = re.compile(
    r"(?:^|/)gpu\.(?:GrGLUtil|GrGLExtensions|GrGLAssemble[^/]*)\.obj$"
)

# Set in main(); read by scan().
OBJDUMP = ""


def find_objdump() -> str:
    for name in (
        "llvm-objdump",
        "llvm-objdump-20",
        "llvm-objdump-19",
        "llvm-objdump-18",
        "llvm-objdump-17",
        "llvm-objdump-16",
    ):
        path = shutil.which(name)
        if path:
            return path
    sys.exit("error: llvm-objdump not found; install the llvm package")


def forbidden(mnemonic: str) -> bool:
    m = mnemonic.lower()
    if m in NOT_AVX:
        return False
    if m in POST_BASELINE:
        return True
    # Every AVX/AVX2/AVX-512/FMA instruction starts with 'v'. This is
    # deliberately stricter than "AVX2 only": the generic code is built for
    # SSE2, so any VEX/EVEX encoding outside a dispatch unit is suspicious.
    return m.startswith("v")


def runtime_dispatched(lib: str, member: str, func: str | None) -> bool:
    norm = member.replace("\\", "/")
    if lib == "sdl3-static.lib":
        # SDL selects these through SDL_HasAVX2_REAL(); the function name is
        # the only reliable marker because SDL_TARGETING() is empty on MSVC.
        return bool(func and "avx" in func.lower())
    if lib == "box2d.lib":
        return norm.endswith("/contact_solver_w8.obj") or norm == "contact_solver_w8.obj"
    if lib == "skia.lib":
        if re.search(r"_ml[34]\.obj$", norm):
            return True
        if re.search(r"skcms_Transform(?:Hsw|Skx)\.obj$", norm):
            return True
    return False


def scan(path: str) -> tuple[list[tuple[str, str | None, str]], set[str], int]:
    lib = os.path.basename(path).lower()
    proc = subprocess.Popen(
        [OBJDUMP, "-d", "--no-show-raw-insn", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    )
    assert proc.stdout is not None

    member: str | None = None
    func: str | None = None
    violations: list[tuple[str, str | None, str]] = []
    members: set[str] = set()
    stopped_early = False
    try:
        for line in proc.stdout:
            m = MEMBER_RE.match(line)
            if m:
                member = m.group(1)
                func = None
                members.add(member.replace("\\", "/"))
                continue
            if SECTION_RE.match(line):
                func = None
                continue
            m = FUNC_RE.match(line)
            if m:
                name = m.group(1)
                # MSVC emits $LNxx / .Lxx labels inside a function; keep the
                # enclosing public symbol for attribution.
                if not (name.startswith("$") or name.startswith(".")):
                    func = name
                continue
            m = INSN_RE.match(line)
            if not m:
                continue
            mnemonic = m.group(1)
            if not forbidden(mnemonic):
                continue
            if runtime_dispatched(lib, member or "", func):
                continue
            violations.append((member or "<unknown>", func, mnemonic))
            if len(violations) >= 40:
                stopped_early = True
                break
    finally:
        proc.stdout.close()
        rc = proc.wait()

    if rc != 0 and not stopped_early:
        sys.exit(f"error: failed to disassemble {path} (llvm-objdump exit {rc})")
    return violations, members, rc


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <sdk-lib-dir>")

    global OBJDUMP
    OBJDUMP = find_objdump()
    lib_dir = sys.argv[1]
    if not os.path.isdir(lib_dir):
        sys.exit(f"error: {lib_dir} is not a directory")

    libs = tuple(
        name.strip()
        for name in os.environ.get("SKENA_ISA_LIBS", ",".join(REQUIRED)).split(",")
        if name.strip()
    )
    missing = [name for name in libs if not os.path.isfile(os.path.join(lib_dir, name))]
    if missing:
        if os.environ.get("SKENA_ISA_ALLOW_MISSING") != "1":
            for name in missing:
                print(f"::error::Missing {name} in {lib_dir}")
            return 1
        for name in missing:
            print(f"::notice::Skipping missing {name} in {lib_dir}")
        libs = tuple(name for name in libs if name not in missing)

    failed = False
    skia_members: set[str] = set()
    for name in libs:
        path = os.path.join(lib_dir, name)
        violations, members, _ = scan(path)
        if name == "skia.lib":
            skia_members = members

        if violations:
            failed = True
            print(f"::error::{name} requires instructions newer than AVX outside runtime-dispatched code")
            for member, func, mnemonic in violations:
                where = f"{member}"
                if func:
                    where += f" ({func})"
                print(f"::notice::{name}: {where}: {mnemonic}")
        else:
            print(f"{name}: baseline-safe")

    # The GL context startup path is not runtime-dispatched. Keep an explicit
    # check so a future allowlist cannot accidentally cover it. Only assert
    # presence after the full scan succeeded (a failed scan stops early).
    if not failed and "skia.lib" in libs:
        gl = sorted(m for m in skia_members if SKIA_GL_STARTUP.search(m))
        if not gl:
            print("::error::Could not locate the Skia GL startup objects in skia.lib")
            failed = True
        else:
            print(f"Skia GL startup objects checked: {len(gl)}")

    if failed:
        print("Windows ISA check FAILED")
        return 1
    print("Windows ISA check passed: only runtime-dispatched SIMD uses AVX")
    return 0


if __name__ == "__main__":
    sys.exit(main())
