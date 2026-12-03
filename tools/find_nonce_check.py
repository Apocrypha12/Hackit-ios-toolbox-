#!/usr/bin/env python3
"""Locate the activation-nonce rejection and emit a patch table.

Finds the error string, its code xrefs, then the conditional branches inside
the containing function that jump to the error load. Each candidate becomes an
op that replaces the branch with NOP (1f2003d5), forcing fall-through.

Emits a plist for `tr4mpass patch-apply`, plus a readable listing so you can
review each candidate before trusting it.
"""
import argparse, json, plistlib, subprocess, sys
from pathlib import Path

NOP = bytes.fromhex("1f2003d5")
COND_TYPES = {"cjmp", "cbz", "cbnz", "tbz", "tbnz"}


def r2(binary: Path, cmd: str) -> str:
    p = subprocess.run(["r2", "-A", "-q", "-e", "scr.color=0", "-e", "anal.timeout=180", "-c", cmd, str(binary)],
                       capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"r2 failed: {p.stderr.strip()}")
    return p.stdout


def r2_json(binary: Path, cmd: str):
    out = r2(binary, f"{cmd}j").strip()
    try:
        return json.loads(out) if out else []
    except json.JSONDecodeError:
        return []


def find_string(binary: Path, needle: str):
    for s in r2_json(binary, f"izz~{needle}"):
        if needle in s.get("string", ""):
            return s["vaddr"], s["string"]
    return None, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", type=Path)
    ap.add_argument("--build", required=True)
    ap.add_argument("--product", default="unknown")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--needle", default="Invalid activation nonce")
    ap.add_argument("--limit", type=int, default=12)
    a = ap.parse_args()

    data = a.binary.read_bytes()
    vaddr, text = find_string(a.binary, a.needle)
    if vaddr is None:
        sys.exit(f"string not found: {a.needle!r}")
    print(f"string @ 0x{vaddr:x}: {text!r}")

    xrefs = r2_json(a.binary, f"axt @ 0x{vaddr:x}")
    if not xrefs:
        sys.exit("no xrefs — string may be reached via a table; inspect manually")

    ops = []
    for ref in xrefs:
        func = ref.get("fcn_addr")
        if func is None:
            continue
        print(f"\nfunction 0x{func:x} (ref 0x{ref['from']:x})")
        for ins in r2_json(a.binary, f"pdf @ 0x{func:x}"):
            if ins.get("type") not in COND_TYPES:
                continue
            if ins.get("jump") != vaddr:
                continue
            off = ins["offset"]
            print(f"  candidate 0x{off:x}  {ins['opcode']:<10} {ins.get('disasm','')}")
            ops.append({"offset": off, "expect": data[off:off + 4], "asm": ins.get("disasm", "")})
            if len(ops) >= a.limit:
                break
        if len(ops) >= a.limit:
            break

    if not ops:
        sys.exit("no conditional branch targets the error load")

    listing = a.out.with_suffix(".asm.txt")
    listing.write_text("\n".join(f"0x{o['offset']:x}\t{o['asm']}" for o in ops) + "\n")
    print(f"\n{len(ops)} candidate(s) -> {listing}")

    a.out.write_bytes(plistlib.dumps({
        "Build": a.build,
        "Product": a.product,
        "Description": f"force fall-through at {a.needle!r} (auto)",
        "Patches": [{
            "Offset": o["offset"],
            "Expect": o["expect"].hex(),
            "Replace": NOP.hex(),
        } for o in ops],
    }))
    print(f"table -> {a.out}")

    for o in ops:
        print(f"apply-check: tr4mpass patch-apply --target {a.binary} "
              f"--build {a.build} --dry-run   # after trimming to 0x{o['offset']:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
