# Comprehensive Architecture & Empirical Research Blueprint: iOS Hacktivation & Research Toolkit

> [!WARNING]
> **CRITICAL REALITY ALIGNMENT (POST-iOS 26.2 LAB VERIFICATION)**
> Empirical testing on physical hardware (iPad8,10 A12Z, iOS 26.3, UDID `00008027-001C484C3A62802E`) demonstrates that **Path B on iOS 26.2+ is currently a diagnostic probe only, with ZERO working record-injection capability**.
> Every activation injection variant on booted iOS 26.2+ fails with `Code -1: Invalid activation nonce`.
> Furthermore, the nonce check executes **prior** to certificate validation—rendering downstream components like FDR-LOCAL key signing, cert extractors, and ECDSA record verification completely inactive until the nonce gate is opened or bypassed.

---

## 1. Executive Summary & Lab Grounding

The iOS Hacktivation Toolkit is a dual-tier security research and device management framework for Linux and macOS. Rather than claiming universal activation bypass across all Apple devices, the codebase reflects two distinct technical realities:

1. **Path A (A6–A11 BootROM Exploitation via checkm8 / limera1n)**:
   - Capable of true arbitrary code execution before OS boot.
   - Requires snapshot-aware APFS management (sealed rootfs snapshot removal) and AMFI boot-arg controls (`amfi_get_out_of_my_way=1`).
   - Hardware-gated: Requires precise chip-generation pre-flight checks (e.g., A10/A11 SEP passcode wipes, 32-bit Haywire branches, limera1n handling).
2. **Path B (A12+ Arm64e & iOS 26.2+ Identity / Lockdown Probe)**:
   - **Current State**: Non-destructive telemetry, session capture, and handshake probing.
   - **The Nonce Gate**: `mobileactivationd` strictly gates activation on an ephemeral 21-byte `HandshakeRequestMessage` / `CollectionBlob` exchange. On locked devices, the local FairPlay DRM engine refuses to establish a valid session, returning `Code -1: Invalid activation nonce`.
   - **Research Pivot**: Shifting away from attacking `mobileactivationd` on booted devices toward the **`restored_external` DFU restore path** (where 25 persistent lockdownd flags like `allow-hactivation` and `FDRSkipSealing` are actually parsed by the restore ramdisk).

---

## 2. High-Level Architecture & Reality Matrix

```
┌────────────────────────────────────────────────────────────────────────┐
│                   Desktop User Interface (Tkinter)                     │
│                        bin/hackit-gui (Python 3)                       │
│  Threaded background runner (queue.Queue marshalling + safe process group)
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Invokes & streams output
┌───────────────────────────────────▼────────────────────────────────────┐
│                       CLI & Automation Suite                           │
│                 hackit (Core Unified Dispatcher)                       │
│ ┌──────────────────────┬──────────────────────┬──────────────────────┐ │
│ │ Device Profiling     │ Bootchain & DFU      │ Activation & Probe   │ │
│ │ - hackit-profile     │ - hackit-checkra1n   │ - hackit-bypass-hello│ │
│ │ - hackit-device      │ - hackit-palera1n    │ - hackit-ticket      │ │
│ │ - hackit-health      │ - hackit-ramdisk     │ - hackit-mdm         │ │
│ ├──────────────────────┼──────────────────────┼──────────────────────┤ │
│ │ Firmware & Restore   │ Forensics & Triage   │ Diagnostics & Net    │ │
│ │ - hackit-firmware    │ - hackit-forensics   │ - hackit-live        │ │
│ │ - hackit-downgrade   │ - hackit-mvt         │ - hackit-monitor     │ │
│ │ - idevicerestore     │ - hackit-keychain    │ - hackit-proxy       │ │
│ └──────────────────────┴──────────────────────┴──────────────────────┘ │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Low-level execution
┌───────────────────────────────────▼────────────────────────────────────┐
│                    Low-Level Engine: tr4mpass (C99)                    │
│                                                                        │
│   ┌──────────────────────────────────┬─────────────────────────────┐   │
│   │   Path A: BootROM Exploitation   │   Path B: Protocol Probe    │   │
│   │   (A6 - A11 Hardware)            │   (A12+ / iOS 26.2+ Status) │   │
│   ├──────────────────────────────────┼─────────────────────────────┤   │
│   │ • Pre-flight gate:               │ • Reads 6 surviving cmds    │   │
│   │   - A5/A5X (limera1n)            │ • IngestBody JSON extractor │   │
│   │   - A6/A7 (32-bit Haywire)       │ • Capture-replay harness    │   │
│   │   - A10/A11 SEP passcode check   │ • ⚠️ INJECTION BLOCKED:      │   │
│   │ • checkm8 heap spray & ROP       │   Nonce check fails (-1)    │   │
│   │ • Bootchain staging (iBSS/iBEC)  │   before certificate or     │   │
│   │ • SSH ramdisk mounting:          │   ECDSA validation occurs.  │   │
│   │   - APFS snapshot purge on rootfs│ • Strategic Pivot:          │   │
│   │   - disk0s1s2 data mount         │   restored_external restore │   │
│   │   - mobileactivationd backup/mod │   TSS MITM & hacktivation   │   │
│   └──────────────────────────────────┴─────────────────────────────┘   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ System communication
┌───────────────────────────────────▼────────────────────────────────────┐
│                         Hardware / Protocol Layer                      │
│   libusb-1.0 │ libimobiledevice │ libirecovery │ libusbmuxd │ OpenSSL  │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Deep-Dive: Native Engine & Realities (`tr4mpass`)

### 3.1. Hardware Matrix & SoC Classification
The chip database (`include/device/chip_db.h`, `src/device/chip_db.c`) and pre-flight logic must properly segment hardware capabilities:

| SoC Generation | CPID | Architecture | Hardware Vector | Exploitation Pipeline |
| :--- | :--- | :--- | :--- | :--- |
| **A5 / A5X** | `0x8942`, `0x8945` | armv7 (32-bit) | limera1n (USB DFU) | Legacy bootloader payload (not checkm8). |
| **A6 / A6X** | `0x8950`, `0x8955` | armv7s (32-bit) | checkm8 (Haywire) | 32-bit execution payload. |
| **A7 / A8 / A8X** | `0x8960`, `0x7000`, `0x7001` | arm64 | checkm8 | Standard checkm8 USB heap spray & ROP. |
| **A9 / A9X** | `0x8000`, `0x8001`, `0x8003` | arm64 | checkm8 | S8000/S8001/S8003 heap alignment. |
| **A10 / A11** | `0x8010`, `0x8011`, `0x8015` | arm64 | checkm8 + SEP barrier | **Pre-flight wipe required**: On iOS >= 14, if a passcode was ever set, user data cannot decrypt under DFU boot (SEP Blackbird patch). Requires full erase first. |
| **A12 – A17 / M-Series** | `0x8020`+ | arm64e | **Patched in Silicon** | BootROM secure. No unsigned bootchain. Confined to lockdown protocol probe or restore-path interception. |

#### Pre-Flight Hardware Gate Implementation (`path_a_preflight.c`)
```c
enum pa_verdict {
    PA_OK = 0,
    PA_NEEDS_ERASE = 1,     /* A10/A11 + iOS>=14 + prior passcode */
    PA_32BIT = 2,           /* Haywire payload required */
    PA_LIMERA1N = 3,        /* A5/A5X legacy */
    PA_PATH_B = 4,          /* No bootrom vector (A12+) */
};

int pa_preflight(const struct chip_db_entry *e, uint32_t ios_major, int passcode_ever_set)
{
    switch (e->cpid) {
    case 0x8942: case 0x8945: 
        return PA_LIMERA1N;
    case 0x8947: case 0x8950: case 0x8955: 
        return PA_32BIT;
    case 0x8960: case 0x8965:
    case 0x7000: case 0x7001:
    case 0x8000: case 0x8001: case 0x8003:
        return PA_OK;
    case 0x8010: case 0x8011: case 0x8015:
        if (ios_major >= 14 && passcode_ever_set) {
            log_warn("A10/A11 iOS>=%u with prior passcode: data will not decrypt under DFU boot. Erase first.", ios_major);
            return PA_NEEDS_ERASE;
        }
        return PA_OK;
    default:
        return (e->cpid >= 0x8020) ? PA_PATH_B : -1;
    }
}
```

### 3.2. Path A: RootFS Sealed Snapshots & Ramdisk Mechanics
Modifying `/usr/libexec/mobileactivationd` or injecting records over an SSH ramdisk on iOS 15+ APFS devices requires strict snapshot handling:
1. **Sealed Rootfs Snapshot Purge**: APFS mounts root from a read-only sealed snapshot. If you simply mount `/dev/disk0s1s1` read-write, iBoot re-mounts the original sealed snapshot on the next boot, discarding your changes. The snapshot must be explicitly destroyed:
   ```sh
   apfs_snapshot delete_all /dev/disk0s1s1 2>/dev/null || true
   mount -o rw,noatime /dev/disk0s1s1 /mnt1
   ```
2. **Data Partition Mounting**: Activation records, tickets, and preference caches do **not** live on the root volume; they live on `/dev/disk0s1s2` (`/mnt2/var/mobile/Library/Preferences/com.apple.mobileactivationd.plist`).
3. **AMFI Bypass Flag**: Host-side recovery arguments must inject `amfi_get_out_of_my_way=1` via `irecv_setenv` prior to booting the patched root filesystem.

---

## 4. The iOS 26.2+ Protocol Barrier & The Nonce Problem

### 4.1. Command Surface Enumeration (1,800+ Commands Tested)
Apple fundamentally refactored `mobileactivationd` in iOS 26.2. All legacy factory activation endpoints were completely removed.

**Removed on iOS 26.2+:**
- `CreateTunnel1FactoryActivationInfoRequest`
- `CreateFactoryActivationInfoRequest`
- `HandleFactoryActivationInfoRequest`
- `FactoryActivateRequest`

**The Exact 6 Surviving Commands:**
1. `GetActivationStateRequest` -- Returns "Unactivated".
2. `CreateTunnel1SessionInfoRequest` -- Returns `CollectionBlob` (~26 KB) and `HandshakeRequestMessage` (21 B).
3. `CreateActivationInfoRequest` -- Fails locally (DRM session locked).
4. `HandleActivationInfoRequest` -- Validates activation nonce, returns `-1`.
5. `HandleActivationInfoWithSessionRequest` -- Validates session headers and nonce, returns `-1`.
6. `DeactivateRequest` -- Responds with `{}` (noop when unactivated; exists for clearing active session records).

### 4.2. Why Cert Validation and ECDSA Signing Are Currently Downstream
Testing confirmed that feeding FDR-LOCAL signed records, host-key certificates, or escrow bag tokens to `HandleActivationInfoRequest` produces the exact same failure:
```
Code -1: Invalid activation nonce
```
**Conclusion:** `mobileactivationd` evaluates the FairPlay DRM session nonce **before** parsing or verifying certificate chains. Any code in `src/activation/cert_extract.c` or `src/activation/signer.c` is sitting behind an impassable gate until the nonce problem is resolved.

### 4.3. The Nonce Barrier: Falsification & Byte-Fidelity Harness
The 21-byte `HandshakeRequestMessage` and the `ActivationRandomness` inside the activation request must maintain bit-level fidelity. Round-tripping binary plists through high-level libraries (e.g. Python's `plistlib` or `pymobiledevice3`) often re-encodes `<data>` blobs, base64 strings, or dictionary orders. If Apple's daemon detects byte divergence, it returns `Invalid input` / `Code -1`.

To definitively prove whether the barrier is an actual cryptographic policy or a byte-fidelity bug:
```python
# byte_fidelity_harness.py — Zero re-serialization between capture and device delivery
import plistlib, hashlib, pathlib

CAP = pathlib.Path("captures")
CAP.mkdir(exist_ok=True)

def record_raw_exchange(tag: str, raw_bytes: bytes) -> pathlib.Path:
    p = CAP / f"{tag}.bin"
    p.write_bytes(raw_bytes)
    print(f"Captured {tag}: {len(raw_bytes)} bytes, SHA256={hashlib.sha256(raw_bytes).hexdigest()[:16]}")
    return p

def verify_fidelity(captured: bytes, reemitted: bytes) -> bool:
    a, b = plistlib.loads(captured), plistlib.loads(reemitted)
    if a != b:
        for k in set(a) | set(b):
            if a.get(k) != b.get(k):
                print(f"[!] Divergence detected in key: {k}")
        return False
    return True
```

---

## 5. Strategic Pivot: Restore-Path Interception (`restored_external`)

### 5.1. The Negative Lockdownd Result
Empirical testing verified that setting 25 lockdownd flags (including `allow-hactivation=True`, `DisableHactivation=True`, `FDRSkipSealing=True`, and `IsProtoDevice=True`) persisted across reboots but had **zero effect** on a booted device. `mobileactivationd` on a running OS queries SEP/AKS state, completely ignoring lockdownd keys.

### 5.2. Why `restored_external` is the Highest-Yield Attack Surface
Those exact flags are actively parsed by **`restored_external`** during DFU restore flows:
- `restored_external` manages device provisioning and communicates with Apple's TSS signing server.
- Unlike Albert HTTPS traffic (which is protected by strict certificate pinning on the booted OS), `idevicerestore` allows pointing the TSS client to an arbitrary local URL (`--server`).
- By intercepting TSS ticket issuing and pairing it with a modified restore ramdisk, an operator can exercise `DisableHactivation` and `FDRSkipSealing` in the only environment where Apple's code actually consults them.

---

## 6. CLI Toolchain & Desktop GUI Specifications

### 6.1. CLI Tool Inventory (`bin/`)
- **`hackit`**: Central unified command dispatcher.
- **`hackit-profile`**: Extracts ECID, UDID, Serial, IMEI, baseband status, and battery telemetry.
- **`hackit-device` & `hackit-device-fingerprint`**: Hardware validation and serial canaries.
- **`hackit-checkra1n-binary` / `hackit-palera1n` / `hackit-dopamine`**: Automated jailbreak runners.
- **`hackit-ramdisk` & `hackit-ramdisk-generator`**: Ramdisk staging and bootchain builder.
- **`hackit-ticket`**: Activation record dump and local re-application tool.
- **`hackit-keychain`**: Extracts accessible keychain items on jailbroken/unlocked devices.
- **`hackit-forensics` & `hackit-mvt`**: Device triage, syslog extraction, and mobile verification.
- **`hackit-mdm` & `hackit-mdm-remove`**: MDM payload inspection and profile unbinding.

### 6.2. Desktop GUI Hardening (`hackit-gui`)
To ensure robust multi-threading and prevent orphaned processes or corrupted settings:
1. **Thread Marshalling**: Worker threads push command output lines into a thread-safe `queue.Queue`. The Tkinter UI drains the queue every 100ms using `root.after(100, drain)` to update the `ScrolledText` widget safely.
2. **Subprocess Isolation**: Subprocesses are launched with `start_new_session=True`. On window destruction, `os.killpg(os.getpgid(proc.pid), signal.SIGTERM)` is invoked to cleanly terminate child processes and avoid orphaning root jailbreak operations.
3. **Atomic Settings Persistence**: Geometry and UI preferences are written to a temporary file first (`ui.json.tmp`) and committed via `os.replace()` to prevent JSON corruption on power loss or abnormal exit.
4. **Credential Redaction**: Secrets such as `FairPlayKeyData` and `AccountToken` are masked by default (`[REDACTED]`) in the GUI log stream unless an explicit `--show-secrets` toggle is active.

---

## 7. Testing Architecture: Eliminating False Green Suites

### 7.1. Hardware-Independent Suite (`tests/run_tests`)
Validates algorithmic parsers and lookup logic (58 tests passing).
- `test_parsing.c`: DFU serial parsing and device attributes.
- `test_chip_db.c`: SoC capability tables and CPID classification.
- `test_bypass_probe.c`: Probe state machine validation.
- `test_constants.c`: Memory alignment and exploit parameters.
- `test_env_config.c`: Environment variable fallback logic.

### 7.2. Mock Suite Refactor: Capture-Replay Mode
A major weakness in legacy mock testing was that `mock_libcurl` and `test_path_b_e2e.c` simulated Albert by returning successful activation receipts, creating a false-green test suite while physical 26.3 devices rejected all payloads.

**The Fix:**
- Implement a **Capture-Replay Mock Mode** for Path B.
- Feed real captured `HandshakeRequestMessage` / `CollectionBlob` buffers into the mock.
- Assert that the activation state reflects the real-world daemon response (`Code -1: Invalid activation nonce`).
- Maintain a **CPID Timing Race Matrix** in `tests/mocks/` to model checkm8 USB heap spray race conditions realistically rather than relying purely on deterministic stubs.

---

## 8. Prioritized Research Roadmap

1. **Phase 1: Binary Firmware Diff (`mobileactivationd` 26.1 vs 26.3)**:
   - Perform side-by-side Ghidra/IDA decompilation of `mobileactivationd` across builds.
   - Map the exact call-site where the DRM session nonce is validated against `CollectionBlob`.
2. **Phase 2: Byte-Fidelity Harness & Nonce Falsification**:
   - Run raw capture-and-replay tests on physical A12+ hardware to definitively falsify parsing/serialization artifacts.
3. **Phase 3: `restored_external` DFU Restore Pipeline**:
   - Build a custom `idevicerestore` testbed pointing TSS to a local signing oracle to evaluate `DisableHactivation` and `FDRSkipSealing` during restore.
4. **Phase 4: tr4mpass Snapshot-Aware Patching & Pre-flight Gate**:
   - Merge `pa_preflight` SoC checks and APFS snapshot purge routines into the native engine.
5. **Phase 5: Capture-Replay Mock Integration & GUI Queue Marshalling**:
   - Align automated test outcomes directly with empirical lab findings.
