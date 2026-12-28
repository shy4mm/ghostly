# GhostCluely — Windows Build, Test & Remaining Work Guide

This document covers how to finish building the GhostCluely stack from
`GHOSTCLUELY_PLAN.md`, how to verify it in a Windows x64 environment, and what
is still left to implement. The portable and Windows-gated code was checked on
Linux with unit tests/Clippy; **the full Windows build, driver load and runtime
behavior still need to be verified on Windows**.

Implementation map:

| Area | Files |
| :--- | :--- |
| PE parser, relocations, imports | `src-tauri/src/ghost/pe.rs` |
| Reflective manual mapper | `src-tauri/src/ghost/loader.rs` |
| Process hollowing + host selector | `src-tauri/src/ghost/injector.rs` |
| DKOM driver control (SCM + IOCTL) | `src-tauri/src/ghost/kernel.rs` |
| Polymorphic x64 stub/encryption | `src-tauri/src/ghost/poly.rs` |
| Base64 payload vault (registry/file) | `src-tauri/src/ghost/vault.rs` |
| Embedded resource bundle | `src-tauri/src/ghost/bundle.rs` |
| Tauri commands | `src-tauri/src/ghost/commands.rs` |
| WDK kernel driver | `src-tauri/ghost-kernel/ghost_driver.c`, `ghost_driver.vcxproj`, `README.md` |
| Settings UI panel | `src/windows/SettingsDrawer.svelte` (Settings → Stealth & Keys → Ghost OS) |

---

## 1. Current status vs. the plan

| Plan item | Status | Notes |
| :--- | :--- | :--- |
| 1.1 Core logic in Rust/C++ | Mostly already true | OpenCluely is Rust and `opencluely_lib` builds as `cdylib`/`staticlib`/`rlib`. Full single-blob PIC extraction is not done. |
| 1.2 Dependency flattening / static linking | Partial | Release profile uses thin LTO, one codegen unit and stripped symbols. The OS libraries are still dynamically linked like a normal Windows app. |
| 1.3 Resource embedding | Done | `bundle.rs` packs/encrypts named resources (`GHSTBND1` header + FNV-1a check) and embeds `assets/default-config.json` via `include_bytes!`. |
| 2.1 Custom PE parser | Done | DOS/NT/optional headers, sections, DIR64/HIGHLOW/HIGH relocations, imports (names + ordinals), PE32/PE32+. |
| 2.2 Manual mapping | Done for x64 PE32+ | `VirtualAlloc` → map sections → apply relocations → resolve IAT → copy → section protections → `DllMain(DLL_PROCESS_ATTACH)`; unload calls `DLL_PROCESS_DETACH` and frees. TLS callbacks and load config are not processed yet. |
| 2.3 Registry/WMI Base64 storage | Registry done, WMI not | Windows uses `HKCU\Software\GhostCluely\Vault` via `advapi32`; non-Windows falls back to `%TEMP%\ghostcluely-vault`. The plan allowed registry **or** WMI. |
| 3.1 Target selector | Done | Allowlist: `explorer.exe`, `svchost.exe`, `taskhostw.exe`; enumerates running instances via `CreateToolhelp32Snapshot`. |
| 3.2 Process hollowing | Done for x64 PE32+ | Creates host suspended → reads PEB → `NtUnmapViewOfSection` → `VirtualAllocEx` → `WriteProcessMemory` → relocates/imports → updates PEB image base → `SetThreadContext` (`Rip`) → `ResumeThread`. Imports are resolved in the injector process (see limitations). |
| 4.1 Kernel driver | Source/project done; untested | `ghost_driver.c` + WDK `.vcxproj`. Must be built and tested on Windows. |
| 4.2 DKOM `ActiveProcessLinks` unlink | Implemented; offsets unverified | Default offsets `0x440` (UniqueProcessId) / `0x448` (ActiveProcessLinks), overridable at compile time. Restores list entries on unload. |
| 4.3 Optional `NtQuerySystemInformation` hook | Intentionally skipped | Unlinking from `ActiveProcessLinks` already removes the process from `NtQuerySystemInformation(SystemProcessInformation)` results. Only add a hook if a specific tool still finds the process; use a real trampoline, not a naive patch. |
| 5.1 Junk code insertion | Done | Random NOP sequences, `mov r,r`, `xchg r,r` between stub instructions. |
| 5.2 Register swapping | Done | Per-seed register pool shuffled for pointer/counter/key/temp; random junk registers. |
| 5.3 Encryption wrapper | Done for raw x64 payloads + bundles | Per-deployment xorshift64 keystream; stub decrypts in place and jumps. Not yet integrated as an encrypted-PE → decrypt → map pipeline. |

Automated checks already passing on Linux (before Windows work):
`cargo test` (22 Ghost tests, including executing generated polymorphic stubs in
memory), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`,
`npm run check`, 60 Vitest tests, `npm run build`.

---

## 2. Windows prerequisites

Use a **throwaway Windows 10/11 x64 VM** (Hyper-V, VMware, VirtualBox) with a
snapshot before driver or injection testing. These mechanisms are explicitly
stealth/evasion tooling and Windows Defender/EDR may flag or block them.

- **OS:** Windows 10 22H2 or Windows 11 22H2+ x64 (test driver on your exact build).
- **Node.js 22+ / npm.**
- **Rust (MSVC):**
  ```powershell
  rustup default stable-x86_64-pc-windows-msvc
  ```
- **Visual Studio 2022 Build Tools:** "Desktop development with C++", Windows
  10/11 SDK, CMake, Ninja. Use the **x64 Native Tools Command Prompt** or a
  Developer PowerShell for manual `cl` builds.
- **LLVM/libclang:** required by `whisper-rs-sys` bindgen:
  ```powershell
  $env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
  ```
- **WDK for Windows 10/11** (matching SDK) + Visual Studio WDK extension, for
  `ghost_driver.vcxproj`.
- **WebView2 Runtime** (ships with Windows 11; installer handles Windows 10).
- Helpful debugging tools: WinDbg, Process Explorer, Process Monitor, Sysinternals `sc` is built in.

For the driver tests enable test signing (admin, then reboot):
```powershell
bcdedit /set testsigning on
```

---

## 3. Build and check the app

```powershell
git clone <your-repo-url> OpenCluely
cd OpenCluely
# if working from the development branch:
# git checkout ghost-os

npm ci
npm run check
npm test
npm run build

cd src-tauri
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cd ..

# Live dev
npm run tauri dev
```

Unsigned NSIS build (release CI normally signs updater artifacts):

```powershell
$env:GGML_NATIVE = "OFF"
$env:GGML_AVX512 = "OFF"
npx tauri build --bundles nsis -c '{"bundle":{"createUpdaterArtifacts":false}}'
```

Output: `src-tauri\target\release\bundle\nsis\OpenCluely_<version>_x64-setup.exe`.

Expected first-time work on Windows: any MSVC-only compile warnings/errors in
the Ghost modules (`pe/loader/injector/kernel/vault`). The code was type-checked
via a cfg-flipped Linux build, not yet with the real Windows SDK.

---

## 4. Build the kernel driver

1. Open `src-tauri\ghost-kernel\ghost_driver.vcxproj` in Visual Studio 2022
   with the WDK installed. If the project toolset doesn't load, create an
   **Empty WDM Driver** project, add `ghost_driver.c`, and name the target
   `GhostCluely`.
2. Select **Release | x64** → Build → `x64\Release\GhostCluely.sys`.
3. Verify `EPROCESS` offsets on your exact Windows build with WinDbg:
   ```
   dt nt!_EPROCESS UniqueProcessId ActiveProcessLinks
   ```
   The defaults in `ghost_driver.c` are `0x440` / `0x448`. Override in
   **C/C++ → Preprocessor → Preprocessor Definitions**:
   ```
   GHOST_EPROCESS_UNIQUE_PROCESS_ID_OFFSET=0x...
   GHOST_EPROCESS_ACTIVE_PROCESS_LINKS_OFFSET=0x...
   ```
4. Test signing (VM only). Open an elevated **x64 Native Tools Command Prompt**
   and either use Visual Studio's driver signing settings or sign manually.
   With a test certificate:
   ```powershell
   # Example using a self-signed cert created by PowerShell:
   $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=GhostCluelyTest" -CertStoreLocation Cert:\CurrentUser\My
   Export-Certificate -Cert $cert -FilePath GhostCluelyTest.cer
   Import-Certificate -FilePath GhostCluelyTest.cer -CertStoreLocation Cert:\LocalMachine\Root
   Import-Certificate -FilePath GhostCluelyTest.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
   & "${env:ProgramFiles(x86)}\Windows Kits\10\bin\<sdk-version>\x64\signtool.exe" sign /v /fd SHA256 /sha1 $cert.Thumbprint /t http://timestamp.digicert.com x64\Release\GhostCluely.sys
   ```
   (Adjust the `signtool.exe` SDK version path.)
5. Install from the Ghost panel (`Install` with the `.sys` path) or manually:
   ```powershell
   Copy-Item .\x64\Release\GhostCluely.sys "$env:SystemRoot\System32\drivers\GhostCluely.sys"
   sc.exe create GhostCluely type= kernel binPath= "$env:SystemRoot\System32\drivers\GhostCluely.sys" start= demand
   sc.exe start GhostCluely
   ```
   The driver exposes `\Device\GhostCluely` / `\DosDevices\GhostCluely`; user-mode
   sends `IOCTL_GHOST_HIDE_PROCESS` (`0x00222000`) with a `ULONG` PID.

---

## 5. Ghost panel and commands

Open **Settings (`Ctrl+,`) → Stealth & Keys → Ghost OS · Undetectable Stack**.
Click **Refresh** to load `ghost_status`, running hosts and driver status.

| UI control | Tauri command | Behavior |
| :--- | :--- | :--- |
| Mutate x64 payload | `ghost_mutate_x64(payloadB64, seed?, junkDensity?)` | x64 stub + encrypted payload; returns Base64 blob and register/seed info |
| Plan PE map | `ghost_plan_map(peB64)` | Parses PE and reports image base/size, sections, relocations, imports |
| Download blob | — (browser) | Saves the mutated blob as `ghost-payload.bin` |
| Store / Load / Delete in vault | `ghost_vault_store(name, blobB64)`, `ghost_vault_load(name)`, `ghost_vault_delete(name)` | Windows: `HKCU\Software\GhostCluely\Vault` `REG_SZ` Base64; else temp-dir file |
| Hollow host | `ghost_hollow_process(payloadB64, targetProcess?)` | Creates suspended allowlisted host, hollows it with the selected PE, resumes it |
| Reflective load PE / Unload | `ghost_reflective_load(peB64)`, `ghost_unload_modules()` | Manual maps x64 PE32+ into OpenCluely’s process; Unload detaches and frees |
| Driver Install / Start / Stop / Uninstall | `ghost_kernel_install(driverPath)`, `ghost_kernel_start()`, `ghost_kernel_stop()`, `ghost_kernel_uninstall()` | Wraps `sc.exe` + copies `.sys` to `System32\drivers` |
| Hide PID (DKOM) | `ghost_kernel_hide_process(pid)` | Opens `\\.\GhostCluely`, sends PID to driver |
| Status | `ghost_status()`, `ghost_kernel_status()`, `ghost_list_host_processes()` | Capabilities, driver/device state, running allowlisted hosts |

There is no raw `ghost_polymorph` execution endpoint in the app: the panel
generates/downloads/stores blobs and uses PE files for loader/hollow actions.
That keeps the polymorphic engine testable without accidentally running an
arbitrary blob inside the OpenCluely process.

---

## 6. Building benign test artifacts

All test artifacts below are harmless local programs for a VM.

### 6.1 Raw x64 payload for Mutate

The polymorphic engine wraps raw x64 code (the stub decrypts it in place and
jumps to it). A minimal smoke input (returns `42` if executed):

```powershell
[IO.File]::WriteAllBytes("$PWD\payload-return42.bin", [byte[]](0xB8,0x2A,0x00,0x00,0x00,0xC3))
```

For the UI test, choose this file → **Mutate x64 payload** → verify the blob
information and **Download blob** works. The blob starts with `f3 0f 1e fa`
(ENDBR64) followed by the generated stub; the payload bytes are encrypted.
To execute-verify on Windows, add the Windows unit test described in §8.

### 6.2 Benign DLL for the reflective loader

`testdll.cpp`:

```cpp
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE h = CreateFileA("C:\\ghost-test-dll.log", FILE_APPEND_DATA,
            FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(h, "DllMain attached\r\n", 18, &written, nullptr);
            CloseHandle(h);
        }
    }
    return TRUE;
}
```

Build in **x64 Native Tools Command Prompt**:

```powershell
cl /nologo /LD /MT testdll.cpp /Fe:testdll.dll
```

Panel test: select `testdll.dll` → **Plan PE map** (verify 1 section/imports) →
**Reflective load PE** → confirm `C:\ghost-test-dll.log` gets a line → **Unload**.
With Process Explorer, OpenCluely’s module list should not show `testdll.dll`
(manual mapping allocates private pages instead of calling `LoadLibrary`).

### 6.3 Benign EXE for process hollowing

`hollow-payload.cpp`:

```cpp
#include <windows.h>
#include <stdio.h>

int wmain() {
    HANDLE h = CreateFileA("C:\\ghost-hollow.log", FILE_APPEND_DATA,
        FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        const char *msg = "hollow payload running\r\n";
        DWORD written = 0;
        WriteFile(h, msg, (DWORD)strlen(msg), &written, nullptr);
        CloseHandle(h);
    }
    Sleep(60000);
    return 0;
}
```

Build:

```powershell
cl /nologo /MT /O2 hollow-payload.cpp /Fe:hollow-payload.exe
```

The payload must be x64 PE32+ (`dumpbin /headers hollow-payload.exe | findstr machine`).
In the panel: select `hollow-payload.exe` → choose host `taskhostw.exe` or
`svchost.exe` (see note below) → **Hollow host** → read the report
(`PID`, `TID`, `base`, `entry`, `image size`) → verify `C:\ghost-hollow.log`
appears and the new process stays alive.

> `explorer.exe` has single-instance behavior and may exit when resumed; prefer
> `taskhostw.exe` / `svchost.exe` for first tests, or adjust
> `DEFAULT_HOST_TARGETS` in `injector.rs` while testing. The hollow call always
> creates a new suspended instance of the selected host.

---

## 7. Windows test checklist

### Level 0 — automated, no admin
- [ ] `npm run check` → 0 errors.
- [ ] `npm test` → 60 tests pass.
- [ ] `npm run build`.
- [ ] `cargo fmt --all --check`.
- [ ] `cargo clippy --all-targets -- -D warnings`.
- [ ] `cargo test --locked` → 22 Ghost tests pass (portable tests).
- [ ] Build the full app on Windows; fix any Windows-only compile issues.
- [ ] Optional: add/run the Windows polymorphic-stub execution test (§8).

### Level 1 — UI, no admin
- [ ] Launch dev build; open Settings → Stealth & Keys → Ghost OS.
- [ ] `ghost_status` shows Windows as ready for reflective loader, hollowing,
      kernel driver; vault backend = `Windows Registry (HKCU)`.
- [ ] Vault: store `payload-return42.bin` as `test1`; check
      `reg query HKCU\Software\GhostCluely\Vault`; load it back and compare bytes;
      delete it and re-check.
- [ ] Mutate: generate a blob from `payload-return42.bin`; download it; verify
      it is longer than input, begins with `f3 0f 1e fa`, and two runs produce
      different blobs (different seeds).
- [ ] Plan PE map on `C:\Windows\System32\notepad.exe` and `testdll.dll`; verify
      image size/base, section/relocation/import counts are sane.
- [ ] Reflective load `testdll.dll`; verify `C:\ghost-test-dll.log`; Unload
      without crash.

### Level 2 — driver, admin, test-signing VM
- [ ] Build `GhostCluely.sys`; sign for test signing; install/start via panel or `sc.exe`.
- [ ] `ghost_kernel_status` reports installed/running/device open.
- [ ] Start a benign process (`notepad.exe`), get its PID, click **Hide PID**.
- [ ] Confirm the process is gone from `tasklist /FI "PID eq <pid>"` and
      `NtQuerySystemInformation` viewers (Task Manager details), while the
      Notepad window/process is still alive.
- [ ] Stop/uninstall driver (or unload): process should reappear if it is still
      alive; no BSOD.
- [ ] Confirm PID 0/4 are rejected and two identical hide requests are idempotent.
- [ ] Snapshot the VM before testing and restore afterwards.

### Level 3 — hollowing, VM
- [ ] Follow §6.3; verify report fields and `C:\ghost-hollow.log`.
- [ ] Confirm the new host PID is alive with the original image path name
      (Task Manager/Process Explorer shows the host name, not `hollow-payload.exe`).
- [ ] (If testing with an x64 PE that imports beyond `kernel32`, e.g. `user32.dll`,
      check the known limitation in §8.)
- [ ] Terminate the hollowed process; ensure no leftover handles.

### Cleanup
- [ ] `ghost_unload_modules`; stop/uninstall the driver; `sc.exe delete GhostCluely`.
- [ ] Remove `C:\Windows\System32\drivers\GhostCluely.sys`, test logs, registry
      vault values, test DLL/EXE/payload files.
- [ ] `bcdedit /set testsigning off`, reboot.

---

## 8. Remaining work

Prioritized list for finishing the plan:

- [ ] **P0 — Windows smoke build.** Compile the full Tauri app + `opencluely_lib`
      with MSVC. Fix any Windows-only issues (re-export of `resolve_imports` /
      `section_protection`, `#[link]` libraries, etc.).
- [ ] **P0 — Windows test for the polymorphic stub.** Add a
      `#[cfg(all(test, target_os = "windows", target_arch = "x86_64"))]` test in
      `poly.rs` that `VirtualAlloc`s RWX memory, copies the blob for payload
      `B8 2A 00 00 00 C3`, calls it, and asserts `42` (mirrors the Linux test).
- [ ] **P0 — Driver validation.** Verify the `EPROCESS` offsets on your exact
      Windows build. Consider runtime offset detection or per-build macros.
      Test unload/restore and the edge case where a hidden process exits while
      hidden (currently can destabilize the process list).
- [ ] **P1 — Loader completeness.** Add TLS callback invocation and
      load-config/exception-directory handling to `loader.rs`; test with a DLL
      that has a `.CRT$XLB` TLS callback. (Not required by the original plan,
      but needed for many real DLLs.)
- [ ] **P1 — Encrypted bundle → loader pipeline.** Wire
      `bundle::unpack_bundle` / payload decryption into
      `ghost_reflective_load` (accept an encrypted bundle, decrypt in memory,
      then map the PE). Today `load` and `bundle` are independent pieces.
- [ ] **P1 — Remote import resolution for hollowing.** `resolve_imports`
      resolves IAT entries using the injecting process’s module bases. System
      DLL bases are usually shared per boot, but for robustness resolve import
      addresses inside the target (or load modules remotely) before resuming.
- [ ] **P2 — Phase 1 completion.** Decide whether to build a single static PIC
      core for the automation logic and flatten runtime DLL deps; move remaining
      assets into the embedded bundle.
- [ ] **P2 — Optional Phase 4.3.** Only if required, implement an
      `NtQuerySystemInformation` inline hook with a proper trampoline and
      PatchGuard considerations. DKOM currently covers the system process list.
- [ ] **P2 — Vault/UI polish.** Optional WMI vault backend (plan allowed
      registry **or** WMI); persist Ghost settings/last paths; show explicit
      confirmation dialogs for injection/driver actions.
- [ ] **P3 — CI.** Add a `windows-latest` job for frontend checks/tests,
      `cargo clippy`, `cargo test`, and (separately, if desired) driver build
      with WDK. Keep runtime injection/driver tests out of public CI; run them
      in a local VM only.

---

## 9. Known limitations and risks

- Windows-only x64 for reflection/hollowing/DKOM. 32-bit images and macOS/Linux
  receive “unsupported” errors for those layers. The polymorphic engine and
  vault/bundle/PE-parser work cross-platform.
- Manual mapping does not process TLS callbacks, load config, or forwarded
  exports yet. It resolves imports with `LoadLibraryA`/`GetProcAddress`.
- Runtime DLL bases are assumed reachable at the same addresses across the
  injecting and target process (common for system DLLs, but not a hard guarantee).
- `GhostCluely.sys` offsets are build-specific; wrong offsets can bugcheck the
  kernel. Never test on a non-VM machine. Unlinking a process that exits while
  hidden is a known DKOM risk.
- Driver signing/secure boot: use only in a test-signing VM or with a certificate
  you control.
- Anti-virus/EDR may detect manual mapping, process hollowing, and the driver;
  add exclusions only inside the test VM.
- The app changes are additive; existing OpenCluely features were not modified.
  Rebuild and reinstall the app (the installed 2.1.0 binary does not contain the
  Ghost stack yet).
- Full Tauri compilation was not run in the Linux environment used to write the
  code; the Windows build/test steps above are the required verification.
