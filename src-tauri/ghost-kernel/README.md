# GhostCluely Kernel Driver (Phase 4)

`ghost_driver.c` is a WDM kernel-mode driver for Windows 10/11 x64 that performs
DKOM (`ActiveProcessLinks` unlinking) to hide a process from the system process
list. Unlinked entries are restored when the driver unloads.

## Build

Requires **Visual Studio 2022** and the **Windows Driver Kit (WDK)** with the
"Desktop development with C++" workload.

1. Open `ghost_driver.vcxproj` in Visual Studio (or open the folder and select
   the project). If your WDK install does not load the project toolset, create
   an **Empty WDM Driver** project, replace the source with `ghost_driver.c`
   and set the target name to `GhostCluely`.
2. Select `Release | x64` and **Build**.
3. The output is `x64\Release\GhostCluely.sys`.

`EPROCESS` field offsets are build-specific. The defaults target Windows 10
22H2 / Windows 11 22H2 x64:

| Field | Default |
| :--- | :--- |
| `UniqueProcessId` | `0x440` |
| `ActiveProcessLinks` | `0x448` |

Verify on your exact build with WinDbg:

```
dt nt!_EPROCESS UniqueProcessId ActiveProcessLinks
```

and override at build time if needed:

```
GHOST_EPROCESS_UNIQUE_PROCESS_ID_OFFSET=0x...
GHOST_EPROCESS_ACTIVE_PROCESS_LINKS_OFFSET=0x...
```

(Add them under **C/C++ -> Preprocessor -> Preprocessor Definitions**, or
`/DGHOST_EPROCESS_UNIQUE_PROCESS_ID_OFFSET=0x...` for a manual `cl` build.)

## Install and use

OpenCluely manages installation through its Ghost panel, or from an elevated
prompt:

```powershell
Copy-Item .\x64\Release\GhostCluely.sys "$env:SystemRoot\System32\drivers\GhostCluely.sys"
sc.exe create GhostCluely type= kernel binPath= "$env:SystemRoot\System32\drivers\GhostCluely.sys" start= demand
sc.exe start GhostCluely
```

Then from the Ghost panel (or `ghost_kernel_hide_process`), pass a PID to hide.
The user-mode side opens `\\.\GhostCluely` and sends
`IOCTL_GHOST_HIDE_PROCESS` (`0x00222000`) with a `ULONG` PID.

```powershell
sc.exe stop GhostCluely
sc.exe delete GhostCluely
```

Stopping/unloading restores every hidden process. Hiding the pagefile-backed
System/Idle processes (PID 0/4) is rejected by both user-mode and the driver.
Because the driver was not test-signed, use a test-signing-enabled VM or a
signing certificate you trust; do not load it on a production machine without
understanding the risk that unlinking a process which exits while hidden can
crash the kernel.
