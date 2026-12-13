# Recovery and backup research — Redragon M910-KS / Sino Wealth BY24G

**Device:** Redragon M910-KS Ranger Lite / Sino Wealth BY24G, VID `258a:002f` (dongle) and `258a:002e` (wired), firmware `2876`, chip variant `BY1064` / internal `Aly8948` / driver class `CDrvBY24G`.
**Date:** 2026-12-13.
**Scope:** Read-only static analysis and web research. **No command was sent to the device; the vendor app was not run; nothing was installed; no commit or branch was created.** The write path (`0x12`/`0x22`/`0x32` matrix, `0x30` macro, `0x92` PSD) remains gated.
**Checkout note:** the working tree is on `linux/config-backup-viewer`; `issue-9/restore-trace` contains the #9 recovery docs. This report was written without switching branches.

---

## Bottom line

**There is no validated Windows-free recovery or reset path for this device on the available evidence.** The honest answer is **no**. A bad matrix/macro write is at present a scare or a brick: whether the write commits to flash or RAM is still unknown, there is no spare device, and no Linux-native way to restore the device has been established.

What *is* established:

- The **general block** (DPI levels, report rate, LED mode table) is readable and backs up cleanly with `tools/config_backup.py`. That is a **rollback baseline**, not a full restore point.
- The **key matrix** (`0x12`/`0x22`/`0x32`) and **macro** (`0x30`) are **write-only on the device**. The vendor app writes them and never reads them back; an independent Linux RE implementation (dragonize) says the same. The 520-byte `0x11`/`0x21`/`0x31` reply carries only the 146-byte general block; `[0x9a..0x207]` is not carried by that command and is zero in the captures.
- A **Windows VM with USB passthrough** can plausibly run the vendor app and use its **Export Profile / Import Profile** and macro **Batch Export / Batch Import** commands. That is a **host-side backup**, not Linux recovery. It is also not guaranteed to capture the device's current matrix/macro, because the app never reads those back from the device; an export reflects what the app/profiles database knows, which may be defaults or an older last-write.
- The most credible **Linux-compatible full-backup/full-recovery lead identified** is hardware-level: the Sinowealth 8051 ISP/ICP bootloader (e.g. `0603:1021` for the tested BY8948 mice), plus a D+/D- "disabler" gadget to force the bootloader when firmware will not hand over. The M910-KS is `BY1064`/`Aly8948`/`BY24G`, which is **not** one of the tested `BY8948`/`BY8801` mice. This is a lead, not a validated path; it requires opening/probing the board and a gadget/probe, and even the tool's "read" may write a reset vector/LJMP. Do not attempt it on the daily driver without accepting that risk.

**Practical consequence:** keep the write path closed. Use the general-block backup as a baseline, treat any Windows VM export as a host-side snapshot, and do not consider the device recoverable until a full dump/restore or a validated reset path exists. A spare device remains the cheapest risk reduction.

---

## Definitions used in this report

| Term | Meaning here |
|---|---|
| **Recovery** | Restoring the device to a known-good state after a bad write, failed apply, or brick. It must work without the user being able to simply re-buy the device. |
| **Backup** | Copying the current settings somewhere else so they can be restored later. A backup is not automatically a recovery: restoring it is still a write, and the write path may be the thing that is broken. |
| **Full restore point** | Captures and can restore all relevant state: general block, PSD, key matrix, macro, and any firmware/bootloader state needed. |
| **Partial baseline** | Captures only the general block. Useful for DPI/rate/LED rollback; not enough to restore keybinds or macros. |
| **Linux-native recovery** | Works from Linux without Windows, the vendor GUI, or a VM. This is the project's recovery test. |
| **Windows/VM-dependent recovery** | Requires the vendor Windows app, a Windows VM, or vendor tooling. Useful pragmatically, but **does not count** as Linux recovery for this repo. |
| **Confirmed / Inferred / Unknown** | Confirmed = observed or statically established with direct evidence. Inferred = strong reasoning from static evidence or a close analogue, not directly observed on this device. Unknown = no evidence either way. |

The repo rule is explicit: recovery that depends on Redragon's Windows software does not count as recovery for this Linux project. A Windows VM can still be a pragmatic **backup** tool; it is a different category.

---

## Evidence base and method

- `vendor/gui/app/OemDrv.exe` (2,124,800 bytes), `Lowerdev.dll`, `Cfg.ini`, `Text/en/text.xml`, and the 24 MB `vendor/OemDrv.asm` disassembly.
- `tools/re_pe.py`, `tools/re_cmds.py`, `tools/re_fn.py`, `tools/safety.py`, `tools/config_backup.py`, `tools/sinowealth.py`, `tools/decode_general_block.py`.
- Existing docs: `docs/GUI-ANALYSIS.md` (especially Recovery, Still unknown, Live validation), `docs/PROTOCOL.md`, `docs/SETUP.md`, `docs/BACKUP.md`.
- Captures/backups: `captures/vendor-0x21-dongle.bin`, `backups/20261212T171233Z/`.
- Web research: the official M910-KS manual, Redragon download pages, the Sinowealth ISP/ICP toolchain (sinowisp, sinowealth-fw-disabler), and an independent Linux RE project (dragonize) that implements the same BY24G protocol.

Commands used for verification (all read-only, no hardware):

```text
python3 tools/safety.py                       # PASS: writes blocked, 0x75 unreachable
python3 tools/config_backup.py self-check      # PASS: reads 0x11/0x21/0x31 allowed; writes/0x75 blocked
python3 tools/config_backup.py list            # one backup, complete=False, missing 0x11 and 0x31
python3 tools/re_cmds.py vendor/OemDrv.asm     # 503,866 instructions; 6 SendCmd/GetCmd call sites
```

`tools/safety.py` and `tools/config_backup.py self-check` both pass. The write commands are blocked by construction, and `0x75` is unreachable even with `allow_write=True`.

---

## 1. What the device actually exposes

### 1.1 USB identities and interfaces

| VID:PID | Product | Interfaces | hidraw |
|---|---|---|---|
| `258a:002f` | SINOWEALTH 2.4G Wireless Receiver | 1.0 mouse, 1.1 vendor | `hidraw0`, `hidraw1` |
| `258a:002e` | SINOWEALTH Wired Gaming Mouse | 1.0 mouse, 1.1 vendor | `hidraw4`, `hidraw5` |

Both expose a vendor usage page `0xFF00` interface. The report descriptor declares report IDs `1` (6-byte boot keyboard), `2` (16-byte consumer), `5`/`6`/`7` (7-byte command/short variants), and `8` (519-byte data / 520-byte with report ID). All vendor traffic uses HID **feature** reports (`SET_FEATURE`/`GET_FEATURE`) on the control endpoint, not interrupt pipes.

The vendor app opens three handles — `m_hCmd`, `m_hData`, `m_hNotify` — described as command, bulk-data, and notify channels. This repo's reader uses the command/config channel. The data/notify channels are not decoded; no evidence shows they expose matrix/macro reads.

### 1.2 Command table and direction

Recovered from the vendor app and confirmed where noted. Addresses are in `OemDrv.exe` (`.text`, image base `0x400000`).

| Cmd | Meaning | Direction | App address | Notes |
|---|---|---|---|---|
| `0x01` | general / firmware info | read | `0x40a2f0` / call `0x40a325` | returns firmware `2876` and PSD |
| `0x02` | get/set active profile | read confirmed; write not traced | `0x40a3c0` area | device holds one profile per connection per dragonize |
| `0x11` | get config, profile 1 | read | `0x40a3c0` / call `0x40a41d` | 520-byte reply; general block at `[0x08..0x99]` |
| `0x21` | get config, profile 2 | read | same | the dongle answers this; wired `0x11` also works |
| `0x31` | get config, profile 3 | read | same | stalls on the dongle (`EPIPE`); wired answer not captured in the current backup |
| `0x12` | **set key matrix**, profile 1 | **write** | `0x40a680` / call `0x40a727` | 80-byte matrix, `0x50` length, `0xa5` terminator |
| `0x22` | **set key matrix**, profile 2 | **write** | `0x40a680` | same |
| `0x32` | **set key matrix**, profile 3 | **write** | `0x40a680` | same |
| `0x30` | **set macro** | **write** | `0x40a760` / call `0x40a7fb` | 0x203-byte packet, header `30 02 00` |
| `0x90` | read power / battery | read | `0x40a590` / call `0x40a5cd` | reply byte 2 = link, byte 3 = percent |
| `0x92` | write PSD | **write** | `0x40a4d0` / call `0x40a553` | device signature |
| `0x75` | DFU / bootloader entry | never sent | — | blocked by `tools/safety.py`; no evidence in the app |

The `re_cmds.py` output lists exactly these command-bearing call sites:

```text
0x0040a325  SendCmd  0x01
0x0040a41d  SendCmd  0x11 0x21 0x31
0x0040a553  GetCmd   0x00 0x11 0x21 0x31 0x92
0x0040a5cd  SendCmd  0x90
0x0040a727  GetCmd   0x00 0x12 0x22 0x32 0x50 0xa5
0x0040a7fb  GetCmd   0x30 0x02 0x00
```

The tool's "GetCmd"/"SendCmd" labels are not a read/write distinction; `0x40a150` is the generic packet sender/retry helper. What matters is the command bytes and the app's intent: `0x12`/`0x22`/`0x32` are matrix writes, `0x30` is a macro write, `0x11`/`0x21`/`0x31` are general-block reads, `0x92` is a PSD write, `0x90` is a battery read.

**No `0x75` appears in any SendCmd/GetCmd call site.** The two `0x75` immediates in the disassembly, `0x40804b` and `0x4080e3`, are stores into a larger struct at offsets `0xfc(%esi)` and `0x13c(%esi)` in what looks like a firmware-loader/packet builder. They are data fields, not command bytes. Whether that struct is a firmware-update packet is not established; it is not a DFU command in the app's command path.

### 1.3 What the 520-byte reply contains

The `0x11`/`0x21`/`0x31` reply is 520 bytes: an 8-byte header (`[0x00]` report ID `0x08`, `[0x01]` echoed command, `[0x02..0x07]` zero) followed by the **146-byte general block at `[0x08..0x99]`**. `SetGeneral` copies exactly `0x92` bytes from the buffer. Everything from `[0x9a]` to `[0x207]` is not carried by this command; on the captures it is zero. The key matrix and macro are separate commands and separate payloads:

- Matrix: 80 bytes (`0x50`) in the `0x12`/`0x22`/`0x32` write packet, with `0xa5` at offset `0x57`.
- Macro: a separate `0x203`-byte packet with header `0x30 0x02 0x00`.

The 520-byte general blob is therefore **not** a container for the matrix/macro. It cannot be used to back up keybinds.

### 1.4 The app never reads the matrix or macro back

This is the central finding for the backup question.

- The app's `Apply_24G` sequence is: read current general config (`0x11`/`0x21`/`0x31`), read/write the general block, write PSD (`0x92`), write macro (`0x30`), then write key matrix (`0x12`/`0x22`/`0x32`). It does **not** issue a read for `0x12`/`0x22`/`0x32` or `0x30`.
- The command table has no `GetMatrix` or `GetMacro`; the only matrix/macro command IDs are the write IDs.
- An independent Linux RE implementation (dragonize, `src/sino.rs`) states for the same `CDrvBY24G` builds: "It never reads the key matrix back: here a reply that does not echo the command is ignored and the matrix starts from the Cfg.ini defaults." It also says the mouse's macro buffers are never read back.
- `docs/GUI-ANALYSIS.md` and `docs/BACKUP.md` already record matrix/macro as write-only; the new evidence is the app's call-site pattern plus the independent implementation.

**Caveat:** this is strong static evidence, not a physical proof that the device has no hidden read command. A hidden read that does not echo the command would be indistinguishable from a write by the echo oracle, and the command sweep cannot see writes. But the app's code references only the write IDs, and no read variant is documented. The honest label is "write-only in the vendor protocol; no read path found", not "provably impossible".

---

## 2. Recovery route-by-route

### 2.1 DFU / bootloader (`0x75`)

**What was checked:**

- `tools/safety.py` classifies `0x75` as `DFU` and makes it unreachable by construction, even with `allow_write=True`; it is in neither the sendable read nor write set.
- The vendor app's command table and all six `SendCmd`/`GetCmd` call sites contain no `0x75`. The app never enters DFU.
- `Cfg.ini` line 37: `ShowFWUpdate=0`. The installer contains no firmware image (`vendor/MANIFEST.txt` lists only app DLLs/EXE, text, skins; no `.bin`/`.fw`). `text.xml` has a `Firmware Update` string (`tc_msg8`), so UI code exists, but the UI entry point is disabled for this model.
- The official manual and download pages describe software installation and normal operation, not DFU, a bootloader, or a recovery utility.
- The `0x75` bytes at `0x40804b`/`0x4080e3` are struct fields (`0xfc`, `0x13c`), not command bytes.

**Result:** No app-level or documented DFU path. The device's bootloader behavior and whether `0x75` is a real DFU entry are **unknown**. The absence of `0x75` in the app is reassuring but not proof that the device has no bootloader; the bootloader lives in device firmware, not the host app.

**Confidence:** App-level DFU: confirmed absent. Device `0x75`/bootloader: unknown.

### 2.2 Reset / defaults command

**What was checked:**

- The vendor `Restore` control is traced. Its handler is at `0x432cf1`: it checks the control at `this+0x158c` and command ID `0xef`, shows `tc_msg5` ("Are you sure you want to restore?") through `0x444d58`, then calls `0x441080` to copy a host-side default template into three `0x280`-byte arrays in the profile object, calls `0x433260` to refresh the tabs, and enters the normal progress/apply path (`Apply_24G` via the indirect table at `0x5a1a7c`). It does **not** construct a reset opcode.
- The same template install (`0x441080`) is used by the new-profile path (`0x441120`), so it is the app's default profile template, not a device command.
- **Correction:** the prior GUI-ANALYSIS claim that `tc_reset` does not appear in `text.xml` or the EXE string table is **wrong**. `text.xml` has `<tc_reset>Reset</tc_reset>`, and the EXE embeds the UTF-16 key at file offset `0x19f96c` (VA `0x5a056c`), referenced at `0x429bd2` alongside `tc_restore` (`0x19f954` / VA `0x5a0554`, referenced at `0x429b61`) in function `0x429b03`. That function initializes a list/toolbar with multiple entries, including `tc_restore` at index `14` (`0xe`) and `tc_reset` at index `15` (`0xf`), among others. So a Reset control does exist in the vendor UI.
- The Reset click handler has **not** been traced. No wire-level reset/defaults opcode has been found in the app's command table or disassembly. If the Reset control sends anything to the device, it is not evidenced as a new opcode; it would have to be one of the known writes or a host-side operation. It is not established as a device reset.

**Result:** `Restore` is a host-side template re-apply, not an independent device recovery. A Reset control exists, but its behavior is unknown. No separate wire-level reset/defaults command is known.

**Confidence:** Restore = host-side template re-apply (confirmed). Reset control exists (confirmed). Reset behavior/wire effect: unknown. Reset as a Linux recovery path: not established.

### 2.3 Button-hold / power-cycle sequence

**What was checked:**

- The official M910-KS manual describes a **receiver re-pair** sequence: with the power switch ON, press and hold Left + Middle + Right together until the scroll wheel lights and flashes yellow. That re-pairs the mouse to the 2.4G receiver. It is not described as a factory reset, a defaults restore, or a firmware recovery.
- The manual has no button-hold factory-reset sequence, no test-pad procedure, and no DFU/recovery mode. Its troubleshooting section says to check power, cable, USB port, and surface; it does not mention a reset combo.
- Power-cycling or toggling the power switch (ON/OFF/ECO) may reset volatile radio/state, but there is no evidence it restores keybinds or macros. Whether the configuration lives in flash or RAM is still unknown; if it were RAM-only, a power cycle might reset it, but that is speculative and would also mean the vendor's writes did not persist, which is unlikely.

**Result:** The documented hold is a re-pair, not a config recovery. No validated button-hold/power-cycle factory reset. Power-cycle is not a recovery path on the available evidence.

**Confidence:** Re-pair sequence = confirmed from the manual. Factory reset by button hold/power cycle = not found / unknown.

### 2.4 Physical test pad

**What was checked:**

- The manual and download pages contain no test-pad, pogo-pin, or hardware-recovery procedure.
- No board teardown, schematic, or test-point map is available in the repo or found online.

**Result:** No known physical test pad for this device. **Unknown** whether one exists.

**Hardware lead (not a validated path):** Sinowealth 8051-based HID devices commonly have a bootloader that can expose an ICP/ISP interface. Other Sinowealth mice (Glorious Model O with `BY8948`/`SH68F89`, Trust GXT 960 with `BY8801`/`SH68F881`) are documented by the sinowisp project as readable/writable through a 4 KB ISP bootloader; the `BY8948` bootloader enumerates as `0603:1021`. The M910-KS is `BY1064`/`Aly8948`/`BY24G`; that exact combination is **not** in sinowisp's tested mouse table. If the M910-KS uses a compatible Sinowealth 8051 die and exposes the ISP pins, a full flash dump/restore would be possible with `sinowisp` on Linux, without Windows. The `sinowealth-fw-disabler` project describes forcing the bootloader into ICP mode by injecting a special sequence on USB D+/D- after reset with an Arduino/gadget, for devices whose firmware will not hand over; it notes that some MCUs (e.g. `SH68F881`/`BYK801`) have a bootloader bug, and that a direct JTAG probe may be the only option for a truly bricked device.

**Caveats:** This is hardware-level, requires opening/probing the board (or accessing D+/D- and power pins), a gadget/probe, and carries bricking risk. Even `sinowisp read` may set an LJMP at `firmware_size-5` if not already present, so it is not strictly passive. It is not validated for `BY1064`/`Aly8948`. It is the strongest **Linux-compatible full-backup/full-recovery lead**, but it is not a software recovery path and should not be attempted on the daily driver without a spare or explicit risk acceptance.

**Confidence:** Sinowealth ICP/ISP exists on other devices = confirmed (third-party). Applicable to M910-KS = unknown/unvalidated. Full backup via this route = potential, not demonstrated.

### 2.5 Vendor updater recovery

**What was checked:**

- The installer contains no firmware image and no updater executable; `ShowFWUpdate=0`; `text.xml` has a Firmware Update string but the UI entry is disabled.
- Redragon's download pages list the M910-KS software/manual; no separate firmware updater or recovery image was found in the search.
- The app's firmware-loader-like struct with `0x75` fields is not evidence of a working updater; no firmware file is supplied.

**Result:** No vendor updater recovery available in the analyzed artifacts. If Redragon ships a separate Windows firmware updater/recovery image for this model, it would be a **Windows/VM-dependent** recovery path, not Linux-native, and it is not currently evidenced. It should be checked with Redragon support/official downloads before being treated as a fallback.

**Confidence:** No updater in artifacts = confirmed. External Windows updater = unknown/not found.

### 2.6 Linux-native recovery summary

No Linux-native recovery route is validated. The write path is gated. The general-block backup is a partial baseline, not a recovery. The matrix/macro are not readable. The device's flash/RAM behavior and bootloader are unknown. A spare device is still the cheapest risk reduction, and it is a purchasing decision, not a technical result.

---

## 3. Can the key matrix or macro be read/backed up?

### 3.1 Device-side: no read command found

- `0x12`/`0x22`/`0x32` are matrix writes; `0x30` is a macro write. The app's only matrix/macro command IDs are the write IDs.
- The `0x11`/`0x21`/`0x31` read returns the general block only. `[0x9a..0x207]` is not carried by that command and is zero in the captures. The matrix (80 bytes) and macro (`0x203`-byte packet) are separate.
- The app's `Apply_24G` reads general, writes PSD/macro/matrix; it does not read matrix/macro back. dragonize independently confirms this for the same BY24G builds.
- The data/notify handles (`m_hData`, `m_hNotify`) are not decoded. There is no evidence they expose matrix/macro reads. The 520-byte config report and the command feature report are the known channels.
- The command-support sweep (`0x01..0xFF`) cannot see write commands because they do not echo. It also would not reliably distinguish a hidden non-echoing read from a write. A hidden read command is therefore not logically impossible, but there is no evidence for one, and the app references no read variant. The "read = write + 0x40" pattern noted in dragonize for another family (`0x41`/`0x43` reads) was **not** observed on this device; do not assume it applies.

**Result:** Matrix/macro are write-only in the vendor protocol as far as the evidence shows. No device-side read path found.

### 3.2 Vendor app export/import

The app has profile and macro export/import UI:

- `text.xml`: `tc_msg32` = "Export Profile", `tc_msg33` = "Import Profile"; `tc_macro_msg21` = "Batch Import", `tc_macro_msg22` = "Batch Export".
- The profile context menu is built at `0x42d2ff` with item IDs `0x10a`–`0x10d`: a separator/profile entry, **Export Profile (`0x10c`)**, **Import Profile (`0x10d`)**. The Import command is dispatched at `0x47f4f2` to `0x47f555`; the Export command is not handled by that dispatcher, so the export path is not fully traced.
- The app's profile database is `pro.dct`: 87,240 bytes (`0x154c8`) = 15 slots × 5,816 bytes (`0x16b8`). Each slot has magic `0xfcaa1235`, an in-use flag at `+0x4`, and per-key records with four 32-bit fields (`dwFunID`, `dwMacroID`, `dwParameter`, `stCombo`). The app loads `pro.dct` at `0x4412ee` (reads 0x154c8, walks 15 slots) and saves it at `0x441481` (writes 0x154c8).
- The macro database is `mac.dct`; the app saves it in `0x440bd1`, using macro buffers of `0x1fe` bytes and 10 macros; macro keys carry `70 id mode loops`. `.mck` files are the macro import/export format.

**What this means:**

- The app can plausibly export the host-side profile database, which may include the key matrix and macros **as the app knows them**. If the user previously configured those bindings through the app and they were saved to `pro.dct`/`mac.dct`, an export can back them up.
- The app does **not** read the matrix/macro from the device. Therefore an export cannot be assumed to capture the device's last-written matrix/macro if they were set outside the app, if the app's in-memory/profile copy is stale, or if the app starts from defaults. The export is a snapshot of the app's profile state, not a guaranteed device dump.
- `Import Profile` is a write path. In a Windows VM it could restore a host-side backup, but that is Windows-dependent recovery, not Linux-native, and it should not be the first write on the daily driver. Test it only on a spare, if one is ever available.

**Confidence:** Export/Import Profile commands and `pro.dct`/`mac.dct` data model = confirmed (static strings, menu IDs, file I/O). Exact Export Profile payload/scope = not fully traced; whether it includes matrix/macro is inferred, not confirmed.

### 3.3 Profile file on disk

`pro.dct` and `mac.dct` are host-side files. If a Windows machine or VM has them from a previous session, they can be copied as a host-side backup. They are not on the Linux machine unless the user copies them. They are a viable backup of the app's profile state, but not a device read, and their relationship to the device's last-written matrix/macro is not guaranteed. The slot format and key records are documented in `docs/GUI-ANALYSIS.md`; the macro format is described by dragonize.

### 3.4 Hardware flash dump

A full flash dump via the Sinowealth ICP/ISP bootloader (if accessible) would be the only way to capture the complete device state, including matrix/macro, without relying on the app's host-side database. It is not a passive software read: it may require forcing the bootloader, may set a reset vector/LJMP, and carries bricking risk. It requires physical access and a probe/gadget. If the user is unwilling to open the device, this route is unavailable.

---

## 4. Can the Windows vendor app in a VM export/import the current profile/keybinds?

**Assessment: plausible as a host-side backup, not a complete device backup, and not Linux recovery.**

Why it is plausible:

- The app is Windows-only and is the only known tool that understands the BY24G command set. A VM with USB passthrough can present the dongle/wired device to it.
- The app has Export Profile / Import Profile and macro Batch Export / Batch Import.
- The app can read the general config and write the matrix/macro; it has the profile database (`pro.dct`) and macro database (`mac.dct`) that may contain the user's current keybinds/macros.

Why it is not a complete device backup:

- The app never reads the matrix/macro from the device. Its export reflects the app/profile database, not necessarily the device's last-written matrix/macro. If the current bindings were set outside the app, or the app's profile copy is stale, the export may miss them or contain defaults.
- The export/import handlers are not fully traced; the exact payload (single profile vs full `pro.dct`, whether matrix/macro are included) is not confirmed.
- The app is version 1.0 for firmware `2876`; it may require the wired or 2.4G mode, admin rights, and a specific USB interface. VM USB passthrough must expose the vendor interface, not just the HID mouse interface. The host Linux side may need to release the device from `hidraw`/input; a VM USB filter is required. The repo contains no VM setup or tested passthrough procedure.
- If the device is already in a bad state, the app may not connect; a backup is useless then. A healthy device is assumed.

**Practical test (not performed here, per the no-run rule):**

1. Create a Windows VM with USB passthrough for `258a:002f`/`258a:002e`; ensure the host is not holding the vendor interface exclusively.
2. Install the M910-KS software 1.0, connect the mouse, and confirm it enumerates and the app shows the device/battery.
3. Use **Export Profile** and **Batch Export** for macros; save the files outside the VM.
4. Inspect the exported files: size, hex, and whether they look like `pro.dct` (87,240 bytes / 15 × 5,816 slots) or a single profile/macro file. Check whether the matrix/macro regions contain the expected keybinds, not just defaults.
5. If the export includes matrix/macro and matches the device's current behavior, it is a useful host-side backup. If it is only the general block/defaults, it is not a full backup.
6. Do **not** use Import as the first write on the daily driver. If a spare is ever available, test import there first. On a single device, a bad import is the same risk as a bad Linux write.

**Backup vs recovery:** exporting is a backup. Importing is a restore/recovery step, and it is Windows/VM-dependent. It can pragmatically get the user's keybinds back after a bad Linux write if the VM/app still works, but it does not satisfy the repo's Linux recovery test and does not help if the device is bricked or the VM/app cannot connect.

---

## 5. What would change the answer

| Evidence needed | Why it matters | How to get it | Current status |
|---|---|---|---|
| A working `0x75` DFU entry or documented bootloader sequence, plus a firmware image | Could enable a Windows-free reflash/recovery if the bootloader accepts writes | Official firmware/recovery image; device bootloader analysis; `dfu-util`/`dfu-programmer` test | Not found; `0x75` never sent; bootloader unknown |
| Validated Sinowealth ICP/ISP read/write for `BY1064`/`Aly8948` | Full flash dump/restore, including matrix/macro; Linux-compatible | Open/probing, check `0603:1021`, use sinowisp/disabler; test on a spare | Lead only; not tested for this chip; not passive |
| Documented button-hold/test-pad factory reset | Physical recovery without software | Manual/teardown/service documentation; controlled test on a spare | Not found; manual only documents re-pair |
| A hidden read command or data/notify read that returns matrix/macro | Device-side full backup without a flash dump | Static RE for read variants; controlled probe on a spare (not the daily driver) | No read path found; sweep cannot see non-echoing writes |
| Vendor app export proven to include matrix/macro, plus a safe import | Windows-only full backup/restore | Run export/import in a VM on a spare; inspect file sizes/hex; compare keybinds | Commands/data model confirmed; payload scope not traced; not tested |
| A Linux full-blob re-apply (general + PSD + macro + matrix) validated on a spare | Opens the write path with a real rollback | Decode remaining bulk routines; build re-apply; test on a spare, then the daily driver | Write path still closed; flash vs RAM unknown |
| A separate Windows firmware updater/recovery image | Windows-only recovery if the device is firmware-bricked | Redragon support/official downloads; search for M910-KS firmware | Not found; no image in installer |

The most valuable next evidence is a **spare device** and a **validated full-blob re-apply**, or a **validated ISP/ICP dump/restore** for this exact chip. Either would change the answer from "no path" to "a path exists". Without one, the write path stays closed.

---

## 6. Practical next steps

1. **Keep the write path closed.** Do not send `0x12`/`0x22`/`0x32`/`0x30`/`0x92`; do not send `0x75`; do not run the vendor app against the device as a test. The safety policy already enforces this.
2. **Make and keep the general-block baseline.** Run `python3 tools/config_backup.py backup` with the wired node connected (it falls back to the dongle for `0x21`), store the backup off-device, and record the sha256. It is a rollback baseline for DPI/rate/LED, not a restore point for keybinds/macros. The current backup is incomplete (`0x11`/`0x31` missing) because the dongle stalls those; the wired node is the better testbed.
3. **If a Windows VM is acceptable, use it for backup, not as a substitute for Linux recovery.** Set up USB passthrough, run the M910-KS app 1.0, connect the mouse, export the profile and macros, and inspect the files. Document whether the export includes matrix/macro. Treat it as a host-side snapshot; do not assume it is a full device dump. Do not use Import on the daily driver as a first write.
4. **If the user is willing to open the device, treat the ICP/ISP route as a hardware project, not a software fix.** Identify the MCU (`BY1064`/`Aly8948`), look for the `0603:1021` bootloader or the D+/D- disabler pads, and use sinowisp/disabler only with a spare or explicit risk acceptance. Remember that even a read may write a reset vector/LJMP, and some Sinowealth bootloaders have known bugs. A direct JTAG probe is the last resort for a truly bricked device. Do not attempt this on the only daily driver without accepting the risk.
5. **Chase official documentation/firmware.** Ask Redragon support for an M910-KS/BY24G recovery/reset procedure, firmware image, or test-point/ISP information. Check the official download page and the manual for a firmware updater or DFU tool. If a Windows-only updater exists, it is a fallback, not Linux recovery.
6. **Continue the Linux write-path work with a rollback plan.** Decode the remaining bulk routines (matrix/macro/PSD assembly), implement read-before-write, and validate a full re-apply on a spare. Do not open the write path until a full restore is proven. A named spare device is a prerequisite, as the docs already state.
7. **Correct the prior docs.** The GUI-ANALYSIS statement that `tc_reset` does not appear in `text.xml`/the EXE is wrong; `text.xml` has `tc_reset` and the EXE embeds the key at `0x19f96c` / VA `0x5a056c`, referenced at `0x429bd2`. Add this report and update the Recovery/Still unknown sections. `docs/BACKUP.md` already links to `docs/RECOVERY-RESEARCH.md`; keep the coverage warning that matrix/macro are write-only.

---

## 7. Limitations and honesty

- This is **static analysis plus web research**, not hardware or VM testing. No command was sent to the device; the vendor app was not run; nothing was installed; no commit/branch was created.
- Reset is a real control, but its click handler is not in the main dialog
  dispatcher (`0x43280f`) and it does not call the defaults template
  (`0x441080`). Its wire effect is Unknown (no-op, outside-handler, or an
  indirect current-profile re-apply); it is not a validated reset/recovery
  path. See the addendum.
- The Export Profile file format is resolved by the addendum: `pro.dct` is a
  full 15-slot × 363-key logical keybind table (87,240 bytes), and macro
  bodies are separate (`mac.dct`, `0x5c2`-byte records). Whether the logical
  records map 1:1 to the device's raw matrix, and whether the app database
  matches the device's last write, still needs a spare/sniffer.
- The Sinowealth ICP/ISP route is not validated for `BY1064`/`Aly8948`. It is a lead based on other Sinowealth mice and the shared 8051 bootloader family. It may not apply, may require a bootloader fix, and may not be passive.
- Whether the configuration is in flash or RAM is still unknown. That determines whether a bad write is a scare or a brick, and whether a power cycle could ever help.
- The command sweep cannot see write commands and cannot distinguish a hidden non-echoing read from a write. The absence of a read path is strong evidence from the app's call sites and the independent implementation, but it is not a physical proof of impossibility.
- One device, no spare: every hardware experiment carries the risk of losing the daily driver. The cheapest risk reduction remains a spare or a validated full dump/restore on a spare.

**Bottom line restated: no validated Windows-free recovery/reset path is known. The write path stays closed. The general block is backed up; the matrix/macro are not readable from the device. A Windows VM export is a plausible host-side backup, not Linux recovery. The Sinowealth ICP/ISP route is the most credible Linux-compatible full-backup/recovery lead identified, and it is unvalidated hardware work.**

## Follow-up addendum (2026-12-13)

`docs/RECOVERY-RESEARCH-ADDENDUM.md` traces the two open items. It confirms:

- `tc_reset` is a real control (created in `0x429b03`, key at `0x5a056c` /
  file offset `0x19f96c`), but the main dialog dispatcher `0x43280f` has no
  `0x10` branch and `0x441080` (defaults template) has only
  Restore/new-profile callers. There is no Reset→SendCmd/GetCmd path. Wire
  effect Unknown; not a factory reset or an independent recovery path.
- `Export Profile` is a full `pro.dct`: 15 × 5,816 = 87,240 bytes
  (`0x154c8`), each slot an 8-byte header plus 363 × 16-byte key records
  (`dwFunID`, `dwMacroID`, `dwParameter`, `stCombo`). It contains logical
  keybinds for all profiles, not the raw 80-byte matrix and not macro bodies.
  Macro Batch Export is separate (`mac.dct`, `0x5c2`-byte records;
  `0x440ba0`).
- Export is a plausible host-side backup of app-side keybinds if the app
  database is current and the bindings were set/saved through the app; it
  cannot capture settings made outside the app or a stale/reset database.
  `Import` is a gated Windows/VM write, not Linux recovery. The
  logical-to-raw matrix round-trip and app-database staleness still need a
  spare/sniffer.

---

## Appendix A — Command and address quick reference

| Item | Reference |
|---|---|
| Command packet | `SET_FEATURE(report 0x05, [0x05, CMD, a1..a4, 0, 0])`, 3 retries, 200 ms settle; `0x40a150` |
| General read | `0x11`/`0x21`/`0x31`, reply report `0x08`, 520 bytes; `0x40a3c0`, calls `0x40a41d`/`0x40a553` |
| Matrix write | `0x12`/`0x22`/`0x32`, 80-byte payload, `0x50` length, `0xa5` terminator; `0x40a680`, call `0x40a727` |
| Macro write | `0x30`, header `02 00`, 0x203-byte packet; `0x40a760`, call `0x40a7fb` |
| PSD write | `0x92`; `0x40a4d0`, call `0x40a553` |
| Battery read | `0x90`; `0x40a590`, call `0x40a5cd` |
| Apply sequence | `Apply_24G` `0x40bd60`: read general, write general, PSD, macro, matrix |
| Restore handler | `0x432cf1`; template `0x441080`; refresh `0x433260`; apply via indirect table `0x5a1a7c` |
| New-profile template | `0x441120` / `0x44116a` |
|| `pro.dct` load/save | load `0x4412c0` (reads 0x154c8, 15 × 0x16b8 slots); save `0x441440` (writes 0x154c8) — see addendum |
|| `mac.dct` save | `0x440ba0` (Batch Export wrapper `0x433e80`) — see addendum |
|| Profile menu | `0x42d2ff` items `0x10a`–`0x10d`; Import dispatch `0x47f4f2` → `0x47f555`; exact ID mapping Inferred (see addendum) |
|| Reset/Restore toolbar setup | `0x429b03`; `tc_restore` key `0x5a0554` at `0x429b61`; `tc_reset` key `0x5a056c` at `0x429bd2`; no `0x10` branch in dispatcher `0x43280f`; `0x441080` callers are Restore/new-profile only — see addendum |
| `0x75` data fields | `0x40804b` → `0xfc(%esi)`; `0x4080e3` → `0x13c(%esi)`; not command bytes |
| `Cfg.ini` | line 37 `ShowFWUpdate=0`; `PSD=32,38,37,36`; `PID=0x002E`, `PID2=0x002F` |

## Appendix B — Corrections to prior docs

- **`tc_reset` does exist.** `docs/GUI-ANALYSIS.md` says `tc_reset` does not appear in the shipped English `text.xml` or the EXE string table. That is incorrect: `text.xml` has `<tc_reset>Reset</tc_reset>`, and the EXE embeds the UTF-16 key at file offset `0x19f96c` (VA `0x5a056c`), referenced at `0x429bd2`. The control is created in `0x429b03`, but its click handler is not in the main dispatcher `0x43280f`, and it does not call the defaults template `0x441080`. Wire effect is Unknown (no-op, outside-handler, or indirect current-profile re-apply); it is not a validated reset/recovery path. See the addendum.
- **The vendor `Restore` is not a device reset.** It installs the host-side default template (`0x441080`) and enters the normal apply path. It is not an independent escape hatch.
- **Matrix/macro are write-only in the vendor protocol.** The app and the independent dragonize implementation never read them back. The 520-byte general reply is not a full-profile backup.
- **A Windows VM export is a host-side profile snapshot, not a device dump or recovery.** The addendum resolves the file format: `pro.dct` is a full 15 × 363 logical keybind table (87,240 bytes), and macro bodies are separate (`mac.dct`, `0x5c2` records). The logical-to-raw matrix round-trip and app-database staleness still need a spare/sniffer.

## Appendix C — Sources

- `docs/GUI-ANALYSIS.md`, `docs/PROTOCOL.md`, `docs/BACKUP.md`, `docs/SETUP.md` in this repo.
- `vendor/gui/app/OemDrv.exe`, `Lowerdev.dll`, `Cfg.ini`, `Text/en/text.xml`; `vendor/OemDrv.asm`; `vendor/MANIFEST.txt`.
- Redragon M910-KS Ranger Lite user manual (manuals.plus mirror of the official PDF): button descriptions, reconnection procedure, no DFU/reset/test-pad/firmware-update instructions.
- Redragon download pages (software/manual only; no firmware image found).
- `karstx/sinowisp` — Sinowealth 8051 ISP bootloader read/write; supported mice `BY8948`/`BY8801`; Linux support; ISP `0603:1021`.
- `gashtaan/sinowealth-fw-disabler` — forcing the Sinowealth bootloader into ICP via USB D+/D- with an Arduino/gadget; bootloader caveats and `SH68F881`/`BYK801` bug.
- `vitormoreiradesenvolvedor/dragonize` — `src/sino.rs` and `tools/re/fleet/NOTES.md`: independent BY24G implementation; app/tool never reads the matrix/macro back; `pro.dct`/`mac.dct` data model; command/read patterns for other Sinowealth families.
- `docs/RECOVERY-RESEARCH-ADDENDUM.md` — focused static traces of `tc_reset` and Export/Import (2026-12-13).
