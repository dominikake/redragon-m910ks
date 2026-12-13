# Addendum — `tc_reset` and Export/Import traces (2026-12-13)

**Device:** Redragon M910-KS / Sino Wealth BY24G, firmware `2876`, `BY1064`/`Aly8948`.
**Scope:** static analysis of `vendor/gui/app/OemDrv.exe` (2,124,800 bytes) and its 24 MB
`vendor/OemDrv.asm` disassembly. **No command was sent to the device; the vendor app was
not run; nothing was installed; no commit or branch was created; no file other than this
addendum was modified during the trace.** The addendum complements
`docs/RECOVERY-RESEARCH.md`; it does not replace it. The base report,
`docs/GUI-ANALYSIS.md`, `README.md`, and `docs/BACKUP.md` were updated afterward to
carry forward its findings. Labels follow the base report: **Confirmed** / **Inferred** / **Unknown**.

---

## Bottom line

**1. `tc_reset` is a real UI control, but its click handler is not in the main dialog
command dispatcher, and no new device opcode can be attributed to it.** The control is
created in `0x429b03` from the string key `tc_reset` (EXE VA `0x5a056c`, file offset
`0x19f96c`, XREF `0x429bd2`) with the adjacent numeric field `0x10` (Restore gets `0xf`).
The main dispatcher `0x43280f` handles the Restore control at member `0x158c` with command
ID `0xef` → handler `0x432cf1`, but has **no branch for ID `0x10`** and no branch for a
Reset-specific control. `0x441080` (the default-template installer that Restore uses) has
exactly two callers, `0x432d65` (Restore) and `0x44116a` (inside new-profile `0x441120`);
Reset is neither. The only command-writing routines (`0x40a680` matrix, `0x40a760` macro)
are called from the apply path at `0x40c243`/`0x40c1b1`, not from any dialog Reset path.
**So Reset is not evidenced as a new device opcode, not a known write, and not a host-side
default re-apply through the template. Its actual wire effect is Unknown** (no-op, a
handler outside this dispatcher, or a re-apply of the *current* profile through an indirect
path that is not statically resolvable). Confidence: control exists = Confirmed; no new
opcode in the known command surface = Confirmed negative; click behavior = Unknown.

**2. Export Profile is a full `pro.dct` snapshot: 15 slots × 5,816 bytes = 87,240 bytes
(`0x154c8`), each slot an 8-byte header plus 363 × 16-byte key records.** It contains the
app's logical keybind records — `dwFunID`, `dwMacroID`, `dwParameter`, `stCombo` for all
363 keys in all 15 profiles — which is the logical source the app uses to build the 80-byte
`0x12`/`0x22`/`0x32` matrix. It does **not** contain the raw 80-byte matrix blob and does
**not** contain macro bodies; macro definitions live in a separate `mac.dct`/`.mck` export
written by macro Batch Export (`0x440ba0`, default name `mac.dct`, records of `0x5c2`
bytes). Import Profile (`0x4412c0`) reads exactly 87,240 bytes and validates each slot's
magic `0xfcaa1235` and in-use flag. **An export can therefore back up the user's current
keybinds — as app-side logical records — if the app's `pro.dct` is current and the
keybinds were configured/saved through the app.** It cannot capture a matrix/macro set
outside the app, and it is not a device dump. Confidence: file formats/offsets = Confirmed
(static); logical keybind coverage = Confirmed from the 16-byte record and slot math;
1:1 mapping from records to the device's raw matrix = Inferred (round-trip untested);
export of macro bodies from pro.dct = Confirmed absent (separate file).

The repo rule is unchanged: a Windows VM export is a **host-side backup**, not Linux
recovery, and `Import` is a write path that stays gated. Reset is not a recovery path.

---

## 1. `tc_reset`: control creation, dispatch, and wire path

### 1.1 The control exists and is created in `0x429b03`

`Text/en/text.xml` line 13 has `<tc_reset>Reset</tc_reset>`; `tc_restore` is
`<tc_restore>Restore</tc_restore>`. The EXE embeds the UTF-16 keys at file offset
`0x19f96c` / VA `0x5a056c` (`tc_reset`) and `0x19f954` / VA `0x5a0554` (`tc_restore`);
each is referenced once, at `0x429bd2` and `0x429b61` respectively, inside function
`0x429b03` (the dialog's toolbar/control-list initializer).

`0x429b03` builds a list of label/ID entries at global `0x5e4be8` (and `0x5e4bec`), each
entry via `0x4295e0` + `0x414300`. The relevant sequence is:

| VA | key pushed | `0x74(%esp)` | `0x70(%esp)` | list |
|---|---|---|---|---|
| `0x429b61` | `0x5a0554` `tc_restore` | `0xe` | `0xf` | `0x5e4be8` |
| `0x429bd2` | `0x5a056c` `tc_reset` | `0xf` | `0x10` | `0x5e4bec` |
| `0x429c43` | `0x5a0580` `tc_ok` | `0x10` | `0x11` | `0x5e4bf4` |
| `0x429cb4` | `0x5a058c` `tc_cancel` | `0x11` | `0x12` | `0x5e4bf8` |
| `0x429d25` | `0x5a05a0` `tc_apply` | `0x12` | `0x13` | `0x5e4c00` |
| `0x429d...` | `0x5a05b0` `tc_profile` | `0x13` | `0x14` | `0x5e4c04` |

(The list base alternates every few entries; the exact list for each item is the
`0x5e4bXX` immediate passed to `0x414300`.) The two adjacent fields `0x70`/`0x74` are
`0xf`/`0xe` for Restore and `0x10`/`0xf` for Reset — i.e. the Reset entry's primary
numeric field is `0x10`, one past Restore's `0xf`. **Which of the two fields becomes the
control/window ID was not resolved**; the window-creation helper `0x435f20` uses the
object's `0x20(%esi)` field as the window ID, and the list-entry constructor
`0x4295e0` was not fully decompiled to show whether it copies `0x70` or `0x74` there.
The observed pairing is consistent with `0x70` = command ID and `0x74` = list index, but
that is **Inferred**, not proven.

The `0x5e4be8` list is consumed by `0x430e81`/`0x435f20` (create child controls with the
entry's ID) and destroyed by the destructor loop at `0x4294b6`. So the Reset control is a
real child window, not a menu label.

**Confidence: control exists and is created with the `tc_reset` key = Confirmed; numeric
ID `0x10` = Inferred (field pairing unresolved).**

### 1.2 The main dialog dispatcher has no Reset branch

The dialog's `WM_COMMAND` handler starts at `0x43280f`. It is a chain of
`lea 0xNNNN(%edi),%eax` → `cmp %esi,%eax` (control HWND) → `mov 0x20(%eax),%eax` →
`cmp %eax,%ecx` (command ID) → `je <handler>`. The branches are:

| member | ID used | handler |
|---|---|---|
| `0x1154` | indirect (`0x25bc`/`0x5d8fe8`) | `0x432cb0` |
| `0x158c` | `0xef` | `0x432cf1` = **Restore** |
| `0x1fd8` | object ID | `0x432fb0` case 1 |
| `0x2140` | object ID | `0x432fb0` case 2 |
| `0x22a8` | object ID | `0x432fb0` case 3 |
| `0x2410` | object ID | `0x432fb0` case 4 |
| `0xca8` | object ID | file-open dialog (`0x401030`) + message |
| `0x1d08` | — | `0x433990` |
| `0x1e70` | — | `0x433720` |
| `0x16f4` | object ID | save-file dialog (`0x541a20`) |
| `0xf78` | object ID | `0x432690` |
| `0x185c` | object ID | `0x4308c0` |
| `0x1a38` | object ID | `0x425fb0` (`0x5a21d0`) |
| `0x1ba0` | object ID | `0x425ef0` / `0x426220` |
| `0x158c` (again via `0x25a8`) | `0xef` | `0x432cf1` (Restore) |

There is **no branch comparing against `0x10`**, and no branch for a member that would be
the Reset control. The `0x158c` branch is explicitly the Restore handler: it shows
`tc_msg5` ("Are you sure you want to restore?"), calls `0x441080`, refreshes with
`0x433260`, and enters the apply path. If Reset were the `0x158c` control, clicking it
would show the Restore confirmation — which is not evidence that Reset does that; it is
evidence that `0x158c` is the Restore control (ID `0xef`).

**Confidence: no Reset branch in the main dispatcher = Confirmed negative (static).**

### 1.3 The Restore handler, for contrast

`0x432cf1`:

1. `0x423270` builds a modal-dialog block; `0x444d58` shows `tc_msg5` with ID `0xef`;
2. on `IDOK` (`0x1`), loads the profile object `0x5e4908`, calls `0x441080` (copies the
   three `0x280`-byte default templates at `0x5e3ad0`/`0x5e3d50`/`0x5e3fd0` into the
   profile at `+0x264`/`+0x4e4`/`+0x764`, zeroes `+0x238..+0x25c`, calls `0x440e40`);
3. calls `0x433260` to refresh tabs, then `0x423540`/`0x43a840` and the apply path
   (indirect table; `0x40bd60` = `Apply_24G` is reachable through the `0x5a1a70` table,
   not by a direct call).

`0x441080` has exactly two callers in the whole binary: `0x432d65` (Restore) and
`0x44116a` (inside `0x441120`, the new-profile template). **Reset calls neither.**

### 1.4 No SendCmd/GetCmd path from Reset

The recovered command surface is unchanged: `0x01`, `0x02`, `0x11`/`0x21`/`0x31`,
`0x12`/`0x22`/`0x32`, `0x30`, `0x90`, `0x92`; the `0x40a150` packet sender is the only
transport. The matrix/macro write helpers are `0x40a680` (matrix, call `0x40a727`) and
`0x40a760` (macro, call `0x40a7fb`); their only callers are the apply path at
`0x40c243`/`0x40c1b1`. There is **no Reset-specific call** to either, to the PSD writer
`0x40a4d0`/`0x40a553`, or to a new opcode. The `0x75` immediates at `0x40804b`/`0x4080e3`
are struct fields (`0xfc`/`0x13c`), not command bytes.

The only other "defaults" logic in the binary is `0x412e80`, which copies the three default
arrays into a profile when an incoming packet has magic `0x80000ab` (and `0x1000011` for
the alternate case). That is a **receive/apply** routine, not a click handler, and it does
not construct a reset opcode.

**Result:** Reset's click handler was not found in the main dispatcher, and no
Reset→SendCmd/GetCmd path exists in the static command surface. The plausible remaining
possibilities are (a) the control is inert (its window proc `0x436050` forwards to the
parent, which has no `0x10` branch, so the base class does nothing), (b) the handler lives
in a class/base not covered by `0x43280f`, or (c) Reset re-applies the **current** profile
through the indirect apply path (a no-op re-apply, not defaults). **Which one is Unknown.**
What can be said confidently: Reset is not a factory-reset opcode, not a defaults template
install, and not an independent recovery path.

**What would settle it:** (i) run the app in a Windows VM with USB passthrough and a USB
sniffer on a **spare** device, click Reset, and capture the SET_FEATURE report ID/bytes;
(ii) decompile `0x436050` and the control object's vtable to see whether the parent gets
`0x10` or a different notification; (iii) search the app's resources for a second
command dispatcher/message map containing `0x10`. Without a spare, (i) is off the table.

**Confidence: Reset control exists = Confirmed; Restore = host-side template re-apply =
Confirmed; Reset wire effect = Unknown; Reset as recovery = not established.**

---

## 2. Export Profile / Import Profile and macro Batch Export/Import

### 2.1 The profile file format (`pro.dct`), confirmed

`0x4412c0` = **Load Profile**, `0x441440` = **Save Profile**. Both use the default name
`pro.dct` (UTF-16 VA `0x5a4a0c`, file offset `0x1a3e0c`) and the common file dialog
`0x541a20` (flags `0x103`/`0x104`).

**Save (`0x441440`):**

1. loops the profile list at `0x5ca690`, max index `0xf` (15 slots);
2. skips a slot whose in-use flag at `+0x4` is zero;
3. copies each slot with `0x546fd0` into a `0x154c8`-byte buffer, stride `0x16b8`;
4. shows the save dialog, then `CreateFile` (`0xc0000000` = GENERIC_WRITE,
   `0x80` = FILE_SHARE_READ, `2` = CREATE_ALWAYS, `3` = FILE_ATTRIBUTE_NORMAL) and
   `WriteFile` of `0x154c8` bytes.

**Load (`0x4412c0`):**

1. allocates a `0x156d8` block and a `0x154c8`-byte buffer;
2. opens the file and reads **exactly `0x154c8`** bytes; if the read length differs, shows
   `0x5a4a1c` ("Profile file has wrong size") and aborts;
3. walks 15 slots of `0x16b8`; for each, requires `0x4(%esi) != 0` (in use) and
   `(%esi) == 0xfcaa1235` (magic); on success calls `0x4411b0` to allocate/copy the slot
   into the profile list;
4. on `CreateFile` failure shows `0x5a4a4c` ("Open profile file error=...").

**Slot layout (Confirmed header, Inferred record count):**

```
slot 0x16b8 = 5816 bytes
+0x00  uint32 magic = 0xfcaa1235
+0x04  uint32 in-use flag (0 = free)
+0x08  ... per-key records, 16 bytes each:
         +0x00 dwFunID
         +0x04 dwMacroID
         +0x08 dwParameter
         +0x0c stCombo
(5816 - 8) / 16 = 363 records  ->  363 keys per profile, 15 profiles
```

The 16-byte record layout is confirmed by the app's own diagnostic string in
`docs/GUI-ANALYSIS.md`:
`pFile->Key[%d][%d]: dwFunID=0x%x, dwMacroID=0x%08x, dwParameter=0x%08x, stCombo=0x%08x`.
The 363 count is arithmetic (5816−8)/16; **Inferred**, not separately decoded, but it is
exact and leaves no remainder.

**Does `pro.dct` contain the key matrix and macro?**

- **Keybinds: yes, as logical records.** Every one of the 363 keys in all 15 profiles has
  a function ID, macro ID, parameter, and combo. The app's matrix builder at `0x40b010`
  dispatches on the first byte of each record (FunID) through a 235-byte table at
  `0x40b284` and a 16-entry jump table at `0x40b244`, producing the 80-byte
  `0x12`/`0x22`/`0x32` packet. So `pro.dct` is the logical source of the matrix. It is
  **not** the raw 80-byte blob and does not contain the `0xa5` terminator/length framing.
  **Inferred** that a round-trip through the app reproduces the matrix exactly (the builder
  is deterministic from the records, but no export/import was run).
- **Macro bodies: no.** `pro.dct` only stores a `dwMacroID` per key. Macro definitions
  are separate. Macro Batch Export writes `mac.dct`/`.mck` via `0x440ba0` (below).
- **Raw device matrix/macro packets: no.** Neither file is a device blob; they are
  host-side profile/macro databases. A `0x30` macro write packet is constructed by the app
  from the macro database, not stored in `pro.dct`.

### 2.2 The macro file (`mac.dct` / `.mck`), confirmed for export

`0x440ba0` = **Save Macros** (called by `0x433e80`, which is the macro Batch Export
wrapper after `0x44a2c4` succeeds):

1. iterates the macro list at `0x5ca678`, up to `0x7d0` entries;
2. skips entries with in-use flag `+0x4 == 0` or duplicate ID at `+0x6a`;
3. copies each macro as **`0x170` dwords (`0x5c0` bytes) + a 2-byte word = `0x5c2`
   bytes** into a buffer at `0x2cfba0`, stride `0x5c2`;
4. shows the save dialog with default name **`mac.dct`** (VA `0x5a4984`), then
   `CreateFile`/`WriteFile`.

The default filename string at `0x5a4984` is `mac.dct`; the adjacent string `0x5a49d0` is
"Save macro: WriteFileError=%d". The record size `0x5c2` is Confirmed from the copy loop.
The prior note that the app uses "macro buffers of `0x1fe` bytes and 10 macros" does not
match this file record size; `0x1fe` may be the in-memory key buffer per macro rather than
the on-disk record. **Unresolved; treat `0x5c2` as the file record size and `0x1fe` as an
in-memory figure.**

The macro **import** counterpart was not fully traced. `0x433e80` only exports; the load
path for `mac.dct`/`.mck` was not isolated to a single function in this pass. This is a
gap, not evidence that import is impossible.

**Does an export contain macro?** Yes for macro Batch Export: `mac.dct`/`.mck` holds the
macro definitions (the `0x170`-dword record is the macro's key/step array plus header).
`Export Profile` alone does not. A complete host-side backup needs **both** Export Profile
and Batch Export.

### 2.3 Command IDs and handlers for the menu entries

The profile context-menu list built at `0x42d2ff` uses keys `0x5a1114` (`tc_msg31` "Switch
mode"), `0x5a1128` (`tc_msg32` "Export Profile"), `0x5a113c` (`tc_msg33` "Import
Profile"), with list entries at `0x5e4d98`/`0x5e4d9c`/`0x5e4da0` and numeric fields
`0x10a`/`0x10b`/`0x10c`/`0x10d`/`0x10e`/`0x110`. The exact mapping of list index vs
command ID is the same ambiguity as the toolbar: the code sets both `0x70` and `0x74`, and
`0x4295e0`/`0x414300` were not fully decompiled to say which lands in the control ID.
The RECOVERY-RESEARCH.md statement "Export `0x10c`, Import `0x10d`" is **consistent with
one reading** (`0x74`) but not proven; the other reading gives Export `0x10d`, Import
`0x10e`. Do not treat `0x10c`/`0x10d` as confirmed command IDs without the menu-item
object dump.

The profile context menu itself is popped at `0x40606f` with menu handle `0x1ef` and
returns the command in `eax`; the callers at `0x406373`/`0x4069d3` do not obviously switch
on it in the code examined. The dialog dispatcher branches `0x4328d7` (`0xca8`, file-open
dialog) and `0x4329cf` (`0x16f4`, save-file dialog) are the closest matches for Import and
Export, but their control IDs were read from the controls, not hardcoded, so they cannot
be tied to `0x10c`/`0x10d` from static reading alone. **The exact Export/Import command
ID-to-handler mapping is not confirmed.**

### 2.4 What was checked and ruled out

- `pro.dct` size is exactly `0x154c8` = 87,240 = 15 × `0x16b8` (5,816); the save writes
  that many bytes and the load requires that many. **Confirmed.**
- Slot magic `0xfcaa1235` and in-use flag at `+0x4` are checked by the loader before
  registration. **Confirmed.**
- `pro.dct` does not contain macro bodies: the per-key record has only
  `dwFunID`/`dwMacroID`/`dwParameter`/`stCombo`, and the macro save is a separate function
  (`0x440ba0`) with a separate default filename. **Confirmed (by format).**
- `pro.dct` does not contain the raw 80-byte matrix or the `0x30` packet: no length field
  `0x50`, no `0xa5` terminator, no `0x30 0x02 0x00` header appears in the slot format.
  **Confirmed (by format).**
- The app never reads the matrix/macro from the device (`Apply_24G` writes only;
  `re_cmds.py` call sites show no matrix/macro read). **Confirmed static.**
- A Windows export therefore reflects the app's host-side database, not the device's
  last-written matrix/macro. If the keybinds were set through the app and saved, the
  database should match what the app last wrote; if they were set outside the app or the
  database is stale/defaults, the export will not match the device. **Inferred.**

### 2.5 Can an export back up the user's current keybinds?

**Yes, conditionally, and better than the base report implied.** Export Profile is a
complete `pro.dct`: all 15 profiles, all 363 keys, with function/macro/parameter/combo.
That is the full logical keybind table. Combined with Batch Export (`mac.dct`/`.mck`) for
macro bodies, the pair is a plausible host-side backup of the app-side configuration.

Limits:

- It is a snapshot of `pro.dct`/`mac.dct` on the Windows side, not a device dump. It
  cannot capture settings made outside the app, a stale/reset app database, or a device
  whose current matrix/macro differ from the app's last write.
- It is not a restore by itself: `Import Profile` is a write path (loads the file into the
  app's profile list and, through the normal apply path, re-sends matrix/macro/PSD). It is
  Windows/VM-dependent and must stay gated; on the single device it carries the same risk
  as any Linux write.
- The 1:1 mapping from `pro.dct` records to the device's raw 80-byte matrix is **Inferred**;
  the matrix builder is deterministic, but a round-trip (export → import → compare the
  `0x12`/`0x22`/`0x32` packets) has not been run.

**What would settle it:** on a spare, (1) note the device's current behavior/keybinds;
(2) Export Profile + Batch Export, save the files; (3) check sizes (expect 87,240 for
`pro.dct`, and a multiple of `0x5c2` for `mac.dct`); (4) hex the slot headers and a few
records, confirm the magic/in-use flags and that the records match the app's displayed
keybinds; (5) on the spare, Import and compare the device's matrix/macro writes (with a
sniffer) to the pre-export state. If the round-trip matches, the export is a validated
host-side keybind backup (still not Linux recovery). If it does not, the export is only a
general/profile snapshot.

---

## 3. What this changes

**Recovery gate:** unchanged. No Windows-free recovery or reset path was found. Reset is
not a new opcode and not a defaults template install; the only defaults logic is the
Restore template (`0x441080`) and the packet-apply routine `0x412e80`. The write path
(`0x12`/`0x22`/`0x32`, `0x30`, `0x92`) stays closed. A Windows VM export/import is a
host-side backup/restore, not Linux recovery, and `Import` remains a gated write.

**Keybind backup:** upgraded. Export Profile is a full `pro.dct` (87,240 bytes, 15 ×
5,816, 363 keys × 15 profiles, 16-byte records) and therefore contains the logical
keybinds for all profiles. Macro bodies require the separate Batch Export. The base report's
"whether it includes matrix/macro is inferred" is resolved for the file-format half:
pro.dct = keybind records, no macro bodies, no raw matrix/macro packets. The remaining
uncertainty is the logical-to-raw matrix round-trip and the app-database staleness.

**Documentation corrections to carry forward:**

- `docs/GUI-ANALYSIS.md` and `RECOVERY-RESEARCH.md` say the Reset handler is untraced. This
  addendum narrows that: the handler is not in the main dialog dispatcher `0x43280f`, and
  Reset does not call the default template `0x441080`. The control itself is confirmed.
- The `0x10c`/`0x10d` Export/Import IDs should be labeled **Inferred** (one reading of the
  `0x70`/`0x74` pair), not Confirmed. The file formats and the 87,240-byte size are
  Confirmed.
- The prior macro figure "0x1fe bytes / 10 macros" conflicts with the confirmed `0x5c2`
  on-disk record; `0x1fe` should be treated as an in-memory buffer, not the file record.

---

## 4. Practical next steps

1. **Keep the write path closed.** No `0x12`/`0x22`/`0x32`/`0x30`/`0x92`, no `0x75`, no
   vendor app against the daily driver. This addendum does not change that.
2. **Keep the general-block baseline** (`tools/config_backup.py backup`) and treat it as a
   rollback baseline, not a restore point.
3. **If a Windows VM is acceptable for backup only:** Export Profile and Batch Export on a
   healthy device, save the files off-VM, record sizes/sha256, and inspect the
   `pro.dct` header (magic `0xfcaa1235`, in-use flags) and record count. Do not Import on
   the daily driver as a first write; test on a spare if one is ever available.
4. **To settle Reset:** VM + USB sniffer on a spare, click Reset, capture the SET_FEATURE
   report; or decompile `0x436050`/the control vtable. Without a spare, mark Reset's wire
   effect Unknown and do not rely on it.
5. **To settle the macro import counterpart and the `0x10c`/`0x10d` IDs:** isolate the
   `mac.dct` load function and dump the menu-item object's ID field (or run the app in a VM
   with a sniffer on a spare) and map command ID → handler.
6. **To settle the matrix round-trip:** on a spare, Export → Import → compare the
   `0x12`/`0x22`/`0x32` packets (and the `0x30` macro packet) before/after. This is the
   evidence that would promote the export from "plausible host-side backup" to "validated
   keybind backup".

---

## Appendix — exact references

| Item | Reference |
|---|---|
| `tc_reset` key | EXE file offset `0x19f96c` / VA `0x5a056c`; XREF `0x429bd2`; `text.xml` line 13 |
| `tc_restore` key | EXE file offset `0x19f954` / VA `0x5a0554`; XREF `0x429b61` |
| Toolbar/control list builder | `0x429b03`; entries via `0x4295e0` + `0x414300`; lists `0x5e4be8`…`0x5e4c04` |
| Reset entry numeric field | `0x70(%esp) = 0x10`, `0x74(%esp) = 0xf` at `0x429bdd`/`0x429c0c` |
| Control/window creation helper | `0x435f20` (uses object `0x20` as window ID; proc `0x436050`) |
| Main dialog `WM_COMMAND` dispatcher | `0x43280f`; branches table above; no `0x10` branch |
| Restore control/member/ID | member `0x158c`, ID `0xef`, handler `0x432cf1` |
| Restore handler | `0x432cf1`; confirm `0x444d58` (`tc_msg5`); template `0x441080`; refresh `0x433260` |
| Default template installer | `0x441080`; callers only `0x432d65` (Restore) and `0x44116a` (new profile) |
| New-profile template | `0x441120` / `0x44116a` |
| Packet-apply defaults | `0x412e80` (magic `0x80000ab` / `0x1000011`) |
| Matrix write helper | `0x40a680` / call `0x40a727`; caller `0x40c243` |
| Macro write helper | `0x40a760` / call `0x40a7fb`; caller `0x40c1b1` |
| PSD write helper | `0x40a4d0` / call `0x40a553`; caller `0x40c09c` |
| General read helper | `0x40a3c0` / call `0x40a41d`; callers `0x409b49`, `0x40bef4` |
| `Apply_24G` | `0x40bd60` (in `0x5a1a70` table; no direct call) |
| `pro.dct` save / load | `0x441440` / `0x4412c0`; default name `0x5a4a0c` "pro.dct" |
| `pro.dct` slot | `0x16b8` (5,816); magic `0xfcaa1235` +0; in-use +0x4; 363 × 16-byte records (Inferred count) |
| `pro.dct` total | `0x154c8` (87,240) = 15 × `0x16b8` |
| Profile slot copy/register | `0x4411b0` (allocates `0x16b8`, copies, inserts into `0x5ca680`) |
| Macro save / Batch Export | `0x440ba0` (called by `0x433e80`); default name `0x5a4984` "mac.dct"; record `0x5c2` |
| Macro list | `0x5ca678`, max index `0x7d0`, skip `+0x4 == 0` / duplicate `+0x6a` |
| Profile context menu | built `0x42d2ff` (`0x5e4d98`/`0x5e4d9c`/`0x5e4da0`, keys `tc_msg31`–`34`); popped `0x40606f` (menu `0x1ef`) |
| Import/export-like dialog branches | dispatcher `0x4328d7` (`0xca8`, file-open) and `0x4329cf` (`0x16f4`, save-file); control IDs read, not hardcoded |
| Error strings | `0x5a4a14` "Profile file has wrong size"; `0x5a4a4c` "Open profile file error=..."; `0x5a49d0` "Save macro: WriteFileError=..." |

## Appendix B — honesty and limits

- Static only. No app run, no device command, no install, no commit/branch, no file
  modifications other than this addendum.
- The Reset click handler is not in the main dispatcher. That is a strong negative for a
  new opcode, not proof that the button does nothing; a handler outside `0x43280f` or an
  indirect re-apply cannot be excluded.
- The `0x70`/`0x74` field pairing (command ID vs list index) was not resolved; the
  `0x10c`/`0x10d` Export/Import IDs are therefore Inferred, not Confirmed.
- The `pro.dct` 363-key count is arithmetic, not a decoded array length; the 16-byte
  record layout is confirmed by the app's diagnostic string.
- The macro import counterpart was not isolated; only macro export (`0x440ba0`) is
  Confirmed. The `0x1fe` vs `0x5c2` discrepancy is unresolved.
- The logical-to-raw matrix round-trip and the app-database staleness question are
  empirical; they need a spare and a sniffer.
- One device, no spare: every hardware/VM experiment carries the risk of losing the daily
  driver. The write path stays closed until a validated full restore or a spare exists.