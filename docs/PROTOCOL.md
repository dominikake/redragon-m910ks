# Redragon M910-KS "Ranger Lite" -- protocol findings

Target: Redragon Ranger Lite M910-KS wireless gaming mouse
Host: Omarchy (Arch), kernel 7.2.5-3-omarchy, Wayland/Hyprland

## TL;DR

The mouse is **Sino Wealth** (`258a`), not Holtek. Every Redragon Linux
project found online targets Holtek (`04d9`), which is why none of them
match this model. The wireless receiver and the wired mouse are two
different USB products that share a vendor protocol.

**No existing open-source tool reads this mouse's battery.** libratbag has
a `sinowealth` driver with full DPI/RGB/button support but zero battery
code, and no device file for either `002f` or `002e`. Finding the battery
command is genuinely new reverse engineering.

## USB identities

| VID:PID | Product | Interfaces | hidraw |
|---|---|---|---|
| `258a:002f` | SINOWEALTH 2.4G Wireless Receiver | 1.0 mouse, 1.1 vendor | `hidraw0`, `hidraw1` |
| `258a:002e` | SINOWEALTH Wired Gaming Mouse | 1.0 mouse, 1.1 vendor | `hidraw4`, `hidraw5` |

Both have `bcdUSB 0x0110`, 8-byte interrupt endpoints, `bMaxPacketSize0 8`.

### Wired vs wireless

Plugging the mouse in via USB-C makes it enumerate as `258a:002e`, a
*different* product from the `258a:002f` dongle. Both expose the same
vendor interface. The wired path is preferable for protocol work because
there is no radio sleep to fight -- see "Known risk" below.

Note: interface `1-2:1.1` initially reported `waiting_for_supplier` and
did not get a hidraw node; it bound a moment later as `hidraw5`. If you
replug and only see one node, wait a second and re-check.

## Vendor HID interface (usage page 0xFF00)

Interface 1.1 on both products. Report descriptor (213 bytes, identical
on both) declares:

| Report ID | Data size | On-wire | Notes |
|---|---|---|---|
| 1 | 6 | 7 | Boot keyboard (modifiers/keys) |
| 2 | 16 | 17 | Consumer page: media keys |
| 5 | 7 | 8 | **CMD channel** |
| 6 | 7 | 8 | Short variant |
| 7 | 7 | 8 | Short variant |
| 8 | **519** | **520** | **CONFIG blob** |

The 520-byte total is the tell: libratbag defines
`SINOWEALTH_CONFIG_REPORT_SIZE 520` (including the report ID byte) and
`SINOWEALTH_CMD_SIZE 6` (data after the ID). This device's numbers match
exactly, so the config blob layout from libratbag's `driver-sinowealth.c`
should transfer.

### Transport

All vendor traffic uses **HID feature reports** over the control endpoint
(`SET_FEATURE` / `GET_FEATURE`), not interrupt pipes. From libratbag:

```
SET_FEATURE(report_id=5, [0x05, cmd, 0, 0, 0, 0])
sleep ~90ms
GET_FEATURE(report_id=5, 8)   -> reply
```

For config reads the sequence is `SET_FEATURE(id=5, [0x05, cmd])` then
`GET_FEATURE(id=6 or 4, 520)` -- the command goes in on one report ID and
the payload comes back on another.

## Command IDs known so far

**CONFIRMED on this device** by probing `258a:002e` (wired), firmware
`2876`. Note `2876` matches the `2876` in the official driver filename
`Redragon_M910KS_Setup_v1.0_2876_BY1064_P3104.rar`, which independently
confirms we are talking to the real thing.

### The command-support oracle

This is the key trick for enumerating the command space. Send
`SET_FEATURE [0x05, cmd, 0, 0, 0, 0]`, then `GET_FEATURE` on each report
ID and look at byte 1 of the reply:

- **byte 1 echoes the command id** -> the command is supported
- byte 1 is `0x01` instead -> the command is *not* supported and the device
  falls back to the firmware-version reply

**Check every report ID, not just 0x05.** Commands reply on either the CMD
report (`0x05`, short) or the config report (`0x08`, 520 bytes), and both
echo the command id in byte 1. An early version of the sweeper only checked
`0x05` and consequently reported `0x11` and `0x21` as unsupported even
though they work fine -- they answer on `0x08`.

Observed:

| cmd | replies on | verdict |
|---|---|---|
| `0x01` firmware | `0x05` | supported -> `'2876'` |
| `0x02` profile | `0x05` | supported -> profile 0 |
| `0x11` get config | `0x08` | supported -> 520-byte blob |
| `0x21` | `0x08` | supported (returned *button* data here) |
| `0x1a` debounce | `0x05` | NOT supported |
| `0x1b` LOD/snap | `0x05` | NOT supported |
| `0x12` get buttons | -- | no reply / empty |

This matters because **the wired reference mice libratbag was built against
support different commands than this dongle does** -- `0x1a` and `0x1b` are
dead here. The command set must be discovered empirically, not copied.

### Config blob (cmd `0x11`, report id `0x08`, 520 bytes)

First bytes observed: `08 11 00 00 00 00 00 00 64 13 01 15 00 02 00 04 ...`

- `[0x00]` report id `0x08`, `[0x01]` echoed command
- `[0x08]` = `0x64` = 100 -- **explained, and not battery-related** (#6): a
  hard-coded constant, the first byte of the general block
  (`movb $0x64,(%esi)` at `0x40b75d`). It cannot move, so it is not a
  candidate for anything.
- `[0x09]` = `0x13` -- **echoed from the device**, never written by either
  packer. It is not a report-rate nibble.
- `[0x0a]` low nibble = report rate (`0x01` = 125 Hz here); bit 7 = second
  DPI axis present
- `[0x0b]` low nibble = enabled DPI levels, high nibble = active level
  (`0x15` = 5 levels, first active)
- `[0x0c]` = echoed, never written

The battery is **not** in this blob. It is `cmd 0x90` reply byte 3 on the
dongle, confirmed live — see `## Battery` above. Do not spend another
differential on this blob looking for it; the physical-button route was
tried and the blob never moves (#3).

### Commands from libratbag, NOT confirmed here

| Cmd | Purpose | Status on `002e` fw 2876 |
|---|---|---|
| `0x01` | Firmware version | confirmed -> `2876` |
| `0x02` | Get/set active profile | confirmed (get) |
| `0x11`/`0x21`/`0x31` | Get config, profiles 1/2/3 | `0x11`,`0x21` reply; `0x31` untested |
| `0x12`/`0x22`/`0x32` | Get buttons | `0x12` empty; `0x22` empty |
| `0x1a` | Debounce | NOT supported (falls back to 0x01) |
| `0x1b` | Lift-off + angle snapping | NOT supported |
| `0x30` | Write macro | write -- never sent |
| `0x75` | Enter DFU | **never sent** |

## Command table — vendor-verified

Recovered from Redragon's own Windows control panel by static analysis. See
[GUI-ANALYSIS.md](GUI-ANALYSIS.md) for method and evidence. The app talks
to this chipset through a class named `CDrvBY24G`, and its entire command
surface is:

| cmd | meaning | direction | app address |
|---|---|---|---|
| `0x01` | general / firmware info | read | `0x40a2f0` |
| `0x11` | get config, profile 1 | read | `0x40a3c0` |
| `0x21` | get config, profile 2 | read | `0x40a3c0` |
| `0x31` | get config, profile 3 | read | `0x40a3c0` |
| `0x12` | set key matrix, profile 1 | **write** | `0x40a680` |
| `0x22` | set key matrix, profile 2 | **write** | `0x40a680` |
| `0x32` | set key matrix, profile 3 | **write** | `0x40a680` |
| `0x30` | set macro | **write** | `0x40a760` |
| `0x90` | read power (battery + USB-connected) | read | `0x40a590` |
| `0x92` | write PSD (device signature) | **write** | `0x40a4d0` |

**This resolves the sweep's blind spot.** `0x12`, `0x22` and `0x30` were
previously recorded as unsupported or empty. They are implemented — they
are *write* commands, which do not echo, so the byte-1 echo oracle could
never detect them. `0x31` was recorded "untested" rather than unsupported
and is in fact the profile-3 read.

Notably the command set is *smaller* than libratbag's wired reference mice
(no `0x1a` debounce, no `0x1b` LOD/angle-snap). Buttons, DPI, lighting,
polling rate and macros are all reached through `0x11/0x21/0x31` (the 520-
byte config blob) plus `0x12/0x22/0x32` (the key matrix) — there is no
per-setting command at all.

### FunIDs on the write path

The write commands `0x12`/`0x22`/`0x32` take a key matrix, and every matrix
entry names a function ID through the builder's case dispatch (#8): FunID −
`0x10` indexes the 235-byte case table at `0x40b284`, whose entries index the
16-entry jump table at `0x40b244`. The human-readable mapping of FunID →
action lives in [GUI-ANALYSIS.md](GUI-ANALYSIS.md#key--button-model); the
hardware family is `0xf0`–`0xfa` (physical buttons, scroll and macro events),
not a keyboard usage page. When a write is finally implemented, every entry
sent through `0x12`/`0x22`/`0x32` should cite its FunID here.

### Transport, independently confirmed

The app's `SendCmd` builds exactly what `tools/sinowealth.py` already sends:

```
SET_FEATURE(report 0x05, [0x05, CMD, a1, a2, a3, a4, 0, 0])
    3 attempts, Sleep(200) between
```

The 5-byte command struct is `{cmd, a1, a2, a3, a4}`. The 200 ms settle and
3 retries are the likely reason that polling faster returns "asleep".

The driver also opens three handles -- `m_hCmd`, `m_hData`, `m_hNotify` --
i.e. separate command, bulk-data and notify interfaces. Our reader only
uses the first.

### `SetMatrix` packet

```
[0x00]  command            0x12 / 0x22 / 0x32
[0x02]  0x50  (80)         payload length
[0x07..0x56] 80 bytes      key matrix payload
[0x57]  0xa5               terminator
```

`0x07 + 0x50 = 0x57` is why byte 2 reads as a length rather than a constant.

> **Superseded.** An earlier version of this file claimed the lone `0xa5` at
> offset `0x97` of the config blob was this same terminator, nested inside
> the larger structure. That was an inference, never observed on the wire,
> and it is wrong: the blob's only `0xa5` is at offset `0x98`, it is a
> hard-coded constant written by the general-block packer, and it has nothing
> to do with the matrix terminator. See GUI-ANALYSIS.md and #6.

## Command table (empirically confirmed, `258a:002e` fw `2876`)

Full sweep of `0x01`..`0xFF` found exactly these:

| cmd | replies on | body (after report id + cmd echo) | interpretation |
|---|---|---|---|
| `0x01` | `0x05` | `32 38 37 36 00 00` | firmware = `2876` |
| `0x02` | `0x05` | `01 00 00 00 00 00` | active profile, 1-based (`01` = profile 0) |
| `0x11` | `0x08` | 518 bytes | **config blob**, see below |
| `0x21` | `0x08` | 4-byte button records | button map (`11 01`,`11 02`,`11 04`,`41 01`,`50 07`,...) |
| `0x90` | `0x05` | `10 02 00 00 00 00` | **UNKNOWN -- leading battery candidate** |
| `0x75` | -- | -- | DFU; deliberately never sent |

Everything else in `0x01`..`0xFF` falls back to the `0x01` firmware reply,
i.e. is not implemented on this device.

Notably **absent** compared to libratbag's wired reference mice: `0x12`
(get buttons), `0x1a` (debounce), `0x1b` (LOD/angle-snap), `0x22`, `0x31`,
`0x32`. So button/DPI settings are exposed here only through `0x11`/`0x21`.
The command set is genuinely different from the mice libratbag targets --
it had to be discovered, not copied.

### `0x90` -- battery and USB-connected state

The command replies on the short CMD report `0x05` with 8 bytes:

```
offset  0     1     2     3     4  5  6  7
        05    90    11    57    00 00 00 00
              |----- cmd echo
                    |     |------ nPower: battery percent (0x57 = 87)
                    |------------ nUsbConnect: 0x10 USB / 0x11 wireless
```

The semantics are not inferred from correlation: the vendor app's
`ReadPower` at `OemDrv.exe` `0x40a590` decodes them explicitly.

```
40a615  mov al, [esp+0x15]      ; reply byte 2
40a619  cmp al, 0x10
40a61b  jne 0x40a649
40a61d  movzx edx, [esp+0x16]   ; reply byte 3
40a628  mov dword [ecx], 1      ; *nUsbConnect = 1
40a62e  mov [ebp+0], edx        ; *nPower      = reply[3]
...
40a649  cmp al, 0x11
40a64d  movzx ecx, [esp+0x16]   ; reply byte 3
40a657  mov dword [eax], 0      ; *nUsbConnect = 0
```

Anything other than `0x10`/`0x11` makes the routine return 0 ("no
reading"), so unknown link codes must not be treated as either state. The
caller (`0x413ebb`) passes `nPower` first and `nUsbConnect` second to the
UTF-16 format string `ReadPower: nPower=%d, nUsbConnect=%d` at VA
`0x59afc8` (file offset `0x19a3c8`).

Observed across devices:

| device | reply[2] | reply[3] | meaning |
|---|---|---|---|
| wired `258a:002e` | `0x10` | `0x01` | USB-connected, **charging, 1%** |
| dongle `258a:002f` | `0x11` | `0x00` -> `0x57` | wireless, **87%** |

**Read the wired node while the cable is attached.** The two nodes answer
the same command but are not interchangeable: with the cable in, the mouse
turns its radio off, so the dongle replies `0x11` + `0x00` and cannot tell
charging from a flat battery. Both were captured at the same moment:

```
/dev/hidraw3 (258a:002e)  05 90 10 01 00 00 00 00   -> USB, 1%
/dev/hidraw1 (258a:002f)  05 90 11 00 00 00 00 00   -> wireless, nothing
```

`tools/battery.py` therefore prefers the wired node whenever it enumerates
and falls back to the dongle. Note that the *same* `reply[3] == 0x00` means
different things on the two transports: asleep on wireless, "gauge has not
reported yet" while charging.

### Sleeping behaviour -- important

When the mouse has been idle, the receiver returns `reply[3] = 0x00`. The
value populates a second or two after the device wakes (movement, cable
insert, button press). A reader must therefore:

- poll on an interval rather than read once,
- treat wireless `reply[3] == 0x00` as **"unknown / asleep"**, not as "0%",
- retry until a non-zero value arrives.

### Status: CONFIRMED

Validated in live use: the bar was observed going **100% -> 99%** during
ordinary use, and a direct read returned `0590116300000000` (`0x63` = 99)
on the wireless link. A field that decrements in normal use is a fuel
gauge, not a coincidental status byte.

A full discharge to `0` is not required, and may never be reachable: mice
commonly reserve the bottom few percent and shut down before reporting a
literal `0`. The real risk is not a wrong number but a **stale** one -- a
dead mouse stops answering, so the receiver has nothing new to report and a
naive reader would sit frozen on its last value. `tools/history.py`
therefore tracks the age of the last good reading and escalates:

| age of last live reading | bar shows | meaning |
|---|---|---|
| < 15 min | `M 99%` | fresh |
| 15 min - 6 h | `M?`, age in tooltip | stale, approximate |
| > 6 h | `M!!` "no signal ... may be flat" | device not reporting |
| never | `M--` | no reading yet |
| on USB | `M+ 99%` | charging, age irrelevant |

Thresholds are tunable via `REDRAGON_BATTERY_STALE` and
`REDRAGON_BATTERY_FLAT` (seconds). A merely *sleeping* mouse does not
trigger this -- only the absence of a live reading over time does.

## Config blob (cmd `0x11`, report id `0x08`, 520 bytes)

The reply is an 8-byte header (`[0x00]` report id `0x08`, `[0x01]` echoed
command, `[0x02..0x07]` zero) followed by the **146-byte general block at
`[0x08..0x99]`**. That is the exact body `0x11`/`0x21`/`0x31` writes back:
`SetGeneral` (`0x40a4d0`) copies `0x92` bytes from the buffer and sends them.
Everything from `[0x9a]` up is zero on both captures and is not carried by
this command. Every offset below is hex.

```
0000  08 11 00 00 00 00 00 00 64 13 01 15 00 02 00 04
0010  00 08 00 0c 00 10 00 00 ...
...
0090  00 00 00 01 02 ff 00 00 a5 ...
009a  00 00 ... (all zero to 0x207)
```

> These offsets are from the earlier **wired `258a:002e` `0x11` read**. The
> dongle `0x21` capture in `captures/` differs at `[0x0a]`/`[0x0b]` (rate
> code and level nibbles) but `[0x09]` is `0x13` in both; see #7.

| offset | meaning |
|---|---|
| `[0x08]` | `0x64`, hard-coded constant (`0x40b75d`) |
| `[0x09]` | **echoed** from the device; never written (`0x13`) |
| `[0x0a]` bits 0–3 | report rate: 1=125, 2=250, 3=500, 4=1000 Hz |
| `[0x0a]` bit 7 | second (Y) DPI axis present |
| `[0x0b]` low/high nibble | enabled level count / active level |
| `[0x0c]` | echoed, never written |
| `[0x0d..]` | X DPI table, one u16 per enabled level, `DPISET index + 1` |
| `[0x1d..0x2c]` | Y DPI table, same encoding, only if bit 7 of `[0x0a]` is set |
| `[0x2d..]` | one RGB triple per enabled level |
| `[0x45]` | active LED mode |
| `[0x46..0x8d]` | `LedOpt1..10` mode table |
| `[0x8e..0x97]` | logo LED options + colour, **echoed** |
| `[0x98]` | `0xa5`, hard-coded constant (`0x40ba2f`) |
| `[0x99]` | echoed `0x00`; the block ends with the 16-bit value `0x00a5` |

Both DPI tables are **packed**: a disabled level consumes no bytes. The
stored value is the 1-based index into `Cfg.ini`'s `DPISET` ladder, not a DPI
count — see `GUI-ANALYSIS.md` for the table and the disassembly.

`tools/decode_general_block.py` decodes every field above from a captured
reply.

## What is NOT known

**The battery field** is settled: `cmd 0x90` reply byte 3, confirmed live
and confirmed against the vendor code. Byte 2 is `nUsbConnect` (`0x10`
wired / `0x11` wireless, anything else = no reading); byte 3 is `nPower` on
both transports. `tools/battery.py` decodes both, prefers the wired node
while the cable is attached, and `tools/omarchy_bar_module.py` renders the
charging state as `M+ <pct>%`. See the `0x90` section above for the
disassembly.

Still open:

1. **Flash or RAM.** Not determined, and the most important one: it decides
   whether a malformed write is a harmless scare or a dead mouse. No
   firmware image ships with the installer and the bulk-data routines were
   not fully decoded.
2. **Whether a defaults-restore exists on the wire.** The `Restore` control
   has now been traced: it does not send a reset opcode. It installs a
   host-side template into the in-memory profile and then runs the ordinary
   apply path; the final wire write is inferred, not observed. No separate
   `Reset` control was identified in the vendor artefacts, and no distinct
   wire-level reset/defaults command was found. The candidate escape hatch
   remains a known-good blob re-applied through the write path, gated on #11.
   Physical recovery (DFU/button-hold/test pad/updater) is unverified and no
   Windows-free recovery route is known on the available evidence. See
   [GUI-ANALYSIS.md](GUI-ANALYSIS.md#recovery).
3. **The 520-byte blob field layout.** The general block is **mapped end to
   end** (#6): `[0x08..0x99]`, 146 bytes, every offset accounted for. Nothing in
   `[0x9a..0x207]` is carried by this command — `SetGeneral` memcpys exactly
   `0x92` bytes — and the span is zero on every capture, so it is not part of
   the `0x11`/`0x21`/`0x31` reply at all. It belongs to the PSD, macro and key
   matrix commands (`0x12`/`0x22`/`0x32` and friends), which are still only
   partly traced.
   Three bytes in the mapped block are **not fields**: `[0x09]`, `[0x0c]` and
   `[0x8e..0x97]` are echoed from the device because neither packer writes
   them. `[8] = 0x64` is a hard-coded constant at the start of the block, and
   `[0x98] = 0xa5` is a hard-coded constant near its end that has nothing to
   do with the key-matrix terminator.
4. Meaning of the special FunIDs `0x5b` / `0x5c` and the `0xf0`-`0xfa`
   group (probably the dedicated DPI / RGB / profile / fire buttons).

## Known risks

1. **Writes can brick these devices.** Multiple Sino Wealth GitHub issues
   document drivers soft-bricking mice by writing a malformed config blob.
   OpenRGB disabled its Sinowealth driver over exactly this. Mitigation:
   stay read-only until the blob format is fully understood, back up the
   config before any write, and never send `0x75`.

2. **Wireless sleep limits readback.** A 2.4 GHz mouse sleeps when idle and
   may only answer the receiver when recently moved. The RE guide notes you
   must poll every ~250-300 ms to wake the link. A battery indicator may
   therefore be "best effort, possibly stale" rather than live. The USB
   cable sidesteps this entirely: the wired node answers while idle, and is
   the only transport that knows the mouse is charging.

## Environment notes

- No `pip`, `pyusb`, or `hidapi` on this host. `tools/sinowealth.py` uses
  only `ctypes`/`fcntl` from the standard library, so nothing needs
  installing.
- `/dev/hidraw*` is root-only by default; see `docs/SETUP.md`.
- `usbmon` is available as a module but debugfs needs root. `wireshark-cli`
  is in the pacman repo if a raw capture is ever needed.
- Chromium is present, so a WebHID monkeypatch capture of the vendor's web
  control center is viable if one exists for this model.

## Suggested order of work

Steps 1-4 are done. The vendor app has been unpacked and its command table
extracted -- see [GUI-ANALYSIS.md](GUI-ANALYSIS.md). The battery, including
the charging flag, is settled. Remaining work, in order of value:

1. **Decode the remaining bulk-data/write routines** beyond the general-block
   packers already mapped at `0x40b750` / `0x40b9f0` (matrix, macro, PSD
   assembly) so a write can be constructed from evidence, not guessed.
2. **Establish a Windows-free recovery path** before any write. #9 traced the
   vendor `Restore` control: it is a host-side template re-apply, not a reset
   opcode, and no separate reset command or validated physical recovery route
   is known. A known-good blob + a tested, Windows-free re-apply procedure
   (and a named spare device) are prerequisites for #11.
3. Only then consider writing DPI / lighting from Linux -- see the risk
   notes in GUI-ANALYSIS.md.