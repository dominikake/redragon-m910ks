# Read-only config backup/viewer

`tools/config_backup.py` reads the M910-KS's 520-byte config replies and
decodes the 146-byte general block inside them: DPI levels, report rate, and
the ten-entry LED mode table. It is read-only by construction and is the
first safe artifact for any future work on writes.

## What it backs up — and what it does not

It backs up the **general block only**:

- DPI level table (X, and Y if the device has a second axis)
- enabled-level count and active level
- report rate
- the `LedOpt1..LedOpt10` lighting mode table (light/speed, RGB colours)

It does **not** back up:

- the **key matrix** (`0x12` / `0x22` / `0x32` — write-only)
- the **macro** (`0x30` — write-only)

The device exposes no read command for either. The manifest records this
explicitly, and every `show` prints the coverage warning. A backup is **not
a full restore point**; it is a rollback baseline for DPI/rate/lighting and a
record of what the device currently has configured.

## Usage

From the repo root:

```sh
# read every reachable profile and write a timestamped backup/
python3 tools/config_backup.py backup

# list backups
python3 tools/config_backup.py list

# print the latest backup (or a specific directory)
python3 tools/config_backup.py show
python3 tools/config_backup.py show backups/20261212T171233Z

# compare two backups: byte offsets and decoded fields
python3 tools/config_backup.py diff BACKUP_A BACKUP_B

# re-assert the read-only policy (no hardware)
python3 tools/config_backup.py self-check
```

`backup` options: `--root DIR` (default `backups/`), `--retries N`
(default 3), and `--all-on-dongle` (also try `0x11`/`0x31` on the dongle,
which are known to stall there).

Each backup directory contains:

- `manifest.json` — per-profile attempts, selected blob, sha256, decoded
  general block, completeness, and the coverage warning
- `profile_11.bin` / `profile_21.bin` / `profile_31.bin` — the raw 520-byte
  replies, when read
- `profile_XX.txt` — the decoded human-readable report

## Device notes

- The **dongle** (`258a:002f`) answers `0x21` with a 520-byte blob but
  stalls `0x11` and `0x31` (EPIPE). With only the dongle present, the backup
  will contain `0x21` and be marked `complete: false`.
- The **wired mouse** (`258a:002e`) is the better testbed; it is documented
  to answer `0x11`. Plug in the USB-C cable, make sure the udev rule and
  `input` group are in place (`docs/SETUP.md`), and replug/wait for the
  vendor `hidraw` node. Then `backup` will try all three profiles on the
  wired node and fall back per profile to the dongle where needed.
- A sleeping mouse can look like a stalled transfer. Nudge it, or use the
  wired node; the tool records the errno rather than calling the device dead.

## Observed on the wired device

With the cable connected, the tool read `0x11` (profile 1) and `0x21`
(profile 2) as 520-byte blobs. `0x31` (profile 3) returned `EPIPE` after 3
and after 6 retries; the dongle is not present in wired mode (the mouse
radio is off) and is separately known to stall `0x11`/`0x31`. So a wired run
is 2/3 and is marked `complete: false`. That is a coverage gap, not a silent
success: the manifest records the EPIPE and the missing profile. If profile
3 matters, the `0x31` command/sequence is the next thing to investigate.

### Keybind backup via the vendor export

The addendum (`docs/RECOVERY-RESEARCH-ADDENDUM.md`) resolves the Export/Import
question at the file-format level:

- `Export Profile` writes `pro.dct`: 15 × 5,816 = 87,240 bytes (`0x154c8`).
  Each slot is an 8-byte header (magic `0xfcaa1235`, in-use flag) plus
  363 × 16-byte key records (`dwFunID`, `dwMacroID`, `dwParameter`,
  `stCombo`) — the logical keybinds for all 363 keys in all 15 profiles.
- `pro.dct` does **not** contain the raw 80-byte matrix or macro bodies.
  Macro definitions are a separate `mac.dct`/`.mck` from macro Batch Export
  (`0x440ba0`, default `mac.dct`, `0x5c2`-byte records).
- So an export can back up current keybinds **if the app's `pro.dct` is
  current and the bindings were set/saved through the app**; it cannot capture
  settings made outside the app or a stale/reset app database. It is a
  host-side snapshot, not a device dump.
- `Import Profile` is a write path (loads the file and re-applies through the
  normal apply path). It is Windows/VM-dependent and stays gated; on the
  single device it carries the same risk as any Linux write. Do not use Import
  as a first write without a spare.
- The 1:1 mapping from `pro.dct` records to the device's raw matrix is
  Inferred; a round-trip (export → import → compare `0x12`/`0x22`/`0x32`)
  needs a spare and a sniffer.

Practical: export-only on a healthy device in a VM, save the files off-VM,
record sizes/sha256, and inspect them with a parser. This is a backup, not
Linux recovery.

## Safety

The only SET_FEATURE this tool sends is on the CMD report (`0x05`) with read
commands `0x11`/`0x21`/`0x31`; the reply is read with GET_FEATURE on `0x08`.
It never passes `allow_write=True`. `tools/safety.py` enforces the policy and
makes `0x75` unreachable. Run `python3 tools/safety.py` and
`python3 tools/config_backup.py self-check` before relying on it.

## Recovery

The backup is a rollback baseline, not a recovery path. See
`docs/RECOVERY-RESEARCH.md` for the current investigation into any
Windows-free recovery route for writes. No spare device and no validated
recovery route are assumed; the write path stays closed until then.