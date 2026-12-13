# Redragon M910-KS Ranger Lite — Linux battery indicator

Reverse-engineered battery indicator for the **Redragon Ranger Lite
M910-KS** wireless gaming mouse.

## The short version

The mouse is **Sino Wealth** (`258a:002f` dongle / `258a:002e` wired), not
Holtek. Every Redragon Linux tool on GitHub targets Holtek `04d9` devices,
which is why none of them support this model. libratbag has a
`sinowealth` driver but **no battery support and no device file** for
either USB ID.

Battery reading (reverse-engineered and **confirmed** in live use):

```
SET_FEATURE(report 0x05, [0x05, 0x90, 0, 0, 0, 0])
GET_FEATURE(report 0x05, 8)
  -> [2] = nUsbConnect (0x10 USB/wired, 0x11 wireless)
     [3] = battery percent, 0x00 while the wireless link has nothing to say
```

The command answers on **both** transports, and they mean different things:

| node | when it is the source | reports |
|---|---|---|
| dongle `258a:002f` | mouse on 2.4 GHz | charge level of the wireless mouse |
| cable `258a:002e` | USB cable attached | charge level **and** that it is charging |

While the cable is in, the mouse turns its radio off, so the dongle answers
`0x11` + `0x00` ("asleep") no matter what the charge is. The wired node is
the only honest source then, and the reader prefers it whenever it
enumerates. Observed `0x57` = 87%, and the bar was seen going 100% -> 99% in
normal use.

Standard library only — no pip, pyusb, or hidapi.

## Charging

Plugged in, the bar shows `M+ 1%` (class `charging`) instead of a stale
wireless number, and it never says "may be flat" while the cable is
attached. If the gauge has not reported yet it shows `M+` with a tooltip
saying so; at 100% the tooltip says "charged, still on USB".

The USB-connected flag is not a guess: the vendor app's own `ReadPower`
(`OemDrv.exe` `0x40a590`) maps reply byte 2 to `nUsbConnect` (`0x10` -> 1,
`0x11` -> 0, anything else -> failure) and copies byte 3 into `nPower` in
both branches. See `docs/GUI-ANALYSIS.md`.

## Staleness (why a dead mouse won't lie)

A flat or out-of-range mouse stops answering, so the receiver has nothing
new to report. Rather than freezing on the last number, the bar escalates
with the age of the last live reading:

| age | shows | meaning |
|---|---|---|
| < 15 min | `M 99%` | fresh |
| 15 min – 6 h | `M?` + age in tooltip | stale, approximate |
| > 6 h | `M!!` "no signal … may be flat" | not reporting |
| never | `M--` | no reading yet |
| on USB | `M+ 99%` | charging (age is irrelevant) |

Tune with `REDRAGON_BATTERY_STALE` / `REDRAGON_BATTERY_FLAT` (seconds).
A *sleeping* mouse never triggers this -- only the passage of time does.

View the discharge curve:

```sh
python3 tools/plot.py            # ASCII chart + verdict
python3 tools/plot.py --csv      # export for a real graph
```

## Quick start

```sh
# 1. Grant access (one-time; see docs/SETUP.md, then log out/in)
sudo usermod -aG input "$USER"
sudo tee /etc/udev/rules.d/99-redragon-m910ks.rules >/dev/null <<'EOF'
KERNEL=="hidraw*", ATTRS{idVendor}=="258a", ATTRS{idProduct}=="002f", MODE="0660", GROUP="input", TAG+="uaccess"
KERNEL=="hidraw*", ATTRS{idVendor}=="258a", ATTRS{idProduct}=="002e", MODE="0660", GROUP="input", TAG+="uaccess"
EOF
sudo udevadm control --reload-rules && sudo udevadm trigger --subsystem-match=hidraw

# 2. Read the battery
python3 tools/battery.py --retries 5

# 3. Confirm it tracks charging state
sudo python3 -B tools/confirm.py --seconds 300 --every 10 --log captures/battery-log.txt
```

## Omarchy bar indicator

Already wired into `~/.config/omarchy/shell.json` as a `type: "command"`
module running `~/.config/omarchy/bar/scripts/omarchy_bar_module.py`
(refreshes every 60s, click re-reads). It shows a mouse glyph plus percent,
`M+` while charging on USB, and is greyed when asleep. Restore the previous
bar with:
`cp ~/.config/omarchy/shell.json.bak-battery ~/.config/omarchy/shell.json`.

## Background refresh (systemd timer)

`./install.sh` copies the tools to `~/.local/share/redragon-m910ks/` and
enables a user timer that re-reads every 2 minutes:

```sh
./install.sh                 # install + enable timer
./install.sh --no-timer      # files only, no timer
./install.sh --uninstall     # remove timer and units
systemctl --user status redragon-battery.timer
```

Why 2 minutes: the mouse auto-sleeps after ~1 minute idle, so polling
faster mostly returns "asleep" and burns USB traffic. Polling *does not*
wake a sleeping mouse — forcing the link awake to get a faster reading
would drain the very battery being measured. The timer keeps the bar fresh
while you're actively using the mouse, and keeps the USB read off the bar's
critical path.

## UPower bridge (optional)

Publishes an `org.freedesktop.UPower.Device` on the session bus plus a
status file for scripts:

```sh
python3 tools/upower_bridge.py            # serve (Ctrl-C to stop)
cat "$XDG_RUNTIME_DIR/redragon-m910ks-battery.txt"
```

## Config backup/viewer (read-only)

`tools/config_backup.py` saves the 520-byte config replies for the profiles
it can reach and decodes the 146-byte general block (DPI levels, report
rate, LED mode table). It never writes: the only SET_FEATURE it sends is a
read command (`0x11`/`0x21`/`0x31`) on the CMD report, with the reply read
from report `0x08`.

```sh
python3 tools/config_backup.py backup
python3 tools/config_backup.py list
python3 tools/config_backup.py show
python3 tools/config_backup.py diff BACKUP_A BACKUP_B
python3 tools/config_backup.py self-check
```

**Coverage limit:** the key matrix (`0x12`/`0x22`/`0x32`) and macro (`0x30`)
are write-only — the device has no read command for them — so they are not
backed up. A backup is not a full restore point; it is a rollback baseline
for the general block. See [`docs/BACKUP.md`](docs/BACKUP.md) for the
wired-vs-dongle behavior (the dongle answers `0x21` but stalls `0x11`/`0x31`;
the wired mouse is the better testbed) and the manifest format.

## Layout

| Path | What it is |
|---|---|
| `tools/sinowealth.py` | Minimal HID transport. Standard library only. |
| `tools/safety.py` | **Read-only policy.** Refuses writes; makes `0x75` unreachable. Self-check: `python3 tools/safety.py`. |
| `tools/battery.py` | **Main reader.** Charge % via cmd `0x90`, from the cable when attached, else the dongle. |
| `tools/history.py` | Persistent reading history + staleness tracking. |
| `tools/plot.py` | Render the discharge curve / CSV export from history. |
| `tools/confirm.py` | Timestamped sampling harness. |
| `tools/omarchy_bar_module.py` | Waybar-style JSON for the Omarchy bar. |
| `tools/upower_bridge.py` | D-Bus UPower.Device bridge + status file. |
| `tools/sweep.py` | Command-ID enumeration via the echo oracle. |
| `tools/watch.py` | Poll one command and report changes. |
| `tools/probe.py` | Read-only protocol probes. |
| `tools/sniff.py` | Passive listener for spontaneous reports. |
| `tools/verify_vendor_cmds.py` | Read-only check of the vendor command table. |
| `tools/profile_diff.py` | Map the config blob using the mouse's own buttons. Sends nothing. |
| `tools/config_backup.py` | **Read-only backup/viewer** for the general block. Matrix/macro are write-only and explicitly not backed up. |
| `docs/BACKUP.md` | Backup usage, coverage limits, wired-vs-dongle notes. |
| `tests/test_config_backup.py` | Pure-logic tests for the backup viewer/diff (no hardware). |
| `tools/re_pe.py` | Minimal PE reader: sections, exports, VA↔offset. Offline. |
| `tools/re_cmds.py` | Recovers the SendCmd/GetCmd call sites and the command byte before each. Offline. |
| `tools/re_fn.py` | Prints one function from an objdump disassembly. Offline. |
| `docs/PROTOCOL.md` | Full findings: wire format, command table, unknowns. |
| `docs/GUI-ANALYSIS.md` | RE of Redragon's Windows control panel: command table, write sequence. |
| `docs/SETUP.md` | udev rule, group setup, troubleshooting. |
| `install.sh` | Installs tools + the systemd user timer. |
| `systemd/` | `redragon-battery.service` / `.timer` units. |

## Design constraints

- **Zero dependencies.** No pip/pyusb/hidapi; `fcntl`/`ctypes` only.
- **Read-only until proven otherwise.** *No tool in this repo sends a config,
  matrix, macro or PSD write.* The full command set is known
  ([`docs/GUI-ANALYSIS.md`](docs/GUI-ANALYSIS.md)) and the write half is
  deliberately unused.
- **Sleep-aware.** The mouse sleeps when idle and returns `0x00`; every
  consumer treats that as *unknown*, never as *0%*. On the cable the same
  `0x00` means "charging, level not reported yet" -- still not 0%.

### Safety policy

Sino Wealth devices have a documented history of soft-bricking from malformed
writes — OpenRGB disabled its driver over exactly this. That history, plus
one device and no spare, is why the write half of the protocol is understood
but untouched.

Two things are worth being precise about:

- **Whether settings live in flash or RAM is not ours to choose.** The device
  commits its own changes to storage the moment you press a button on the
  mouse. That is safe, because the value is one the device considers valid.
  The risk being avoided is *us* crafting 520 bytes and hoping.
- **Recovery has to be reachable without Windows.** A mouse that is
  recoverable in principle, but only by running Redragon's Windows updater,
  is not recoverable for a Linux-only user. Functionally a brick. See #9.

Command `0x75` (DFU) is never sent and has no override path. Writes require
an explicit `allow_write=True` at the call site, so any write shows up in a
diff. Both are enforced in code by `tools/safety.py`, which every send routes
through — not by convention.

```sh
python3 tools/safety.py                             # policy self-check, no hardware
python3 tools/verify_vendor_cmds.py --guard-test    # adversarial, sends nothing
```

Lifting the policy requires establishing a recovery path that does not depend
on Windows (#9) — not merely a successful read.

## Status

- [x] Identify chipset + USB IDs (`258a:002f` / `258a:002e`)
- [x] Decode vendor HID descriptor; match libratbag's Sinowealth wire format
- [x] Dependency-free HID transport
- [x] Confirm transport (firmware `2876` matches official driver filename)
- [x] Command-support oracle (byte 1 echoes the command id)
- [x] Enumerate the command space (`0x01`,`0x02`,`0x11`,`0x21`,`0x90`)
- [x] **Locate battery: cmd `0x90`, byte 3, on the dongle**
- [x] Confirm reading live (observed 100% -> 99% in normal use)
- [x] **Charging state from the wired node** — `nUsbConnect`, `0x40a590`
- [x] Omarchy bar indicator + UPower bridge built
- [x] Stale/flat detection so a dead mouse never shows a frozen percent
- [x] Persistent history + discharge-curve plotter
- [x] **Reverse engineer the Windows control panel** — full vendor command
      table, config layout and write sequence (`docs/GUI-ANALYSIS.md`)
- [x] **Read-only config backup/viewer** — general block only; matrix/macro
      are write-only and explicitly excluded (`tools/config_backup.py`,
      `docs/BACKUP.md`)
- [x] **Recovery research** — no validated Windows-free path; matrix/macro
      are write-only. `tc_reset` is a real control but has no main-dispatcher
      branch and does not use the defaults template; wire effect Unknown.
      Export/Import is resolved: `pro.dct` is a full 15×363 logical keybind
      table (87,240 bytes); macros are separate (`mac.dct`, `0x5c2` records).
      Export is a host-side backup; Import is a gated Windows/VM write, not
      Linux recovery. Reports: `docs/RECOVERY-RESEARCH.md` and
      `docs/RECOVERY-RESEARCH-ADDENDUM.md`.

Not affiliated with or endorsed by Redragon. Reverse engineering for
personal use on hardware the user owns.