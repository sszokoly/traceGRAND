# traceGRAND

Grandstream syslog monitoring tool

## Packet-capture API

The asynchronous ATA client offers independent status, Start, Stop, download,
and explicit Delete operations:

```python
from pathlib import Path
from tracegrand.ata import ATAClient

async def save_capture():
    Path("captures").mkdir(exist_ok=True)
    async with ATAClient() as ata:
        await ata.packet_capture_download("captures/caller-selected.zip")
        # Optional, destructive: only request this after a successful local save.
        await ata.packet_capture_delete()
```

Direct API downloads stream the original bytes atomically to the supplied
destination. They do not validate/extract PCAP contents, choose serial-based
names, grant public read access, or automatically delete the ATA copy.

`packet_capture_start()` selects **With Secret Key Information = No**
(`P22419="0"`). Stop reads and preserves the current option. These commands
remain independent of explicit Delete and do not replay uncertain mutations.
The option controls inclusion of TLS-analysis key information, not ZIP
password protection; disabling it is not proof that a damaged download was
encrypted.

`await ata.system_serial_number()` reads the device's System Info serial
through authenticated `api.values.get` using the existing session. It returns
the nonblank firmware string unchanged or raises a documented ATA client
error; it does not change device settings. The browser's `/status/systemInfo`
route is not treated as a data API.

## Saved PCAPs

The dashboard publishes **PCAP only** in `captures/` relative to the directory
where you launched it, creating that directory as needed. It reads the ATA's
System Info serial and samples computer-local export time when the validated
capture is ready for publication under the permission policy described below:

```text
captures/<serial>_<YYYYmmdd@HHMMSS>.pcap
captures/35400882A4_20261202@204550.pcap
```

There is no UTC substitution, invented serial, random/microsecond component,
or collision suffix. A normal file at the exact generated name is overwritten
by **atomic replacement**, never early truncation or a copy/delete fallback.
Pre-publication failure preserves the earlier file's bytes and mode.
Successful replacement carries the prepared PCAP's permissions, not the old
inode's mode. Same-second or repeated-local-time collisions irreversibly
replace the earlier export; there is no versioned backup or power-loss recovery
guarantee. Differently named captures, old ZIPs, and logs remain untouched.

`Download started` appears when transfer begins. A ZIP is owned temporary
input, not a second successful export artifact. Remote Delete is eligible only
after PCAP publication, this operation's temporary cleanup, and a fresh
stopped/available status check. Failed or cancelled pre-publication work does
**not** delete the ATA capture. Post-publication local/remote cleanup failure
retains the PCAP and reports its path. Do not use Web capture controls and
dashboard capture controls concurrently: the ATA has no verified conditional
Delete operation to protect against an external file replacement.

## Accepted capture contents

Dashboard export accepts complete **classic PCAP 2.4**, including both byte
orders and microsecond/nanosecond timestamps, either directly or inside a
regular single-disk stored/DEFLATE ZIP. Header-only zero-packet captures are
valid. Names and capture signatures identify candidates; exactly one complete
classic PCAP must be present. Extra or malformed capture candidates are not
silently ignored.

The entire ZIP is checked, including CRC/decompression of discarded auxiliary
files. Only the PCAP is published: ordinary metadata and separate TLS key-log
files are not exported. PCAPNG, ZIP64, multi-disk archives, encrypted entries,
unsupported compression, unsafe paths/links/special files, corrupt/truncated
data, ambiguous captures, and HTML/JSON responses fail safely. Export never
asks for an archive password or renames arbitrary bytes to `.pcap`.

Dashboard limits are **256 entries**, **1 MiB** of central-directory metadata,
and **512 MiB** of cumulative actual expanded output, including auxiliaries.
Processing uses **64 KiB** chunks; plain PCAP preparation has the same output
limit. Limit failures retain the ATA copy and preserve an earlier local
destination. Completed failed input is retained for diagnosis when storage
permits, privately on POSIX and with Windows default/inherited permissions.
Incomplete transfer and extraction output is cleaned. These dashboard limits
and validation rules do not apply to the direct raw-download API.

## Failed export inputs and cancellation

A complete raw input that fails before publication is retained for diagnosis,
when storage permits, at a path such as
`captures/.failed-captures/<operation-id>/download.bin`. The notice identifies
the failure stage and `Input retained: <path>` without printing response bodies,
payloads, credentials, or tokens. This raw evidence is **not** a successful
public PCAP. POSIX diagnostic storage is private. Windows diagnostic files
keep default/inherited permissions, with no Windows privacy guarantee.
No automatic retention purge is performed; review and remove unneeded
diagnostic inputs yourself.

If diagnostic-directory creation or relocation fails, the complete input
stays in its owned `.capture-*` staging location when possible, under the same
platform permission policy, and the storage/retention limitation is reported.
Earlier captures are never evicted
to make space, and the ATA copy is retained. Incomplete transfers and partial
extraction are cleaned where possible. A temporary-cleanup failure after
publication keeps the PCAP but prevents remote Delete for that operation,
even if a later local cleanup retry succeeds.

Cancellation signals cooperative workers between chunks and before
replacement, then waits for already-dispatched work to settle. Before commit,
the preceding destination survives; if atomic replacement committed, the
new complete PCAP survives. A replacement already in flight is not rolled
back over another writer's result. Complete pre-publication cancelled input
can still be retained under that policy; an unfinished stream is not a
diagnostic capture. Shutdown never starts a subsequent remote Stop or Delete or emits
late UI updates.

## Capture file access

Dashboard PCAP exports use owned staging. On POSIX, directories are `0700`
and raw/prepared files start at `0600`. Raw downloads and failed-input
diagnostics never receive the POSIX public PCAP read grant.

Before publication, the prepared POSIX PCAP receives **`a+r`**, preserving
other mode bits (`0600` normally becomes `0644`). No execute rights are added,
ownership stays unchanged, and the exporter does not broaden parent-directory
access. Restrictive parent traversal may still limit access.

Windows keeps default/inherited permissions for staging, raw input, PCAPs,
and diagnostics. The exporter does not inspect or modify Windows ACLs or
emulate read access with mode/read-only-attribute changes. No Windows ACL
support is required. No public-readability or diagnostic-privacy guarantee
applies on Windows; access depends on the existing filesystem policy.

Captures can contain sensitive traffic. The final POSIX PCAP intentionally
becomes readable to other local users where directory access permits it.
Required POSIX mode support must succeed before publication; an unsupported
or failed mode operation preserves the preceding local destination and ATA copy.

## Dashboard capture controls

```sh
tracegrand-tui --ata-url http://192.168.2.1
python -m tracegrand.tui --ata-url http://192.168.2.1
```

The `Capture` heading is above the packet-capture toggle. The dashboard polls
ATA status rather than guessing from button clicks. The existing `ATA_URL`,
`ATA_USERNAME`, and `ATA_PASSWORD` environment settings also apply.
Only verified `Idle` (stopped) and `Capturing` states enable controls;
unrecognized states are unavailable, not assumed stopped.

- Blue `Start` selects **With Secret Key Information = No** (`P22419="0"`)
  regardless of the previous option. **It first deletes an existing ATA
  capture**, if available, so download anything you need to keep first.
  Confirmed success shows red `Stop` and `Capture started` at bottom right.
- Red `Stop` stops packet capture, returns to blue `Start`, and shows
  `Capture stopped` at bottom right. Download becomes blue only when the ATA
  reports an available stopped capture.
- Download is grey/disabled when no capture file exists, status is unknown, an
  action is busy, or capture is running. It never automatically stops capture.
  `Download started` precedes transfer; `Saved PCAP: <path>` identifies a
  committed export. Download follows the PCAP-only save-before-delete workflow
  above and returns to grey after remote absence is confirmed. Cleanup
  warnings identify the saved PCAP, not a ZIP; pre-publication failures report
  their stage and any retained-input path without claiming a save or privacy.

Capture notices stay at the bottom right without reflowing the dashboard.
A new capture message replaces the previous one and restarts its three-second
expiry; notices do not take keyboard focus.

Network/file work runs asynchronously. Repeated activation while busy is
ignored, and uncertain commands are not automatically replayed. Tab/Shift+Tab,
Enter, and mouse activation work for enabled controls.

Packet Capture is independent of the bottom menu's `s=Start` / `s=Stop`,
which controls syslog receiving, event following, and ATA syslog setup. Capture actions do
not change filters, event/parser selections, retained events, or raw syslog
logging. Per-port Recording buttons remain **placeholders** and send no ATA
recording requests.

For an offline dashboard, explicitly disable **all** ATA access:

```sh
tracegrand-tui --model HT818V2 --no-discovery
```

`--model` alone overrides layout and skips hardware discovery; it does not
disable capture status/actions or trace syslog setup. `--no-discovery` also disables capture controls.
The same options work with `python -m tracegrand.tui`.

Confirming Quit closes local workers and HTTP resources but does **not**
automatically stop or delete ATA packet capture. Incomplete work is cancelled
and awaited; completed local PCAPs are retained. Complete pre-publication
input follows the diagnostic retention rules above. No later remote cleanup
is started. An already-dispatched Delete may have executed; its uncertain
outcome is not replayed or described as a retained ATA copy.
Cancelling Quit leaves tracing and any pending capture action running.

## FXS registration status

The one-line registration row sits between the diagnostic controls and the
two-line entity titles. Its indicators stay centered on the corresponding
FXS columns while panning or resizing.

- Green means the ATA reports `Registered`; grey means `Not Registered`.
- While tracing is stopped or starting, indicators are **blank**. The row
  and separators stay in place. Preloading an input file does not poll or
  display historical registration.
- Polling starts only after live UDP/follower readiness and successful ATA
  syslog setup. The first result is requested immediately; until it completes,
  indicators remain blank.
- A failed or timed-out observation while tracing shows **red literal `N/A`
  text, without a circle**, centered on its FXS column. A later successful poll restores
  green/grey. Waiting for another device operation is not itself a failure.
- Stop cancels and awaits registration polling and clears its indicators.
  Packet-capture polling remains independent and keeps its existing interval.

```sh
tracegrand-tui --update-secs 5
python -m tracegrand.tui --update-secs 2.5
```

Without `--update-secs`, the default comes from global `UPDATE_SECS = 10` in
`src/tracegrand/tui/app.py`. Positive, finite fractional seconds are accepted.
The delay is measured after each completed attempt, so slow reads never
create overlapping or catch-up polls. Global `PORT_STATUS_TIMEOUT_SECS = 3`
in the same file bounds the complete status observation, including any
authentication and status HTTP requests, but not waiting for the shared
device-operation lock. A failed registration read does not stop syslog
tracing or replay any device mutation.

Registration shares the existing ATA session and lock with capture/syslog
setup. `--model` alone still permits registration when tracing is ready;
`--no-discovery` disables all ATA access and keeps the row blank even during
local tracing. Only known FXS entities receive indicators; SIP, ATA, FXO,
and unidentified analog entities remain unmarked. HT818/HT818V2 status
retrieval covers all eight ports without changing raw firmware fields.

## Syslog input and live tracing

An optional positional filename is **read-only input**, parsed from the
beginning on launch. Existing SIP and FXS events appear without pressing Start.
After loading, `s=Start` opens the event-type selection for live tracing;
preload uses the available default parsers independently of that selection.
Loading is shown in the status area, and live Start is disabled until it
finishes or reports an input error. Navigation, filtering, and Quit remain
available. Retained rows use the existing first-in capacity and Call-ID colors.

```sh
sudo "$(command -v uv)" run python -m tracegrand.tui data/syslog_working_0000.txt
tracegrand-tui data/syslog_working_0000.txt --model HT818V2 --no-discovery
python -m tracegrand.tui data/syslog_working_0000.txt --output live/session.log
```

New live traffic goes to `syslog.log` by default, **never to the input**.
Use `--output PATH` to change the live output. The input and output must be
separate: equality, symlink/hard-link aliases, and paths exposed to live-log
rotation are refused before Start can write anything. If the input itself is
`syslog.log`, choose another `--output`. This changes the old positional-output
usage: replace `tracegrand-tui live.log` with `tracegrand-tui --output live.log`
when you only want a custom live output. With no input, Start follows the
output from its initial EOF; Stop/Start never replays prior live history.
Stop preserves preloaded rows, filters, and remembered event-type selections.

On confirmed live Start, the follower establishes its boundary and the UDP-514
listener binds **before** the ATA is configured for DEBUG logging, SIP
messages, and RFC3164 headers. This PC's ATA-facing IPv4 address is detected
from the route to `--ata-url` (or `ATA_URL`); no particular subnet is assumed.
The existing `ATA_USERNAME` and `ATA_PASSWORD` settings apply. Setup is
serialized with capture operations and hardware discovery. UDP 514 may require
root or equivalent bind privileges, and inbound UDP must be permitted by the
host firewall. Preloading alone does not need those privileges.

Destination, bind, or ATA setup failures are reported and release the local
receiver/follower; uncertain ATA writes are not automatically retried. Explicit
`--no-discovery` skips all ATA access and route detection while still allowing
local UDP tracing and file preload. `--model` only skips hardware discovery.
Stop/Quit flush accepted datagrams but do not restore or disable ATA syslog
settings; packet-capture Stop/Delete is never an automatic exit action.

### AudioCodes Syslog Viewer exports

The existing parser also accepts Grandstream collector logs exported by
AudioCodes Syslog Viewer. No separate parser, format switch, or conversion of
the original file is needed:

```sh
tracegrand data/syslog_working.txt
tracegrand-tui data/syslog_working.txt --model HT818V2 --no-discovery
```

Collector records may end with AudioCodes' literal `\n` marker before the
physical line ending. Parsing removes only that final export marker; interior
escapes remain literal, and neither input files nor raw live logs are rewritten.
Ordinary and exported records can coexist in one file. The shared event API
(`iter_syslog_events`), text CLI, TUI preload, and live following all use this
same normalization.

The existing SIP collector additionally reconstructs supported split Contact
UUID-instance, Digest authorization/challenge, and Record-Route headers from
immediately adjacent, same-source exported records. Complete SIP messages must
still match the logger's declared byte length. Foreign records, diagnostics,
invalid tails, and unsupported or truncated continuations are not guessed or
padded into messages. This preserves normal SIP/FXS handling rather than
displaying only escaped “183 Session Progress” responses.
