# traceGRAND

Grandstream syslog monitoring tool

## Launch

Use Python 3.14 or newer and install the project dependencies:

```sh
uv sync --frozen
uv run python -m traceGRAND --help
sudo "$(command -v uv)" run python -m traceGRAND
```

The dashboard opens stopped, with no preload input and `syslog.log` as the
default live output. UDP port 514 may require root or equivalent bind
privileges when starting live tracing; file preload alone does not.
Within an environment where the project is installed, the same application
is available as `python -m traceGRAND`.

`src/traceGRAND.py` is a thin launcher for the installed lowercase `tracegrand`
package, not a self-contained distribution. The later self-contained
`python3 traceGRAND.py` distribution is not implemented; dependencies are
still required.

### Migrating older launch commands

The `tracegrand-tui` command and `python -m tracegrand.tui` launcher have been
removed. Use `python -m traceGRAND` with the same dashboard arguments instead;
there are no compatibility redirects or replacement console scripts.

The installed `tracegrand` text event printer and its `--follow` mode are
retired, with no text-output mode in the dashboard. The lowercase library,
including `format_event` used by `examples/ata_event_monitor.py`, remains
available to Python consumers. Lab examples are not dashboard launch aliases.
The standalone syslog receiver remains independently executable as
`python -m tracegrand.syslog_receiver` or by its source file; it is not removed
or redirected to the dashboard.

## Standalone syslog receiver

This retained capture utility is not a dashboard launcher. With the normal
project dependencies installed, either command runs it independently:

```sh
python -m tracegrand.syslog_receiver
python src/tracegrand/syslog_receiver.py
```

Prefix either command with `uv run` to use the project environment. The
source-file form assumes the project working directory. Neither form opens
the dashboard or configures the ATA automatically.

Settings live in `src/tracegrand/syslog_receiver.py`: `SYSLOG_PATH` defaults
to `Path("syslog.log")` relative to the launch directory, `SIZE = 1` sets
the rotation threshold to one decimal megabyte (1,000,000 bytes), and `ROTATE = 5`
retains the active file plus five prior archives. `ROTATE = 0` disables
rotation. Ctrl-C closes UDP input and flushes accepted datagrams before exit.

The receiver binds `0.0.0.0` on UDP port 514. Unix-like systems may require
root or equivalent bind privileges; Windows and other hosts must permit
inbound UDP 514 through their firewall. Configure the ATA with a concrete
ATA-reachable address for this PC, not the wildcard `0.0.0.0`.

### Live capture file sharing

Dashboard live tracing follows the receiver's rotating raw capture. On Windows,
its application-owned live reader permits read, write, and **delete sharing**
so the reader does not prevent capture renaming. This is a sharing mode, not a
permission grant: it does not change ACLs, read-only attributes, or file access
rights. It uses the Python standard library with no additional dependency.
An external reader, editor, backup tool, or antivirus can still block rotation
if it holds an incompatible handle. Finite preload reading remains read-only
and unchanged.

### Rotation policy

Before a complete datagram would exceed the byte limit of a nonempty capture,
the writer flushes/closes its stream and archives the capture with an **atomic
same-directory rename**. Archive names are `<SYSLOG_PATH>.<YYYYmmddHHMMSS>`,
using local rotation time. A same-second collision replaces that exact archive;
there are no collision suffixes, pre-deletion, or copy/delete fallbacks.
The receiver prunes the oldest matching timestamped archives, reopens the
active path, and writes the complete triggering record. An oversized datagram
is written whole when the active capture is empty.

Windows uses extended namespace operations to replace or prune an archive
while application-owned readers still drain it. An explicitly unsupported
operation can select traditional atomic replacement or normal deletion;
sharing/access failures are not retried. A pending archive name is not
silently counted as successfully pruned. If the filesystem cannot perform the
requested operation, capture stops with an error.

`ROTATE` bounds visible archive names, not immediate disk-block reclamation:
an open reader can retain bytes of an archive after its name is replaced or
removed. The follower drains the file it already owns, then follows the new
active file without historical replay. It does not recover intermediate
archives it never opened before they were overwritten or pruned. The existing
`SIZE`/`ROTATE` settings and standalone launch commands are unchanged.

### Rotation failures

A terminal persistence failure stops UDP collection and changes the dashboard
to **Stopped**. Read the error notification, or hover over the **Stopped**
indicator for the last trace notice. Rotation errors distinguish `archive
rename`, `retention pruning`, and `active-capture reopen`, naming the affected
local paths and OS reason with available `errno` and `WinError` codes. The
tooltip retains the detail until a later trace notice replaces it; diagnostics
do not include datagram contents or ATA credentials.

A rotation failure is not a UDP bind failure: a running receiver can lose
capture-file access even though UDP 514 was bound successfully. Check the
reported filesystem operation and incompatible open handles, read-only state,
or access restrictions rather than automatically changing firewall/bind
settings. There is no hidden retry or automatic restart.

A rejected archive rename leaves the active capture and prior destination
archive unchanged. If rename already succeeded, later pruning/reopen failure
keeps the successfully archived bytes; failed pruning can leave excess
archives. A terminal persistence failure cannot promise persistence of queued
datagrams, and unwritten records are not counted as persisted. Do not delete or
truncate logs to conceal the error.

### Retry after a rotation failure

First resolve the blocker identified by the error—for example, close the
external reader holding an incompatible Windows handle. After the failed trace
has finished cleanup, press **s** and confirm **Start** again in the same
dashboard. Keep the same capture path and existing capture bytes: no log
deletion/truncation, history clearing, launcher change, or application restart
is required.

The new session retains the confirmed event selection, display filter, and
displayed history, but starts fresh parser state and skips preexisting log
records. Incomplete SIP reconstruction from the failed session is not reused.
The next datagram can immediately rotate a still-full capture; a successful
retry remains running. If the blocker is still present, the attempt stops
again with the rotation error instead of silently bypassing rotation.

## Packet-capture API

The asynchronous ATA client offers independent status, Start, Stop, download,
and explicit Delete operations:

```python
from pathlib import Path
from tracegrand.ata import ATAClient

async def save_capture():
    Path("captures").mkdir(exist_ok=True)
    async with ATAClient() as ata:
        await ata.packet_capture_download("captures/caller-selected.tgz")
        # Optional, destructive: only request this after a successful local save.
        await ata.packet_capture_delete()
```

Direct API downloads stream the original bytes atomically to the supplied
destination. They do not validate/extract PCAP contents, choose serial-based
names, grant public read access, or automatically delete the ATA copy.
The illustrative `.tgz` suffix matches the ATA browser's `capture.tgz`;
the caller-selected filename does not convert or determine the response format.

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
guarantee. Differently named captures, old ZIPs/TGZs, and logs remain untouched.

`Download started` appears when transfer begins. A ZIP or TGZ is owned temporary
input, not a second successful export artifact. Remote Delete is eligible only
after PCAP publication, this operation's temporary cleanup, and a fresh
stopped/available status check. Failed or cancelled pre-publication work does
**not** delete the ATA capture. Post-publication local/remote cleanup failure
retains the PCAP and reports its path. Do not use Web capture controls and
dashboard capture controls concurrently: the ATA has no verified conditional
Delete operation to protect against an external file replacement.

## Accepted capture contents

Dashboard export accepts complete **classic PCAP 2.4**, including both byte
orders and microsecond/nanosecond timestamps, either directly, inside a
regular single-disk stored/DEFLATE ZIP, or inside a **gzip-compressed TAR
(TGZ)** such as the ATA's `capture.tgz`. Detection uses contents, not the
download suffix or an assumed member name. Header-only zero-packet captures
are valid. Names and capture signatures identify candidates; exactly one
complete classic PCAP must be present. Extra or malformed capture candidates
are not silently ignored.

The entire ZIP or TGZ is checked, including CRC/decompression of discarded auxiliary
files. Only the PCAP is published: ordinary metadata and separate TLS key-log
files are not exported. PCAPNG, ZIP64, multi-disk archives, encrypted entries,
unsupported compression, unsafe paths/links/special files, corrupt/truncated
data, ambiguous captures, and HTML/JSON responses fail safely. Export never
asks for an archive password or renames arbitrary bytes to `.pcap`.

TGZ supports ordinary v7/USTAR/GNU regular files and directories, bounded
GNU long names, and supported local/global PAX metadata. Safe relative paths,
including leading `./`, are allowed; every raw/effective path is checked,
including ignored auxiliaries. PAX `path` and `size` affect member selection
and framing; supported time/identity fields are ignored rather than applied
to the filesystem. Metadata uses UTF-8; binary/unsupported header encodings,
unknown PAX keys, link metadata, sparse-file encodings, special files, and
unsupported layout-changing extensions are rejected. Archive names, modes,
ownership, and timestamps never become filesystem operations.

TGZ requires **one gzip member** with a complete checksum/size trailer and
**two zero TAR end blocks**. Only block-aligned zero record padding can follow
the TAR end. Concatenated gzip members/TAR archives, nonzero TAR trailing
data, and any bytes after the gzip member fail validation. Bare TAR,
gzip-compressed raw PCAP, other compression wrappers, and nested archives
are not alternative unpacking modes. TGZ processing streams directly into
the prepared PCAP: no decompressed TAR spool or auxiliary files are written.

ZIP dashboard limits are **256 entries**, **1 MiB** of central-directory metadata,
and **512 MiB** of cumulative actual expanded output, including auxiliaries.
Processing uses **64 KiB** chunks; plain PCAP preparation has the same output
limit. Limit failures retain the ATA copy and preserve an earlier local
destination. Completed failed input is retained for diagnosis when storage
permits, privately on POSIX and with Windows default/inherited permissions.
Incomplete transfer and extraction output is cleaned. These dashboard limits
and validation rules do not apply to the direct raw-download API.

TGZ limits additionally bound the entire compressed input to **513 MiB**,
including gzip optional headers and its trailer. The **512 MiB** expanded
limit counts the **whole TAR stream**: every header, extension body,
auxiliary, member padding, and end block, including trailing zero record
padding. Copying the selected capture does not count its bytes twice.
The **256 physical TAR headers** include directories and GNU/PAX
pseudo-members. The **1 MiB TAR metadata** allowance counts nonzero 512-byte
headers plus padded extension bodies, checked before decoding extensions.
This includes discarded metadata and auxiliaries rather than trusting only
advertised file sizes. All compressed and file data uses **64 KiB** chunks
by default; fixed structural buffers are at most one 512-byte TAR header.
Plain PCAP and ZIP keep their existing copied-byte/expanded-member limits;
TGZ's framing overhead makes its maximum capture slightly smaller.
These are dashboard validation bounds after transfer, not new HTTP transfer
limits, and they do not apply to the direct raw-download API.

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

The directory uses a **hyphen**: `.failed-captures`, not `.failed_captures`.
After launching the dashboard with `sudo`, POSIX diagnostics can be
**root-owned and root-only** (`0700` directories, `0600` raw files), so a
normal-user directory listing cannot inspect them. Use appropriately
privileged read-only inspection when needed; the application does not
change existing diagnostic ownership or broaden access.

Export errors are **TUI notifications, not a persistent application error
log**. The receiver's `syslog.log` records received ATA syslog traffic,
not local capture-export failures. For TGZ failures, retained evidence is
the **original compressed input**, unchanged, even though its diagnostic
filename is `download.bin`; it is not an extracted or renamed PCAP.

If diagnostic-directory creation or relocation fails, the complete input
stays in its owned `.capture-*` staging location when possible, under the same
platform permission policy, and the storage/retention limitation is reported.
Earlier captures are never evicted
to make space, and the ATA copy is retained. Incomplete transfers and partial
extraction are cleaned where possible. A temporary-cleanup failure after
publication keeps the PCAP but prevents remote Delete for that operation,
even if a later local cleanup retry succeeds.
Prepared decompressed output is discarded even when raw evidence must
remain in staging after failed relocation; any cleanup limitation is
reported without removing the evidence.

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
python -m traceGRAND --ata-url http://192.168.2.1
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
python -m traceGRAND --model HT818V2 --no-discovery
```

`--model` alone overrides layout and skips hardware discovery; it does not
disable capture status/actions or trace syslog setup. `--no-discovery` also disables capture controls.
All dashboard options use the same `python -m traceGRAND` launcher.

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
uv run python -m traceGRAND --update-secs 5
python -m traceGRAND --update-secs 2.5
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
sudo "$(command -v uv)" run python -m traceGRAND data/syslog_working_0000.txt
uv run python -m traceGRAND data/syslog_working_0000.txt --model HT818V2 --no-discovery
python -m traceGRAND data/syslog_working_0000.txt --output live/session.log
```

New live traffic goes to `syslog.log` by default, **never to the input**.
Use `--output PATH` to change the live output. The input and output must be
separate: equality, symlink/hard-link aliases, and paths exposed to live-log
rotation are refused before Start can write anything. If the input itself is
`syslog.log`, choose another `--output`. A positional path always means
preload input; use `python -m traceGRAND --output live.log` when you only want
a custom live output. With no input, Start follows the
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
python -m traceGRAND data/syslog_working.txt --model HT818V2 --no-discovery
```

Collector records may end with AudioCodes' literal `\n` marker before the
physical line ending. Parsing removes only that final export marker; interior
escapes remain literal, and neither input files nor raw live logs are rewritten.
Ordinary and exported records can coexist in one file. The shared event API
(`iter_syslog_events`), library formatting consumers, dashboard preload, and live following all use this
same normalization.

The existing SIP collector additionally reconstructs supported split Contact
UUID-instance, Digest authorization/challenge, and Record-Route headers from
immediately adjacent, same-source exported records. Complete SIP messages must
still match the logger's declared byte length. Foreign records, diagnostics,
invalid tails, and unsupported or truncated continuations are not guessed or
padded into messages. This preserves normal SIP/FXS handling rather than
displaying only escaped “183 Session Progress” responses.
