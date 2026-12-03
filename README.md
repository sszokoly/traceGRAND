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
destination and never automatically delete the ATA copy. Direct Start/Stop
also retain their existing behavior and preserve the ATA's capture setting.

## Saved capture ZIPs

The dashboard saves the ATA's **original ZIP unchanged** in `captures/` relative
to the directory where you launched it. It creates that directory as needed
and uses names such as `capture-<UTC timestamp>-<unique suffix>.zip`; existing
archives are never overwritten. Nothing is extracted or converted.

`Download started` appears when the transfer begins. Download streams into
private staging and publishes a complete local ZIP before requesting remote
Delete. A failed or cancelled transfer does **not** delete the ATA capture.
If remote cleanup fails or capture has resumed, the saved ZIP is retained and
a warning identifies its path. The dashboard rechecks ATA status rather than
pretending remote deletion succeeded. Do not use Web capture controls and
dashboard capture controls concurrently: the ATA has no verified conditional
Delete operation to protect against an external file replacement.

## Dashboard capture controls

```sh
tracegrand-tui --ata-url http://192.168.2.1
python -m tracegrand.tui --ata-url http://192.168.2.1
```

The `Capture` heading is above the packet-capture toggle. The dashboard polls
ATA status rather than guessing from button clicks. The existing `ATA_URL`,
`ATA_USERNAME`, and `ATA_PASSWORD` environment settings also apply.

- Blue `Start` starts packet capture. **It first deletes an existing ATA
  capture**, if available, so download anything you need to keep first.
  Confirmed success shows red `Stop` and `Capture started` at bottom right.
- Red `Stop` stops packet capture, returns to blue `Start`, and shows
  `Capture stopped` at bottom right. Download becomes blue only when the ATA
  reports an available stopped capture.
- Download is grey/disabled when no archive exists, status is unknown, an
  action is busy, or capture is running. It never automatically stops capture.
  A successful download follows the save-before-delete workflow above and
  returns Download to grey after remote absence is confirmed.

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
automatically stop or delete ATA packet capture. An unfinished download is
cancelled without remote deletion; completed local ZIPs are retained.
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
