# traceGRAND

Grandstream syslog monitoring tool

## Event iteration API

`iter_syslog_events()` reads a capture once and yields concrete event objects.
The default project modules produce `FXSEvent` values for canonical FXS records
and `SIPEvent` values for complete, validated SIP messages.
`FXSEvent.descr` omits a leading `Nuvoton::...,` prefix through its first comma
and trims the remaining leading whitespace; other prefixes are preserved.
Each `SIPEvent.body` is the complete reconstructed wire message and `descr` is
its readable summary, such as `200 OK (INVITE)` or
`INVITE U:933 F:VHS600001000 T:933`.

```python
from tracegrand.syslog_file import iter_syslog_events

async for event in iter_syslog_events("capture.log", follow=False):
    print(event.ts, event)
```

Modules are factories, so supply classes (not shared instances) to select
project event families for one invocation:

```python
from tracegrand.sip_module import SIPModule
from tracegrand.syslog_file import iter_syslog_events

async for event in iter_syslog_events(
    "capture.log",
    follow=False,
    modules=(SIPModule,),
):
    print(event.body)
```

Events are yielded in completion order. A multiline SIP event is emitted only
after its terminating boundary; that boundary is then routed again and can
produce the next event.

Multiline collectors are exclusive by default. A collector can explicitly
pass an unrelated record through to the other registered modules while keeping
its pending message. Such records are evaluated once, in configured module
order, without re-entering the owning module. An immediate event is delivered
without waiting for the pending message. If another module claims a new
multiline start, it replaces rather than nests the previous collector after
that collector is finalized.

**SIP interleaving:** Dumps that repeat a `SIPStack(...)::snd_message:(length)`
or `receiveMessage:(length)` prefix on their wire lines can survive unrelated
AVS diagnostics, same-component records, and unheaded diagnostic/JSON tails.
Header-bearing SIP frames must match the original sender, device, component,
stack, direction, and declared length to contribute wire bytes.
Diagnostic tails are not SIP continuations merely because they resemble a
header or SDP line. The complete canonical wire length must still match.

One narrow exception recovers a logger-wrapped Digest `Authorization` or
`Proxy-Authorization` header. After an owned frame leaves a quoted parameter
unfinished, its immediately next physical record may complete the header if
it has the same sender/device/component, no device epoch, and complete Digest
parameter syntax (including `nonce`, `uri`, and `response`, without duplicates).
The tail must fit the remaining byte budget and is joined without an added
space or line break. This checks structure, not credentials. Any intervening
record cancels eligibility; read boundaries, temporary EOF, and rotation do
not.

A separate narrow exception accepts a standalone `>` immediately after an
owned framed, unfinished single-URI `Record-Route: <sip:...` or `<sips:...`
header. The closing record must have the same sender/device/component, a
supported capture header, no device epoch, and exactly that one closing byte
after normalizing leading logger whitespace. The URI must otherwise be
complete, the message must still be in its header phase, and the byte must fit
the remaining budget. Foreign/unheaded records, extra text, malformed or
already closed values, other address headers, and intervening diagnostics or
blank fragments cannot contribute a closer. Read boundaries, temporary EOF,
and rotation alone do not cancel adjacency.

Neither exception invents missing bytes or relaxes exact total wire-length
validation. Other unframed text, interrupted or multi-record raw tails, and
body fragments do not qualify. Separate physical SIP dumps remain separate
events, including identical `180 Ringing` messages with different start times.

Recovered SIP events use the ordinary CLI and ladder path, including the
existing Call-ID palette; there is no separate rendering fallback. An
interleaved FXS event can appear first in the event list because it completes
before the SIP dump, even though the SIP event retains its earlier start time.

Only one multiline message is collected at a time. A conflicting SIP frame or
a fresh request/status start discards an incomplete old dump rather than
merging messages, even when the framing identifiers are reused. Orphan header
and SDP frames cannot start a message. Legacy unframed dumps still accept
their supported contiguous raw continuations; arbitrary interleaving of
ambiguous raw text is not reconstructed.

In follow mode, an optional `ready=asyncio.Event()` is signaled after the initial
EOF position is saved. Producers can wait for it before starting capture so the
first new records cannot be mistaken for history.

An incomplete framed SIP dump remains pending across temporary EOF and active
capture rotation; skipped diagnostic records are not retained. After a parser
update, restart the dashboard to load it. Previously discarded messages are
not replayed by live following: reparse an existing capture from byte zero
with `tracegrand CAPTURE` (or `iter_syslog_events(..., follow=False)`) to recover
them without changing the capture file.

## Event printer

Read existing FXS and SIP events from a capture:

```console
$ tracegrand CAPTURE
```

Each event is written as one line:

```text
2026-06-29T16:53:26.123456+00:00 IN PORT1 -> ATA Off-hook: Phone at port 0 is off-hook
2026-06-29T16:53:26.123456+00:00 IN 198.51.100.20 -> ATA: 200 OK (INVITE)
2026-06-29T16:53:26.123456+00:00 OUT ATA -> 198.51.100.30: INVITE U:933 F:VHS600001000 T:933
```

SIP lines label the local ATA endpoint as `ATA`, show only the far-end host,
and use `SIPEvent.descr` as their details.

Follow only events appended after startup:

```console
$ tracegrand --follow CAPTURE
```

Run `tracegrand --help` for command usage.

## Textual ladder dashboard

```bash
sudo "$(command -v uv)" run tracegrand-tui
```

Or run `uv run python -m tracegrand.tui syslog.log` with permission to bind UDP
514. The dashboard starts **stopped**. Press `s` (or click `s=Start`) to choose
event types in a centered window, then press Enter or click its Start button
to begin UDP capture and event following in `syslog.log`. While running,
`s=Stop` immediately closes UDP input, flushes accepted datagrams, and stops
the follower without another prompt. Starting again follows only new records,
not captures from the previous session. Quit also shuts down the receiver and
readers. Do not run the standalone receiver at the same time: only one process
should bind UDP 514.

**Start configuration:** The compact **Select Event Type** window lists available,
implemented types to the left of their checkboxes: currently `SIPEvent` then
`FXSEvent`. Its Start button is a single line. A fresh application
checks all types. Up/Down highlights a row, Space toggles it, and clicking a
checkbox edits the same selection. Tab/Shift+Tab stays inside the window.
Enter from any control or clicking the bottom Start button confirms; with no
types checked, Start is disabled and Enter cannot start. Escape cancels edits,
starts nothing, and returns focus to the ladder. No file or acquisition resource
is created just by opening the window. Resizing preserves the draft; below
80×24, resize to recover it or press Escape to cancel.

Only selected parser modules are constructed and run for the new trace; this
is not output-only filtering. The receiver still saves **complete raw capture**,
including syslog for unchecked event types. Changing Start's selections does
not retroactively filter retained rows or reset their Call-ID colors.
The last **confirmed** choices
are remembered across Stop/Start in that application only, even after a failed
startup; canceled edits are discarded. Choices are never saved to disk, and
the next application starts with all types checked. The text CLI, direct parser
defaults, and standalone receiver remain noninteractive and unchanged.

**Display filter language:** Display filters are separate from Start's parser
selection: they hide/show buffered events without enabling or disabling parsers.
`-u` matches a case-sensitive literal substring of USER in Request-URI, From,
or To (not display names or URI hosts). Pipe-separated alternatives are OR:
`-u 933|911 -no -nr` shows matching SIP users except REGISTER and OPTIONS.
Responses are excluded by their CSeq method.

`-r` searches the **complete stored SIP message**, headers and body included,
using a case-sensitive regular expression, for example
`-r "INVITE sip| INVITE"` or `-r "\bINVITE\b"`. Quote patterns containing spaces;
single and double quotes preserve regex escapes. Explicit regex flags are
honored. Repeated `-u`/`-r` clauses and their positive matches combine with OR,
not AND. `-nr` and `-no` always veto their SIP methods, even after a positive
match. With no positive clause, every nonexcluded SIP event is eligible.

Analog FXS/FXO events bypass positive SIP filters and remain visible unless
`-nx` excludes them. Hidden events still occupy buffer slots and can reappear
when the filter changes; filtering never reparses a capture or frees capacity.
Unknown options, missing/empty arguments, empty `-u` alternatives, unfinished
quotes, and invalid regexes are errors, not partial filters or shell commands.

The ATA must already send DEBUG syslog with SIP logging to this host's concrete
address. The dashboard does not change ATA syslog settings. Its receiver uses
the standalone receiver's `SIZE` / `ROTATE` policy and normalized capture format.
The ladder shows only parsed SIP and analog events, never raw syslog messages.

The Unicode-bordered dashboard has **four sections**, top to bottom:

1. Packet-capture/download and per-port recording controls (placeholders).
2. Entity titles, arranged on exactly two alternating content rows.
3. The event body: fixed timestamps, an arrow viewport, and descriptions on the right.
4. A **single-row status/menu bar**, with inverted menu colors.

Descriptions reserve **at least one third of the full window width**, rounded
up, before subtracting timestamps, borders, dividers, or the scrollbar. An
80-, 120-, or 200-column window therefore gives description content at least
27, 40, or 67 columns. Timestamp, arrow, and description panes scroll vertically
together and share the same selected event.

The outer entity lifelines reuse the timestamp and description pane dividers.
When all entities fit, lanes fill the available arrow width; wider ladders meet
those shared borders at the corresponding left and right scroll limits.

Horizontal navigation is **entity-first**. Right pans entity controls, titles,
and arrows together while timestamps and descriptions stay stationary. The
gesture that fully reveals the last entity stops at that boundary; the next
rightward gesture pans only description text inside its fixed pane. Panning
stops at the end of the longest description in the current visible projection.
Left first returns descriptions to their start, then moves entities left.
Resize, Clear, and filtering recompute/clamp these limits, so hidden
long lines do not leave blank overscroll.

SIP peers are on the left, the ATA is in the middle, and analog ports are on the
right. Incoming/outgoing arrows are relative to the ATA. Request arrows show
the SIP method; response arrows show the status code. Rows use `HH:MM:SS.mmm`
timestamps and end with the event description.
SIP arrows use single-line shafts (`─`), while analog FXS/FXO arrows use
double-line shafts (`═`) so they remain distinguishable without color.

**Call colors:** SIP arrows and their inline labels use a stored color index
for each Call-ID, independent of direction, method, response status, or endpoint.
New IDs receive palette slots in first-seen order, cycling through eight colors.
For example, `A, B, A` receive slots `0, 1, 0`; the ninth distinct Call-ID reuses
slot zero. Colors are grouping aids, not unique identifiers for arbitrarily many
calls. Full `Call-ID:` and compact `i:` headers are recognized; identifier values
remain case-sensitive. Missing, empty, or conflicting IDs use a neutral fallback
without consuming a palette slot.

**Clear resets call colors** and restarts allocation at slot zero. Stop/Start,
capture rotation, redraw, and filtering preserve assignments, including when
every row for a call is hidden. Colors are assigned in **buffer admission order**,
including hidden calls, and remain bounded by admitted events **until Clear**.
Ignored overflow events allocate no Call-ID slots or learned peers/ports.
Each dashboard has its own dictionary; assignments are not saved between launches.

The SIP palette order is `0=Blue`, `1=Rose`, `2=Green`, `3=Lavender`, `4=Cyan`,
`5=Mauve`, `6=Teal`, and `7=Red`. Analog FXS/FXO events use **orange inbound**
(port to ATA) and **yellow outbound** (ATA to port); neither hue is in the SIP
palette. Missing-ID SIP messages use neutral gray. Dark/light theme variants
adjust shades without changing stored indices. Selection can reverse foreground
and background while retaining the event's hue. Only arrows and inline labels
receive event colors; descriptions, timestamps, titles, and dividers do not.

With both server roles configured, columns are ordered **failover, primary, ATA,
then analog ports**. ATA is always on the lower title row (row 1); primary is
immediately to its left on the upper row (row 0), and failover is farther left
on the lower row. FXS1, FXS3, and subsequent odd ports use the upper row; FXS2,
FXS4, and subsequent even ports use the lower row. Adding failover does not
flip ATA or the analog titles between rows.

On launch, read-only `ATAClient.port_status()` discovery supplies the model and
hardware port labels. `ATA_URL`, `ATA_USERNAME`, and `ATA_PASSWORD` override the
client defaults. Known layouts include HT801/802/812/814/818 (including V2) and
HT503/813 mixed FXS/FXO ports. Parser identifiers such as `PORT1` remain
unchanged; only the dashboard labels them `FXS1` or `FXO1`. Unrecognized hardware
is explicitly labeled unknown rather than guessing a port type.

To override discovery or reserve primary/failover SIP columns before events arrive:

```bash
sudo "$(command -v uv)" run tracegrand-tui syslog.log \
    --model HT818V2 --primary 162.248.170.4 --failover 162.248.170.5
```

Without configured addresses, peers are learned from `SIPEvent` endpoints.
`--no-discovery` disables ATA access; `--model` also skips discovery.

| Key | Action |
| --- | --- |
| `s` | When stopped, configure and confirm Start; when running, immediately stop receiver and follower |
| `q` | Quit after a three-line Y/N confirmation |
| `↑`, `Page Up`, `Home` | Review events and suspend auto-follow |
| `↓`, `Page Down` | Review newer events; resume auto-follow upon reaching the newest row |
| `End` | Select the newest event and resume auto-follow |
| `←` / `→` | Pan entities first, then descriptions; Left reverses the handoff |
| `c` | Clear hidden and visible buffered events; keep the filter, capture file, and parser running |
| `g` | Goto a visible timestamp prefix, e.g. `10:23` |
| `f` | Open the Filters window without starting or reconfiguring tracing |
| `Enter` | Open SIP message details; FXS details remain a placeholder |
| `Tab` / `Shift+Tab` | Move keyboard focus between controls |

Quit confirmation is a small three-line window drawn over the dashboard, without
clearing or dimming it. `Y` quits after cleanup; `N` or Escape dismisses the window
and returns focus to the ladder. Capture continues while confirmation is open.

Packet capture, download, and per-port recording buttons are **placeholders**:
Start/Stop previews their labels but sends no diagnostic commands to the ATA.
FXS message details are not implemented yet.

**Filters window:** `f` or the Filter menu action opens the same centered,
in-place window while stopped or running. It leaves two terminal columns on
each side, with two spaces of inner left padding, a centered `Filters` heading,
and this help:

```text
-u    Display messages with From/To users
-r    Display message containing pattern
-nr   Exclude SIP REGISTER messages
-no   Exclude SIP OPTIONS messages
-nx   Exclude FXS events

For example:
-u 933|911 -no -nr
```

Edit the single-line `Filter:` input using normal cursor keys, selection,
Backspace/Delete, and paste. Tab/Shift+Tab stays within the form. Enter from the
input or OK control, or clicking the centered single-line OK button, validates
and re-evaluates the **whole retained buffer from index zero** before applying
the result. Typing alone never changes the active filter. Invalid input stays
in the window with a literal red error below the input; for example,
`-u 403 -nn` shows `Error: invalid filter -nn` without applying `-u 403`.

Confirm empty or whitespace-only input to remove all filtering and restore
every retained event. Escape cancels the draft/error and returns to the ladder.
Reopening restores the last confirmed expression; Stop/Start and Clear preserve
it within that application. A fresh application starts unfiltered, with no
preference file read or written. Resize preserves the draft; below 80×24 the
form becomes a dismissible resize warning and cannot confirm.

The border subtitle distinguishes visible rows from retained events, such as
`1 visible/3 retained`. `buffer FULL (logging)` means UI admission is frozen
while raw capture continues; `(stopped)` reflects an actually stopped trace.
Goto and details target **visible rows only**. Filtering preserves Follow/Review:
Follow selects the newest visible entry; Review keeps its selected identity,
or chooses the nearest subsequent visible buffered entry, then the last
visible entry if necessary. No matches means no selected event. Entity columns
remain stable while description scrolling is clamped to visible content.

Regex work runs outside the UI/capture loop in bounded batches (128 entries,
one-second batch deadline, ten-second application budget including startup).
A candidate evaluation error keeps the previous expression and view intact.
If an already active regex cannot evaluate later traffic, `eval pending` warns
that the visible prefix is incomplete; admitted events remain buffered. Open
Filter to inspect the error and correct/remove the expression to rebuild the
view. The filter is not silently disabled and raw logging is not stopped.
Clear removes the retained data and pending work, resets call colors, and keeps
the confirmed filter, learned topology, parser selection, and unfinished SIP
reconstruction. Stop/Start retains data and capacity state; only Clear frees
slots. Neither operation replays rejected events from capture.

**SIP message details:** Enter on a selected SIP row (or the Details menu
action) opens a centered overlay without clearing the dashboard. Its outer
border leaves at least two columns on either side of the dashboard and one
row above and below within the ladder body. Controls, entity titles, and the
status/menu bar remain visible. These are **minimum margins**: short messages
use only the height needed for their wrapped text, fixed header, divider, and
borders, with the window **vertically centered in the ladder body**. Oversized
messages use the maximum permitted height and scroll vertically. Resizing
remeasures the same message and recenters the window.

The fixed header shows the actual source IP:port, protocol, and destination
IP:port, for example `192.0.2.117:45622 -TLS-> 198.51.100.20:5061`. It does not
replace addresses with ATA labels or infer ports from the protocol. IPv6
addresses are bracketed, and long endpoint headers wrap.

The body shows the full stored SIP message. Use Up/Down, Page Up/Page Down,
Home/End, or the vertical mouse wheel to read it. Long lines and unbroken
tokens wrap inside the border; **no horizontal scrolling** is available.
Header names and colons are **magenta**, values/parameters and the request or
status line are **white**, and nonempty `application/sdp` bodies are **light
green**. Other bodies remain white. The detail panel stays dark in both
dashboard themes; the dashboard theme and Call-ID palette are unchanged.

**Enter or Esc closes details** and returns focus to the ladder. An empty
selection still prompts you to select an event, and an FXS row still opens its
placeholder.

Capture and bounded event admission **continue while details are open**,
including across rotation. The detail window stays **pinned to the opened
message** even if auto-follow selects newer rows; dismissal returns to the
ladder's current follow/review state. A full buffer freezes admission, not capture.
Viewing never truncates or rewrites a capture and does not restart the
receiver or follower.

The full message can include sensitive authorization values and SRTP material.
Details do not silently redact these values or log/export the displayed
message; take care when sharing your terminal or screenshots.

The ladder renders only visible rows and batches updates. It retains the
**first 10,000 admitted events**, including filtered-out events, and ignores
later events **until Clear** rather than evicting older ones. Change the single
global `MAX_EVENTS` in `src/tracegrand/tui/ladder.py` before launch to configure
capacity; programmatic `TraceApp(max_events=...)` overrides remain available.
Capacity must be a positive integer. Filtering and Stop/Start do not free slots.
Clear removes hidden and visible buffered events, not raw captures, and admits
subsequent emissions without replaying previously rejected traffic.
New matching events auto-scroll while following; reviewing history or reaching
capacity does not stop raw syslog logging (subject to the receiver's rotation
and error policy). At least 80 columns × 24 rows are required;
horizontal scrolling exposes the rest of wide diagrams. The existing
`tracegrand CAPTURE` text CLI is unchanged.

## ATA HTTP client

`ATAClient` is an asynchronous Python API for ATA diagnostics and syslog
configuration. Its methods are grouped as `resource_action` so related
operations sort together:

```python
from pathlib import Path

from tracegrand.ata import ATAClient


async def collect_diagnostics() -> None:
    async with ATAClient(
        base_url="https://192.168.2.1",
        username="admin",
        password="replace-this-password",
    ) as ata:
        await ata.packet_capture_start()
        await ata.packet_capture_stop()
        await ata.packet_capture_download(Path("capture.pcap"))

        await ata.fxs_recording_start()  # Port 1 by default; pass port=N to override.
        await ata.fxs_recording_stop()
        await ata.fxs_recording_download(Path("fxs-recording.bin"))

        # Replace with the ATA-assigned address of this computer.
        await ata.syslog_enable("192.168.2.50")
        port_status = await ata.port_status()
        print(port_status.model, dict(port_status.fields))
```

The full grouped diagnostic surface is:

```python
await ata.packet_capture_status()
await ata.packet_capture_start()
await ata.packet_capture_stop()
await ata.packet_capture_download(destination)

await ata.fxs_recording_status()
await ata.fxs_recording_start()
await ata.fxs_recording_stop()
await ata.fxs_recording_download(destination)

await ata.syslog_enable(destination, level="DEBUG", include_sip=True)
await ata.port_status()
```

Capture and recording downloads stream through a temporary sibling file and
replace `destination` only after a successful transfer. `port_status()` returns
the ATA's raw model-specific fields; it does not infer friendly FXS port
states.

The default URL is `http://192.168.2.1` with the ATA's default credentials.
The ATA login form Base64-encodes the password but does not encrypt it. Use an
HTTPS base URL when the ATA supports it; certificate verification remains
enabled by default. Avoid logging credentials or client/session objects.

`syslog_enable()` configures UDP syslog at DEBUG level, includes SIP logs,
and selects RFC3164-compliant headers by default. Its `destination` must be
the computer's concrete `192.168.2.x` address that the ATA assigned on its
`192.168.2.0/24` network. It must not be a wildcard receiver bind address
such as `0.0.0.0`.

## UDP syslog receiver

`SyslogReceiver` persists recognized ATA syslog datagrams as
AudioCodes-compatible collector records so the existing file-follow parser can
consume the result:

```text
HH:MM:SS.mmm  sender-ip  facility.level  hostname remaining ATA message
```

The timestamp is this computer's local UDP receipt time, truncated to
milliseconds; it has no calendar date or timezone. The sender IP comes from
the UDP endpoint, and named-severity (`USER.DEBUG: ...`) and RFC 3164 PRI
envelopes are normalized to lowercase `facility.level`. The ATA's embedded RFC
3164 timestamp is omitted. For a multi-line datagram, only its first physical
line receives this header; later lines remain unheaded continuations.
Unrecognized or malformed datagrams are retained as raw, line-framed content.

### Standalone receiver

Run the fixed-port receiver directly:

```bash
sudo "$(command -v uv)" run python -m tracegrand.syslog_receiver
```

It listens on UDP port 514 and writes to the module-level `SYSLOG_PATH`, which
defaults to `syslog.log`. Edit these globals in
[`src/tracegrand/syslog_receiver.py`](src/tracegrand/syslog_receiver.py) before
running it:

```python
SYSLOG_PATH = Path("syslog.log")
SIZE = 100  # decimal megabytes (100_000_000 bytes)
ROTATE = 5  # active file plus five prior archives; 0 disables rotation
```

Before a whole normalized datagram would exceed `SIZE`, the active log is
renamed to `syslog.log.YYYYmmddHHMMSS` and a replacement active file is opened.
If multiple rotations occur in the same second, the newer archive replaces the
older one with that timestamp. A single oversized datagram is written to an
empty active log without first creating an empty archive. Live parser and
monitor followers continue with the replacement file.

```python
from pathlib import Path

from tracegrand.syslog_receiver import SyslogReceiver


async def receive() -> None:
    # Replace with this computer's current address assigned by the ATA.
    receiver_address = "192.168.2.50"

    async with SyslogReceiver(
        Path("captures/ata-syslog.log"),
        host=receiver_address,
        port=514,
    ) as receiver:
        bind_host, bind_port = receiver.local_address
        print(f"listening on {bind_host}:{bind_port}")
        # Configure the ATA with receiver_address.
        # Await receiver.wait_closed() in the application's lifecycle.
```

The receiver computer must have an address on the ATA's `192.168.2.0/24`
network. Use the concrete `192.168.2.x` address assigned to that computer as
both the receiver host and the ATA's syslog destination. The default
`0.0.0.0:514` bind still listens on every local interface, but `0.0.0.0` is
not an address that can be advertised to the ATA.

### ATA syslog smoke test

[`examples/ata_syslog_test.py`](examples/ata_syslog_test.py) identifies the
local IPv4 address the operating system selects for `192.168.2.1`, verifies
that it is a usable `192.168.2.0/24` address, and calls it `SYSLOG_SERVER`.
It binds the receiver to `SYSLOG_SERVER`, configures the ATA to send UDP
syslog to it, appends records to `captures/ata-syslog-test.log`, and mirrors
new complete records to stdout.

```bash
uv run python examples/ata_syslog_test.py
```

On Linux, binding UDP port 514 normally requires elevated permission:

```bash
sudo "$(command -v uv)" run python examples/ata_syslog_test.py
```

For a lab, edit the `ATA_PASSWORD` constant in the example when its value
differs from the ATA default. Set `ATA_URL` or `ATA_USERNAME` only when they
differ from `http://192.168.2.1` and `admin`. The script stops before changing
ATA syslog settings if this host has no usable route address in
`192.168.2.0/24`.

For tests or unprivileged local development, supply `port=0` to let the
operating system choose an available port. An ATA may not support a custom
syslog destination port, so verify that firmware behavior or use an OS-level
relay when production collection cannot bind port 514.

### ATA event monitor

[`examples/ata_event_monitor.py`](examples/ata_event_monitor.py) renders
normalized AudioCodes-compatible capture records alongside parsed `FXSEvent`
and `SIPEvent` values.
Provide a capture path to parse it once:

```bash
uv run python examples/ata_event_monitor.py captures/ata-syslog-test.log
```

With no argument, it discovers the ATA-facing address, starts a UDP receiver
that appends to `captures/ata-event-monitor.log`, configures ATA DEBUG syslog
with SIP records, and prints supported parsed events in real time:

```bash
sudo "$(command -v uv)" run python examples/ata_event_monitor.py
```

Allow inbound UDP traffic through the Windows firewall for the selected port.
On Unix-like hosts, binding port 514 normally requires elevated permission or
the appropriate low-port capability. The receiver intentionally has bounded
memory: if its file writer cannot keep up, it stops and
`await receiver.wait_closed()` raises `SyslogReceiverOverflowError` after
accepted datagrams are drained.
