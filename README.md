# Caloxide

![Caloxide Logo](caloxide-logo.png?v=2)

Caloxide is a local bridge that serves **Proton Calendar over CalDAV**. A CalDAV client
(developed against **Thunderbird**) can read and write your Proton calendar through it, and
changes sync both ways within about a minute. Without a bridge, the only option is a
read-only ICS feed that is hours out of date.

It is a pinned, audited fork of [`mathewcsims/protoxide`](https://github.com/mathewcsims/protoxide),
which is itself a fork of [`acheong08/ferroxide`](https://github.com/acheong08/ferroxide) and
[`emersion/hydroxide`](https://github.com/emersion/hydroxide). These are third-party,
open-source bridges that speak Proton's internal API locally and serve it over standard
protocols. Caloxide focuses on the calendar and adds what it needs to run unattended on a
server.

Proton Calendar is end-to-end encrypted and has no CalDAV and no public API. Writable
desktop access therefore needs a local process that holds your session, does the PGP work on
your machine and serves a standard protocol.

> **Unofficial and reverse-engineered.** It talks to Proton's private API, which has no
> stability guarantee, and it holds a decrypted Proton session. Run it only against your
> own account on a machine you control. See [Limitations](#limitations).

## What it does

- **Read and write.** The bridge fetches your calendar, decrypts it locally and serves it
  over CalDAV. Events you create, edit or delete show up in the Proton web app.
- **Inbound sync.** The bridge polls each calendar's event loop every 30 s and patches only
  the changed events into the cache. A CalendarServer **CTag** (a content hash) tells the
  client when to sync again. The account event loop reports added and removed calendars, and
  the bridge drops the poller and cache of a removed one.
- **On-disk cache.** The bridge caches decrypted events, so restarts are fast and it answers
  queries from memory.
- **Unattended re-login.** You can store the login password, 2FA (TOTP) seed and mailbox
  password, encrypted. The bridge then renews an expired session itself, with exponential
  backoff and at most 3 attempts per hour.
- **CAPTCHA recovery.** When Proton demands human verification, the bridge stops calling
  Proton and waits. You run `caloxide verify`, open a one-time link and answer the CAPTCHA,
  and the bridge logs in again. The popup closes once you pass.
- **Alerts.** The bridge sends problems to a Discord webhook, an
  [Apprise](https://github.com/caronc/apprise) endpoint or both, and limits repeats of each
  kind.
- **Container image and binaries.** There is a read-only, non-root image and there are static
  binaries, all with provenance attestations. See
  [Supply chain](#supply-chain-and-releases).

The mail, IMAP, SMTP and CardDAV code comes from hydroxide and is not maintained here.

## Quick start

### 1. Sign in (on a workstation, with a browser)

```bash
caloxide auth <your-proton-address>
```

It asks for your Proton password. For a 2FA account it also asks for the **2FA secret key**,
which is optional. This is the base32 seed Proton showed when you enabled 2FA, and you can
also set it with `CALOXIDE_TOTP_SECRET` or `CALOXIDE_TOTP_SECRET_FILE`. With the seed, the
bridge can answer the 2FA challenge itself later. It stores the seed only after Proton
accepts a code generated from it. If Proton shows a CAPTCHA, a local page opens where you
answer it.

At the end it prints a **bridge password**. Keep it. Your calendar client uses it to log in,
and it is also the key that encrypts everything in `auth.json`. The server never stores it.

### 2. Run the server

We recommend the container. The state directory must belong to uid 65532.

```bash
sudo install -d -o 65532 -g 65532 -m 0700 /srv/caloxide
sudo cp ~/.config/caloxide/auth.json /srv/caloxide/caloxide/   # from step 1
docker run -d --name caloxide --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v /srv/caloxide:/data -p 127.0.0.1:8081:8081 \
  ghcr.io/wentthefox/caloxide@sha256:<digest>
```

Pin the **digest**, not a tag, and verify it first:

```bash
gh attestation verify oci://ghcr.io/wentthefox/caloxide@sha256:<digest> --repo WentTheFox/caloxide
```

You can also run the binary directly with `caloxide caldav`, which listens on
`127.0.0.1:8081`.

### 3. Add the calendar in Thunderbird

Add a network calendar of type **CalDAV** and enter only the service address:

```
http://127.0.0.1:8081
```

Thunderbird finds your calendars from there. The user is your Proton address and the
password is the bridge password. Enable **Prefer client-side email scheduling** and set the
refresh interval to 1 minute. The first sync of a big calendar takes minutes, and the server
answers `503` until it has loaded.

The server speaks **plain HTTP with Basic auth**, and the password is also the key to your
stored session. Keep the server on `127.0.0.1`, or put it behind a TLS reverse proxy with a
LAN-only access list. Never expose it to the internet.

## When Proton asks for a CAPTCHA

The bridge stops calling Proton, waits and alerts you. Then run:

```bash
caloxide verify            # in the container: docker exec caloxide /caloxide -config-home /data verify
```

The command prints a link built from `CALOXIDE_PUBLIC_URL`. The link works once and expires
after 10 minutes. Outside that window the page answers 404, and the command refuses to run
unless a CAPTCHA is pending. Open the link, press *Open the CAPTCHA* and follow the steps.
The bridge then logs in again without a restart or a new bridge password. Both pages follow
your browser's light or dark theme.
[`docs/design/unattended-reauth.md`](docs/design/unattended-reauth.md) describes the
mechanism and the findings behind it.

## Configuration

State lives in `<config-home>/caloxide/` (`auth.json`, `calcache-*.json`, the control
socket). `-config-home` sets the location, and the image uses `/data`. Caloxide can replace
upstream without renaming anything: when a `CALOXIDE_*` variable or the `caloxide` state
directory is absent, it reads the `PROTOXIDE_*` variable or the `protoxide` directory.

| Setting | Meaning |
| --- | --- |
| `CALOXIDE_PUBLIC_URL` | Address clients use. The one-time CAPTCHA link is built from it. |
| `CALOXIDE_TOTP_SECRET`, `CALOXIDE_TOTP_SECRET_FILE` | 2FA seed for `auth` (or enter it at the prompt). |
| `CALOXIDE_DISCORD_WEBHOOK_URL`, `…_FILE` | Discord alerts (mentions disabled, URL never logged). |
| `CALOXIDE_APPRISE_URL`, `CALOXIDE_APPRISE_URLS` | Apprise alerts: a `/notify/<key>` endpoint, or the stateless `/notify` endpoint plus target URLs. |
| `CALOXIDE_EARLY_SYNC` | `on` serves a calendar during its first load, as the bridge decodes events. **Off by default** and meant for the initial import only. See [Sync behaviour](#sync-behaviour). |
| `CALOXIDE_LOAD_ALERTS` | Alerts about a calendar's first load: `off`, `done` (default, one message when everything has loaded) or `progress` (also a status message every `…_EVERY`). |
| `CALOXIDE_LOAD_ALERT_AFTER`, `CALOXIDE_LOAD_ALERT_EVERY` | Loads that finish sooner than `…_AFTER` (default 1m) send nothing. In `progress` mode a status message goes out every `…_EVERY` (default 30m, at least 5m). |
| `CALOXIDE_STANDBY`, `CALOXIDE_STANDBY_AFTER`, `CALOXIDE_STANDBY_INTERVAL` | Standby (default **on**): after `…_AFTER` (default 5m) without a client request, polling slows to `…_INTERVAL` (default 15m). See [Sync behaviour](#sync-behaviour). |
| `CALOXIDE_PROTONDRIVE_APP_VERSION` | App version to present (same name as rclone's option). Leave it unset. See [`FORK.md`](FORK.md). |
| `HYDROXIDE_BRIDGE_PASS` | Bridge password, to skip the prompt (inherited name). |

Useful flags are `-caldav-host`, `-caldav-port`, `-config-home`, `-debug`, `-app-version`
(alias `-protondrive-app-version`), `-user-agent`, `-proxy-url` and `-tls-cert`/`-tls-key`.
Run `caloxide -h` for all flags and commands (`auth`, `caldav`, `verify`, `status`,
`push-probe` and the inherited mail ones).

The bridge sends alerts for:

- a rejected CalDAV login, which usually means an expired session
- a stalled inbound poll
- Proton rate limiting the bridge
- a long calendar load (optional)
- a failed calendar write
- a handler panic
- a re-login that needs you
- a crash, when run as a service

## Sync behaviour

### Timing

- **Latency** is about the 30 s poll plus your client's refresh interval. Set the client to
  refresh every minute. The CTag makes those polls cheap.
- **Failed polls back off** exponentially, from 30 s up to 10 min, so a dead session is not
  retried every 30 s.
- **Push is not available yet.** Proton's web client has a push channel (server-sent events,
  behind the `PingOMatic` flag). Caloxide already implements it, but Proton's API answers
  404, so the bridge only polls. If Proton enables the channel, pings will wake the pollers
  and the fallback poll will slow to 5 minutes. `caloxide push-probe <address>` prints what
  the channel does without changing anything. [`FORK.md`](FORK.md) has the details.
- **Standby** is on by default. Thunderbird asks about once a minute while it is open. After
  five minutes without an authenticated request, the calendar pollers and the account event
  loop poll every 15 minutes. The next request waits up to 15 s while the bridge polls every
  calendar once, so the response is up to date, and polling returns to 30 s. Standby only
  watches CalDAV requests, so it turns itself off when `caloxide serve` also runs IMAP, SMTP
  or CardDAV.

### Loading calendars

- **A cold start** (first run, or after deleting the cache) fetches and decrypts the whole
  calendar. Network latency is most of the wait. A page holds 100 events and takes seconds,
  while decrypting 700 events takes about a second. The bridge therefore fetches up to two
  pages per calendar and three overall at once, and decodes each page as it arrives. Until a
  calendar has loaded, the server answers `503` and clients retry.
- **Progress** appears in the log, in the `503` text and in `caloxide status`. Log lines read
  like `running total 1200 of 3100, 38%`, with the total taken from Proton's `events/count`.
  `caloxide status` prints one line per calendar (state, events, elapsed time), the
  rate-limit pause, the push channel and standby. It talks to the running server over the
  control socket, never over the network. In a container:
  `docker exec caloxide /caloxide -config-home /data status`.
- **Load alerts** (`CALOXIDE_LOAD_ALERTS`) cover first loads, which may take seconds or
  hours. Quick loads send nothing. With `progress`, each message lists the progress of every
  calendar (or says the total is unknown), flags a calendar that has not advanced since the
  last message and mentions any rate-limit pause.
- **Early sync** (`CALOXIDE_EARLY_SYNC=on`, off by default) serves a calendar once its first
  page is decoded. Every decoded page changes the CTag, so a client that refreshes each
  minute sees the calendar fill in. CalDAV has no way to push the events. Use it for the
  **initial import** and unset it afterwards. The risk is that the server has no cache for a
  calendar while a client still holds a full copy, for example after you delete the cache.
  The client then removes the events it cannot see yet from its copy until they arrive.
  Nothing is deleted from Proton, and the bridge never serves an empty calendar.

### The cache

- **The cache is encrypted** (see [Limitations](#limitations)). It stores the structure of
  each event, not iCalendar text, so events read back unchanged. Each file also records how
  many events it should hold. If a restore finds fewer, the bridge treats the calendar as not
  loaded, fetches it all from Proton again and logs how many events were unreadable and why.
  Without a key, which cannot happen in normal use, the bridge saves nothing rather than
  write plaintext. It still reads caches from earlier versions and replaces them with
  encrypted ones, and it deletes any `calcache-*.json.bak` that version 0.6.1 left behind.
  None of this writes to Proton.
- **`caloxide cache-check`** is a dry run. It reads the cache files and reports, for each
  calendar, how many events read back and whether the server would trust the file. It changes
  nothing and never contacts Proton. It prints counts and error classes but no event text,
  and exits non-zero if the server would load any calendar again. To open encrypted caches it
  asks for the bridge password or reads `HYDROXIDE_BRIDGE_PASS`. In a container:
  `docker exec caloxide /caloxide -config-home /data cache-check`.

### How events are served

- **The bridge repairs events it could not otherwise send.** The CalDAV library's iCalendar
  encoder is strict. It requires exactly one `UID` and `DTSTAMP`, allows at most one of many
  other properties and rejects `DTEND` together with `DURATION` or a raw line break inside a
  value. A client sees a failing event listed but gets an error for its data, so the event
  never appears. The bridge repairs events both when it assembles them from Proton's data and
  when it restores a cache. It fills in a missing `VERSION`, `PRODID`, `DTSTAMP` or `UID`,
  keeps the first of repeated single-value properties, removes `DURATION` when there is a
  `DTEND` and escapes line breaks. Only the local copy changes. Each load logs once what was
  repaired and what could not be, without event text.
- **Repeated properties are all kept.** An event keeps every `EXDATE` and `ATTENDEE`, not
  only the last one.
- **Events must not share an address.** A client identifies an event by its URL, which comes
  from the event's `UID` (plus `RECURRENCE-ID` for an edited occurrence). The server cannot
  deliver two events at one URL, and which one it serves can change when the cache is
  rebuilt, so recurring events can seem to vanish and return. Loads, restores and
  `cache-check` count shared addresses. Loads also count events whose data lacks a recurrence
  ID, excluded dates or a recurrence rule that Proton's record has. The bridge only counts
  these and does not repair them.
- **One resource per series.** RFC 4791 (section 4.1) requires a recurring series and its
  edited occurrences to be one calendar object resource, and Thunderbird identifies an item
  by `UID`. Proton stores each edited occurrence as its own event. Serving them separately
  made Thunderbird download the same events on every full sync, and recurring events
  disappeared while it did. The bridge now groups events by `UID`. An ordinary event keeps
  its own address and ETag. A series with edited occurrences is one resource, with the series
  first and the occurrences in date order, and its ETag changes when any of them changes.
  The cache still stores each Proton event separately. Loads, restores and `cache-check`
  count these series.
- **Writes to such a series are limited.** Deleting it deletes the occurrences first and then
  the series, and a failed delete stops and is reported. You can create, edit and delete
  ordinary events. The bridge refuses a write that would split or merge a series with edited
  occurrences (HTTP 403 with the reason), so make those changes in Proton Calendar.

### Requests to Proton

- **A client's change check is cheap.** Each check needs the calendar's name and keys from
  Proton's calendar list. The bridge reuses that list for 30 seconds and shares it between
  checks that arrive together. It fetches a new one when the account events report an added,
  removed or changed calendar. If Proton cannot be reached, a copy up to an hour old keeps
  checks working. The change token itself comes from the local cache every time, so changed
  events show at once. Six calendars at a one-minute refresh cost about two requests a minute
  instead of six.
- **All calendars share one rate limit.** Proton does not publish its limits. The whole
  process starts at most four requests a second. When Proton answers `429`, or `503` with
  `Retry-After`, all requests pause for the time it names, or 10, 20 and 40 s if it names
  none, with at most three retries. If the pause is longer than two minutes, requests fail
  without contacting Proton. After any limit, calendars load one page at a time for ten
  minutes. You get an alert the first time.
- **Unexpected responses are logged** as `unexpected response: ...` lines with status,
  headers and body. The bridge blanks cookies, tokens and other credentials, replaces JSON
  strings over 80 characters with their length, cuts bodies at 4 KiB and never logs query
  strings.

## Limitations

- **Unofficial.** It can break whenever Proton changes its internals. Keep the read-only ICS
  subscription as a fallback, and do not treat the cache as a backup.
- **Little real-world testing.** It has run on one account with a handful of calendars.
  Re-login and CAPTCHA recovery are tested against a fake API, but not yet through a full
  cycle on a real revoked session.
- **Series with edited occurrences cannot be edited through the bridge**, though you can
  delete them. See [How events are served](#how-events-are-served).
- **No server-side scheduling (RFC 6638).** The client sends invitations, which is why
  Thunderbird needs the *client-side scheduling* setting.
- **Attendee data does not round-trip** through Proton's encrypted attendee cards, and
  editing a single occurrence of a recurring series is not fully mapped.
- **Signatures are not enforced on read.** The bridge serves an event whose signature does
  not verify and logs "serving event with unverified signature", so that old or imported
  events stay visible.
- **Secrets on disk.** `auth.json` holds the session and, if you provided them, the login
  password and 2FA seed, encrypted with NaCl secretbox under the bridge password. The
  calendar cache (`calcache-*.json`) is encrypted the same way, with a key derived from the
  bridge password and kept only in memory, so it opens only after a client has authenticated.
  Anyone with the bridge password and the files can open both. The files alone show the
  calendar IDs in the file names and roughly how big each calendar is. Earlier versions wrote
  plaintext caches. The bridge replaces them, but the old content may stay in free disk
  blocks, and software cannot reliably wipe flash storage, so use disk encryption if that
  matters. If you change the bridge password, the bridge cannot read the old cache and loads
  the calendar from Proton again.
- **Scope.** Only the calendar is maintained. Mail, IMAP, SMTP and CardDAV are inherited and
  untested. Use the official Proton Mail Bridge for mail.

## Supply chain and releases

This fork exists so that someone reviews the code that holds your Proton session, and so that
it does not change without you knowing.

- Upstream is never merged automatically.
- Go modules must be at least 14 days old.
- Every action is pinned to a commit SHA and the base image to a digest.
- A source audit fails on any new outbound host, sensitive API, module, binary or hidden text.
- The vendored `go-webdav` must equal upstream plus a recorded patch.
- `govulncheck` and CodeQL run on every change.

[`FORK.md`](FORK.md) has the full policy.

[release-please](https://github.com/googleapis/release-please) keeps a release PR open.
Merging it tags `vX.Y.Z` on `main`. The tag publishes the multi-arch (amd64, arm64) image to
`ghcr.io/wentthefox/caloxide` with an SBOM and a signed provenance attestation. It then
publishes a GitHub release with static binaries for Linux, macOS and Windows (amd64 and
arm64), a `SHA256SUMS` file and an attestation per binary:

```bash
gh attestation verify caloxide_vX.Y.Z_linux_amd64 --repo WentTheFox/caloxide
```

`.github/scripts/build-release.sh <version>` builds the same binaries locally.

## Running as a service

Both installers run the server as you (no root) and restart it if it crashes. Run
`caloxide auth <address>` first. The installers read the alert settings
`CALOXIDE_DISCORD_WEBHOOK_URL`, `CALOXIDE_APPRISE_URL` and `CALOXIDE_APPRISE_URLS` from the
environment.

**Linux (systemd).** `./service/install-systemd.sh` builds caloxide and installs
`caloxide-caldav.service` as a user unit. To install a downloaded release binary instead, run
`CALOXIDE_BINARY=/path/to/caloxide ./service/install-systemd.sh`. Add `--linger` to start the
service at boot without a login. The unit sandboxes the process with a read-only filesystem
except the state directory, no new privileges and only IP and unix sockets. It keeps alert
settings in an owner-only `~/.config/caloxide.env`. After every stop it runs a small script
that alerts if a signal or the OOM killer ended the process, which the process cannot report
itself.

```bash
systemctl --user status caloxide-caldav.service
journalctl --user -u caloxide-caldav.service -f
./service/uninstall-systemd.sh          # --purge also removes the binary and alert settings
```

**macOS (launchd).** `./service/install.sh` builds caloxide and installs a LaunchAgent
(`tf.went.caloxide.caldav`) that starts at login and logs to
`~/Library/Logs/caloxide/caldav.log`. `./service/uninstall.sh` removes it.

Only one process can bind `127.0.0.1:8081`, so stop the service before a manual session with
`systemctl --user stop caloxide-caldav.service` or `launchctl unload` for the agent. To
change the port or host, add flags to the unit with `systemctl --user edit`.

## How it works

- `auth/`, `protonmail/`: SRP login, session handling, re-login with backoff, the
  verification window and the Proton API client.
- `caldav/`: CalDAV backend, the decrypted cache, per-calendar pollers and the optional push
  connection.
- `webverify/`: the one-time CAPTCHA page and the control socket behind `caloxide verify`.
- `notify/`: Discord and Apprise alerts.
- `cookiestore/`, `totp/`, `backoff/`: small single-purpose packages.
- `third_party/go-webdav`: vendored v0.7.0 with a small patch that emits the CTag. See
  [`CALOXIDE-PATCH.md`](third_party/go-webdav/CALOXIDE-PATCH.md).

## Changes from upstream

This fork fixes the original write path, decryption and pagination: create and edit
round-trip, unsigned cards decrypt, event paths are URL-safe and calendar listings are
complete. It also adds:

- the on-disk cache, event-loop delta sync and CTag
- unattended re-login with stored credentials and TOTP
- bounded recursion and a request gate, so a dead session cannot flood Proton with requests
- the CAPTCHA verification window
- Discord alerts
- persistent Proton cookies
- the push client, which is inactive until Proton enables the channel
- handling of removed calendars
- the container image, release binaries and audit guardrails

## License

MIT. Copyright (c) 2017 emersion, (c) 2023 acheong08, (c) 2026 Mathew Sims; modifications
by WentTheFox under the same license. See [`LICENSE`](LICENSE). The original README is
kept as [`README.upstream.md`](README.upstream.md). The vendored dependency under
`third_party/go-webdav` keeps its own MIT license.
