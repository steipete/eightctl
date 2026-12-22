# Changelog

All notable changes to this project are documented here.

The first tagged release is 0.2.0; the 0.1.0 section reconstructs earlier project history from git.

## Unreleased

## 0.3.1 - 2026-12-22

**Highlights:** An empty selector could change both sides of the bed instead of one. eightctl now rejects it before contacting the Pod.

- Reject blank or missing selectors before they can target the entire household, the default account, or an unintended date range. Require IDs for alarm actions, intervals and travel lookups, and a name for base presets.
- Refresh terminal rendering dependencies, Go support libraries and GoReleaser.

## 0.3.0 - 2026-12-21

**Highlights:** Restore temperature events and Autopilot details and history, stabilize away-mode results, and include Go 1.27.5 security fixes.

- Route temperature events and Autopilot details/history through the app API; normalize date-only event ranges to UTC timestamps. Thanks @andrewfurman.
- Keep household results in a stable order when Eight Sleep returns side assignments only in away mode.
- Refresh compatible Go dependencies and use Go 1.27.5 for current standard-library security fixes while retaining the Go 1.26.7 minimum.
- Update terminal rendering, configuration and keyring dependencies, pnpm, and CI tooling while keeping the Go 1.26.7 minimum.
- Refresh terminal rendering and Go tooling dependencies while retaining the Go 1.26.7 minimum.

## 0.2.12 - 2026-11-15

**Highlights:** Correct alarm sound output and Windows timezone handling, with refreshed security-patched Go builds.

- Render alarm sound IDs in table/CSV while preserving JSON string/null values. Thanks @SebTardif.
- Resolve Windows system time zones to IANA names and avoid Unix file-mode warnings on Windows. Thanks @SebTardif.
- Update compatible Go dependencies and use the patched Go 1.27.4 build toolchain.
- Update the shared release workflow to 1.12.1 and use xcode-27 macOS runners.

## 0.2.11 - 2026-10-20

**Highlights:** Fix certificate validation vulnerability GO-2026-6809 in release binaries.

- Security: build with Go 1.27.3 to fix certificate validation vulnerability GO-2026-6809.
- Refreshed Go support modules and pnpm to 12.11.2 while retaining Go 1.26.7 and Node.js 24 as the supported minimums.
- Updated the shared release workflow to 1.11.4 and added signed, no-publish dry runs that verify the current `main` even when its version is already released.

## 0.2.10 - 2026-10-11

**Highlights:** Terminal resize rendering fixes and Go standard-library security updates, with refreshed dependencies and release tooling.

- Updated Ultraviolet for terminal resize rendering fixes, refreshed Go support modules and pnpm to 12.9.1, and retained Go 1.26.7 and Node.js 24 as the supported minimums.
- Updated the preferred build toolchain to Go 1.27.2 for standard-library security fixes and added reachable-vulnerability scanning to CI; retained Go 1.26.7 as the supported minimum.
- Refreshed terminal-rendering dependencies and Go support modules, pnpm to 12.10.1, and GoReleaser to 2.18.3.
- Enforce the documented macOS 13 minimum on every release binary before signing and publication.

## 0.2.9 - 2026-10-01

**Highlights:** Updated terminal rendering keeps wrapped hyperlinks clickable, with refreshed input handling and development tooling.

- Updated Ultraviolet to retain clickable hyperlinks across wrapped terminal lines, and refreshed the shared release workflow to 1.10.1.
- Refreshed Ultraviolet for terminal rendering and input fixes, and updated development tooling to pnpm 12.8.1 and golangci-lint 2.14.0; retained Go 1.26.7 and Node.js 24 as the supported minimums.

## 0.2.8 - 2026-09-22

**Highlights:** Authentication diagnostics protect session data, cached accounts require unambiguous selection, and daemon schedules follow the local clock across DST.

- Fixed verbose authentication failures exposing response headers and bodies that may contain session cookies or echoed credentials; retain HTTP status diagnostics.
- Fixed daemon schedules running at the wrong hour across daylight-saving transitions; skip nonexistent clock times and execute repeated times at most once per day.
- Fixed cached login without an email silently choosing an account when multiple accounts exist across token stores; report an explicit account-selection error before sending requests.
- Fixed `EIGHTCTL_CONFIG` being ignored on startup; load the selected file, preserve `--config` precedence, and report missing or malformed environment-selected files.

## 0.2.7 - 2026-09-13

**Highlights:** `whoami`, `logout`, `temp`, and the daemon behave correctly with cached sessions and schedules; sleep and presence dates respect your timezone and DST.

- Fixed `whoami` unnecessarily logging in again instead of reusing the configured or cached user ID; an already configured ID can be printed without credentials.
- Fixed logout leaving a usable cached session when email is omitted; reject ambiguous accounts without deleting tokens and recognize legacy/current keys for one account.
- Fixed default sleep/presence dates using the host timezone and presence windows skipping a calendar day across DST; include timezone data in standalone builds.
- Fixed daemon startup accepting invalid schedules and racing on PID-file creation; dry-run needs no credentials, and shutdown cancels active requests.
- Fixed `temp` ignoring persistent flags and requiring credentials for help; reject malformed temperatures and report explicit missing or malformed config files before commands run.
- Fixed `--fields` leaving unselected columns and `<nil>` cells in table/CSV output; apply the same field selection to all row-producing commands.
- Fixed alarm, audio, and Autopilot options being ignored when sibling commands registered flags with the same names; preserve flag, environment, and config precedence.
- Fixed malformed household user responses silently falling back to the authenticated user's side; reject missing or mismatched discovered IDs.
- Fixed API retries delaying cancellation, retaining response bodies, and reusing rejected tokens when cache deletion fails.
- Updated the preferred Go toolchain to 1.27.1 while retaining Go 1.26.7 as the supported minimum.

## 0.2.6 - 2026-09-11

### Highlights

Client tests keep synthetic credentials out of your persistent token stores, and refreshed dependencies improve Unicode text handling and JOSE validation.

- Fixed client authentication tests writing synthetic OAuth tokens to the developer's Keychain or file-backed cache; clarified how published macOS binaries and CGO-enabled source builds select token storage. Thanks @omarshahine.
- Updated jose2go to 1.11.0 for stricter ECDH ephemeral-key validation and go-runewidth to 0.0.30 for grapheme-aware wrapping and width-calculation improvements.
- Refreshed Ultraviolet and Go support modules, upgraded gofumpt to 0.12.0 and pnpm to 12.4.1, and retained Go 1.26.7 and Node.js 24 as the supported minimums.

## 0.2.5 - 2026-09-07

### Highlights

Logout now reports incomplete token-cache cleanup, and local source builds gain a portable install helper with macOS signature verification.

- Fixed logout reporting success when a reachable token store refuses deletion, including permission, read-only filesystem, and I/O failures. Thanks @omarshahine.
- Added `make build` and `make install`, with a configurable destination, directory creation, and macOS signing and verification after replacement. Thanks @omarshahine.
- Updated Ultraviolet for terminal rendering, resize, and styled-content parsing fixes.
- Updated repository-owned GoReleaser tooling to 2.18.1 for archive-path fixes, dependency security updates, and temporary-directory cleanup improvements.

## 0.2.4 - 2026-09-05

### Highlights

Away-state readback, reliable household targeting and recovery, and timezone-correct daemon schedules make travel automation easier to check.

- Fixed left/right targeting when one household member is away, and added `away status` to read the cloud-reported state for the household or a selected side/user. Thanks @omarshahine.
- Fixed `away off --both` reporting success without clearing away mode when all household members are away; fail explicitly when household user IDs cannot be resolved. Thanks @omarshahine.
- Fixed daemon schedules being missed when the configured timezone and host timezone fall on different dates.
- Fixed source installs reporting an outdated development version and added `--version` alongside `version`.
- Updated to Charm Log 2.0.1 for terminal-aware colors and complete severity labels, go-runewidth 0.0.29 for width fixes, and the maintained YAML v3 parser.
- Raised the minimum Go version to 1.26.7 for HTTP fixes and prefer Go 1.26.8; updated the optional development scripts to pnpm 12.3.4 while retaining Node.js 24 support.

## 0.2.3 - 2026-08-14

### Release engineering

- Raised the minimum Go version to 1.26.6 for the latest standard-library security fixes.
- Made release retries verify and reuse an already-published release, added release metadata consistency checks, and moved Go dependency-graph submission into a repository-owned workflow.
## 0.2.2 - 2026-08-02

### Fixed

- Fixed `daemon --config` discovery so scheduled routines use the configuration file selected on the command line.

### Documentation

- Reworked the README around installation, first controls, configuration, structured output, and linked reference material.

## 0.2.1 - 2026-07-17

### Highlights

- First release through the unified signed pipeline, with Developer ID signing, Apple notarization, independent draft verification, and publication only after every verifier passes.

### Release engineering

- Migrated release automation to the immutable `openclaw/release-workflows@v1.0.0-alpha.2` Go CLI pipeline, which freezes a protected green `main`, creates an annotated tag, builds the cross-platform matrix, signs and notarizes macOS binaries, verifies the credential-free draft, publishes it, and opens the next development cycle.
- Retained the former GoReleaser workflow as a documented manual-only legacy fallback, removing its tag trigger so a unified release cannot double-fire.
- Validated the release stack with Go 1.26.5, `actions/setup-go` 7.0.0, GoReleaser 2.17.0 and action 7.2.3, golangci-lint 2.12.2 and action 9.3.0, and pnpm 11.14.0.
- Refreshed `github.com/mattn/go-isatty` to 0.0.23 after a full direct and transitive Go dependency sweep.

## 0.2.0 - 2026-07-17

### Highlights

- Added side-aware household control so `status`, `on`, `off`, `temp`, and `away` can target `left`, `right`, `solo`, all discovered users, or an explicit user.
- Added `away on|off` for pausing and resuming pod conditioning during travel.
- Restored reliable authentication and data access with the current OAuth contract, bounded retries, transparent gzip handling, and resilient token caching.
- Modernized metrics and schedules around the working trends and Autopilot APIs while removing commands backed by retired endpoints.

### Controls and targeting

- Added `away on|off`, including household-wide `--both`, side targeting, and explicit user targeting. Thanks @omarshahine.
- Added side-aware household discovery and default all-target behavior for `status`, `on`, `off`, and `temp`. Thanks @igormf.
- Fixed side discovery while Away mode is active by using authoritative device mappings instead of the API's `away` sentinel. Thanks @omarshahine.
- Improved `status` output with discovered `left`, `right`, and `solo` targeting modes.

### Metrics and API compatibility

- Added timezone-aware trends telemetry, date-ranged presence queries, and side-aware sleep and presence handling. Thanks @igormf.
- Retargeted `schedule list` to the current Autopilot smart schedule and device-owner lookup to the supported device response. Thanks @omarshahine.
- Resolved `--timezone local` to an IANA timezone with a visible UTC fallback when local zone information is unavailable. Thanks @omarshahine and @dtrinh.
- Fixed `--date`, `--from`, and `--to` handling so sleep and metrics commands use their own Cobra flags. Thanks @omarshahine.
- Prevented travel subcommands from overwriting persistent Viper keys and renamed trip payload timezone input to `--trip-timezone`. Thanks @omarshahine.
- Removed retired schedule CRUD, `metrics summary`, and `metrics aggregate` commands in favor of working Autopilot and trends paths. Thanks @omarshahine.
- Removed unavailable `metrics insights` behavior and made retired metrics names fail with an unknown-command error. Thanks @Abhijay.

### Authentication and reliability

- Updated OAuth to the form-encoded token contract with configured app credentials, removed the broken legacy login fallback, restored transparent gzip decoding, and bounded 401/429 retries. Thanks @omarshahine, @petersentaylor, and @davidfencik.
- Reused cached OAuth tokens across household user IDs to avoid unnecessary password grants and rate-limit bursts. Thanks @omarshahine.
- Added file-backed token-cache fallback when the primary OS keychain cannot read or write tokens. Thanks @omarshahine.
- Improved token-cache lookup so cached authentication can work without an email when the cached account is unambiguous.

### Release engineering and quality

- Added GoReleaser archives for macOS, Linux, and Windows on amd64 and arm64, including manual tag backfills.
- Embedded the tagged version in release binaries and generated GitHub Release notes from the matching finalized changelog section.
- Added release-note and packaged-version smoke tests, current GoReleaser configuration, and tag validation that rejects `Unreleased` headings.
- Added an 85% core coverage gate and regression coverage for authentication, endpoint wrappers, targeting, presence, timezone resolution, daemon scheduling, output, and token caching.
- Updated the toolchain and direct dependencies to current stable releases, including Go 1.26.5, pnpm 11.13.1, `actions/setup-go` 7.0.0, GoReleaser 2.17.0, and golangci-lint 2.12.2.
- Synchronized the README and specification with the implemented command surface and current API limitations.

### Release notes

- Released with live-provider smoke waived by maintainer for this first tagged release.

## 0.1.0 - 2025-12-12

### Added

- Initial Go CLI for Eight Sleep Pods: power, temperature, status, whoami, and
  version commands.
- Alarm, audio, adjustable base, device, Autopilot, presence, sleep, household,
  travel, temperature mode, and daemon command groups.
- Table, JSON, and CSV output, with `--fields` column selection.
- YAML-driven daemon scheduler with dry-run support and PID guarding.
- Travel create/update flows, audio favorites, household listing commands, and
  schedule next-state support.
- `logout` command for clearing cached credentials.
- OS keyring token caching, including cached lookup without email when the
  cached account is unambiguous.
- Tests, linting, CI, README command coverage, and package-manager convenience
  scripts.

### Changed

- HTTP headers now more closely match the Android app to reduce throttling.
- README gained the current project tagline, WIP/API-rate-limit notice, and
  broader feature documentation.

### Fixed

- Fixed verbose mode so it sets the global log level.
- Added auth failure logging for response headers/body to make API failures
  diagnosable.
- Ran gofumpt formatting and tightened CI format checks.

### Security

- Bumped `github.com/dvsekhvalnov/jose2go`.
