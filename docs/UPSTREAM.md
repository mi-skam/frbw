# Upstream triage and maintenance plan

Snapshot of [doy/rbw](https://github.com/doy/rbw/issues) on 2026-12-14, through #403.
The tracker returned 402 records. All 116 open records (76 issues, 40 PRs)
are listed below, plus two closed PRs relevant to this release. These are
fork decisions, not statements about upstream merge status. Related PRs
are alternatives or background, not necessarily applied verbatim.

## Release loop

1. Reproduce a regression on a disposable account, not a personal vault.
2. Select the smallest change that preserves existing CLI behavior and stored
   fields. Credit upstream patches; avoid merging overlapping implementations.
3. Run locked tests, strict Clippy, formatting and default dependency checks.
   Run `tools/vaultwarden-test.py` with the release binaries on the pinned server.
   Require independent readback for writes, including item keys and history.
4. Release both binaries together. Re-run the same tests on each server
   upgrade. Keep Cloud-specific changes gated on a representative fixture.

## P0 · 1.15.1 — write safety and session integrity

Send the synced profile ID as `encryptedFor` on create and update.

- [Issue #385](https://github.com/doy/rbw/issues/385) — rbw add/edit fail with HTTP 422 against Vaultwarden 1.37: missing encryptedFor
- [PR #386](https://github.com/doy/rbw/pull/386) — fix: send encryptedFor on cipher create and update

Use the wrapped item key for edits; keep history and metadata. Adapt #368 rather than stacking overlapping patches.

- [Issue #364](https://github.com/doy/rbw/issues/364) — rbw edit corrupts entries that have an individual encryption key
- [PR #368](https://github.com/doy/rbw/pull/368) — edit: encrypt with item key when entry has one
- [PR #366](https://github.com/doy/rbw/pull/366) — encrypt with item key when editing keyed entries
- [PR, closed #371](https://github.com/doy/rbw/pull/371) — Fix cipher write safety and retry semantics

Refuse empty redirected input; skip unchanged edits.

- [Issue #377](https://github.com/doy/rbw/issues/377) — rbw edit: with non-tty stdin, empty input silently overwrites the entry with an empty password and notes
- [Issue #21](https://github.com/doy/rbw/issues/21) — Don't save when changing nothing with edit

Persist token rotation after a retry, even if the operation fails. Use atomic cache replacement from #396.

- [PR #378](https://github.com/doy/rbw/pull/378) — persist rotated refresh tokens
- [Issue #393](https://github.com/doy/rbw/issues/393) — `Db::save`/`save_async` are not atomic: loading right after `save_async` fails with `EOF while parsing` (e.g. `login_success` -> `sync`)
- [PR, closed #396](https://github.com/doy/rbw/pull/396) — Persist rotated refresh tokens at all refresh sites and replace the cache atomically

Distinguish rejected refresh credentials from server errors.

- [Issue #342](https://github.com/doy/rbw/issues/342) — exchange_refresh_token surfaces server errors as JSON parse failures instead of useful message
- [PR #362](https://github.com/doy/rbw/pull/362) — api: report clear error when refresh token is rejected

## P1 · 1.15.1 — compatibility and maintenance

Update the protocol version and apply headers and client certificates consistently. Cloud login still needs live verification.

- [Issue #400](https://github.com/doy/rbw/issues/400) — Login fails with HTTP 400 (invalid_client_version) on Bitwarden EU
- [PR #328](https://github.com/doy/rbw/pull/328) — Fix 'rbw edit' failure due to client version header
- [Issue #339](https://github.com/doy/rbw/issues/339) — README: document client_cert_path config key shown by rbw config show
- [PR #340](https://github.com/doy/rbw/pull/340) — docs: document client_cert_path configuration key

Recognize recovery-code provider and device OTP prompts. Not a general email 2FA fix.

- [PR #403](https://github.com/doy/rbw/pull/403) — support bitwarden's new device verification
- [PR #329](https://github.com/doy/rbw/pull/329) — Add RecoveryCode to TwoFactorProviderType
- [Issue #270](https://github.com/doy/rbw/issues/270) — Issue with the new email verification system

Exclude archived items from normal sync results.

- [Issue #399](https://github.com/doy/rbw/issues/399) — Archived items are listed like regular items

Fail default `get` when no value is returned; other output modes are separate.

- [Issue #392](https://github.com/doy/rbw/issues/392) — `rbw get` exits with status 0 when it prints nothing (e.g. the password could not be decrypted)

Avoid panicking when the caller disconnects.

- [PR #332](https://github.com/doy/rbw/pull/332) — don't panic when sending error response to disconnected client

Update locked dependencies and lint fixes. 1.15.2 restores SSH signing by pinning the patched library revision. Test Ed25519 and RSA SHA-2 signatures and full key comments.

- [PR #376](https://github.com/doy/rbw/pull/376) — Fix lints and RUSTSEC advisories
- [PR #325](https://github.com/doy/rbw/pull/325) — chore: patch for `RUSTSEC-2026-0007` and `RUSTSEC-2026-0049`
- [Issue #361](https://github.com/doy/rbw/issues/361) — Updating ssh-agent-lib.
- [PR #313](https://github.com/doy/rbw/pull/313) — feat: don't truncate ssh key comments

## P1 · 1.15.2 — sealed vault items

Verified the SDK v1 reference vector, mixed vault, encrypted cache, independent
readback, creation and metadata-preserving edits locally. Confirm EU Cloud
login and write acceptance on a disposable account before claiming live support.

- [Issue #401](https://github.com/doy/rbw/issues/401) — Sync fails with "ciphers[0].name: invalid type: null, expected a string" on new Bitwarden accounts

## P1 · next — needs fixtures or targeted reproduction

Test email 2FA separately from new-device verification with a test mail sink. Reproduce EU and SSO login with test accounts.

- [Issue #318](https://github.com/doy/rbw/issues/318) — Login fails with "api request returned error: 400" when using 2FA for email
- [Issue #316](https://github.com/doy/rbw/issues/316) — Email-based 2FA attempted on Vaultwarden instance, but no Email is ever received
- [PR #319](https://github.com/doy/rbw/pull/319) — feat: support email 2FA
- [Issue #309](https://github.com/doy/rbw/issues/309) — Can't register to EU server regardless of 2FA choice
- [Issue #349](https://github.com/doy/rbw/issues/349) — Login hangs when trying to login via SSO

Measure reprompt scope with a protected entry. Do not cache consent across requests.

- [Issue #391](https://github.com/doy/rbw/issues/391) — Master password reprompt asks once per protected field, not once per entry

Reproduce terminal hangs, cancellation and environment forwarding with controlled PTYs before changing prompt lifetimes.

- [PR #348](https://github.com/doy/rbw/pull/348) — fix: avoid tty stuck forever
- [Issue #352](https://github.com/doy/rbw/issues/352) — pinentry-tty not killed when rbw client receives SIGINT (Ctrl+C)
- [Issue #358](https://github.com/doy/rbw/issues/358) — direnv freezes while executing rbw when it has to start rbw-agent
- [PR #388](https://github.com/doy/rbw/pull/388) — Inherit environment from initializer process so pinentry can work in ssh
- [Issue #354](https://github.com/doy/rbw/issues/354) — If rbw-agent is shared with container, the container cannot show pinentry properly (the vault needs to be unlocked outside of the container)
- [Issue #350](https://github.com/doy/rbw/issues/350) — rbw register: sequential pinentry-gnome3 dialogs prevent copy-pasting credentials between prompts
- [Issue #317](https://github.com/doy/rbw/issues/317) — possibly another duplicate pinentry bug?
- [Issue #106](https://github.com/doy/rbw/issues/106) — Issues with pinentry and running rbw from distrobox
- [Issue #77](https://github.com/doy/rbw/issues/77) — [feature] Strip spaces from pinentry client_id and client_secret.

Test sleep/resume and locking; evaluate maintained daemon replacement independently.

- [PR #207](https://github.com/doy/rbw/pull/207) — Fix: Continue sync and lock timer during system sleep
- [PR #322](https://github.com/doy/rbw/pull/322) — switch daemonize to daemonix, as daemonize is unmaintained

Reproduce legacy failures against a supported server before changing crypto, transport or cache behavior.

- [Issue #205](https://github.com/doy/rbw/issues/205) — [bug] failed to decrypt: invalid mac
- [Issue #185](https://github.com/doy/rbw/issues/185) — Decryption failed on long Ciphertexts
- [Issue #231](https://github.com/doy/rbw/issues/231) — bug 0. version cipher
- [Issue #254](https://github.com/doy/rbw/issues/254) — invalid peer certificate: BadSignature
- [Issue #234](https://github.com/doy/rbw/issues/234) — failed to sync database from server: api request returned error: 404
- [Issue #202](https://github.com/doy/rbw/issues/202) — cannot sync
- [Issue #161](https://github.com/doy/rbw/issues/161) — rbw 1.9.0 not working with latest vaultwarden
- [Issue #143](https://github.com/doy/rbw/issues/143) — Agent crashes when attempting to login
- [Issue #168](https://github.com/doy/rbw/issues/168) — HTTPS_PROXY being ignored
- [Issue #68](https://github.com/doy/rbw/issues/68) — Can't use port in config.json
- [Issue #32](https://github.com/doy/rbw/issues/32) — rbw sync: failed to sync database from server: failed to parse JSON: .: missing field `access_token`
- [Issue #253](https://github.com/doy/rbw/issues/253) — Login redirect with WSL2

Exercise optional SSH signing against a local test socket before enabling it by default.

- [Issue #294](https://github.com/doy/rbw/issues/294) — SSH Agent fails for RSA 3072 key
- [Issue #267](https://github.com/doy/rbw/issues/267) — Unable to retrieve ssh keys
- [Issue #289](https://github.com/doy/rbw/issues/289) — Question: ssh-agent and keys
- [Issue #353](https://github.com/doy/rbw/issues/353) — Better flow for the ssh-agent
- [PR #335](https://github.com/doy/rbw/pull/335) — Enable asking for confirmation on SSH signature request
- [Issue #281](https://github.com/doy/rbw/issues/281) — Secure key support for SSH agent `id_xxx_sk`

## P2 · small follow-ups if demand warrants

Measure large-vault cost first. Prototype one batch path only if prompts remain scoped correctly.

- [PR #359](https://github.com/doy/rbw/pull/359) — perf: batch entry decryption into a single agent round trip
- [PR #344](https://github.com/doy/rbw/pull/344) — perf: batch decrypt
- [Issue #11](https://github.com/doy/rbw/issues/11) — Getting passwords is slow?

Consider narrow CLI changes separately; prefer existing commands over new interfaces.

- [PR #384](https://github.com/doy/rbw/pull/384) — add: --field and --hidden-field to set custom fields on a new entry
- [PR #381](https://github.com/doy/rbw/pull/381) — add rbw add --secure-note
- [PR #367](https://github.com/doy/rbw/pull/367) — edit: add --field to edit a single field
- [Issue #365](https://github.com/doy/rbw/issues/365) — rbw edit: support editing a single field (--field)
- [Issue #35](https://github.com/doy/rbw/issues/35) — feature request: rename password entry, edit username
- [Issue #101](https://github.com/doy/rbw/issues/101) — Cannot view custom fields of secure notes
- [Issue #67](https://github.com/doy/rbw/issues/67) — [Feature request] Show type of custom field
- [Issue #119](https://github.com/doy/rbw/issues/119) — [Feature request] Filter list by existing TOTP
- [Issue #195](https://github.com/doy/rbw/issues/195) — request: add --sort-by option to "list" command
- [Issue #210](https://github.com/doy/rbw/issues/210) — Add interfaces for (default) match type
- [Issue #266](https://github.com/doy/rbw/issues/266) — Feature request: Allow for clipboard selection on Linux
- [Issue #220](https://github.com/doy/rbw/issues/220) — a standard way for batch-creation of passwords/notes?
- [Issue #337](https://github.com/doy/rbw/issues/337) — FR: Search for passwords

Distribution, CI, man page and platform notes. Do not take over upstream packages.

- [PR #345](https://github.com/doy/rbw/pull/345) — fix ci
- [PR #360](https://github.com/doy/rbw/pull/360) — Add man page
- [Issue #338](https://github.com/doy/rbw/issues/338) — Project maintainership
- [Issue #330](https://github.com/doy/rbw/issues/330) — AUR pointing to https://git.tozt.net/rbw which returns 503
- [Issue #320](https://github.com/doy/rbw/issues/320) — Proposal: document macOS custom pinentry support for Touch ID / Apple Watch workflows
- [Issue #237](https://github.com/doy/rbw/issues/237) — Feature Request: add automated releases / ARM builds
- [Issue #87](https://github.com/doy/rbw/issues/87) — Running in a systemd service
- [Issue #100](https://github.com/doy/rbw/issues/100) — Support Compiling on Windows

## P3 · out of scope for a maintenance fork

New authentication methods, credential storage, unattended unlock and trust models require separate review.

- [PR #395](https://github.com/doy/rbw/pull/395) — Add multi-account support, native FIDO2/YubiKey unlock/2FA/passkey login, and macOS Touch ID unlock
- [PR #383](https://github.com/doy/rbw/pull/383) — implement fido 2fa
- [Issue #382](https://github.com/doy/rbw/issues/382) — feat: yubikey press before unlock etc
- [Issue #357](https://github.com/doy/rbw/issues/357) — Keyring instead of background agent?
- [PR #355](https://github.com/doy/rbw/pull/355) — feat: add biometric unlock via Bitwarden desktop app
- [PR #336](https://github.com/doy/rbw/pull/336) — feat(unlock): Read password via stdin
- [PR #334](https://github.com/doy/rbw/pull/334) — add optional WebAuthn 2FA support
- [Issue #324](https://github.com/doy/rbw/issues/324) — Handle biometrics
- [Issue #311](https://github.com/doy/rbw/issues/311) — Key-Connector support?
- [PR #308](https://github.com/doy/rbw/pull/308) — Feature Implementation: PIN
- [Issue #297](https://github.com/doy/rbw/issues/297) — Request for feedback: Proposal Implementation for PIN feature
- [PR #187](https://github.com/doy/rbw/pull/187) — Add support for apikey based logins
- [Issue #156](https://github.com/doy/rbw/issues/156) — Support FIDO2 WebAuthn 2FA
- [Issue #153](https://github.com/doy/rbw/issues/153) — [Feature] add additional security through optional challenge-response
- [Issue #65](https://github.com/doy/rbw/issues/65) — [Feature request] Give password of unlock command in a CLI parameter

Additional product surfaces and integrations are not prerequisites for existing vault access.

- [PR #402](https://github.com/doy/rbw/pull/402) — Add rbw tui and allow lock_timeout = 0 to disable auto-lock
- [PR #389](https://github.com/doy/rbw/pull/389) — Add attachment downloads with authenticated binary output
- [PR #379](https://github.com/doy/rbw/pull/379) — Add organization and collection support
- [PR #351](https://github.com/doy/rbw/pull/351) — Add collection management commands and non-interactive unlock
- [Issue #347](https://github.com/doy/rbw/issues/347) — Mini Python frontend
- [Issue #333](https://github.com/doy/rbw/issues/333) — Export functionality to backup vault
- [PR #323](https://github.com/doy/rbw/pull/323) — feat: Add `rbw inject` and `rbw run` commands
- [PR #310](https://github.com/doy/rbw/pull/310) — Add extra_headers config
- [Issue #304](https://github.com/doy/rbw/issues/304) — `serve` command like official CLI
- [Issue #302](https://github.com/doy/rbw/issues/302) — password-store migration tool?
- [Issue #246](https://github.com/doy/rbw/issues/246) — Template/inject
- [Issue #224](https://github.com/doy/rbw/issues/224) — Feature request: implement secret service spec
- [Issue #130](https://github.com/doy/rbw/issues/130) — Attachment Support
- [Issue #102](https://github.com/doy/rbw/issues/102) — Support for organizations and collections when adding / getting a password
- [Issue #58](https://github.com/doy/rbw/issues/58) — Feature request: Support for 'send' / bitwarden send

Defer unrelated major library upgrades until compatibility requires them.

- [PR #375](https://github.com/doy/rbw/pull/375) — Bump totp-rs to v6
