# Compatibility: what has been tested

Only what was actually run is listed as tested. Everything else is an expectation, not a promise.

| Server / situation | Status | Evidence |
| --- | --- | --- |
| Dovecot 2.3 (scripted and two-server lab), TLS, STARTTLS, PLAIN/LOGIN | **Tested** in CI and locally | `tests/local/*`, crash matrices, stress and scale runs |
| Dovecot master-user login (`user*master`, `auth = "plain"`) | **Tested** (lab) | panel repo `tests/cli/master_user.py`; no core change needed |
| Gmail destination with Gmail duplicate protection | **Tested, small scale** (disposable account, Gmail to Dovecot and back) | `docs/GMAIL_DUPLICATE_MERGE_DESIGN.md`, `docs/PERFORMANCE_BASELINE.md`; known limits are listed there |
| Gmail with OAuth2 (XOAUTH2) | **Tested** with a disposable account | `docs/GOOGLE_OAUTH_SETUP.md` |
| Microsoft 365 / Exchange Online | **Not tested.** Expectations only (`docs/PROVIDER_COMPATIBILITY_TESTING.md`, P2/P6/P8) | needs a disposable tenant |
| Google Workspace (business) | **Not tested** (same IMAP service as Gmail; admin policies differ) | |
| Zimbra, Exchange on-premises, cPanel/Dovecot hosting, others | **Not tested** | |
| arm64 | Builds in the release workflow; **never executed** by us | |
| Large mailboxes, multi-day runs, provider throttling | **Not shown** | |

Required of every server: `UIDPLUS` (a usable `APPENDUID`), and read access on the source. A server that cannot give an
`APPENDUID` leaves every append uncertain by design.

Operating systems: Linux (DEB for Debian bookworm userland, RPM for Rocky 9 userland). Building from source needs
Rust 1.85 or newer.

Memory: about two times the largest message by default (a 256 MB message peaks near 530 MB); with the disk spool
(`stream_threshold_bytes`) a flat ~15 MB regardless of size, at the cost of plaintext message data on disk.
