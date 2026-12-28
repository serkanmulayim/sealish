[← Docs index](../index.md)

# Testing

- [1. Run them](#1-run-them)
- [2. What the command does](#2-what-the-command-does)
- [3. Troubleshooting](#3-troubleshooting)

## 1. Run them

Needs `git` and `bash` (Linux or macOS). From this repo:

```bash
tests/run.sh
```

Expected: a summary line with `0 failed`. The same command runs on GitHub on demand (Actions → Tests → Run
workflow; the badge in the README). A second GitHub check runs it against the newest hermes-agent
(`HERMES_AGENT_REF=main tests/run.sh`), also on demand, to show whether a Hermes change affects Sealish.

## 2. What the command does

The tests load Sealish through Hermes's real plugin loader and play an app against Sealish's own server. No running
Hermes, profile or model is needed.

1. Finds hermes-agent: `$HERMES_AGENT_DIR`, else `../hermes-agent`, else downloads it into `.hermes-agent/`
   (git-ignored) at the commit in `tests/hermes-agent.pin`, the version the tests are known to pass with.
2. Prepares Hermes's isolated test environment (`setup-hermes.sh --runtime-only --test-environment`). The first run
   downloads Hermes's pinned Python and libraries; later runs are quick.
3. Runs `tests/test_sealish.py`, `tests/test_devices.py`, `tests/test_keyfile.py`,
   `tests/test_setup_and_refusals.py` and `tests/notifications/` with Hermes's test runner
   (`scripts/run_tests.sh`).

`tests/test_devices.py` holds the tests of [the device's type](encryption-and-pairing-protocol.md#the-devices-type)
and of [the profiles of a phone](setup.md#31-profiles-of-a-phone).

`tests/test_keyfile.py` holds the tests of [the key file](security.md#4-the-key-file): the PIN at setup, a
change of it, a stop at each step, and the gateway's start with and without the PIN. The fixture of every test
file sets Sealish up with a test PIN. `tools/echo_gateway.py` uses `SEALISH_PIN`, else a fixed test PIN that it
prints; another process that opens its home needs the same PIN in `SEALISH_PIN`.

`tests/test_setup_and_refusals.py` holds the tests of what the [setup](setup.md#2-setup) questions change and
keep, of malformed requests (each gets its refusal, none a 500), of the order of the encryption keys after a
clock change, and of the adapter when Hermes's side fails.

`tests/notifications/` holds the tests of the [notifications through ntfy](notifications.md). Most of them start the
real ntfy program (never a stand-in for the server) and are skipped when this machine has none with a server in it.
Put one on `PATH`, or name it: `SEALISH_TEST_NTFY=/path/to/ntfy tests/run.sh`. On macOS, where the usual builds have no
server, build one from ntfy's source (`go build -tags sqlite_omit_load_extension,osusergo` after
`make cli-deps-static-sites`). No test sends anything to `ntfy.sh`.

## 3. Troubleshooting

| Symptom | Fix |
|---|---|
| Notification tests are skipped | No ntfy program with a server was found: see section 2 |
| "These tests run inside Hermes" | Plain `pytest` was used: run `tests/run.sh` |
| "Note: hermes-agent is at …" | `../hermes-agent` is at another commit than the pin, so failures may come from Hermes changes. To use the pinned commit instead: `HERMES_AGENT_DIR=$PWD/.hermes-agent tests/run.sh` |

[← Docs index](../index.md)
