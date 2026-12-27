#!/usr/bin/env bash
# Runs Sealish's tests inside Hermes: finds or downloads hermes-agent at the pinned commit, prepares its test
# environment, then runs the test files named at the end of this script with Hermes's own test runner.
#
#   tests/run.sh                                  # uses $HERMES_AGENT_DIR, ../hermes-agent, or downloads it
#   HERMES_AGENT_DIR=/path/to/hermes-agent tests/run.sh
#   HERMES_AGENT_REF=main tests/run.sh            # download another branch or commit instead of the pin
set -euo pipefail

SEALISH="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIN="$(tr -d '[:space:]' < "$SEALISH/tests/hermes-agent.pin")"
REPO="https://github.com/NousResearch/hermes-agent.git"
REF="${HERMES_AGENT_REF:-$PIN}"  # what a download fetches: the pin unless asked otherwise

# Pick the hermes-agent checkout: an explicit one, a sibling one, or a pinned download inside this repo.
if [ -n "${HERMES_AGENT_DIR:-}" ]; then
    AGENT="$HERMES_AGENT_DIR"
elif [ -d "$SEALISH/../hermes-agent/hermes_cli" ]; then
    AGENT="$(cd "$SEALISH/../hermes-agent" && pwd)"
else
    AGENT="$SEALISH/.hermes-agent"
fi
# Download when the chosen folder has no checkout yet (an existing folder is never replaced).
if [ ! -e "$AGENT" ] || { [ -d "$AGENT" ] && [ -z "$(ls -A "$AGENT")" ]; }; then
    echo "Downloading hermes-agent at ${REF:0:12} into $AGENT ..."
    git init -q "$AGENT"
    git -C "$AGENT" fetch -q --depth 1 "$REPO" "$REF"
    git -C "$AGENT" checkout -q FETCH_HEAD
fi
[ -d "$AGENT/hermes_cli" ] || { echo "Not a hermes-agent checkout: $AGENT" >&2; exit 1; }

# A checkout at another commit may still work; say so, since the pin is what the tests were run against.
HEAD="$(git -C "$AGENT" rev-parse HEAD 2>/dev/null || echo unknown)"
if [ "$HEAD" != "$PIN" ]; then
    echo "Note: hermes-agent is at ${HEAD:0:12}; Sealish's tests are pinned to ${PIN:0:12}."
fi

# Make sure nothing from this run keeps running, also after a failure or Ctrl-C. Only this run's process group
# (-g 0): another test run of the same checkout, started elsewhere, is left alone.
cleanup() { pkill -g 0 -f "$SEALISH/tests/" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

cd "$AGENT"
# Prepare (or refresh) Hermes's isolated test environment; quick when it is already current.
./setup-hermes.sh --runtime-only --test-environment
# No model is called, so no API keys are passed to the tests.
OPENROUTER_API_KEY="" OPENAI_API_KEY="" NOUS_API_KEY="" ANTHROPIC_API_KEY="" \
    scripts/run_tests.sh "$SEALISH/tests/test_sealish.py" "$SEALISH/tests/test_devices.py" \
    "$SEALISH/tests/test_keyfile.py" "$SEALISH/tests/test_setup_and_refusals.py" "$SEALISH/tests/notifications"
