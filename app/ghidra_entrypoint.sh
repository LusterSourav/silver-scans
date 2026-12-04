#!/bin/sh
# Run analyzeHeadless; when started with the default CMD and no input, exit 0 instead of 1.
set -eu

if [ "${1:-}" = "/tmp" ] && [ -z "$(ls -A /data/input 2>/dev/null)" ]; then
    echo "ghidra: /data/input is empty or missing, nothing to analyze (idle exit)."
    echo "Usage: docker compose --profile re run --rm ghidra <analyzeHeadless args>"
    exit 0
fi

# Add a per file analysis timeout and project cleanup unless the caller already chose them.
# An APK or binary can make analysis run forever, and the project holds a copy of the sample.
has_timeout=0
has_delete=0
for arg in "$@"; do
    case "$arg" in
        -analysisTimeoutPerFile) has_timeout=1 ;;
        -deleteProject) has_delete=1 ;;
    esac
done
[ "$has_timeout" -eq 1 ] || set -- "$@" -analysisTimeoutPerFile "${GHIDRA_ANALYSIS_TIMEOUT:-600}"
[ "$has_delete" -eq 1 ] || set -- "$@" -deleteProject

exec /opt/ghidra/support/analyzeHeadless "$@"
