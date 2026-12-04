#!/usr/bin/env bash
# Free disk space that Docker no longer needs. Safe to run at any time.
#
# It removes only these, all of which Docker rebuilds or recreates on demand:
#   * build cache older than CLEAN_CACHE_AGE (default 24h), so recent builds stay fast
#   * dangling images, the old layers left behind after a rebuild
#   * stopped silver-scan containers older than a day, such as finished one off tools
#
# It never removes volumes, running containers, or images that any container uses,
# so scan results, threat intel data, and MISP data stay untouched.
set -euo pipefail

AGE="${CLEAN_CACHE_AGE:-24h}"
DOCKER="$(command -v docker || echo /usr/local/bin/docker)"

if ! "$DOCKER" info >/dev/null 2>&1; then
  echo "$(date '+%Y-%m-%d %H:%M') Docker is not running, nothing to clean"
  exit 0
fi

before="$(df -k / | awk 'NR==2 {print $4}')"
"$DOCKER" builder prune -f --filter "until=${AGE}" >/dev/null
"$DOCKER" image prune -f >/dev/null
"$DOCKER" container prune -f --filter "label=com.docker.compose.project=silver-scan" --filter "until=24h" >/dev/null
after="$(df -k / | awk 'NR==2 {print $4}')"

freed=$(( (after - before) / 1024 ))
[ "$freed" -lt 0 ] && freed=0
echo "$(date '+%Y-%m-%d %H:%M') Docker clean done, freed about ${freed} MB, $(( after / 1024 / 1024 )) GB free"
