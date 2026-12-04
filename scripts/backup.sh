#!/usr/bin/env bash
# Back up the scan results (MongoDB) and the threat intel database (PostgreSQL).
#
# Usage
#   scripts/backup.sh           write a new backup and keep the newest KEEP backups
#   scripts/backup.sh restore DIR   restore the backup in DIR
#
# Backups go to ./backups, which git ignores. Passwords are read inside the containers
# from their own environment, so they never appear on the host command line or in a file.
set -euo pipefail

cd "$(dirname "$0")/.."
COMPOSE="docker compose --profile intel"
KEEP="${KEEP:-7}"
ROOT="backups"

running() { [ -n "$($COMPOSE ps -q --status running "$1" 2>/dev/null)" ]; }

backup() {
  local dir="$ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$dir"
  chmod 700 "$ROOT" "$dir"

  if running mongo; then
    $COMPOSE exec -T mongo sh -c 'mongodump --quiet --username admin --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --db forensics --archive --gzip' > "$dir/mongo-forensics.archive.gz"
    echo "MongoDB saved to $dir/mongo-forensics.archive.gz"
  else
    echo "MongoDB is not running, skipped"
  fi

  if running postgres; then
    $COMPOSE exec -T postgres sh -c 'pg_dump --username "$POSTGRES_USER" --format custom "$POSTGRES_DB"' > "$dir/postgres-living_intel.dump"
    echo "PostgreSQL saved to $dir/postgres-living_intel.dump"
  else
    echo "PostgreSQL is not running, skipped"
  fi

  chmod 600 "$dir"/* 2>/dev/null || true
  # Keep only the newest KEEP backups
  # tail works the same on macOS and Linux, unlike head with a negative count
  local all count
  all="$(ls -1d "$ROOT"/*/ 2>/dev/null | sort -r)"
  count="$(printf '%s\n' "$all" | grep -c . || true)"
  if [ "$count" -gt "$KEEP" ]; then
    printf '%s\n' "$all" | tail -n "+$((KEEP + 1))" | while read -r old; do rm -rf "$old"; done
  fi
  echo "Done. Backups kept: $(ls -1d "$ROOT"/*/ 2>/dev/null | wc -l | tr -d ' ')"
}

restore() {
  local dir="${1:?give the backup folder, for example backups/20261204T030000Z}"
  [ -d "$dir" ] || { echo "No such folder: $dir"; exit 1; }
  read -r -p "This replaces the current scan results and threat intel data with $dir. Type yes to continue: " ok
  [ "$ok" = "yes" ] || { echo "Cancelled"; exit 1; }
  if [ -f "$dir/mongo-forensics.archive.gz" ]; then
    $COMPOSE exec -T mongo sh -c 'mongorestore --quiet --drop --username admin --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --archive --gzip' < "$dir/mongo-forensics.archive.gz"
    echo "MongoDB restored"
  fi
  if [ -f "$dir/postgres-living_intel.dump" ]; then
    $COMPOSE exec -T postgres sh -c 'pg_restore --clean --if-exists --username "$POSTGRES_USER" --dbname "$POSTGRES_DB"' < "$dir/postgres-living_intel.dump"
    echo "PostgreSQL restored"
  fi
}

case "${1:-backup}" in
  backup) backup ;;
  restore) restore "${2:-}" ;;
  *) echo "Usage: $0 [backup | restore DIR]"; exit 1 ;;
esac
