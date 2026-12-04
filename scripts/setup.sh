#!/usr/bin/env bash
# Helper for first time setup. Run it through make, or directly as
#   scripts/setup.sh init | check | misp-key | mongo-app-user
#
# init            creates .env from env.example (mode 600) and fills local only secrets.
#                 Existing real values are never overwritten. Generated values are never printed.
# check           reports which settings are missing, weak or still placeholders.
#                 Secret values are never printed.
# misp-key        asks the running MISP container for an admin API key and
#                 stores it as MISP_KEY in .env.
# mongo-app-user  creates the least privilege MongoDB user in the running mongo container
#                 (read and write on the forensics database only) and stores its name and
#                 password in .env. Needed once on installs that already have a mongo_data volume.

set -u
cd "$(dirname "$0")/.." || exit 1

ENV_FILE=".env"
EXAMPLE_FILE="env.example"

# Local only secrets that this script may generate (name, bytes of randomness).
GENERATED="SECRET_KEY:32 MOBSF_API_KEY:32 API_KEYS:24 POSTGRES_PASSWORD:24 MONGO_PASSWORD:24 REDIS_PASSWORD:24 MISP_ADMIN_PASSWORD:16 LIVING_INTEL_API_KEY:24 MISP_DB_PASSWORD:24 LIVING_INTEL_DB_PASSWORD:24"

# Settings the intel profile cannot run without.
REQUIRED="SECRET_KEY MOBSF_API_KEY API_KEYS POSTGRES_PASSWORD MONGO_PASSWORD REDIS_PASSWORD MISP_ADMIN_EMAIL MISP_ADMIN_PASSWORD LIVING_INTEL_API_KEY MISP_DB_PASSWORD LIVING_INTEL_DB_PASSWORD"

# Passwords that end up inside a URL in docker-compose.yml. They must not contain URL special characters.
URL_SECRETS="MONGO_PASSWORD MONGO_APP_PASSWORD REDIS_PASSWORD POSTGRES_PASSWORD"

# Privacy defaults written to .env only when missing. Nothing leaves the machine by default.
PRIVACY_DEFAULTS="RETENTION_DAYS=30 SCAN_RETENTION_DAYS=90 AUDIT_RETENTION_DAYS=365 DELETE_AFTER_SCAN=true SHARE_SAMPLES_EXTERNALLY=false HASH_LOOKUPS_ENABLED=false"

# Settings that unlock optional integrations.
OPTIONAL="VT_API_KEY OTX_API_KEY GITHUB_TOKEN MISP_KEY NVD_API_KEY URLHAUS_API_KEY MAXMIND_ACCOUNT_ID MAXMIND_LICENSE_KEY"

get_value() {
    # Print the value of $1 from .env, or nothing when absent.
    grep -E "^$1=" "$ENV_FILE" 2>/dev/null | tail -n 1 | cut -d= -f2-
}

is_placeholder() {
    # True when the value is empty or looks like a template value.
    case "$1" in
        ""|your_*|generate_with*|change_me*|*your-*) return 0 ;;
    esac
    return 1
}

random_hex() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$1"
    else
        od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'
    fi
}

set_value() {
    # Replace or append KEY=VALUE in .env. VALUE must not contain a pipe or newline.
    local key="$1" value="$2" tmp
    tmp="$(mktemp)"
    if grep -qE "^${key}=" "$ENV_FILE"; then
        awk -v k="$key" -v v="$value" 'BEGIN{FS=OFS="="} $1==k {print k "=" v; next} {print}' "$ENV_FILE" > "$tmp"
    else
        cat "$ENV_FILE" > "$tmp"
        printf '%s=%s\n' "$key" "$value" >> "$tmp"
    fi
    cat "$tmp" > "$ENV_FILE"
    rm -f "$tmp"
}

cmd_init() {
    local fresh=0
    if [ ! -f "$ENV_FILE" ]; then
        ( umask 077; cp "$EXAMPLE_FILE" "$ENV_FILE" )
        fresh=1
        echo "Created $ENV_FILE from $EXAMPLE_FILE"
    else
        echo "Keeping existing $ENV_FILE"
    fi
    chmod 600 "$ENV_FILE"
    # Folders that the containers mount. certs holds an optional CA file for a self signed MISP.
    mkdir -p data/uploads certs living_intel/data/GeoIP
    local item name bytes filled=0
    for item in $GENERATED; do
        name="${item%%:*}"
        bytes="${item##*:}"
        if is_placeholder "$(get_value "$name")"; then
            set_value "$name" "$(random_hex "$bytes")"
            echo "Generated $name"
            filled=$((filled + 1))
        fi
    done
    for item in $PRIVACY_DEFAULTS; do
        name="${item%%=*}"
        if [ -z "$(get_value "$name")" ]; then
            set_value "$name" "${item#*=}"
            echo "Set privacy default $item"
        fi
    done
    [ "$filled" -eq 0 ] && echo "No local secrets needed generating"
    # A new install gets the least privilege MongoDB user from the first start of mongo.
    # An install that already has a mongo_data volume keeps the admin login until you run
    # make mongo-app-user, because the init script only runs on an empty data volume.
    if [ "$fresh" -eq 1 ] && ! docker volume ls -q 2>/dev/null | grep -qE '(^|_)mongo_data$'; then
        set_value MONGO_APP_USER silverscan_app
        set_value MONGO_AUTH_DB forensics
        set_value MONGO_APP_PASSWORD "$(random_hex 24)"
        echo "Generated MONGO_APP_PASSWORD (least privilege MongoDB user, created on the first start)"
    elif is_placeholder "$(get_value MONGO_APP_PASSWORD)"; then
        echo "Note: the app still uses the MongoDB admin login. Run make mongo-app-user to switch."
    fi
    echo "Linux hosts: containers run as uid 10001, run: sudo chown -R 10001:10001 data living_intel/data"
    cmd_check
}

check_mongo_url() {
    # Warn about a hosted (Atlas style) MongoDB URL. The value is never printed.
    local url
    url="$(get_value MONGO_URL)"
    [ -z "$url" ] && return 0
    case "$url" in
        *mongodb.net*|mongodb+srv://*)
            echo "  WARNING   MONGO_URL points at a hosted MongoDB with embedded credentials."
            echo "            Remove MONGO_URL from $ENV_FILE (compose builds it from MONGO_PASSWORD),"
            echo "            and rotate that hosted credential, see SECURITY.md."
            ;;
        *@*)
            case "$url" in
                *@localhost*|*@127.0.0.1*|*@mongo:*|*@mongo/*) ;;
                *)
                    echo "  WARNING   MONGO_URL has credentials for a non local host."
                    echo "            Remove it from $ENV_FILE unless you really intend that, see SECURITY.md."
                    ;;
            esac
            ;;
    esac
}

check_privacy() {
    # Report whether anything is allowed to leave the machine. No secret values are printed.
    echo "Privacy"
    if [ "$(get_value SHARE_SAMPLES_EXTERNALLY)" = "true" ]; then
        echo "  WARNING   SHARE_SAMPLES_EXTERNALLY=true, sample files may be uploaded to third parties"
    else
        echo "  ok        samples stay on this machine"
    fi
    if [ "$(get_value HASH_LOOKUPS_ENABLED)" = "true" ]; then
        echo "  note      HASH_LOOKUPS_ENABLED=true, SHA 256 hashes are sent to VirusTotal"
    else
        echo "  ok        no hash lookups"
    fi
}

check_hardening() {
    # Report settings that weaken the stack. Values of secrets are never printed.
    local name value mode
    echo "Hardening"
    mode="$(stat -c '%a' "$ENV_FILE" 2>/dev/null || stat -f '%Lp' "$ENV_FILE" 2>/dev/null || echo "")"
    if [ -n "$mode" ] && [ "$mode" != "600" ]; then
        echo "  WARNING   $ENV_FILE has mode $mode, run chmod 600 $ENV_FILE"
    else
        echo "  ok        $ENV_FILE is readable by you only"
    fi
    for name in $URL_SECRETS; do
        value="$(get_value "$name")"
        [ -z "$value" ] && continue
        case "$value" in
            *[@:/?#%\\\ ]*) echo "  WARNING   $name has a character that breaks the connection URL (@ : / ? # % space), use hex" ;;
        esac
        if ! is_placeholder "$value" && [ "${#value}" -lt 16 ]; then
            echo "  WARNING   $name is shorter than 16 characters"
        fi
    done
    # Guessable signing and API keys. Only the verdict is printed, never the value.
    for name in SECRET_KEY API_KEYS LIVING_INTEL_API_KEY MOBSF_API_KEY; do
        value="$(get_value "$name")"
        is_placeholder "$value" && continue
        case "$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')" in
            *secret*|*password*|*changeme*|*silver*|*production*|*example*|*test*)
                echo "  WARNING   $name looks like a guessable phrase, regenerate it with: openssl rand -hex 32" ;;
            *)
                if [ "${#value}" -lt 24 ]; then
                    echo "  WARNING   $name is shorter than 24 characters"
                fi ;;
        esac
    done
    if [ -n "$(get_value MONGO_APP_USER)" ] && is_placeholder "$(get_value MONGO_APP_PASSWORD)"; then
        echo "  MISSING   MONGO_APP_PASSWORD (MONGO_APP_USER is set)"
        HARD_BAD=1
    elif [ -z "$(get_value MONGO_APP_USER)" ]; then
        echo "  note      the app uses the MongoDB admin login, run make mongo-app-user to use a least privilege user"
    else
        echo "  ok        the app uses a least privilege MongoDB user"
    fi
    value="$(get_value ALLOWED_HOSTS)"
    if [ -n "$value" ]; then
        case ",$value," in
            *,localhost,*|*,\*,*) ;;
            *) echo "  WARNING   ALLOWED_HOSTS has no localhost, the API healthcheck will fail" ;;
        esac
    fi
    for name in ALLOW_OPEN_DEV LIVING_INTEL_ALLOW_INSECURE_TLS LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS LIVING_INTEL_ALLOW_API_UPDATES LIVING_INTEL_ALLOW_API_ENV_AUTH; do
        if [ "$(get_value "$name")" = "true" ]; then
            echo "  WARNING   $name=true weakens a safe default"
        fi
    done
    if [ "$(get_value STRICT_APK_CHECK)" = "false" ]; then
        echo "  WARNING   STRICT_APK_CHECK=false accepts truncated APK files"
    fi
}

cmd_check() {
    if [ ! -f "$ENV_FILE" ]; then
        echo "No $ENV_FILE yet. Run make setup first."
        return 1
    fi
    local name value bad=0
    HARD_BAD=0
    echo "Required settings"
    for name in $REQUIRED; do
        value="$(get_value "$name")"
        if is_placeholder "$value"; then
            echo "  MISSING   $name"
            bad=1
        else
            echo "  ok        $name"
        fi
    done
    check_mongo_url
    check_privacy
    check_hardening
    [ "$HARD_BAD" -ne 0 ] && bad=1
    echo "Optional settings (features stay off until set)"
    for name in $OPTIONAL; do
        if is_placeholder "$(get_value "$name")"; then
            echo "  not set   $name"
        else
            echo "  ok        $name"
        fi
    done
    if [ "$bad" -ne 0 ]; then
        echo "Fix the MISSING items in $ENV_FILE, or run make setup to generate local secrets."
        return 1
    fi
    echo "Environment looks ready."
}

cmd_misp_key() {
    [ -f "$ENV_FILE" ] || { echo "No $ENV_FILE yet. Run make setup first."; return 1; }
    local compose email out key
    if docker compose version >/dev/null 2>&1; then compose="docker compose"; else compose="docker-compose"; fi
    email="$(get_value MISP_ADMIN_EMAIL)"
    if is_placeholder "$email"; then
        echo "MISP_ADMIN_EMAIL is not set in $ENV_FILE"
        return 1
    fi
    out="$($compose --profile intel exec -T misp sudo -u www-data bash /var/www/MISP/app/Console/cake user change_authkey "$email" 2>&1)" || true
    key="$(printf '%s' "$out" | grep -oE '[A-Za-z0-9]{40}' | tail -n 1)"
    if [ -z "$key" ]; then
        echo "Could not read a key from MISP. Is the misp container healthy? Try make logs s=misp"
        return 1
    fi
    set_value MISP_KEY "$key"
    echo "MISP_KEY saved to $ENV_FILE. Apply it with make restart s=living-intel"
}

cmd_mongo_app_user() {
    [ -f "$ENV_FILE" ] || { echo "No $ENV_FILE yet. Run make setup first."; return 1; }
    local compose user pw new_pw=0
    if docker compose version >/dev/null 2>&1; then compose="docker compose"; else compose="docker-compose"; fi
    if [ -z "$($compose --profile intel ps -q --status running mongo 2>/dev/null)" ]; then
        echo "The mongo container is not running. Start it first with make up."
        return 1
    fi
    user="$(get_value MONGO_APP_USER)"
    [ -z "$user" ] && user="silverscan_app"
    pw="$(get_value MONGO_APP_PASSWORD)"
    if is_placeholder "$pw"; then
        pw="$(random_hex 24)"
        new_pw=1
    fi
    # The values reach the container through the environment of this process, so the password
    # is never on a command line. The script is copied through stdin into the container's tmpfs.
    export MONGO_APP_USER="$user" MONGO_APP_PASSWORD="$pw"
    if ! $compose --profile intel exec -T -e MONGO_APP_USER -e MONGO_APP_PASSWORD mongo sh -c \
        'cat > /tmp/app-user.js && mongosh --quiet --host localhost -u admin -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --file /tmp/app-user.js; rc=$?; rm -f /tmp/app-user.js; exit $rc' \
        < scripts/mongo-app-user.js; then
        echo "Could not create the MongoDB user. .env was not changed."
        unset MONGO_APP_PASSWORD
        return 1
    fi
    unset MONGO_APP_PASSWORD
    set_value MONGO_APP_USER "$user"
    set_value MONGO_AUTH_DB forensics
    [ "$new_pw" -eq 1 ] && set_value MONGO_APP_PASSWORD "$pw"
    echo "MongoDB user $user is ready and saved to $ENV_FILE (password not shown)."
    echo "Apply it:  make restart s=\"api worker scheduler\""
    echo "The admin login stays valid. To go back, empty MONGO_APP_USER, MONGO_APP_PASSWORD and MONGO_AUTH_DB in $ENV_FILE and recreate the same services."
}

case "${1:-}" in
    init) cmd_init ;;
    mongo-app-user) cmd_mongo_app_user ;;
    check) cmd_check ;;
    misp-key) cmd_misp_key ;;
    *) echo "Usage: scripts/setup.sh init | check | misp-key | mongo-app-user"; exit 2 ;;
esac
