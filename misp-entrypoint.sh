#!/bin/bash
# Do not use "set -e". A failed root or DB attempt must never kill the container.

INIT_FLAG="/var/lib/mysql/.misp_initialized"
ADMIN_EMAIL="${MISP_EMAIL:-admin@admin.test}"
ADMIN_PASS="${MISP_PASSWORD:-}"
DB_USER=misp
DB_PASS="${MISP_DB_PASSWORD:-}"

# No built in passwords. Both values come from the environment (scripts/setup.sh generates them).
if [ -z "$ADMIN_PASS" ] || [ -z "$DB_PASS" ]; then
    echo "ERROR: MISP_PASSWORD and MISP_DB_PASSWORD must be set. Run scripts/setup.sh init." >&2
    exit 1
fi

echo "Starting MariaDB..."
service mariadb start

echo "Waiting for MariaDB to be ready..."
until mysqladmin ping --silent 2>/dev/null; do
    sleep 1
done

# Run an SQL statement as root. Try socket auth first, then the admin password.
root_sql() {
    mysql -u root -e "$1" 2>/dev/null && return 0
    mysql -u root -p"${ADMIN_PASS}" -e "$1" 2>/dev/null && return 0
    return 1
}

db_ok() { mysql -u "$DB_USER" -p"$DB_PASS" misp -e "SELECT 1" >/dev/null 2>&1; }

if db_ok; then
    echo "MISP database reachable as '$DB_USER', skipping root setup"
else
    echo "Creating/repairing MISP database and user..."
    if root_sql "CREATE DATABASE IF NOT EXISTS misp CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" \
       && root_sql "CREATE USER IF NOT EXISTS 'misp'@'localhost' IDENTIFIED BY '${DB_PASS}';" \
       && root_sql "ALTER USER 'misp'@'localhost' IDENTIFIED BY '${DB_PASS}';" \
       && root_sql "GRANT ALL PRIVILEGES ON misp.* TO 'misp'@'localhost';" \
       && root_sql "FLUSH PRIVILEGES;"; then
        echo "Root setup done"
    else
        echo "WARNING: could not authenticate as MariaDB root; continuing. If MISP fails, reset the misp_data volume."
    fi
fi

# Import schema only when the misp DB has no tables yet.
if db_ok; then
    TABLES=$(mysql -N -u "$DB_USER" -p"$DB_PASS" misp -e "SHOW TABLES" 2>/dev/null | wc -l)
    if [ "${TABLES:-0}" -eq 0 ]; then
        echo "Importing MISP schema..."
        mysql -u "$DB_USER" -p"$DB_PASS" misp < /var/www/MISP/INSTALL/MYSQL.sql || echo "WARNING: schema import failed"
    else
        echo "MISP schema already present ($TABLES tables)"
    fi
    touch "$INIT_FLAG"
else
    echo "WARNING: misp DB not accessible as '$DB_USER'"
fi

echo "Configuring MISP..."
cd /var/www/MISP
sudo -u www-data cp -n app/Config/config.php.default app/Config/config.php 2>/dev/null || true
sudo -u www-data cp -n app/Config/core.default.php app/Config/core.php 2>/dev/null || true
sudo -u www-data cp -n app/Config/bootstrap.default.php app/Config/bootstrap.php 2>/dev/null || true

# Load CakeResque plugin before config is loaded (only once)
if ! grep -q "CakePlugin::load('CakeResque'" app/Config/bootstrap.php; then
    sudo -u www-data sed -i "/Configure::load('config');/i CakePlugin::load('CakeResque', array('bootstrap' => true));" app/Config/bootstrap.php || true
fi

sudo -u www-data cp -n app/Config/database.default.php app/Config/database.php 2>/dev/null || true
sudo -u www-data sed -i "s/'login' => 'db login'/'login' => 'misp'/" app/Config/database.php || true
sudo -u www-data sed -i "s/'password' => '[^']*'/'password' => '${DB_PASS}'/" app/Config/database.php || true

# app/Console/cake is a bash script (not PHP), so run it directly.
CAKE=/var/www/MISP/app/Console/cake
# Run cake quietly, print its output and return nonzero on failure.
cake() {
    local out rc
    out=$(sudo -u www-data bash "$CAKE" "$@" 2>&1); rc=$?
    [ -n "$out" ] && echo "$out"
    if [ $rc -ne 0 ] || echo "$out" | grep -qiE "^(Error|Exception|Fatal)|PHP (Fatal|Parse) error|Invalid (command|option)|Unknown (command|option)|Could not|not found"; then
        echo "WARNING: cake $1 $2 failed (exit $rc)"
        return 1
    fi
    return 0
}

cake Admin setSetting "MISP.email" "${ADMIN_EMAIL}"
cake Admin setSetting "MISP.contact" "${ADMIN_EMAIL}"
cake Admin setSetting "MISP.org" "SilverScan"

# Generate Security.auth_key only once (persist in the DB volume)
AUTH_FILE=/var/lib/mysql/.misp_auth_key
if [ ! -s "$AUTH_FILE" ]; then
    openssl rand -hex 32 > "$AUTH_FILE" 2>/dev/null
    chmod 600 "$AUTH_FILE"
fi
cake Admin setSetting "Security.auth_key" "$(cat "$AUTH_FILE")" >/dev/null

SAFE_EMAIL="${ADMIN_EMAIL//\'/}"
admin_count() {
    mysql -N -u "$DB_USER" -p"$DB_PASS" misp -e "SELECT COUNT(*) FROM users WHERE email='${SAFE_EMAIL}'" 2>/dev/null
}

echo "Creating admin user..."
if [ "$(admin_count)" -gt 0 ] 2>/dev/null; then
    echo "Admin user already exists, skipping creation"
elif ! db_ok; then
    echo "WARNING: database not reachable, cannot create admin user"
else
    # Org 1 is the default local org; role 1 is admin.
    # Newer MISP uses user create <email> <role_id> <org_id> [password]
    out=$(sudo -u www-data bash "$CAKE" user create "${ADMIN_EMAIL}" 1 1 "${ADMIN_PASS}" 2>&1)
    if [ "$(admin_count)" -gt 0 ] 2>/dev/null; then
        echo "Admin user created (user create)"
    else
        # Older MISP uses user add -e -p -r -n -a
        out2=$(sudo -u www-data bash "$CAKE" user add -e "${ADMIN_EMAIL}" -p "${ADMIN_PASS}" -r 1 -n "Admin" -a 1 2>&1)
        if [ "$(admin_count)" -gt 0 ] 2>/dev/null; then
            echo "Admin user created (user add)"
        else
            # Last resort. Print the output of 'user create' and 'user add' for diagnosis
            echo "WARNING: admin creation failed. 'user create' output:"; echo "$out" | head -n 8
            echo "'user add' output:"; echo "$out2" | head -n 8
        fi
    fi
fi

if [ "$(admin_count)" -gt 0 ] 2>/dev/null; then
    echo "MISP admin user: ${ADMIN_EMAIL}"
    # Ensure the admin has a password that matches MISP_PASSWORD and is not forced to change.
    sudo -u www-data bash "$CAKE" user change_pw "${ADMIN_EMAIL}" "${ADMIN_PASS}" >/dev/null 2>&1 || true
    mysql -u "$DB_USER" -p"$DB_PASS" misp -e "UPDATE users SET change_pw=0, disabled=0 WHERE email='${SAFE_EMAIL}'" >/dev/null 2>&1 || true
    # A key exists if auth_keys has a row OR users.authkey is non empty (advanced_authkeys off).
    # If a query fails (for example the auth_keys table is missing) it counts as unknown, not zero.
    KEYS_TABLE=$(mysql -N -u "$DB_USER" -p"$DB_PASS" misp -e "SELECT COUNT(*) FROM auth_keys a JOIN users u ON u.id=a.user_id WHERE u.email='${SAFE_EMAIL}'" 2>/dev/null) || KEYS_TABLE=""
    KEYS_COL=$(mysql -N -u "$DB_USER" -p"$DB_PASS" misp -e "SELECT COUNT(*) FROM users WHERE email='${SAFE_EMAIL}' AND authkey IS NOT NULL AND authkey<>''" 2>/dev/null) || KEYS_COL=""
    HAS_KEY=0
    if [ -z "$KEYS_TABLE" ] && [ -z "$KEYS_COL" ]; then
        HAS_KEY=1  # both queries failed, never regenerate blindly
    elif [ "${KEYS_TABLE:-0}" -gt 0 ] 2>/dev/null || [ "${KEYS_COL:-0}" -gt 0 ] 2>/dev/null; then
        HAS_KEY=1
    fi
    if [ "$HAS_KEY" -eq 0 ]; then
        echo "No auth key for admin, generating one..."
        if ! sudo -u www-data bash "$CAKE" user change_authkey "${ADMIN_EMAIL}" >/dev/null 2>&1; then
            sudo -u www-data bash "$CAKE" Admin change_authkey "${ADMIN_EMAIL}" >/dev/null 2>&1 \
                || echo "WARNING: could not generate auth key; create one in the UI (Administration > Auth Keys)"
        fi
    else
        echo "Admin auth key already exists"
    fi
    echo "Auth keys are hashed in MISP. To show/regenerate a key (printed once, not stored in any file):"
    echo "  docker exec <misp-container> sudo -u www-data bash ${CAKE} user change_authkey ${ADMIN_EMAIL}"
    echo "Put the printed key into MISP_KEY in .env for Living Intel."
fi

echo "Generating SSL certificate..."
mkdir -p /etc/apache2/ssl
# The certificate lives in the misp_certs volume, so it stays the same when the container is recreated.
# It names misp (the address other containers use), localhost and 127.0.0.1, so clients can verify it.
# Copy it to ./certs/misp-ca.pem and set MISP_CA_CERT=/certs/misp-ca.pem, see docs/services/misp.md.
needs_cert=0
if [ ! -s /etc/apache2/ssl/misp.crt ] || [ ! -s /etc/apache2/ssl/misp.key ]; then
    needs_cert=1
elif ! openssl x509 -in /etc/apache2/ssl/misp.crt -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:misp"; then
    echo "SSL certificate does not name misp, replacing it"
    needs_cert=1
fi
if [ "$needs_cert" = 1 ]; then
    openssl req -x509 -nodes -days 825 -newkey rsa:3072 \
        -keyout /etc/apache2/ssl/misp.key \
        -out /etc/apache2/ssl/misp.crt \
        -subj "/CN=misp" \
        -addext "subjectAltName=DNS:misp,DNS:localhost,DNS:${MISP_FQDN},IP:127.0.0.1" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,digitalSignature,keyCertSign" \
        -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1 \
        && chmod 600 /etc/apache2/ssl/misp.key \
        && echo "SSL certificate created" || echo "WARNING: SSL certificate generation failed"
else
    echo "SSL certificate already present"
fi

echo "Configuring Apache..."
cat > /etc/apache2/sites-available/misp-ssl.conf <<EOF
<VirtualHost *:443>
    ServerName ${MISP_FQDN}
    DocumentRoot /var/www/MISP/app/webroot
    SSLEngine on
    SSLCertificateFile /etc/apache2/ssl/misp.crt
    SSLCertificateKeyFile /etc/apache2/ssl/misp.key
    <Directory /var/www/MISP/app/webroot>
        Options -Indexes
        AllowOverride All
        Require all granted
    </Directory>
    LogLevel warn
    ErrorLog /var/log/apache2/misp_error.log
    CustomLog /var/log/apache2/misp_access.log combined
</VirtualHost>
EOF

a2dissite 000-default >/dev/null 2>&1 || true
a2ensite misp-ssl >/dev/null 2>&1 || echo "WARNING: a2ensite misp-ssl failed"
a2enmod ssl rewrite headers >/dev/null 2>&1 || echo "WARNING: a2enmod failed"

echo "Starting Redis..."
service redis-server start >/dev/null 2>&1 || echo "WARNING: redis did not start"

echo "Starting Apache..."
apache2ctl -D FOREGROUND