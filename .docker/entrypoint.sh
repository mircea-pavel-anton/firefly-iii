#!/bin/sh

#
# Entrypoint for the (test) Firefly III Docker image built from this repository.
# Prepares writable directories, waits for the database, runs migrations and
# generates OAuth keys, then hands over to Apache.
#

set -e
cd /var/www/html

echo "Firefly III entrypoint: preparing storage directories."
for dir in \
    storage/app/public \
    storage/build \
    storage/database \
    storage/debugbar \
    storage/export \
    storage/framework/cache/data \
    storage/framework/sessions \
    storage/framework/testing \
    storage/framework/views/twig \
    storage/logs \
    storage/upload \
    bootstrap/cache; do
    mkdir -p "$dir"
done
chown -R www-data:www-data storage bootstrap/cache
chmod -R 775 storage bootstrap/cache

echo "Firefly III entrypoint: waiting for the database."
tries=0
until php artisan firefly-iii:verify-database-connection > /dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -gt 24 ]; then
        echo "Database is not reachable after two minutes, giving up. Output of the last attempt:"
        php artisan firefly-iii:verify-database-connection || true
        exit 1
    fi
    echo "Database is not (yet) reachable, attempt $tries of 24..."
    sleep 5
done

echo "Firefly III entrypoint: running package discovery, migrations and upgrades."
php artisan package:discover
php artisan firefly-iii:create-database || true
php artisan firefly-iii:upgrade-database
php artisan firefly-iii:correct-database || true
php artisan firefly-iii:laravel-passport-keys

# artisan may have written cache/log files as root; hand them to the web user.
chown -R www-data:www-data storage bootstrap/cache

echo "Firefly III entrypoint: starting Apache."
exec apache2-foreground
