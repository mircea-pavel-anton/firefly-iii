# syntax=docker/dockerfile:1

#
# Builds a self-contained Firefly III image from this repository. Used by
# .github/workflows/docker-test.yml to publish test images to GHCR.
#
# Run with the usual Firefly III environment variables (APP_KEY, DB_*, APP_URL,
# and for this branch the OIDC_* / LOCAL_AUTH_ENABLED settings). Web server
# listens on port 80; uploads live in /var/www/html/storage/upload.
#

########################################
# Stage 1: PHP dependencies (composer) #
########################################
FROM php:8.5-cli AS vendor

RUN apt-get update \
    && apt-get install -y --no-install-recommends git unzip \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
ENV COMPOSER_ALLOW_SUPERUSER=1
WORKDIR /app

COPY composer.json composer.lock ./
# bcmath/intl are present in the runtime image; no need to compile them here.
RUN composer install --no-dev --no-scripts --no-autoloader --no-interaction --no-progress \
        --ignore-platform-req=ext-bcmath --ignore-platform-req=ext-intl

COPY . .
RUN composer dump-autoload --no-dev --optimize --no-interaction

################################
# Stage 2: frontend (npm/vite) #
################################
FROM node:22-alpine AS frontend

WORKDIR /app
COPY package.json package-lock.json ./
COPY patches ./patches
COPY resources/assets ./resources/assets
COPY public ./public
RUN npm ci
RUN npm run prod --workspace=v1 && npm run build --workspace=v2

####################
# Stage 3: runtime #
####################
FROM php:8.5-apache

COPY --from=mlocati/php-extension-installer:latest /usr/bin/install-php-extensions /usr/local/bin/
RUN install-php-extensions bcmath intl pdo_mysql pdo_pgsql zip opcache

# PHP configuration.
RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
    && printf 'memory_limit=512M\nupload_max_filesize=64M\npost_max_size=64M\n' > "$PHP_INI_DIR/conf.d/firefly-iii.ini"

# Apache: serve public/, allow .htaccess, trust X-Forwarded-For from proxies.
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN a2enmod rewrite headers remoteip \
    && sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && sed -ri -e 's!/var/www/!${APACHE_DOCUMENT_ROOT}/!g' /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf \
    && printf 'ServerName localhost\n<Directory ${APACHE_DOCUMENT_ROOT}>\n    AllowOverride All\n    Require all granted\n</Directory>\n' > /etc/apache2/conf-available/firefly-iii.conf \
    && a2enconf firefly-iii

WORKDIR /var/www/html
COPY --chown=www-data:www-data . .
COPY --from=vendor --chown=www-data:www-data /app/vendor ./vendor
COPY --from=frontend --chown=www-data:www-data /app/public ./public

COPY .docker/entrypoint.sh /usr/local/bin/firefly-entrypoint.sh
RUN chmod +x /usr/local/bin/firefly-entrypoint.sh

EXPOSE 80
ENTRYPOINT ["firefly-entrypoint.sh"]
