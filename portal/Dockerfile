# REDFORGE Operations Portal (Laravel 11)
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-autoloader --no-interaction --prefer-dist
COPY . .
RUN composer dump-autoload --no-dev --optimize --classmap-authoritative

FROM php:8.3-cli-alpine
RUN adduser -D -u 10002 portal
WORKDIR /app
COPY --from=vendor --chown=portal:portal /app /app
COPY docker-entrypoint.sh /usr/local/bin/portal-entrypoint
RUN chmod 0755 /usr/local/bin/portal-entrypoint && rm -f .env && mkdir -p storage/framework/sessions storage/framework/views storage/framework/cache/data storage/logs bootstrap/cache \
    && chown -R portal:portal storage bootstrap/cache
USER portal
ENV APP_ENV=production APP_DEBUG=false LOG_CHANNEL=stderr SESSION_DRIVER=file CACHE_STORE=file \
    QUEUE_CONNECTION=sync SESSION_ENCRYPT=true REDFORGE_API_URL=http://api:8000
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD php -r "exit(@file_get_contents('http://127.0.0.1:8080/up') === false ? 1 : 0);"
ENTRYPOINT ["portal-entrypoint"]
CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8080"]
