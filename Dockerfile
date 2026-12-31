# Horde 6 is installed with Composer (horde/bundle) and requires PHP >= 8.1
# Pinned to the patch release, which Dependabot bumps when PHP publishes a new one (see .github/dependabot.yml).
# 8.3.38 fixes eight CVEs, among them shell escaping command injection (CVE-2026-128988), MySQL escaping SQL injection
# (CVE-2026-151070) and memory corruption in the Apache module (CVE-2026-150630, CVE-2026-151113).
FROM php:8.3.38-apache

ENV HORDE_DIR=/var/www/horde
ENV PATH=$HORDE_DIR/vendor/bin:$PATH

ENV DB_HOST=localhost
ENV DB_PORT=3306
ENV DB_NAME=horde
ENV DB_USER=horde
ENV DB_PASS=horde
ENV DB_PROTOCOL=unix
ENV DB_DRIVER=mysqli

ADD --chmod=0755 https://github.com/mlocati/docker-php-extension-installer/releases/latest/download/install-php-extensions /usr/local/bin/
COPY --from=docker.io/library/composer:2 /usr/bin/composer /usr/bin/composer

# imagick, memcached and lzf are built from their GitHub release tags instead of
# PECL, whose downloads were failing

# apt-get upgrade applies the Debian security fixes released since the base image was built
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends git unzip mariadb-client gnupg aspell aspell-en \
 && for i in 1 2 3 4 5; do \
	install-php-extensions mysqli pdo_mysql intl gd Imagick/imagick@3.8.1 zip ldap gettext bcmath opcache \
		php-memcached-dev/php-memcached@v3.4.0 php/pecl-file_formats-lzf@1.7.1 && break; \
	[ "$i" = 5 ] && exit 1; echo "install-php-extensions failed, retrying in 60s"; sleep 60; \
    done \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Groupware apps (horde, kronolith, turba, nag, mnemo) plus webmail, filters, password changing and ActiveSync
WORKDIR $HORDE_DIR
# The bundle also allows dev branches of the base packages; pin them to stable releases
# horde/core 3.5 needs Horde\Util\Collation but only asks for horde/util ^3; without
# it every page after login dies (https://github.com/horde/Core/issues/275). horde/util
# 3.0.3 is the first release that has it.
RUN composer create-project --no-interaction --no-dev horde/bundle . "^1.1" \
 && composer require --no-interaction --update-no-dev \
	"horde/horde:^6" "horde/routes:^3" "horde/hordectl:^1" "horde/horde-installer-plugin:^3.4" "horde/core:^3.5" "horde/util:^3.0.3" \
	horde/imp horde/ingo horde/kronolith horde/turba horde/nag horde/mnemo "horde/passwd:^6@RC" horde/activesync \
 && composer clear-cache \
 && mkdir -p /usr/local/share/horde \
 && cp -a var/config /usr/local/share/horde/config-dist

# horde/util's Domhtml takes a bogus <meta charset="text/html; charset=..."> (sent
# by some mailers) as the document encoding, so IMP can't show that mail: "Unable
# to convert character set from "utf-8" to "text/html; charset=iso-8859-1"".
COPY patches/ /usr/local/share/horde/patches/
RUN php /usr/local/share/horde/patches/domhtml-meta-charset.php vendor/horde/util/src/Domhtml.php

COPY php-horde.ini $PHP_INI_DIR/conf.d/horde.ini
COPY mysql-client.cnf /etc/mysql/mariadb.conf.d/99-horde-client.cnf
COPY horde-init.sh horde-alarms-loop.sh /usr/local/bin/
COPY horde-base-settings.inc /etc/horde-base-settings.inc
COPY apache-horde.conf /etc/apache2/sites-available/horde.conf
COPY docker-entrypoint.sh /docker-entrypoint.sh

RUN chmod +x /usr/local/bin/horde-init.sh /usr/local/bin/horde-alarms-loop.sh /docker-entrypoint.sh \
 && cp $PHP_INI_DIR/php.ini-production $PHP_INI_DIR/php.ini \
 && a2enmod rewrite \
 && a2dissite 000-default && a2ensite horde

EXPOSE 80

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["apache2-foreground"]
VOLUME /var/www/horde/var/config
