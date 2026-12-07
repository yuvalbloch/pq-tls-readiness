#!/bin/sh
# PHP's curl extension (libcurl with the image's OpenSSL). A group setting is CURLOPT_SSL_EC_CURVES.
[ -n "$PQ_SETTING" ] && echo "SETTING CURLOPT_SSL_EC_CURVES = $PQ_SETTING"
exec php /h/clients/client.php
