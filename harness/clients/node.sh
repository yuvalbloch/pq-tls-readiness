#!/bin/sh
# Node's own bundled OpenSSL. A group setting is the tls option ecdhCurve.
[ -n "$PQ_SETTING" ] && echo "SETTING tls ecdhCurve = $PQ_SETTING"
exec node /h/clients/client.js
