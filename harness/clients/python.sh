#!/bin/sh
# Python's ssl module uses the image's OpenSSL. A group setting is applied the way an operator would:
# an OpenSSL config file named by OPENSSL_CONF (no code change).
if [ -n "$PQ_SETTING" ]; then
  printf 'openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys\n[sys]\nGroups = %s\n' "$PQ_SETTING" > /tmp/pq.cnf
  export OPENSSL_CONF=/tmp/pq.cnf
  echo "SETTING OPENSSL_CONF with Groups = $PQ_SETTING"
fi
exec python /h/clients/client.py
