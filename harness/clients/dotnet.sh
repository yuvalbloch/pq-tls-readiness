#!/bin/sh
# .NET HttpClient. On Linux .NET uses the image's OpenSSL. .NET has no API to choose TLS groups, so a group
# setting is applied the way an operator would: an OpenSSL config file named by OPENSSL_CONF.
if [ -n "$PQ_SETTING" ]; then
  printf 'openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys\n[sys]\nGroups = %s\n' "$PQ_SETTING" > /tmp/pq.cnf
  export OPENSSL_CONF=/tmp/pq.cnf
  echo "SETTING OPENSSL_CONF with Groups = $PQ_SETTING"
fi
exec dotnet /work/dotnet/pqclient.dll
