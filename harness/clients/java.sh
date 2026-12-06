#!/bin/sh
# The JDK's own TLS (JSSE). A group setting is the documented system property jdk.tls.namedGroups.
if [ -n "$PQ_SETTING" ]; then
  echo "SETTING -Djdk.tls.namedGroups=$PQ_SETTING"
  exec java -Djdk.tls.namedGroups="$PQ_SETTING" -cp /work/java Sock "$TARGET"
fi
exec java -cp /work/java Sock "$TARGET"
