#!/bin/sh
# curl as shipped by the image's own package manager (installed from the distro's repository if missing),
# so the TLS library is the distro's own. A group setting is curl's --curves option.
if ! command -v curl >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    apk add -q curl
  elif command -v microdnf >/dev/null 2>&1; then
    microdnf install -y curl >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl >/dev/null
  fi
fi
[ -f /etc/os-release ] && echo "OS $(. /etc/os-release; echo "$PRETTY_NAME")"
command -v curl >/dev/null 2>&1 || { echo "RESULT_ERR could not install curl"; exit 0; }
echo "VERSION $(curl -V | head -1)"
if [ -n "$PQ_SETTING" ]; then
  echo "SETTING curl --curves $PQ_SETTING"
  out=$(curl -sSk --max-time 15 --curves "$PQ_SETTING" "$TARGET" 2>&1)
else
  out=$(curl -sSk --max-time 15 "$TARGET" 2>&1)
fi
case "$out" in
  "{"*) echo "RESULT $out" ;;
  *) echo "RESULT_ERR $out" ;;
esac
