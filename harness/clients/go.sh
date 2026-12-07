#!/bin/sh
# Builds a tiny client with the image's own Go toolchain. go.mod gets the toolchain's own `go` line
# (a project kept up to date) unless GO_MOD_VERSION says otherwise: Go picks its TLS defaults from that line.
export GOTOOLCHAIN=local GOFLAGS=-mod=mod GOCACHE=/tmp/gocache CGO_ENABLED=0
rm -rf /tmp/gc && mkdir -p /tmp/gc &&cp /h/clients/goclient.go /tmp/gc/main.go && cd /tmp/gc || exit 1
go mod init gc >/dev/null 2>&1
if [ -n "$GO_MOD_VERSION" ]; then
  go mod edit -go="$GO_MOD_VERSION" && echo "SETTING go.mod go line = $GO_MOD_VERSION"
fi
[ -n "$PQ_SETTING" ] && echo "SETTING tls.Config.CurvePreferences = [$PQ_SETTING]"
[ -f /etc/os-release ] && echo "OS $(. /etc/os-release; echo "$PRETTY_NAME")"
echo "VERSION $(go version | cut -d' ' -f3) | go.mod $(grep '^go ' go.mod)"
# A build failure is our test setup's problem, not a TLS result: print no RESULT line, so it counts as infra_error.
go build -o c . || { echo "build of the test client failed"; exit 0; }
exec ./c
