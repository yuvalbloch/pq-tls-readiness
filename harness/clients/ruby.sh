#!/bin/sh
# Ruby's openssl library (the image's OpenSSL). A group setting is SSLContext#groups= (ecdh_curves= on older Ruby).
[ -n "$PQ_SETTING" ] && echo "SETTING OpenSSL::SSL::SSLContext groups = $PQ_SETTING"
exec ruby /h/clients/client.rb
