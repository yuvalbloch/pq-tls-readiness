import os, ssl, sys, urllib.request

print("VERSION", "Python", sys.version.split()[0], "|", ssl.OPENSSL_VERSION, flush=True)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # only the key exchange is measured
try:
    body = urllib.request.urlopen(os.environ["TARGET"], context=ctx, timeout=15).read().decode()
    print("RESULT", body.strip())
except Exception as e:
    print("RESULT_ERR", repr(e))
