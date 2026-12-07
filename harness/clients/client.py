import os, ssl, sys, urllib.request

try:
    with open("/etc/os-release") as f:
        os_name = next((l.split("=", 1)[1].strip().strip('"') for l in f if l.startswith("PRETTY_NAME=")), None)
    if os_name:
        print("OS", os_name)
except OSError:
    pass
print("VERSION", "Python", sys.version.split()[0], "|", ssl.OPENSSL_VERSION, flush=True)
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # only the key exchange is measured
try:
    body = urllib.request.urlopen(os.environ["TARGET"], context=ctx, timeout=15).read().decode()
    print("RESULT", body.strip())
except Exception as e:
    print("RESULT_ERR", repr(e))
