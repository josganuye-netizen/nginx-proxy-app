#!/bin/bash

[ -f /app/nginx.conf ] && nginx -c /app/nginx.conf

mkdir -p /etc/dropbear
[ ! -f /etc/dropbear/dropbear_rsa_host_key ] && dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key >/dev/null 2>&1
[ ! -f /etc/dropbear/dropbear_ecdsa_host_key ] && dropbearkey -t ecdsa -f /etc/dropbear/dropbear_ecdsa_host_key >/dev/null 2>&1
grep -qxF "/bin/false" /etc/shells || echo "/bin/false" >> /etc/shells
command -v dropbear >/dev/null 2>&1 && dropbear -R -p 127.0.0.1:2222

python3 -c '
import json, os, subprocess
if os.path.exists("/app/ssh_users.json"):
    for u in json.load(open("/app/ssh_users.json")):
        subprocess.run(["useradd", "-M", "-s", "/bin/false", u["user"]], stderr=subprocess.DEVNULL)
        subprocess.run(["chpasswd"], input=f"{u[\"user\"]}:{u[\"pass\"]}".encode(), stderr=subprocess.DEVNULL)
'

if [ -f /app/config.json ] && command -v xray >/dev/null 2>&1; then
    (while true; do xray run -c /app/config.json; sleep 1; done) &
fi

if [ -n "$CF_TOKEN" ] && command -v cloudflared >/dev/null 2>&1; then
    cloudflared tunnel --no-autoupdate run --token "$CF_TOKEN" &
fi

if [ -f /app/app.py ]; then
    python3 /app/app.py &
    sleep 1
fi

if [ -f /app/proxy_wrapper.py ]; then
    exec python3 /app/proxy_wrapper.py
else
    exec tail -f /dev/null
fi
