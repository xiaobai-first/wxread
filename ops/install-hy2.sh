#!/usr/bin/env bash
set -euo pipefail
umask 077
export PROXY_IP="${PROXY_IP:?Set PROXY_IP to the IP covered by your certificate}"
version=2.14.0
archive=/var/tmp/hysteria-linux-amd64
expected=fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
curl -fL --retry 3 --connect-timeout 15 -o "$archive" "https://github.com/HyNetworks/hysteria/releases/download/app/v${version}/hysteria-linux-amd64"
printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
install -o root -g root -m 0755 "$archive" /usr/local/bin/hysteria
id hysteria >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin hysteria
install -d -m 0750 -o root -g hysteria /etc/hysteria /etc/hysteria/certs
python3 - <<'PY'
from pathlib import Path
import json, secrets, grp, os, ipaddress
proxy_ip = str(ipaddress.ip_address(os.environ['PROXY_IP']))
config_path = Path('/etc/hysteria/config.json')
if config_path.exists():
    config = json.loads(config_path.read_text())
else:
    config = {
        'listen':'0.0.0.0:443',
        'tls':{'cert':'/etc/hysteria/certs/fullchain.pem', 'key':'/etc/hysteria/certs/privkey.pem'},
        'auth':{'type':'password','password':secrets.token_urlsafe(32)},
        'ignoreClientBandwidth':True,
        'congestion':{'type':'bbr','bbrProfile':'standard'},
        'quic':{'maxIncomingStreams':128},
        'acl':{'rules':[
            {'outbound':'reject','match':' || '.join('cidr('+json.dumps(cidr)+')' for cidr in ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','::/128','::1/128','fc00::/7','fe80::/10'])},
            {'outbound':'direct'}]},
        'masquerade':{'type':'string','string':{'content':'<!doctype html><html lang="en"><meta charset="utf-8"><title>Welcome</title><h1>Welcome</h1></html>','headers':{'content-type':'text/html; charset=utf-8'},'statusCode':200}}
    }
    config_path.write_text(json.dumps(config, indent=2))
os.chown(config_path, 0, grp.getgrnam('hysteria').gr_gid)
config_path.chmod(0o640)
export = Path('/home/ubuntu/hy2-client-export.json')
export.write_text(json.dumps({'server':proxy_ip,'port':443,'password':config['auth']['password'],'sni':proxy_ip,'version':'2.14.0'}, indent=2))
export.chmod(0o600)
import pwd
user = pwd.getpwnam('ubuntu')
os.chown(export, user.pw_uid, user.pw_gid)
PY
cat > /etc/letsencrypt/renewal-hooks/deploy/25-hysteria.sh <<'HOOK'
#!/bin/sh
set -eu
lineage="${RENEWED_LINEAGE:-/etc/letsencrypt/live/wxread-proxy}"
[ "$lineage" = /etc/letsencrypt/live/wxread-proxy ] || exit 0
install -o root -g hysteria -m 0640 "$lineage/fullchain.pem" /etc/hysteria/certs/fullchain.pem
install -o root -g hysteria -m 0640 "$lineage/privkey.pem" /etc/hysteria/certs/privkey.pem
# Hysteria reads the certificate files on each TLS handshake.
HOOK
chmod 0750 /etc/letsencrypt/renewal-hooks/deploy/25-hysteria.sh
/etc/letsencrypt/renewal-hooks/deploy/25-hysteria.sh
cat > /etc/sysctl.d/60-hysteria.conf <<'SYSCTL'
net.core.rmem_max=16777216
net.core.wmem_max=16777216
SYSCTL
sysctl -p /etc/sysctl.d/60-hysteria.conf
cat > /etc/systemd/system/hysteria-server.service <<'UNIT'
[Unit]
Description=Personal Hysteria 2 QUIC proxy
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=hysteria
Group=hysteria
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/config.json --log-level warn --disable-update-check
Environment=GOMEMLIMIT=128MiB
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
MemoryMax=192M
LimitNOFILE=65536
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/hysteria-server.service
systemctl enable --now hysteria-server.service
/usr/local/bin/hysteria version
echo 'Hysteria installed. Public UDP 443 is not changed by this script.'
