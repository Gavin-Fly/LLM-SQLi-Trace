#!/usr/bin/env bash
# Install nginx + ModSecurity v3 + OWASP CRS v4.20.0 and write one config per paranoia level.
# Tested on Ubuntu 24.04 (apt: nginx 1.24.0, libmodsecurity3 3.0.12, libnginx-mod-http-modsecurity 1.0.3).
# Run as root. Everything goes under $W (default /opt/waf).
set -euo pipefail
W=${W:-/opt/waf}
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx libnginx-mod-http-modsecurity git python3-pip
pip install -q --break-system-packages libinjection-python pandas numpy
mkdir -p "$W/logs"
[ -d "$W/crs4" ] || git clone -q --depth 1 --branch v4.20.0 https://github.com/coreruleset/coreruleset.git "$W/crs4"
for PL in 1 2 3 4; do
cat > "$W/modsec_pl$PL.conf" <<EOC
Include /etc/nginx/modsecurity.conf
SecRuleEngine On
SecResponseBodyAccess Off
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4)"
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLogParts ABHZ
SecAuditLog $W/logs/audit_pl$PL.log
SecDebugLogLevel 0
Include $W/crs4/crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=$PL"
SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'"
Include $W/crs4/rules/*.conf
EOC
cat > "$W/nginx_pl$PL.conf" <<EOC
load_module /usr/lib/nginx/modules/ndk_http_module.so;
load_module /usr/lib/nginx/modules/ngx_http_modsecurity_module.so;
worker_processes 1; pid $W/nginx_pl$PL.pid; user root;
events { worker_connections 1024; }
http { access_log off; error_log $W/logs/error_pl$PL.log warn;
  server { listen 900$PL; location / { return 200 "OK"; } }
  server { listen 800$PL; modsecurity on; modsecurity_rules_file $W/modsec_pl$PL.conf;
    location / { proxy_pass http://127.0.0.1:900$PL; } } }
EOC
done
# smoke test
pkill nginx || true; sleep 1
nginx -c "$W/nginx_pl1.conf" >/dev/null 2>&1 </dev/null; sleep 1
echo -n "benign: "; curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:8001/?id=1"
echo -n "attack: "; curl -s -o /dev/null -w "%{http_code}\n" "http://127.0.0.1:8001/?id=1%27%20OR%201=1--"
pkill nginx || true
echo "setup done (expected: benign 200, attack 403)"
