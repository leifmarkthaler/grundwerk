#!/bin/sh
# The native isolated profile, inside one Linux container: Grundwerk and Gleitzeit as separate OS
# users. Grundwerk's data directory and Redis are its own (0700); the API socket is reachable for the
# grundwerk-clients group (gleitzeit). Gleitzeit's Redis (a stand-in redis-server) is gleitzeit's own.
# Prints one JSON line per probe user, prefixed - the test asserts on them.
set -e
D=/var/lib/grundwerk/data
G() { runuser -u grundwerk -- env HOME=/home/grundwerk "$@"; }
Z() { runuser -u gleitzeit -- env HOME=/home/gleitzeit "$@"; }
G grundwerk --data-dir $D init > /dev/null
cat > /tmp/app.json <<'J'
{"domain": "app", "administers": {"app.admin": ["app.admin", "app.user"]}, "bootstrap_role": "app.admin", "version": "app/1"}
J
G grundwerk --data-dir $D provision --handover /var/lib/grundwerk/handover.json --policy /tmp/app.json > /dev/null 2>&1
# the provisioner's step (here root as its stand-in): the service token to gleitzeit, privately
python3 -c "
from grundwerk.provision import consume
open('/home/gleitzeit/token', 'w').write(consume('/var/lib/grundwerk/handover.json')['service']['token'])"
chown gleitzeit:gleitzeit /home/gleitzeit/token && chmod 600 /home/gleitzeit/token
G grundwerk --data-dir $D serve --api-socket /run/grundwerk/api.sock --api-group grundwerk-clients > /tmp/serve.log 2>&1 &
for i in $(seq 1 100); do [ -S /run/grundwerk/api.sock ] && break; sleep 0.1; done
Z redis-server --port 0 --unixsocket /var/lib/gleitzeit/redis.sock --unixsocketperm 700 --dir /var/lib/gleitzeit \
  --requirepass gleitzeit-secret --daemonize yes > /dev/null
for i in $(seq 1 50); do [ -S /var/lib/gleitzeit/redis.sock ] && break; sleep 0.1; done
echo "GLEITZEIT $(Z python3 /opt/isolation_check.py list=$D read=$D/redis.password unix=$D/redis.sock \
  tcp=127.0.0.1:6379 unix=/run/grundwerk/api.sock decide=/run/grundwerk/api.sock,/home/gleitzeit/token \
  unix=/var/lib/gleitzeit/redis.sock)"
echo "GRUNDWERK $(G python3 /opt/isolation_check.py list=/var/lib/gleitzeit read=/home/gleitzeit/token \
  unix=/var/lib/gleitzeit/redis.sock)"
