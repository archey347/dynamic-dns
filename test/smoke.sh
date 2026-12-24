#!/bin/sh
# usage: [DOCKER=podman] test/smoke.sh IMAGE [PLATFORM]
# Runs IMAGE against a throwaway BIND and checks that an update lands in the zone.
set -eu

image=$1
platform=${2:-linux/amd64}
docker=${DOCKER:-docker}
name=ddns-smoke-$$
work=$(mktemp -d)

cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        $docker logs "$name-app" || true
        $docker logs "$name-ns" || true
    fi
    $docker rm -f "$name-app" "$name-ns" >/dev/null 2>&1 || true
    $docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

secret=c21va2UtdGVzdC1rZXktbm90LWEtc2VjcmV0

cat > "$work/named.conf" <<CONF
options { directory "/tmp"; listen-on { any; }; recursion no; };
key "smoke" { algorithm hmac-sha512; secret "$secret"; };
zone "dyn.test" { type primary; file "/tmp/dyn.test"; allow-update { key "smoke"; }; };
CONF

cat > "$work/dyn.test" <<'ZONE'
$TTL 60
@  IN SOA ns admin 1 60 60 60 60
@  IN NS  ns
ns IN A   127.0.0.1
ZONE

cat > "$work/app.yaml" <<CONF
http:
  bind: 0.0.0.0:8080
keys:
  host1:
    secret: "password"
    allowed:
    - zone: dyn.test
      host_patterns: [ "host1" ]
      record_types: [ A, AAAA ]
zones:
  dyn.test:
    nameservers: [ main ]
nameservers:
  main:
    address: ns
    key:
      name: "smoke."
      secret: "$secret"
CONF
chmod -R a+rX "$work"

$docker network create "$name" >/dev/null
$docker run -d --name "$name-ns" --network "$name" --network-alias ns \
    --security-opt label=disable -v "$work:/conf:ro" alpine:3 sh -c '
    apk add -q bind bind-tools curl &&
    cp /conf/dyn.test /tmp/ && chown named /tmp /tmp/dyn.test &&
    exec named -g -u named -c /conf/named.conf' >/dev/null
$docker run -d --name "$name-app" --platform "$platform" --network "$name" --network-alias app \
    --security-opt label=disable -v "$work/app.yaml:/etc/dynamic-dns/dynamic-dns-server.yaml:ro" \
    "$image" >/dev/null

ns() { $docker exec "$name-ns" "$@"; }

wait_for() {
    for _ in $(seq 60); do
        "$@" >/dev/null 2>&1 && return
        sleep 1
    done
    echo "timed out: $*" >&2
    return 1
}
wait_for ns dig +tries=1 +time=1 @127.0.0.1 dyn.test SOA
wait_for ns curl -s http://app:8080/

url=http://app:8080/zones/dyn.test/dynamic/host1
code=$(ns curl -s -o /dev/null -w '%{http_code}' -X POST -u host1:wrong "$url")
[ "$code" = 401 ] || { echo "wrong password: got $code, want 401" >&2; exit 1; }

# The API answers 200 even when the DNS update fails, so ask the server.
for case in A=192.0.2.10 AAAA=2001:db8::10; do
    type=${case%%=*}
    ip=${case#*=}
    ns curl -fsS -o /dev/null -X POST -u host1:password -H "X-Real-IP: $ip" "$url"
    got=$(ns dig +short @127.0.0.1 host1.dyn.test "$type")
    [ "$got" = "$ip" ] || { echo "$type record: got '$got', want $ip" >&2; exit 1; }
done

echo "ok: $image ($platform)"
