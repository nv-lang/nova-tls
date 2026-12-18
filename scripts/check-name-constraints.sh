#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"${CC:-cc}" -pthread -DNOVA_FFI_HAVE_MBEDTLS=1 -Inative -Inative/mbedtls/include \
    scripts/name_constraints.c native/tls_c_shim.c \
    native/lib/mbedtls-3.6.8-threaded-nc1/libmbedcrypto.a -o "$work/check"
cd "$work"
for k in A B intermediate leaf; do
    openssl ecparam -name prime256v1 -genkey -noout -out "$k.key"
    openssl req -new -key "$k.key" -subj "/CN=$k" -out "$k.req"
done

root() {
    local key=B
    local -a ext=()
    if [[ $1 == A ]]; then key=A; fi
    if [[ $# == 2 ]]; then ext=(-addext "nameConstraints=$2"); fi
    openssl req -new -x509 -key "$key.key" -subj "/CN=$key" -set_serial 1 -days 2 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
        "${ext[@]}" -out "$1.pem"
}
issue() {
    local subject=$1 issuer=$2 out=$3
    printf '%s\n' "${@:4}" > extensions
    openssl x509 -req -in "$subject.req" -CA "$issuer.pem" -CAkey "$issuer.key" \
        -set_serial "$((++serial))" -days 1 -extfile extensions -out "$out.pem"
}
serial=1
inside=192.0.2.7
outside=198.51.100.7
net=permitted\;IP:192.0.2.0/255.255.255.0
root A
root B "critical,$net"
root plain
root loose "$net"
cat A.pem B.pem > both.pem
cat B.pem A.pem > reverse.pem
issue leaf B in "subjectAltName=IP:$inside"
issue leaf B out "subjectAltName=IP:$outside"
issue leaf A other "subjectAltName=IP:$outside"
issue leaf B multi "subjectAltName=IP:$inside,IP:$outside"
openssl verify -CAfile B.pem -verify_ip "$inside" in.pem
if openssl verify -CAfile B.pem -verify_ip "$outside" out.pem >verify.log 2>&1; then exit 1; fi
grep -q 'error 47 ' verify.log
for ca in B both reverse loose; do
    ./check "$ca.pem" in.pem "$inside" ok
    ./check "$ca.pem" out.pem "$outside" denied
    ./check "$ca.pem" multi.pem "$inside" denied
done
./check plain.pem out.pem "$outside" ok
./check A.pem in.pem "$inside" untrusted
./check both.pem other.pem "$outside" ok
./check B.pem in.pem "$outside" hostname
for mode in required optional; do
    ./check B.pem in.pem "$inside" ok "$mode" in.pem
    ./check B.pem in.pem "$inside" denied "$mode" out.pem
done
./check B.pem in.pem "$inside" ok optional absent
root exclude "critical,$net,excluded;IP:$inside/255.255.255.255"
./check exclude.pem in.pem "$inside" denied
root ipv6 "critical,permitted;IP:2001:db8::/ffff:ffff:ffff:ffff::"
issue leaf B v6 "subjectAltName=IP:2001:db8::1"
issue leaf B v6out "subjectAltName=IP:2001:db8:1::1"
./check ipv6.pem v6.pem 2001:db8::1 ok
./check ipv6.pem v6out.pem 2001:db8:1::1 denied
./check B.pem v6.pem 2001:db8::1 denied
root dns "critical,$net,permitted;DNS:Example.test,excluded;DNS:bad.example.test"
issue leaf B names "subjectAltName=IP:$inside,DNS:www.example.test"
issue leaf B bad "subjectAltName=IP:$inside,DNS:bad.example.test"
issue leaf B suffix "subjectAltName=IP:$inside,DNS:notexample.test"
./check dns.pem in.pem "$inside" ok
./check dns.pem names.pem www.example.test ok
./check dns.pem bad.pem "$inside" denied
./check dns.pem suffix.pem "$inside" denied
root nodns "critical,$net,excluded;DNS:."
./check nodns.pem in.pem "$inside" ok
./check nodns.pem names.pem "$inside" denied
root unknown "critical,permitted;URI:example.test"
./check unknown.pem in.pem "$inside" unsupported
root malformed "critical,DER:30:02:A0:00"
./check malformed.pem in.pem "$inside" unsupported
# Reject an explicit maximum, a non-contiguous mask, repeated groups,
# trailing data and a non-minimal length. Never drop a bad critical
# extension just because another anchor in the same bundle is valid.
for der in 3011A00F300D8708C0000200FFFFFF00810101 \
           300EA00C300A8708C0000200FF00FF00 \
           301CA00C300A8708C0000200FFFFFF00A00C300A8708C0000200FFFFFF00 \
           300EA00C300A8708C0000200FFFFFF0000 \
           30810EA00C300A8708C0000200FFFFFF00; do
    root malformed "critical,DER:$der"
    cat A.pem malformed.pem > invalid-bundle.pem
    ./check invalid-bundle.pem in.pem "$inside" unsupported
    ./check invalid-bundle.pem other.pem "$outside" ok
done
root union "critical,$net,permitted;IP:198.51.100.0/255.255.255.0"
./check union.pem multi.pem "$inside" ok
root dotted "critical,permitted;DNS:.example.test"
./check dotted.pem names.pem www.example.test ok
issue leaf B apex "subjectAltName=DNS:example.test"
./check dotted.pem apex.pem example.test denied
issue leaf B wildcard "subjectAltName=DNS:*.example.test"
./check dns.pem wildcard.pem www.example.test unsupported
issue leaf B nosan "basicConstraints=CA:FALSE"
./check dns.pem nosan.pem leaf denied
issue leaf B illegal "subjectAltName=IP:$inside" "nameConstraints=critical,$net"
./check B.pem illegal.pem "$inside" unsupported
issue intermediate B intermediate 'basicConstraints=critical,CA:TRUE' \
    'keyUsage=critical,keyCertSign' 'nameConstraints=critical,permitted;IP:192.0.2.0/255.255.255.128'
for ip in "$inside" 192.0.2.200 "$outside"; do
    issue leaf intermediate chain "subjectAltName=IP:$ip"
    cat intermediate.pem >>chain.pem
    expected=denied
    if [[ $ip == "$inside" ]]; then expected=ok; fi
    ./check B.pem chain.pem "$ip" "$expected"
done
issue intermediate B intermediate 'basicConstraints=critical,CA:TRUE' \
    'keyUsage=critical,keyCertSign' "subjectAltName=IP:$outside"
issue leaf intermediate chain "subjectAltName=IP:$inside"
cat intermediate.pem >>chain.pem
./check B.pem chain.pem "$inside" denied
# A wider intermediate cannot expand the root's permitted range.
issue intermediate B intermediate 'basicConstraints=critical,CA:TRUE' \
    'keyUsage=critical,keyCertSign' 'nameConstraints=critical,permitted;IP:0.0.0.0/0.0.0.0'
issue leaf intermediate chain "subjectAltName=IP:$outside"
cat intermediate.pem >>chain.pem
./check plain.pem chain.pem "$outside" ok
./check B.pem chain.pem "$outside" denied
