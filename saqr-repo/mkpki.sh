set -e; O=${1:-openssl}; rm -rf pki; mkdir pki; cd pki
gen(){ k=$1; shift
 $O req -x509 -new -newkey "$@" -nodes -keyout $k-ca.key -out $k-ca.pem -days 365 -subj "/CN=$k test CA" 2>/dev/null
 for n in server client; do $O req -new -newkey "$@" -nodes -keyout $k-$n.key -out $k-$n.csr -subj "/CN=$n" 2>/dev/null
 printf "subjectAltName=DNS:$n\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n" > e
 $O x509 -req -in $k-$n.csr -CA $k-ca.pem -CAkey $k-ca.key -CAcreateserial -days 90 -extfile e -out $k-$n.pem 2>/dev/null; done; }
gen ec ec -pkeyopt ec_paramgen_curve:P-256; gen pq mldsa65
for f in ec-server pq-server; do echo $f $($O x509 -in $f.pem -outform DER | wc -c) bytes; done
