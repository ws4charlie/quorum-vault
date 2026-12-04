#!/bin/bash
# One-shot job: the access rules of the business Kafka, made with the admin certificate (a superuser). Redpanda takes the principal from the client
# certificate's common name (the service name; the mapping rule in docker-compose.yml), so these rules are "which service name may do what". A name with no rule here can
# connect (its certificate is from the business authority) and can do nothing.
set -euo pipefail
X=(-X brokers=redpanda:9092 -X tls.enabled=true -X tls.ca=/admin/ca.crt -X tls.cert=/admin/tls.crt -X tls.key=/admin/tls.key)
acl() { rpk security acl create "${X[@]}" "$@" >/dev/null; }
# the relay publishes every outbox topic (qv.*) and creates the ones that do not exist yet
acl --allow-principal User:relay --operation write,describe,create --topic qv. --resource-pattern-type prefixed
acl --allow-principal User:relay --operation idempotent_write --cluster
# ... except the cosigners' status topics: the prefix above covers them, and a DENY wins over any allow. Only the cosigners' own link principals write those (below), so
# what the console shows as a cosigner's status was written by that cosigner.
acl --deny-principal User:relay --operation write,create,delete,alter --topic qv.zone.status. --resource-pattern-type prefixed
# the gateway hands the Gate setting changes it has verified to the cosigners on qv.zone.apply (V9): only the gateway's link principal writes it (the relay's qv. prefix
# above would cover it, so it is denied too) and only the cosigners' link principals read it, each in its own group. A cosigner verifies every message itself.
acl --deny-principal User:relay --operation write,create,delete,alter --topic qv.zone.apply
# the topic keeps every message for ever (retention.ms=-1): a cosigner that was down for any time catches up from it, in order, from its own group's offset (docs/runbooks/gate-setting.md)
rpk topic create qv.zone.apply -c retention.ms=-1 -c retention.bytes=-1 "${X[@]}" >/dev/null 2>&1 || true
rpk topic alter-config qv.zone.apply --set retention.ms=-1 --set retention.bytes=-1 "${X[@]}" >/dev/null
acl --allow-principal User:gateway-link --operation write,describe,create --topic qv.zone.apply
for b in b c; do
  acl --allow-principal "User:cosigner-link-$b" --operation read,describe --topic qv.zone.apply
  acl --allow-principal "User:cosigner-link-$b" --operation read,describe --group "qv-zone-apply-cosigner-$b"
done
# the signing zone's programs publish their audit chain heads, through their business-issued link certificates, and nothing else
for who in gateway-link cosigner-link-b cosigner-link-c; do
  acl --allow-principal "User:$who" --operation write,describe,create --topic qv.audit.heads
  acl --allow-principal "User:$who" --operation idempotent_write --cluster
done
# the cosigners report their status (versions, effective Gate setting as public data) on a topic of their own each: a consumer cannot see who produced a message, so the
# topic is what says who wrote it, and only that cosigner's link principal may write it. The business worker reads them (into the console's zone status) in its own group.
for b in b c; do
  acl --allow-principal "User:cosigner-link-$b" --operation write,describe,create --topic "qv.zone.status.cosigner-$b"
done
acl --allow-principal User:worker --operation read,describe --topic qv.zone.status. --resource-pattern-type prefixed
acl --allow-principal User:worker --operation read,describe --group qv-zone-status
# the archiver reads the heads, in its own consumer group
acl --allow-principal User:archiver --operation read,describe --topic qv.audit.heads
acl --allow-principal User:archiver --operation read,describe --group qv-anchor-archiver --resource-pattern-type prefixed
echo "redpanda acls ready"
