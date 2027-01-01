# Production controls

## Serverless YDB

Use a Serverless YDB database with the free-tier-oriented limits explicitly recorded in infrastructure review:

- provisioned capacity: `0 provisioned RCU`;
- storage limit: `5 GB`;
- request throttling limit: `10 RCU`;
- system backup retention: `7 days`.

The 7-day system backup is not PITR. Capacity and storage alerts must fire before limits affect identity, outbox, or deletion work. If usage no longer fits these limits, obtain product approval before changing the cost profile.

Set `YDB_ENDPOINT` to the public `grpcs` Serverless YDB endpoint and `YDB_DATABASE` to its absolute path. The Serverless Container uses metadata IAM credentials (`YDB_METADATA_CREDENTIALS=1`). No VPC connector or managed PostgreSQL network is required or configured.

## IAM and secrets

Production sets `DEPLOYMENT_ENVIRONMENT=production`, `EMAIL_KEY_PROVIDER=yandex-kms`, and `REQUIRE_OUTBOX_DELIVERY=true`.

Runtime service account permissions:

- least-privilege read/write access to the Identity YDB tables;
- `lockbox.payloadViewer` for referenced runtime secret versions;
- `kms.keys.encrypterDecrypter` for active and retiring email KMS keys;
- `container-registry.images.puller` for the exact image digest.

The deploy service account additionally applies YDB schema. Its key JSON is allowed only in GitHub Actions/local schema jobs, is mounted read-only, and is never injected into the runtime revision.

Lockbox stores workload credentials, product registry, pairwise HMAC key, blind-index keyring, signing keyring, and KMS alias map. `YDB_ENDPOINT` and `YDB_DATABASE` are non-secret environment values. Production KMS key material never enters Lockbox or the application.

## Release ordering

`.github/workflows/publish.yml` publishes `sha-<commit>` from the exact CI-tested commit. Manual deployment in both modes requires the exact full lowercase commit SHA, its matching `sha-<ref>` mirror label, successful CI for that SHA, and the separately approved publication's GHCR OCI index or Docker manifest-list `image_digest` (`sha256:` plus 64 lowercase hex characters). The tag is only a YC mirror label, never source identity. The workflow selects exactly one linux/amd64 image manifest from that immutable index, pulls by the selected platform digest, and emits the YC image reference only if its mirrored digest equals that platform digest. The index and platform digests are distinct; a media-type transformation or changed mirror tag fails closed rather than accepting equivalent content. Owner review must bind the exact SHA/index-digest pair to the completed publish record; this wiring does not verify attestations or qualify production.

1. For a schema change, use the reviewed [write-fenced cutover procedure](public-account-release.md), native backup/restore rehearsal and a separate exact-image migrator operation.
2. `maintenance` deploys a closed static handler without DB/KMS/SMTP/workers. It does not prove old invocations have drained; fence the retired runtime principal as well.
3. `normal` first runs `/usr/local/bin/schema -check` from the exact image: readiness only, no DDL. Schema 1 is rejected before runtime deploy.
4. Deploy the normal revision with metadata auth and pinned Lockbox references, apply the reviewed gateway, and verify workers, readiness/JWKS and public worker-path `404`.
5. On a post-promotion failure, keep/deploy the reviewed maintenance image. There is no automatic schema mutation or rollback to old code.

No `DATABASE_URL`, PostgreSQL migration, mutable deployment tag, VPC connector, or service-account-key JSON exists in the runtime revision.

Production uses schema **2** after the [2026-11-07 release](releases/2026-11-07-public-accounts.md). The workflow's source guard requires 2 and the read-only database check requires the same version. A future schema bump requires a new reviewed cutover; changing the source guard alone never authorizes a migration. The schema-1 runtime principal remains write-fenced.

## Serverless worker scheduling

Background goroutines are best-effort only in a Serverless Container and are not the guarantee for outbox delivery, privacy erasure, or expired-verification cleanup. Configure a Yandex Cloud timer trigger to invoke `POST /internal/workers/tick` on the direct container endpoint every minute. Use a separate service account with only the `serverless-containers.containerInvoker` role; do not use an application token for this endpoint.

The API Gateway exact path `/internal/workers/tick` must remain a dummy `404` integration so that the public greedy route cannot reach the worker tick. Direct container IAM invocation is the endpoint's authentication boundary.

## Gateway limits

Do not expose the raw Serverless Container invocation endpoint. Route through the approved gateway/SWS control and enforce at minimum:

- global sustained 20 requests/second, burst 40;
- `/v1/email-verifications`: 5 requests/minute per source and workload;
- `/v1/tokens`: 30 requests/minute per workload;
- `/v1/public/installations`: registration abuse controls at the edge in addition to the global limit;
- public installation request bodies: 4 KiB and no free-form/device identifier fields;
- request body 64 KiB, headers 1 MiB, upstream timeout 30 seconds.

Public installation routes are disabled unless `PUBLIC_INSTALLATION_PRODUCTS` and an exact current registration policy version are configured. Native clients omit `Origin`; browser origins remain disabled unless each exact HTTPS origin receives a separate review. Registration requires a client-generated UUID request ID; the server derives a secret deterministic root from the exact request body, so an exact retry after an unknown response returns the same installation without exposing the root. The signed refresh capability uses a distinct audience and scope, carries the granted policy version, is never persisted by Identity, and must be stored in the client OS keychain/Keystore. Withdrawal must present that granted version, so a policy rollout can never block denial or fabricate evidence for another policy. Denial remains usable with the same capability for idempotent retries, but token refresh returns `telemetry_denied`; re-consent creates a new installation with a new request ID.

The application additionally limits public registrations to a burst of six and one replenished registration per ten seconds per warm container. This defense-in-depth limiter and the gateway-wide `20 rps` cap protect capacity but do not identify or persist source IPs. Before materially increasing traffic, add a separately reviewed edge/SWS per-source rule or isolate the public registration gateway quota from internal API traffic.

Record gateway quota/rate-limit approval and alert on sustained `429`, rejected request size, and quota utilization above 80%.

## Staging

Run `.github/workflows/staging-preflight.yml` before promotion. It verifies JWKS, verified-account creation, pairwise account/person claims, Metric ingest, linked deletion fan-out, receipts, and final YDB erasure completion.
