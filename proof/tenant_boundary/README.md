# Gate 0.1.9.1 — Internal boundary proof hardening
Experimental scope only. Parent c59d2ef72e291b73e1ff7cb41c9265b245244e64. Original Gate 0.1 acceptance unchanged. No CRM domain code, production keys, customer data or independent approval.

## Verified baseline
PR head c59d2ef72e291b73e1ff7cb41c9265b245244e64; Run #10 (45955688115), both jobs passed. Actual merge-tree SHA 00177e6931085c7f5610d89aab778b59792cb460; PostgreSQL 18.7; 12 tests passed, 34.337 seconds, zero failures/skips. Image postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328. This is evidence for the parent only, not this change.

## Design changes
The protected registry is a candidate alternative to HMAC; not yet an accepted ADR. Issuer and runtime logins distinct. Issuance checks live idle-in-transaction target backend, DB, login and low 32-bit backend XID; verifier independently matches full xid8, PID, backend start, boot time, epoch, login, membership revision and expiry. Unique key excludes epoch so rotation cannot allow same live transaction to change scope. Issuer owner is NOLOGIN with narrowly used pg_read_all_stats membership; runtime has no such membership, protected table or issuer function grants. Live-target validation is NOT proof of end-to-end actor-to-connection association: an authorized issuer can still submit a foreign live tuple. Production trusted broker must own the socket/lease and derive tuple internally, bind actor credential and session, prevent arbitrary raw target selection, and withstand races; that broker is not implemented here. Full XID epoch guessing by trusted issuer, shared-login side channels (notification channels, signalling, catalog/planner/statistics, errors, timing), and denial-of-service require separate assessment; row isolation is not full noninterference.

## Session hygiene and restart
A held cursor can retain prior authorised results across commit, and arbitrary SQL can leave session state. The test harness explicitly performs ROLLBACK then DISCARD ALL before simulated actor switch and verifies cursor/prepared statement removal. Failed reset must destroy connection; no production pool implemented, no claim of end-to-end cancellation safety. Prepared statement reuse is separately tested to re-evaluate scope. Restart test persists database container state and checks prior bindings unusable and new authorised bindings valid. Full backup restore, concurrent issuer/database rollback, epoch custody, cancellation, long-running queries and cursor in-flight revocation remain open. Registry retention and transaction ID wraparound lifecycle require review. No assertion of hard expiry interruption; statement-based expiry and already materialised results are documented limitations.

## Reproduce
From repo root: python3 proof/tenant_boundary/run.py. Only image postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328 accepted. Docker and standard-library Python required; no third-party Python packages. No production credentials. Isolated network-none disposable container removed in finally; bootstrap only on disposable cluster. CI records resolved digest, server version, merge SHA, PR head and test results. Runner and Python version qualification still open. 19 named tests required, no skips; inspect actual logs. This iteration is not independently accepted.

## Coverage and release blockers
Original P01–P08 partial coverage: additional live target checks, prepared plans, session cleanup, effective stats/authority grants, failed transaction recovery, epoch rebind denial and actual restart. P06 full restore, actual pool/lease with authenticated broker, broader catalog/SQL paths, and B08 OIDC/B11 jobs/B12 exports remain mandatory at relevant stages. No final reviewer handoff until internal findings remediated and exact evidence verified. All original C-01–C-09 blockers remain open unless explicitly reviewed and closed.

## Gate 0.1.9.2 — Broker experiment
Parent 80dc1626fe55a3406963e250ae3eec927798b753; verified Run #11 (45955998900): 19/19, 35.500s, merge SHA 3444144b411963477063a0adf250c08c1758ad55, PostgreSQL 18.7 pinned digest unchanged. New suite expects 26 tests; previous count above is historical. Separate proof logins per tenant/BU provide database-enforced scope restriction in addition to registry binding. Legacy shared role exists only for regression tests; not used by broker. Broker authenticates disposable random bearer credentials, selects a fixed allowlisted operation and scope login, opens a fresh connection, obtains PID/full XID internally, calls issuer via separate login and closes both connections on every outcome. No raw SQL, caller role/actor/PID/XID or connection parameter. This is a trusted-process prototype using psql, not real OIDC, network service, production pool or credential isolation from a compromised process. Issuer is still trusted and can submit a different live target in its authorised scope; scope-specific DB roles prevent foreign-scope target binding but not same-scope principal misuse. No cross-tenant noninterference claim: PostgreSQL LISTEN/NOTIFY, signalling, locks, timing, catalog/error paths and colluding clients are residual threats; if strict isolation including covert channels is required, use separately evaluated database/cluster isolation. Full restore, cancellation, production credential management, broker API authentication and policy enforcement remain open. No reviewer acceptance requested.

## Gate 0.1.9.3 — Recovery experiment
Parent fbc5bea567107c748be518c37c830b251382ae18; Run #12 verified 26/26 (38.474s), merge SHA 7aebc77ae6850b11c417e9a6f73967c76678055e. Current suite expects 33 tests. See docs/security/GATE_0_1_9_3_RECOVERY_ASSESSMENT.md for scope and limitations. Broker constructor now requires independently supplied expected epoch; test operator obtains it from known-good DB state only for disposable proof. Production must source it from independently protected recovery authority; never blindly adopt a restored DB epoch. Actual logical backup/restore covers selected authority data only, not full cluster restore. No claims of durable anti-rollback, full noninterference or production readiness.

## Gate 0.1.9.4 — Persistent recovery journal
Verified parent Run #13: 33/33, 46.861s. Current suite expects 39 tests. SQLite recovery journal outside PostgreSQL container persists sequence/epoch and supports explicit operator compare-and-append. Broker reads it at startup and during operations; no auto-adoption from DB. Private directory and trusted operator assumed; not WORM or proof against restoring the journal itself. See ADR-0009 and Gate 0.1.9.4 assessment. Synthetic tests only.

Gate 0.1.12 adds six candidate F-01 actor-specific self-binding tests (45 PostgreSQL expected); legacy issuer path retained only for regression. See docs/engineering/GATE_0_1_12_REMEDIATION_REGISTER.md for remaining findings and approval boundaries.

Gate 0.1.12.1 pins the candidate actor broker transaction identity and bounds self-bind expiry to transaction start; four new tests plus shared real-expiry assertions. See docs/security/GATE_0_1_12_1_ACTOR_BOUNDARY.md. Expected 49 PostgreSQL tests; no production identity integration.

Gate 0.1.13 adds a second isolated disposable cluster and six R2 tests (55 PostgreSQL expected), separate random authority password and cleanup of both volumes. See docs/security/GATE_0_1_13_INDEPENDENT_AUTHORITY_AUDIT.md. No independent production administrator custody or application integration claimed.

Gate 0.1.13.1 adds signed receipt verification, live floor, cooperative authority lock and five tests (60 PostgreSQL expected). See docs/security/GATE_0_1_13_1_SIGNED_RECEIPTS_FENCING.md for limitations.

Gate 0.1.13.2 adds a separately retained persistent receipt witness, explicit resume and cooperative actor read fencing (66 PostgreSQL tests expected). See docs/security/GATE_0_1_13_2_PERSISTENT_RECEIPT_FLOOR.md for limitations; no production authority custody claimed.

Gate 0.1.13.3 retains signed receipts in witness CAS and adds explicit one-step quarantine recovery plus a standalone rotation certificate verifier (70 PostgreSQL tests expected). See docs/security/GATE_0_1_13_3_DURABLE_RECEIPT_RECOVERY.md. No production rotation or independent custody.

Gate 0.1.14 adds RS256 OIDC ID-token verification and synthetic server session integration with the cooperative actor fence (76 PostgreSQL tests expected). See docs/security/GATE_0_1_14_IDENTITY_AND_LICENSING_BOUNDARY.md; no live IdP or authorization code flow claimed.

Gate 0.1.14.1 corrects two Run #29 test-harness failures and adds synthetic PKCE callback and bounded session tests (80 PostgreSQL expected). See docs/security/GATE_0_1_14_1_CALLBACK_SESSION_REMEDIATION.md. No real IdP transport claimed.

Gate 0.1.14.4 adds disposable atomic contact/quota/audit PostgreSQL proof with trusted synthetic issuer grant installation (90 PostgreSQL expected). See docs/security/GATE_0_1_14_4_ATOMIC_MUTATION_CERTIFICATION.md. Not a production mutation or certification.

Gate 0.1.14.5 composes synthetic OIDC sessions, current signed grant verification, atomic contact mutation and independent receipt anchoring (96 PostgreSQL tests expected). See docs/security/GATE_0_1_14_5_INTEGRATED_MUTATION_ANCHOR.md. Separate commits, trusted test-only custody, no production certification.

Gate 0.1.15 adds disposable API/webhook/worker dispatch, persistent replay journal and default-deny egress/AI policy tests (103 PostgreSQL expected). See docs/security/GATE_0_1_15_INTEGRATION_BOUNDARY.md. No HTTP transport, queue or provider enabled.

Gate 0.1.15.1 adds explicit human action approval, scoped workload proof and durable one-attempt job state (110 PostgreSQL tests expected). See docs/security/GATE_0_1_15_1_WORKLOAD_APPROVAL_BOUNDARY.md. Network transport and AI retrieval remain disabled.

Gate 0.1.15.2 adds synthetic permission-filtered AI count retrieval, current signed AI entitlement and controlled TLS socket-pair tests (116 PostgreSQL harness tests expected). See docs/security/GATE_0_1_15_2_AI_RETRIEVAL_TLS_RECOVERY.md. External communication stays disabled; integration journal recovery contract proposed only.

Gate 0.1.16 corrects the AI permission restore inventory and adds an encrypted authenticated disposable recovery bundle drill (120 PostgreSQL harness tests expected). See docs/security/GATE_0_1_16_COORDINATED_RECOVERY_PROOF.md. Not a full deployment or production RPO/RTO claim.

Gate 0.1.16.1 adds a signed quiescent cutover manifest retained outside the restored set and read-only restored entitlement runtime inspection (125 PostgreSQL harness tests expected). See docs/security/GATE_0_1_16_1_SIGNED_CUTOVER_CHECKPOINT.md. No full production recovery claim.

Gate 0.1.16.2 adds a two-database isolated Compose qualification and separately wrapped synthetic backup recovery keys (129 PostgreSQL harness tests expected). See docs/security/GATE_0_1_16_2_DEPLOYMENT_KEY_CUSTODY.md. No full CRM deployment or independent custodian claim.
