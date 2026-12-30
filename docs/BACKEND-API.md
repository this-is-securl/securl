# Backend API

This project now treats the backend as a real scan service boundary rather than a same-origin helper for the browser app.

For client integration guidance, see [`CONSUMER-API-MAP.md`](CONSUMER-API-MAP.md).

## Current service metadata resources

- `GET /api/health`
- `GET /api/capabilities`
- `GET /api/certificates/live?url=...`

`GET /api/capabilities` is public and additive. It lets web, mobile, CLI, and future SDK clients discover supported API version, scan modes, auth modes, monitoring resources, export formats, package versions, and passive-safety boundaries without relying on hard-coded assumptions.

## Optional client identity headers

First-party and third-party clients may identify their product and release on any API request with:

- `X-SecURL-Client`: a stable product identifier such as `securl-ios`, `securl-android`, `header-watch-ios`, `header-watch-android`, `cert-watch-ios`, `cert-watch-android`, `securl-web`, or a reverse-domain app id.
- `X-SecURL-Client-Version`: a release/build identifier such as `1.2.0+19`.
- `X-SecURL-Client-Channel`: an optional release channel: `app-store`, `testflight`, `sideload`, `development`, or `automation`. `sideload` identifies production Android builds distributed directly from the SecURL website.

These headers are optional and additive. Existing clients require no changes. Values are treated as aggregate product telemetry only: identifiers are lowercased and limited to 64 characters, versions are limited to 40 characters, channel aliases are normalized to the supported channel names, whitespace, free-form values, UUIDs, and long hexadecimal identifiers are rejected, and aggregate bucket cardinality is capped. No device identifier is requested or inferred. Invalid values are silently ignored rather than failing the API request.

Header values are assertions, not proof of which application sent a request. `clients.identity.attribution` is a legacy authentication-provenance partition: its `verified` bucket means that request authorization succeeded, **not** that a first-party installation or its version was verified. Owner tokens are available anonymously and do not attest the calling app. Existing aggregate and attribution fields remain for compatibility but must not be used as install or adoption counts. `clients.identity.clientAssertions` is a new forward-only readout with `selfReported` and `automation` partitions, a `since` timestamp, and matching `today` buckets. It never promotes a claimed client ID, version, or channel merely because a session, API key, or owner token was accepted. Historic aggregate counts cannot be reconstructed as verified installs; do not combine the new readout with pre-deployment totals. Smoke, CI, DAST, and other automation claims remain separate even when authenticated.

Mobile clients should set these headers alongside `X-Scan-Owner` on every request. The backend then separates scan requests and service usage by product/version/channel without storing personal data. First-party iOS and Android client ids are mapped to their shared `com.ktbatterham.*` app identity while retaining the platform-specific client bucket. Android clients should feature-detect `android-client-attribution-v1` in `service.clientTelemetry.features`, then use the matching `*-android` client id. Website APK builds use channel `sideload`; older capability payloads require the existing iOS identifiers and channel behavior as the compatibility fallback.

## Current scan resources

- `POST /api/scans`
- `POST /api/link-checks` (link-specific URL and redirect inspection for the public Before You Click surface)
- `GET /api/scans`
- `GET /api/scans?url=...`
- `GET /api/scans/:id`
- `GET /api/scans/:id/summary`
- `GET /api/scans/:id/findings`
- `GET /api/scans/:id/digest`
- `GET /api/scans/:id/brief`
- `GET /api/scans/:id/vendors`
- `GET /api/scans/:id/action-plan`
- `GET /api/scans/:id/events`
- `GET /api/scans/:id/evidence`
- `GET /api/scans/:id/observations`
- `GET /api/scans/:id/observation-drift`
- `GET /api/scans/:id/policy-evaluation`
- `GET /api/scans/:id/manifest`
- `GET /api/scans/:id/history`
- `GET /api/scans/:id/comparison`
- `GET /api/scans/:id/drift`
- `GET /api/scans/:id/export?format=json|markdown|sarif|ci-json|evidence`
- `GET /api/scans/:id/share` (public — no auth required)

`POST /api/scans` accepts an optional `mode`:

- `standard`: default bounded passive enrichment for normal product scans.
- `quiet`: lower-noise scans that skip page-body analysis, crawl, probe-heavy enrichment, OSV lookups, and CT host sampling.
- `deep-passive`: broader passive recon for release readiness and scheduled review passes. It expands CT host sampling, related-page crawl, exposure probes, and API-surface probes while keeping strict limits and timeout bounds.

Successful `POST /api/scans` responses include a `resources` object with relative paths for follow-up reads such as `events`, `digest`, `summary`, `evidence`, `comparison`, and `drift`. Clients can use these links instead of constructing endpoint paths themselves.

`POST /api/link-checks` accepts `{ "url": "https://example.com/path?next=..." }` and the
same owner authentication used by scan resources. Clients may also send the optional,
bounded `entryPoint` value `share_extension`, `browser_extension`, `web_share_target`, `shared_link`, `qr`, `paste`, or
`manual`; omitted or invalid values are aggregated as `unknown`. Existing clients remain
compatible. It returns
`securl.link-inspection.v1`: the normalized exact URL, lexical attention signals, every
bounded redirect hop, the final destination, response status/type/disposition, a cautious
verdict, and explicit limitations. Every requested hop is independently DNS-validated
and connected through an IP-pinned lookup, preserving the SSRF and DNS-rebinding boundary.
Credential-bearing URLs are described but never requested. The endpoint does not run page
scripts, submit forms, download attachments, query a reputation provider, or claim that a
link is safe. A full destination posture scan remains a separate, explicit user action.
The backend records aggregate started and terminal outcome counts by authenticated client,
version, channel and entry point. Link-inspection telemetry never stores the submitted URL,
QR payload, redirect destination, device identifier, owner credential, IP or raw user agent.
For compatibility with SecURL 1.5 build 30, the native Share Extension's bounded
`X-SecURL-Client-Surface: share-extension` header is accepted as an alias for
`entryPoint: "share_extension"`. A body `entryPoint` remains authoritative when present.
The installed Android web app uses `web_share_target` after its service worker converts the
operating-system share payload into a fragment-only checker prefill; it never auto-runs a check.

### Redacted link-result sharing (`securl.link-share.v1`)

Clients must feature-detect `linkSharing.schema === "securl.link-share.v1"` from
`GET /api/capabilities`. Older deployments have no sharing affordance; link inspection itself
continues to work unchanged.

- Successful `POST /api/link-checks` responses include a stateless `shareProof` HMAC bound to the
  canonical JSON form of the complete backend-produced inspection. Object key order does not affect
  verification, but removing or changing any field invalidates the proof. The proof contains no URL
  data and lets preview/create reject forged or modified evidence without persisting the raw
  inspection. Clients must retain and return the complete inspection object rather than rebuild a
  narrower model.
- `POST /api/link-shares/preview` requires owner/session/API-key authorization and accepts
  `{ "inspection": <completed securl.link-inspection.v1>, "shareProof": "..." }`. It returns the
  exact redacted public card without creating or publishing anything. Clients show this response
  before confirmation.
- `POST /api/link-shares` requires the same authorization and the same inspection/proof pair
  only after an explicit user
  action. The backend rebuilds the result from a strict allowlist and returns `201` with
  `{ "share": <exact public preview>, "revokeToken": "..." }`. The token is returned once and
  must be kept locally by the creating client if it wants to offer revocation.
- `GET /api/link-shares/:publicId` is public and returns that same preview while active. Responses
  include `X-Robots-Tag: noindex, nofollow, noarchive`. Unknown IDs return deterministic
  `404/link_share_not_found`; expired and revoked records return deterministic
  `410/link_share_expired` and `410/link_share_revoked` respectively.
- `DELETE /api/link-shares/:publicId` accepts `{ "revokeToken": "..." }`. A wrong or missing token
  returns `403/link_share_revoke_forbidden`; a successful revocation returns `{ "ok": true,
  "state": "revoked" }`.
- `POST /api/link-shares/:publicId/recheck-events` accepts `stage: "started" | "completed"` so the
  public recipient journey can measure its single primary continuation without storing the public ID
  or URL in telemetry.

The returned `publicUrl` opens `/shared/link/:publicId` on `app.securl.online`. That page renders only
the server-authored redacted fields, carries both an HTML robots directive and an `X-Robots-Tag`
header, repeats the passive-check limitations, and offers one primary action: run a fresh link check
against the redacted source URL. It records the bounded `started` and `completed` continuation events
around that actual check. Missing, expired, and revoked cards have distinct recipient states.

V1 is redacted-only. Stored/public evidence is limited to scheme, lowercased hostname, a path with
token-like segments replaced by `:redacted`, redirect hostnames and status/transition flags,
server-authored verdict and signal language, response status/type, and fixed limitations. Query,
fragment, embedded credentials, redirect locations, client-provided prose, raw URL, revocation token,
and creator identity are not stored or returned. Public IDs contain 192 random bits; revocation tokens
contain 256 random bits and only their HMAC hashes are retained. Records expire exactly 30 days after
creation and remain as state tombstones so expired/revoked/not-found responses stay deterministic.
The preview's `source` and `destination` fields are structured public-URL objects containing
`scheme`, `hostname`, `path`, and `displayUrl`; they are not URL strings. `destination` may be `null`
when the completed inspection has no valid public HTTP(S) destination.

Creation is bounded to 20 attempts per creator scope per hour. Public reads and recipient-event writes
share a 120-request-per-public-result, 15-minute limit; the limiter key is a salted hash, not the public
ID. In multi-instance deployments these controls use the configured distributed rate-limit backend.
Telemetry contains aggregate `link_share_created`, `link_share_card_viewed`,
`link_share_recipient_recheck_started`, and `link_share_recipient_recheck_completed` counters only.
It never receives public IDs, shared URLs, owner credentials, or recipient identifiers.

Runtime setting:

- `PUBLIC_WEB_BASE_URL`: origin used for returned `/shared/link/:publicId` URLs; defaults to
  `https://app.securl.online`.
- `LINK_SHARE_REVOKE_SALT`: deployment-specific HMAC secret for inspection proofs, revocation-token
  hashes, and limiter-key hashes. It falls back to `AUTH_TOKEN_FINGERPRINT_SALT` for compatibility.

Runtime controls:

- `SCAN_TIMEOUT_MS`: standard/quiet scan timeout, default `45000`.
- `DEEP_PASSIVE_SCAN_TIMEOUT_MS`: deep-passive timeout, default `75000`, never lower than `SCAN_TIMEOUT_MS`.
- `SCAN_CONCURRENCY`: per-worker queued scan concurrency, default `2`.
- `STALE_RUNNING_SCAN_MS`: recovery threshold for scans left `running`, default `120000`.
- `MONITORING_SCHEDULER_ENABLED`: enables backend-owned due target sweeps when set to `true`, default `false`.
- `MONITORING_SWEEP_INTERVAL_MS`: due target sweep interval, default `900000`, minimum `60000`.
- `MONITORING_SWEEP_LIMIT`: maximum due targets queued per sweep, default `20`.
- `MONITORING_SCAN_MODE`: scan mode for scheduled monitoring sweeps, default `quiet`.

`GET /api/scans/:id/comparison` returns the completed scan summary, the previous completed scan summary for the same URL and owner when available, and the same diff/risk-event payload used by target history and monitoring detail views.

`GET /api/scans/:id/digest` returns a compact posture digest for lightweight clients, including evidence quality and signal clarity so clients can show how trustworthy the scan is, why the grade landed where it did, and what to do next. `GET /api/scans/:id/insights` returns a display-ready posture intelligence layer: risk themes, top insights, and next-best actions derived from the action plan without requiring clients to interpret raw findings. `GET /api/scans/:id/mobile-summary` combines the scan summary, digest, and insights into one compact app result payload so mobile clients can avoid loading the full scan object after scan completion. `GET /api/scans/:id/share-card` returns public, lightweight report-sharing metadata: title, summary, grade, score, top issues, score drivers, next best action, native share text, and web links. `GET /api/scans/:id/observations` returns Observation Ledger v1: deterministic, source-aware evidence records with explicit status, confidence, observation time, and freshness. `GET /api/scans/:id/observation-drift` compares those stable records with the previous completed scan and classifies regressions, improvements, and neutral changes without treating ordinary certificate-day decay as an alert. `GET /api/scans/:id/manifest` returns Posture Manifest v1: a machine-readable external security recipe card containing the target, scan mode/timing, score and score drivers, observation ledger, skipped assessment context, evidence quality, signal clarity, engine version, and resolved policy evaluation. `GET /api/scans/:id/brief` returns a concise exposure brief for mobile, CLI, and report clients that need the highest-priority public entry points, trust gaps, abuse indicators, and next actions without loading the full evidence payload. `GET /api/scans/:id/vendors` returns a compact vendor and supply-chain exposure brief covering third-party providers, visible data-flow categories, SRI gaps, priority vendors, and next actions. `GET /api/scans/:id/action-plan` returns a prioritized fix narrative that combines remediation, score drivers, exposure brief, and vendor context into owner/effort/impact-ranked actions. `GET /api/scans/:id/drift` returns the existing high-level drift/risk-event analysis. Export resources return machine-readable JSON, Markdown, SARIF, or CI JSON once the scan is complete.

From `securl@1.23.0`, the additive `/vendors` payload is External Exposure Inventory v1. It retains the existing vendor summary and adds stable IDs across visible third-party, infrastructure, identity, and AI providers, with role, data-flow, evidence, confidence, SRI integrity status, review priority, and drift-friendly inventory counts. These signals describe passive public evidence and do not claim knowledge of internal dependency or data-flow configuration.

`GET /api/scans/:id/events` returns a Server-Sent Events stream of scan lifecycle events and closes after `scan_terminal`. Mobile clients can use this instead of polling the full scan detail response while a scan is queued or running.

Posture monitoring targets may include an optional object-shaped `policy` when created or updated through `POST /api/monitoring-targets`. Policies are limited to 25 declarative rules and support exact kind, kind-prefix, or category selectors with `eq`, `neq`, `in`, `gte`, and `lte` assertions. Rules can evaluate current observations or observation changes. Invalid or executable policy content is rejected. Targets without a custom policy use `securl-baseline-v1`. `GET /api/scans/:id/policy-evaluation` resolves the matching target policy when available and otherwise evaluates the maintained baseline. `GET /api/scans/:id/manifest` embeds that same resolved policy evaluation so CI, mobile, and reporting clients can consume one audit-friendly artifact.

Certificate monitoring targets may include a string-shaped `policy` when `kind:"cert"`: `production`, `strict`, or `renewal-watch`. The profile is stored per target, echoed as `target.policy` and `target.cert.policyProfile`, and drives server-side expiry warning thresholds. Targets without a certificate policy keep the legacy 30/14/7/1-day warning bands. `production` starts expiry warning at 14 days; `strict` and `renewal-watch` start at 30 days.

Production scan jobs are durable when the Postgres repository is enabled. Each worker atomically leases queued rows before execution, so multiple Railway instances cannot run the same scan concurrently. Startup and periodic recovery rebuild work from persisted rows; interrupted running scans are requeued with a bounded three-attempt policy before becoming failed. Lease and attempt metadata are internal and do not change public scan payloads.

## Current certificate resources

`GET /api/certificates/live?url=...` performs a bounded TLS handshake only. It returns the served certificate expiry, issuer, subject, SANs, fingerprint, serial number, negotiated protocol/cipher, key hints, and observed chain without running the full posture scanner.

Certificate monitoring history entries include additive event context for Cert Watch timelines: event severity, title/detail text, expiry warning band, previous issuer/serial/expiry/day count, and day-count delta. First-seen expired, expiring, or unreachable certificates do not fire a transition push, but their attention state and first-seen attention type are stored so mobile clients can still show the problem immediately.

Smoke-check the live API contract with:

```sh
npm run smoke:api
```

The smoke command checks health, readiness, capabilities, scan creation, scan detail resources, digest/brief/vendors/action-plan/events/evidence/observations/manifest resources, live certificate lookup, comparison/drift resources, export formats, and the public share resource.

Optional overrides:

```sh
npm run smoke:api -- --base-url=https://securl-app-production.up.railway.app --target=https://securl.online --mode=quiet
```

## Current monitoring resources

Published package `securl@1.26.0+` exposes versioned JSON Schemas for the compact mobile
resources through `securl/mobile-schemas` and the CLI targets `securl schema
mobile-summary`, `monitoring-mobile-summary`, and `monitoring-cert-summary`. These schemas
are the machine-readable source of truth for client runtime boundaries; API capability
flags still govern whether optional feature blocks should be rendered.

- `POST /api/monitoring-targets`
- `GET /api/monitoring-targets`
- `GET /api/monitoring-health`
- `GET /api/monitoring-attention`
- `GET /api/monitoring-cert-summary`
- `GET /api/monitoring-mobile-summary`
- `GET /api/monitoring-targets/:id`
- `GET /api/monitoring-targets/:id/history`
- `GET /api/monitoring-targets/:id/timeline`
- `POST /api/monitoring-targets/:id/run`
- `DELETE /api/monitoring-targets/:id`

## Monitoring control-room resources

The `1.25` monitoring-control-room contract is documented in
[`MONITORING-CONTROL-ROOM-CONTRACT.md`](MONITORING-CONTROL-ROOM-CONTRACT.md). Clients must
feature-detect each additive resource through `GET /api/capabilities`.

The additive resources are:

- `GET /api/monitoring-attention` behind `monitoring-attention-v1`: an owner/app-scoped
  rollup of targets that need attention, with server-authored headlines, policy-fit
  summary where known, push-health state, and stable deep-link keys.
- `GET /api/monitoring-targets/:id/timeline` behind `monitoring-timeline-v1`: a stable
  per-target timeline with `eventId` identity shared by rollups, push payloads, and target
  detail where available.
- `policyFit` blocks behind `monitoring-policy-fit-v1`: compact server-authored
  pass/drift/fail verdicts for posture monitoring resources with an observation policy.

Until a specific flag is present, clients should continue using the current
`/api/monitoring-mobile-summary`, `/api/monitoring-cert-summary`,
`/api/monitoring-health`, and `/api/monitoring-targets/:id/history` resources for that
area.

`GET /api/monitoring-targets/:id/timeline` returns a stable owner-scoped event list for a
single monitoring target. Posture timelines derive meaningful drift events from adjacent
completed scans. Certificate timelines derive transition events from stored certificate
history and reuse the monitoring event id already carried by certificate push payloads
where present. The first live slice does not invent recovery events; `recoveredAt` remains
`null` until recovery is explicitly persisted.

`GET /api/monitoring-mobile-summary` returns a compact owner-scoped view for the iOS apps. Each target keeps the existing `latestScan`, `latestDigest`, `cert`, `posture`, and `changes` fields. `latestDigest` includes the same compact signal-clarity summary used by scan digest responses so watch-list cards can show the headline verdict and next best action without loading the full scan. Monitoring targets also include additive mobile hints:

- `status`: stable machine state such as `stable`, `pending`, `due`, `changed`, or `needs_attention`, with severity and reason.
- `change`: the most relevant posture or certificate change summary for compact list/detail UI.
- `events`: push-safe monitoring events with severity, changed evidence, next action, and copy suitable for list rows or notification detail screens.
- `nextCheck`: cadence, scheduled time, due flag, seconds until due, and last checked time.
- `actions`: short stable action ids and labels, such as `review_posture_regression`, `review_certificate`, `check_tls_endpoint`, or `run_scheduled_check`.

These fields are derived server-side from stored scan drift, certificate attention, and scheduler timing so mobile clients do not need to fetch full scan detail just to render watch-list state.

When `GET /api/capabilities` advertises `mobile-monitoring-explanations-v1`, each monitoring event on the mobile summary and target-detail comparison also includes `targetId`, `eventId`, and `deepLink: { route: "monitoring_target", targetId, eventId }`. Drift and certificate pushes expose the same three top-level fields. Clients should route by `targetId`, optionally focus `eventId`, and continue falling back to the existing `host`/`url` fields for older payloads.

`GET /api/monitoring-health` returns an owner-scoped monitoring control-plane summary. It includes target counts, due and overdue checks, certificate attention, latest posture scan failures, per-app target/device adoption, Cert Watch/Header Watch/SecURL push registration health, and service snapshots for the scheduler and notification outbox. It does not expose global service totals or raw APNs tokens.

`GET /api/monitoring-cert-summary` is a Cert Watch-optimized owner-scoped summary. It returns only certificate monitoring targets, aggregate counts for healthy, expiring, expired, unreachable, and unknown certificates, the next scheduled check, recent certificate changes, monitoring events, active certificate policy profiles, and APNs health for active `com.ktbatterham.certwatch` device registrations. The endpoint also records privacy-safe active-client telemetry keyed by a hashed owner/scope value, so repeated watch-list refreshes can be separated from genuinely distinct Cert Watch users without storing device identifiers.

## Current notification resources

- `POST /api/notification-devices`
- `GET /api/notification-devices`
- `GET /api/notification-devices/health`
- `POST /api/notification-devices/:id/test`
- `DELETE /api/notification-devices/:id`

`POST /api/notification-devices` registers a push device against the same owner boundary used for scans and monitoring targets. iOS clients send `platform:"ios"` with an `apnsToken`; Android clients send `platform:"android"` with an `fcmToken`. The backend never echoes the raw token in list responses. When `MONITORING_SCHEDULER_ENABLED=true`, scheduled monitoring scans can send APNs or FCM alerts when a registered target's grade, score, headers, certificate window, or risk events change. Push payloads keep the existing summary fields and now include `monitoringEvents` so newer clients can render the same server-authored title, body, changed evidence, and next action used by the summary endpoints. FCM `data` values are string encoded, so object fields such as `deepLink` and `monitoringEvents` are JSON strings on Android.

`POST /api/notification-devices/:id/test` sends one owner-scoped test notification to an active registration. It returns `200` only when APNs accepts the notification and `503` with a sanitized delivery result when delivery is unavailable or fails. The raw device token is never returned.

APNs delivery is enabled when these credentials are configured:

- `APNS_TEAM_ID`
- `APNS_KEY_ID`
- `APNS_PRIVATE_KEY`

Each device registration's `appId` is used as its APNs topic, allowing SecURL, Header Watch, and Cert Watch to share the same provider key. `APNS_BUNDLE_ID` is an optional fallback for registrations without an app id. `APNS_TIMEOUT_MS` controls the per-attempt deadline (default `10000`) and `APNS_MAX_ATTEMPTS` controls bounded delivery attempts (default `3`, maximum `5`).

FCM delivery is enabled when these credentials are configured:

- `FCM_PROJECT_ID` or `FIREBASE_PROJECT_ID`
- `FCM_CLIENT_EMAIL` or `FIREBASE_CLIENT_EMAIL`
- `FCM_PRIVATE_KEY` or `FIREBASE_PRIVATE_KEY`

The backend uses Firebase Cloud Messaging HTTP v1 with service-account OAuth. `FCM_TIMEOUT_MS` controls the per-attempt deadline (default `10000`). Android devices receive the same event types as iOS: monitoring drift, certificate events, monitoring explanations, policy alerts, and test notifications.

Transient network errors, timeouts, `429`, and `5xx` responses are retried with short bounded backoff. Tokens are disabled only for APNs `Unregistered`, `BadDeviceToken`, or `DeviceTokenNotForTopic` responses and FCM token-level `UNREGISTERED`, `SENDER_ID_MISMATCH`, or token-invalid `INVALID_ARGUMENT` responses. Topic, payload, and provider-auth errors remain visible as recoverable delivery failures.

Every device delivery is first written to a durable, idempotent notification outbox. Postgres workers claim pending rows with leases and `SKIP LOCKED`, reclaim work after interrupted workers, and retry recoverable failures on a bounded delayed schedule. APNs collapse identifiers reduce duplicate-visible alerts during at-least-once recovery. Completed outbox rows are retained for seven days and then pruned in bounded batches.

## Policy alert destinations

- `POST /api/alert-destinations`
- `GET /api/alert-destinations`
- `POST /api/alert-destinations/:id/test`
- `DELETE /api/alert-destinations/:id`

Alert destinations require an authenticated user session or user API key; anonymous scan-owner tokens cannot create network or email delivery. Each account is limited to ten destinations. Supported types are `webhook` and `email`; APNs continues to use notification-device registrations.

Webhook URLs must use HTTPS and cannot contain credentials, query parameters, or fragments. They are checked for public-only DNS at registration and again at delivery, and the outbound socket is pinned to the validated addresses to close DNS-rebinding gaps. Redirects are not followed. Payloads include `X-SecURL-Timestamp` and `X-SecURL-Signature: sha256=<hmac>` headers; the webhook signing secret is returned when the destination is created and is never returned by list endpoints.

Email delivery uses Resend when both `RESEND_API_KEY` and `ALERT_EMAIL_FROM` are configured. Without both values, email rows remain queued for bounded retry rather than being silently discarded.

Policy alerts are generated only for newly introduced violation fingerprints. Existing unresolved violations do not notify on every scan. Alert payloads keep the raw policy fields and also include a compact `brief`, `summary.newBySeverity`, categorized violation entries, and stable `actions` so mobile, web, webhook, and email clients can render the incident without interpreting policy internals. APNs is attempted immediately, while webhook and email deliveries are persisted to a separate idempotent outbox with leases, stale-worker recovery, bounded retry, audit status, and seven-day completed-row retention.

Without APNs credentials, device registration and monitoring continue normally, while delivery is recorded as skipped.

## Telemetry readout

When the production telemetry endpoint is explicitly exposed for admin use, `GET /api/telemetry` includes `clients.consumption` and `clients.identity`. The consumption readout rolls up backend-owned client activity that frontend analytics may miss: monitoring target registrations, monitoring health reads, mobile monitoring summary reads, APNs device registrations, notification health reads, live certificate reads, and live certificate failures. Identity separates scan requests and service events by optional product/version headers. `clients.identity.clientAssertions` is the forward-only readout for claimed client identity, with separate self-reported and automation buckets and no owner tokens, device identifiers, raw headers, or authentication material. Neither bucket proves an installed app. The legacy `clients.identity.attribution` partitions remain for compatibility and describe authorization provenance only.

The admin-only `GET /api/telemetry/push-owner-overlap` uses the same telemetry-token guard. It returns `registeredTokenHashes`, `sharedAcrossOwners`, and `activeSharedAcrossOwners` per known mobile app ID. A shared hash means the same push token was registered under distinct owner scopes for that app; active excludes disabled registrations. This aggregate exposes no token hashes, owner scopes, device IDs, or individual rows. It is a diagnostic for owner-token churn, not a count of people, installed apps, or confirmed alert delivery.

Daily attribution is exposed as aggregate day buckets only: `funnel.todayBySource`, `funnel.todayByMode`, `funnel.todayByClient`, `funnel.todayByClientVersion`, `funnel.todayClientChannelsByMode`, `clients.identity.todayBackendEventsByClient`, and `clients.identity.todayBackendEventsByClientVersion`. These fields make it possible to distinguish Cert Watch, Header Watch, SecURL, smoke checks, release channels, and scheduler/API activity without retaining owner tokens, APNs tokens, device ids, IP addresses, or raw user agents.

`GET /api/product-pulse` is the smaller admin readout for product usage. It is protected by the same telemetry token and returns today's app events, active owner counts by app, unique target-origin counts by app, client channel split by app, monitoring registration outcomes (`created` or `updated`), target kind split (`posture` or `cert`), recent backend events, and notification delivery health. Target values are reduced to origin only and owner identities are counted through privacy-safe hashes.

Use `npm run product:pulse` from the repository to print the compact pulse report against the configured Railway backend.

`notifications.delivery` reports aggregate batches, devices attempted, APNs attempts, sends, failures, retries, disabled invalid tokens, skipped reasons, channels, and today's counters. Notification payloads and device tokens are not retained in telemetry.

Every completed notification decision contributes exactly one delivery batch, including
no-op outcomes such as `no_drift`, `no_devices`, and `no_event`. Those outcomes retain
their posture or certificate channel and appear in the skipped-reason counts, so a
zero-device or zero-event decision is distinguishable from missing accounting. Monitoring
scheduler snapshots expose matching certificate `notificationBatches`,
`notificationSkipped`, and aggregate `notificationSkippedReasons` fields. This accounting
is additive and does not change notification eligibility, retries, token disabling, or
delivery behavior.

## Current auth resources

- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/auth/session`
- `POST /api/auth/logout`

Monitoring targets are currently scoped by the same client-owned `X-Scan-Owner` token as scan resources.

The collection payload includes:

- target metadata
- cadence
- due/next-due state
- latest completed scan summary when available
- previous completed scan summary when available
- simple score delta when available

The detail payload includes:

- target metadata and due state
- recent scan summaries for that target
- latest-vs-previous comparison when two completed scans exist
- recent lifecycle events aggregated from recent scans

When `MONITORING_SCHEDULER_ENABLED=true`, the backend periodically queues due monitoring targets itself. The scheduler uses the same scan queue as user-triggered scans and skips targets that already have a queued or running scan.

## Auth model

The backend now supports two client auth modes:

### Preferred: bearer session auth

Registered clients can authenticate with:

- `Authorization: Bearer <session-token>`

That mode gives us:

- user-owned scans and monitoring targets
- a stable ownership boundary across browsers, iOS apps, and future clients
- a cleaner path to shared SDKs and future paid tiers

### Transitional fallback: browser-owned scan token

Unauthenticated browser-style clients can still scope scan resources with:

- `X-Scan-Owner`

That mode remains available as a migration bridge. It still gives us:

- resource scoping per client
- fewer shared-IP collisions
- a non-shared fallback for anonymous use

But it is no longer the long-term auth story.

## Web client base URL

The web app can now target a separate backend origin by setting:

- `VITE_API_BASE_URL`

Examples:

- local integrated mode: leave unset and the app will call relative `/api/...` routes
- split frontend/backend mode: `VITE_API_BASE_URL=https://api.securl.online`

## Cross-origin frontend support

When the frontend is hosted separately from the Node backend, the API now supports browser CORS for approved origins.

Set:

- `ALLOWED_ORIGINS=https://app.securl.online,https://securl.online`

You can provide multiple origins as a comma-separated list if needed.

Example split deployment:

- Hostinger marketing site: `https://securl.online`
- Hostinger frontend app: `https://app.securl.online`
- Railway backend: `https://securl-app-production.up.railway.app`
- frontend build env: `VITE_API_BASE_URL=https://securl-app-production.up.railway.app`
- backend runtime env: `ALLOWED_ORIGINS=https://app.securl.online,https://securl.online`

## Why this matters

This is the first real separation step for future native clients:

- the browser app uses a typed API client
- the backend exposes explicit scan resources
- the frontend no longer assumes the backend only exists as same-origin helper routes
