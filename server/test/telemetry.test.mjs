import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import test from "node:test";
import { classifyPageView, classifyScanFailure, classifyTrafficSource, createTelemetryTracker } from "../telemetry.mjs";

test("page telemetry separates fixed privacy-safe web surfaces and paths", () => {
  const telemetry = createTelemetryTracker();
  telemetry.recordPageLoad({
    visitorKey: "visitor-one",
    now: new Date("2026-08-16T08:00:00Z"),
    source: "direct",
    ...classifyPageView("https://securl.online/check-link?target=secret"),
  });
  telemetry.recordPageLoad({
    visitorKey: "visitor-one",
    now: new Date("2026-08-16T08:05:00Z"),
    source: "internal",
    ...classifyPageView("https://app.securl.online/?url=https%3A%2F%2Fprivate.example"),
  });
  telemetry.recordPageLoad({
    visitorKey: "visitor-two",
    now: new Date("2026-08-16T08:10:00Z"),
    source: "direct",
    ...classifyPageView("https://securl.online/tools/csp-builder"),
  });

  const snapshot = telemetry.snapshot();
  assert.deepEqual(snapshot.visitors.bySurface.acquisition_site, {
    pageLoads: 2,
    uniqueVisitors: 2,
    paths: {
      link_checker: { pageLoads: 1, uniqueVisitors: 1 },
      csp_builder: { pageLoads: 1, uniqueVisitors: 1 },
    },
  });
  assert.deepEqual(snapshot.visitors.bySurface.scanner_app, {
    pageLoads: 1,
    uniqueVisitors: 1,
    paths: { home: { pageLoads: 1, uniqueVisitors: 1 } },
  });
  assert.deepEqual(snapshot.visitors.todayBySurface, {});
  assert.equal(typeof snapshot.visitors.surfaceMeasurementStartedAt, "string");
  assert.equal(JSON.stringify(snapshot).includes("private.example"), false);
});

test("page view classifier retains only allowlisted surface and path labels", () => {
  assert.deepEqual(classifyPageView("https://securl.online/downloads/file.apk?token=secret"), {
    surface: "acquisition_site",
    path: "other",
  });
  assert.deepEqual(classifyPageView("https://app.securl.online/report/abc?token=secret"), {
    surface: "scanner_app",
    path: "report",
  });
  assert.deepEqual(classifyPageView("https://evil.example/check-link"), {
    surface: "unknown",
    path: "other",
  });
});

test("link-check actions preserve privacy-safe source and stage together", () => {
  const telemetry = createTelemetryTracker();
  telemetry.recordFunnelEvent({ event: "playground_action", source: "hacker_news", mode: "link_check:submitted" });
  telemetry.recordFunnelEvent({ event: "playground_action", source: "direct", mode: "link_check:completed" });
  telemetry.recordFunnelEvent({ event: "playground_action", source: "hacker_news", mode: "other:unbounded" });
  const snapshot = telemetry.snapshot();
  assert.equal(snapshot.funnel.bySourceAndMode.hacker_news["link_check:submitted"].playground_action, 1);
  assert.equal(snapshot.funnel.bySourceAndMode.direct["link_check:completed"].playground_action, 1);
  assert.equal(snapshot.funnel.bySourceAndMode.hacker_news["other:unbounded"], undefined);
});

test("telemetry tracker records aggregate counts", () => {
  const telemetry = createTelemetryTracker();

  telemetry.recordPageLoad({ visitorKey: "visitor-one", now: new Date("2026-05-15T08:00:00Z"), source: "hacker_news" });
  telemetry.recordPageLoad({ visitorKey: "visitor-one", now: new Date("2026-05-15T09:00:00Z"), source: "reddit" });
  telemetry.recordPageLoad({ visitorKey: "visitor-two", now: new Date("2026-05-15T10:00:00Z"), source: "hacker_news" });
  telemetry.recordScanRequested({
    mode: "standard",
    source: "direct",
    channel: "browser_owner",
    requesterKey: "scan-owner-one",
    clientKey: "visitor-one",
    target: "https://example.com/path?secret=hidden",
    client: "securl-ios",
    clientVersion: "1.2.0+19",
    now: new Date("2026-05-15T11:00:00Z"),
  });
  telemetry.recordScanRequested({
    mode: "quiet",
    source: "utm:landing",
    channel: "api_key",
    requesterKey: "api-key-one",
    clientKey: "visitor-two",
    target: "https://example.com/other",
    now: new Date("2026-05-15T12:00:00Z"),
  });
  telemetry.recordScanCompleted({
    assessmentLimitation: { limited: false },
    scanTiming: { totalMs: 1000, coreMs: 250, enrichmentMs: 750, timedOut: false },
  });
  telemetry.recordScanCompleted({
    assessmentLimitation: { limited: true, kind: "blocked_edge_response" },
    scanTiming: { totalMs: 45000, coreMs: 1000, enrichmentMs: 44000, timedOut: true },
  });
  telemetry.recordFailure("invalid_target_private", {
    target: "https://example.com/",
    message: "Localhost and private network targets are not allowed.\n",
    source: "scan_analysis",
  });
  telemetry.recordFailure("auth_rejected", {
    source: "/api/certificates/live",
    message: "scan_owner_missing_or_invalid",
    client: "cert-watch-ios",
    clientVersion: "1.0.3+8",
  });
  telemetry.recordAuthRejected();
  telemetry.recordRequesterRateLimited();
  telemetry.recordTargetRateLimited();
  telemetry.recordNotificationDelivery({
    channel: "monitoring_certificate",
    attempted: 1,
    attempts: 2,
    sent: 1,
    retried: 1,
  });
  telemetry.recordFunnelEvent({
    event: "scan_started",
    source: "hacker_news",
    target: "https://example.com/",
    scanId: "scan-one",
    mode: "standard",
  });
  telemetry.recordFunnelEvent({
    event: "handoff_started",
    source: "utm:landing",
    target: "https://example.com/",
  });
  telemetry.recordFunnelEvent({
    event: "link_result_shared",
    source: "backend_api",
    mode: "link_check",
    format: "clipboard",
  });
  telemetry.recordFunnelEvent({
    event: "share_card_read",
    source: "backend_api",
    target: "https://example.com/",
    scanId: "scan-one",
    mode: "securl_web",
    client: "securl-web",
    clientVersion: "1.15.0",
  });
  telemetry.recordFunnelEvent({
    event: "export_clicked",
    source: "hacker_news",
    target: "https://example.com/",
    scanId: "scan-one",
    format: "pdf",
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_mobile_summary_read",
    source: "backend_api",
  });
  telemetry.recordFunnelEvent({
    event: "notification_device_registered",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.2.0+19",
    clientChannel: "app-store",
    clientKey: "visitor-one",
  });
  telemetry.recordFunnelEvent({
    event: "notification_device_health_read",
    source: "backend_api",
  });
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    mode: "com.ktbatterham.certwatch",
    target: "https://example.com/cert",
    client: "cert-watch-ios",
    clientVersion: "1.1.0+8",
    clientChannel: "testflight",
    clientKey: "cert-owner-one",
  });

  const snapshot = telemetry.snapshot();
  assert.equal(snapshot.pageLoads, 3);
  assert.equal(snapshot.visitors.unique, 2);
  assert.equal(snapshot.visitors.totalPageLoads, 3);
  assert.equal(snapshot.visitors.recentDays.at(-1).date, "2026-05-15");
  assert.equal(snapshot.visitors.recentDays.at(-1).pageLoads, 3);
  assert.equal(snapshot.visitors.recentDays.at(-1).uniqueVisitors, 2);
  assert.equal(snapshot.trafficSources.pageLoads.hacker_news, 2);
  assert.equal(snapshot.trafficSources.pageLoads.reddit, 1);
  assert.equal(snapshot.scans.requested, 2);
  assert.equal(snapshot.scans.completed, 2);
  assert.equal(snapshot.scans.engagement.uniqueRequesters, 2);
  assert.equal(snapshot.scans.engagement.uniqueClients, 2);
  assert.equal(snapshot.scans.engagement.uniqueTargets, 1);
  assert.equal(snapshot.scans.engagement.sources.direct, 1);
  assert.equal(snapshot.scans.engagement.sources["utm:landing"], 1);
  assert.equal(snapshot.scans.engagement.channels.browser_owner, 1);
  assert.equal(snapshot.scans.engagement.channels.api_key, 1);
  assert.equal(snapshot.scans.engagement.recentDays.at(-1).date, "2026-05-15");
  assert.equal(snapshot.scans.engagement.recentDays.at(-1).uniqueTargets, 1);
  assert.equal(snapshot.scans.engagement.repeatTargets[0].target, "https://example.com");
  assert.equal(snapshot.scans.engagement.repeatTargets[0].count, 2);
  assert.equal(snapshot.scans.engagement.recent.length, 2);
  assert.equal(snapshot.scans.engagement.recent[0].target, "https://example.com");
  assert.equal(snapshot.scans.engagement.recent[0].channel, "api_key");
  assert.equal(snapshot.scans.fullReads, 1);
  assert.equal(snapshot.scans.limitedReads, 1);
  assert.equal(snapshot.scans.quietMode, 1);
  assert.equal(snapshot.scans.timedOut, 1);
  assert.equal(snapshot.scans.limitedReadKinds.blocked_edge_response, 1);
  assert.equal(snapshot.scans.timing.total.count, 2);
  assert.equal(snapshot.scans.timing.total.maxMs, 45000);
  assert.equal(snapshot.scans.timing.enrichment.p95Ms, 750);
  assert.equal(snapshot.failures.classes.invalid_target_private, 1);
  assert.equal(snapshot.failures.classes.auth_rejected, 1);
  assert.equal(snapshot.failures.recent.length, 2);
  assert.equal(snapshot.failures.recent[0].class, "auth_rejected");
  assert.equal(snapshot.failures.recent[0].source, "/api/certificates/live");
  assert.equal(snapshot.failures.recent[0].message, "scan_owner_missing_or_invalid");
  assert.equal(snapshot.failures.recent[0].client, "cert-watch-ios");
  assert.equal(snapshot.failures.recent[0].clientVersion, "1.0.3+8");
  assert.equal(snapshot.failures.recent[1].class, "invalid_target_private");
  assert.equal(snapshot.failures.recent[1].target, "https://example.com");
  assert.equal(snapshot.failures.recent[1].message, "Localhost and private network targets are not allowed.");
  assert.equal(snapshot.failures.recent[1].source, "scan_analysis");
  assert.equal(snapshot.failures.authRejected, 1);
  assert.equal(snapshot.failures.requesterRateLimited, 1);
  assert.equal(snapshot.failures.targetRateLimited, 1);
  assert.equal(snapshot.notifications.delivery.batches, 1);
  assert.equal(snapshot.notifications.delivery.attempted, 1);
  assert.equal(snapshot.notifications.delivery.attempts, 2);
  assert.equal(snapshot.notifications.delivery.sent, 1);
  assert.equal(snapshot.notifications.delivery.retried, 1);
  assert.equal(snapshot.notifications.delivery.byChannel.monitoring_certificate.sent, 1);
  assert.equal(snapshot.notifications.delivery.today.sent, 1);
  assert.equal(snapshot.funnel.events.scan_started, 1);
  assert.equal(snapshot.funnel.events.handoff_started, 1);
  assert.equal(snapshot.funnel.events.share_card_read, 1);
  assert.equal(snapshot.funnel.events.export_clicked, 1);
  assert.equal(snapshot.funnel.events.monitoring_mobile_summary_read, 1);
  assert.equal(snapshot.funnel.events.notification_device_registered, 1);
  assert.equal(snapshot.funnel.events.notification_device_health_read, 1);
  assert.equal(snapshot.funnel.events.live_certificate_read, 1);
  assert.equal(snapshot.funnel.bySource.hacker_news.scan_started, 1);
  assert.equal(snapshot.funnel.bySource.backend_api.monitoring_mobile_summary_read, 1);
  assert.equal(snapshot.funnel.bySource["utm:landing"].handoff_started, 1);
  assert.equal(snapshot.funnel.bySource.backend_api.share_card_read, 1);
  assert.equal(snapshot.funnel.byMode.standard.scan_started, 1);
  assert.equal(snapshot.funnel.byMode.securl_web.share_card_read, 1);
  assert.equal(snapshot.funnel.byMode["com.ktbatterham.securl"].notification_device_registered, 1);
  assert.equal(snapshot.funnel.byMode["com.ktbatterham.certwatch"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.byClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.byClientVersion["cert-watch-ios@1.1.0+8"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.activeClientsByMode["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.funnel.targetOriginsByMode["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.funnel.clientChannelsByMode["com.ktbatterham.certwatch"].testflight, 1);
  assert.equal(snapshot.funnel.clientChannelsByMode["com.ktbatterham.securl"]["app-store"], 1);
  assert.equal(snapshot.funnel.today.scan_started, 1);
  assert.equal(snapshot.funnel.today.handoff_started, 1);
  assert.equal(snapshot.funnel.today.share_card_read, 1);
  assert.equal(snapshot.funnel.todayBySource.backend_api.live_certificate_read, 1);
  assert.equal(snapshot.funnel.todayByMode["com.ktbatterham.securl"].notification_device_registered, 1);
  assert.equal(snapshot.funnel.todayByMode["com.ktbatterham.certwatch"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.todayByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.todayByClientVersion["cert-watch-ios@1.1.0+8"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.todayActiveClientsByMode["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.funnel.todayTargetOriginsByMode["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.funnel.todayClientChannelsByMode["com.ktbatterham.certwatch"].testflight, 1);
  assert.equal(snapshot.funnel.recentDays.at(-1).clients["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.recentDays.at(-1).clientVersions["cert-watch-ios@1.1.0+8"].live_certificate_read, 1);
  assert.equal(snapshot.funnel.recent.length, 9);
  assert.equal(snapshot.funnel.recent[0].event, "live_certificate_read");
  assert.equal(snapshot.clients.consumption.backendApiEvents, 5);
  assert.equal(snapshot.clients.consumption.todayBackendApiEvents, 5);
  assert.equal(snapshot.clients.consumption.shareCardReads, 1);
  assert.equal(snapshot.clients.consumption.monitoringMobileSummaryReads, 1);
  assert.equal(snapshot.clients.consumption.notificationDeviceRegistrations, 1);
  assert.equal(snapshot.clients.consumption.notificationDeviceHealthReads, 1);
  assert.equal(snapshot.clients.consumption.liveCertificateReads, 1);
  assert.equal(snapshot.clients.consumption.today.monitoringMobileSummaryReads, 1);
  assert.equal(snapshot.clients.consumption.byMode["com.ktbatterham.securl"].notificationDeviceRegistrations, 1);
  assert.equal(snapshot.clients.identity.scanRequestsByClient["securl-ios"], 1);
  assert.equal(snapshot.clients.identity.scanRequestsByClientVersion["securl-ios@1.2.0+19"], 1);
  assert.equal(snapshot.clients.identity.backendEventsByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(snapshot.clients.identity.backendEventsByClient["securl-web"].share_card_read, 1);
  assert.equal(snapshot.clients.identity.todayBackendEventsByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(snapshot.clients.identity.todayBackendEventsByClientVersion["cert-watch-ios@1.1.0+8"].live_certificate_read, 1);
  assert.equal(snapshot.productPulse.today.activeOwnersByApp["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.productPulse.today.uniqueTargetsByApp["com.ktbatterham.certwatch"], 1);
  assert.equal(snapshot.productPulse.today.clientChannelsByApp["com.ktbatterham.certwatch"].testflight, 1);
  assert.equal(snapshot.growthLoop.today.handoffsStarted, 1);
  assert.equal(snapshot.growthLoop.today.shareCardReads, 1);
  assert.equal(snapshot.growthLoop.today.linkResultsShared, 1);
  assert.equal(snapshot.growthLoop.todayBySource.backend_api.shareCardReads, 1);
  assert.equal(snapshot.growthLoop.todayBySource.backend_api.linkResultsShared, 1);
  assert.equal(snapshot.growthLoop.todayByApp.securl_web.shareCardReads, 1);
  assert.equal(snapshot.growthLoop.todayByApp.link_check.linkResultsShared, 1);
  assert.equal(snapshot.scans.engagement.clients["securl-ios"], 1);
  assert.equal(snapshot.scans.engagement.clientVersions["securl-ios@1.2.0+19"], 1);
  assert.deepEqual(snapshot.clients.consumption.adoptionSignals, {
    monitoringRegistration: false,
    monitoringAttention: false,
    monitoringTimeline: false,
    monitoringHealth: false,
    mobileMonitoring: true,
    pushRegistration: true,
    notificationHealth: true,
    certWatch: true,
    shareCards: true,
    linkInspection: false,
  });
});

test("telemetry tracker counts privacy-safe active backend clients", () => {
  const telemetry = createTelemetryTracker();
  const today = new Date().toISOString().slice(0, 10);

  telemetry.recordFunnelEvent({
    event: "cert_watchlist_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.certwatch",
    client: "cert-watch-ios",
    clientVersion: "1.0.3+8",
    clientKey: "scan-owner-one",
    now: new Date(`${today}T08:00:00Z`),
  });
  telemetry.recordFunnelEvent({
    event: "cert_watchlist_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.certwatch",
    client: "cert-watch-ios",
    clientVersion: "1.0.3+8",
    clientKey: "scan-owner-one",
    now: new Date(`${today}T08:05:00Z`),
  });
  telemetry.recordFunnelEvent({
    event: "cert_watchlist_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.certwatch",
    client: "cert-watch-ios",
    clientVersion: "1.0.3+8",
    clientKey: "scan-owner-two",
    now: new Date(`${today}T08:10:00Z`),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_target_registered",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.0.3+12",
    clientKey: "scan-owner-one",
    target: "https://example.com/path?secret=hidden",
    targetKind: "posture",
    outcome: "created",
    now: new Date(`${today}T09:00:00Z`),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_target_registered",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.0.3+12",
    clientKey: "scan-owner-two",
    target: "https://example.com/other",
    targetKind: "cert",
    outcome: "updated",
    now: new Date(`${today}T09:05:00Z`),
  });

  const snapshot = telemetry.snapshot();
  assert.equal(snapshot.clients.consumption.certWatchlistSummaryReads, 3);
  assert.equal(snapshot.clients.consumption.byMode["com.ktbatterham.certwatch"].certWatchlistSummaryReads, 3);
  assert.equal(snapshot.clients.consumption.monitoringTargetRegistrations, 2);
  assert.equal(snapshot.funnel.activeClientsByClient["cert-watch-ios"], 2);
  assert.equal(snapshot.funnel.activeClientsByClientVersion["cert-watch-ios@1.0.3+8"], 2);
  assert.equal(snapshot.funnel.activeClientsByMode["com.ktbatterham.certwatch"], 2);
  assert.equal(snapshot.funnel.activeClientsByMode["com.ktbatterham.securl"], 2);
  assert.equal(snapshot.funnel.targetOriginsByMode["com.ktbatterham.securl"], 1);
  assert.equal(snapshot.funnel.registrationOutcomesByMode["com.ktbatterham.securl"].created, 1);
  assert.equal(snapshot.funnel.registrationOutcomesByMode["com.ktbatterham.securl"].updated, 1);
  assert.equal(snapshot.funnel.targetKindsByMode["com.ktbatterham.securl"].posture, 1);
  assert.equal(snapshot.funnel.targetKindsByMode["com.ktbatterham.securl"].cert, 1);
  assert.equal(snapshot.funnel.todayActiveClientsByMode["com.ktbatterham.securl"], 2);
  assert.equal(snapshot.funnel.todayTargetOriginsByMode["com.ktbatterham.securl"], 1);
  assert.equal(snapshot.clients.identity.activeBackendClientsByClient["cert-watch-ios"], 2);
  assert.equal(snapshot.clients.identity.activeBackendClientsByClientVersion["cert-watch-ios@1.0.3+8"], 2);
  assert.equal(snapshot.productPulse.today.activeOwnersByApp["com.ktbatterham.securl"], 2);
  assert.equal(snapshot.productPulse.today.uniqueTargetsByApp["com.ktbatterham.securl"], 1);
  assert.equal(snapshot.productPulse.today.monitoringRegistrationOutcomesByApp["com.ktbatterham.securl"].created, 1);
  assert.equal(snapshot.productPulse.today.monitoringRegistrationOutcomesByApp["com.ktbatterham.securl"].updated, 1);
  assert.equal(snapshot.productPulse.today.monitoringTargetKindsByApp["com.ktbatterham.securl"].posture, 1);
  assert.equal(snapshot.productPulse.today.monitoringTargetKindsByApp["com.ktbatterham.securl"].cert, 1);
  assert.equal(snapshot.productPulse.today.recentMonitoringRegistrations.length, 2);
  assert.equal(snapshot.productPulse.today.recentMonitoringRegistrations[0].target, "https://example.com");
  assert.equal(snapshot.productPulse.today.recentMonitoringRegistrations[0].outcome, "updated");
});

test("telemetry tracker reports aggregate adoption cohorts without exposing owner keys", () => {
  const telemetry = createTelemetryTracker();

  telemetry.recordFunnelEvent({
    event: "notification_device_registered",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.1.0+21",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-one",
    now: new Date("2026-07-06T08:00:00Z"),
  });
  telemetry.recordScanRequested({
    mode: "standard",
    source: "direct",
    channel: "browser_owner",
    client: "com.ktbatterham.securl",
    clientVersion: "1.1.0+21",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-one",
    cohortOwnerKey: "owner-one",
    cohortAppId: "com.ktbatterham.securl",
    requesterKey: "owner-one",
    target: "https://example.com",
    now: new Date("2026-07-06T08:05:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_target_registered",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.1.0+21",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-one",
    target: "https://example.com",
    targetKind: "posture",
    outcome: "created",
    now: new Date("2026-07-06T08:10:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_mobile_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.1.0+21",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-one",
    now: new Date("2026-07-07T09:00:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_mobile_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.securl",
    client: "securl-ios",
    clientVersion: "1.1.0+21",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-one",
    now: new Date("2026-07-13T09:00:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "cert_watchlist_summary_read",
    source: "backend_api",
    mode: "com.ktbatterham.certwatch",
    client: "cert-watch-ios",
    clientVersion: "1.1.0+17",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: "owner-two",
    now: new Date("2026-07-07T10:00:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    mode: "securl-api-smoke",
    client: "securl-api-smoke",
    clientVersion: "1.0.0",
    clientKey: "smoke-owner",
    now: new Date("2026-07-07T10:30:00Z"),
  });
  telemetry.recordScanRequested({
    mode: "standard",
    source: "direct",
    channel: "browser_owner",
    client: "securl-api-smoke",
    clientVersion: "1.0.0",
    clientKey: "smoke-owner",
    requesterKey: "smoke-owner",
    target: "https://securl.online",
    now: new Date("2026-07-07T10:35:00Z"),
  });

  const snapshot = telemetry.snapshot();
  const securlRow = snapshot.adoptionCohorts.weeklyByApp
    .find((row) => row.appId === "com.ktbatterham.securl" && row.week === "2026-07-06");
  const certRow = snapshot.adoptionCohorts.weeklyByApp
    .find((row) => row.appId === "com.ktbatterham.certwatch" && row.week === "2026-07-06");
  const repeatRow = snapshot.adoptionCohorts.repeatWeekByApp
    .find((row) => row.appId === "com.ktbatterham.securl" && row.week === "2026-07-06");

  assert.equal(snapshot.adoptionCohorts.identityVersion, 2);
  assert.equal(snapshot.adoptionCohorts.trackedOwnerAppRows, 2);
  assert.equal(snapshot.adoptionCohorts.legacyOwnerAppRows, 0);
  assert.equal(securlRow.newOwners, 1);
  assert.equal(securlRow.firstScanOwners, 1);
  assert.equal(securlRow.firstMonitoringTargetOwners, 1);
  assert.equal(securlRow.returnedWithin7DaysOwners, 1);
  assert.equal(securlRow.firstScanRate, 100);
  assert.equal(securlRow.firstMonitoringTargetRate, 100);
  assert.equal(securlRow.returnedWithin7DaysRate, 100);
  assert.equal(certRow.newOwners, 1);
  assert.equal(certRow.firstScanOwners, 0);
  assert.equal(repeatRow.activeOwners, 1);
  assert.equal(repeatRow.retainedNextWeekOwners, 1);
  assert.equal(repeatRow.retainedNextWeekRate, 100);
  assert.equal(snapshot.adoptionCohorts.totalsByApp["com.ktbatterham.securl"].newOwners, 1);
  assert.equal(snapshot.adoptionCohorts.totalsByApp["securl-api-smoke"], undefined);
  assert.equal(JSON.stringify(snapshot.adoptionCohorts).includes("owner-one"), false);
  assert.equal(JSON.stringify(snapshot.adoptionCohorts).includes("owner-two"), false);
  assert.equal(JSON.stringify(snapshot.adoptionCohorts).includes("smoke-owner"), false);
});

test("adoption cohorts exclude legacy and unjoinable scan identities from canonical rates", () => {
  const dir = mkdtempSync(join(tmpdir(), "securl-legacy-cohort-"));
  const storagePath = join(dir, "telemetry.json");
  writeFileSync(storagePath, JSON.stringify({
    cohortOwners: {
      "com.ktbatterham.securl:legacy-owner-hash": {
        appId: "com.ktbatterham.securl",
        ownerKey: "legacy-owner-hash",
        firstSeenAt: "2026-07-20T08:00:00.000Z",
        firstSeenWeek: "2026-07-20",
        client: "securl-ios",
        firstScanAt: null,
        firstMonitoringTargetAt: "2026-07-20T08:05:00.000Z",
        activeWeeks: ["2026-07-20"],
      },
    },
  }));
  const telemetry = createTelemetryTracker({ storagePath });

  try {
    telemetry.recordScanRequested({
      mode: "standard",
      source: "direct",
      channel: "anonymous",
      client: "securl-cli",
      clientVersion: "1.28.1",
      clientAttribution: "verified",
      clientProvenance: "api-key",
      clientKey: "visitor-derived-key",
      requesterKey: "requester-one",
      target: "https://example.com",
      now: new Date("2026-07-30T08:00:00Z"),
    });

    const snapshot = telemetry.snapshot();
    assert.equal(snapshot.adoptionCohorts.trackedOwnerAppRows, 0);
    assert.equal(snapshot.adoptionCohorts.legacyOwnerAppRows, 1);
    assert.equal(snapshot.adoptionCohorts.weeklyByApp.length, 0);
    assert.equal(snapshot.adoptionCohorts.totalsByApp["com.ktbatterham.securl"], undefined);
    assert.equal(snapshot.adoptionCohorts.totalsByApp["securl-cli"], undefined);
    assert.match(
      snapshot.adoptionCohorts.limitations.join(" "),
      /legacy owner\/app rows use incompatible identity semantics/,
    );
    assert.match(
      snapshot.adoptionCohorts.limitations.join(" "),
      /Anonymous and CLI scans are excluded/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("telemetry tracker reports sentinel retention and delivered-alert engagement privately", () => {
  const telemetry = createTelemetryTracker();
  const appId = "com.ktbatterham.headerwatch";
  const ownerKey = "sentinel-owner";

  telemetry.recordFunnelEvent({
    event: "monitoring_target_registered",
    source: "backend_api",
    mode: appId,
    client: "header-watch-ios",
    clientVersion: "1.1.0+18",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: ownerKey,
    now: new Date("2026-06-01T08:00:00Z"),
  });
  telemetry.recordMonitoringTargetState({
    ownerKey,
    appId,
    targetKey: "private-target-id",
    active: true,
    now: new Date("2026-06-01T08:00:00Z"),
  });
  telemetry.recordMonitoringTargetState({
    ownerKey,
    appId,
    targetKey: "private-target-id",
    active: false,
    now: new Date("2026-06-10T08:00:00Z"),
  });
  telemetry.recordNotificationDelivery({
    channel: "monitoring_posture",
    attempted: 1,
    attempts: 1,
    sent: 1,
    cohortRecipients: [{ ownerKey, appId }],
    now: new Date("2026-06-15T08:00:00Z"),
  });
  telemetry.recordFunnelEvent({
    event: "monitoring_attention_read",
    source: "backend_api",
    mode: appId,
    client: "header-watch-ios",
    clientVersion: "1.1.0+18",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    clientKey: ownerKey,
    now: new Date("2026-06-16T08:00:00Z"),
  });

  const snapshot = telemetry.snapshot();
  const retention = snapshot.adoptionCohorts.targetRetentionByApp[0];
  const engagement = snapshot.adoptionCohorts.alertEngagementByApp[0];

  assert.equal(retention.appId, appId);
  assert.equal(retention.activatedOwners, 1);
  assert.deepEqual(retention.checkpoints.N1, {
    eligibleOwners: 1,
    retainedOwners: 1,
    retainedRate: 100,
  });
  assert.deepEqual(retention.checkpoints.N2, {
    eligibleOwners: 1,
    retainedOwners: 0,
    retainedRate: 0,
  });
  assert.equal(engagement.deliveredAlerts, 1);
  assert.equal(engagement.engagedWithin48Hours, 1);
  assert.equal(engagement.engagementRate, 100);
  const serialized = JSON.stringify(snapshot.adoptionCohorts);
  assert.equal(serialized.includes(ownerKey), false);
  assert.equal(serialized.includes("private-target-id"), false);
});

test("telemetry tracker can persist counters to disk", () => {
  const dir = mkdtempSync(join(tmpdir(), "securl-telemetry-"));
  const storagePath = join(dir, "telemetry.json");

  try {
    const first = createTelemetryTracker({ storagePath });
    first.recordPageLoad({ visitorKey: "visitor-one", now: new Date("2026-05-15T08:00:00Z"), source: "reddit" });
    first.recordScanRequested({
      mode: "quiet",
      source: "reddit",
      channel: "browser_owner",
      requesterKey: "scan-owner-one",
      clientKey: "visitor-one",
      target: "https://example.com/path?token=secret",
      client: "header-watch-ios",
      clientVersion: "1.0.3+11",
      now: new Date("2026-05-15T09:00:00Z"),
    });
    first.recordFunnelEvent({
      event: "report_viewed",
      source: "reddit",
      target: "https://example.com/path?token=secret",
      mode: "ios",
    });
    first.recordFailure("requester_rate_limited", {
      target: "https://example.com/path?token=secret",
      message: "Too many requests\tfrom this client.",
      source: "request_guard",
    });
    first.recordNotificationDelivery({
      channel: "device_test",
      attempted: 1,
      skipped: "apns_not_configured",
    });

    const second = createTelemetryTracker({ storagePath });
    const snapshot = second.snapshot();

    assert.equal(snapshot.persistence, "file");
    assert.equal(snapshot.pageLoads, 1);
    assert.equal(snapshot.visitors.unique, 1);
    assert.equal(snapshot.visitors.recentDays.at(-1).date, "2026-05-15");
    assert.equal(snapshot.trafficSources.pageLoads.reddit, 1);
    assert.equal(snapshot.scans.requested, 1);
    assert.equal(snapshot.scans.quietMode, 1);
    assert.equal(snapshot.scans.engagement.sources.reddit, 1);
    assert.equal(snapshot.scans.engagement.channels.browser_owner, 1);
    assert.equal(snapshot.scans.engagement.uniqueRequesters, 1);
    assert.equal(snapshot.scans.engagement.uniqueClients, 1);
    assert.equal(snapshot.scans.engagement.uniqueTargets, 1);
    assert.equal(snapshot.scans.engagement.clients["header-watch-ios"], 1);
    assert.equal(snapshot.clients.identity.scanRequestsByClientVersion["header-watch-ios@1.0.3+11"], 1);
    assert.equal(snapshot.clients.identity.clientAssertions.selfReported.scanRequestsByClientVersion["header-watch-ios@1.0.3+11"], 1);
    assert.ok(snapshot.clients.identity.clientAssertions.since);
    assert.equal(snapshot.scans.engagement.recent[0].target, "https://example.com");
    assert.equal(snapshot.funnel.events.report_viewed, 1);
    assert.equal(snapshot.funnel.bySource.reddit.report_viewed, 1);
    assert.equal(snapshot.funnel.byMode.ios.report_viewed, 1);
    assert.equal(snapshot.funnel.recentDays.at(-1).modes.ios.report_viewed, 1);
    assert.equal(snapshot.funnel.recent[0].target, "https://example.com");
    assert.equal(snapshot.clients.consumption.backendApiEvents, 0);
    assert.deepEqual(snapshot.clients.consumption.adoptionSignals, {
      monitoringRegistration: false,
      monitoringAttention: false,
      monitoringTimeline: false,
      monitoringHealth: false,
      mobileMonitoring: false,
      pushRegistration: false,
      notificationHealth: false,
      certWatch: false,
      shareCards: false,
      linkInspection: false,
    });
    assert.equal(snapshot.failures.classes.requester_rate_limited, 1);
    assert.equal(snapshot.failures.recent.length, 1);
    assert.equal(snapshot.failures.recent[0].class, "requester_rate_limited");
    assert.equal(snapshot.failures.recent[0].target, "https://example.com");
    assert.equal(snapshot.failures.recent[0].message, "Too many requests from this client.");
    assert.equal(snapshot.notifications.delivery.attempted, 1);
    assert.equal(snapshot.notifications.delivery.skipped.apns_not_configured, 1);
    assert.equal(snapshot.notifications.delivery.byChannel.device_test.batches, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("client telemetry bounds attacker-controlled product cardinality", () => {
  const telemetry = createTelemetryTracker();
  for (let index = 0; index < 210; index += 1) {
    telemetry.recordFunnelEvent({
      event: "live_certificate_read",
      source: "backend_api",
      client: `client-${index}`,
      clientVersion: `1.0.${index}`,
    });
  }

  const snapshot = telemetry.snapshot();
  assert.equal(Object.keys(snapshot.funnel.byClient).length, 100);
  assert.equal(Object.keys(snapshot.funnel.byClientVersion).length, 200);
  assert.equal(Object.keys(snapshot.funnel.todayByClient).length, 100);
  assert.equal(Object.keys(snapshot.funnel.todayByClientVersion).length, 200);
  assert.equal(snapshot.funnel.byClient.other.live_certificate_read, 111);
  assert.equal(snapshot.funnel.byClientVersion.other.live_certificate_read, 11);
  assert.equal(snapshot.funnel.todayByClient.other.live_certificate_read, 111);
  assert.equal(snapshot.funnel.todayByClientVersion.other.live_certificate_read, 11);
});

test("client telemetry keeps trusted, self-reported, and automation identity partitions separate", () => {
  const telemetry = createTelemetryTracker();
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    client: "cert-watch-ios",
    clientVersion: "1.2.0",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "session",
  });
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    client: "cert-watch-ios",
    clientVersion: "9.9.9",
    clientChannel: "app-store",
  });
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    client: "cert-watch-ios-smoke",
    clientVersion: "smoke",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "session",
  });
  telemetry.recordScanRequested({
    mode: "quiet",
    source: "direct",
    channel: "api_key",
    client: "securl-cli",
    clientVersion: "1.26.1",
    clientAttribution: "verified",
    clientProvenance: "api-key",
  });

  const attribution = telemetry.snapshot().clients.identity.attribution;
  assert.equal(attribution.verified.eventsByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(attribution.unverified.eventsByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(attribution.automation.eventsByClient["cert-watch-ios-smoke"].live_certificate_read, 1);
  assert.equal(attribution.verified.scanRequestsByClient["securl-cli"], 1);
  assert.equal(attribution.today.verified.eventsByClient["cert-watch-ios"].live_certificate_read, 1);
  assert.equal(attribution.today.automation.eventsByClient["cert-watch-ios-smoke"].live_certificate_read, 1);
  assert.equal(attribution.verified.eventsByClient["cert-watch-ios-smoke"], undefined);
});

test("authenticated client headers remain self-reported identity claims", () => {
  const telemetry = createTelemetryTracker();
  const now = new Date();
  telemetry.recordFunnelEvent({
    event: "monitoring_target_registered",
    source: "backend_api",
    client: "header-watch-ios",
    clientVersion: "1.0.3+18",
    clientChannel: "app-store",
    clientAttribution: "verified",
    clientProvenance: "owner-bound",
    now,
  });
  telemetry.recordScanRequested({
    client: "securl-cli",
    clientVersion: "1.29.1",
    clientAttribution: "verified",
    clientProvenance: "api-key",
    now,
  });
  telemetry.recordFunnelEvent({
    event: "live_certificate_read",
    source: "backend_api",
    client: "securl-api-smoke",
    clientVersion: "smoke",
    clientAttribution: "verified",
    clientProvenance: "session",
    now,
  });
  const { clientAssertions, attribution } = telemetry.snapshot().clients.identity;
  assert.equal(attribution.verified.eventsByClient["header-watch-ios"].monitoring_target_registered, 1);
  assert.equal(clientAssertions.selfReported.eventsByClient["header-watch-ios"].monitoring_target_registered, 1);
  assert.equal(clientAssertions.selfReported.scanRequestsByClient["securl-cli"], 1);
  assert.equal(clientAssertions.automation.eventsByClient["securl-api-smoke"].live_certificate_read, 1);
  assert.equal(clientAssertions.today.selfReported.eventsByClient["header-watch-ios"].monitoring_target_registered, 1);
  assert.equal(clientAssertions.since, now.toISOString());
});

test("traffic source classification groups common public launch channels", () => {
  assert.equal(classifyTrafficSource({ referrer: "" }), "direct");
  assert.equal(classifyTrafficSource({ referrer: "https://news.ycombinator.com/item?id=123" }), "hacker_news");
  assert.equal(classifyTrafficSource({ referrer: "https://www.reddit.com/r/netsec/comments/example" }), "reddit");
  assert.equal(classifyTrafficSource({ referrer: "https://github.com/ktbatterham/external-posture-insight" }), "github");
  assert.equal(classifyTrafficSource({ referrer: "https://securl.online/" }), "internal");
  assert.equal(classifyTrafficSource({ referrer: "https://app.securl.online/" }), "internal");
  assert.equal(
    classifyTrafficSource({ currentUrl: "https://app.securl.online/?utm_source=show_hn" }),
    "utm:show_hn",
  );
  assert.equal(
    classifyTrafficSource({ currentUrl: "https://securl.online/?ref=producthunt" }),
    "producthunt",
  );
  assert.equal(
    classifyTrafficSource({ currentUrl: "https://securl.online/?ref=untrusted_source" }),
    "direct",
  );
  assert.equal(
    classifyTrafficSource({
      currentUrl: "https://securl.online/?utm_source=launch&utm_medium=social&ref=producthunt",
    }),
    "utm:launch",
  );
});

test("scan failure classification groups the common invalid-target cases", () => {
  assert.equal(classifyScanFailure(new Error("Enter a URL to scan.")), "invalid_target_empty");
  assert.equal(
    classifyScanFailure(new Error("URLs with embedded credentials are not supported.")),
    "invalid_target_credentials",
  );
  assert.equal(
    classifyScanFailure(new Error("Localhost and private network targets are not allowed.")),
    "invalid_target_private",
  );
  assert.equal(
    classifyScanFailure(new Error("Only http and https URLs are supported.")),
    "invalid_target_protocol",
  );
  assert.equal(
    classifyScanFailure(new Error("Target must resolve to a public IP address.")),
    "invalid_target_private",
  );
  assert.equal(classifyScanFailure(new Error("socket hang up")), "scan_runtime_failure");
});
