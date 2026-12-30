import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { hashPrivacyValue, targetForPrivacy } from "./privacy.mjs";
import {
  classifyClientAttribution,
  inferClientChannel,
  normalizeClientChannel,
  normalizeClientId,
  normalizeClientVersion,
} from "./clientMetadata.mjs";

const COHORT_IDENTITY_VERSION = 2;

export function createTelemetryTracker({ storagePath = "" } = {}) {
  const persistence = storagePath ? "file" : "memory";
  const boundedBucketKey = (buckets, key, maxKeys) => {
    if (Object.hasOwn(buckets, key)) return key;
    return Object.keys(buckets).length < maxKeys - 1 ? key : "other";
  };

  const state = {
    startedAt: new Date().toISOString(),
    pageLoads: 0,
    visitorKeys: new Set(),
    pageSurfaceStartedAt: new Date().toISOString(),
    pageSurfaceBuckets: {},
    pageSurfacePathBuckets: {},
    visitorKeysBySurface: {},
    visitorKeysBySurfacePath: {},
    visitorDays: {},
    sourceBuckets: {},
    scansRequested: 0,
    scansCompleted: 0,
    scanRequesterKeys: new Set(),
    scanClientKeys: new Set(),
    scanTargetOrigins: new Set(),
    scanSourceBuckets: {},
    scanChannelBuckets: {},
    scanProductBuckets: {},
    scanProductVersionBuckets: {},
    scanTargetBuckets: {},
    scanDays: {},
    recentScans: [],
    fullReads: 0,
    limitedReads: 0,
    quietModeScans: 0,
    timedOutScans: 0,
    scanDurationsMs: [],
    coreDurationsMs: [],
    enrichmentDurationsMs: [],
    limitedReadKinds: {},
    funnelEvents: {},
    funnelEventsBySource: {},
    funnelEventsBySourceAndMode: {},
    funnelEventsByMode: {},
    funnelEventsByEntryPoint: {},
    funnelEventsByClient: {},
    funnelEventsByClientVersion: {},
    clientAttributionBuckets: {},
    clientAttributionDays: {},
    clientAssertionBuckets: {},
    clientAssertionDays: {},
    clientAssertionSince: null,
    funnelClientKeysByClient: {},
    funnelClientKeysByClientVersion: {},
    funnelClientKeysByMode: {},
    funnelTargetOriginsByMode: {},
    funnelRegistrationOutcomesByMode: {},
    funnelTargetKindsByMode: {},
    funnelClientChannelsByMode: {},
    funnelDays: {},
    recentFunnelEvents: [],
    notificationDeliveries: {
      batches: 0,
      attempted: 0,
      attempts: 0,
      sent: 0,
      failed: 0,
      disabled: 0,
      retried: 0,
    },
    notificationDeliverySkipped: {},
    notificationDeliveryChannels: {},
    notificationDeliveryDays: {},
    cohortOwners: {},
    failureClasses: {},
    recentFailures: [],
    authRejected: 0,
    requesterRateLimited: 0,
    targetRateLimited: 0,
  };

  const serializeState = () => ({
    ...state,
    visitorKeys: [...state.visitorKeys],
    visitorKeysBySurface: serializeSetBuckets(state.visitorKeysBySurface),
    visitorKeysBySurfacePath: serializeSetBuckets(state.visitorKeysBySurfacePath),
    scanRequesterKeys: [...state.scanRequesterKeys],
    scanClientKeys: [...state.scanClientKeys],
    scanTargetOrigins: [...state.scanTargetOrigins],
    visitorDays: Object.fromEntries(
      Object.entries(state.visitorDays).map(([date, bucket]) => [
        date,
        {
          pageLoads: bucket.pageLoads,
          visitorKeys: [...bucket.visitorKeys],
          sourceBuckets: { ...(bucket.sourceBuckets || {}) },
          surfaceBuckets: { ...(bucket.surfaceBuckets || {}) },
          surfacePathBuckets: { ...(bucket.surfacePathBuckets || {}) },
          visitorKeysBySurface: serializeSetBuckets(bucket.visitorKeysBySurface || {}),
          visitorKeysBySurfacePath: serializeSetBuckets(bucket.visitorKeysBySurfacePath || {}),
        },
      ]),
    ),
    scanDays: Object.fromEntries(
      Object.entries(state.scanDays).map(([date, bucket]) => [
        date,
        {
          requested: bucket.requested,
          requesterKeys: [...bucket.requesterKeys],
          clientKeys: [...bucket.clientKeys],
          targetOrigins: [...bucket.targetOrigins],
          sourceBuckets: { ...(bucket.sourceBuckets || {}) },
          channelBuckets: { ...(bucket.channelBuckets || {}) },
        },
      ]),
    ),
    funnelClientKeysByClient: serializeSetBuckets(state.funnelClientKeysByClient),
    funnelClientKeysByClientVersion: serializeSetBuckets(state.funnelClientKeysByClientVersion),
    clientAttributionBuckets: structuredClone(state.clientAttributionBuckets),
    clientAttributionDays: structuredClone(state.clientAttributionDays),
    clientAssertionBuckets: structuredClone(state.clientAssertionBuckets),
    clientAssertionDays: structuredClone(state.clientAssertionDays),
    funnelClientKeysByMode: serializeSetBuckets(state.funnelClientKeysByMode),
    funnelTargetOriginsByMode: serializeSetBuckets(state.funnelTargetOriginsByMode),
    funnelClientChannelsByMode: serializeNestedBuckets(state.funnelClientChannelsByMode),
    funnelDays: Object.fromEntries(
      Object.entries(state.funnelDays).map(([date, bucket]) => [
        date,
        {
          events: { ...(bucket.events || {}) },
          sources: { ...(bucket.sources || {}) },
          modes: { ...(bucket.modes || {}) },
          entryPoints: { ...(bucket.entryPoints || {}) },
          clients: { ...(bucket.clients || {}) },
          clientVersions: { ...(bucket.clientVersions || {}) },
          registrationOutcomesByMode: serializeNestedBuckets(bucket.registrationOutcomesByMode || {}),
          targetKindsByMode: serializeNestedBuckets(bucket.targetKindsByMode || {}),
          clientChannelsByMode: serializeNestedBuckets(bucket.clientChannelsByMode || {}),
          clientKeysByClient: serializeSetBuckets(bucket.clientKeysByClient || {}),
          clientKeysByClientVersion: serializeSetBuckets(bucket.clientKeysByClientVersion || {}),
          clientKeysByMode: serializeSetBuckets(bucket.clientKeysByMode || {}),
          targetOriginsByMode: serializeSetBuckets(bucket.targetOriginsByMode || {}),
        },
      ]),
    ),
    funnelRegistrationOutcomesByMode: serializeNestedBuckets(state.funnelRegistrationOutcomesByMode),
    funnelTargetKindsByMode: serializeNestedBuckets(state.funnelTargetKindsByMode),
    cohortOwners: serializeCohortOwners(state.cohortOwners),
  });

  const hydrateState = (value) => {
    if (!value || typeof value !== "object") {
      return;
    }

    state.startedAt = typeof value.startedAt === "string" ? value.startedAt : state.startedAt;
    state.pageLoads = Number.isFinite(value.pageLoads) ? value.pageLoads : state.pageLoads;
    state.visitorKeys = new Set(Array.isArray(value.visitorKeys) ? value.visitorKeys : []);
    state.pageSurfaceStartedAt = typeof value.pageSurfaceStartedAt === "string"
      ? value.pageSurfaceStartedAt
      : state.pageSurfaceStartedAt;
    state.pageSurfaceBuckets = { ...(value.pageSurfaceBuckets || {}) };
    state.pageSurfacePathBuckets = { ...(value.pageSurfacePathBuckets || {}) };
    state.visitorKeysBySurface = hydrateSetBuckets(value.visitorKeysBySurface);
    state.visitorKeysBySurfacePath = hydrateSetBuckets(value.visitorKeysBySurfacePath);
    state.visitorDays = Object.fromEntries(
      Object.entries(value.visitorDays || {}).map(([date, bucket]) => [
        date,
        {
          pageLoads: Number.isFinite(bucket?.pageLoads) ? bucket.pageLoads : 0,
          visitorKeys: new Set(Array.isArray(bucket?.visitorKeys) ? bucket.visitorKeys : []),
          sourceBuckets: { ...(bucket?.sourceBuckets || {}) },
          surfaceBuckets: { ...(bucket?.surfaceBuckets || {}) },
          surfacePathBuckets: { ...(bucket?.surfacePathBuckets || {}) },
          visitorKeysBySurface: hydrateSetBuckets(bucket?.visitorKeysBySurface),
          visitorKeysBySurfacePath: hydrateSetBuckets(bucket?.visitorKeysBySurfacePath),
        },
      ]),
    );
    state.sourceBuckets = { ...(value.sourceBuckets || {}) };
    state.scansRequested = Number.isFinite(value.scansRequested) ? value.scansRequested : state.scansRequested;
    state.scansCompleted = Number.isFinite(value.scansCompleted) ? value.scansCompleted : state.scansCompleted;
    state.scanRequesterKeys = new Set(Array.isArray(value.scanRequesterKeys) ? value.scanRequesterKeys : []);
    state.scanClientKeys = new Set(Array.isArray(value.scanClientKeys) ? value.scanClientKeys : []);
    state.scanTargetOrigins = new Set(Array.isArray(value.scanTargetOrigins) ? value.scanTargetOrigins : []);
    state.scanSourceBuckets = { ...(value.scanSourceBuckets || {}) };
    state.scanChannelBuckets = { ...(value.scanChannelBuckets || {}) };
    state.scanProductBuckets = { ...(value.scanProductBuckets || {}) };
    state.scanProductVersionBuckets = { ...(value.scanProductVersionBuckets || {}) };
    state.scanTargetBuckets = { ...(value.scanTargetBuckets || {}) };
    state.scanDays = Object.fromEntries(
      Object.entries(value.scanDays || {}).map(([date, bucket]) => [
        date,
        {
          requested: Number.isFinite(bucket?.requested) ? bucket.requested : 0,
          requesterKeys: new Set(Array.isArray(bucket?.requesterKeys) ? bucket.requesterKeys : []),
          clientKeys: new Set(Array.isArray(bucket?.clientKeys) ? bucket.clientKeys : []),
          targetOrigins: new Set(Array.isArray(bucket?.targetOrigins) ? bucket.targetOrigins : []),
          sourceBuckets: { ...(bucket?.sourceBuckets || {}) },
          channelBuckets: { ...(bucket?.channelBuckets || {}) },
        },
      ]),
    );
    state.recentScans = Array.isArray(value.recentScans)
      ? value.recentScans
        .map(sanitizeRecentScan)
        .filter(Boolean)
        .slice(-40)
      : state.recentScans;
    state.fullReads = Number.isFinite(value.fullReads) ? value.fullReads : state.fullReads;
    state.limitedReads = Number.isFinite(value.limitedReads) ? value.limitedReads : state.limitedReads;
    state.quietModeScans = Number.isFinite(value.quietModeScans) ? value.quietModeScans : state.quietModeScans;
    state.timedOutScans = Number.isFinite(value.timedOutScans) ? value.timedOutScans : state.timedOutScans;
    state.scanDurationsMs = Array.isArray(value.scanDurationsMs) ? value.scanDurationsMs.filter(Number.isFinite).slice(-200) : state.scanDurationsMs;
    state.coreDurationsMs = Array.isArray(value.coreDurationsMs) ? value.coreDurationsMs.filter(Number.isFinite).slice(-200) : state.coreDurationsMs;
    state.enrichmentDurationsMs = Array.isArray(value.enrichmentDurationsMs) ? value.enrichmentDurationsMs.filter(Number.isFinite).slice(-200) : state.enrichmentDurationsMs;
    state.limitedReadKinds = { ...(value.limitedReadKinds || {}) };
    state.funnelEvents = { ...(value.funnelEvents || {}) };
    state.funnelEventsBySource = { ...(value.funnelEventsBySource || {}) };
    state.funnelEventsBySourceAndMode = { ...(value.funnelEventsBySourceAndMode || {}) };
    state.funnelEventsByMode = { ...(value.funnelEventsByMode || {}) };
    state.funnelEventsByEntryPoint = { ...(value.funnelEventsByEntryPoint || {}) };
    state.funnelEventsByClient = { ...(value.funnelEventsByClient || {}) };
    state.funnelEventsByClientVersion = { ...(value.funnelEventsByClientVersion || {}) };
    state.clientAttributionBuckets = hydrateAttributionBuckets(value.clientAttributionBuckets);
    state.clientAttributionDays = hydrateAttributionBuckets(value.clientAttributionDays);
    state.clientAssertionBuckets = hydrateAttributionBuckets(value.clientAssertionBuckets);
    state.clientAssertionDays = hydrateAttributionBuckets(value.clientAssertionDays);
    state.clientAssertionSince = typeof value.clientAssertionSince === "string" ? value.clientAssertionSince : null;
    state.funnelClientKeysByClient = hydrateSetBuckets(value.funnelClientKeysByClient);
    state.funnelClientKeysByClientVersion = hydrateSetBuckets(value.funnelClientKeysByClientVersion);
    state.funnelClientKeysByMode = hydrateSetBuckets(value.funnelClientKeysByMode);
    state.funnelTargetOriginsByMode = hydrateSetBuckets(value.funnelTargetOriginsByMode);
    state.funnelRegistrationOutcomesByMode = hydrateNestedBuckets(value.funnelRegistrationOutcomesByMode);
    state.funnelTargetKindsByMode = hydrateNestedBuckets(value.funnelTargetKindsByMode);
    state.funnelClientChannelsByMode = hydrateNestedBuckets(value.funnelClientChannelsByMode);
    state.funnelDays = Object.fromEntries(
      Object.entries(value.funnelDays || {}).map(([date, bucket]) => [
        date,
        {
          events: { ...(bucket?.events || {}) },
          sources: { ...(bucket?.sources || {}) },
          modes: { ...(bucket?.modes || {}) },
          entryPoints: { ...(bucket?.entryPoints || {}) },
          clients: { ...(bucket?.clients || {}) },
          clientVersions: { ...(bucket?.clientVersions || {}) },
          registrationOutcomesByMode: hydrateNestedBuckets(bucket?.registrationOutcomesByMode),
          targetKindsByMode: hydrateNestedBuckets(bucket?.targetKindsByMode),
          clientChannelsByMode: hydrateNestedBuckets(bucket?.clientChannelsByMode),
          clientKeysByClient: hydrateSetBuckets(bucket?.clientKeysByClient),
          clientKeysByClientVersion: hydrateSetBuckets(bucket?.clientKeysByClientVersion),
          clientKeysByMode: hydrateSetBuckets(bucket?.clientKeysByMode),
          targetOriginsByMode: hydrateSetBuckets(bucket?.targetOriginsByMode),
        },
      ]),
    );
    state.recentFunnelEvents = Array.isArray(value.recentFunnelEvents)
      ? value.recentFunnelEvents
        .map(sanitizeFunnelEvent)
        .filter(Boolean)
        .slice(-40)
      : state.recentFunnelEvents;
    state.notificationDeliveries = {
      ...state.notificationDeliveries,
      ...(value.notificationDeliveries || {}),
    };
    state.notificationDeliverySkipped = { ...(value.notificationDeliverySkipped || {}) };
    state.notificationDeliveryChannels = { ...(value.notificationDeliveryChannels || {}) };
    state.notificationDeliveryDays = { ...(value.notificationDeliveryDays || {}) };
    state.cohortOwners = hydrateCohortOwners(value.cohortOwners);
    state.failureClasses = { ...(value.failureClasses || {}) };
    state.recentFailures = Array.isArray(value.recentFailures)
      ? value.recentFailures
        .map(sanitizeRecentFailure)
        .filter(Boolean)
        .slice(-20)
      : state.recentFailures;
    state.authRejected = Number.isFinite(value.authRejected) ? value.authRejected : state.authRejected;
    state.requesterRateLimited = Number.isFinite(value.requesterRateLimited) ? value.requesterRateLimited : state.requesterRateLimited;
    state.targetRateLimited = Number.isFinite(value.targetRateLimited) ? value.targetRateLimited : state.targetRateLimited;
  };

  const persist = () => {
    if (!storagePath) {
      return;
    }

    mkdirSync(dirname(storagePath), { recursive: true });
    const temporaryPath = `${storagePath}.${process.pid}.tmp`;
    writeFileSync(temporaryPath, `${JSON.stringify(serializeState())}\n`, "utf8");
    renameSync(temporaryPath, storagePath);
  };

  if (storagePath && existsSync(storagePath)) {
    try {
      hydrateState(JSON.parse(readFileSync(storagePath, "utf8")));
    } catch {
      // A corrupt telemetry file should not prevent the app starting.
    }
  }

  const incrementBucket = (bucket, key) => {
    bucket[key] = (bucket[key] ?? 0) + 1;
  };
  const incrementNestedBucket = (buckets, bucketKey, key, maxKeys = 100) => {
    const safeBucketKey = boundedBucketKey(buckets, bucketKey, maxKeys);
    if (!buckets[safeBucketKey]) {
      buckets[safeBucketKey] = {};
    }
    incrementBucket(buckets[safeBucketKey], key);
  };
  const recordAttributedClient = ({
    scope,
    client,
    clientVersion,
    event = null,
    scan = false,
  }) => {
    if (!client) return;
    const bucket = scope;
    bucket.eventsByClient ||= {};
    bucket.eventsByClientVersion ||= {};
    bucket.scanRequestsByClient ||= {};
    bucket.scanRequestsByClientVersion ||= {};
    if (scan) {
      incrementBucket(bucket.scanRequestsByClient, boundedBucketKey(bucket.scanRequestsByClient, client, 100));
    } else if (event) {
      const key = boundedBucketKey(bucket.eventsByClient, client, 100);
      bucket.eventsByClient[key] ||= {};
      incrementBucket(bucket.eventsByClient[key], event);
    }
    if (clientVersion) {
      const version = `${client}@${clientVersion}`;
      const versionMap = scan ? bucket.scanRequestsByClientVersion : bucket.eventsByClientVersion;
      if (scan) {
        incrementBucket(versionMap, boundedBucketKey(versionMap, version, 200));
      } else {
        const key = boundedBucketKey(versionMap, version, 200);
        versionMap[key] ||= {};
        incrementBucket(versionMap[key], event);
      }
    }
  };
  const attributionFor = ({ client, clientVersion, clientChannel, clientAttribution, clientProvenance }) => {
    const forced = classifyClientAttribution({ client, version: clientVersion, channel: clientChannel });
    if (forced.category === "automation") return forced;
    if (clientAttribution === "verified") {
      return {
        category: "verified",
        provenance: ["session", "api-key", "owner-bound", "server-inferred"].includes(clientProvenance)
          ? clientProvenance
          : "server-inferred",
      };
    }
    return { category: "unverified", provenance: "self-reported" };
  };
  const recordClientAssertion = ({ client, clientVersion, channel, event, scan = false, now }) => {
    if (!client) return;
    const category = channel === "automation" || inferClientChannel({ client, version: clientVersion }) === "automation"
      ? "automation"
      : "selfReported";
    const dateKey = now.toISOString().slice(0, 10);
    state.clientAssertionSince ||= now.toISOString();
    state.clientAssertionBuckets[category] ||= {};
    state.clientAssertionDays[dateKey] ||= {};
    state.clientAssertionDays[dateKey][category] ||= {};
    for (const scope of [state.clientAssertionBuckets[category], state.clientAssertionDays[dateKey][category]]) {
      recordAttributedClient({ scope, client, clientVersion, event, scan });
    }
  };
  const addToSetBucket = (buckets, bucketKey, value, maxKeys = 100) => {
    if (!value) {
      return;
    }
    const safeBucketKey = boundedBucketKey(buckets, bucketKey, maxKeys);
    if (!buckets[safeBucketKey]) {
      buckets[safeBucketKey] = new Set();
    }
    buckets[safeBucketKey].add(value);
  };
  const nonNegativeCount = (value) => (
    Number.isFinite(Number(value)) ? Math.max(0, Math.floor(Number(value))) : 0
  );
  const incrementCounters = (bucket, counters) => {
    for (const [key, value] of Object.entries(counters)) {
      bucket[key] = nonNegativeCount(bucket[key]) + nonNegativeCount(value);
    }
  };
  const getDayBucket = (dateKey) => {
    if (!state.visitorDays[dateKey]) {
      state.visitorDays[dateKey] = {
        pageLoads: 0,
        visitorKeys: new Set(),
        surfaceBuckets: {},
        surfacePathBuckets: {},
        visitorKeysBySurface: {},
        visitorKeysBySurfacePath: {},
      };
    }
    return state.visitorDays[dateKey];
  };
  const getFunnelDayBucket = (dateKey) => {
    if (!state.funnelDays[dateKey]) {
      state.funnelDays[dateKey] = {
        events: {},
        sources: {},
        modes: {},
        entryPoints: {},
        clients: {},
        clientVersions: {},
        registrationOutcomesByMode: {},
        targetKindsByMode: {},
        clientChannelsByMode: {},
        clientKeysByClient: {},
        clientKeysByClientVersion: {},
        clientKeysByMode: {},
        targetOriginsByMode: {},
      };
    }
    state.funnelDays[dateKey].events ||= {};
    state.funnelDays[dateKey].sources ||= {};
    state.funnelDays[dateKey].modes ||= {};
    state.funnelDays[dateKey].entryPoints ||= {};
    state.funnelDays[dateKey].clients ||= {};
    state.funnelDays[dateKey].clientVersions ||= {};
    state.funnelDays[dateKey].registrationOutcomesByMode ||= {};
    state.funnelDays[dateKey].targetKindsByMode ||= {};
    state.funnelDays[dateKey].clientChannelsByMode ||= {};
    state.funnelDays[dateKey].clientKeysByClient ||= {};
    state.funnelDays[dateKey].clientKeysByClientVersion ||= {};
    state.funnelDays[dateKey].clientKeysByMode ||= {};
    state.funnelDays[dateKey].targetOriginsByMode ||= {};
    return state.funnelDays[dateKey];
  };
  const getScanDayBucket = (dateKey) => {
    if (!state.scanDays[dateKey]) {
      state.scanDays[dateKey] = {
        requested: 0,
        requesterKeys: new Set(),
        clientKeys: new Set(),
        targetOrigins: new Set(),
        sourceBuckets: {},
        channelBuckets: {},
      };
    }
    return state.scanDays[dateKey];
  };
  const serializeDayBucket = (date, bucket) => ({
    date,
    pageLoads: bucket.pageLoads,
    uniqueVisitors: bucket.visitorKeys.size,
  });
  const serializeScanDayBucket = (date, bucket) => ({
    date,
    requested: bucket.requested,
    uniqueRequesters: bucket.requesterKeys.size,
    uniqueClients: bucket.clientKeys.size,
    uniqueTargets: bucket.targetOrigins.size,
    sources: { ...(bucket.sourceBuckets || {}) },
    channels: { ...(bucket.channelBuckets || {}) },
  });
  const pushMetric = (values, value, maxValues = 200) => {
    if (!Number.isFinite(value) || value < 0) {
      return;
    }
    values.push(Math.round(value));
    if (values.length > maxValues) {
      values.splice(0, values.length - maxValues);
    }
  };
  const summarizeMetric = (values) => {
    if (!values.length) {
      return { count: 0, averageMs: 0, p50Ms: 0, p95Ms: 0, maxMs: 0 };
    }
    const sorted = [...values].sort((a, b) => a - b);
    const percentile = (fraction) => sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * fraction))];
    return {
      count: sorted.length,
      averageMs: Math.round(sorted.reduce((sum, value) => sum + value, 0) / sorted.length),
      p50Ms: percentile(0.5),
      p95Ms: percentile(0.95),
      maxMs: sorted[sorted.length - 1],
    };
  };
  const pushRecentFailure = (failureClass, details = {}) => {
    const failure = sanitizeRecentFailure({
      occurredAt: details.occurredAt || new Date().toISOString(),
      class: failureClass,
      target: details.target,
      message: details.message,
      source: details.source,
      client: details.client,
      clientVersion: details.clientVersion,
    });
    if (!failure) {
      return;
    }
    state.recentFailures.push(failure);
    if (state.recentFailures.length > 20) {
      state.recentFailures.splice(0, state.recentFailures.length - 20);
    }
  };
  const pushRecentFunnelEvent = (event) => {
    state.recentFunnelEvents.push(event);
    if (state.recentFunnelEvents.length > 40) {
      state.recentFunnelEvents.splice(0, state.recentFunnelEvents.length - 40);
    }
  };
  const pushRecentScan = (scan) => {
    state.recentScans.push(scan);
    if (state.recentScans.length > 40) {
      state.recentScans.splice(0, state.recentScans.length - 40);
    }
  };
  const recordCohortActivity = ({
    ownerKey = null,
    appId = null,
    client = null,
    clientVersion = null,
    clientChannel = null,
    event = null,
    now = new Date(),
  } = {}) => {
    if (!ownerKey || ownerKey === "unknown" || !appId) {
      return;
    }
    const safeAppId = sanitizeTelemetryText(appId, 80);
    const safeClient = normalizeClientId(client);
    if (!safeAppId || isInternalCohortClient(safeAppId) || isInternalCohortClient(safeClient)) {
      return;
    }
    const ledgerKey = `v${COHORT_IDENTITY_VERSION}:${safeAppId}:${ownerKey}`;
    if (!state.cohortOwners[ledgerKey]) {
      if (Object.keys(state.cohortOwners).length >= 5000) {
        return;
      }
      state.cohortOwners[ledgerKey] = {
        identityVersion: COHORT_IDENTITY_VERSION,
        appId: safeAppId,
        ownerKey,
        firstSeenAt: now.toISOString(),
        firstSeenWeek: weekKey(now),
        client: safeClient,
        clientVersion: safeClient ? normalizeClientVersion(clientVersion) : null,
        clientChannel: normalizeClientChannel(clientChannel),
        firstScanAt: null,
        firstMonitoringTargetAt: null,
        firstReturnAt: null,
        monitoringTargets: [],
        deliveredAlerts: [],
        activeWeeks: [],
      };
    }

    const owner = state.cohortOwners[ledgerKey];
    owner.identityVersion ||= COHORT_IDENTITY_VERSION;
    owner.appId ||= safeAppId;
    owner.ownerKey ||= ownerKey;
    owner.firstSeenAt ||= now.toISOString();
    owner.firstSeenWeek ||= weekKey(owner.firstSeenAt);
    owner.client ||= normalizeClientId(client);
    owner.clientVersion ||= owner.client ? normalizeClientVersion(clientVersion) : null;
    owner.clientChannel ||= normalizeClientChannel(clientChannel);

    if (event === "scan_requested" && !owner.firstScanAt) {
      owner.firstScanAt = now.toISOString();
    }
    if (event === "monitoring_target_registered" && !owner.firstMonitoringTargetAt) {
      owner.firstMonitoringTargetAt = now.toISOString();
    }
    if (!owner.firstReturnAt && isD1ToD7Return(owner.firstSeenAt, now)) {
      owner.firstReturnAt = now.toISOString();
    }
    for (const alert of owner.deliveredAlerts || []) {
      if (!alert.engagedAt && isWithinHours(alert.deliveredAt, now, 48)) {
        alert.engagedAt = now.toISOString();
      }
    }
    addUnique(owner.activeWeeks, weekKey(now), 12);
  };

  const findCohortOwners = (ownerKey, appId = null) => {
    if (!ownerKey || ownerKey === "unknown") return [];
    const safeOwnerKey = hashPrivacyValue(ownerKey, { prefix: "cohort_owner", length: 16 });
    const safeAppId = sanitizeTelemetryText(appId, 80);
    const matches = Object.values(state.cohortOwners).filter((owner) => (
      owner.ownerKey === safeOwnerKey && (!safeAppId || owner.appId === safeAppId)
    ));
    const current = matches.filter((owner) => owner.identityVersion === COHORT_IDENTITY_VERSION);
    return current.length ? current : matches;
  };

  return {
    recordPageLoad({ visitorKey = null, now = new Date(), source = "unknown", surface = "unknown", path = "other" } = {}) {
      const normalizedSource = normalizeTrafficSource(source);
      const normalizedSurface = normalizePageSurface(surface);
      const normalizedPath = normalizePagePath(path);
      const surfacePathKey = `${normalizedSurface}:${normalizedPath}`;
      state.pageLoads += 1;
      incrementBucket(state.sourceBuckets, normalizedSource);
      incrementBucket(state.pageSurfaceBuckets, normalizedSurface);
      incrementBucket(state.pageSurfacePathBuckets, surfacePathKey);
      const dateKey = now.toISOString().slice(0, 10);
      const dayBucket = getDayBucket(dateKey);
      dayBucket.pageLoads += 1;
      if (!dayBucket.sourceBuckets) {
        dayBucket.sourceBuckets = {};
      }
      incrementBucket(dayBucket.sourceBuckets, normalizedSource);
      incrementBucket(dayBucket.surfaceBuckets, normalizedSurface);
      incrementBucket(dayBucket.surfacePathBuckets, surfacePathKey);
      if (visitorKey) {
        state.visitorKeys.add(visitorKey);
        dayBucket.visitorKeys.add(visitorKey);
        addToSetBucket(state.visitorKeysBySurface, normalizedSurface, visitorKey, 10);
        addToSetBucket(state.visitorKeysBySurfacePath, surfacePathKey, visitorKey, 100);
        addToSetBucket(dayBucket.visitorKeysBySurface, normalizedSurface, visitorKey, 10);
        addToSetBucket(dayBucket.visitorKeysBySurfacePath, surfacePathKey, visitorKey, 100);
      }
      persist();
    },
    recordFunnelEvent({
      event,
      source = "unknown",
      target = null,
      scanId = null,
      format = null,
      mode = null,
      client = null,
      clientVersion = null,
      clientChannel = null,
      clientAttribution = "unverified",
      clientProvenance = "self-reported",
      clientKey = null,
      entryPoint = null,
      targetKind = null,
      outcome = null,
      now = new Date(),
    } = {}) {
      const sanitized = sanitizeFunnelEvent({
        occurredAt: now.toISOString(),
        event,
        source: normalizeTrafficSource(source),
        target,
        scanId,
        format,
        mode,
        client,
        clientVersion,
        clientChannel,
        entryPoint,
        targetKind,
        outcome,
        clientAttribution,
        clientProvenance,
      });
      if (!sanitized) {
        return false;
      }

      incrementBucket(state.funnelEvents, sanitized.event);
      if (!state.funnelEventsBySource[sanitized.source]) {
        state.funnelEventsBySource[sanitized.source] = {};
      }
      incrementBucket(state.funnelEventsBySource[sanitized.source], sanitized.event);
      if (sanitized.entryPoint) {
        if (!state.funnelEventsByEntryPoint[sanitized.entryPoint]) {
          state.funnelEventsByEntryPoint[sanitized.entryPoint] = {};
        }
        incrementBucket(state.funnelEventsByEntryPoint[sanitized.entryPoint], sanitized.event);
      }
      if (sanitized.mode) {
        if (sanitized.event === "playground_action"
          && ["link_check:loaded", "link_check:preset", "link_check:submitted", "link_check:completed"].includes(sanitized.mode)) {
          if (!state.funnelEventsBySourceAndMode[sanitized.source]) {
            state.funnelEventsBySourceAndMode[sanitized.source] = {};
          }
          if (!state.funnelEventsBySourceAndMode[sanitized.source][sanitized.mode]) {
            state.funnelEventsBySourceAndMode[sanitized.source][sanitized.mode] = {};
          }
          incrementBucket(state.funnelEventsBySourceAndMode[sanitized.source][sanitized.mode], sanitized.event);
        }
        if (!state.funnelEventsByMode[sanitized.mode]) {
          state.funnelEventsByMode[sanitized.mode] = {};
        }
        incrementBucket(state.funnelEventsByMode[sanitized.mode], sanitized.event);
        if (safeTargetOrigin(sanitized.target)) {
          addToSetBucket(state.funnelTargetOriginsByMode, sanitized.mode, sanitized.target, 100);
        }
        if (sanitized.event === "monitoring_target_registered") {
          if (sanitized.outcome) {
            incrementNestedBucket(state.funnelRegistrationOutcomesByMode, sanitized.mode, sanitized.outcome, 100);
          }
          if (sanitized.targetKind) {
            incrementNestedBucket(state.funnelTargetKindsByMode, sanitized.mode, sanitized.targetKind, 100);
          }
        }
        if (sanitized.clientChannel) {
          incrementNestedBucket(state.funnelClientChannelsByMode, sanitized.mode, sanitized.clientChannel, 100);
        }
      }
      if (sanitized.client) {
        const clientBucketKey = boundedBucketKey(state.funnelEventsByClient, sanitized.client, 100);
        if (!state.funnelEventsByClient[clientBucketKey]) {
          state.funnelEventsByClient[clientBucketKey] = {};
        }
        incrementBucket(state.funnelEventsByClient[clientBucketKey], sanitized.event);
        if (sanitized.clientVersion) {
          const versionKey = `${sanitized.client}@${sanitized.clientVersion}`;
          const boundedVersionKey = boundedBucketKey(state.funnelEventsByClientVersion, versionKey, 200);
          if (!state.funnelEventsByClientVersion[boundedVersionKey]) {
            state.funnelEventsByClientVersion[boundedVersionKey] = {};
          }
          incrementBucket(state.funnelEventsByClientVersion[boundedVersionKey], sanitized.event);
        }
      }
      if (sanitized.client) {
        state.clientAttributionBuckets[sanitized.clientAttribution] ||= {};
        recordAttributedClient({
          scope: state.clientAttributionBuckets[sanitized.clientAttribution],
          client: sanitized.client,
          clientVersion: sanitized.clientVersion,
          event: sanitized.event,
        });
        recordClientAssertion({
          client: sanitized.client,
          clientVersion: sanitized.clientVersion,
          channel: sanitized.clientChannel,
          event: sanitized.event,
          now,
        });
      }
      const safeBackendClientKey = hashPrivacyValue(clientKey, { prefix: "backend_client", length: 16 });
      const safeCohortOwnerKey = hashPrivacyValue(clientKey, { prefix: "cohort_owner", length: 16 });
      if (sanitized.mode && safeBackendClientKey !== "unknown") {
        addToSetBucket(state.funnelClientKeysByMode, sanitized.mode, safeBackendClientKey, 100);
      }
      if (sanitized.client && safeBackendClientKey !== "unknown") {
        const activeClientKey = boundedBucketKey(state.funnelClientKeysByClient, sanitized.client, 100);
        if (!state.funnelClientKeysByClient[activeClientKey]) {
          state.funnelClientKeysByClient[activeClientKey] = new Set();
        }
        state.funnelClientKeysByClient[activeClientKey].add(safeBackendClientKey);
        if (sanitized.clientVersion) {
          const versionKey = `${sanitized.client}@${sanitized.clientVersion}`;
          const activeVersionKey = boundedBucketKey(state.funnelClientKeysByClientVersion, versionKey, 200);
          if (!state.funnelClientKeysByClientVersion[activeVersionKey]) {
            state.funnelClientKeysByClientVersion[activeVersionKey] = new Set();
          }
          state.funnelClientKeysByClientVersion[activeVersionKey].add(safeBackendClientKey);
        }
      }
      const dateKey = now.toISOString().slice(0, 10);
      const dayBucket = getFunnelDayBucket(dateKey);
      state.clientAttributionDays[dateKey] ||= {};
      state.clientAttributionDays[dateKey][sanitized.clientAttribution] ||= {};
      if (sanitized.client) {
        recordAttributedClient({
          scope: state.clientAttributionDays[dateKey][sanitized.clientAttribution],
          client: sanitized.client,
          clientVersion: sanitized.clientVersion,
          event: sanitized.event,
        });
      }
      incrementBucket(dayBucket.events, sanitized.event);
      if (!dayBucket.sources[sanitized.source]) {
        dayBucket.sources[sanitized.source] = {};
      }
      incrementBucket(dayBucket.sources[sanitized.source], sanitized.event);
      if (sanitized.entryPoint) {
        if (!dayBucket.entryPoints[sanitized.entryPoint]) {
          dayBucket.entryPoints[sanitized.entryPoint] = {};
        }
        incrementBucket(dayBucket.entryPoints[sanitized.entryPoint], sanitized.event);
      }
      if (sanitized.mode) {
        if (!dayBucket.modes[sanitized.mode]) {
          dayBucket.modes[sanitized.mode] = {};
        }
        incrementBucket(dayBucket.modes[sanitized.mode], sanitized.event);
        if (safeBackendClientKey !== "unknown") {
          addToSetBucket(dayBucket.clientKeysByMode, sanitized.mode, safeBackendClientKey, 100);
        }
        if (safeTargetOrigin(sanitized.target)) {
          addToSetBucket(dayBucket.targetOriginsByMode, sanitized.mode, sanitized.target, 100);
        }
        if (sanitized.event === "monitoring_target_registered") {
          if (sanitized.outcome) {
            incrementNestedBucket(dayBucket.registrationOutcomesByMode, sanitized.mode, sanitized.outcome, 100);
          }
          if (sanitized.targetKind) {
            incrementNestedBucket(dayBucket.targetKindsByMode, sanitized.mode, sanitized.targetKind, 100);
          }
        }
        if (sanitized.clientChannel) {
          incrementNestedBucket(dayBucket.clientChannelsByMode, sanitized.mode, sanitized.clientChannel, 100);
        }
      }
      if (sanitized.client) {
        const dayClientKey = boundedBucketKey(dayBucket.clients, sanitized.client, 100);
        if (!dayBucket.clients[dayClientKey]) {
          dayBucket.clients[dayClientKey] = {};
        }
        incrementBucket(dayBucket.clients[dayClientKey], sanitized.event);
        if (safeBackendClientKey !== "unknown") {
          if (!dayBucket.clientKeysByClient[dayClientKey]) {
            dayBucket.clientKeysByClient[dayClientKey] = new Set();
          }
          dayBucket.clientKeysByClient[dayClientKey].add(safeBackendClientKey);
        }
        if (sanitized.clientVersion) {
          const versionKey = `${sanitized.client}@${sanitized.clientVersion}`;
          const dayVersionKey = boundedBucketKey(dayBucket.clientVersions, versionKey, 200);
          if (!dayBucket.clientVersions[dayVersionKey]) {
            dayBucket.clientVersions[dayVersionKey] = {};
          }
          incrementBucket(dayBucket.clientVersions[dayVersionKey], sanitized.event);
          if (safeBackendClientKey !== "unknown") {
            if (!dayBucket.clientKeysByClientVersion[dayVersionKey]) {
              dayBucket.clientKeysByClientVersion[dayVersionKey] = new Set();
            }
            dayBucket.clientKeysByClientVersion[dayVersionKey].add(safeBackendClientKey);
          }
        }
      }
      if (sanitized.clientAttribution === "verified") {
        recordCohortActivity({
          ownerKey: safeCohortOwnerKey,
          appId: sanitized.mode || sanitized.client,
          client: sanitized.client,
          clientVersion: sanitized.clientVersion,
          clientChannel: sanitized.clientChannel,
          event: sanitized.event,
          now,
        });
      }
      pushRecentFunnelEvent(sanitized);
      persist();
      return true;
    },
    recordScanRequested({
      mode,
      source = "unknown",
      channel = "unknown",
      requesterKey = null,
      clientKey = null,
      cohortOwnerKey = null,
      cohortAppId = null,
      target = null,
      client = null,
      clientVersion = null,
      clientAttribution = "unverified",
      clientProvenance = "self-reported",
      now = new Date(),
    } = {}) {
      const normalizedSource = normalizeTrafficSource(source);
      const normalizedChannel = normalizeScanChannel(channel);
      const targetOrigin = targetForPrivacy(target);
      const safeProduct = normalizeClientId(client);
      const safeProductVersion = safeProduct ? normalizeClientVersion(clientVersion) : null;
      const attribution = attributionFor({
        client: safeProduct,
        clientVersion: safeProductVersion,
        clientChannel: channel,
        clientAttribution,
        clientProvenance,
      });
      const safeRequesterKey = hashPrivacyValue(requesterKey, { prefix: "req", length: 16 });
      const safeClientKey = hashPrivacyValue(clientKey, { prefix: "client", length: 16 });
      const safeCohortOwnerKey = hashPrivacyValue(cohortOwnerKey, { prefix: "cohort_owner", length: 16 });
      state.scansRequested += 1;
      if (mode === "quiet") {
        state.quietModeScans += 1;
      }
      incrementBucket(state.scanSourceBuckets, normalizedSource);
      incrementBucket(state.scanChannelBuckets, normalizedChannel);
      if (safeProduct) {
        recordClientAssertion({ client: safeProduct, clientVersion: safeProductVersion, channel, scan: true, now });
        state.clientAttributionBuckets[attribution.category] ||= {};
        recordAttributedClient({
          scope: state.clientAttributionBuckets[attribution.category],
          client: safeProduct,
          clientVersion: safeProductVersion,
          scan: true,
        });
        const dateKey = now.toISOString().slice(0, 10);
        state.clientAttributionDays[dateKey] ||= {};
        state.clientAttributionDays[dateKey][attribution.category] ||= {};
        recordAttributedClient({
          scope: state.clientAttributionDays[dateKey][attribution.category],
          client: safeProduct,
          clientVersion: safeProductVersion,
          scan: true,
        });
        incrementBucket(
          state.scanProductBuckets,
          boundedBucketKey(state.scanProductBuckets, safeProduct, 100),
        );
        if (safeProductVersion) {
          const versionKey = `${safeProduct}@${safeProductVersion}`;
          incrementBucket(
            state.scanProductVersionBuckets,
            boundedBucketKey(state.scanProductVersionBuckets, versionKey, 200),
          );
        }
      }
      if (targetOrigin) {
        state.scanTargetOrigins.add(targetOrigin);
        incrementBucket(state.scanTargetBuckets, targetOrigin);
      }
      if (safeRequesterKey !== "unknown") {
        state.scanRequesterKeys.add(safeRequesterKey);
      }
      if (safeClientKey !== "unknown") {
        state.scanClientKeys.add(safeClientKey);
      }
      if (attribution.category === "verified") {
        recordCohortActivity({
          ownerKey: safeCohortOwnerKey,
          appId: cohortAppId,
          client: safeProduct,
          clientVersion: safeProductVersion,
          event: "scan_requested",
          now,
        });
      }
      const dateKey = now.toISOString().slice(0, 10);
      const dayBucket = getScanDayBucket(dateKey);
      dayBucket.requested += 1;
      incrementBucket(dayBucket.sourceBuckets, normalizedSource);
      incrementBucket(dayBucket.channelBuckets, normalizedChannel);
      if (targetOrigin) {
        dayBucket.targetOrigins.add(targetOrigin);
      }
      if (safeRequesterKey !== "unknown") {
        dayBucket.requesterKeys.add(safeRequesterKey);
      }
      if (safeClientKey !== "unknown") {
        dayBucket.clientKeys.add(safeClientKey);
      }
      pushRecentScan({
        occurredAt: now.toISOString(),
        target: targetOrigin,
        mode,
        source: normalizedSource,
        channel: normalizedChannel,
        requesterKey: safeRequesterKey,
        clientKey: safeClientKey,
        client: safeProduct,
        clientVersion: safeProductVersion,
        clientAttribution: attribution.category,
        clientProvenance: attribution.provenance,
      });
      persist();
    },
    recordScanCompleted(result) {
      state.scansCompleted += 1;
      if (result.scanTiming) {
        pushMetric(state.scanDurationsMs, result.scanTiming.totalMs);
        pushMetric(state.coreDurationsMs, result.scanTiming.coreMs);
        pushMetric(state.enrichmentDurationsMs, result.scanTiming.enrichmentMs);
        if (result.scanTiming.timedOut) {
          state.timedOutScans += 1;
        }
      }
      if (result.assessmentLimitation?.limited) {
        state.limitedReads += 1;
        incrementBucket(state.limitedReadKinds, result.assessmentLimitation.kind || "unknown");
      } else {
        state.fullReads += 1;
      }
      persist();
    },
    recordNotificationDelivery({
      channel = "unknown",
      attempted = 0,
      attempts = 0,
      sent = 0,
      failed = 0,
      disabled = 0,
      retried = 0,
      skipped = null,
      ownerKey = null,
      appId = null,
      cohortRecipients = [],
      now = new Date(),
    } = {}) {
      const safeChannel = normalizeScanChannel(channel);
      const counters = {
        batches: 1,
        attempted: nonNegativeCount(attempted),
        attempts: nonNegativeCount(attempts),
        sent: nonNegativeCount(sent),
        failed: nonNegativeCount(failed),
        disabled: nonNegativeCount(disabled),
        retried: nonNegativeCount(retried),
      };
      incrementCounters(state.notificationDeliveries, counters);
      if (!state.notificationDeliveryChannels[safeChannel]) {
        state.notificationDeliveryChannels[safeChannel] = {};
      }
      incrementCounters(state.notificationDeliveryChannels[safeChannel], counters);
      const dateKey = now.toISOString().slice(0, 10);
      if (!state.notificationDeliveryDays[dateKey]) {
        state.notificationDeliveryDays[dateKey] = {};
      }
      incrementCounters(state.notificationDeliveryDays[dateKey], counters);
      const safeSkipped = sanitizeTelemetryText(skipped, 80);
      if (safeSkipped) incrementBucket(state.notificationDeliverySkipped, safeSkipped);
      if (counters.sent > 0) {
        const recipients = Array.isArray(cohortRecipients) && cohortRecipients.length
          ? cohortRecipients
          : [{ ownerKey, appId }];
        const matchedOwners = new Set();
        for (const recipient of recipients) {
          for (const owner of findCohortOwners(recipient?.ownerKey, recipient?.appId)) {
            matchedOwners.add(owner);
          }
        }
        for (const owner of matchedOwners) {
          owner.deliveredAlerts ||= [];
          owner.deliveredAlerts.push({
            deliveredAt: now.toISOString(),
            engagedAt: null,
            channel: safeChannel,
          });
          owner.deliveredAlerts = owner.deliveredAlerts.slice(-40);
        }
      }
      persist();
    },
    recordMonitoringTargetState({
      ownerKey = null,
      appId = null,
      targetKey = null,
      active = true,
      now = new Date(),
    } = {}) {
      if (!targetKey) return false;
      const safeTargetKey = hashPrivacyValue(targetKey, { prefix: "cohort_target", length: 16 });
      const owners = findCohortOwners(ownerKey, appId);
      for (const owner of owners) {
        owner.monitoringTargets ||= [];
        let target = owner.monitoringTargets.find((entry) => entry.targetKey === safeTargetKey);
        if (!target && active) {
          target = {
            targetKey: safeTargetKey,
            registeredAt: now.toISOString(),
            removedAt: null,
          };
          owner.monitoringTargets.push(target);
          owner.monitoringTargets = owner.monitoringTargets.slice(-100);
        } else if (target) {
          target.removedAt = active ? null : now.toISOString();
        }
      }
      persist();
      return owners.length > 0;
    },
    recordFailure(failureClass, details = {}) {
      incrementBucket(state.failureClasses, failureClass);
      pushRecentFailure(failureClass, details);
      persist();
    },
    recordAuthRejected() {
      state.authRejected += 1;
      persist();
    },
    recordRequesterRateLimited() {
      state.requesterRateLimited += 1;
      persist();
    },
    recordTargetRateLimited() {
      state.targetRateLimited += 1;
      persist();
    },
    snapshot() {
      const todayKey = new Date().toISOString().slice(0, 10);
      const startedDate = state.startedAt.slice(0, 10);
      const recentDays = Object.entries(state.visitorDays)
        .sort(([left], [right]) => left.localeCompare(right))
        .slice(-14)
        .map(([date, bucket]) => serializeDayBucket(date, bucket));
      const recentScanDays = Object.entries(state.scanDays)
        .sort(([left], [right]) => left.localeCompare(right))
        .slice(-14)
        .map(([date, bucket]) => serializeScanDayBucket(date, bucket));
      const todayScanBucket = getScanDayBucket(todayKey);
      const todayFunnelBucket = getFunnelDayBucket(todayKey);
      const todayFunnelEvents = todayFunnelBucket.events || {};
      const clientConsumptionEvents = {
        monitoringTargetRegistrations: state.funnelEvents.monitoring_target_registered || 0,
        monitoringAttentionReads: state.funnelEvents.monitoring_attention_read || 0,
        monitoringTimelineReads: state.funnelEvents.monitoring_timeline_read || 0,
        monitoringHealthReads: state.funnelEvents.monitoring_health_read || 0,
        monitoringMobileSummaryReads: state.funnelEvents.monitoring_mobile_summary_read || 0,
        notificationDeviceRegistrations: state.funnelEvents.notification_device_registered || 0,
        notificationDeviceHealthReads: state.funnelEvents.notification_device_health_read || 0,
        notificationTestRequests: state.funnelEvents.notification_test_requested || 0,
        liveCertificateReads: state.funnelEvents.live_certificate_read || 0,
        liveCertificateFailures: state.funnelEvents.live_certificate_failed || 0,
        certWatchlistSummaryReads: state.funnelEvents.cert_watchlist_summary_read || 0,
        shareCardReads: state.funnelEvents.share_card_read || 0,
        linkInspectionCompletions: state.funnelEvents.link_inspection_completed || 0,
        linkInspectionBlocks: state.funnelEvents.link_inspection_blocked || 0,
        linkInspectionFailures: state.funnelEvents.link_inspection_failed || 0,
      };
      const todayClientConsumptionEvents = {
        monitoringTargetRegistrations: todayFunnelEvents.monitoring_target_registered || 0,
        monitoringAttentionReads: todayFunnelEvents.monitoring_attention_read || 0,
        monitoringTimelineReads: todayFunnelEvents.monitoring_timeline_read || 0,
        monitoringHealthReads: todayFunnelEvents.monitoring_health_read || 0,
        monitoringMobileSummaryReads: todayFunnelEvents.monitoring_mobile_summary_read || 0,
        notificationDeviceRegistrations: todayFunnelEvents.notification_device_registered || 0,
        notificationDeviceHealthReads: todayFunnelEvents.notification_device_health_read || 0,
        notificationTestRequests: todayFunnelEvents.notification_test_requested || 0,
        liveCertificateReads: todayFunnelEvents.live_certificate_read || 0,
        liveCertificateFailures: todayFunnelEvents.live_certificate_failed || 0,
        certWatchlistSummaryReads: todayFunnelEvents.cert_watchlist_summary_read || 0,
        shareCardReads: todayFunnelEvents.share_card_read || 0,
        linkInspectionCompletions: todayFunnelEvents.link_inspection_completed || 0,
        linkInspectionBlocks: todayFunnelEvents.link_inspection_blocked || 0,
        linkInspectionFailures: todayFunnelEvents.link_inspection_failed || 0,
      };
      const clientConsumptionTotal = Object.values(clientConsumptionEvents)
        .reduce((total, count) => total + count, 0);
      const todayClientConsumptionTotal = Object.values(todayClientConsumptionEvents)
        .reduce((total, count) => total + count, 0);
      return {
        startedAt: state.startedAt,
        persistence,
        pageLoads: state.pageLoads,
        visitors: {
          unique: state.visitorKeys.size,
          totalPageLoads: state.pageLoads,
          today: serializeDayBucket(todayKey, getDayBucket(todayKey)),
          sinceStart: serializeDayBucket(startedDate, {
            pageLoads: state.pageLoads,
            visitorKeys: state.visitorKeys,
          }),
          recentDays,
          surfaceMeasurementStartedAt: state.pageSurfaceStartedAt,
          bySurface: buildPageSurfaceSnapshot({
            surfaceBuckets: state.pageSurfaceBuckets,
            surfacePathBuckets: state.pageSurfacePathBuckets,
            visitorKeysBySurface: state.visitorKeysBySurface,
            visitorKeysBySurfacePath: state.visitorKeysBySurfacePath,
          }),
          todayBySurface: buildPageSurfaceSnapshot({
            surfaceBuckets: getDayBucket(todayKey).surfaceBuckets,
            surfacePathBuckets: getDayBucket(todayKey).surfacePathBuckets,
            visitorKeysBySurface: getDayBucket(todayKey).visitorKeysBySurface,
            visitorKeysBySurfacePath: getDayBucket(todayKey).visitorKeysBySurfacePath,
          }),
        },
        trafficSources: {
          pageLoads: { ...state.sourceBuckets },
          today: { ...(getDayBucket(todayKey).sourceBuckets || {}) },
        },
        funnel: {
          events: { ...state.funnelEvents },
          bySource: Object.fromEntries(
            Object.entries(state.funnelEventsBySource).map(([source, events]) => [
              source,
              { ...events },
            ]),
          ),
          bySourceAndMode: structuredClone(state.funnelEventsBySourceAndMode),
          byMode: Object.fromEntries(
            Object.entries(state.funnelEventsByMode).map(([mode, events]) => [
              mode,
              { ...events },
            ]),
          ),
          byEntryPoint: Object.fromEntries(
            Object.entries(state.funnelEventsByEntryPoint).map(([entryPoint, events]) => [
              entryPoint,
              { ...events },
            ]),
          ),
          byClient: Object.fromEntries(
            Object.entries(state.funnelEventsByClient).map(([client, events]) => [
              client,
              { ...events },
            ]),
          ),
          byClientVersion: Object.fromEntries(
            Object.entries(state.funnelEventsByClientVersion).map(([clientVersion, events]) => [
              clientVersion,
              { ...events },
            ]),
          ),
          activeClientsByClient: countSetBuckets(state.funnelClientKeysByClient),
          activeClientsByClientVersion: countSetBuckets(state.funnelClientKeysByClientVersion),
          activeClientsByMode: countSetBuckets(state.funnelClientKeysByMode),
          targetOriginsByMode: countSetBuckets(state.funnelTargetOriginsByMode),
          registrationOutcomesByMode: serializeNestedBuckets(state.funnelRegistrationOutcomesByMode),
          targetKindsByMode: serializeNestedBuckets(state.funnelTargetKindsByMode),
          clientChannelsByMode: serializeNestedBuckets(state.funnelClientChannelsByMode),
          today: { ...(todayFunnelBucket.events || {}) },
          todayBySource: Object.fromEntries(
            Object.entries(todayFunnelBucket.sources || {}).map(([source, events]) => [
              source,
              { ...events },
            ]),
          ),
          todayByMode: Object.fromEntries(
            Object.entries(todayFunnelBucket.modes || {}).map(([mode, events]) => [
              mode,
              { ...events },
            ]),
          ),
          todayByEntryPoint: Object.fromEntries(
            Object.entries(todayFunnelBucket.entryPoints || {}).map(([entryPoint, events]) => [
              entryPoint,
              { ...events },
            ]),
          ),
          todayByClient: Object.fromEntries(
            Object.entries(todayFunnelBucket.clients || {}).map(([client, events]) => [
              client,
              { ...events },
            ]),
          ),
          todayByClientVersion: Object.fromEntries(
            Object.entries(todayFunnelBucket.clientVersions || {}).map(([clientVersion, events]) => [
              clientVersion,
              { ...events },
            ]),
          ),
          todayActiveClientsByClient: countSetBuckets(todayFunnelBucket.clientKeysByClient || {}),
          todayActiveClientsByClientVersion: countSetBuckets(todayFunnelBucket.clientKeysByClientVersion || {}),
          todayActiveClientsByMode: countSetBuckets(todayFunnelBucket.clientKeysByMode || {}),
          todayTargetOriginsByMode: countSetBuckets(todayFunnelBucket.targetOriginsByMode || {}),
          todayRegistrationOutcomesByMode: serializeNestedBuckets(todayFunnelBucket.registrationOutcomesByMode || {}),
          todayTargetKindsByMode: serializeNestedBuckets(todayFunnelBucket.targetKindsByMode || {}),
          todayClientChannelsByMode: serializeNestedBuckets(todayFunnelBucket.clientChannelsByMode || {}),
          recentDays: Object.entries(state.funnelDays)
            .sort(([left], [right]) => left.localeCompare(right))
            .slice(-14)
            .map(([date, bucket]) => ({
              date,
              events: { ...bucket.events },
              sources: Object.fromEntries(
                Object.entries(bucket.sources || {}).map(([source, events]) => [
                  source,
                  { ...events },
                ]),
              ),
              modes: Object.fromEntries(
                Object.entries(bucket.modes || {}).map(([mode, events]) => [
                  mode,
                  { ...events },
                ]),
              ),
              entryPoints: Object.fromEntries(
                Object.entries(bucket.entryPoints || {}).map(([entryPoint, events]) => [
                  entryPoint,
                  { ...events },
                ]),
              ),
              clients: Object.fromEntries(
                Object.entries(bucket.clients || {}).map(([client, events]) => [
                  client,
                  { ...events },
                ]),
              ),
              clientVersions: Object.fromEntries(
                Object.entries(bucket.clientVersions || {}).map(([clientVersion, events]) => [
                  clientVersion,
                  { ...events },
                ]),
              ),
              activeClientsByClient: countSetBuckets(bucket.clientKeysByClient || {}),
              activeClientsByClientVersion: countSetBuckets(bucket.clientKeysByClientVersion || {}),
              activeClientsByMode: countSetBuckets(bucket.clientKeysByMode || {}),
              targetOriginsByMode: countSetBuckets(bucket.targetOriginsByMode || {}),
              registrationOutcomesByMode: serializeNestedBuckets(bucket.registrationOutcomesByMode || {}),
              targetKindsByMode: serializeNestedBuckets(bucket.targetKindsByMode || {}),
              clientChannelsByMode: serializeNestedBuckets(bucket.clientChannelsByMode || {}),
            })),
          recent: [...state.recentFunnelEvents].reverse(),
        },
        clients: {
          identity: {
            clientAssertions: {
              semantics: "Forward-only counts of claimed client IDs and versions, not verified installs. Owner, session, and API-key authentication do not attest the calling application. Automation is separate. Historical claims cannot be reclassified from aggregate legacy buckets.",
              since: state.clientAssertionSince,
              selfReported: cloneAttributionBucket(state.clientAssertionBuckets.selfReported),
              automation: cloneAttributionBucket(state.clientAssertionBuckets.automation),
              today: {
                selfReported: cloneAttributionBucket(state.clientAssertionDays[todayKey]?.selfReported),
                automation: cloneAttributionBucket(state.clientAssertionDays[todayKey]?.automation),
              },
            },
            attribution: {
              semantics: "Legacy authentication provenance, not verified application identity or installs. Verified means the request passed authorization; caller-supplied client ID, version, and channel remain unverified claims. Use clientAssertions for forward-only identity claims.",
              verified: cloneAttributionBucket(state.clientAttributionBuckets.verified),
              unverified: cloneAttributionBucket(state.clientAttributionBuckets.unverified),
              automation: cloneAttributionBucket(state.clientAttributionBuckets.automation),
              today: {
                verified: cloneAttributionBucket(state.clientAttributionDays[todayKey]?.verified),
                unverified: cloneAttributionBucket(state.clientAttributionDays[todayKey]?.unverified),
                automation: cloneAttributionBucket(state.clientAttributionDays[todayKey]?.automation),
              },
            },
            scanRequestsByClient: { ...state.scanProductBuckets },
            scanRequestsByClientVersion: { ...state.scanProductVersionBuckets },
            backendEventsByClient: Object.fromEntries(
              Object.entries(state.funnelEventsByClient).map(([client, events]) => [
                client,
                { ...events },
              ]),
            ),
            backendEventsByClientVersion: Object.fromEntries(
              Object.entries(state.funnelEventsByClientVersion).map(([clientVersion, events]) => [
                clientVersion,
                { ...events },
              ]),
            ),
            activeBackendClientsByClient: countSetBuckets(state.funnelClientKeysByClient),
            activeBackendClientsByClientVersion: countSetBuckets(state.funnelClientKeysByClientVersion),
            todayBackendEventsByClient: Object.fromEntries(
              Object.entries(todayFunnelBucket.clients || {}).map(([client, events]) => [
                client,
                { ...events },
              ]),
            ),
            todayBackendEventsByClientVersion: Object.fromEntries(
              Object.entries(todayFunnelBucket.clientVersions || {}).map(([clientVersion, events]) => [
                clientVersion,
                { ...events },
              ]),
            ),
            todayActiveBackendClientsByClient: countSetBuckets(todayFunnelBucket.clientKeysByClient || {}),
            todayActiveBackendClientsByClientVersion: countSetBuckets(todayFunnelBucket.clientKeysByClientVersion || {}),
          },
          consumption: {
            backendApiEvents: clientConsumptionTotal,
            todayBackendApiEvents: todayClientConsumptionTotal,
            ...clientConsumptionEvents,
            today: todayClientConsumptionEvents,
            byMode: Object.fromEntries(
              Object.entries(state.funnelEventsByMode)
                .filter(([, events]) => (
                  events.monitoring_mobile_summary_read
                  || events.monitoring_attention_read
                  || events.monitoring_timeline_read
                  || events.monitoring_health_read
                  || events.monitoring_target_registered
                  || events.notification_device_registered
                  || events.notification_device_health_read
                  || events.notification_test_requested
                  || events.live_certificate_read
                  || events.live_certificate_failed
                  || events.cert_watchlist_summary_read
                  || events.share_card_read
                  || events.link_inspection_completed
                  || events.link_inspection_blocked
                  || events.link_inspection_failed
                ))
                .map(([mode, events]) => [
                  mode,
                  {
                    monitoringTargetRegistrations: events.monitoring_target_registered || 0,
                    monitoringAttentionReads: events.monitoring_attention_read || 0,
                    monitoringTimelineReads: events.monitoring_timeline_read || 0,
                    monitoringHealthReads: events.monitoring_health_read || 0,
                    monitoringMobileSummaryReads: events.monitoring_mobile_summary_read || 0,
                    notificationDeviceRegistrations: events.notification_device_registered || 0,
                    notificationDeviceHealthReads: events.notification_device_health_read || 0,
                    notificationTestRequests: events.notification_test_requested || 0,
                    liveCertificateReads: events.live_certificate_read || 0,
                    liveCertificateFailures: events.live_certificate_failed || 0,
                    certWatchlistSummaryReads: events.cert_watchlist_summary_read || 0,
                    shareCardReads: events.share_card_read || 0,
                    linkInspectionCompletions: events.link_inspection_completed || 0,
                    linkInspectionBlocks: events.link_inspection_blocked || 0,
                    linkInspectionFailures: events.link_inspection_failed || 0,
                  },
                ]),
            ),
            adoptionSignals: {
              monitoringRegistration: clientConsumptionEvents.monitoringTargetRegistrations > 0,
              monitoringAttention: clientConsumptionEvents.monitoringAttentionReads > 0,
              monitoringTimeline: clientConsumptionEvents.monitoringTimelineReads > 0,
              monitoringHealth: clientConsumptionEvents.monitoringHealthReads > 0,
              mobileMonitoring: clientConsumptionEvents.monitoringMobileSummaryReads > 0,
              pushRegistration: clientConsumptionEvents.notificationDeviceRegistrations > 0,
              notificationHealth: clientConsumptionEvents.notificationDeviceHealthReads > 0,
              certWatch: clientConsumptionEvents.liveCertificateReads > 0
                || clientConsumptionEvents.liveCertificateFailures > 0
                || clientConsumptionEvents.certWatchlistSummaryReads > 0,
              shareCards: clientConsumptionEvents.shareCardReads > 0,
              linkInspection: clientConsumptionEvents.linkInspectionCompletions > 0
                || clientConsumptionEvents.linkInspectionBlocks > 0
                || clientConsumptionEvents.linkInspectionFailures > 0,
            },
          },
        },
        growthLoop: buildGrowthLoopSnapshot({
          todayFunnelBucket,
          state,
        }),
        adoptionCohorts: buildAdoptionCohortSnapshot(state.cohortOwners),
        productPulse: buildProductPulseSnapshot({
          todayKey,
          todayClientConsumptionTotal,
          todayFunnelBucket,
          state,
        }),
        notifications: {
          delivery: {
            ...state.notificationDeliveries,
            skipped: { ...state.notificationDeliverySkipped },
            byChannel: Object.fromEntries(
              Object.entries(state.notificationDeliveryChannels).map(([channel, counters]) => [
                channel,
                { ...counters },
              ]),
            ),
            today: { ...(state.notificationDeliveryDays[todayKey] || {}) },
          },
        },
        scans: {
          requested: state.scansRequested,
          completed: state.scansCompleted,
          engagement: {
            sources: { ...state.scanSourceBuckets },
            channels: { ...state.scanChannelBuckets },
            clients: { ...state.scanProductBuckets },
            clientVersions: { ...state.scanProductVersionBuckets },
            uniqueRequesters: state.scanRequesterKeys.size,
            uniqueClients: state.scanClientKeys.size,
            uniqueTargets: state.scanTargetOrigins.size,
            today: serializeScanDayBucket(todayKey, todayScanBucket),
            recentDays: recentScanDays,
            repeatTargets: Object.entries(state.scanTargetBuckets)
              .sort(([, left], [, right]) => right - left)
              .slice(0, 10)
              .map(([target, count]) => ({ target, count })),
            recent: [...state.recentScans].reverse(),
          },
          fullReads: state.fullReads,
          limitedReads: state.limitedReads,
          quietMode: state.quietModeScans,
          timedOut: state.timedOutScans,
          limitedReadKinds: { ...state.limitedReadKinds },
          timing: {
            total: summarizeMetric(state.scanDurationsMs),
            core: summarizeMetric(state.coreDurationsMs),
            enrichment: summarizeMetric(state.enrichmentDurationsMs),
          },
        },
        failures: {
          classes: { ...state.failureClasses },
          recent: [...state.recentFailures].reverse(),
          authRejected: state.authRejected,
          requesterRateLimited: state.requesterRateLimited,
          targetRateLimited: state.targetRateLimited,
        },
      };
    },
  };
}

function serializeSetBuckets(buckets = {}) {
  return Object.fromEntries(
    Object.entries(buckets || {}).map(([key, values]) => [
      key,
      values instanceof Set ? [...values] : Array.isArray(values) ? values : [],
    ]),
  );
}

function serializeCohortOwners(owners = {}) {
  return Object.fromEntries(
    Object.entries(owners || {}).map(([key, owner]) => [
      key,
      sanitizeCohortOwner(owner),
    ]).filter(([, owner]) => owner),
  );
}

function hydrateCohortOwners(value = {}) {
  return Object.fromEntries(
    Object.entries(value || {}).map(([key, owner]) => [
      key,
      sanitizeCohortOwner(owner),
    ]).filter(([, owner]) => owner),
  );
}

function serializeNestedBuckets(buckets = {}) {
  return Object.fromEntries(
    Object.entries(buckets || {}).map(([key, values]) => [
      key,
      { ...(values || {}) },
    ]),
  );
}

function hydrateNestedBuckets(value = {}) {
  return Object.fromEntries(
    Object.entries(value || {}).map(([key, values]) => [
      key,
      { ...(values || {}) },
    ]),
  );
}

function hydrateAttributionBuckets(value = {}) {
  return value && typeof value === "object" ? structuredClone(value) : {};
}

function cloneAttributionBucket(value = {}) {
  const bucket = hydrateAttributionBuckets(value);
  return {
    eventsByClient: bucket.eventsByClient || {},
    eventsByClientVersion: bucket.eventsByClientVersion || {},
    scanRequestsByClient: bucket.scanRequestsByClient || {},
    scanRequestsByClientVersion: bucket.scanRequestsByClientVersion || {},
  };
}

function hydrateSetBuckets(value = {}) {
  return Object.fromEntries(
    Object.entries(value || {}).map(([key, values]) => [
      key,
      new Set(Array.isArray(values) ? values : []),
    ]),
  );
}

function safeTargetOrigin(value) {
  return typeof value === "string" && /^https?:\/\/[^/\s]+$/i.test(value);
}

function addUnique(values, value, maxValues = 20) {
  if (!value) {
    return;
  }
  if (!values.includes(value)) {
    values.push(value);
    values.sort();
  }
  if (values.length > maxValues) {
    values.splice(0, values.length - maxValues);
  }
}

function dateOnly(value) {
  const parsed = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return Date.UTC(parsed.getUTCFullYear(), parsed.getUTCMonth(), parsed.getUTCDate());
}

function weekKey(value) {
  const parsed = value instanceof Date ? new Date(value) : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  const day = parsed.getUTCDay() || 7;
  const monday = new Date(Date.UTC(parsed.getUTCFullYear(), parsed.getUTCMonth(), parsed.getUTCDate()));
  monday.setUTCDate(monday.getUTCDate() - day + 1);
  return monday.toISOString().slice(0, 10);
}

function isD1ToD7Return(firstSeenAt, currentDate) {
  const firstDay = dateOnly(firstSeenAt);
  const currentDay = dateOnly(currentDate);
  if (firstDay === null || currentDay === null) {
    return false;
  }
  const days = Math.floor((currentDay - firstDay) / 86_400_000);
  return days >= 1 && days <= 7;
}

function isWithinHours(startedAt, currentDate, hours) {
  const started = new Date(startedAt).getTime();
  const current = new Date(currentDate).getTime();
  if (!Number.isFinite(started) || !Number.isFinite(current)) return false;
  const elapsed = current - started;
  return elapsed >= 0 && elapsed <= hours * 3_600_000;
}

function nextWeekKey(value) {
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  parsed.setUTCDate(parsed.getUTCDate() + 7);
  return parsed.toISOString().slice(0, 10);
}

function rate(numerator, denominator) {
  if (!denominator) {
    return 0;
  }
  return Number(((numerator / denominator) * 100).toFixed(1));
}

function sanitizeCohortOwner(owner) {
  if (!owner || typeof owner !== "object") {
    return null;
  }
  const appId = sanitizeTelemetryText(owner.appId, 80);
  const ownerKey = sanitizeTelemetryText(owner.ownerKey, 80);
  const firstSeenAt = sanitizeTelemetryText(owner.firstSeenAt, 40);
  const firstSeenWeek = sanitizeTelemetryText(owner.firstSeenWeek || weekKey(firstSeenAt), 20);
  const client = normalizeClientId(owner.client);
  if (
    !appId ||
    !ownerKey ||
    !firstSeenAt ||
    !firstSeenWeek ||
    isInternalCohortClient(appId) ||
    isInternalCohortClient(client)
  ) {
    return null;
  }
  return {
    identityVersion: Number(owner.identityVersion) || 1,
    appId,
    ownerKey,
    firstSeenAt,
    firstSeenWeek,
    client,
    clientVersion: client ? normalizeClientVersion(owner.clientVersion) : null,
    clientChannel: normalizeClientChannel(owner.clientChannel),
    firstScanAt: sanitizeTelemetryText(owner.firstScanAt, 40),
    firstMonitoringTargetAt: sanitizeTelemetryText(owner.firstMonitoringTargetAt, 40),
    firstReturnAt: sanitizeTelemetryText(owner.firstReturnAt, 40),
    monitoringTargets: Array.isArray(owner.monitoringTargets)
      ? owner.monitoringTargets.map(sanitizeCohortTarget).filter(Boolean).slice(-100)
      : [],
    deliveredAlerts: Array.isArray(owner.deliveredAlerts)
      ? owner.deliveredAlerts.map(sanitizeCohortAlert).filter(Boolean).slice(-40)
      : [],
    activeWeeks: Array.isArray(owner.activeWeeks)
      ? [...new Set(owner.activeWeeks.map((week) => sanitizeTelemetryText(week, 20)).filter(Boolean))]
        .sort()
        .slice(-12)
      : [],
  };
}

function sanitizeCohortTarget(target) {
  if (!target || typeof target !== "object") return null;
  const targetKey = sanitizeTelemetryText(target.targetKey, 80);
  const registeredAt = sanitizeTelemetryText(target.registeredAt, 40);
  if (!targetKey || !registeredAt) return null;
  return {
    targetKey,
    registeredAt,
    removedAt: sanitizeTelemetryText(target.removedAt, 40),
  };
}

function sanitizeCohortAlert(alert) {
  if (!alert || typeof alert !== "object") return null;
  const deliveredAt = sanitizeTelemetryText(alert.deliveredAt, 40);
  if (!deliveredAt) return null;
  return {
    deliveredAt,
    engagedAt: sanitizeTelemetryText(alert.engagedAt, 40),
    channel: normalizeScanChannel(alert.channel),
  };
}

function isInternalCohortClient(value) {
  if (!value || typeof value !== "string") {
    return false;
  }
  const normalized = value.toLowerCase();
  return (
    normalized.includes("smoke") ||
    normalized.includes("test") ||
    normalized.includes("codex") ||
    normalized.includes("dast")
  );
}

function emptyCohortRow(appId, week) {
  return {
    appId,
    week,
    newOwners: 0,
    firstScanOwners: 0,
    firstMonitoringTargetOwners: 0,
    returnedWithin7DaysOwners: 0,
    firstScanRate: 0,
    firstMonitoringTargetRate: 0,
    returnedWithin7DaysRate: 0,
  };
}

function buildAdoptionCohortSnapshot(owners = {}) {
  const rows = {};
  const activeByAppWeek = {};
  const allOwnerRows = Object.values(owners || {})
    .map(sanitizeCohortOwner)
    .filter(Boolean);
  const ownerList = allOwnerRows
    .filter((owner) => owner.identityVersion === COHORT_IDENTITY_VERSION);
  const legacyOwnerAppRows = allOwnerRows.length - ownerList.length;
  const targetRetentionByApp = {};
  const alertEngagementByApp = {};

  for (const owner of allOwnerRows) {
    if (owner.identityVersion === COHORT_IDENTITY_VERSION) {
      const rowKey = `${owner.appId}:${owner.firstSeenWeek}`;
      rows[rowKey] ||= emptyCohortRow(owner.appId, owner.firstSeenWeek);
      rows[rowKey].newOwners += 1;
      if (owner.firstScanAt) rows[rowKey].firstScanOwners += 1;
      if (owner.firstMonitoringTargetAt) rows[rowKey].firstMonitoringTargetOwners += 1;
      if (owner.firstReturnAt) rows[rowKey].returnedWithin7DaysOwners += 1;

      for (const week of owner.activeWeeks || []) {
        const activeKey = `${owner.appId}:${week}`;
        activeByAppWeek[activeKey] ||= new Set();
        activeByAppWeek[activeKey].add(owner.ownerKey);
      }
    }

    if (owner.monitoringTargets?.length) {
      targetRetentionByApp[owner.appId] ||= {
        appId: owner.appId,
        activatedOwners: 0,
        checkpoints: {
          N1: { eligibleOwners: 0, retainedOwners: 0, retainedRate: 0 },
          N2: { eligibleOwners: 0, retainedOwners: 0, retainedRate: 0 },
          N4: { eligibleOwners: 0, retainedOwners: 0, retainedRate: 0 },
        },
      };
      const firstTargetAt = owner.monitoringTargets
        .map((target) => target.registeredAt)
        .sort()[0];
      targetRetentionByApp[owner.appId].activatedOwners += 1;
      for (const [label, weeks] of [["N1", 1], ["N2", 2], ["N4", 4]]) {
        const checkpoint = new Date(firstTargetAt).getTime() + weeks * 7 * 86_400_000;
        if (Date.now() < checkpoint) continue;
        const bucket = targetRetentionByApp[owner.appId].checkpoints[label];
        bucket.eligibleOwners += 1;
        if (owner.monitoringTargets.some((target) => (
          new Date(target.registeredAt).getTime() <= checkpoint
          && (!target.removedAt || new Date(target.removedAt).getTime() > checkpoint)
        ))) {
          bucket.retainedOwners += 1;
        }
      }
    }

    if (owner.deliveredAlerts?.length) {
      alertEngagementByApp[owner.appId] ||= {
        appId: owner.appId,
        deliveredAlerts: 0,
        engagedWithin48Hours: 0,
        engagementRate: 0,
      };
      alertEngagementByApp[owner.appId].deliveredAlerts += owner.deliveredAlerts.length;
      alertEngagementByApp[owner.appId].engagedWithin48Hours += owner.deliveredAlerts
        .filter((alert) => alert.engagedAt)
        .length;
    }
  }

  const weeklyByApp = Object.values(rows)
    .map((row) => ({
      ...row,
      firstScanRate: rate(row.firstScanOwners, row.newOwners),
      firstMonitoringTargetRate: rate(row.firstMonitoringTargetOwners, row.newOwners),
      returnedWithin7DaysRate: rate(row.returnedWithin7DaysOwners, row.newOwners),
    }))
    .sort((left, right) => (
      left.week.localeCompare(right.week) || left.appId.localeCompare(right.appId)
    ));

  const repeatWeekByApp = Object.entries(activeByAppWeek)
    .map(([key, ownersThisWeek]) => {
      const [appId, week] = key.split(":");
      const nextWeek = nextWeekKey(week);
      const ownersNextWeek = activeByAppWeek[`${appId}:${nextWeek}`] || new Set();
      const retainedOwners = [...ownersThisWeek].filter((ownerKey) => ownersNextWeek.has(ownerKey)).length;
      return {
        appId,
        week,
        activeOwners: ownersThisWeek.size,
        nextWeek,
        retainedNextWeekOwners: retainedOwners,
        retainedNextWeekRate: rate(retainedOwners, ownersThisWeek.size),
      };
    })
    .sort((left, right) => (
      left.week.localeCompare(right.week) || left.appId.localeCompare(right.appId)
    ));

  const totalsByApp = {};
  for (const row of weeklyByApp) {
    totalsByApp[row.appId] ||= {
      appId: row.appId,
      newOwners: 0,
      firstScanOwners: 0,
      firstMonitoringTargetOwners: 0,
      returnedWithin7DaysOwners: 0,
      firstScanRate: 0,
      firstMonitoringTargetRate: 0,
      returnedWithin7DaysRate: 0,
    };
    totalsByApp[row.appId].newOwners += row.newOwners;
    totalsByApp[row.appId].firstScanOwners += row.firstScanOwners;
    totalsByApp[row.appId].firstMonitoringTargetOwners += row.firstMonitoringTargetOwners;
    totalsByApp[row.appId].returnedWithin7DaysOwners += row.returnedWithin7DaysOwners;
  }
  for (const total of Object.values(totalsByApp)) {
    total.firstScanRate = rate(total.firstScanOwners, total.newOwners);
    total.firstMonitoringTargetRate = rate(total.firstMonitoringTargetOwners, total.newOwners);
    total.returnedWithin7DaysRate = rate(total.returnedWithin7DaysOwners, total.newOwners);
  }
  for (const summary of Object.values(targetRetentionByApp)) {
    for (const checkpoint of Object.values(summary.checkpoints)) {
      checkpoint.retainedRate = rate(checkpoint.retainedOwners, checkpoint.eligibleOwners);
    }
  }
  for (const summary of Object.values(alertEngagementByApp)) {
    summary.engagementRate = rate(summary.engagedWithin48Hours, summary.deliveredAlerts);
  }

  return {
    identityVersion: COHORT_IDENTITY_VERSION,
    privacy: "Aggregate owner/app rows only; owner keys are hashed internally and are not exposed.",
    limitations: [
      "Owner/app rows are not distinct-person counts and must not be presented as unique users.",
      "Anonymous and CLI scans are excluded from app activation because they cannot be safely joined to an authenticated app owner.",
      ...(legacyOwnerAppRows
        ? [`${legacyOwnerAppRows} legacy owner/app rows use incompatible identity semantics and are excluded from activation and repeat-rate cohorts.`]
        : []),
      ...(!ownerList.length
        ? ["No canonical owner/app cohort rows have been recorded since identity v2 was enabled."]
        : []),
    ],
    trackedOwnerAppRows: ownerList.length,
    legacyOwnerAppRows,
    weeklyByApp,
    repeatWeekByApp,
    targetRetentionByApp: Object.values(targetRetentionByApp)
      .sort((left, right) => left.appId.localeCompare(right.appId)),
    alertEngagementByApp: Object.values(alertEngagementByApp)
      .sort((left, right) => left.appId.localeCompare(right.appId)),
    totalsByApp: Object.fromEntries(
      Object.entries(totalsByApp).sort(([left], [right]) => left.localeCompare(right)),
    ),
  };
}

function sumBucketValues(bucket = {}) {
  return Object.values(bucket || {}).reduce((sum, count) => sum + Number(count || 0), 0);
}

function summarizeModeEvents(modes = {}) {
  return Object.fromEntries(
    Object.entries(modes || {})
      .map(([mode, events]) => [mode, { events: { ...(events || {}) }, total: sumBucketValues(events) }])
      .filter(([, summary]) => summary.total > 0)
      .sort(([, left], [, right]) => right.total - left.total),
  );
}

function recentMonitoringRegistrations(events = [], todayKey = null) {
  return events
    .filter((event) => event?.event === "monitoring_target_registered")
    .filter((event) => !todayKey || String(event.occurredAt || "").startsWith(todayKey))
    .slice(-20)
    .reverse()
    .map((event) => ({
      occurredAt: event.occurredAt,
      appId: event.mode,
      client: event.client,
      clientVersion: event.clientVersion,
      clientChannel: event.clientChannel,
      target: event.target,
      targetKind: event.targetKind,
      outcome: event.outcome,
    }));
}

function buildProductPulseSnapshot({
  todayKey,
  todayClientConsumptionTotal,
  todayFunnelBucket,
  state,
}) {
  return {
    today: {
      date: todayKey,
      backendApiEvents: todayClientConsumptionTotal,
      appEvents: summarizeModeEvents(todayFunnelBucket.modes || {}),
      activeOwnersByApp: countSetBuckets(todayFunnelBucket.clientKeysByMode || {}),
      uniqueTargetsByApp: countSetBuckets(todayFunnelBucket.targetOriginsByMode || {}),
      clientChannelsByApp: serializeNestedBuckets(todayFunnelBucket.clientChannelsByMode || {}),
      monitoringRegistrationOutcomesByApp: serializeNestedBuckets(todayFunnelBucket.registrationOutcomesByMode || {}),
      monitoringTargetKindsByApp: serializeNestedBuckets(todayFunnelBucket.targetKindsByMode || {}),
      recentMonitoringRegistrations: recentMonitoringRegistrations(state.recentFunnelEvents, todayKey),
    },
    total: {
      appEvents: summarizeModeEvents(state.funnelEventsByMode || {}),
      activeOwnersByApp: countSetBuckets(state.funnelClientKeysByMode || {}),
      uniqueTargetsByApp: countSetBuckets(state.funnelTargetOriginsByMode || {}),
      clientChannelsByApp: serializeNestedBuckets(state.funnelClientChannelsByMode || {}),
      monitoringRegistrationOutcomesByApp: serializeNestedBuckets(state.funnelRegistrationOutcomesByMode || {}),
      monitoringTargetKindsByApp: serializeNestedBuckets(state.funnelTargetKindsByMode || {}),
    },
  };
}

const GROWTH_LOOP_EVENTS = {
  handoff_started: "handoffsStarted",
  shared_report_viewed: "sharedReportViews",
  share_link_copied: "shareLinksCopied",
  link_result_shared: "linkResultsShared",
  share_card_read: "shareCardReads",
};

function summarizeGrowthLoopEvents(events = {}) {
  return Object.fromEntries(
    Object.entries(GROWTH_LOOP_EVENTS).map(([event, label]) => [
      label,
      Number(events?.[event] || 0),
    ]),
  );
}

function summarizeGrowthLoopBuckets(buckets = {}) {
  return Object.fromEntries(
    Object.entries(buckets || {})
      .map(([bucket, events]) => [bucket, summarizeGrowthLoopEvents(events)])
      .filter(([, summary]) => Object.values(summary).some((count) => count > 0)),
  );
}

function buildGrowthLoopSnapshot({ todayFunnelBucket, state }) {
  return {
    total: summarizeGrowthLoopEvents(state.funnelEvents || {}),
    today: summarizeGrowthLoopEvents(todayFunnelBucket.events || {}),
    todayBySource: summarizeGrowthLoopBuckets(todayFunnelBucket.sources || {}),
    todayByApp: summarizeGrowthLoopBuckets(todayFunnelBucket.modes || {}),
    todayByClient: summarizeGrowthLoopBuckets(todayFunnelBucket.clients || {}),
    totalByApp: summarizeGrowthLoopBuckets(state.funnelEventsByMode || {}),
    totalByClient: summarizeGrowthLoopBuckets(state.funnelEventsByClient || {}),
  };
}

function countSetBuckets(buckets = {}) {
  return Object.fromEntries(
    Object.entries(buckets || {}).map(([key, values]) => [
      key,
      values instanceof Set ? values.size : Array.isArray(values) ? values.length : 0,
    ]),
  );
}

function buildPageSurfaceSnapshot({
  surfaceBuckets = {},
  surfacePathBuckets = {},
  visitorKeysBySurface = {},
  visitorKeysBySurfacePath = {},
} = {}) {
  return Object.fromEntries(Object.entries(surfaceBuckets).map(([surface, pageLoads]) => {
    const pathPrefix = `${surface}:`;
    const paths = Object.fromEntries(Object.entries(surfacePathBuckets)
      .filter(([key]) => key.startsWith(pathPrefix))
      .map(([key, pathPageLoads]) => {
        const path = key.slice(pathPrefix.length);
        const visitors = visitorKeysBySurfacePath[key];
        return [path, {
          pageLoads: Number(pathPageLoads || 0),
          uniqueVisitors: visitors instanceof Set ? visitors.size : 0,
        }];
      }));
    const visitors = visitorKeysBySurface[surface];
    return [surface, {
      pageLoads: Number(pageLoads || 0),
      uniqueVisitors: visitors instanceof Set ? visitors.size : 0,
      paths,
    }];
  }));
}

function sanitizeTelemetryText(value, maxLength = 240) {
  if (typeof value !== "string") {
    return null;
  }
  const normalized = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!normalized) {
    return null;
  }
  return normalized.slice(0, maxLength);
}

function sanitizeRecentFailure(value) {
  if (!value || typeof value !== "object") {
    return null;
  }
  const failureClass = sanitizeTelemetryText(value.class || value.failureClass, 80);
  if (!failureClass) {
    return null;
  }
  const client = normalizeClientId(value.client);
  return {
    occurredAt: sanitizeTelemetryText(value.occurredAt, 40) || new Date().toISOString(),
    class: failureClass,
    target: sanitizeTelemetryText(targetForPrivacy(value.target), 240),
    message: sanitizeTelemetryText(value.message, 240),
    source: sanitizeTelemetryText(value.source, 80),
    client,
    clientVersion: client ? normalizeClientVersion(value.clientVersion) : null,
  };
}

function sanitizeRecentScan(value) {
  if (!value || typeof value !== "object") {
    return null;
  }
  const occurredAt = sanitizeTelemetryText(value.occurredAt, 40) || new Date().toISOString();
  const channel = normalizeScanChannel(value.channel);
  const source = normalizeTrafficSource(value.source);
  const client = normalizeClientId(value.client);
  const attribution = classifyClientAttribution({
    client,
    version: value.clientVersion,
    channel,
    authMode: value.clientAttribution === "verified" ? value.clientProvenance : null,
    serverInferred: value.clientProvenance === "server-inferred",
  });
  return {
    occurredAt,
    target: sanitizeTelemetryText(targetForPrivacy(value.target), 240),
    mode: sanitizeTelemetryText(value.mode, 40) || "standard",
    source,
    channel,
    requesterKey: sanitizeTelemetryText(value.requesterKey, 80),
    clientKey: sanitizeTelemetryText(value.clientKey, 80),
    client,
    clientVersion: client ? normalizeClientVersion(value.clientVersion) : null,
    clientAttribution: attribution.category,
    clientProvenance: attribution.provenance,
  };
}

function sanitizeTargetKind(value) {
  return value === "cert" || value === "posture" ? value : null;
}

function sanitizeOutcome(value) {
  return value === "created" || value === "updated" ? value : null;
}

function sanitizeLinkInspectionEntryPoint(value) {
  return ["share_extension", "browser_extension", "web_share_target", "shared_link", "qr", "paste", "manual", "unknown"].includes(value)
    ? value
    : "unknown";
}

const FUNNEL_EVENT_NAMES = new Set([
  "scan_started",
  "handoff_started",
  "scan_completed",
  "scan_failed",
  "report_viewed",
  "shared_report_viewed",
  "share_link_copied",
  "link_result_shared",
  "share_card_read",
  "export_clicked",
  "monitoring_saved",
  "monitoring_target_registered",
  "monitoring_attention_read",
  "monitoring_timeline_read",
  "monitoring_health_read",
  "monitoring_mobile_summary_read",
  "notification_device_registered",
  "notification_device_health_read",
  "notification_test_requested",
  "live_certificate_read",
  "live_certificate_failed",
  "cert_watchlist_summary_read",
  "link_inspection_started",
  "link_inspection_completed",
  "link_inspection_blocked",
  "link_inspection_failed",
  "link_share_created",
  "link_share_card_viewed",
  "link_share_recipient_recheck_started",
  "link_share_recipient_recheck_completed",
  "playground_action",
]);

function sanitizeFunnelEvent(value) {
  if (!value || typeof value !== "object") {
    return null;
  }
  const event = sanitizeTelemetryText(value.event, 80);
  if (!event || !FUNNEL_EVENT_NAMES.has(event)) {
    return null;
  }
  const client = normalizeClientId(value.client);
  const normalizedChannel = normalizeClientChannel(value.clientChannel);
  const suppliedAttribution = value.clientAttribution === "verified" ? "verified" : "unverified";
  const attribution = classifyClientAttribution({
    client,
    version: value.clientVersion,
    channel: normalizedChannel,
    authMode: suppliedAttribution === "verified" ? value.clientProvenance : null,
    serverInferred: value.clientProvenance === "server-inferred",
  });
  return {
    occurredAt: sanitizeTelemetryText(value.occurredAt, 40) || new Date().toISOString(),
    event,
    source: normalizeTrafficSource(value.source),
    target: sanitizeTelemetryText(targetForPrivacy(value.target), 160),
    scanId: sanitizeTelemetryText(value.scanId, 80),
    format: sanitizeTelemetryText(value.format, 40),
    mode: sanitizeTelemetryText(value.mode, 40),
    entryPoint: event.startsWith("link_inspection_")
      ? sanitizeLinkInspectionEntryPoint(value.entryPoint)
      : null,
    client,
    clientVersion: client ? normalizeClientVersion(value.clientVersion) : null,
    clientChannel: attribution.category === "automation" ? "automation" : normalizedChannel,
    clientAttribution: attribution.category,
    clientProvenance: attribution.provenance,
    targetKind: sanitizeTargetKind(value.targetKind),
    outcome: sanitizeOutcome(value.outcome),
  };
}

export function normalizeTrafficSource(source) {
  const value = String(source || "unknown").trim().toLowerCase();
  return /^[a-z0-9_:-]{1,40}$/.test(value) ? value : "unknown";
}

const PAGE_SURFACES = new Set(["acquisition_site", "scanner_app", "unknown"]);
const PAGE_PATHS = new Set([
  "home", "link_checker", "csp_builder", "csp_guide", "downloads",
  "mobile_bridge", "report", "other",
]);

export function normalizePageSurface(surface) {
  const value = String(surface || "unknown").trim().toLowerCase();
  return PAGE_SURFACES.has(value) ? value : "unknown";
}

export function normalizePagePath(path) {
  const value = String(path || "other").trim().toLowerCase();
  return PAGE_PATHS.has(value) ? value : "other";
}

export function classifyPageView(currentUrl = "") {
  try {
    const url = new URL(currentUrl);
    const hostname = url.hostname.toLowerCase();
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    if (hostname === "app.securl.online") {
      return {
        surface: "scanner_app",
        path: pathname.startsWith("/report") || pathname.startsWith("/scan") ? "report" : "home",
      };
    }
    if (hostname === "securl.online" || hostname === "www.securl.online") {
      let path = "other";
      if (pathname === "/") path = "home";
      else if (pathname === "/check-link") path = "link_checker";
      else if (pathname === "/tools/csp-builder") path = "csp_builder";
      else if (pathname.includes("csp")) path = "csp_guide";
      else if (pathname === "/downloads") path = "downloads";
      else if (pathname === "/m" || pathname.startsWith("/m/")) path = "mobile_bridge";
      return { surface: "acquisition_site", path };
    }
  } catch {
    // Invalid or absent URLs are retained only in fixed unknown buckets.
  }
  return { surface: "unknown", path: "other" };
}

export function normalizeScanChannel(channel) {
  const value = String(channel || "unknown").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "_");
  return /^[a-z0-9_-]{1,40}$/.test(value) ? value : "unknown";
}

export function classifyTrafficSource({ referrer = "", currentUrl = "" } = {}) {
  const explicitSource = readUtmSource(currentUrl);
  if (explicitSource) {
    return explicitSource;
  }

  const knownReferralSource = readKnownReferralSource(currentUrl);
  if (knownReferralSource) {
    return knownReferralSource;
  }

  if (!referrer) {
    return "direct";
  }

  let host = "";
  try {
    host = new URL(referrer).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "unknown";
  }

  if (!host || host === "securl.online" || host === "app.securl.online" || host.endsWith(".securl.online")) {
    return "internal";
  }
  if (host === "news.ycombinator.com" || host === "ycombinator.com") {
    return "hacker_news";
  }
  if (host === "reddit.com" || host.endsWith(".reddit.com")) {
    return "reddit";
  }
  if (host === "github.com" || host.endsWith(".github.com")) {
    return "github";
  }
  if (host === "google.com" || host.endsWith(".google.com")) {
    return "google";
  }
  if (host === "linkedin.com" || host.endsWith(".linkedin.com")) {
    return "linkedin";
  }
  if (host === "x.com" || host === "twitter.com" || host.endsWith(".twitter.com")) {
    return "social";
  }

  return "other_referrer";
}

function readUtmSource(currentUrl) {
  if (!currentUrl) {
    return null;
  }

  try {
    const url = new URL(currentUrl);
    const source = url.searchParams.get("utm_source");
    if (!source) {
      return null;
    }
    const normalized = normalizeTrafficSource(source.replace(/[^a-z0-9_-]/gi, "_"));
    return normalized === "unknown" ? null : `utm:${normalized}`;
  } catch {
    return null;
  }
}

function readKnownReferralSource(currentUrl) {
  if (!currentUrl) {
    return null;
  }

  try {
    const referral = new URL(currentUrl).searchParams.get("ref")?.trim().toLowerCase();
    return referral === "producthunt" ? "producthunt" : null;
  } catch {
    return null;
  }
}

export function classifyScanFailure(error) {
  const message = String(error?.message ?? error ?? "").toLowerCase();

  if (!message || message.includes("enter a url")) {
    return "invalid_target_empty";
  }
  if (message.includes("embedded credentials")) {
    return "invalid_target_credentials";
  }
  if (message.includes("localhost") || message.includes("private network") || message.includes("public ip")) {
    return "invalid_target_private";
  }
  if (message.includes("only http and https")) {
    return "invalid_target_protocol";
  }
  if (message.includes("resolve to a public ip")) {
    return "invalid_target_resolution";
  }

  return "scan_runtime_failure";
}
