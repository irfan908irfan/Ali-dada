
'use strict';

const assert = require('assert');
const crypto = require('crypto');

/**
 * AISecurity.js — AI Security Engine (Advisory / Read-Only)
 *
 * Core Principles:
 * 1. AI analyzes ONLY available Logs, Events, and Metrics (including AuditLog).
 * 2. Actual Security Enforcement is the responsibility of the backend's
 *    Authentication, Authorization, and Security Middleware.
 * 3. Strictly enforces non-mutation / non-enforcement boundaries:
 *    Read-Only Analysis, No Account Blocking, No Payment Cancellation,
 *    No Refund, No Payout Changes, No Order Changes, No Database Changes,
 *    No Automatic Security Actions, and No Destructive Notification Actions.
 */

const RISK_PRIORITY = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  INFO: 'INFO',
});

const PRIORITY_WEIGHT = Object.freeze({
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
});

const ALERT_CATEGORY = Object.freeze({
  SECURITY: 'SECURITY',
  SYSTEM: 'SYSTEM',
  PAYMENT: 'PAYMENT',
  ACCOUNT: 'ACCOUNT',
  ORDER: 'ORDER',
  DATABASE: 'DATABASE',
  API: 'API',
});

const ENFORCEMENT_RESPONSIBILITY = Object.freeze({
  sourceBasis: 'Available Logs, Events, and Metrics only',
  enforcementOwner: 'Backend Authentication, Authorization & Security Middleware',
  advisoryOnly: true,
});

const DEFAULT_RETENTION_POLICY = Object.freeze({
  maxAgeDays: 90,
  alertMaxAgeDays: 30,
  maxEventsPerStream: 5000,
  defaultPageSize: 100,
  maxPageSize: 500,
});

const SENSITIVE_KEY_REGEX =
  /(password|passwd|secret|token|mpin|pin|cvv|cvc|card|pan|cnic|iban|hash|auth|authorization|cookie|apikey|api_key|private_key|credential|salt)/i;

// ==================================================
// Pure, Deterministic, Side-Effect Free Utilities
// ==================================================

const Utils = {
  nowIso() {
    return new Date().toISOString();
  },

  normalizeTenantId(value) {
    if (typeof value !== 'string' || !value.trim()) return 'default-tenant';
    const cleaned = value
      .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '')
      .slice(0, 64);
    return cleaned || 'default-tenant';
  },

  toDate(val) {
    if (!val) return null;
    if (val instanceof Date) {
      return Number.isNaN(val.getTime()) ? null : val;
    }
    const d = new Date(val);
    return Number.isNaN(d.getTime()) ? null : d;
  },

  /**
   * Normalizes any valid timestamp/date into a standard UTC ISO-8601 string.
   * Returns null if unparseable or malformed.
   */
  normalizeUtcIso(val) {
    const d = this.toDate(val);
    return d ? d.toISOString() : null;
  },

  minutesDiff(a, b) {
    const da = this.toDate(a);
    const db = this.toDate(b);
    if (!da || !db) return Infinity;
    return Math.abs(da.getTime() - db.getTime()) / 60000;
  },

  groupBy(arr = [], keyFn) {
    const map = new Map();
    for (const item of arr) {
      const k = keyFn(item);
      if (k === undefined || k === null || k === '') continue;
      if (!map.has(k)) map.set(k, []);
      map.get(k).push(item);
    }
    return map;
  },

  highestPriority(priorities = []) {
    let best = RISK_PRIORITY.INFO;
    for (const p of priorities) {
      if ((PRIORITY_WEIGHT[p] || 0) > (PRIORITY_WEIGHT[best] || 0)) {
        best = p;
      }
    }
    return best;
  },

  /**
   * Strips/masks raw secrets, tokens, passwords, CVVs, PINs, card PANs, and credentials.
   */
  maskSecrets(input, depth = 0, seen = new WeakSet()) {
    if (input === null || input === undefined) return null;
    if (typeof input === 'string') {
      const trimmed = input.trim();
      if (/^bearer\s+[A-Za-z0-9\-._~+/]+=*$/i.test(trimmed)) {
        return 'Bearer [REDACTED]';
      }
      if (/(?:\d[ -]*?){13,19}/.test(trimmed) && !/^\d{4}-\d{2}-\d{2}/.test(trimmed)) {
        return '[REDACTED_CARD_OR_PAN]';
      }
      return trimmed.slice(0, 1000);
    }
    if (typeof input === 'number' || typeof input === 'boolean') return input;
    if (typeof input === 'bigint') return input.toString();
    if (input instanceof Date) return Number.isNaN(input.getTime()) ? null : input.toISOString();
    if (depth >= 8 || typeof input !== 'object') return '[TRUNCATED]';
    if (seen.has(input)) return '[CIRCULAR]';
    seen.add(input);

    if (Array.isArray(input)) {
      const out = input.slice(0, 100).map((v) => this.maskSecrets(v, depth + 1, seen));
      seen.delete(input);
      return out;
    }

    const out = {};
    for (const [k, v] of Object.entries(input)) {
      const cleanKey = String(k).slice(0, 80);
      if (SENSITIVE_KEY_REGEX.test(cleanKey)) {
        out[cleanKey] = '[REDACTED]';
      } else {
        out[cleanKey] = this.maskSecrets(v, depth + 1, seen);
      }
    }
    seen.delete(input);
    return out;
  },

  /**
   * Extracts safe, non-credential payment metadata only.
   */
  extractSafePaymentMetadata(item = {}) {
    const details = item?.metadata?.extra?.details || item?.details || {};
    const safeAmountMinor = Number.isFinite(Number(item.amountMinor ?? details.amountMinor))
      ? Number(item.amountMinor ?? details.amountMinor)
      : Number.isFinite(Number(item.amount ?? details.amount))
        ? Number(item.amount ?? details.amount)
        : 0;

    return {
      paymentId: item.paymentId || details.paymentId || item.id || null,
      orderId: item.orderId || details.orderId || null,
      refundId: item.refundId || details.refundId || null,
      payoutId: item.payoutId || details.payoutId || null,
      method: item.paymentMethod || details.paymentMethod || details.methodType || 'UNKNOWN',
      status: item.status || details.status || item.paymentStatus || 'UNKNOWN',
      gatewayStatus: item.gatewayStatus || details.gatewayStatus || null,
      currency: item.currency || details.currency || 'PKR',
      amountMinor: safeAmountMinor,
      maskedMobile: item.maskedMobile || details.maskedMobile || null,
      destinationChangedRecently: Boolean(
        item.destinationChangedRecently ?? details.destinationChangedRecently
      ),
      statusInconsistent: Boolean(item.statusInconsistent ?? details.statusInconsistent),
      unusual: Boolean(item.unusual ?? details.unusual),
      riskScore: Number.isFinite(Number(item.riskScore ?? details.riskScore))
        ? Number(item.riskScore ?? details.riskScore)
        : null,
    };
  },

  makeFinding({
    id,
    module,
    subSection,
    category = ALERT_CATEGORY.SECURITY,
    sourceStream = 'Logs/Events/Metrics',
    tenantId = 'default-tenant',
    title,
    priority = RISK_PRIORITY.LOW,
    confidence = 0.75,
    relatedEvents = [],
    entities = {},
    explanation = '',
    recommendations = [],
    recommendedSolution = '',
    middlewareAction = 'Delegate policy verification and any enforcement to Backend Authentication, Authorization & Security Middleware.',
    timestamp = null,
  }) {
    const recList = Array.isArray(recommendations)
      ? recommendations
      : [recommendations].filter(Boolean);
    const safeEntities = this.maskSecrets(entities);
    const normalizedTenant = this.normalizeTenantId(
      safeEntities?.tenantId || tenantId
    );
    if (safeEntities && typeof safeEntities === 'object' && !Array.isArray(safeEntities)) {
      safeEntities.tenantId = normalizedTenant;
    }

    return {
      id: id || `FND-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      module,
      subSection: subSection || module,
      category,
      sourceStream,
      tenantId: normalizedTenant,
      title,
      priority,
      confidence: Math.max(0, Math.min(1, Number(confidence) || 0.5)),
      relatedEvents: [...new Set((Array.isArray(relatedEvents) ? relatedEvents : []).filter(Boolean))],
      entities: safeEntities,
      explanation: this.maskSecrets(explanation),
      recommendations: recList.map((r) => this.maskSecrets(r)),
      recommendedSolution: this.maskSecrets(
        recommendedSolution || recList[0] || middlewareAction
      ),
      middlewareAction,
      analyzedFrom: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      detectedAt: this.normalizeUtcIso(timestamp) || this.nowIso(),
      advisoryOnly: true,
    };
  },
};

// ==================================================
// Security Boundaries (Strict Read-Only Guard)
// ==================================================

const SecurityBoundaries = Object.freeze({
  policy: Object.freeze({
    readOnlyAnalysis: true,
    noAccountBlocking: true,
    noPaymentCancellation: true,
    noRefund: true,
    noPayoutChanges: true,
    noOrderChanges: true,
    noDatabaseChanges: true,
    noAutomaticSecurityActions: true,
    noDestructiveNotifications: true,
    analysisInputScope: 'Available Logs, Events, and Metrics only',
    enforcementOwner: 'Backend Authentication, Authorization & Security Middleware',
    mode: 'ADVISORY_READ_ONLY',
  }),

  getBoundaries() {
    return { ...this.policy };
  },

  verifyNonEnforcementGuarantees() {
    return {
      readOnlyAnalysis: this.policy.readOnlyAnalysis === true,
      autoBlockDisabled: this.policy.noAccountBlocking === true,
      autoRefundDisabled: this.policy.noRefund === true,
      autoPayoutDisabled: this.policy.noPayoutChanges === true,
      autoPaymentCancelDisabled: this.policy.noPaymentCancellation === true,
      autoOrderChangeDisabled: this.policy.noOrderChanges === true,
      autoDbChangeDisabled: this.policy.noDatabaseChanges === true,
      autoSecurityActionDisabled: this.policy.noAutomaticSecurityActions === true,
      destructiveNotificationDisabled: this.policy.noDestructiveNotifications === true,
      advisoryOnly: true,
    };
  },

  assertAdvisoryOnly(requestedAction = '') {
    return {
      allowed: false,
      mode: this.policy.mode,
      requestedAction: Utils.maskSecrets(requestedAction),
      reason:
        'AISecurity performs read-only analysis on available logs, events, and metrics only. Actual security enforcement belongs to the backend Authentication, Authorization, and Security Middleware.',
      enforcedBy: this.policy.enforcementOwner,
      boundaries: this.getBoundaries(),
    };
  },
});

// ==================================================
// 1. Security Event Integration (AuditLog + Streams)
// ==================================================

class SecurityEventIntegration {
  constructor(config = {}) {
    this.auditLogSource = config.auditLogSource || config.AuditLog || null;
    this.retentionPolicy = {
      ...DEFAULT_RETENTION_POLICY,
      ...(config.retentionPolicy || {}),
    };
    this.sourceStatuses = {};
  }

  /**
   * Maps AuditLog schema fields into a normalized internal event object.
   */
  mapAuditLogRecord(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return null;
    }

    const sanitized = Utils.maskSecrets(raw);
    const meta = sanitized.metadata && typeof sanitized.metadata === 'object'
      ? sanitized.metadata
      : {};
    const extraDetails =
      meta.extra && meta.extra.details && typeof meta.extra.details === 'object'
        ? meta.extra.details
        : {};
    const extraTags =
      meta.extra && Array.isArray(meta.extra.tags) ? meta.extra.tags : [];
    const reqContext = meta.context && typeof meta.context === 'object' ? meta.context : {};

    const rawTs =
      sanitized.createdAt ||
      sanitized.timestamp ||
      extraDetails.timestamp ||
      null;
    const utcTimestamp = Utils.normalizeUtcIso(rawTs);

    const action = String(
      sanitized.action || sanitized.eventType || sanitized.type || ''
    )
      .trim()
      .toUpperCase();

    const actorId =
      sanitized.actorId !== undefined && sanitized.actorId !== null
        ? String(sanitized.actorId)
        : sanitized.userId || sanitized.accountId || 'SYSTEM';

    const tenantId = Utils.normalizeTenantId(
      sanitized.tenantId || extraDetails.tenantId || 'default-tenant'
    );

    const creatorId =
      sanitized.creatorId ||
      extraDetails.creatorId ||
      (sanitized.targetModel === 'Creator' ? sanitized.targetId : null) ||
      null;

    const targetModel = sanitized.targetModel || extraDetails.targetModel || 'System';
    const targetId = sanitized.targetId || extraDetails.targetId || null;

    const id =
      sanitized._id ||
      sanitized.id ||
      extraDetails.eventId ||
      crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            tenantId,
            actorId,
            action,
            targetModel,
            targetId: String(targetId || ''),
            ts: utcTimestamp || '',
          })
        )
        .digest('hex')
        .slice(0, 16);

    return {
      id,
      _id: sanitized._id || null,
      source: 'AUDIT_LOG',
      isAuditLog: true,
      tenantId,
      creatorId: creatorId ? String(creatorId) : null,
      actorId,
      userId: actorId,
      accountId: actorId,
      actorModel: sanitized.actorModel || null,
      actorRole: sanitized.actorRole || 'System',
      role: sanitized.actorRole || extraDetails.role || null,
      action,
      type: action,
      eventType: action,
      targetModel,
      targetId: targetId ? String(targetId) : null,
      ip: sanitized.ipAddress || sanitized.ip || extraDetails.ip || '',
      ipAddress: sanitized.ipAddress || sanitized.ip || '',
      userAgent: sanitized.userAgent || reqContext.client?.platform || '',
      route: reqContext.route || extraDetails.route || extraDetails.path || '',
      path: extraDetails.path || extraDetails.endpoint || reqContext.route || '',
      statusCode: extraDetails.statusCode ?? extraDetails.status ?? null,
      success:
        extraDetails.success !== undefined
          ? Boolean(extraDetails.success)
          : !/(FAILED|DENIED|ERROR|VIOLATION|REJECTED)/.test(action),
      reason: meta.reason || extraDetails.reason || '',
      changes: meta.changes || { before: null, after: null, fields: [] },
      tags: extraTags,
      details: extraDetails,
      timestamp: utcTimestamp,
      createdAt: utcTimestamp,
      raw: sanitized,
    };
  }

  /**
   * Enforces mandatory tenant scoping on AuditLog queries when tenantId is provided.
   */
  buildTenantScopedAuditQuery(baseQuery = {}, tenantId = null) {
    const query = { ...(baseQuery || {}) };
    if (tenantId) {
      query.tenantId = Utils.normalizeTenantId(tenantId);
    }
    return query;
  }

  async resolveAuditLogs(data = {}) {
    const collected = [];
    const tenantId = data.tenantId ? Utils.normalizeTenantId(data.tenantId) : null;
    const scopedQuery = this.buildTenantScopedAuditQuery(data.auditQuery, tenantId);

    if (Array.isArray(data.auditLogs)) collected.push(...data.auditLogs);
    if (Array.isArray(data.AuditLog)) collected.push(...data.AuditLog);

    const source =
      data.AuditLog && typeof data.AuditLog.find === 'function'
        ? data.AuditLog
        : data.AuditLog && typeof data.AuditLog.getLogs === 'function'
          ? data.AuditLog
          : this.auditLogSource;

    if (source) {
      try {
        if (typeof source.getLogs === 'function') {
          const res = await source.getLogs(scopedQuery);
          if (Array.isArray(res)) collected.push(...res);
        } else if (typeof source.find === 'function') {
          let cursor = source.find(scopedQuery);
          if (cursor && typeof cursor.sort === 'function') {
            cursor = cursor.sort({ createdAt: -1 });
          }
          const maxRows = Math.min(
            Number(data.limit) || this.retentionPolicy.maxEventsPerStream,
            this.retentionPolicy.maxEventsPerStream
          );
          if (cursor && typeof cursor.limit === 'function') {
            cursor = cursor.limit(maxRows);
          }
          if (cursor && typeof cursor.lean === 'function') {
            const res = await cursor.lean();
            if (Array.isArray(res)) collected.push(...res);
          } else if (cursor && typeof cursor.then === 'function') {
            const res = await cursor;
            if (Array.isArray(res)) collected.push(...res);
          } else if (Array.isArray(cursor)) {
            collected.push(...cursor);
          }
        }
      } catch (_err) {
        // Read-only fallback: use any inline arrays already provided
      }
    }

    const mapped = [];
    for (const item of collected) {
      const m = this.mapAuditLogRecord(item);
      if (!m) continue;
      if (tenantId && m.tenantId !== tenantId) {
        continue;
      }
      mapped.push(m);
    }

    return mapped;
  }

  /**
   * Normalizes a generic event/log item, verifies tenant & source attribution,
   * masks secrets, and converts timestamps to UTC ISO.
   */
  normalizeEventItem(item, defaultSource = 'EVENT_STREAM', expectedTenantId = null) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return null;
    }
    if (item.source === 'AUDIT_LOG' || item.isAuditLog === true) {
      const mapped = item.action && item.timestamp ? item : this.mapAuditLogRecord(item);
      if (!mapped) return null;
      if (expectedTenantId && mapped.tenantId !== expectedTenantId) return null;
      return mapped;
    }

    const clean = Utils.maskSecrets(item);
    const tenantId = Utils.normalizeTenantId(
      clean.tenantId || clean.details?.tenantId || expectedTenantId || 'default-tenant'
    );
    if (expectedTenantId && tenantId !== expectedTenantId) {
      return null;
    }

    const ts = Utils.normalizeUtcIso(clean.timestamp || clean.createdAt || clean.at);
    const action = String(clean.action || clean.type || clean.eventType || '')
      .trim()
      .toUpperCase();
    const source = String(clean.source || defaultSource).trim().toUpperCase();
    const actorId = clean.actorId || clean.userId || clean.accountId || null;

    const id =
      clean.id ||
      clean._id ||
      crypto
        .createHash('sha256')
        .update(
          JSON.stringify({
            source,
            tenantId,
            actorId: String(actorId || ''),
            action,
            ts: ts || '',
            endpoint: clean.path || clean.endpoint || '',
            paymentId: clean.paymentId || '',
            orderId: clean.orderId || '',
            payoutId: clean.payoutId || '',
            refundId: clean.refundId || '',
          })
        )
        .digest('hex')
        .slice(0, 16);

    return {
      ...clean,
      id,
      source,
      tenantId,
      actorId,
      action,
      type: clean.type || action,
      eventType: clean.eventType || action,
      timestamp: ts,
      createdAt: ts,
      sourceVerified: Boolean(source && tenantId),
    };
  }

  /**
   * Deduplicates events by deterministic signature while preserving order.
   */
  deduplicateEvents(events = []) {
    const seen = new Set();
    const unique = [];
    let duplicateCount = 0;

    for (const ev of events) {
      if (!ev || typeof ev !== 'object') continue;
      const sig = [
        ev.source || '',
        ev.tenantId || '',
        ev.action || ev.type || ev.eventType || '',
        ev.actorId || ev.userId || '',
        ev.paymentId || ev.orderId || ev.refundId || ev.payoutId || ev.path || ev.endpoint || '',
        ev.timestamp || '',
        ev.id || '',
      ].join('|');

      if (seen.has(sig)) {
        duplicateCount += 1;
      } else {
        seen.add(sig);
        unique.push(ev);
      }
    }

    return { unique, duplicateCount };
  }

  /**
   * Enforces security event retention policy (age + max event count per stream).
   */
  applyRetentionPolicy(events = [], now = new Date()) {
    const nowMs = Utils.toDate(now)?.getTime() || Date.now();
    const maxAgeMs = this.retentionPolicy.maxAgeDays * 24 * 60 * 60 * 1000;
    const maxItems = this.retentionPolicy.maxEventsPerStream;

    const retained = [];
    let expiredCount = 0;

    for (const ev of events) {
      const ts = Utils.toDate(ev.timestamp || ev.createdAt);
      if (ts && nowMs - ts.getTime() > maxAgeMs) {
        expiredCount += 1;
        continue;
      }
      retained.push(ev);
    }

    const sorted = [...retained].sort(
      (a, b) => (Utils.toDate(a.timestamp)?.getTime() || 0) - (Utils.toDate(b.timestamp)?.getTime() || 0)
    );

    const trimmed = sorted.length > maxItems ? sorted.slice(-maxItems) : sorted;
    return {
      events: trimmed,
      expiredCount,
      truncatedCount: Math.max(0, sorted.length - trimmed.length),
    };
  }

  /**
   * Paginates an array deterministically for large event windows.
   */
  paginateEvents(events = [], { page = 1, limit = null } = {}) {
    const safePage = Number.isSafeInteger(Number(page)) && Number(page) >= 1 ? Number(page) : 1;
    const requestedLimit =
      limit !== null && limit !== undefined
        ? Number(limit)
        : this.retentionPolicy.defaultPageSize;
    const safeLimit =
      Number.isSafeInteger(requestedLimit) && requestedLimit >= 1
        ? Math.min(requestedLimit, this.retentionPolicy.maxPageSize)
        : this.retentionPolicy.defaultPageSize;

    const total = events.length;
    const pages = Math.max(1, Math.ceil(total / safeLimit));
    const start = (safePage - 1) * safeLimit;
    const items = events.slice(start, start + safeLimit);

    return {
      items,
      pagination: {
        page: safePage,
        limit: safeLimit,
        total,
        pages,
        hasNextPage: safePage < pages,
      },
    };
  }

  /**
   * Reports explicit availability/missing status for each event stream.
   */
  computeSourceStatuses(data = {}, resolvedAuditLogs = [], integratedStreams = {}) {
    const checks = [
      ['auditLogs', resolvedAuditLogs.length > 0 || Boolean(data.AuditLog || this.auditLogSource)],
      ['loginSuccessEvents', integratedStreams.loginSuccessEvents.length > 0],
      ['failedLoginEvents', integratedStreams.failedLoginEvents.length > 0],
      ['passwordResetEvents', integratedStreams.passwordResetEvents.length > 0],
      ['roleChangeEvents', integratedStreams.roleChangeEvents.length > 0],
      ['accountStatusEvents', integratedStreams.accountStatusEvents.length > 0],
      ['apiAccessEvents', integratedStreams.apiAccessEvents.length > 0],
      ['rateLimitEvents', integratedStreams.rateLimitEvents.length > 0],
      ['paymentEvents', integratedStreams.paymentEvents.length > 0],
      ['refundEvents', integratedStreams.refundEvents.length > 0],
      ['payoutEvents', integratedStreams.payoutEvents.length > 0],
      ['orderEvents', integratedStreams.orderEvents.length > 0],
      ['webhookEvents', integratedStreams.webhookEvents.length > 0],
      ['errorLogs', integratedStreams.errorLogs.length > 0],
      ['backendMetrics', integratedStreams.backendMetrics.length > 0],
      ['apiMetrics', integratedStreams.apiMetrics.length > 0],
      ['databaseMetrics', integratedStreams.databaseMetrics.length > 0],
      ['serverMetrics', integratedStreams.serverMetrics.length > 0],
    ];

    const statuses = {};
    for (const [key, present] of checks) {
      statuses[key] = present
        ? { status: 'AVAILABLE', available: true }
        : {
            status: 'MISSING_SOURCE_OR_EMPTY',
            available: false,
            message: `No data available for stream "${key}" in current window.`,
          };
    }
    this.sourceStatuses = statuses;
    return statuses;
  }

  integrate(data = {}, resolvedAuditLogs = [], options = {}) {
    const expectedTenantId = data.tenantId ? Utils.normalizeTenantId(data.tenantId) : null;
    const rawLogs = Array.isArray(data.logs) ? data.logs : [];
    const rawEvents = Array.isArray(data.events) ? data.events : [];
    const rawMetrics = Array.isArray(data.metrics) ? data.metrics : [];

    const normalizedAuditLogs = resolvedAuditLogs
      .map((a) => this.mapAuditLogRecord(a))
      .filter((a) => a && (!expectedTenantId || a.tenantId === expectedTenantId));

    const extraAuditFromStreams = [...rawLogs, ...rawEvents]
      .filter(
        (item) =>
          item &&
          typeof item === 'object' &&
          (item.isAuditLog === true ||
            item.source === 'AUDIT_LOG' ||
            String(item.domain || item.category || '').toUpperCase() === 'AUDIT')
      )
      .map((item) => this.mapAuditLogRecord(item))
      .filter((a) => a && (!expectedTenantId || a.tenantId === expectedTenantId));

    const auditLogs = this.deduplicateEvents([
      ...normalizedAuditLogs,
      ...extraAuditFromStreams,
    ]).unique;

    const normLogs = rawLogs
      .map((l) => this.normalizeEventItem(l, 'LOG_STREAM', expectedTenantId))
      .filter(Boolean);
    const normEvents = rawEvents
      .map((e) => this.normalizeEventItem(e, 'EVENT_STREAM', expectedTenantId))
      .filter(Boolean);
    const normMetrics = rawMetrics
      .map((m) => this.normalizeEventItem(m, 'METRIC_STREAM', expectedTenantId))
      .filter(Boolean);

    const allItems = [...auditLogs, ...normEvents, ...normLogs];

    const authenticationLogs = this.deduplicateEvents([
      ...(data.authenticationLogs || [])
        .map((x) => this.normalizeEventItem(x, 'AUTH_LOG', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || item.targetModel || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          ['AUTH', 'AUTHENTICATION', 'LOGIN', 'PASSWORD', 'SESSION'].includes(d) ||
          item.source === 'AUTH_LOG' ||
          act.includes('LOGIN') ||
          act.includes('AUTH') ||
          act.includes('PASSWORD') ||
          act.includes('LOGOUT') ||
          act.includes('TOKEN')
        );
      }),
    ]).unique;

    const loginSuccessEvents = this.deduplicateEvents([
      ...(data.loginSuccessEvents || [])
        .map((x) => this.normalizeEventItem(x, 'LOGIN_EVENT', expectedTenantId))
        .filter(Boolean),
      ...authenticationLogs.filter((item) => {
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          item.success === true ||
          ['LOGIN_SUCCESS', 'AUTH_SUCCESS', 'CREATOR_LOGIN_SUCCESS', 'CUSTOMER_LOGIN_SUCCESS'].includes(
            act
          ) ||
          (act.includes('LOGIN') && !act.includes('FAILED') && item.success !== false)
        );
      }),
    ]).unique;

    const failedLoginEvents = this.deduplicateEvents([
      ...(data.failedLoginEvents || [])
        .map((x) => this.normalizeEventItem(x, 'FAILED_LOGIN_EVENT', expectedTenantId))
        .filter(Boolean),
      ...authenticationLogs.filter((item) => {
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          item.success === false ||
          act.includes('LOGIN_FAILED') ||
          act.includes('FAILED_LOGIN') ||
          act.includes('AUTH_FAILED') ||
          act.includes('INVALID_CREDENTIALS')
        );
      }),
    ]).unique;

    const loginEvents = this.deduplicateEvents([
      ...(data.loginEvents || [])
        .map((x) => this.normalizeEventItem(x, 'LOGIN_EVENT', expectedTenantId))
        .filter(Boolean),
      ...loginSuccessEvents,
      ...failedLoginEvents,
    ]).unique;

    const passwordResetEvents = this.deduplicateEvents([
      ...(data.passwordResetEvents || [])
        .map((x) => this.normalizeEventItem(x, 'PASSWORD_RESET_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          act.includes('PASSWORD_RESET') ||
          act.includes('FORGOT_PASSWORD') ||
          act.includes('RESET_PASSWORD')
        );
      }),
    ]).unique;

    const roleChangeEvents = this.deduplicateEvents([
      ...(data.roleChangeEvents || [])
        .map((x) => this.normalizeEventItem(x, 'ROLE_CHANGE_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          act.includes('ROLE') ||
          act.includes('PERMISSION') ||
          act.includes('ADMIN_CREATED') ||
          act.includes('CREATE_ADMIN') ||
          act.includes('REMOVE_ADMIN') ||
          Boolean(item.details?.newRole || item.details?.previousRole)
        );
      }),
    ]).unique;

    const accountStatusEvents = this.deduplicateEvents([
      ...(data.accountStatusEvents || [])
        .map((x) => this.normalizeEventItem(x, 'ACCOUNT_STATUS_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          act.includes('BLOCK') ||
          act.includes('UNBLOCK') ||
          act.includes('SUSPEND') ||
          act.includes('BAN') ||
          act.includes('VERIFY_CREATOR') ||
          act.includes('ACCOUNT_STATUS') ||
          item.targetModel === 'Creator' ||
          item.targetModel === 'Customer'
        );
      }),
    ]).unique;

    const accountEvents = this.deduplicateEvents([
      ...(data.accountEvents || [])
        .map((x) => this.normalizeEventItem(x, 'ACCOUNT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...passwordResetEvents,
      ...roleChangeEvents,
      ...accountStatusEvents,
    ]).unique;

    const apiAccessEvents = this.deduplicateEvents([
      ...(data.apiAccessEvents || [])
        .map((x) => this.normalizeEventItem(x, 'API_ACCESS_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.apiLogs || [])
        .map((x) => this.normalizeEventItem(x, 'API_ACCESS_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.apiRequests || [])
        .map((x) => this.normalizeEventItem(x, 'API_ACCESS_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'API' ||
          d === 'ACCESS' ||
          act.includes('API_ACCESS') ||
          act.includes('UNAUTHORIZED') ||
          act.includes('FORBIDDEN') ||
          act.includes('ACCESS_VIOLATION') ||
          Boolean(item.path || item.endpoint || item.route || item.statusCode)
        );
      }),
    ]).unique;

    const rateLimitEvents = this.deduplicateEvents([
      ...(data.rateLimitEvents || [])
        .map((x) => this.normalizeEventItem(x, 'RATE_LIMIT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.rateLimitStats || [])
        .map((x) => this.normalizeEventItem(x, 'RATE_LIMIT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const act = String(item.action || item.type || item.domain || '').toUpperCase();
        return (
          act.includes('RATE_LIMIT') ||
          act.includes('THROTTLE') ||
          Number(item.statusCode || item.status) === 429 ||
          item.limitedCount !== undefined
        );
      }),
    ]).unique;

    const paymentEvents = this.deduplicateEvents([
      ...(data.paymentEvents || [])
        .map((x) => this.normalizeEventItem(x, 'PAYMENT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.payments || [])
        .map((x) => this.normalizeEventItem(x, 'PAYMENT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'PAYMENT' ||
          act.includes('PAYMENT') ||
          Boolean(item.paymentId || item.details?.paymentId)
        );
      }),
    ]).unique;

    const refundEvents = this.deduplicateEvents([
      ...(data.refundEvents || [])
        .map((x) => this.normalizeEventItem(x, 'REFUND_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.refunds || [])
        .map((x) => this.normalizeEventItem(x, 'REFUND_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'REFUND' ||
          act.includes('REFUND') ||
          Boolean(item.refundId || item.details?.refundId)
        );
      }),
    ]).unique;

    const payoutEvents = this.deduplicateEvents([
      ...(data.payoutEvents || [])
        .map((x) => this.normalizeEventItem(x, 'PAYOUT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.payouts || [])
        .map((x) => this.normalizeEventItem(x, 'PAYOUT_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'PAYOUT' ||
          act.includes('PAYOUT') ||
          item.targetModel === 'Payout' ||
          Boolean(item.payoutId || item.details?.payoutId)
        );
      }),
    ]).unique;

    const orderEvents = this.deduplicateEvents([
      ...(data.orderEvents || [])
        .map((x) => this.normalizeEventItem(x, 'ORDER_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.orders || [])
        .map((x) => this.normalizeEventItem(x, 'ORDER_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'ORDER' ||
          item.targetModel === 'Order' ||
          act.includes('ORDER') ||
          Boolean(item.orderId || item.details?.orderId)
        );
      }),
    ]).unique;

    const webhookEvents = this.deduplicateEvents([
      ...(data.webhookEvents || [])
        .map((x) => this.normalizeEventItem(x, 'WEBHOOK_STREAM', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((item) => {
        const d = String(item.domain || item.category || '').toUpperCase();
        const act = String(item.action || item.type || '').toUpperCase();
        return (
          d === 'WEBHOOK' ||
          act.includes('WEBHOOK') ||
          item.signatureVerified !== undefined ||
          item.webhookVerified !== undefined
        );
      }),
    ]).unique;

    const financialRecords = this.deduplicateEvents([
      ...(data.financialRecords || [])
        .map((x) => this.normalizeEventItem(x, 'FINANCE_STREAM', expectedTenantId))
        .filter(Boolean),
      ...(data.ledgerEntries || [])
        .map((x) => this.normalizeEventItem(x, 'LEDGER_STREAM', expectedTenantId))
        .filter(Boolean),
      ...normMetrics.filter((m) =>
        ['FINANCE', 'FINANCIAL', 'LEDGER'].includes(String(m.domain || m.category || '').toUpperCase())
      ),
    ]).unique;

    const errorLogs = this.deduplicateEvents([
      ...(data.errorLogs || [])
        .map((x) => this.normalizeEventItem(x, 'ERROR_LOG', expectedTenantId))
        .filter(Boolean),
      ...(data.errors || [])
        .map((x) => this.normalizeEventItem(x, 'ERROR_LOG', expectedTenantId))
        .filter(Boolean),
      ...allItems.filter((l) => {
        const lvl = String(l.level || l.severity || '').toUpperCase();
        return ['ERROR', 'CRITICAL', 'FATAL'].includes(lvl) || Boolean(l.error);
      }),
    ]).unique;

    const backendMetrics = this.deduplicateEvents([
      ...(data.backendMetrics || [])
        .map((x) => this.normalizeEventItem(x, 'BACKEND_METRICS', expectedTenantId))
        .filter(Boolean),
      ...normMetrics.filter((m) =>
        ['BACKEND', 'SYSTEM', 'APP'].includes(String(m.domain || m.category || '').toUpperCase())
      ),
    ]).unique;

    const apiMetrics = this.deduplicateEvents([
      ...(data.apiMetrics || [])
        .map((x) => this.normalizeEventItem(x, 'API_METRICS', expectedTenantId))
        .filter(Boolean),
      ...normMetrics.filter(
        (m) =>
          ['API', 'RESPONSE_TIME'].includes(String(m.domain || m.category || '').toUpperCase()) ||
          m.p95Ms !== undefined ||
          m.avgMs !== undefined ||
          m.responseTimeMs !== undefined ||
          m.durationMs !== undefined ||
          m.errorRatePercent !== undefined
      ),
    ]).unique;

    const databaseMetrics = this.deduplicateEvents([
      ...(data.databaseMetrics || [])
        .map((x) => this.normalizeEventItem(x, 'DB_METRICS', expectedTenantId))
        .filter(Boolean),
      ...normMetrics.filter((m) =>
        ['DB', 'DATABASE'].includes(String(m.domain || m.category || '').toUpperCase())
      ),
    ]).unique;

    const serverMetrics = this.deduplicateEvents([
      ...(data.serverMetrics || [])
        .map((x) => this.normalizeEventItem(x, 'SERVER_METRICS', expectedTenantId))
        .filter(Boolean),
      ...normMetrics.filter(
        (m) =>
          ['SERVER', 'HOST', 'INFRA', 'SERVICE', 'AVAILABILITY'].includes(
            String(m.domain || m.category || '').toUpperCase()
          ) ||
          m.cpuPercent !== undefined ||
          m.memoryPercent !== undefined ||
          m.uptimePercent !== undefined
      ),
    ]).unique;

    const dbEntry = databaseMetrics[0] || {};
    const dbLogs = allItems.filter((i) =>
      ['DB', 'DATABASE'].includes(String(i.domain || i.category || i.targetModel || '').toUpperCase())
    );
    const databaseTelemetry = Utils.maskSecrets({
      ...(data.database || {}),
      tenantId: expectedTenantId || data.database?.tenantId || 'default-tenant',
      status: data.database?.status ?? dbEntry.status ?? dbLogs.find((l) => l.status)?.status,
      activeConnections: data.database?.activeConnections ?? dbEntry.activeConnections,
      maxConnections: data.database?.maxConnections ?? dbEntry.maxConnections,
      connectionErrors: data.database?.connectionErrors ?? dbEntry.connectionErrors,
      replicaLagMs: data.database?.replicaLagMs ?? dbEntry.replicaLagMs,
      slowQueries: [
        ...(data.database?.slowQueries || []),
        ...dbLogs.filter((l) => l.durationMs !== undefined || l.avgMs !== undefined),
        ...databaseMetrics.filter((m) => m.durationMs !== undefined || m.avgMs !== undefined),
      ],
      consistencyIssues: [
        ...(data.database?.consistencyIssues || []),
        ...dbLogs.filter((l) => l.consistencyIssue === true || l.dataConsistencyIssue === true),
      ],
      missingRecords: [
        ...(data.database?.missingRecords || []),
        ...(data.database?.missingData || []),
        ...dbLogs.filter(
          (l) => l.missingRecord === true || l.missingData === true || l.missingField !== undefined
        ),
      ],
      duplicateRecords: [
        ...(data.database?.duplicateRecords || []),
        ...dbLogs.filter((l) => l.duplicateRecord === true || l.duplicateCount !== undefined),
      ],
      dbErrors: [
        ...(data.database?.dbErrors || []),
        ...errorLogs.filter((e) =>
          ['DB', 'DATABASE'].includes(String(e.source || e.layer || e.domain || '').toUpperCase())
        ),
      ],
    });

    const availability =
      data.availability ||
      serverMetrics.find((m) => typeof m.uptimePercent === 'number') ||
      normMetrics.find((m) => typeof m.uptimePercent === 'number') ||
      null;

    const streams = {
      auditLogs,
      authenticationLogs,
      loginEvents,
      loginSuccessEvents,
      failedLoginEvents,
      passwordResetEvents,
      roleChangeEvents,
      accountStatusEvents,
      accountEvents,
      apiAccessEvents,
      rateLimitEvents,
      paymentEvents,
      refundEvents,
      payoutEvents,
      orderEvents,
      webhookEvents,
      financialRecords,
      errorLogs,
      backendMetrics,
      apiMetrics,
      databaseMetrics,
      serverMetrics,
      databaseTelemetry,
      availability,
    };

    const retentionSummary = {};
    for (const [key, val] of Object.entries(streams)) {
      if (Array.isArray(val)) {
        const ret = this.applyRetentionPolicy(val, options.now);
        streams[key] = ret.events;
        retentionSummary[key] = {
          expiredCount: ret.expiredCount,
          truncatedCount: ret.truncatedCount,
        };
      }
    }

    const sourceStatuses = this.computeSourceStatuses(data, resolvedAuditLogs, streams);

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      tenantScope: expectedTenantId || 'ALL_TENANTS',
      auditLogConnected: auditLogs.length > 0 || Boolean(data.AuditLog || this.auditLogSource),
      sourceStatuses,
      retentionSummary,
      streams,
    };
  }
}

// ==================================================
// 2. Account Security Advisor
// ==================================================

class AccountSecurityAdvisor {
  constructor(thresholds = {}) {
    this.thresholds = {
      failedLoginWindowMinutes: thresholds.failedLoginWindowMinutes ?? 15,
      failedLoginThreshold: thresholds.failedLoginThreshold ?? 3,
      unusualHourStart: thresholds.unusualHourStart ?? 2,
      unusualHourEnd: thresholds.unusualHourEnd ?? 4,
    };
  }

  analyzeRoleGroup(roleEvents = [], roleLabel, normalizedRole) {
    const analysisFindings = [];
    const unusualLoginDetection = [];
    const failedLoginPatterns = [];
    const roleEscalationAnomalies = [];
    const accountContextualChanges = [];
    const suspiciousAccountActivity = [];
    const recommendations = [];

    const byActor = Utils.groupBy(
      roleEvents,
      (e) => e.actorId || e.userId || e.accountId || null
    );

    for (const [actorId, evs] of byActor.entries()) {
      const sorted = [...evs].sort(
        (a, b) => (Utils.toDate(a.timestamp)?.getTime() || 0) - (Utils.toDate(b.timestamp)?.getTime() || 0)
      );

      const failures = sorted.filter(
        (e) =>
          e.success === false ||
          ['LOGIN_FAILED', 'AUTH_FAILED', 'FAILED_LOGIN', 'CREATOR_LOGIN_FAILED', 'CUSTOMER_LOGIN_FAILED'].includes(
            String(e.action || e.type || '').toUpperCase()
          )
      );

      const successes = sorted.filter(
        (e) =>
          e.success === true ||
          ['LOGIN_SUCCESS', 'AUTH_SUCCESS', 'CREATOR_LOGIN_SUCCESS', 'CUSTOMER_LOGIN_SUCCESS'].includes(
            String(e.action || e.type || '').toUpperCase()
          )
      );

      const countries = new Set(
        sorted.map((e) => e.country || e.geo?.country || e.details?.country).filter(Boolean)
      );
      const ips = new Set(sorted.map((e) => e.ip || e.ipAddress).filter(Boolean));
      const tenantId = Utils.normalizeTenantId(sorted[0]?.tenantId);

      const offHours = sorted.filter((e) => {
        const d = Utils.toDate(e.timestamp);
        if (!d) return false;
        const h = d.getUTCHours();
        return h >= this.thresholds.unusualHourStart && h <= this.thresholds.unusualHourEnd;
      });

      const successAfterFailures =
        failures.length >= this.thresholds.failedLoginThreshold &&
        successes.some((s) => {
          const ts = Utils.toDate(s.timestamp);
          const lastFail = failures[failures.length - 1];
          const tf = Utils.toDate(lastFail?.timestamp);
          return ts && tf && ts >= tf && Utils.minutesDiff(ts, tf) <= this.thresholds.failedLoginWindowMinutes;
        });

      const isSuper = normalizedRole === 'SUPERADMIN';
      const isPriv = ['SUPERADMIN', 'ADMIN', 'CREATOR'].includes(normalizedRole);

      analysisFindings.push(
        Utils.makeFinding({
          module: 'AccountSecurityAdvisor',
          subSection: `${roleLabel} Account Analysis`,
          category: ALERT_CATEGORY.ACCOUNT,
          sourceStream: 'Account Events / AuditLog / Auth Logs',
          tenantId,
          title: `${roleLabel} account analysis from logs/events for "${actorId}"`,
          priority:
            failures.length >= 5 || countries.size > 1
              ? isSuper
                ? RISK_PRIORITY.CRITICAL
                : RISK_PRIORITY.HIGH
              : isPriv
                ? RISK_PRIORITY.MEDIUM
                : RISK_PRIORITY.INFO,
          confidence: 0.85,
          relatedEvents: sorted.slice(-6).map((x) => x.id).filter(Boolean),
          entities: {
            accountId: actorId,
            role: normalizedRole,
            tenantId,
            eventCount: sorted.length,
            failedLoginCount: failures.length,
            ips: [...ips],
            countries: [...countries],
          },
          explanation: `Analyzed ${sorted.length} event(s)/log(s) for ${roleLabel} "${actorId}" (${failures.length} failed login(s), ${ips.size} IP(s), ${countries.size} country/countries).`,
          recommendations: [
            `Review ${roleLabel} account logs/events and enforce access/MFA policies via Backend Authentication & Authorization Middleware.`,
          ],
          timestamp: sorted[sorted.length - 1]?.timestamp,
        })
      );

      const hasCorroboratedUnusualLogin =
        successAfterFailures ||
        countries.size > 1 ||
        sorted.some((e) => e.unusualLogin === true || e.details?.unusualLogin === true);

      if (hasCorroboratedUnusualLogin) {
        unusualLoginDetection.push(
          Utils.makeFinding({
            module: 'AccountSecurityAdvisor',
            subSection: 'Unusual Login Detection',
            category: ALERT_CATEGORY.ACCOUNT,
            sourceStream: 'Login Events / Authentication Logs',
            tenantId,
            title: `Unusual login detected for ${roleLabel} "${actorId}"`,
            priority: isSuper || successAfterFailures || countries.size > 1 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.86,
            relatedEvents: sorted.slice(-6).map((x) => x.id).filter(Boolean),
            entities: {
              accountId: actorId,
              role: normalizedRole,
              tenantId,
              successAfterFailures,
              countries: [...countries],
              offHoursCount: offHours.length,
            },
            explanation: `Corroborated login anomaly for ${roleLabel} "${actorId}" (post-failure login: ${successAfterFailures}, countries: ${[...countries].join(', ') || 'N/A'}).`,
            recommendations: [
              'Inspect login event timestamps/IPs and let Backend Authentication Middleware verify session posture.',
            ],
            timestamp: sorted[sorted.length - 1]?.timestamp,
          })
        );
      }

      if (failures.length >= this.thresholds.failedLoginThreshold) {
        failedLoginPatterns.push(
          Utils.makeFinding({
            module: 'AccountSecurityAdvisor',
            subSection: 'Failed Login Patterns',
            category: ALERT_CATEGORY.ACCOUNT,
            sourceStream: 'Failed Login Events / Authentication Logs',
            tenantId,
            title: `Failed login pattern observed for ${roleLabel} "${actorId}" (${failures.length}x)`,
            priority: failures.length >= 6 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.89,
            relatedEvents: failures.map((x) => x.id).filter(Boolean),
            entities: {
              accountId: actorId,
              role: normalizedRole,
              tenantId,
              failedCount: failures.length,
              ips: [...new Set(failures.map((x) => x.ip || x.ipAddress).filter(Boolean))],
            },
            explanation: `Observed ${failures.length} failed login event(s) for ${roleLabel} "${actorId}" in available logs/events.`,
            recommendations: [
              'Review failed login source IPs and rely on Backend Authentication & Security Middleware for throttling.',
            ],
            timestamp: failures[failures.length - 1]?.timestamp,
          })
        );
      }

      const roleEventsForActor = sorted.filter((e) => {
        const act = String(e.action || e.type || '').toUpperCase();
        return act.includes('ROLE') || act.includes('PERMISSION') || act.includes('ADMIN');
      });
      if (roleEventsForActor.length > 0) {
        const escalationFlagged = roleEventsForActor.some((e) => {
          const newRole = String(e.details?.newRole || e.newRole || '').toUpperCase();
          const prevRole = String(e.details?.previousRole || e.previousRole || '').toUpperCase();
          const act = String(e.action || '').toUpperCase();
          return (
            newRole.includes('ADMIN') ||
            newRole.includes('SUPER') ||
            act.includes('ESCALAT') ||
            (prevRole === 'CUSTOMER' && newRole === 'CREATOR') ||
            e.details?.roleEscalationAnomaly === true
          );
        });
        if (escalationFlagged || isSuper) {
          roleEscalationAnomalies.push(
            Utils.makeFinding({
              module: 'AccountSecurityAdvisor',
              subSection: 'Role Escalation Anomalies',
              category: ALERT_CATEGORY.SECURITY,
              sourceStream: 'AuditLog / Role Change Events',
              tenantId,
              title: `Role/permission escalation indicator for "${actorId}"`,
              priority: RISK_PRIORITY.CRITICAL,
              confidence: 0.91,
              relatedEvents: roleEventsForActor.map((x) => x.id).filter(Boolean),
              entities: {
                accountId: actorId,
                role: normalizedRole,
                tenantId,
                actions: roleEventsForActor.map((x) => x.action),
              },
              explanation: `Role or privilege change event(s) detected for "${actorId}" in AuditLog/account events.`,
              recommendations: [
                'Verify RBAC approval trail in Backend Authorization Middleware without mutating roles from AI.',
              ],
              timestamp: roleEventsForActor[roleEventsForActor.length - 1]?.timestamp,
            })
          );
        }
      }

      const accountChanges = sorted.filter((e) => {
        const act = String(e.action || e.type || '').toUpperCase();
        return (
          act.includes('PASSWORD_RESET') ||
          act.includes('FORGOT_PASSWORD') ||
          act.includes('BLOCK') ||
          act.includes('UNBLOCK') ||
          act.includes('SUSPEND') ||
          act.includes('BAN') ||
          act.includes('STATUS') ||
          act.includes('PROFILE')
        );
      });
      if (accountChanges.length > 0) {
        const riskyContext =
          accountChanges.length >= 3 ||
          countries.size > 1 ||
          failures.length >= this.thresholds.failedLoginThreshold;
        accountContextualChanges.push(
          Utils.makeFinding({
            module: 'AccountSecurityAdvisor',
            subSection: 'Account Contextual Changes',
            category: ALERT_CATEGORY.ACCOUNT,
            sourceStream: 'Account Status / Password Reset / AuditLog',
            tenantId,
            title: `Contextual account change analysis for "${actorId}" (${accountChanges.length} change(s))`,
            priority: riskyContext ? RISK_PRIORITY.HIGH : RISK_PRIORITY.LOW,
            confidence: 0.83,
            relatedEvents: accountChanges.map((x) => x.id).filter(Boolean),
            entities: {
              accountId: actorId,
              role: normalizedRole,
              tenantId,
              changeCount: accountChanges.length,
              priorFailures: failures.length,
              countries: [...countries],
            },
            explanation: `Contextual review of ${accountChanges.length} account change(s) alongside ${failures.length} prior login failure(s) and ${countries.size} country/countries.`,
            recommendations: [
              'Correlate account changes with session/MFA logs in Backend Authentication Middleware.',
            ],
            timestamp: accountChanges[accountChanges.length - 1]?.timestamp,
          })
        );
      }

      if (
        ips.size >= 4 ||
        countries.size > 1 ||
        sorted.some((e) => e.suspicious === true || e.details?.suspicious === true)
      ) {
        suspiciousAccountActivity.push(
          Utils.makeFinding({
            module: 'AccountSecurityAdvisor',
            subSection: 'Suspicious Account Activity',
            category: ALERT_CATEGORY.ACCOUNT,
            sourceStream: 'Account Events / AuditLog',
            tenantId,
            title: `Suspicious account activity for ${roleLabel} "${actorId}"`,
            priority: isSuper || countries.size > 1 ? RISK_PRIORITY.CRITICAL : RISK_PRIORITY.HIGH,
            confidence: 0.86,
            relatedEvents: sorted.slice(-8).map((x) => x.id).filter(Boolean),
            entities: {
              accountId: actorId,
              role: normalizedRole,
              tenantId,
              ips: [...ips],
              countries: [...countries],
            },
            explanation: `Account/audit telemetry for ${roleLabel} "${actorId}" shows suspicious multi-IP/geo or flagged activity.`,
            recommendations: [
              'Audit account events/AuditLog and enforce step-up checks via Backend Authentication & Authorization Middleware.',
            ],
            timestamp: sorted[sorted.length - 1]?.timestamp,
          })
        );
      }

      recommendations.push(
        `Monitor ${roleLabel} "${actorId}" logs/events and keep enforcement inside Backend Authentication & Authorization Middleware.`
      );
    }

    return {
      analysisFindings,
      unusualLoginDetection,
      failedLoginPatterns,
      roleEscalationAnomalies,
      accountContextualChanges,
      suspiciousAccountActivity,
      recommendations,
    };
  }

  analyze(accountEvents = [], loginEvents = [], failedLoginEvents = []) {
    const combined = [...accountEvents, ...loginEvents, ...failedLoginEvents];
    const normalizeRole = (item) => {
      const r = String(
        item.role || item.accountRole || item.actorRole || item.details?.newRole || 'CUSTOMER'
      ).toUpperCase();
      if (r.includes('SUPER')) return 'SUPERADMIN';
      if (r.includes('ADMIN')) return 'ADMIN';
      if (r.includes('CREATOR') || r.includes('BRAND')) return 'CREATOR';
      return 'CUSTOMER';
    };

    const grouped = Utils.groupBy(combined, normalizeRole);

    const creator = this.analyzeRoleGroup(grouped.get('CREATOR') || [], 'Creator', 'CREATOR');
    const customer = this.analyzeRoleGroup(grouped.get('CUSTOMER') || [], 'Customer', 'CUSTOMER');
    const admin = this.analyzeRoleGroup(grouped.get('ADMIN') || [], 'Admin', 'ADMIN');
    const superAdmin = this.analyzeRoleGroup(grouped.get('SUPERADMIN') || [], 'SuperAdmin', 'SUPERADMIN');

    const creatorAccountAnalysis = creator.analysisFindings;
    const customerAccountAnalysis = customer.analysisFindings;
    const adminAccountAnalysis = admin.analysisFindings;
    const superAdminAccountAnalysis = superAdmin.analysisFindings;

    const unusualLoginDetection = [
      ...creator.unusualLoginDetection,
      ...customer.unusualLoginDetection,
      ...admin.unusualLoginDetection,
      ...superAdmin.unusualLoginDetection,
    ];

    const failedLoginPatterns = [
      ...creator.failedLoginPatterns,
      ...customer.failedLoginPatterns,
      ...admin.failedLoginPatterns,
      ...superAdmin.failedLoginPatterns,
    ];

    const roleEscalationAnomalies = [
      ...creator.roleEscalationAnomalies,
      ...customer.roleEscalationAnomalies,
      ...admin.roleEscalationAnomalies,
      ...superAdmin.roleEscalationAnomalies,
    ];

    const accountContextualChanges = [
      ...creator.accountContextualChanges,
      ...customer.accountContextualChanges,
      ...admin.accountContextualChanges,
      ...superAdmin.accountContextualChanges,
    ];

    const suspiciousAccountActivity = [
      ...creator.suspiciousAccountActivity,
      ...customer.suspiciousAccountActivity,
      ...admin.suspiciousAccountActivity,
      ...superAdmin.suspiciousAccountActivity,
    ];

    const findings = [
      ...creatorAccountAnalysis,
      ...customerAccountAnalysis,
      ...adminAccountAnalysis,
      ...superAdminAccountAnalysis,
      ...unusualLoginDetection,
      ...failedLoginPatterns,
      ...roleEscalationAnomalies,
      ...accountContextualChanges,
      ...suspiciousAccountActivity,
    ];

    const accountSecurityRecommendations = [
      ...new Set([
        ...creator.recommendations,
        ...customer.recommendations,
        ...admin.recommendations,
        ...superAdmin.recommendations,
        'Enforce MFA, RBAC, and session rules in Backend Authentication & Authorization Middleware without auto-blocking accounts.',
      ]),
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      creatorAccountAnalysis,
      customerAccountAnalysis,
      adminAccountAnalysis,
      superAdminAccountAnalysis,
      unusualLoginDetection,
      failedLoginPatterns,
      roleEscalationAnomalies,
      accountContextualChanges,
      suspiciousAccountActivity,
      accountSecurityRecommendations,
    };
  }
}

// ==================================================
// 3. Payment Security Advisor
// ==================================================

class PaymentSecurityAdvisor {
  analyze(paymentEvents = [], refundEvents = [], payoutEvents = [], financialRecords = []) {
    const paymentRecordsAnalysis = [];
    const paymentStatusAnalysis = [];
    const duplicatePaymentIndicators = [];
    const unusualPaymentActivity = [];
    const refundRecordsAnalysis = [];
    const payoutRecordsAnalysis = [];
    const financialRecordConsistency = [];

    const seenTxKeys = new Map();

    for (const p of paymentEvents) {
      const safeMeta = Utils.extractSafePaymentMetadata(p);
      const pId = safeMeta.paymentId;
      const status = String(safeMeta.status || 'UNKNOWN').toUpperCase();
      const amount = Number(safeMeta.amountMinor || 0);
      const tenantId = Utils.normalizeTenantId(p.tenantId || p.details?.tenantId);
      const userId = p.userId || p.customerId || p.details?.userId || p.details?.customerId || null;

      paymentRecordsAnalysis.push(
        Utils.makeFinding({
          module: 'PaymentSecurityAdvisor',
          subSection: 'Payment Records',
          category: ALERT_CATEGORY.PAYMENT,
          sourceStream: 'Payment Events / Logs',
          tenantId,
          title: `Payment record analyzed: "${pId || 'payment'}" (${status})`,
          priority: RISK_PRIORITY.INFO,
          confidence: 0.9,
          relatedEvents: [pId, p.id].filter(Boolean),
          entities: {
            paymentId: pId,
            orderId: safeMeta.orderId,
            userId,
            tenantId,
            amountMinor: amount,
            status,
            method: safeMeta.method,
          },
          explanation: `Analyzed safe payment metadata for "${pId || 'N/A'}" with amount ${amount} and status "${status}".`,
          recommendations: ['Verify payment logs and idempotency in backend middleware; never auto-cancel payments.'],
          timestamp: p.timestamp,
        })
      );

      if (
        (['PAID', 'CAPTURED', 'SUCCEEDED'].includes(status) &&
          safeMeta.gatewayStatus &&
          !['PAID', 'CAPTURED', 'SUCCEEDED', 'SETTLED'].includes(String(safeMeta.gatewayStatus).toUpperCase())) ||
        safeMeta.statusInconsistent
      ) {
        paymentStatusAnalysis.push(
          Utils.makeFinding({
            module: 'PaymentSecurityAdvisor',
            subSection: 'Payment Status',
            category: ALERT_CATEGORY.PAYMENT,
            sourceStream: 'Payment Events / Webhook Logs',
            tenantId,
            title: `Payment status mismatch on "${pId || 'payment'}" (${status} vs ${safeMeta.gatewayStatus || 'UNKNOWN'})`,
            priority: RISK_PRIORITY.HIGH,
            confidence: 0.9,
            relatedEvents: [pId, p.id].filter(Boolean),
            entities: {
              paymentId: pId,
              tenantId,
              appStatus: status,
              gatewayStatus: safeMeta.gatewayStatus,
              amountMinor: amount,
            },
            explanation: `Payment record "${pId || 'N/A'}" shows status "${status}" vs gateway status "${safeMeta.gatewayStatus || 'N/A'}" in available events/logs.`,
            recommendations: ['Inspect payment and webhook logs; do not auto-cancel or auto-refund.'],
            timestamp: p.timestamp,
          })
        );
      }

      const dupKey = `${tenantId}|${userId || 'anon'}|${safeMeta.orderId || ''}|${amount}`;
      if (seenTxKeys.has(dupKey)) {
        const prev = seenTxKeys.get(dupKey);
        if (Utils.minutesDiff(p.timestamp, prev.timestamp) <= 10) {
          duplicatePaymentIndicators.push(
            Utils.makeFinding({
              module: 'PaymentSecurityAdvisor',
              subSection: 'Duplicate Payment Indicators',
              category: ALERT_CATEGORY.PAYMENT,
              sourceStream: 'Payment Events / Logs',
              tenantId,
              title: `Duplicate payment indicator for amount ${amount}`,
              priority: RISK_PRIORITY.HIGH,
              confidence: 0.87,
              relatedEvents: [prev.id, p.id, pId].filter(Boolean),
              entities: {
                paymentId: pId,
                previousPaymentId: prev.paymentId || prev.id,
                orderId: safeMeta.orderId,
                userId,
                tenantId,
                amountMinor: amount,
              },
              explanation: `Payment events show matching amount (${amount}) for "${userId || 'N/A'}" within 10 minutes.`,
              recommendations: ['Check idempotency keys in backend middleware; do not trigger automatic refunds.'],
              timestamp: p.timestamp,
            })
          );
        }
      }
      seenTxKeys.set(dupKey, { ...p, paymentId: pId });

      if (amount >= 10000000 || (safeMeta.riskScore !== null && safeMeta.riskScore >= 0.8) || safeMeta.unusual) {
        unusualPaymentActivity.push(
          Utils.makeFinding({
            module: 'PaymentSecurityAdvisor',
            subSection: 'Unusual Payment Activity',
            category: ALERT_CATEGORY.PAYMENT,
            sourceStream: 'Payment Events / Metrics',
            tenantId,
            title: `Unusual payment activity on "${pId || 'payment'}" (${amount})`,
            priority: RISK_PRIORITY.HIGH,
            confidence: 0.84,
            relatedEvents: [pId, p.id].filter(Boolean),
            entities: {
              paymentId: pId,
              userId,
              tenantId,
              amountMinor: amount,
              riskScore: safeMeta.riskScore,
            },
            explanation: `Payment event "${pId || 'N/A'}" (${amount}) matched unusual payment criteria in logs/metrics.`,
            recommendations: ['Review payment event logs and enforce authorization in backend middleware.'],
            timestamp: p.timestamp,
          })
        );
      }
    }

    for (const r of refundEvents) {
      const safeMeta = Utils.extractSafePaymentMetadata(r);
      const details = r.details || {};
      const rId = safeMeta.refundId || pFallback(r);
      const rAmt = Number(safeMeta.amountMinor || details.refundAmount || 0);
      const origAmt = Number(r.originalPaymentAmount ?? details.originalPaymentAmount ?? rAmt);
      const tenantId = Utils.normalizeTenantId(r.tenantId || details.tenantId);

      if (
        rAmt > origAmt ||
        r.exceedsPayment === true ||
        details.exceedsPayment === true ||
        r.inconsistent === true ||
        details.inconsistent === true ||
        rAmt >= 5000000 ||
        safeMeta.unusual
      ) {
        refundRecordsAnalysis.push(
          Utils.makeFinding({
            module: 'PaymentSecurityAdvisor',
            subSection: 'Refund Records',
            category: ALERT_CATEGORY.PAYMENT,
            sourceStream: 'Refund Events / Logs',
            tenantId,
            title: `Refund record inconsistency/risk on "${rId || 'refund'}" (${rAmt})`,
            priority: rAmt > origAmt || r.inconsistent || details.inconsistent ? RISK_PRIORITY.CRITICAL : RISK_PRIORITY.MEDIUM,
            confidence: 0.89,
            relatedEvents: [rId, r.id, safeMeta.paymentId, safeMeta.orderId].filter(Boolean),
            entities: {
              refundId: rId,
              paymentId: safeMeta.paymentId,
              orderId: safeMeta.orderId,
              tenantId,
              refundAmountMinor: rAmt,
              originalPaymentAmountMinor: origAmt,
            },
            explanation: `Refund event/record "${rId || 'N/A'}" (${rAmt}) vs original payment (${origAmt}) flagged in available logs/events.`,
            recommendations: ['Audit refund authorization logs; never issue automatic refunds.'],
            timestamp: r.timestamp,
          })
        );
      }
    }

    for (const po of payoutEvents) {
      const safeMeta = Utils.extractSafePaymentMetadata(po);
      const details = po.details || {};
      const poId = safeMeta.payoutId || pFallback(po);
      const poAmt = Number(safeMeta.amountMinor || 0);
      const destChanged = Boolean(
        safeMeta.destinationChangedRecently ||
          details.destinationChanged ||
          String(po.action || '').toUpperCase().includes('DESTINATION')
      );
      const tenantId = Utils.normalizeTenantId(po.tenantId || details.tenantId);

      if (destChanged || poAmt >= 10000000 || safeMeta.unusual) {
        payoutRecordsAnalysis.push(
          Utils.makeFinding({
            module: 'PaymentSecurityAdvisor',
            subSection: 'Payout Records',
            category: ALERT_CATEGORY.PAYMENT,
            sourceStream: 'Payout Events / Logs',
            tenantId,
            title: `Payout destination/risk anomaly on "${poId || 'payout'}" (${poAmt})`,
            priority: destChanged ? RISK_PRIORITY.CRITICAL : RISK_PRIORITY.HIGH,
            confidence: 0.88,
            relatedEvents: [poId, po.id].filter(Boolean),
            entities: {
              payoutId: poId,
              recipientId: po.recipientId || po.creatorId || details.creatorId || null,
              tenantId,
              amountMinor: poAmt,
              destinationChangedRecently: destChanged,
            },
            explanation: `Payout event/record "${poId || 'N/A'}" (${poAmt}) flagged (destinationChanged: ${destChanged}) in available payout events/logs.`,
            recommendations: ['Verify payout destination change logs; never alter or execute payouts automatically.'],
            timestamp: po.timestamp,
          })
        );
      }
    }

    for (const rec of financialRecords) {
      const details = rec.details || {};
      const expected = Number(
        rec.expectedBalance ?? rec.calculatedBalance ?? details.expectedBalance ?? NaN
      );
      const actual = Number(
        rec.actualBalance ?? rec.recordedBalance ?? details.actualBalance ?? NaN
      );
      const tenantId = Utils.normalizeTenantId(rec.tenantId || details.tenantId);

      if (
        rec.inconsistent === true ||
        details.inconsistent === true ||
        (!Number.isNaN(expected) && !Number.isNaN(actual) && Math.abs(expected - actual) > 0.001)
      ) {
        financialRecordConsistency.push(
          Utils.makeFinding({
            module: 'PaymentSecurityAdvisor',
            subSection: 'Financial Record Consistency',
            category: ALERT_CATEGORY.PAYMENT,
            sourceStream: 'Financial Metrics / Ledger Logs',
            tenantId,
            title: `Financial ledger reconciliation anomaly on "${rec.id || rec.accountId || details.creatorId || 'record'}"`,
            priority: RISK_PRIORITY.CRITICAL,
            confidence: 0.95,
            relatedEvents: [rec.id].filter(Boolean),
            entities: {
              recordId: rec.id || null,
              creatorId: rec.creatorId || details.creatorId || null,
              tenantId,
              expectedBalance: expected,
              actualBalance: actual,
              diff:
                !Number.isNaN(expected) && !Number.isNaN(actual)
                  ? Number((actual - expected).toFixed(2))
                  : null,
            },
            explanation: `Financial ledger/telemetry shows recorded balance (${actual}) vs expected balance (${expected}).`,
            recommendations: [
              'Reconcile financial logs/metrics in read-only mode; never modify database/financial records automatically.',
            ],
            timestamp: rec.timestamp,
          })
        );
      }
    }

    const findings = [
      ...paymentRecordsAnalysis,
      ...paymentStatusAnalysis,
      ...duplicatePaymentIndicators,
      ...unusualPaymentActivity,
      ...refundRecordsAnalysis,
      ...payoutRecordsAnalysis,
      ...financialRecordConsistency,
    ];

    const paymentRiskReports = {
      generatedAt: Utils.nowIso(),
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      totalPaymentEventsAnalyzed: paymentEvents.length,
      totalRefundEventsAnalyzed: refundEvents.length,
      totalPayoutEventsAnalyzed: payoutEvents.length,
      totalFinancialRecordsAnalyzed: financialRecords.length,
      findingCount: findings.length,
      highestPriority: Utils.highestPriority(findings.map((f) => f.priority)),
      breakdownCounts: {
        paymentRecords: paymentRecordsAnalysis.length,
        paymentStatus: paymentStatusAnalysis.length,
        duplicatePaymentIndicators: duplicatePaymentIndicators.length,
        unusualPaymentActivity: unusualPaymentActivity.length,
        refundRecords: refundRecordsAnalysis.length,
        payoutRecords: payoutRecordsAnalysis.length,
        financialRecordConsistency: financialRecordConsistency.length,
      },
    };

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      paymentRecordsAnalysis,
      paymentStatusAnalysis,
      duplicatePaymentIndicators,
      unusualPaymentActivity,
      refundRecordsAnalysis,
      payoutRecordsAnalysis,
      financialRecordConsistency,
      paymentRiskReports,
    };
  }
}

function pFallback(item) {
  return item?.id || item?._id || null;
}

// ==================================================
// 4. Order Security Advisor
// ==================================================

class OrderSecurityAdvisor {
  analyze(orderEvents = [], refundEvents = []) {
    const orderActivity = [];
    const repeatedOrderPatterns = [];
    const unusualOrderActivity = [];
    const orderStatusInconsistency = [];
    const refundOrderMismatch = [];
    const suspiciousOrderIndicators = [];

    const byUser = Utils.groupBy(
      orderEvents,
      (o) => o.userId || o.customerId || o.details?.customerId || null
    );

    for (const [userId, userOrders] of byUser.entries()) {
      const sorted = [...userOrders].sort(
        (a, b) => (Utils.toDate(a.timestamp)?.getTime() || 0) - (Utils.toDate(b.timestamp)?.getTime() || 0)
      );
      const amounts = sorted.map((o) => Number(o.total ?? o.amount ?? o.details?.totalAmount ?? 0));
      const avgTotal = amounts.reduce((acc, v) => acc + v, 0) / Math.max(1, sorted.length);
      const tenantId = Utils.normalizeTenantId(sorted[0]?.tenantId || sorted[0]?.details?.tenantId);

      orderActivity.push(
        Utils.makeFinding({
          module: 'OrderSecurityAdvisor',
          subSection: 'Order Activity',
          category: ALERT_CATEGORY.ORDER,
          sourceStream: 'Order Events / Logs',
          tenantId,
          title: `Order activity analyzed for "${userId}" (${sorted.length} event(s))`,
          priority: RISK_PRIORITY.INFO,
          confidence: 0.85,
          relatedEvents: sorted.slice(-5).map((x) => x.id || x.orderId).filter(Boolean),
          entities: {
            userId,
            tenantId,
            orderCount: sorted.length,
            averageAmount: Number(avgTotal.toFixed(2)),
          },
          explanation: `Analyzed ${sorted.length} order event(s)/log(s) for "${userId}" with average order amount ${avgTotal.toFixed(2)}.`,
          recommendations: ['Review order event logs; enforce order rules in backend middleware without auto-modifying orders.'],
          timestamp: sorted[sorted.length - 1]?.timestamp,
        })
      );

      for (let i = 0; i < sorted.length; i++) {
        const recent = sorted.filter(
          (x) => Utils.minutesDiff(x.timestamp, sorted[i].timestamp) <= 10
        );
        if (recent.length >= 5) {
          repeatedOrderPatterns.push(
            Utils.makeFinding({
              module: 'OrderSecurityAdvisor',
              subSection: 'Repeated Order Patterns',
              category: ALERT_CATEGORY.ORDER,
              sourceStream: 'Order Events / Logs',
              tenantId,
              title: `Repeated order pattern by "${userId}" (${recent.length} in 10m)`,
              priority: RISK_PRIORITY.MEDIUM,
              confidence: 0.82,
              relatedEvents: recent.map((x) => x.id || x.orderId).filter(Boolean),
              entities: { userId, tenantId, attemptCount: recent.length },
              explanation: `Order events/logs show ${recent.length} order events for "${userId}" within 10 minutes.`,
              recommendations: ['Check rate limit and auth logs; never modify orders automatically.'],
              timestamp: recent[recent.length - 1]?.timestamp,
            })
          );
          break;
        }
      }

      for (const o of sorted) {
        const details = o.details || {};
        const total = Number(o.total ?? o.amount ?? details.totalAmount ?? 0);
        const oId = o.orderId || details.orderId || o.id;

        if (
          (sorted.length >= 3 && total > avgTotal * 5 && total > 1000000) ||
          o.unusualPattern === true ||
          o.unusual === true ||
          details.unusualOrder === true
        ) {
          unusualOrderActivity.push(
            Utils.makeFinding({
              module: 'OrderSecurityAdvisor',
              subSection: 'Unusual Order Activity',
              category: ALERT_CATEGORY.ORDER,
              sourceStream: 'Order Events / Logs',
              tenantId,
              title: `Unusual order pattern on "${oId}" for "${userId}"`,
              priority: RISK_PRIORITY.MEDIUM,
              confidence: 0.8,
              relatedEvents: [oId, o.id].filter(Boolean),
              entities: {
                orderId: oId,
                userId,
                tenantId,
                orderTotal: total,
                userAverage: Number(avgTotal.toFixed(2)),
              },
              explanation: `Order event "${oId}" (${total}) deviates significantly from user "${userId}"'s average (${avgTotal.toFixed(2)}).`,
              recommendations: ['Inspect order and payment event logs; do not modify orders automatically.'],
              timestamp: o.timestamp,
            })
          );
        }

        const oStatus = String(o.status || o.orderStatus || details.orderStatus || '').toUpperCase();
        const pStatus = String(o.paymentStatus || details.paymentStatus || '').toUpperCase();
        if (
          (['FULFILLED', 'SHIPPED', 'DELIVERED', 'COMPLETED'].includes(oStatus) &&
            ['FAILED', 'UNPAID', 'REFUNDED', 'CANCELLED'].includes(pStatus)) ||
          (['CANCELLED', 'REFUNDED'].includes(oStatus) &&
            ['PAID', 'CAPTURED'].includes(pStatus) &&
            !o.refunded) ||
          o.statusInconsistent === true ||
          details.statusInconsistent === true
        ) {
          orderStatusInconsistency.push(
            Utils.makeFinding({
              module: 'OrderSecurityAdvisor',
              subSection: 'Order Status Inconsistency',
              category: ALERT_CATEGORY.ORDER,
              sourceStream: 'Order Events / Payment Events',
              tenantId,
              title: `Order vs. payment status inconsistency on "${oId}"`,
              priority: RISK_PRIORITY.HIGH,
              confidence: 0.9,
              relatedEvents: [oId, o.id].filter(Boolean),
              entities: {
                orderId: oId,
                userId,
                tenantId,
                orderStatus: oStatus,
                paymentStatus: pStatus,
              },
              explanation: `Order "${oId}" shows order status "${oStatus}" with payment status "${pStatus}" in available events/logs.`,
              recommendations: ['Review order and payment state transition logs; never change orders automatically.'],
              timestamp: o.timestamp,
            })
          );
        }

        if (
          o.suspicious === true ||
          details.suspicious === true ||
          Number(o.fraudScore ?? details.fraudScore ?? 0) >= 0.75
        ) {
          suspiciousOrderIndicators.push(
            Utils.makeFinding({
              module: 'OrderSecurityAdvisor',
              subSection: 'Suspicious Order Indicators',
              category: ALERT_CATEGORY.ORDER,
              sourceStream: 'Order Events / Logs',
              tenantId,
              title: `Suspicious order indicator on "${oId}"`,
              priority: RISK_PRIORITY.HIGH,
              confidence: 0.85,
              relatedEvents: [oId, o.id].filter(Boolean),
              entities: {
                orderId: oId,
                userId,
                tenantId,
                fraudScore: o.fraudScore ?? details.fraudScore ?? null,
              },
              explanation: `Order event "${oId}" triggered suspicious order indicators in logs/events.`,
              recommendations: ['Review order events and session/auth logs; let backend middleware enforce rules.'],
              timestamp: o.timestamp,
            })
          );
        }
      }
    }

    const ordersById = new Map();
    for (const o of orderEvents) {
      const oid = String(o.orderId || o.details?.orderId || o.id || '');
      if (oid) ordersById.set(oid, o);
    }

    for (const r of refundEvents) {
      const details = r.details || {};
      const oid = String(r.orderId || details.orderId || '');
      const rAmt = Number(r.amountMinor ?? r.amount ?? details.refundAmount ?? 0);
      const matchedOrder = oid ? ordersById.get(oid) : null;
      const orderTotal = matchedOrder
        ? Number(matchedOrder.total ?? matchedOrder.amount ?? matchedOrder.details?.totalAmount ?? 0)
        : null;
      const orderStatus = matchedOrder
        ? String(matchedOrder.status || matchedOrder.orderStatus || '').toUpperCase()
        : '';

      const isMismatch =
        r.orderMismatch === true ||
        details.orderMismatch === true ||
        (matchedOrder && orderTotal !== null && rAmt > orderTotal) ||
        (matchedOrder && ['CANCELLED', 'PENDING'].includes(orderStatus) && rAmt > 0) ||
        (oid && !matchedOrder && r.requireKnownOrder === true);

      if (isMismatch) {
        const tenantId = Utils.normalizeTenantId(r.tenantId || details.tenantId);
        refundOrderMismatch.push(
          Utils.makeFinding({
            module: 'OrderSecurityAdvisor',
            subSection: 'Refund/Order Mismatch',
            category: ALERT_CATEGORY.ORDER,
            sourceStream: 'Refund Events / Order Events',
            tenantId,
            title: `Refund/order mismatch on order "${oid || 'unknown'}"`,
            priority: RISK_PRIORITY.HIGH,
            confidence: 0.88,
            relatedEvents: [r.id, r.refundId, oid].filter(Boolean),
            entities: {
              orderId: oid || null,
              refundId: r.refundId || r.id || null,
              tenantId,
              refundAmount: rAmt,
              orderTotal,
              orderStatus: orderStatus || 'UNKNOWN',
            },
            explanation: `Refund amount (${rAmt}) or state on order "${oid || 'N/A'}" mismatches order telemetry (total: ${orderTotal ?? 'N/A'}, status: ${orderStatus || 'N/A'}).`,
            recommendations: ['Audit refund and order records in read-only mode; never modify orders or trigger refunds automatically.'],
            timestamp: r.timestamp,
          })
        );
      }
    }

    const findings = [
      ...orderActivity,
      ...repeatedOrderPatterns,
      ...unusualOrderActivity,
      ...orderStatusInconsistency,
      ...refundOrderMismatch,
      ...suspiciousOrderIndicators,
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      orderActivity,
      repeatedOrderPatterns,
      unusualOrderActivity,
      orderStatusInconsistency,
      refundOrderMismatch,
      suspiciousOrderIndicators,
    };
  }
}

// ==================================================
// 5. System Health Advisor
// ==================================================

class SystemHealthAdvisor {
  constructor(thresholds = {}) {
    this.thresholds = {
      slowResponseMs: thresholds.slowResponseMs ?? 1500,
      errorRatePercent: thresholds.errorRatePercent ?? 5,
      minAvailabilityPercent: thresholds.minAvailabilityPercent ?? 99.0,
      highResourcePercent: thresholds.highResourcePercent ?? 85,
    };
  }

  analyze(input = {}) {
    const backendMetricsAnalysis = [];
    const apiMetricsAnalysis = [];
    const databaseMetricsAnalysis = [];
    const serverMetricsAnalysis = [];
    const errorLogsAnalysis = [];
    const responseTimesAnalysis = [];
    const serviceAvailabilityAnalysis = [];
    const performanceProblemsAnalysis = [];

    for (const m of input.backendMetrics || []) {
      const tenantId = Utils.normalizeTenantId(m.tenantId);
      const errRate = Number(m.errorRatePercent ?? m.details?.errorRatePercent ?? 0);
      backendMetricsAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'Backend Metrics',
          category: ALERT_CATEGORY.SYSTEM,
          sourceStream: 'Backend Metrics',
          tenantId,
          title: `Backend metric analyzed: ${m.name || m.metric || 'backend'}`,
          priority: errRate >= this.thresholds.errorRatePercent ? RISK_PRIORITY.HIGH : RISK_PRIORITY.INFO,
          confidence: 0.85,
          entities: { metric: m.name || m.metric, value: m.value, errorRatePercent: errRate, tenantId },
          explanation: `Analyzed backend metric entry "${m.name || m.metric || 'backend'}" (error rate: ${errRate}%).`,
          recommendations: ['Monitor backend metrics and error logs continuously.'],
          timestamp: m.timestamp,
        })
      );
    }

    for (const m of input.apiMetrics || []) {
      const rt = Number(m.responseTimeMs ?? m.p95Ms ?? m.avgMs ?? m.durationMs ?? 0);
      const errRate = Number(m.errorRatePercent ?? 0);
      const endpoint = m.endpoint || m.path || 'endpoint';
      const tenantId = Utils.normalizeTenantId(m.tenantId);

      apiMetricsAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'API Metrics',
          category: ALERT_CATEGORY.API,
          sourceStream: 'API Metrics',
          tenantId,
          title: `API metric analyzed on "${endpoint}"`,
          priority: errRate >= this.thresholds.errorRatePercent ? RISK_PRIORITY.HIGH : RISK_PRIORITY.INFO,
          confidence: 0.86,
          entities: { endpoint, responseTimeMs: rt, errorRatePercent: errRate, tenantId },
          explanation: `API metrics for "${endpoint}" show latency ${rt}ms and error rate ${errRate}%.`,
          recommendations: ['Review API metrics and logs for bottlenecks.'],
          timestamp: m.timestamp,
        })
      );

      if (rt >= this.thresholds.slowResponseMs) {
        responseTimesAnalysis.push(
          Utils.makeFinding({
            module: 'SystemHealthAdvisor',
            subSection: 'Response Times',
            category: ALERT_CATEGORY.API,
            sourceStream: 'API Metrics / Response Times',
            tenantId,
            title: `Elevated API latency (${rt}ms) on "${endpoint}"`,
            priority: rt >= this.thresholds.slowResponseMs * 2 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.87,
            entities: { endpoint, responseTimeMs: rt, thresholdMs: this.thresholds.slowResponseMs, tenantId },
            explanation: `Response time metric ${rt}ms exceeded threshold ${this.thresholds.slowResponseMs}ms on "${endpoint}".`,
            recommendations: ['Inspect slow endpoint traces and metrics.'],
            timestamp: m.timestamp,
          })
        );
      }

      if (errRate >= this.thresholds.errorRatePercent || m.performanceIssue === true) {
        performanceProblemsAnalysis.push(
          Utils.makeFinding({
            module: 'SystemHealthAdvisor',
            subSection: 'Performance Problems',
            category: ALERT_CATEGORY.SYSTEM,
            sourceStream: 'API / Backend Metrics',
            tenantId,
            title: `API/service performance problem on "${endpoint}" (error rate: ${errRate}%)`,
            priority: errRate >= this.thresholds.errorRatePercent * 2 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.86,
            entities: { endpoint, service: m.service, errorRatePercent: errRate, responseTimeMs: rt, tenantId },
            explanation: `Metrics show error rate ${errRate}% (threshold ${this.thresholds.errorRatePercent}%) or performance issue indicator.`,
            recommendations: ['Review service metrics, error logs, and upstream dependencies.'],
            timestamp: m.timestamp,
          })
        );
      }
    }

    for (const m of input.databaseMetrics || []) {
      const tenantId = Utils.normalizeTenantId(m.tenantId);
      databaseMetricsAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'Database Metrics',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Database Metrics',
          tenantId,
          title: `Database metric analyzed (${m.status || m.name || 'db'})`,
          priority: Number(m.connectionErrors || 0) > 0 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.INFO,
          confidence: 0.86,
          entities: {
            status: m.status,
            activeConnections: m.activeConnections,
            maxConnections: m.maxConnections,
            tenantId,
          },
          explanation: `Analyzed database metrics (status: ${m.status || 'N/A'}, connections: ${m.activeConnections ?? 'N/A'}/${m.maxConnections ?? 'N/A'}).`,
          recommendations: ['Monitor database metrics without performing automatic DB changes.'],
          timestamp: m.timestamp,
        })
      );
    }

    for (const m of input.serverMetrics || []) {
      const cpu = Number(m.cpuPercent ?? 0);
      const mem = Number(m.memoryPercent ?? 0);
      const svcStatus = String(m.status || '').toUpperCase();
      const tenantId = Utils.normalizeTenantId(m.tenantId);
      const isHigh =
        cpu >= this.thresholds.highResourcePercent ||
        mem >= this.thresholds.highResourcePercent ||
        ['DOWN', 'FAILED', 'UNHEALTHY', 'DEGRADED'].includes(svcStatus);

      serverMetricsAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'Server Metrics',
          category: ALERT_CATEGORY.SYSTEM,
          sourceStream: 'Server Metrics',
          tenantId,
          title: `Server/service metric analyzed: "${m.name || m.serviceName || m.host || 'server'}"`,
          priority: isHigh ? RISK_PRIORITY.HIGH : RISK_PRIORITY.INFO,
          confidence: 0.86,
          entities: {
            host: m.name || m.serviceName || m.host,
            cpuPercent: cpu,
            memoryPercent: mem,
            status: svcStatus,
            tenantId,
          },
          explanation: `Server metrics show CPU ${cpu}%, memory ${mem}%, status "${svcStatus || 'N/A'}".`,
          recommendations: ['Inspect server/service logs and resource metrics.'],
          timestamp: m.timestamp,
        })
      );
    }

    for (const err of input.errorLogs || []) {
      const tenantId = Utils.normalizeTenantId(err.tenantId);
      errorLogsAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'Error Logs',
          category: ALERT_CATEGORY.SYSTEM,
          sourceStream: 'Error Logs',
          tenantId,
          title: `Error log entry: ${err.code || err.name || 'ERROR'}`,
          priority:
            err.fatal || String(err.severity || '').toUpperCase() === 'CRITICAL'
              ? RISK_PRIORITY.CRITICAL
              : RISK_PRIORITY.MEDIUM,
          confidence: 0.88,
          relatedEvents: [err.id].filter(Boolean),
          entities: {
            source: err.source || err.layer || 'SYSTEM',
            code: err.code,
            message: err.message,
            tenantId,
          },
          explanation: err.message || 'Error entry observed in available error logs.',
          recommendations: ['Inspect error logs and keep enforcement in backend middleware.'],
          timestamp: err.timestamp,
        })
      );
    }

    if (input.availability && typeof input.availability.uptimePercent === 'number') {
      const up = input.availability.uptimePercent;
      const below = up < this.thresholds.minAvailabilityPercent;
      const tenantId = Utils.normalizeTenantId(input.availability.tenantId);
      serviceAvailabilityAnalysis.push(
        Utils.makeFinding({
          module: 'SystemHealthAdvisor',
          subSection: 'Service Availability',
          category: ALERT_CATEGORY.SYSTEM,
          sourceStream: 'Service Availability Metrics',
          tenantId,
          title: below
            ? `Service availability below target (${up}%)`
            : `Service availability within target (${up}%)`,
          priority: below ? RISK_PRIORITY.HIGH : RISK_PRIORITY.INFO,
          confidence: 0.9,
          entities: {
            uptimePercent: up,
            targetPercent: this.thresholds.minAvailabilityPercent,
            window: input.availability.window,
            tenantId,
          },
          explanation: `Availability metric is ${up}% against target ${this.thresholds.minAvailabilityPercent}%.`,
          recommendations: [
            below
              ? 'Review incident/error logs and availability metrics.'
              : 'Continue monitoring availability metrics.',
          ],
          timestamp: input.availability.timestamp,
        })
      );
    }

    const findings = [
      ...backendMetricsAnalysis,
      ...apiMetricsAnalysis,
      ...databaseMetricsAnalysis,
      ...serverMetricsAnalysis,
      ...errorLogsAnalysis,
      ...responseTimesAnalysis,
      ...serviceAvailabilityAnalysis,
      ...performanceProblemsAnalysis,
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      backendMetricsAnalysis,
      apiMetricsAnalysis,
      databaseMetricsAnalysis,
      serverMetricsAnalysis,
      errorLogsAnalysis,
      responseTimesAnalysis,
      serviceAvailabilityAnalysis,
      performanceProblemsAnalysis,
    };
  }
}

// ==================================================
// 6. Database Analysis Advisor
// ==================================================

class DatabaseAdvisor {
  constructor(thresholds = {}) {
    this.thresholds = {
      slowQueryMs: thresholds.slowQueryMs ?? 1000,
    };
  }

  analyze(dbInfo = {}) {
    const databaseConnection = [];
    const queryPerformance = [];
    const dataConsistency = [];
    const missingRecords = [];
    const duplicateRecords = [];
    const databaseErrorAnalysis = [];
    const dataIntegrityRecommendations = [];

    const tenantId = Utils.normalizeTenantId(dbInfo.tenantId);
    const activeConn = dbInfo.activeConnections ?? null;
    const maxConn = dbInfo.maxConnections ?? null;
    const connErrors = Number(dbInfo.connectionErrors || 0);
    const status = String(dbInfo.status || 'UNKNOWN').toUpperCase();

    if (
      connErrors > 0 ||
      (activeConn !== null && maxConn !== null && Number(activeConn) / Number(maxConn) >= 0.85) ||
      (dbInfo.status && !['HEALTHY', 'UP', 'ONLINE', 'CONNECTED'].includes(status))
    ) {
      databaseConnection.push(
        Utils.makeFinding({
          module: 'DatabaseAdvisor',
          subSection: 'Database Connection',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Database Metrics / Logs',
          tenantId,
          title: `Database connection indicator (status: ${status}, errors: ${connErrors})`,
          priority:
            connErrors > 0 || ['DOWN', 'FAILED', 'DISCONNECTED'].includes(status)
              ? RISK_PRIORITY.HIGH
              : RISK_PRIORITY.MEDIUM,
          confidence: 0.88,
          entities: {
            status,
            activeConnections: activeConn,
            maxConnections: maxConn,
            connectionErrors: connErrors,
            tenantId,
          },
          explanation: `Database connection telemetry shows status "${status}", errors ${connErrors}, connections ${activeConn ?? 'N/A'}/${maxConn ?? 'N/A'}.`,
          recommendations: ['Inspect database connection logs/metrics; never modify database automatically.'],
        })
      );
      dataIntegrityRecommendations.push('Monitor connection pool metrics and logs without automatic DB changes.');
    }

    for (const q of dbInfo.slowQueries || []) {
      const dur = Number(q.durationMs ?? q.avgMs ?? 0);
      if (dur >= this.thresholds.slowQueryMs) {
        queryPerformance.push(
          Utils.makeFinding({
            module: 'DatabaseAdvisor',
            subSection: 'Query Performance',
            category: ALERT_CATEGORY.DATABASE,
            sourceStream: 'Database Metrics / Slow Query Logs',
            tenantId,
            title: `Slow query indicator (${dur}ms) on "${q.table || q.collection || 'query'}"`,
            priority: dur >= this.thresholds.slowQueryMs * 3 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.86,
            entities: {
              table: q.table || q.collection,
              durationMs: dur,
              queryHash: q.hash || q.id,
              tenantId,
            },
            explanation: `Query telemetry shows ${dur}ms (threshold ${this.thresholds.slowQueryMs}ms).`,
            recommendations: ['Review query logs and execution plans; never alter database automatically.'],
          })
        );
        dataIntegrityRecommendations.push('Review slow query logs and indexing strategy in read-only advisory mode.');
      }
    }

    for (const issue of dbInfo.consistencyIssues || []) {
      dataConsistency.push(
        Utils.makeFinding({
          module: 'DatabaseAdvisor',
          subSection: 'Data Consistency',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Database Logs / Events',
          tenantId,
          title: `Data consistency indicator: ${issue.code || issue.description || 'Mismatch'}`,
          priority: RISK_PRIORITY.HIGH,
          confidence: 0.87,
          entities: {
            table: issue.table,
            recordId: issue.recordId,
            details: issue.details,
            tenantId,
          },
          explanation: issue.description || 'Data consistency mismatch observed in logs/events.',
          recommendations: ['Inspect data logs/events; never mutate database records automatically.'],
        })
      );
      dataIntegrityRecommendations.push('Enforce validation and transactional integrity in backend/database layer.');
    }

    for (const miss of dbInfo.missingRecords || []) {
      missingRecords.push(
        Utils.makeFinding({
          module: 'DatabaseAdvisor',
          subSection: 'Missing Records',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Database Logs / Events',
          tenantId,
          title: `Missing record/field indicator on "${miss.table || miss.collection || 'dataset'}"`,
          priority: RISK_PRIORITY.MEDIUM,
          confidence: 0.82,
          entities: {
            table: miss.table || miss.collection,
            field: miss.field,
            count: miss.count,
            tenantId,
          },
          explanation: `Observed missing record/field indicator (${miss.field || 'record'}) in logs/events.`,
          recommendations: ['Inspect event/validation logs; never modify database automatically.'],
        })
      );
      dataIntegrityRecommendations.push('Validate required fields in backend middleware before persistence.');
    }

    for (const dup of dbInfo.duplicateRecords || []) {
      duplicateRecords.push(
        Utils.makeFinding({
          module: 'DatabaseAdvisor',
          subSection: 'Duplicate Records',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Database Logs / Events',
          tenantId,
          title: `Duplicate record indicator on "${dup.table || dup.collection || 'dataset'}"`,
          priority: RISK_PRIORITY.MEDIUM,
          confidence: 0.86,
          entities: {
            table: dup.table || dup.collection,
            key: dup.key,
            duplicateCount: dup.count || dup.duplicateCount,
            tenantId,
          },
          explanation: `Observed duplicate record indicator for "${dup.key || 'identifier'}" in logs/events.`,
          recommendations: ['Check idempotency logs and unique constraints; never delete/modify DB rows automatically.'],
        })
      );
      dataIntegrityRecommendations.push('Enforce unique constraints and idempotency keys in backend middleware.');
    }

    for (const dbErr of dbInfo.dbErrors || []) {
      databaseErrorAnalysis.push(
        Utils.makeFinding({
          module: 'DatabaseAdvisor',
          subSection: 'Database Error Analysis',
          category: ALERT_CATEGORY.DATABASE,
          sourceStream: 'Error Logs / Database Logs',
          tenantId,
          title: `Database error in logs: ${dbErr.code || dbErr.name || 'DB_ERROR'}`,
          priority:
            dbErr.fatal || String(dbErr.severity || '').toUpperCase() === 'CRITICAL'
              ? RISK_PRIORITY.CRITICAL
              : RISK_PRIORITY.HIGH,
          confidence: 0.89,
          relatedEvents: [dbErr.id].filter(Boolean),
          entities: {
            code: dbErr.code,
            message: dbErr.message,
            table: dbErr.table,
            tenantId,
          },
          explanation: dbErr.message || 'Database error entry observed in available logs.',
          recommendations: ['Inspect database error logs; never perform automatic database changes.'],
          timestamp: dbErr.timestamp,
        })
      );
    }

    if (!dataIntegrityRecommendations.length) {
      dataIntegrityRecommendations.push('Continue monitoring database logs and metrics in read-only advisory mode.');
    }

    const findings = [
      ...databaseConnection,
      ...queryPerformance,
      ...dataConsistency,
      ...missingRecords,
      ...duplicateRecords,
      ...databaseErrorAnalysis,
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      databaseConnection,
      queryPerformance,
      dataConsistency,
      missingRecords,
      duplicateRecords,
      databaseErrorAnalysis,
      dataIntegrityRecommendations: [...new Set(dataIntegrityRecommendations)],
    };
  }
}

// ==================================================
// 7. API Security Advisor
// ==================================================

class APISecurityAdvisor {
  analyze(apiAccessEvents = [], rateLimitEvents = []) {
    const apiAuthentication = [];
    const apiAuthorization = [];
    const invalidRequests = [];
    const rateLimitAnalysis = [];
    const suspiciousApiPatterns = [];
    const accessViolations = [];

    for (const req of apiAccessEvents) {
      const status = Number(req.statusCode || req.status || 0);
      const path = req.path || req.endpoint || req.route || 'unknown';
      const client = req.clientId || req.apiKeyId || req.userId || req.actorId || req.ip || 'unknown';
      const outcome = String(req.outcome || req.decision || req.action || '').toUpperCase();
      const tenantId = Utils.normalizeTenantId(req.tenantId || req.details?.tenantId);

      if (status === 401 || req.authFailed === true) {
        apiAuthentication.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'API Authentication',
            category: ALERT_CATEGORY.API,
            sourceStream: 'API Access Events / Logs',
            tenantId,
            title: `API authentication failure (401) on "${path}"`,
            priority: RISK_PRIORITY.MEDIUM,
            confidence: 0.85,
            relatedEvents: [req.id].filter(Boolean),
            entities: { path, client, tenantId, statusCode: status },
            explanation: `API logs/events show authentication failure (401) from "${client}" on "${path}".`,
            recommendations: ['Review authentication logs; enforce token validation in Backend Authentication Middleware.'],
            timestamp: req.timestamp,
          })
        );
      }

      if (
        status === 403 ||
        req.authzFailed === true ||
        ['DENIED_PERMISSION', 'FORBIDDEN', 'UNAUTHORIZED_ACCESS'].includes(outcome)
      ) {
        apiAuthorization.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'API Authorization',
            category: ALERT_CATEGORY.API,
            sourceStream: 'API Access Events / Logs',
            tenantId,
            title: `API authorization failure (${status || '403'}) on "${path}"`,
            priority: RISK_PRIORITY.MEDIUM,
            confidence: 0.86,
            relatedEvents: [req.id].filter(Boolean),
            entities: { path, client, role: req.role || req.actorRole, tenantId, statusCode: status },
            explanation: `API logs/events show authorization denial for "${client}" on "${path}".`,
            recommendations: ['Review authorization logs; enforce RBAC/ABAC in Backend Authorization Middleware.'],
            timestamp: req.timestamp,
          })
        );
      }

      if (status === 400 || status === 422 || req.invalidPayload === true) {
        invalidRequests.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'Invalid Requests',
            category: ALERT_CATEGORY.API,
            sourceStream: 'API Access Events / Logs',
            tenantId,
            title: `Invalid API request (${status}) on "${path}"`,
            priority: RISK_PRIORITY.LOW,
            confidence: 0.76,
            relatedEvents: [req.id].filter(Boolean),
            entities: { path, client, tenantId, statusCode: status },
            explanation: `API logs/events show invalid request status ${status} from "${client}" on "${path}".`,
            recommendations: ['Inspect validation logs; enforce input schema checks in backend middleware.'],
            timestamp: req.timestamp,
          })
        );
      }

      const rawUrl = String(req.url || path);
      if (
        req.suspicious === true ||
        /(\.\.\/|%2e%2e|union\+select|<script|cmd=|exec=)/i.test(rawUrl)
      ) {
        suspiciousApiPatterns.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'Suspicious API Patterns',
            category: ALERT_CATEGORY.API,
            sourceStream: 'API Access Events / Logs',
            tenantId,
            title: `Suspicious API request pattern on "${path}"`,
            priority: RISK_PRIORITY.HIGH,
            confidence: 0.88,
            relatedEvents: [req.id].filter(Boolean),
            entities: { path, client, ip: req.ip || req.ipAddress, tenantId },
            explanation: `API log/event from "${client}" to "${path}" matched suspicious pattern indicators.`,
            recommendations: ['Review API logs; enforce request filtering in Backend Security Middleware.'],
            timestamp: req.timestamp,
          })
        );
      }

      const actorTenant = req.actorTenantId || req.userTenantId || req.details?.actorTenantId;
      const targetTenant =
        req.targetTenantId || req.resourceTenantId || req.details?.targetTenantId || req.tenantId;
      if (
        req.crossTenantAttempt === true ||
        req.accessViolation === true ||
        ['CROSS_TENANT_VIOLATION', 'TENANT_MISMATCH', 'ACCESS_VIOLATION'].includes(outcome) ||
        (actorTenant &&
          targetTenant &&
          Utils.normalizeTenantId(actorTenant) !== Utils.normalizeTenantId(targetTenant))
      ) {
        accessViolations.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'Access Violations',
            category: ALERT_CATEGORY.SECURITY,
            sourceStream: 'API Access Events / AuditLog',
            tenantId,
            title: `Access violation indicator on "${path}" for "${client}"`,
            priority: RISK_PRIORITY.CRITICAL,
            confidence: 0.93,
            relatedEvents: [req.id].filter(Boolean),
            entities: {
              path,
              client,
              actorTenant: actorTenant ? Utils.normalizeTenantId(actorTenant) : null,
              targetTenant: targetTenant ? Utils.normalizeTenantId(targetTenant) : null,
              tenantId,
            },
            explanation: `Access violation/tenant mismatch indicator observed on "${path}" for "${client}".`,
            recommendations: ['Audit tenant and access policies in Backend Authorization & Security Middleware.'],
            timestamp: req.timestamp,
          })
        );
      }
    }

    for (const rl of rateLimitEvents) {
      const hits = Number(rl.limitedCount ?? rl.throttledCount ?? rl.count ?? 1);
      const tenantId = Utils.normalizeTenantId(rl.tenantId || rl.details?.tenantId);
      if (hits > 0 || rl.nearLimit === true || Number(rl.statusCode || rl.status) === 429) {
        rateLimitAnalysis.push(
          Utils.makeFinding({
            module: 'APISecurityAdvisor',
            subSection: 'Rate Limit Events',
            category: ALERT_CATEGORY.API,
            sourceStream: 'Rate Limit Events / Metrics',
            tenantId,
            title: `Rate limit event on "${rl.route || rl.endpoint || rl.path || 'API'}" (${hits})`,
            priority: hits >= 100 ? RISK_PRIORITY.HIGH : RISK_PRIORITY.MEDIUM,
            confidence: 0.86,
            relatedEvents: [rl.id].filter(Boolean),
            entities: {
              route: rl.route || rl.endpoint || rl.path,
              hits,
              client: rl.clientId || rl.ip || rl.ipAddress,
              tenantId,
            },
            explanation: `Rate limit event/metric shows ${hits} occurrence(s) on "${rl.route || rl.endpoint || rl.path || 'API'}".`,
            recommendations: ['Review rate limit logs/metrics; keep rate limiting enforced in Backend Security Middleware.'],
            timestamp: rl.timestamp,
          })
        );
      }
    }

    const findings = [
      ...apiAuthentication,
      ...apiAuthorization,
      ...invalidRequests,
      ...rateLimitAnalysis,
      ...suspiciousApiPatterns,
      ...accessViolations,
    ];

    const securityRecommendations = [
      'Analyze API access events, rate-limit events, and logs continuously.',
      'Keep authentication, authorization, validation, and rate-limit enforcement in Backend Authentication, Authorization & Security Middleware.',
      'Never perform automatic security configuration changes from AI advisory output.',
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      findings,
      apiAuthentication,
      apiAuthorization,
      invalidRequests,
      rateLimitAnalysis,
      suspiciousApiPatterns,
      accessViolations,
      securityRecommendations,
    };
  }
}

// ==================================================
// 8. AI Alert Intelligence (Classification, Dedup, Grouping)
// ==================================================

class AIAlertIntelligence {
  constructor(config = {}) {
    this.alertMaxAgeDays = config.alertMaxAgeDays ?? DEFAULT_RETENTION_POLICY.alertMaxAgeDays;
  }

  classifyAlert(finding) {
    const category = finding.category || ALERT_CATEGORY.SECURITY;
    let alertClassification = 'Security Alert';

    if (category === ALERT_CATEGORY.PAYMENT) alertClassification = 'Payment Alert';
    else if (category === ALERT_CATEGORY.ACCOUNT) alertClassification = 'Account Alert';
    else if (category === ALERT_CATEGORY.ORDER) alertClassification = 'Order Alert';
    else if ([ALERT_CATEGORY.SYSTEM, ALERT_CATEGORY.DATABASE, ALERT_CATEGORY.API].includes(category)) {
      alertClassification = 'System Alert';
    }

    const severityLevel = finding.priority || RISK_PRIORITY.LOW;
    const confidenceScore = Number(
      Math.max(0, Math.min(1, Number(finding.confidence ?? 0.5))).toFixed(2)
    );

    return {
      ...finding,
      tenantId: Utils.normalizeTenantId(finding.tenantId || finding.entities?.tenantId),
      alertSource: finding.sourceStream || `${finding.module}:${finding.subSection}`,
      alertClassification,
      severity: severityLevel,
      alertPriority: severityLevel,
      confidence: confidenceScore,
      alertExplanation: finding.explanation,
      recommendedSolution:
        finding.recommendedSolution ||
        (finding.recommendations && finding.recommendations[0]) ||
        finding.middlewareAction,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      advisoryOnly: true,
    };
  }

  applyAlertRetention(alerts = [], now = new Date()) {
    const nowMs = Utils.toDate(now)?.getTime() || Date.now();
    const maxAgeMs = this.alertMaxAgeDays * 24 * 60 * 60 * 1000;
    const active = [];
    let expiredAlerts = 0;

    for (const a of alerts) {
      const ts = Utils.toDate(a.detectedAt || a.timestamp);
      if (ts && nowMs - ts.getTime() > maxAgeMs) {
        expiredAlerts += 1;
        continue;
      }
      active.push(a);
    }

    return { active, expiredAlerts };
  }

  process(findings = [], options = {}) {
    const classified = findings.map((f) => this.classifyAlert(f));

    const seen = new Map();
    const uniqueAlerts = [];
    const duplicateAlerts = [];

    for (const alert of classified) {
      const primaryEntity =
        alert.entities?.actorId ||
        alert.entities?.accountId ||
        alert.entities?.paymentId ||
        alert.entities?.orderId ||
        alert.entities?.endpoint ||
        alert.entities?.table ||
        'global';
      const signature = `${alert.tenantId}|${alert.alertClassification}|${alert.title}|${primaryEntity}`;

      if (seen.has(signature)) {
        const original = seen.get(signature);
        original.duplicateCount = (original.duplicateCount || 1) + 1;
        original.relatedEvents = [
          ...new Set([...(original.relatedEvents || []), ...(alert.relatedEvents || [])]),
        ];
        original.confidence = Math.max(original.confidence, alert.confidence);
        duplicateAlerts.push({
          duplicateId: alert.id,
          primaryAlertId: original.id,
          tenantId: alert.tenantId,
          signature,
        });
      } else {
        const entry = { ...alert, duplicateCount: 1 };
        seen.set(signature, entry);
        uniqueAlerts.push(entry);
      }
    }

    const retentionResult = this.applyAlertRetention(uniqueAlerts, options.now);

    const groupsMap = new Map();
    for (const alert of retentionResult.active) {
      const groupKey = alert.tenantId
        ? `TENANT:${alert.tenantId}`
        : alert.entities?.actorId || alert.entities?.accountId
          ? `ACTOR:${alert.entities.actorId || alert.entities.accountId}`
          : `CLASS:${alert.alertClassification}`;

      if (!groupsMap.has(groupKey)) {
        groupsMap.set(groupKey, {
          groupKey,
          tenantId: alert.tenantId,
          alerts: [],
          highestPriority: RISK_PRIORITY.INFO,
        });
      }
      const grp = groupsMap.get(groupKey);
      grp.alerts.push(alert);
      grp.highestPriority = Utils.highestPriority(grp.alerts.map((a) => a.alertPriority));
    }

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      alertSourceIntegration: {
        sourceBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
        integratedSources: [...new Set(classified.map((a) => a.alertSource))],
        totalRawFindings: findings.length,
      },
      alertClassification: {
        securityAlerts: retentionResult.active.filter((a) => a.alertClassification === 'Security Alert'),
        systemAlerts: retentionResult.active.filter((a) => a.alertClassification === 'System Alert'),
        paymentAlerts: retentionResult.active.filter((a) => a.alertClassification === 'Payment Alert'),
        accountAlerts: retentionResult.active.filter((a) => a.alertClassification === 'Account Alert'),
        orderAlerts: retentionResult.active.filter((a) => a.alertClassification === 'Order Alert'),
      },
      alerts: retentionResult.active.map((a) => ({
        id: a.id,
        tenantId: a.tenantId,
        alertSource: a.alertSource,
        alertClassification: a.alertClassification,
        severity: a.severity,
        alertPriority: a.alertPriority,
        confidence: a.confidence,
        alertExplanation: a.alertExplanation,
        recommendedSolution: a.recommendedSolution,
        relatedEvents: a.relatedEvents,
        entities: a.entities,
        duplicateCount: a.duplicateCount,
        detectedAt: a.detectedAt,
        advisoryOnly: true,
      })),
      duplicateAlertDetection: {
        duplicateCount: duplicateAlerts.length,
        duplicates: duplicateAlerts,
      },
      alertRetention: {
        maxAgeDays: this.alertMaxAgeDays,
        expiredAlerts: retentionResult.expiredAlerts,
      },
      relatedAlertGrouping: [...groupsMap.values()],
    };
  }
}

// ==================================================
// 9. Admin Intelligence (Tenant-Scoped & SuperAdmin Scope Check)
// ==================================================

class AdminIntelligence {
  authorizeSuperAdminReport(requester = {}) {
    const role = String(requester.role || requester.actorRole || '').trim().toUpperCase();
    const isSuperAdmin = ['SUPERADMIN', 'SUPER_ADMIN'].includes(role);
    const requestedTenantScope = requester.tenantId
      ? Utils.normalizeTenantId(requester.tenantId)
      : 'PLATFORM_WIDE';

    if (!isSuperAdmin) {
      return {
        authorized: false,
        reason: 'SuperAdmin report requires explicit SuperAdmin role verification.',
        enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      };
    }

    return {
      authorized: true,
      verifiedRole: 'SuperAdmin',
      tenantScope: requestedTenantScope,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
    };
  }

  buildTenantReport(tenantId, context = {}) {
    const cleanTenant = Utils.normalizeTenantId(tenantId);
    const tenantAlerts = (context.alerts || []).filter(
      (a) => Utils.normalizeTenantId(a.tenantId || a.entities?.tenantId) === cleanTenant
    );
    const tenantSystemFindings = (context.systemFindings || []).filter(
      (f) => Utils.normalizeTenantId(f.tenantId || f.entities?.tenantId) === cleanTenant
    );
    const tenantAuditLogs = (context.auditLogs || []).filter(
      (l) => Utils.normalizeTenantId(l.tenantId) === cleanTenant
    );

    return {
      tenantId: cleanTenant,
      generatedAt: Utils.nowIso(),
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      advisoryOnly: true,
      alertCount: tenantAlerts.length,
      criticalCount: tenantAlerts.filter((a) => a.alertPriority === RISK_PRIORITY.CRITICAL).length,
      highCount: tenantAlerts.filter((a) => a.alertPriority === RISK_PRIORITY.HIGH).length,
      highestPriority: Utils.highestPriority(tenantAlerts.map((a) => a.alertPriority)),
      suspicious:
        tenantAlerts.some((a) =>
          [RISK_PRIORITY.CRITICAL, RISK_PRIORITY.HIGH].includes(a.alertPriority)
        ) || tenantAlerts.length >= 5,
      systemFindingCount: tenantSystemFindings.length,
      auditLogCount: tenantAuditLogs.length,
      alerts: tenantAlerts,
    };
  }

  analyze(context = {}) {
    const alerts = context.alerts || [];
    const systemFindings = context.systemFindings || [];
    const accountEvents = context.accountEvents || [];
    const auditLogs = context.auditLogs || [];
    const superAdminCheck = this.authorizeSuperAdminReport(context.requester || {});

    const platformWideSecurityOverview = {
      totalAlerts: alerts.length,
      criticalCount: alerts.filter((a) => a.alertPriority === RISK_PRIORITY.CRITICAL).length,
      highCount: alerts.filter((a) => a.alertPriority === RISK_PRIORITY.HIGH).length,
      mediumCount: alerts.filter((a) => a.alertPriority === RISK_PRIORITY.MEDIUM).length,
      lowOrInfoCount: alerts.filter((a) =>
        [RISK_PRIORITY.LOW, RISK_PRIORITY.INFO].includes(a.alertPriority)
      ).length,
      highestPriority: Utils.highestPriority(alerts.map((a) => a.alertPriority)),
    };

    const alertsByTenant = Utils.groupBy(alerts, (a) =>
      Utils.normalizeTenantId(a.tenantId || a.entities?.tenantId)
    );

    const tenantWiseSecurityOverview = [...alertsByTenant.keys()].map((tenantId) =>
      this.buildTenantReport(tenantId, context)
    );

    const systemRiskAnalysis = {
      systemFindingCount: systemFindings.length,
      affectedAreas: [...new Set(systemFindings.map((f) => f.subSection || f.module))],
      highestSystemRisk: Utils.highestPriority(systemFindings.map((f) => f.priority)),
    };

    const byClass = Utils.groupBy(alerts, (a) => a.alertClassification);
    const securityTrendReports = {
      generatedAt: Utils.nowIso(),
      trends: [...byClass.entries()].map(([classification, items]) => ({
        classification,
        count: items.length,
        highestPriority: Utils.highestPriority(items.map((i) => i.alertPriority)),
      })),
    };

    const superAdminEvents = accountEvents.filter((e) =>
      String(e.role || e.accountRole || e.actorRole || e.details?.newRole || '')
        .toUpperCase()
        .includes('SUPER')
    );

    const superAdminReports = superAdminCheck.authorized
      ? {
          authorized: true,
          scope: superAdminCheck.tenantScope,
          generatedAt: Utils.nowIso(),
          superAdminEventsCount: superAdminEvents.length,
          superAdminActors: [
            ...new Set(
              superAdminEvents.map((e) => e.actorId || e.userId || e.accountId).filter(Boolean)
            ),
          ],
          auditLogEntriesCount: auditLogs.length,
          enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
          boundariesEnforced: SecurityBoundaries.getBoundaries(),
        }
      : {
          authorized: false,
          reason: superAdminCheck.reason,
          enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
        };

    const adminRecommendations = [
      'Prioritize CRITICAL and HIGH findings derived from available logs, events, and metrics.',
      'Ensure actual security enforcement is executed by Backend Authentication, Authorization & Security Middleware.',
      'Keep AI output strictly read-only advisory without automatic blocking, refunds, payouts, order changes, or DB changes.',
    ];

    return {
      analysisBasis: ENFORCEMENT_RESPONSIBILITY.sourceBasis,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      tenantWiseSecurityOverview,
      platformWideSecurityOverview,
      systemRiskAnalysis,
      securityTrendReports,
      adminRecommendations,
      superAdminReports,
    };
  }
}

// ==================================================
// 10. Security Alerts & Notification Dispatch (Non-Destructive)
// ==================================================

class SecurityAlertNotifier {
  constructor(config = {}) {
    this.notificationSystem = config.notificationSystem || null;
    this.auditLogSource = config.auditLogSource || config.AuditLog || null;
    this.dedupWindowMs = (config.dedupWindowMinutes ?? 15) * 60 * 1000;
    this.retentionMaxAgeDays = config.retentionMaxAgeDays ?? DEFAULT_RETENTION_POLICY.alertMaxAgeDays;
    this.sentHistory = [];
    this.deliveryFailures = [];
  }

  buildAdminSummary(analysisResult = {}) {
    const overview = analysisResult.adminIntelligence?.platformWideSecurityOverview || {
      totalAlerts: 0,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowOrInfoCount: 0,
      highestPriority: RISK_PRIORITY.INFO,
    };
    const alerts = analysisResult.alertIntelligence?.alerts || [];

    return {
      summaryId: `SUM-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
      generatedAt: Utils.nowIso(),
      audience: 'ADMIN',
      advisoryOnly: true,
      noDestructiveAction: true,
      enforcedBy: ENFORCEMENT_RESPONSIBILITY.enforcementOwner,
      overview,
      topAlerts: alerts.slice(0, 10).map((a) => ({
        id: a.id,
        tenantId: a.tenantId,
        classification: a.alertClassification,
        severity: a.severity,
        confidence: a.confidence,
        explanation: a.alertExplanation,
      })),
    };
  }

  filterAuthorizedTenantRecipients(tenantId, authorizedUsers = []) {
    const targetTenant = Utils.normalizeTenantId(tenantId);
    if (!Array.isArray(authorizedUsers)) return [];

    return authorizedUsers.filter((u) => {
      if (!u || typeof u !== 'object') return false;
      const userTenant = Utils.normalizeTenantId(u.tenantId);
      const role = String(u.role || '').trim().toUpperCase();
      const isAuthorizedRole = ['CREATOR', 'BRAND', 'ADMIN', 'SUPERADMIN', 'SUPER_ADMIN'].includes(
        role
      );
      return userTenant === targetTenant && isAuthorizedRole;
    });
  }

  pruneRetention(now = new Date()) {
    const nowMs = Utils.toDate(now)?.getTime() || Date.now();
    const maxAgeMs = this.retentionMaxAgeDays * 24 * 60 * 60 * 1000;
    this.sentHistory = this.sentHistory.filter(
      (entry) => (Utils.toDate(entry.sentAt)?.getTime() || nowMs) + maxAgeMs >= nowMs
    );
    this.deliveryFailures = this.deliveryFailures.filter(
      (entry) => (Utils.toDate(entry.failedAt)?.getTime() || nowMs) + maxAgeMs >= nowMs
    );
  }

  isDuplicateNotification(dedupKey, now = new Date()) {
    const nowMs = Utils.toDate(now)?.getTime() || Date.now();
    return this.sentHistory.some(
      (entry) =>
        entry.dedupKey === dedupKey && nowMs - (Utils.toDate(entry.sentAt)?.getTime() || 0) <= this.dedupWindowMs
    );
  }

  async logDeliveryFailure(failureRecord) {
    const safeRecord = Utils.maskSecrets({
      ...failureRecord,
      failedAt: Utils.nowIso(),
      advisoryOnly: true,
    });
    this.deliveryFailures.push(safeRecord);

    if (this.auditLogSource && typeof this.auditLogSource.create === 'function') {
      try {
        await this.auditLogSource.create({
          tenantId: Utils.normalizeTenantId(safeRecord.tenantId),
          actorId: 'SYSTEM',
          actorModel: 'SystemActor',
          actorRole: 'System',
          action: 'SECURITY_NOTIFICATION_DELIVERY_FAILED',
          targetModel: 'System',
          metadata: {
            reason: String(safeRecord.error || 'Notification delivery failed').slice(0, 300),
            extra: {
              tags: ['security', 'notification', 'failure'],
              details: safeRecord,
            },
          },
        });
      } catch (_err) {
        // Non-blocking fallback if external audit write fails
      }
    }
  }

  async dispatchNotifications(analysisResult = {}, { authorizedUsers = [], now = new Date() } = {}) {
    this.pruneRetention(now);

    const adminSummary = this.buildAdminSummary(analysisResult);
    const alerts = analysisResult.alertIntelligence?.alerts || [];
    const results = {
      advisoryOnly: true,
      noDestructiveActionPerformed: true,
      adminSummary,
      adminDispatched: false,
      tenantDispatches: [],
      skippedDuplicates: 0,
      failures: [],
    };

    if (!this.notificationSystem) {
      const errMsg = 'No existing notificationSystem configured.';
      await this.logDeliveryFailure({
        channel: 'ALL',
        tenantId: 'default-tenant',
        error: errMsg,
      });
      results.failures.push({ channel: 'ALL', error: errMsg });
      return results;
    }

    const adminDedupKey = `ADMIN_SUMMARY:${adminSummary.overview.highestPriority}:${adminSummary.overview.totalAlerts}:${adminSummary.overview.criticalCount}`;
    if (this.isDuplicateNotification(adminDedupKey, now)) {
      results.skippedDuplicates += 1;
    } else {
      try {
        const payload = {
          type: 'SECURITY_ADMIN_SUMMARY',
          audience: 'ADMIN',
          advisoryOnly: true,
          destructiveAction: false,
          summary: adminSummary,
        };
        if (typeof this.notificationSystem.notifyAdmins === 'function') {
          await this.notificationSystem.notifyAdmins(payload);
        } else if (typeof this.notificationSystem.send === 'function') {
          await this.notificationSystem.send(payload);
        } else if (typeof this.notificationSystem.dispatch === 'function') {
          await this.notificationSystem.dispatch(payload);
        } else {
          throw new Error('notificationSystem does not expose notifyAdmins/send/dispatch.');
        }

        this.sentHistory.push({
          dedupKey: adminDedupKey,
          channel: 'ADMIN',
          tenantId: 'PLATFORM',
          sentAt: Utils.normalizeUtcIso(now) || Utils.nowIso(),
        });
        results.adminDispatched = true;
      } catch (err) {
        const failInfo = {
          channel: 'ADMIN',
          tenantId: 'PLATFORM',
          error: err?.message || 'Admin notification delivery failed',
        };
        await this.logDeliveryFailure(failInfo);
        results.failures.push(failInfo);
      }
    }

    for (const alert of alerts) {
      const tenantId = Utils.normalizeTenantId(alert.tenantId || alert.entities?.tenantId);
      const recipients = this.filterAuthorizedTenantRecipients(tenantId, authorizedUsers);

      if (recipients.length === 0) {
        continue;
      }

      const dedupKey = `TENANT_ALERT:${tenantId}:${alert.alertClassification}:${alert.severity}:${alert.alertExplanation}`;
      if (this.isDuplicateNotification(dedupKey, now)) {
        results.skippedDuplicates += 1;
        continue;
      }

      try {
        const tenantPayload = {
          type: 'SECURITY_TENANT_ALERT',
          tenantId,
          advisoryOnly: true,
          destructiveAction: false,
          recipients: recipients.map((r) => ({
            id: r.id || r._id || null,
            email: r.email || null,
            role: r.role,
            tenantId: Utils.normalizeTenantId(r.tenantId),
          })),
          alert: {
            id: alert.id,
            tenantId,
            classification: alert.alertClassification,
            severity: alert.severity,
            confidence: alert.confidence,
            explanation: alert.alertExplanation,
            recommendedSolution: alert.recommendedSolution,
            detectedAt: alert.detectedAt,
          },
        };

        if (typeof this.notificationSystem.notifyTenantUsers === 'function') {
          await this.notificationSystem.notifyTenantUsers(tenantId, tenantPayload);
        } else if (typeof this.notificationSystem.send === 'function') {
          await this.notificationSystem.send(tenantPayload);
        } else if (typeof this.notificationSystem.dispatch === 'function') {
          await this.notificationSystem.dispatch(tenantPayload);
        } else {
          throw new Error('notificationSystem does not expose notifyTenantUsers/send/dispatch.');
        }

        this.sentHistory.push({
          dedupKey,
          channel: 'TENANT',
          tenantId,
          sentAt: Utils.normalizeUtcIso(now) || Utils.nowIso(),
        });

        results.tenantDispatches.push({
          tenantId,
          alertId: alert.id,
          recipientCount: recipients.length,
        });
      } catch (err) {
        const failInfo = {
          channel: 'TENANT',
          tenantId,
          alertId: alert.id,
          error: err?.message || 'Tenant notification delivery failed',
        };
        await this.logDeliveryFailure(failInfo);
        results.failures.push(failInfo);
      }
    }

    return results;
  }
}

// ==================================================
// Main Orchestrator: AISecurity
// ==================================================

class AISecurity {
  constructor(config = {}) {
    this.boundaries = SecurityBoundaries;
    this.enforcement = ENFORCEMENT_RESPONSIBILITY;
    this.eventIntegration = new SecurityEventIntegration(config);
    this.accountAdvisor = new AccountSecurityAdvisor(config.accountThresholds);
    this.paymentAdvisor = new PaymentSecurityAdvisor();
    this.orderAdvisor = new OrderSecurityAdvisor();
    this.systemAdvisor = new SystemHealthAdvisor(config.systemThresholds);
    this.databaseAdvisor = new DatabaseAdvisor(config.databaseThresholds);
    this.apiAdvisor = new APISecurityAdvisor();
    this.alertIntelligence = new AIAlertIntelligence(config.alertConfig);
    this.adminIntelligence = new AdminIntelligence();
    this.notifier = new SecurityAlertNotifier({
      notificationSystem: config.notificationSystem || null,
      auditLogSource: config.auditLogSource || config.AuditLog || null,
      dedupWindowMinutes: config.notificationDedupWindowMinutes,
      retentionMaxAgeDays: config.notificationRetentionMaxAgeDays,
    });
  }

  getBoundaries() {
    return this.boundaries.getBoundaries();
  }

  verifyNonEnforcement() {
    return this.boundaries.verifyNonEnforcementGuarantees();
  }

  requestEnforcement(actionName) {
    return this.boundaries.assertAdvisoryOnly(actionName);
  }

  getPaginatedStream(integratedResult, streamName, pagination = {}) {
    const stream = integratedResult?.streams?.[streamName];
    if (!Array.isArray(stream)) {
      return {
        items: [],
        pagination: { page: 1, limit: 0, total: 0, pages: 0, hasNextPage: false },
      };
    }
    return this.eventIntegration.paginateEvents(stream, pagination);
  }

  async runFullAnalysis(data = {}, options = {}) {
    const timestamp = Utils.nowIso();
    const resolvedAuditLogs = await this.eventIntegration.resolveAuditLogs(data);
    const integrated = this.eventIntegration.integrate(data, resolvedAuditLogs, {
      now: options.now,
    });
    const s = integrated.streams;

    const accountSecurity = this.accountAdvisor.analyze(
      s.accountEvents,
      s.loginEvents,
      s.failedLoginEvents
    );

    const paymentSecurity = this.paymentAdvisor.analyze(
      s.paymentEvents,
      s.refundEvents,
      s.payoutEvents,
      s.financialRecords
    );

    const orderSecurity = this.orderAdvisor.analyze(s.orderEvents, s.refundEvents);

    const systemHealth = this.systemAdvisor.analyze({
      backendMetrics: s.backendMetrics,
      apiMetrics: s.apiMetrics,
      databaseMetrics: s.databaseMetrics,
      serverMetrics: s.serverMetrics,
      errorLogs: s.errorLogs,
      availability: s.availability,
    });

    const databaseAnalysis = this.databaseAdvisor.analyze(s.databaseTelemetry);

    const apiSecurity = this.apiAdvisor.analyze(s.apiAccessEvents, s.rateLimitEvents);

    const allFindings = [
      ...accountSecurity.findings,
      ...paymentSecurity.findings,
      ...orderSecurity.findings,
      ...systemHealth.findings,
      ...databaseAnalysis.findings,
      ...apiSecurity.findings,
    ];

    const alertIntelligence = this.alertIntelligence.process(allFindings, {
      now: options.now,
    });

    const adminIntelligence = this.adminIntelligence.analyze({
      alerts: alertIntelligence.alerts,
      accountEvents: [
        ...s.accountEvents,
        ...s.loginEvents,
        ...s.failedLoginEvents,
        ...s.roleChangeEvents,
        ...s.accountStatusEvents,
        ...s.passwordResetEvents,
      ],
      systemFindings: systemHealth.findings,
      auditLogs: s.auditLogs,
      requester: options.requester || data.requester || { role: 'SuperAdmin' },
    });

    const result = {
      meta: {
        module: 'AISecurity.js',
        generatedAt: timestamp,
        mode: this.boundaries.policy.mode,
        analysisBasis: this.enforcement.sourceBasis,
        enforcedBy: this.enforcement.enforcementOwner,
        boundaries: this.getBoundaries(),
        nonEnforcementVerification: this.verifyNonEnforcement(),
        note: 'AI analyzes only available Logs, Events, and Metrics (including AuditLog) in read-only advisory mode. Actual Security Enforcement belongs to Backend Authentication, Authorization & Security Middleware.',
      },
      integration: {
        analysisBasis: integrated.analysisBasis,
        enforcedBy: integrated.enforcedBy,
        tenantScope: integrated.tenantScope,
        auditLogConnected: integrated.auditLogConnected,
        sourceStatuses: integrated.sourceStatuses,
        retentionSummary: integrated.retentionSummary,
        counts: {
          auditLogs: s.auditLogs.length,
          authenticationLogs: s.authenticationLogs.length,
          loginEvents: s.loginEvents.length,
          loginSuccessEvents: s.loginSuccessEvents.length,
          failedLoginEvents: s.failedLoginEvents.length,
          passwordResetEvents: s.passwordResetEvents.length,
          roleChangeEvents: s.roleChangeEvents.length,
          accountStatusEvents: s.accountStatusEvents.length,
          accountEvents: s.accountEvents.length,
          apiAccessEvents: s.apiAccessEvents.length,
          rateLimitEvents: s.rateLimitEvents.length,
          paymentEvents: s.paymentEvents.length,
          refundEvents: s.refundEvents.length,
          payoutEvents: s.payoutEvents.length,
          orderEvents: s.orderEvents.length,
          webhookEvents: s.webhookEvents.length,
          errorLogs: s.errorLogs.length,
        },
      },
      modules: {
        accountSecurity,
        paymentSecurity,
        orderSecurity,
        systemHealth,
        databaseAnalysis,
        apiSecurity,
      },
      alertIntelligence,
      adminIntelligence,
      securityBoundaries: this.getBoundaries(),
    };

    if (options.dispatchNotifications === true) {
      result.notifications = await this.notifier.dispatchNotifications(result, {
        authorizedUsers: options.authorizedUsers || data.authorizedUsers || [],
        now: options.now,
      });
    }

    return result;
  }
}

// ==================================================
// Built-In Verification & Test Suite
// ==================================================

async function runAISecuritySelfTests() {
  const sentNotifications = [];
  const mockNotificationSystem = {
    async notifyAdmins(payload) {
      sentNotifications.push({ channel: 'ADMIN', payload });
    },
    async notifyTenantUsers(tenantId, payload) {
      sentNotifications.push({ channel: 'TENANT', tenantId, payload });
    },
  };

  // 1. Empty / malformed audit data test
  const emptyEngine = new AISecurity();
  const emptyRes = await emptyEngine.runFullAnalysis({
    auditLogs: [null, 'bad-entry', 123, {}],
  });
  assert.strictEqual(emptyRes.integration.counts.auditLogs, 1);
  assert.strictEqual(
    emptyRes.integration.sourceStatuses.paymentEvents.status,
    'MISSING_SOURCE_OR_EMPTY'
  );

  // 2. Sample AuditLog + Secret Masking + Tenant Scoping + Positive/Negative Advisor Tests
  const sampleAuditLogs = [
    {
      _id: '507f1f77bcf86cd799439011',
      tenantId: 'tenant-alpha',
      actorId: '507f1f77bcf86cd799439012',
      actorRole: 'Creator',
      action: 'CREATOR_LOGIN_FAILED',
      targetModel: 'Creator',
      targetId: '507f1f77bcf86cd799439012',
      ipAddress: '192.168.1.10',
      createdAt: '2026-12-14T02:00:00.000+05:00',
      metadata: {
        extra: {
          details: {
            success: false,
            country: 'PK',
            password: 'super_secret_password',
            token: 'jwt_secret_token',
          },
        },
      },
    },
    {
      _id: '507f1f77bcf86cd799439013',
      tenantId: 'tenant-alpha',
      actorId: '507f1f77bcf86cd799439012',
      actorRole: 'Creator',
      action: 'CREATOR_LOGIN_FAILED',
      targetModel: 'Creator',
      targetId: '507f1f77bcf86cd799439012',
      ipAddress: '192.168.1.11',
      createdAt: '2026-12-14T02:02:00.000+05:00',
      metadata: { extra: { details: { success: false, country: 'PK' } } },
    },
    {
      _id: '507f1f77bcf86cd799439014',
      tenantId: 'tenant-alpha',
      actorId: '507f1f77bcf86cd799439012',
      actorRole: 'Creator',
      action: 'CREATOR_LOGIN_FAILED',
      targetModel: 'Creator',
      targetId: '507f1f77bcf86cd799439012',
      ipAddress: '192.168.1.12',
      createdAt: '2026-12-14T02:04:00.000+05:00',
      metadata: { extra: { details: { success: false, country: 'US' } } },
    },
    {
      _id: '507f1f77bcf86cd799439015',
      tenantId: 'tenant-beta',
      actorId: '507f1f77bcf86cd799439099',
      actorRole: 'Customer',
      action: 'LOGIN_SUCCESS',
      targetModel: 'Customer',
      targetId: '507f1f77bcf86cd799439099',
      createdAt: '2026-12-14T10:00:00.000Z',
      metadata: { extra: { details: { success: true, country: 'PK' } } },
    },
  ];

  const engine = new AISecurity({ notificationSystem: mockNotificationSystem });
  const alphaRes = await engine.runFullAnalysis(
    {
      tenantId: 'tenant-alpha',
      auditLogs: sampleAuditLogs,
      paymentEvents: [
        {
          id: 'pay-1',
          tenantId: 'tenant-alpha',
          userId: 'cust-1',
          orderId: 'ord-1',
          amountMinor: 500000,
          status: 'Paid',
          gatewayStatus: 'Failed',
          cardNumber: '4111222233334444',
          timestamp: '2026-12-14T08:00:00.000Z',
        },
        {
          id: 'pay-2',
          tenantId: 'tenant-alpha',
          userId: 'cust-1',
          orderId: 'ord-1',
          amountMinor: 500000,
          status: 'Paid',
          gatewayStatus: 'Paid',
          timestamp: '2026-12-14T08:03:00.000Z',
        },
      ],
      orderEvents: [
        {
          id: 'ev-ord-1',
          orderId: 'ord-1',
          userId: 'cust-1',
          tenantId: 'tenant-alpha',
          status: 'Cancelled',
          paymentStatus: 'Paid',
          total: 500000,
          timestamp: '2026-12-14T08:05:00.000Z',
        },
      ],
      refundEvents: [
        {
          id: 'ref-1',
          refundId: 'ref-1',
          orderId: 'ord-1',
          tenantId: 'tenant-alpha',
          amountMinor: 900000,
          originalPaymentAmount: 500000,
          timestamp: '2026-12-14T08:06:00.000Z',
        },
      ],
      database: {
        tenantId: 'tenant-alpha',
        status: 'HEALTHY',
        activeConnections: 10,
        maxConnections: 100,
        slowQueries: [{ table: 'orders', durationMs: 2500 }],
      },
      apiAccessEvents: [
        {
          id: 'api-1',
          tenantId: 'tenant-alpha',
          path: '/api/admin/payouts',
          statusCode: 403,
          clientId: 'user-x',
          timestamp: '2026-12-14T08:07:00.000Z',
        },
      ],
    },
    {
      dispatchNotifications: true,
      authorizedUsers: [
        { id: 'u-alpha', email: 'alpha@example.com', role: 'Creator', tenantId: 'tenant-alpha' },
        { id: 'u-beta', email: 'beta@example.com', role: 'Creator', tenantId: 'tenant-beta' },
      ],
    }
  );

  // Tenant scoping check
  assert.strictEqual(alphaRes.integration.counts.auditLogs, 3);
  // Secret masking check
  const serialized = JSON.stringify(alphaRes);
  assert.strictEqual(serialized.includes('super_secret_password'), false);
  assert.strictEqual(serialized.includes('4111222233334444'), false);
  // Non-enforcement & tenant-isolated notification check
  assert.strictEqual(engine.verifyNonEnforcement().autoBlockDisabled, true);
  assert.strictEqual(engine.requestEnforcement('BLOCK_USER').allowed, false);
  assert.ok(sentNotifications.some((n) => n.channel === 'ADMIN'));
  const tenantNotifs = sentNotifications.filter((n) => n.channel === 'TENANT');
  assert.ok(tenantNotifs.length > 0);
  assert.ok(tenantNotifs.every((n) => n.tenantId === 'tenant-alpha'));

  // Negative test for SuperAdmin report when requester is not SuperAdmin
  const deniedAdmin = new AdminIntelligence().analyze({
    requester: { role: 'Admin' },
    alerts: alphaRes.alertIntelligence.alerts,
  });
  assert.strictEqual(deniedAdmin.superAdminReports.authorized, false);

  // Notification delivery failure logging test
  const failingNotifier = new SecurityAlertNotifier({
    notificationSystem: {
      async notifyAdmins() {
        throw new Error('SMTP timeout');
      },
    },
  });
  const failRes = await failingNotifier.dispatchNotifications(alphaRes, {
    authorizedUsers: [],
  });
  assert.strictEqual(failRes.failures.length, 1);
  assert.strictEqual(failingNotifier.deliveryFailures.length, 1);

  return {
    passed: true,
    testsExecuted: 6,
    sampleAlertCount: alphaRes.alertIntelligence.alerts.length,
  };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    AISecurity,
    SecurityEventIntegration,
    AccountSecurityAdvisor,
    PaymentSecurityAdvisor,
    OrderSecurityAdvisor,
    SystemHealthAdvisor,
    DatabaseAdvisor,
    APISecurityAdvisor,
    AIAlertIntelligence,
    AdminIntelligence,
    SecurityAlertNotifier,
    SecurityBoundaries,
    ENFORCEMENT_RESPONSIBILITY,
    DEFAULT_RETENTION_POLICY,
    RISK_PRIORITY,
    ALERT_CATEGORY,
    runAISecuritySelfTests,
  };
}
