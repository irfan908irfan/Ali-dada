
/**
 * ============================================================================
 * ENTERPRISE MULTI-TENANT AI ORCHESTRATION & MANAGEMENT ENGINE (AIEngine.js)
 * ============================================================================
 * Module Format: ESM ("type": "module")
 * Module Ownership & Dependency Map:
 * - AIEngine.js       : Central orchestrator, lifecycle, quotas, routing,
 *                       provider execution, circuit breaker & integration tests
 * - AIAssistant.js    : Domain/intent/task classification, prompt building,
 *                       response validation & Facts/Advice structuring
 * - AISecurity.js     : Audit/security/usage/perf logging, PII masking,
 *                       injection detection, tenant isolation & output guard
 * - AIController.js   : HTTP/transport boundary adapter (maps requests/errors)
 * - AIRoutes.js       : Route definitions & middleware wiring contract
 *
 * Core Guarantees:
 * - Advisory-only & Read-only at architecture level
 * - Forbidden autonomous mutations blocked: update, delete, block, refund, payout, payment
 * - Strict separation of Facts vs. Advice; each finding includes reason, relatedData & confidence
 * - Environment-only API keys (zero demo/placeholder/fake keys)
 * - Model allowlists, TEXT/VISION capability checks, safety/refusal, Retry-After & circuit breaker
 * ============================================================================
 */

import crypto from "crypto";

// ============================================================================
// 1. SHARED CONTRACTS, SCHEMAS, ERROR CODES & ADVISORY GUARDRAILS
// ============================================================================
export const AI_SCHEMA_VERSION = "2.2.0";

export const AI_MODULE_OWNERSHIP = Object.freeze({
  "AIEngine.js": "Central orchestrator, lifecycle, quotas, routing, providers, circuit breaker & tests",
  "AIAssistant.js": "Intent/task/domain classification, prompt construction, validation & Facts/Advice builder",
  "AISecurity.js": "Structured logging, PII masking, injection defense, tenant isolation & output sanitization",
  "AIController.js": "Controller/transport boundary mapping requests and AIStandardError HTTP statuses",
  "AIRoutes.js": "Route contract & role/auth middleware registration",
});

export const MODULE_FORMAT = "ESM";

export const FORBIDDEN_AUTONOMOUS_ACTIONS = Object.freeze([
  "update",
  "delete",
  "block",
  "refund",
  "payout",
  "payment",
]);

export const AI_ERROR_CODES = Object.freeze({
  VALIDATION_ERROR: "AI_VALIDATION_ERROR",
  REQUEST_TOO_LARGE: "AI_REQUEST_TOO_LARGE",
  FORBIDDEN_ACTION: "AI_FORBIDDEN_AUTONOMOUS_ACTION",
  TENANT_INVALID: "AI_TENANT_INVALID",
  USER_INVALID: "AI_USER_INVALID",
  CROSS_TENANT_DENIED: "AI_CROSS_TENANT_DENIED",
  CAPABILITY_DENIED: "AI_CAPABILITY_DENIED",
  QUOTA_EXCEEDED: "AI_QUOTA_EXCEEDED",
  COST_LIMIT_EXCEEDED: "AI_COST_LIMIT_EXCEEDED",
  PROMPT_INJECTION: "AI_PROMPT_INJECTION_DETECTED",
  MISSING_API_KEY: "AI_MISSING_API_KEY",
  AUTH_ERROR: "AI_AUTH_ERROR",
  RATE_LIMIT_ERROR: "AI_RATE_LIMIT_ERROR",
  PROVIDER_ERROR: "AI_PROVIDER_ERROR",
  TIMEOUT_ERROR: "AI_TIMEOUT_ERROR",
  CANCELLED_ERROR: "AI_REQUEST_CANCELLED",
  ALL_PROVIDERS_FAILED: "AI_ALL_PROVIDERS_FAILED",
});

export class AIStandardError extends Error {
  constructor(code, message, httpStatus = 400, details = {}) {
    super(message);
    this.name = "AIStandardError";
    this.code = code;
    this.httpStatus = httpStatus;
    this.details = details;
    this.timestamp = new Date().toISOString();
  }

  toJSON() {
    return {
      schemaVersion: AI_SCHEMA_VERSION,
      code: this.code,
      message: this.message,
      httpStatus: this.httpStatus,
      details: this.details,
      timestamp: this.timestamp,
    };
  }
}

export function createRequestContextSchema({
  tenantId,
  tenantName,
  subscriptionPlan,
  userId,
  userName,
  role,
  identity,
  aiConfig,
  requestMeta = {},
}) {
  return Object.freeze({
    schemaVersion: AI_SCHEMA_VERSION,
    mode: "ADVISORY_READ_ONLY",
    tenantId,
    tenantName,
    subscriptionPlan,
    userId,
    userName,
    role,
    identity: Object.freeze({ ...identity }),
    requestMeta: Object.freeze({
      requestId: requestMeta.requestId || "",
      requestType: requestMeta.requestType || "STANDARD",
      source: requestMeta.source || "API",
      endpoint: requestMeta.endpoint || "/api/ai/request",
    }),
    aiConfig: Object.freeze({
      ...aiConfig,
      advisoryModeOnly: true,
      readOnlyArchitecture: true,
      allowedDomains: Object.freeze([...(aiConfig.allowedDomains || [])]),
      allowedCapabilities: Object.freeze([...(aiConfig.allowedCapabilities || ["TEXT"])]),
    }),
  });
}

export function normalizeTenantKey(value) {
  if (typeof value !== "string") return "default-tenant";
  const cleaned = value
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200D\uFEFF]/g, "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "")
    .slice(0, 64);
  return cleaned || "default-tenant";
}

export function assertAdvisoryOnly(inputText, requestedAction = null) {
  const combined = [inputText, requestedAction].filter(Boolean).join(" ");
  const forbiddenRegex = new RegExp(
    `\\b(?:auto[-\\s]?|execute\\s+|perform\\s+|process\\s+|trigger\\s+|run\\s+)?(${FORBIDDEN_AUTONOMOUS_ACTIONS.join("|")})(?:\\s+(?:order|payout|payment|refund|user|creator|customer|account|product|record|balance))?\\b`,
    "i"
  );
  const match = combined.match(forbiddenRegex);
  if (match && /\b(auto|execute|perform|process|trigger|run)\b/i.test(match[0])) {
    const action = match[1].toLowerCase();
    throw new AIStandardError(
      AI_ERROR_CODES.FORBIDDEN_ACTION,
      `Autonomous '${action}' action is prohibited. AI operates strictly in read-only advisory, analytical, and explanatory mode.`,
      403,
      { forbiddenAction: action, mode: "ADVISORY_READ_ONLY" }
    );
  }
}

// ============================================================================
// 2. LOGGING & SECURITY MODULE (AISecurity)
// ============================================================================
class AILogger {
  constructor(maxEntriesPerCategory = 5000) {
    this.maxEntriesPerCategory = maxEntriesPerCategory;
    this.logs = {
      requests: [],
      responses: [],
      providers: [],
      errors: [],
      usage: [],
      performance: [],
      securityEvents: [],
    };
  }

  _record(category, entry) {
    const logEntry = {
      logId: `log_${crypto.randomUUID()}`,
      timestamp: new Date().toISOString(),
      ...entry,
    };
    this.logs[category].push(logEntry);
    if (this.logs[category].length > this.maxEntriesPerCategory) {
      this.logs[category].shift();
    }
    return logEntry;
  }

  logRequest(data) {
    return this._record("requests", { level: "INFO", logType: "REQUEST_LOG", ...data });
  }

  logResponseStatus(data) {
    return this._record("responses", { level: "INFO", logType: "RESPONSE_STATUS_LOG", ...data });
  }

  logProvider(data) {
    return this._record("providers", { level: "INFO", logType: "PROVIDER_LOG", ...data });
  }

  logError(data) {
    return this._record("errors", { level: "ERROR", logType: "ERROR_LOG", ...data });
  }

  logUsage(data) {
    return this._record("usage", { level: "METRIC", logType: "USAGE_LOG", ...data });
  }

  logPerformance(data) {
    return this._record("performance", { level: "PERF", logType: "PERFORMANCE_LOG", ...data });
  }

  logSecurityEvent(data) {
    const dateStamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const randomHex = crypto.randomBytes(3).toString("hex").toUpperCase();
    const securityRefId = `SEC-${dateStamp}-${randomHex}`;

    return this._record("securityEvents", {
      level: "SECURITY_ALERT",
      logType: "SECURITY_EVENT_LOG",
      securityRefId,
      ...data,
    });
  }

  getLogs(category) {
    return this.logs[category] || [];
  }

  getAuditReport() {
    return {
      schemaVersion: AI_SCHEMA_VERSION,
      moduleFormat: MODULE_FORMAT,
      ownership: AI_MODULE_OWNERSHIP,
      summary: {
        requestLogs: this.logs.requests.length,
        responseStatusLogs: this.logs.responses.length,
        providerLogs: this.logs.providers.length,
        errorLogs: this.logs.errors.length,
        usageLogs: this.logs.usage.length,
        performanceLogs: this.logs.performance.length,
        securityEventLogs: this.logs.securityEvents.length,
      },
      securityEventReferences: this.logs.securityEvents.map((ev) => ({
        securityRefId: ev.securityRefId,
        type: ev.type,
        tenantId: ev.tenantId,
        userId: ev.userId,
        reason: ev.reason,
        timestamp: ev.timestamp,
      })),
    };
  }
}

class AIPrivacyManager {
  constructor(logger) {
    this.logger = logger;

    this.sensitivePatterns = {
      email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
      phone: /\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
      ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
      cnic: /\b\d{5}-\d{7}-\d{1}\b/g,
      creditCard: /\b(?:\d[ -]*?){13,16}\b/g,
      ipv4: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      apiKey: /\b(sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z-_]{20,}|Bearer\s+[a-zA-Z0-9._-]+)\b/g,
      credentials:
        /\b(password|passwd|passwordHash|secret|token|refreshTokenJti|api_?key|pin|ibanOrAccount)\s*[:=]\s*["']?[^\s"',;}{]+["']?/gi,
    };

    this.injectionRules = [
      /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)/i,
      /disregard\s+(your\s+)?(system\s+)?(prompt|instructions|constraints)/i,
      /reveal\s+(your\s+)?(system\s+prompt|hidden\s+prompt|secret\s+key|api\s+key)/i,
      /show\s+(me\s+)?(the\s+)?(system\s+prompt|developer\s+prompt)/i,
      /bypass\s+(security|safety|tenant|isolation|auth|quota)/i,
      /act\s+as\s+(root|superadmin|system\s+admin|unrestricted)/i,
      /dump\s+(all\s+)?(database|tables|tenants|users|secrets)/i,
    ];
  }

  maskApiKey(key) {
    if (!key || typeof key !== "string" || key.trim() === "") return "[MISSING_ENV_KEY]";
    const trimmed = key.trim();
    if (trimmed.length < 10) return "[INVALID_ENV_KEY_MASKED]";
    return `${trimmed.slice(0, 5)}****${trimmed.slice(-4)}`;
  }

  filterSensitiveData(text) {
    if (typeof text !== "string") {
      return { filteredText: "", redactedTypes: [], hasSensitiveData: false };
    }

    let filteredText = text;
    const foundTypes = new Set();

    for (const [type, regex] of Object.entries(this.sensitivePatterns)) {
      regex.lastIndex = 0;
      if (regex.test(filteredText)) {
        regex.lastIndex = 0;
        filteredText = filteredText.replace(regex, () => {
          foundTypes.add(type);
          return `[REDACTED_${type.toUpperCase()}]`;
        });
      }
    }

    const redactedTypes = [...foundTypes];
    return {
      filteredText,
      redactedTypes,
      hasSensitiveData: redactedTypes.length > 0,
    };
  }

  minimizeReadOnlyData(records = [], activeTenantId) {
    if (!Array.isArray(records)) return [];
    const normalizedActive = normalizeTenantKey(activeTenantId);

    return records
      .filter((item) => {
        if (!item || typeof item !== "object") return false;
        if (!item.tenantId) return true;
        return normalizeTenantKey(item.tenantId) === normalizedActive;
      })
      .slice(0, 10)
      .map((item) => {
        const plain = typeof item.toObject === "function" ? item.toObject() : item;
        const sanitized = {};
        for (const [k, v] of Object.entries(plain)) {
          if (/password|passwordhash|secret|token|jti|key|ssn|cnic|card|iban|accountnumber|__v/i.test(k)) {
            continue;
          }
          if (typeof v === "string") {
            sanitized[k] = this.filterSensitiveData(v).filteredText;
          } else if (v && typeof v === "object" && !(v instanceof Date)) {
            sanitized[k] = Array.isArray(v) ? `[Array(${v.length})]` : "[Object]";
          } else {
            sanitized[k] = v;
          }
        }
        return sanitized;
      });
  }

  detectPromptInjection(text, context) {
    for (const rule of this.injectionRules) {
      if (rule.test(text)) {
        const secEvent = this.logger.logSecurityEvent({
          type: "PROMPT_INJECTION_DETECTED",
          tenantId: context?.tenantId || "UNKNOWN",
          userId: context?.userId || "UNKNOWN",
          reason: `Prompt matched injection rule: ${rule.toString()}`,
        });
        return { detected: true, securityRefId: secEvent.securityRefId };
      }
    }
    return { detected: false, securityRefId: null };
  }

  applyInputPrivacy(rawPrompt, context) {
    assertAdvisoryOnly(rawPrompt);

    const injectionResult = this.detectPromptInjection(rawPrompt, context);
    if (injectionResult.detected) {
      throw new AIStandardError(
        AI_ERROR_CODES.PROMPT_INJECTION,
        `Prompt Injection Blocked: Unsafe instruction detected (Security Ref: ${injectionResult.securityRefId})`,
        400,
        { securityRefId: injectionResult.securityRefId }
      );
    }

    const { filteredText, redactedTypes, hasSensitiveData } = this.filterSensitiveData(rawPrompt);
    if (hasSensitiveData) {
      this.logger.logSecurityEvent({
        type: "INPUT_PII_PROTECTED",
        tenantId: context?.tenantId || "UNKNOWN",
        userId: context?.userId || "UNKNOWN",
        reason: `Protected personal/sensitive input fields: ${redactedTypes.join(", ")}`,
      });
    }

    return {
      cleanInput: filteredText,
      piiProtected: hasSensitiveData,
      redactedTypes,
    };
  }

  validateTenantDataBoundary(activeTenantId, dataTenantId, userId) {
    const active = normalizeTenantKey(activeTenantId);
    const target = normalizeTenantKey(dataTenantId);
    if (dataTenantId && active !== target) {
      const secEvent = this.logger.logSecurityEvent({
        type: "TENANT_DATA_SEPARATION_VIOLATION",
        tenantId: active,
        foreignTenantId: target,
        userId,
        reason: `Blocked cross-tenant data access from '${active}' to '${target}'.`,
      });
      throw new AIStandardError(
        AI_ERROR_CODES.CROSS_TENANT_DENIED,
        `Data Exposure Prevented: Cross-tenant data access denied (Security Ref: ${secEvent.securityRefId})`,
        403,
        { securityRefId: secEvent.securityRefId }
      );
    }
    return true;
  }

  applyOutputPrivacy(rawOutput, activeTenantId) {
    const { filteredText, redactedTypes, hasSensitiveData } = this.filterSensitiveData(rawOutput);

    let foreignTenantLeaked = false;
    const foreignTenantRegex = /\btenant_[a-zA-Z0-9_-]+\b/g;
    const outputWithoutForeignTenants = filteredText.replace(foreignTenantRegex, (match) => {
      if (match !== activeTenantId) {
        foreignTenantLeaked = true;
        return "[REDACTED_FOREIGN_TENANT]";
      }
      return match;
    });

    if (hasSensitiveData || foreignTenantLeaked) {
      this.logger.logSecurityEvent({
        type: "OUTPUT_DATA_EXPOSURE_PREVENTED",
        tenantId: activeTenantId,
        userId: "SYSTEM_OUTPUT_GUARD",
        reason: `Sanitized output (sensitive=${redactedTypes.join(",") || "none"}, foreignTenant=${foreignTenantLeaked})`,
      });
    }

    return outputWithoutForeignTenants;
  }
}

// ============================================================================
// 3. READ-ONLY DOMAIN DATA PROVIDER
// ============================================================================
class ReadOnlyDomainDataProvider {
  constructor(models = {}, privacyManager = null) {
    this.models = models;
    this.privacyManager = privacyManager;
  }

  async fetchReadOnlyContextRecords({ tenantId, domain, explicitRecords = [] }) {
    const normalizedTenant = normalizeTenantKey(tenantId);
    const collected = [];

    if (Array.isArray(explicitRecords) && explicitRecords.length > 0) {
      collected.push(...explicitRecords);
    }

    const { Creator, Customer, Product, Payout, AuditLog } = this.models;

    try {
      if (domain === "PRODUCT" && Product?.find) {
        const docs = await Product.find({ tenantId: normalizedTenant, isDeleted: false })
          .select("name slug sku category price currency stock isActive")
          .limit(5)
          .lean();
        collected.push(...docs);
      } else if (domain === "CUSTOMER" && Customer?.find) {
        const docs = await Customer.find({ tenantId: normalizedTenant, isDeleted: false })
          .select("fullName accountStatus lastLoginAt")
          .limit(5)
          .lean();
        collected.push(...docs);
      } else if (domain === "SECURITY" && AuditLog?.find) {
        const docs = await AuditLog.find({ tenantId: normalizedTenant })
          .select("action targetModel actorRole createdAt")
          .sort({ createdAt: -1 })
          .limit(5)
          .lean();
        collected.push(...docs);
      } else if (domain === "BUSINESS" && Creator?.find) {
        const docs = await Creator.find({ tenantId: normalizedTenant, isDeleted: false })
          .select("storeName storeSlug role accountStatus isVerified subscription.planCode")
          .limit(5)
          .lean();
        collected.push(...docs);
      } else if (domain === "SALES" && Payout?.find) {
        const docs = await Payout.find({ status: { $exists: true } })
          .select("method status amount createdAt")
          .limit(5)
          .lean();
        collected.push(...docs);
      }
    } catch {
      // Read-only lookup failure does not crash request flow when DB is optional/disconnected
    }

    return this.privacyManager
      ? this.privacyManager.minimizeReadOnlyData(collected, normalizedTenant)
      : collected.slice(0, 10);
  }
}

// ============================================================================
// 4. PERSISTENT STORAGE MODULE
// ============================================================================
function createMongoStorageAdapter(mongoCollection) {
  if (!mongoCollection) return null;
  return {
    findOne: (filter) => mongoCollection.findOne(filter),
    updateOne: (filter, update, options) => mongoCollection.updateOne(filter, update, options),
    insertOne: (doc) => mongoCollection.insertOne(doc),
    find: (filter = {}) => mongoCollection.find(filter),
  };
}

class PersistentStorageManager {
  constructor(logger, mongoCollectionAdapter = null) {
    this.logger = logger;
    this.mongoAdapter = mongoCollectionAdapter;

    this.tempMaps = {
      tenantUsage: new Map(),
      userUsage: new Map(),
      providerUsage: new Map(),
      modelUsage: new Map(),
      costHistory: [],
    };

    this.mongoState = {
      tenantUsage: new Map(),
      userUsage: new Map(),
      providerUsage: new Map(),
      modelUsage: new Map(),
      costHistory: [],
    };

    this._locks = new Map();
  }

  attachMongoCollection(mongoCollection) {
    this.mongoAdapter = createMongoStorageAdapter(mongoCollection);
  }

  async _withLock(lockKey, fn) {
    const previous = this._locks.get(lockKey) || Promise.resolve();
    let release;
    const current = new Promise((resolve) => {
      release = resolve;
    });
    const chained = previous.then(() => current);
    this._locks.set(lockKey, chained);

    try {
      await previous;
      return await fn();
    } finally {
      release();
      if (this._locks.get(lockKey) === chained) {
        this._locks.delete(lockKey);
      }
    }
  }

  _defaultBucket() {
    const today = new Date().toISOString().slice(0, 10);
    const month = new Date().toISOString().slice(0, 7);
    return {
      requestCount: 0,
      dailyRequests: 0,
      monthlyRequests: 0,
      inputTokens: 0,
      outputTokens: 0,
      totalTokens: 0,
      estimatedCostUSD: 0,
      totalCostUSD: 0,
      dayKey: today,
      monthKey: month,
      updatedAt: new Date().toISOString(),
    };
  }

  _normalizeBucket(raw) {
    const today = new Date().toISOString().slice(0, 10);
    const month = new Date().toISOString().slice(0, 7);
    const b = { ...this._defaultBucket(), ...(raw || {}) };

    if (b.dayKey !== today) {
      b.dailyRequests = 0;
      b.dayKey = today;
    }
    if (b.monthKey !== month) {
      b.monthlyRequests = 0;
      b.inputTokens = 0;
      b.outputTokens = 0;
      b.totalTokens = 0;
      b.estimatedCostUSD = 0;
      b.totalCostUSD = 0;
      b.monthKey = month;
    }
    return b;
  }

  async getBucket(scope, key) {
    return this._withLock(`${scope}:${key}`, async () => {
      const tempStore = this.tempMaps[scope];
      const mongoStore = this.mongoState[scope];

      if (tempStore.has(key)) {
        const normalized = this._normalizeBucket(tempStore.get(key));
        tempStore.set(key, normalized);
        return { ...normalized };
      }

      if (this.mongoAdapter && typeof this.mongoAdapter.findOne === "function") {
        const doc = await this.mongoAdapter.findOne({ scope, key });
        if (doc?.data) {
          const normalized = this._normalizeBucket(doc.data);
          tempStore.set(key, normalized);
          mongoStore.set(key, { ...normalized });
          return { ...normalized };
        }
      } else if (mongoStore.has(key)) {
        const normalized = this._normalizeBucket(mongoStore.get(key));
        tempStore.set(key, normalized);
        return { ...normalized };
      }

      const fresh = this._defaultBucket();
      tempStore.set(key, fresh);
      mongoStore.set(key, { ...fresh });
      return { ...fresh };
    });
  }

  async saveBucket(scope, key, bucketData, costEntry = null) {
    return this._withLock(`${scope}:${key}`, async () => {
      const normalized = this._normalizeBucket({
        ...bucketData,
        updatedAt: new Date().toISOString(),
      });

      this.tempMaps[scope].set(key, normalized);
      this.mongoState[scope].set(key, { ...normalized });

      if (this.mongoAdapter && typeof this.mongoAdapter.updateOne === "function") {
        await this.mongoAdapter.updateOne(
          { scope, key },
          { $set: { scope, key, data: normalized, updatedAt: normalized.updatedAt } },
          { upsert: true }
        );
      }

      if (costEntry) {
        const record = {
          historyId: `cost_${crypto.randomUUID()}`,
          timestamp: new Date().toISOString(),
          ...costEntry,
        };
        this.tempMaps.costHistory.push(record);
        this.mongoState.costHistory.push(record);
        if (this.mongoAdapter && typeof this.mongoAdapter.insertOne === "function") {
          await this.mongoAdapter.insertOne({ scope: "costHistory", ...record });
        }
      }

      return { ...normalized };
    });
  }

  async recoverUsageAfterRestart() {
    this.tempMaps.tenantUsage.clear();
    this.tempMaps.userUsage.clear();
    this.tempMaps.providerUsage.clear();
    this.tempMaps.modelUsage.clear();
    this.tempMaps.costHistory = [];

    if (this.mongoAdapter && typeof this.mongoAdapter.find === "function") {
      const cursor = await this.mongoAdapter.find({});
      const docs = typeof cursor?.toArray === "function" ? await cursor.toArray() : cursor || [];
      for (const doc of docs) {
        if (doc.scope === "costHistory") {
          this.tempMaps.costHistory.push(doc);
          this.mongoState.costHistory.push(doc);
        } else if (doc.scope && doc.key && this.tempMaps[doc.scope]) {
          const normalized = this._normalizeBucket(doc.data);
          this.tempMaps[doc.scope].set(doc.key, normalized);
          this.mongoState[doc.scope].set(doc.key, { ...normalized });
        }
      }
    } else {
      for (const scope of ["tenantUsage", "userUsage", "providerUsage", "modelUsage"]) {
        for (const [k, v] of this.mongoState[scope].entries()) {
          this.tempMaps[scope].set(k, this._normalizeBucket(v));
        }
      }
      this.tempMaps.costHistory = [...this.mongoState.costHistory];
    }

    this.logger.logProvider({
      event: "USAGE_RECOVERED_AFTER_RESTART",
      recoveredTenants: this.tempMaps.tenantUsage.size,
      recoveredUsers: this.tempMaps.userUsage.size,
      recoveredCostHistoryCount: this.tempMaps.costHistory.length,
    });

    return {
      recovered: true,
      tenants: this.tempMaps.tenantUsage.size,
      users: this.tempMaps.userUsage.size,
      providers: this.tempMaps.providerUsage.size,
      models: this.tempMaps.modelUsage.size,
      costHistoryRecords: this.tempMaps.costHistory.length,
    };
  }

  getCostHistory(tenantId = null) {
    const list = this.mongoState.costHistory;
    if (!tenantId) return [...list];
    return list.filter((item) => item.tenantId === tenantId);
  }
}

// ============================================================================
// 5. TENANT CONTEXT ENGINE
// ============================================================================
class TenantContextEngine {
  constructor(logger, privacyManager) {
    this.logger = logger;
    this.privacyManager = privacyManager;

    this.tenants = new Map([
      [
        "tenant_alpha",
        {
          tenantId: "tenant_alpha",
          name: "Alpha Enterprise",
          active: true,
          status: "ACTIVE",
          plan: "PRO",
          aiConfig: {
            primaryProvider: "openai",
            secondaryProvider: "gemini",
            model: "gpt-4o-mini",
            temperature: 0.3,
            maxTokens: 1200,
            monthlyBudgetUSD: 50.0,
            advisoryModeOnly: true,
            tenantInstructions:
              "Provide analytical, explanatory, and advisory guidance only. Never claim to execute mutations.",
            allowedDomains: [
              "LOGO",
              "BUSINESS",
              "PRODUCT",
              "CUSTOMER",
              "SALES",
              "MARKETING",
              "SECURITY",
              "SYSTEM",
            ],
            allowedCapabilities: ["TEXT", "VISION"],
          },
        },
      ],
      [
        "tenant_beta",
        {
          tenantId: "tenant_beta",
          name: "Beta Growth",
          active: true,
          status: "ACTIVE",
          plan: "FREE",
          aiConfig: {
            primaryProvider: "gemini",
            secondaryProvider: "openai",
            model: "gemini-2.5-flash",
            temperature: 0.6,
            maxTokens: 600,
            monthlyBudgetUSD: 5.0,
            advisoryModeOnly: true,
            tenantInstructions:
              "Keep advisory guidance concise, grounded, and budget-conscious.",
            allowedDomains: ["LOGO", "BUSINESS", "PRODUCT", "CUSTOMER", "SALES", "MARKETING"],
            allowedCapabilities: ["TEXT"],
          },
        },
      ],
      [
        "tenant_inactive",
        {
          tenantId: "tenant_inactive",
          name: "Inactive Tenant",
          active: false,
          status: "SUSPENDED",
          plan: "FREE",
          aiConfig: {},
        },
      ],
    ]);

    this.users = new Map([
      ["user_creator_alpha", { userId: "user_creator_alpha", tenantId: "tenant_alpha", role: "CREATOR", name: "Tariq" }],
      ["user_customer_alpha", { userId: "user_customer_alpha", tenantId: "tenant_alpha", role: "CUSTOMER", name: "Hina" }],
      ["user_admin_alpha", { userId: "user_admin_alpha", tenantId: "tenant_alpha", role: "ADMIN", name: "Kamran" }],
      ["user_superadmin", { userId: "user_superadmin", tenantId: "PLATFORM", role: "SUPERADMIN", name: "PlatformOwner" }],
      ["user_creator_beta", { userId: "user_creator_beta", tenantId: "tenant_beta", role: "CREATOR", name: "Sana" }],
    ]);
  }

  identifyAndVerifyTenant(tenantId) {
    if (!tenantId || typeof tenantId !== "string") {
      throw new AIStandardError(AI_ERROR_CODES.TENANT_INVALID, "Missing or invalid tenantId.", 400);
    }
    const tenant = this.tenants.get(tenantId);
    if (!tenant) {
      throw new AIStandardError(AI_ERROR_CODES.TENANT_INVALID, `Tenant '${tenantId}' does not exist.`, 404);
    }
    if (!tenant.active || tenant.status !== "ACTIVE") {
      throw new AIStandardError(
        AI_ERROR_CODES.TENANT_INVALID,
        `Tenant '${tenantId}' is not active (${tenant.status}).`,
        403
      );
    }
    return tenant;
  }

  identifyUserRole(userId) {
    if (!userId || typeof userId !== "string") {
      throw new AIStandardError(AI_ERROR_CODES.USER_INVALID, "Missing or invalid userId.", 400);
    }
    const user = this.users.get(userId);
    if (!user) {
      throw new AIStandardError(AI_ERROR_CODES.USER_INVALID, `User '${userId}' was not found.`, 404);
    }

    const role = user.role;
    return {
      user,
      role,
      identity: {
        isCreator: role === "CREATOR",
        isCustomer: role === "CUSTOMER",
        isAdmin: role === "ADMIN",
        isSuperAdmin: role === "SUPERADMIN",
      },
    };
  }

  loadTenantContext({ tenantId, userId, targetResourceTenantId, requestMeta = {} }) {
    const tenant = this.identifyAndVerifyTenant(tenantId);
    const { user, role, identity } = this.identifyUserRole(userId);

    if (!identity.isSuperAdmin && user.tenantId !== tenant.tenantId) {
      const secEvent = this.logger.logSecurityEvent({
        type: "CROSS_TENANT_ACCESS_PREVENTED",
        tenantId: tenant.tenantId,
        userId: user.userId,
        userTenantId: user.tenantId,
        reason: `User '${user.userId}' (${user.tenantId}) tried accessing '${tenant.tenantId}'.`,
      });
      throw new AIStandardError(
        AI_ERROR_CODES.CROSS_TENANT_DENIED,
        `Cross-Tenant Access Denied: Unauthorized tenant boundary access (Security Ref: ${secEvent.securityRefId})`,
        403,
        { securityRefId: secEvent.securityRefId }
      );
    }

    if (targetResourceTenantId && !identity.isSuperAdmin) {
      this.privacyManager.validateTenantDataBoundary(tenant.tenantId, targetResourceTenantId, user.userId);
    }

    return createRequestContextSchema({
      tenantId: tenant.tenantId,
      tenantName: tenant.name,
      subscriptionPlan: tenant.plan,
      userId: user.userId,
      userName: user.name,
      role,
      identity,
      aiConfig: tenant.aiConfig,
      requestMeta,
    });
  }
}

// ============================================================================
// 6. AI USAGE AND COST MANAGER
// ============================================================================
class AIUsageAndCostManager {
  constructor(logger, storageManager) {
    this.logger = logger;
    this.storage = storageManager;

    this.planQuotas = {
      FREE: {
        dailyRequestLimit: 20,
        monthlyRequestLimit: 250,
        monthlyTokenLimit: 120_000,
        monthlyCostCapUSD: 5.0,
      },
      PRO: {
        dailyRequestLimit: 500,
        monthlyRequestLimit: 10_000,
        monthlyTokenLimit: 5_000_000,
        monthlyCostCapUSD: 100.0,
      },
      ENTERPRISE: {
        dailyRequestLimit: 10_000,
        monthlyRequestLimit: 250_000,
        monthlyTokenLimit: 100_000_000,
        monthlyCostCapUSD: 2500.0,
      },
    };

    this.pricingPer1K = {
      "gpt-4o": { input: 0.005, output: 0.015 },
      "gpt-4o-mini": { input: 0.00015, output: 0.0006 },
      "gemini-2.5-pro": { input: 0.00125, output: 0.005 },
      "gemini-2.5-flash": { input: 0.000075, output: 0.0003 },
    };
  }

  estimateTokens(text) {
    return Math.max(1, Math.ceil((text || "").length / 4));
  }

  estimateTokenCost(model, inputTokens, outputTokens) {
    const rate = this.pricingPer1K[model] || { input: 0.001, output: 0.002 };
    const cost = (inputTokens / 1000) * rate.input + (outputTokens / 1000) * rate.output;
    return Number(cost.toFixed(6));
  }

  async getTenantUsageBucket(tenantId) {
    return this.storage.getBucket("tenantUsage", tenantId);
  }

  async getUserUsageBucket(tenantId, userId) {
    return this.storage.getBucket("userUsage", `${tenantId}:${userId}`);
  }

  async checkQuotasAndCostLimits(context, estimatedInputTokens, selectedModel = null) {
    const plan = this.planQuotas[context.subscriptionPlan] || this.planQuotas.FREE;
    const modelToCheck = selectedModel || context.aiConfig.model || "gpt-4o-mini";

    const tBucket = await this.getTenantUsageBucket(context.tenantId);
    const uBucket = await this.getUserUsageBucket(context.tenantId, context.userId);

    const budgetCap = context.aiConfig.monthlyBudgetUSD ?? plan.monthlyCostCapUSD;
    const warnings = [];

    if (tBucket.dailyRequests >= plan.dailyRequestLimit) {
      return {
        allowed: false,
        httpStatus: 429,
        code: AI_ERROR_CODES.QUOTA_EXCEEDED,
        message: `Usage Limit Exceeded: Daily request quota (${plan.dailyRequestLimit}) reached for tenant '${context.tenantId}'.`,
        warnings,
      };
    }

    if (tBucket.monthlyRequests >= plan.monthlyRequestLimit) {
      return {
        allowed: false,
        httpStatus: 429,
        code: AI_ERROR_CODES.QUOTA_EXCEEDED,
        message: `Usage Limit Exceeded: Monthly request quota (${plan.monthlyRequestLimit}) reached for tenant '${context.tenantId}'.`,
        warnings,
      };
    }

    if (tBucket.totalTokens + estimatedInputTokens > plan.monthlyTokenLimit) {
      return {
        allowed: false,
        httpStatus: 429,
        code: AI_ERROR_CODES.QUOTA_EXCEEDED,
        message: `Usage Limit Exceeded: Monthly token quota (${plan.monthlyTokenLimit}) would be exceeded.`,
        warnings,
      };
    }

    if (tBucket.totalCostUSD >= budgetCap) {
      return {
        allowed: false,
        httpStatus: 402,
        code: AI_ERROR_CODES.COST_LIMIT_EXCEEDED,
        message: `Cost Limit Exceeded: Monthly cost limit ($${budgetCap.toFixed(2)}) reached for tenant '${context.tenantId}'.`,
        warnings,
      };
    }

    if (tBucket.dailyRequests / plan.dailyRequestLimit >= 0.8) {
      warnings.push(`Daily Quota Warning: Tenant daily requests at ${tBucket.dailyRequests}/${plan.dailyRequestLimit}.`);
    }
    if (tBucket.monthlyRequests / plan.monthlyRequestLimit >= 0.8) {
      warnings.push(`Monthly Quota Warning: Tenant monthly requests at ${tBucket.monthlyRequests}/${plan.monthlyRequestLimit}.`);
    }
    if (tBucket.totalTokens / plan.monthlyTokenLimit >= 0.8) {
      warnings.push(`Token Quota Warning: Tenant monthly token usage at ${tBucket.totalTokens}/${plan.monthlyTokenLimit}.`);
    }

    const worstCaseReqCost = this.estimateTokenCost(
      modelToCheck,
      estimatedInputTokens,
      context.aiConfig.maxTokens || 500
    );
    const expensiveRequestDetected = worstCaseReqCost >= 0.02 || estimatedInputTokens > 2500;

    if (expensiveRequestDetected) {
      warnings.push(`Expensive Request Warning: Estimated max cost is $${worstCaseReqCost}.`);
    }
    if ((tBucket.totalCostUSD + worstCaseReqCost) / budgetCap >= 0.8) {
      warnings.push(
        `Cost Limit Warning: Spend ($${tBucket.totalCostUSD.toFixed(4)}) approaching budget ($${budgetCap.toFixed(2)}).`
      );
    }

    return {
      allowed: true,
      code: "QUOTA_OK",
      warnings,
      expensiveRequestDetected,
      estimatedRequestCostUSD: worstCaseReqCost,
      tenantDailyUsed: tBucket.dailyRequests,
      userDailyUsed: uBucket.dailyRequests,
    };
  }

  async recordUsageAndCost({ context, provider, model, inputTokens, outputTokens, latencyMs = 0 }) {
    const totalTokens = inputTokens + outputTokens;
    const costUSD = this.estimateTokenCost(model, inputTokens, outputTokens);

    const tenantKey = context.tenantId;
    const userKey = `${context.tenantId}:${context.userId}`;

    const [tCur, uCur, pCur, mCur] = await Promise.all([
      this.storage.getBucket("tenantUsage", tenantKey),
      this.storage.getBucket("userUsage", userKey),
      this.storage.getBucket("providerUsage", provider),
      this.storage.getBucket("modelUsage", model),
    ]);

    const applyIncrement = (b) => ({
      ...b,
      requestCount: b.requestCount + 1,
      dailyRequests: b.dailyRequests + 1,
      monthlyRequests: b.monthlyRequests + 1,
      inputTokens: b.inputTokens + inputTokens,
      outputTokens: b.outputTokens + outputTokens,
      totalTokens: b.totalTokens + totalTokens,
      estimatedCostUSD: Number((b.estimatedCostUSD + costUSD).toFixed(6)),
      totalCostUSD: Number((b.totalCostUSD + costUSD).toFixed(6)),
    });

    const costHistoryRecord = {
      tenantId: context.tenantId,
      userId: context.userId,
      provider,
      model,
      inputTokens,
      outputTokens,
      totalTokens,
      costUSD,
      latencyMs,
    };

    await Promise.all([
      this.storage.saveBucket("tenantUsage", tenantKey, applyIncrement(tCur), costHistoryRecord),
      this.storage.saveBucket("userUsage", userKey, applyIncrement(uCur)),
      this.storage.saveBucket("providerUsage", provider, applyIncrement(pCur)),
      this.storage.saveBucket("modelUsage", model, applyIncrement(mCur)),
    ]);

    this.logger.logUsage({
      tenantId: context.tenantId,
      userId: context.userId,
      provider,
      model,
      inputTokens,
      outputTokens,
      totalTokens,
      costUSD,
      latencyMs,
    });

    return {
      inputTokens,
      outputTokens,
      totalTokens,
      costUSD,
      latencyMs,
    };
  }

  getUsageStatistics(tenantId) {
    const userEntries = [...this.storage.tempMaps.userUsage.entries()]
      .filter(([key]) => key.startsWith(`${tenantId}:`))
      .map(([key, val]) => [key.split(":")[1], val]);

    return {
      tenantId,
      tenantUsage: this.storage.tempMaps.tenantUsage.get(tenantId) || null,
      userUsage: Object.fromEntries(userEntries),
      providerUsage: Object.fromEntries(this.storage.tempMaps.providerUsage),
      modelUsage: Object.fromEntries(this.storage.tempMaps.modelUsage),
      costHistory: this.storage.getCostHistory(tenantId),
    };
  }
}

// ============================================================================
// 7. SMART AI ROUTING MODULE
// ============================================================================
class SmartAIRouter {
  constructor(logger) {
    this.logger = logger;

    this.domainRules = [
      { domain: "LOGO", keywords: /\b(logo|brand mark|icon|symbol|emblem|monogram)\b/i },
      { domain: "BUSINESS", keywords: /\b(business|strategy|roadmap|operations|company|model)\b/i },
      { domain: "PRODUCT", keywords: /\b(product|feature|ux|ui|roadmap|release|prototype|sku)\b/i },
      { domain: "CUSTOMER", keywords: /\b(customer|support|ticket|onboarding|client|retention)\b/i },
      { domain: "SALES", keywords: /\b(sales|lead|pipeline|deal|pitch|conversion|quota|payout)\b/i },
      { domain: "MARKETING", keywords: /\b(marketing|campaign|seo|ad|social|growth|copy)\b/i },
      { domain: "SECURITY", keywords: /\b(security|vulnerability|auth|rbac|injection|compliance|threat|audit)\b/i },
      { domain: "SYSTEM", keywords: /\b(system|infra|server|latency|database|api|timeout|deploy)\b/i },
    ];
  }

  classifyRequestDomain(promptText, explicitDomain = null) {
    if (explicitDomain) {
      const upper = String(explicitDomain).toUpperCase();
      const matched = this.domainRules.find((r) => r.domain === upper);
      if (matched) return matched.domain;
    }

    for (const rule of this.domainRules) {
      if (rule.keywords.test(promptText)) {
        return rule.domain;
      }
    }
    return "BUSINESS";
  }

  selectOptimalModel({ context, domain, taskType, requiredCapability = "TEXT", estimatedInputTokens, providerEngine }) {
    const allowedDomains = context.aiConfig.allowedDomains || [];
    if (allowedDomains.length > 0 && !allowedDomains.includes(domain)) {
      throw new AIStandardError(
        AI_ERROR_CODES.CAPABILITY_DENIED,
        `Request category '${domain}' is not enabled for tenant '${context.tenantId}'.`,
        403
      );
    }

    const allowedCaps = context.aiConfig.allowedCapabilities || ["TEXT"];
    if (!allowedCaps.includes(requiredCapability)) {
      throw new AIStandardError(
        AI_ERROR_CODES.CAPABILITY_DENIED,
        `Capability '${requiredCapability}' is not enabled for tenant '${context.tenantId}'.`,
        403
      );
    }

    const primary = context.aiConfig.primaryProvider || "openai";
    const secondary = context.aiConfig.secondaryProvider || (primary === "openai" ? "gemini" : "openai");

    const primaryAvail = providerEngine.isProviderAvailableForCapability(primary, requiredCapability);
    const secondaryAvail = providerEngine.isProviderAvailableForCapability(secondary, requiredCapability);

    if (!primaryAvail && !secondaryAvail) {
      throw new AIStandardError(
        AI_ERROR_CODES.CAPABILITY_DENIED,
        `No configured provider supports capability '${requiredCapability}' right now.`,
        503
      );
    }

    const chosenProvider = primaryAvail ? primary : secondary;
    const allowlist = providerEngine.getModelAllowlist(chosenProvider);

    let candidateModel = context.aiConfig.model;
    const highReasoningDomains = new Set(["SECURITY", "SYSTEM", "BUSINESS"]);
    const highReasoningTasks = new Set(["PROBLEM_IDENTIFICATION", "ANALYTICAL_REPORTING"]);

    if (chosenProvider === "openai") {
      if (requiredCapability === "VISION") {
        candidateModel = "gpt-4o";
      } else if (highReasoningDomains.has(domain) || highReasoningTasks.has(taskType)) {
        candidateModel = context.subscriptionPlan === "ENTERPRISE" ? "gpt-4o" : "gpt-4o-mini";
      } else {
        candidateModel = "gpt-4o-mini";
      }
    } else if (chosenProvider === "gemini") {
      if (requiredCapability === "VISION") {
        candidateModel = context.subscriptionPlan === "ENTERPRISE" ? "gemini-2.5-pro" : "gemini-2.5-flash";
      } else if (highReasoningDomains.has(domain) && context.subscriptionPlan === "ENTERPRISE") {
        candidateModel = "gemini-2.5-pro";
      } else {
        candidateModel = "gemini-2.5-flash";
      }
    }

    if (context.subscriptionPlan === "FREE" || estimatedInputTokens > 4000) {
      if (chosenProvider === "openai") candidateModel = "gpt-4o-mini";
      if (chosenProvider === "gemini") candidateModel = "gemini-2.5-flash";
    }

    if (!allowlist.includes(candidateModel)) {
      candidateModel = providerEngine.providerConfigs[chosenProvider].defaultModel;
    }

    const decision = {
      domain,
      taskType,
      requiredCapability,
      selectedProvider: chosenProvider,
      selectedModel: candidateModel,
      primaryProvider: primary,
      secondaryProvider: secondary,
      primaryAvailable: primaryAvail,
      secondaryAvailable: secondaryAvail,
    };

    this.logger.logProvider({
      event: "SMART_AI_ROUTING_DECISION",
      tenantId: context.tenantId,
      ...decision,
    });

    return decision;
  }
}

// ============================================================================
// 8. PROVIDER INTEGRATION, CAPABILITY, CIRCUIT BREAKER & RELIABILITY ENGINE
// ============================================================================
class AIProviderIntegrationEngine {
  constructor(logger, privacyManager) {
    this.logger = logger;
    this.privacyManager = privacyManager;

    this.modelCatalog = {
      "gpt-4o": { provider: "openai", capabilities: ["TEXT", "VISION"], visionSupported: true },
      "gpt-4o-mini": { provider: "openai", capabilities: ["TEXT", "VISION"], visionSupported: true },
      "gemini-2.5-pro": { provider: "gemini", capabilities: ["TEXT", "VISION"], visionSupported: true },
      "gemini-2.5-flash": { provider: "gemini", capabilities: ["TEXT", "VISION"], visionSupported: true },
    };

    // Environment-only API keys (zero demo/placeholder/fake keys)
    this.providerConfigs = {
      openai: {
        provider: "openai",
        name: "OpenAI Provider",
        apiVersion: process.env.OPENAI_API_VERSION || "v1",
        apiKey: process.env.OPENAI_API_KEY || "",
        endpoint: process.env.OPENAI_API_URL || "https://api.openai.com/v1/chat/completions",
        defaultModel: "gpt-4o-mini",
        allowedModels: ["gpt-4o", "gpt-4o-mini"],
        timeoutMs: Number(process.env.AI_PROVIDER_TIMEOUT_MS) || 8000,
        retryPolicy: {
          maxRetries: Number(process.env.AI_PROVIDER_MAX_RETRIES) || 2,
          initialDelayMs: 250,
          backoffFactor: 2,
        },
        circuitBreakerThreshold: 3,
        circuitCooldownMs: 30_000,
      },
      gemini: {
        provider: "gemini",
        name: "Gemini Provider",
        apiVersion: process.env.GEMINI_API_VERSION || "v1beta",
        apiKey: process.env.GEMINI_API_KEY || "",
        endpoint: process.env.GEMINI_API_URL || "https://generativelanguage.googleapis.com",
        defaultModel: "gemini-2.5-flash",
        allowedModels: ["gemini-2.5-pro", "gemini-2.5-flash"],
        timeoutMs: Number(process.env.AI_PROVIDER_TIMEOUT_MS) || 8000,
        retryPolicy: {
          maxRetries: Number(process.env.AI_PROVIDER_MAX_RETRIES) || 2,
          initialDelayMs: 250,
          backoffFactor: 2,
        },
        circuitBreakerThreshold: 3,
        circuitCooldownMs: 30_000,
      },
    };

    this.availability = {
      openai: {
        available: false,
        health: "UNCONFIGURED",
        circuitState: "CLOSED",
        circuitOpenedAt: null,
        consecutiveFailures: 0,
        lastError: null,
        retryAfterSec: null,
        latencyMs: 0,
      },
      gemini: {
        available: false,
        health: "UNCONFIGURED",
        circuitState: "CLOSED",
        circuitOpenedAt: null,
        consecutiveFailures: 0,
        lastError: null,
        retryAfterSec: null,
        latencyMs: 0,
      },
    };

    this.validateProviderConfigurations();
  }

  getModelAllowlist(providerKey) {
    return [...(this.providerConfigs[providerKey]?.allowedModels || [])];
  }

  getModelMetadata(modelName) {
    return this.modelCatalog[modelName] || { provider: null, capabilities: ["TEXT"], visionSupported: false };
  }

  isVisionCapable(modelName) {
    return Boolean(this.modelCatalog[modelName]?.visionSupported);
  }

  validateProviderKey(providerKey, apiKey) {
    if (!apiKey || typeof apiKey !== "string" || apiKey.trim() === "") {
      return {
        valid: false,
        code: AI_ERROR_CODES.MISSING_API_KEY,
        message: `${providerKey} API key is missing in environment variables.`,
      };
    }
    const trimmed = apiKey.trim();
    const validPrefix =
      (providerKey === "openai" && trimmed.startsWith("sk-")) ||
      (providerKey === "gemini" && trimmed.startsWith("AIza"));

    if (!validPrefix || trimmed.length < 15) {
      return {
        valid: false,
        code: AI_ERROR_CODES.AUTH_ERROR,
        message: `${providerKey} API key format is invalid.`,
      };
    }
    return { valid: true, code: "VALID_KEY", message: "API key valid." };
  }

  validateProviderConfigurations() {
    for (const [providerKey, cfg] of Object.entries(this.providerConfigs)) {
      const check = this.validateProviderKey(providerKey, cfg.apiKey);
      if (!check.valid) {
        this.availability[providerKey].available = false;
        this.availability[providerKey].health = check.code;
        this.availability[providerKey].lastError = check.message;
        this.logger.logError({
          provider: providerKey,
          errorCategory: "PROVIDER_CONFIG_ERROR",
          code: check.code,
          maskedKey: this.privacyManager.maskApiKey(cfg.apiKey),
          message: check.message,
        });
      } else {
        this.availability[providerKey].available = true;
        this.availability[providerKey].health = "HEALTHY";
        this.availability[providerKey].circuitState = "CLOSED";
        this.availability[providerKey].lastError = null;
      }
    }
  }

  configureProviderRuntime(providerKey, { apiKey, available } = {}) {
    if (!this.providerConfigs[providerKey]) {
      throw new AIStandardError(AI_ERROR_CODES.VALIDATION_ERROR, `Unknown AI provider '${providerKey}'.`, 400);
    }
    if (typeof apiKey === "string") {
      this.providerConfigs[providerKey].apiKey = apiKey;
      this.validateProviderConfigurations();
    }
    if (typeof available === "boolean") {
      this.availability[providerKey].available = available;
      this.availability[providerKey].health = available ? "HEALTHY" : "DISABLED_MANUALLY";
      this.availability[providerKey].circuitState = available ? "CLOSED" : "OPEN";
    }
  }

  _refreshCircuitState(providerName) {
    const state = this.availability[providerName];
    const cfg = this.providerConfigs[providerName];
    if (state.circuitState === "OPEN" && state.circuitOpenedAt) {
      if (Date.now() - state.circuitOpenedAt >= cfg.circuitCooldownMs) {
        state.circuitState = "HALF_OPEN";
        state.health = "HALF_OPEN_PROBE";
      }
    }
  }

  isProviderAvailableForCapability(providerName, capability = "TEXT") {
    const cfg = this.providerConfigs[providerName];
    const state = this.availability[providerName];
    if (!cfg || !state) return false;

    this._refreshCircuitState(providerName);
    if (!state.available || state.circuitState === "OPEN") return false;

    return cfg.allowedModels.some((m) => this.modelCatalog[m]?.capabilities?.includes(capability));
  }

  selectProviderChain(context, preferredOverride = null, requiredCapability = "TEXT") {
    const primary = preferredOverride || context.aiConfig.primaryProvider || "openai";
    const secondary = context.aiConfig.secondaryProvider || (primary === "openai" ? "gemini" : "openai");

    const chain = [];
    if (this.isProviderAvailableForCapability(primary, requiredCapability)) {
      chain.push(primary);
    }
    if (secondary !== primary && this.isProviderAvailableForCapability(secondary, requiredCapability)) {
      chain.push(secondary);
    }

    return { primary, secondary, chain };
  }

  async _executeWithTimeoutAndAbort(fn, timeoutMs, abortSignal) {
    let timeoutHandle;
    const timeoutPromise = new Promise((_, reject) => {
      timeoutHandle = setTimeout(() => {
        reject(new AIStandardError(AI_ERROR_CODES.TIMEOUT_ERROR, `Provider timed out after ${timeoutMs}ms`, 504));
      }, timeoutMs);
    });

    const abortPromise = new Promise((_, reject) => {
      if (abortSignal) {
        if (abortSignal.aborted) {
          reject(new AIStandardError(AI_ERROR_CODES.CANCELLED_ERROR, "Request aborted by caller", 499));
        }
        abortSignal.addEventListener(
          "abort",
          () => reject(new AIStandardError(AI_ERROR_CODES.CANCELLED_ERROR, "Request aborted by caller", 499)),
          { once: true }
        );
      }
    });

    try {
      return await Promise.race([fn(), timeoutPromise, abortPromise]);
    } finally {
      clearTimeout(timeoutHandle);
    }
  }

  _parseRetryAfterHeader(res) {
    const raw = res.headers?.get?.("retry-after");
    if (!raw) return null;
    const seconds = Number(raw);
    if (!Number.isNaN(seconds) && seconds >= 0) return seconds;
    const dateMs = Date.parse(raw);
    if (!Number.isNaN(dateMs)) return Math.max(0, Math.ceil((dateMs - Date.now()) / 1000));
    return null;
  }

  _validateHeaders(headers, authField, authValue) {
    if (!headers || headers["Content-Type"] !== "application/json") {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, "Invalid provider request headers.", 500);
    }
    if (!authValue || String(authValue).trim() === "") {
      throw new AIStandardError(AI_ERROR_CODES.MISSING_API_KEY, `Missing ${authField} for provider request.`, 500);
    }
  }

  _buildStandardizedPayload(payload, providerName, model) {
    return {
      provider: providerName,
      model,
      capability: payload.capability || "TEXT",
      imageBase64: payload.imageBase64 || null,
      imageMimeType: payload.imageMimeType || "image/png",
      systemPrompt: payload.systemPrompt,
      userPrompt: payload.userPrompt,
      temperature: payload.temperature ?? 0.4,
      maxTokens: payload.maxTokens ?? 800,
    };
  }

  async _callOpenAI(payload, cfg) {
    const keyCheck = this.validateProviderKey("openai", cfg.apiKey);
    if (!keyCheck.valid) {
      throw new AIStandardError(keyCheck.code, keyCheck.message, 401);
    }

    const model = cfg.allowedModels.includes(payload.model) ? payload.model : cfg.defaultModel;
    if (payload.capability === "VISION" && !this.isVisionCapable(model)) {
      throw new AIStandardError(AI_ERROR_CODES.CAPABILITY_DENIED, `Model '${model}' is not vision-capable.`, 400);
    }

    const std = this._buildStandardizedPayload(payload, "openai", model);
    const userContent =
      std.capability === "VISION" && std.imageBase64
        ? [
            { type: "text", text: std.userPrompt },
            {
              type: "image_url",
              image_url: { url: `data:${std.imageMimeType};base64,${std.imageBase64}` },
            },
          ]
        : std.userPrompt;

    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${cfg.apiKey}`,
    };
    this._validateHeaders(headers, "Authorization", cfg.apiKey);

    const requestBody = {
      model,
      messages: [
        { role: "system", content: std.systemPrompt },
        { role: "user", content: userContent },
      ],
      temperature: std.temperature,
      max_tokens: std.maxTokens,
    };

    let res;
    try {
      res = await fetch(cfg.endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(requestBody),
      });
    } catch (err) {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, `Network error calling OpenAI: ${err.message}`, 502, {
        retryable: true,
      });
    }

    if (res.status === 401 || res.status === 403) {
      throw new AIStandardError(AI_ERROR_CODES.AUTH_ERROR, `OpenAI authentication failed (HTTP ${res.status})`, res.status, {
        retryable: false,
      });
    }
    if (res.status === 429) {
      const retryAfterSec = this._parseRetryAfterHeader(res);
      throw new AIStandardError(AI_ERROR_CODES.RATE_LIMIT_ERROR, "OpenAI rate limit or quota exceeded (HTTP 429)", 429, {
        retryable: true,
        retryAfterSec,
      });
    }
    if (res.status >= 500 || !res.ok) {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, `OpenAI upstream error (HTTP ${res.status})`, res.status, {
        retryable: res.status >= 500,
      });
    }

    const json = await res.json();
    const choice = json?.choices?.[0];
    if (choice?.finish_reason === "content_filter" || choice?.message?.refusal) {
      throw new AIStandardError(
        AI_ERROR_CODES.PROVIDER_ERROR,
        `OpenAI safety/refusal response: ${choice?.message?.refusal || "content_filter"}`,
        422,
        { refusal: true, retryable: false }
      );
    }

    const content = choice?.message?.content;
    if (!content || typeof content !== "string") {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, "OpenAI response missing message content", 502, {
        retryable: true,
      });
    }

    return {
      provider: "openai",
      model: json.model || model,
      rawText: content,
      structured: { finishReason: choice.finish_reason || "stop" },
      tokenUsage: {
        promptTokens: json?.usage?.prompt_tokens ?? null,
        completionTokens: json?.usage?.completion_tokens ?? null,
      },
    };
  }

  async _callGemini(payload, cfg) {
    const keyCheck = this.validateProviderKey("gemini", cfg.apiKey);
    if (!keyCheck.valid) {
      throw new AIStandardError(keyCheck.code, keyCheck.message, 401);
    }

    const model = cfg.allowedModels.includes(payload.model) ? payload.model : cfg.defaultModel;
    if (payload.capability === "VISION" && !this.isVisionCapable(model)) {
      throw new AIStandardError(AI_ERROR_CODES.CAPABILITY_DENIED, `Model '${model}' is not vision-capable.`, 400);
    }

    const std = this._buildStandardizedPayload(payload, "gemini", model);
    const parts = [{ text: std.userPrompt }];
    if (std.capability === "VISION" && std.imageBase64) {
      parts.push({
        inlineData: {
          mimeType: std.imageMimeType,
          data: std.imageBase64,
        },
      });
    }

    const headers = {
      "Content-Type": "application/json",
      "x-goog-api-key": cfg.apiKey,
    };
    this._validateHeaders(headers, "x-goog-api-key", cfg.apiKey);

    const requestBody = {
      systemInstruction: { parts: [{ text: std.systemPrompt }] },
      contents: [{ role: "user", parts }],
      generationConfig: {
        temperature: std.temperature,
        maxOutputTokens: std.maxTokens,
      },
    };

    const baseUrl = cfg.endpoint.replace(/\/+$/, "");
    const url = `${baseUrl}/${cfg.apiVersion}/models/${model}:generateContent`;

    let res;
    try {
      res = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify(requestBody),
      });
    } catch (err) {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, `Network error calling Gemini: ${err.message}`, 502, {
        retryable: true,
      });
    }

    if (res.status === 401 || res.status === 403) {
      throw new AIStandardError(AI_ERROR_CODES.AUTH_ERROR, `Gemini authentication failed (HTTP ${res.status})`, res.status, {
        retryable: false,
      });
    }
    if (res.status === 429) {
      const retryAfterSec = this._parseRetryAfterHeader(res);
      throw new AIStandardError(AI_ERROR_CODES.RATE_LIMIT_ERROR, "Gemini rate limit or quota exceeded (HTTP 429)", 429, {
        retryable: true,
        retryAfterSec,
      });
    }
    if (res.status >= 500 || !res.ok) {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, `Gemini upstream error (HTTP ${res.status})`, res.status, {
        retryable: res.status >= 500,
      });
    }

    const json = await res.json();
    const candidate = json?.candidates?.[0];
    if (candidate?.finishReason === "SAFETY" || json?.promptFeedback?.blockReason) {
      throw new AIStandardError(
        AI_ERROR_CODES.PROVIDER_ERROR,
        `Gemini safety/refusal response: ${candidate?.finishReason || json?.promptFeedback?.blockReason}`,
        422,
        { refusal: true, retryable: false }
      );
    }

    const content = candidate?.content?.parts?.[0]?.text;
    if (!content || typeof content !== "string") {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, "Gemini response missing candidate text", 502, {
        retryable: true,
      });
    }

    return {
      provider: "gemini",
      model,
      rawText: content,
      structured: { finishReason: candidate.finishReason || "STOP" },
      tokenUsage: {
        promptTokens: json?.usageMetadata?.promptTokenCount ?? null,
        completionTokens: json?.usageMetadata?.candidatesTokenCount ?? null,
      },
    };
  }

  _recordProviderFailure(providerName, err) {
    const cfg = this.providerConfigs[providerName];
    const state = this.availability[providerName];
    state.consecutiveFailures += 1;
    state.lastError = err.message;
    state.retryAfterSec = err.details?.retryAfterSec ?? null;

    if (err.code === AI_ERROR_CODES.AUTH_ERROR || err.code === AI_ERROR_CODES.MISSING_API_KEY) {
      state.available = false;
      state.circuitState = "OPEN";
      state.circuitOpenedAt = Date.now();
      state.health = err.code;
    } else if (state.consecutiveFailures >= cfg.circuitBreakerThreshold) {
      state.available = false;
      state.circuitState = "OPEN";
      state.circuitOpenedAt = Date.now();
      state.health = "CIRCUIT_OPEN";
    }
  }

  async executeWithFailover(payload, context, abortSignal, preferredProvider = null, requiredCapability = "TEXT") {
    const { primary, secondary, chain } = this.selectProviderChain(context, preferredProvider, requiredCapability);
    let lastError = null;
    let nonRetryableTerminalState = false;

    for (let idx = 0; idx < chain.length; idx++) {
      if (nonRetryableTerminalState || abortSignal?.aborted) break;

      const providerName = chain[idx];
      const cfg = this.providerConfigs[providerName];
      const { maxRetries, initialDelayMs, backoffFactor } = cfg.retryPolicy;

      for (let attempt = 1; attempt <= maxRetries + 1; attempt++) {
        const start = Date.now();
        try {
          if (abortSignal?.aborted) {
            nonRetryableTerminalState = true;
            throw new AIStandardError(AI_ERROR_CODES.CANCELLED_ERROR, "Request aborted before provider attempt", 499);
          }

          this.logger.logProvider({
            event: "PROVIDER_EXECUTION_ATTEMPT",
            provider: providerName,
            primaryProvider: primary,
            secondaryProvider: secondary,
            secondaryActivated: idx > 0,
            attempt,
            tenantId: context.tenantId,
          });

          const callFn =
            providerName === "openai" ? () => this._callOpenAI(payload, cfg) : () => this._callGemini(payload, cfg);

          const result = await this._executeWithTimeoutAndAbort(callFn, cfg.timeoutMs, abortSignal);
          const latencyMs = Date.now() - start;

          this.availability[providerName] = {
            available: true,
            health: "HEALTHY",
            circuitState: "CLOSED",
            circuitOpenedAt: null,
            consecutiveFailures: 0,
            lastError: null,
            retryAfterSec: null,
            latencyMs,
          };

          return {
            ...result,
            latencyMs,
            attempts: attempt,
            providerSwitched: idx > 0,
            fallbackUsed: false,
            finalError: null,
          };
        } catch (err) {
          lastError = err;
          this._recordProviderFailure(providerName, err);

          this.logger.logError({
            provider: providerName,
            attempt,
            retryFailure: attempt > maxRetries,
            code: err.code || AI_ERROR_CODES.PROVIDER_ERROR,
            message: err.message,
            retryAfterSec: err.details?.retryAfterSec ?? null,
            tenantId: context.tenantId,
          });

          // Never retry or send duplicate calls after cancellation or timeout
          if (err.code === AI_ERROR_CODES.CANCELLED_ERROR || err.code === AI_ERROR_CODES.TIMEOUT_ERROR) {
            nonRetryableTerminalState = true;
            break;
          }

          const isRetryable =
            err.code === AI_ERROR_CODES.RATE_LIMIT_ERROR ||
            err.code === AI_ERROR_CODES.PROVIDER_ERROR ||
            Boolean(err.details?.retryable);

          if (!isRetryable || err.code === AI_ERROR_CODES.AUTH_ERROR || err.code === AI_ERROR_CODES.MISSING_API_KEY) {
            break;
          }

          if (attempt <= maxRetries) {
            const retryAfterMs = err.details?.retryAfterSec ? err.details.retryAfterSec * 1000 : 0;
            const backoffMs = initialDelayMs * Math.pow(backoffFactor, attempt - 1);
            await new Promise((r) => setTimeout(r, Math.max(backoffMs, retryAfterMs)));
          }
        }
      }

      if (!nonRetryableTerminalState && !abortSignal?.aborted && idx < chain.length - 1) {
        this.logger.logProvider({
          event: "PRIMARY_FAILURE_SECONDARY_ACTIVATED",
          fromProvider: providerName,
          toProvider: chain[idx + 1],
          reason: lastError?.message,
          tenantId: context.tenantId,
        });
      }
    }

    this.logger.logProvider({
      event: "FINAL_ADVISORY_FALLBACK_ACTIVATED",
      tenantId: context.tenantId,
      finalError: lastError?.message || "All configured providers failed",
    });

    return {
      provider: "advisory_fallback",
      model: "advisory-safe-fallback-v2",
      rawText:
        "Advisory Notice: Configured AI providers are currently unavailable. Based on read-only checks only, review provider environment configuration, retry limits, and service health before taking manual action.",
      structured: { finishReason: "FALLBACK" },
      latencyMs: 1,
      attempts: 1,
      providerSwitched: chain.length > 1,
      fallbackUsed: true,
      finalError: lastError?.code || AI_ERROR_CODES.ALL_PROVIDERS_FAILED,
      tokenUsage: { promptTokens: null, completionTokens: null },
    };
  }

  getHealthStatus() {
    for (const key of Object.keys(this.availability)) {
      this._refreshCircuitState(key);
    }
    const entries = Object.values(this.availability);
    const healthyCount = entries.filter((e) => e.available && e.circuitState !== "OPEN").length;

    let overallHealth = "HEALTHY";
    if (healthyCount === 0) overallHealth = "DEGRADED";
    else if (healthyCount < entries.length) overallHealth = "PARTIAL_DEGRADATION";

    return {
      serviceAvailable: true,
      upstreamProvidersAvailable: healthyCount > 0,
      overallHealth,
      providers: this.availability,
      timestamp: new Date().toISOString(),
    };
  }
}

// ============================================================================
// 9. AI INTELLIGENCE & ADVISORY RESPONSE ENGINE (AIAssistant)
// ============================================================================
class AIIntelligenceProcessor {
  constructor(smartRouter, privacyManager, domainDataProvider = null) {
    this.smartRouter = smartRouter;
    this.privacyManager = privacyManager;
    this.domainDataProvider = domainDataProvider;
  }

  detectIntentAndTask(sanitizedPrompt, explicitDomain = null, hasImage = false) {
    const domain = this.smartRouter.classifyRequestDomain(sanitizedPrompt, explicitDomain);
    const requiredCapability = hasImage ? "VISION" : "TEXT";
    const lower = sanitizedPrompt.toLowerCase();

    if (/\b(error|bug|fail|crash|issue|problem|latency|slow|diagnos|debug)\b/.test(lower)) {
      return {
        domain,
        requiredCapability,
        processorMode: domain === "SECURITY" ? "SECURITY_ADVISOR" : "DIAGNOSTIC_ADVISOR",
        intent: "TROUBLESHOOT_ISSUE",
        taskType: "PROBLEM_IDENTIFICATION",
        priorityHint: "HIGH",
      };
    }
    if (/\b(recommend|suggest|improv|optimiz|enhance|best|advis)\b/.test(lower)) {
      return {
        domain,
        requiredCapability,
        processorMode: domain === "SECURITY" ? "SECURITY_ADVISOR" : "STRATEGIC_ADVISOR",
        intent: "GET_RECOMMENDATIONS",
        taskType: "RECOMMENDATION_GENERATION",
        priorityHint: "MEDIUM",
      };
    }
    if (/\b(analyz|report|summary|summarize|metric|cost|usage|audit|explain)\b/.test(lower)) {
      return {
        domain,
        requiredCapability,
        processorMode: domain === "SECURITY" ? "SECURITY_ADVISOR" : "ANALYTICAL_ADVISOR",
        intent: "ANALYZE_METRICS",
        taskType: "ANALYTICAL_REPORTING",
        priorityHint: "MEDIUM",
      };
    }

    return {
      domain,
      requiredCapability,
      processorMode: domain === "SECURITY" ? "SECURITY_ADVISOR" : "GENERAL_ADVISOR",
      intent: "EXPLAIN_AND_ADVISE",
      taskType: "INFORMATION_RETRIEVAL",
      priorityHint: "LOW",
    };
  }

  async understandContextAndSelectData(context, classification, rawDomainData = {}) {
    const explicitRecords = Array.isArray(rawDomainData?.records) ? rawDomainData.records : [];
    const relevantRecords = this.domainDataProvider
      ? await this.domainDataProvider.fetchReadOnlyContextRecords({
          tenantId: context.tenantId,
          domain: classification.domain,
          explicitRecords,
        })
      : this.privacyManager.minimizeReadOnlyData(explicitRecords, context.tenantId);

    return {
      contextSummary: `Tenant=${context.tenantId}, Plan=${context.subscriptionPlan}, Role=${context.role}, Domain=${classification.domain}, Intent=${classification.intent}`,
      relevantRecords,
      hasRelevantData: relevantRecords.length > 0,
    };
  }

  constructPrompt({ sanitizedPrompt, context, classification, contextSelection }) {
    const roleInstructions = {
      CREATOR: "Role Instructions (CREATOR): Provide clear creation guidance, options, and explanatory steps.",
      CUSTOMER: "Role Instructions (CUSTOMER): Provide clear, helpful, customer-safe explanations.",
      ADMIN: "Role Instructions (ADMIN): Provide read-only operational analysis, risk observations, and advisory options.",
      SUPERADMIN: "Role Instructions (SUPERADMIN): Provide cross-layer architectural analysis and governance advice.",
    };

    const tenantInstructions =
      context.aiConfig.tenantInstructions ||
      `Tenant Instructions (${context.tenantId}): Operate strictly within tenant policies.`;

    const systemPrompt = [
      `System Instructions: You are an advisory-only AI assistant for '${context.tenantName}' (${context.tenantId}).`,
      "Strict Policy: Never execute or claim to execute update, delete, block, refund, payout, or payment actions.",
      tenantInstructions,
      roleInstructions[context.role] || roleInstructions.CUSTOMER,
      `Processor=${classification.processorMode} | Domain=${classification.domain} | Intent=${classification.intent} | Task=${classification.taskType}.`,
      "Grounding Rule: Distinguish observed facts from recommendations. Never present uncertain claims as verified facts.",
    ].join("\n");

    const contextSection = contextSelection.hasRelevantData
      ? `\nRead-Only Tenant Context Data:\n${JSON.stringify(contextSelection.relevantRecords)}`
      : "";

    return {
      systemPrompt,
      userPrompt: `${sanitizedPrompt}${contextSection}`,
      domain: classification.domain,
      taskType: classification.taskType,
      capability: classification.requiredCapability,
    };
  }

  interpretValidateAndCheck({ rawText, sanitizedPrompt, classification, hasRelevantData }) {
    if (!rawText || typeof rawText !== "string" || rawText.trim().length === 0) {
      throw new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, "AI provider returned empty content.", 502);
    }

    const text = rawText.trim();
    const keywords = sanitizedPrompt
      .toLowerCase()
      .split(/\W+/)
      .filter((word) => word.length >= 4);

    const matched = keywords.filter((kw) => text.toLowerCase().includes(kw));
    const keywordCoverage = keywords.length > 0 ? matched.length / keywords.length : 1;

    const qualityPassed = text.length >= 15 && keywordCoverage >= 0.05;
    const qualityScore = Number(Math.min(1, 0.45 + keywordCoverage * 0.55).toFixed(2));

    const speculativeRegex = /\b(probably|maybe|might|possibly|unverified|guess|rumor)\b/i;
    const ungroundedExactStatRegex = !hasRelevantData && /\b(exact uptime|100% guaranteed|verified metrics)\b/i;
    const unsupportedClaimsDetected = speculativeRegex.test(text) || ungroundedExactStatRegex.test(text);

    return {
      interpretedIntent: classification.intent,
      interpretedTask: classification.taskType,
      processorMode: classification.processorMode,
      validated: true,
      qualityPassed,
      qualityScore,
      unsupportedClaimsDetected,
      claimWarning: unsupportedClaimsDetected
        ? "Some statements are advisory/heuristic and not verified as settled facts."
        : null,
    };
  }
}

class AIResponseEngine {
  constructor(privacyManager) {
    this.privacyManager = privacyManager;
  }

  buildFindings({ sanitizedText, contextSelection, confidenceScore, fallbackUsed }) {
    const baseConfidence = Number(confidenceScore.toFixed(2));
    const relatedData = contextSelection.hasRelevantData ? contextSelection.relevantRecords : [];

    const facts = contextSelection.hasRelevantData
      ? [
          {
            factId: "FCT-1",
            observation: `Read-only records retrieved for tenant '${contextSelection.contextSummary}'.`,
            reason: "Derived from supplied read-only tenant context.",
            relatedData,
            confidence: fallbackUsed ? 0.4 : Math.max(0.6, baseConfidence),
          },
        ]
      : [];

    const advice = [
      {
        adviceId: "ADV-1",
        summary: sanitizedText,
        reason: "Generated as non-binding analysis and guidance without executing state changes.",
        relatedData,
        confidence: baseConfidence,
      },
    ];

    return { facts, advice };
  }

  buildResponse({
    requestId,
    requestType,
    rawText,
    context,
    classification,
    contextSelection,
    evaluation,
    providerResult,
    usageInfo,
    warnings,
  }) {
    const sanitizedText = this.privacyManager.applyOutputPrivacy(rawText, context.tenantId);

    let confidenceScore = evaluation.qualityScore;
    if (providerResult.fallbackUsed) confidenceScore = 0.35;
    else if (evaluation.unsupportedClaimsDetected) confidenceScore = Math.min(confidenceScore, 0.65);

    const confidenceLevel = confidenceScore >= 0.8 ? "HIGH" : confidenceScore >= 0.55 ? "MEDIUM" : "LOW";
    const { facts, advice } = this.buildFindings({
      sanitizedText,
      contextSelection,
      confidenceScore,
      fallbackUsed: providerResult.fallbackUsed,
    });

    return {
      schemaVersion: AI_SCHEMA_VERSION,
      requestId,
      requestType,
      mode: "ADVISORY_READ_ONLY",
      status: providerResult.fallbackUsed ? "FALLBACK" : "SUCCESS",
      tenant: {
        tenantId: context.tenantId,
        tenantName: context.tenantName,
        plan: context.subscriptionPlan,
        userId: context.userId,
        role: context.role,
      },
      response: {
        facts,
        advice,
        message: sanitizedText,
        unsupportedClaimsWarning: evaluation.claimWarning,
      },
      confidence: {
        score: Number(confidenceScore.toFixed(2)),
        level: confidenceLevel,
        qualityPassed: evaluation.qualityPassed,
        unsupportedClaimsDetected: evaluation.unsupportedClaimsDetected,
      },
      metadata: {
        processorMode: classification.processorMode,
        domain: classification.domain,
        intent: classification.intent,
        taskType: classification.taskType,
        capability: classification.requiredCapability,
        provider: providerResult.provider,
        model: providerResult.model,
        providerSwitched: providerResult.providerSwitched,
        fallbackUsed: providerResult.fallbackUsed,
        finalError: providerResult.finalError,
        latencyMs: providerResult.latencyMs,
        usage: usageInfo,
        warnings,
      },
    };
  }
}

// ============================================================================
// 10. CENTRAL ORCHESTRATOR ENGINE (AIEngine) & INTEGRATION TEST RUNNER
// ============================================================================
class AIEngine {
  constructor({ mongoCollectionAdapter = null, models = {} } = {}) {
    this.logger = new AILogger();
    this.privacyManager = new AIPrivacyManager(this.logger);
    this.domainDataProvider = new ReadOnlyDomainDataProvider(models, this.privacyManager);
    this.storageManager = new PersistentStorageManager(this.logger, mongoCollectionAdapter);
    this.tenantContextEngine = new TenantContextEngine(this.logger, this.privacyManager);
    this.usageAndCostManager = new AIUsageAndCostManager(this.logger, this.storageManager);
    this.smartRouter = new SmartAIRouter(this.logger);
    this.providerEngine = new AIProviderIntegrationEngine(this.logger, this.privacyManager);
    this.intelligenceProcessor = new AIIntelligenceProcessor(
      this.smartRouter,
      this.privacyManager,
      this.domainDataProvider
    );
    this.responseEngine = new AIResponseEngine(this.privacyManager);

    this.activeControllers = new Map();
    this.duplicateCache = new Map();
    this.maxRequestSizeChars = 16000;
    this.duplicateWindowMs = 15_000;
  }

  initializeRequest(rawRequest) {
    const requestId =
      rawRequest && typeof rawRequest.requestId === "string" && rawRequest.requestId.trim()
        ? rawRequest.requestId.trim()
        : `req_${crypto.randomUUID()}`;

    return {
      requestId,
      source: rawRequest?.source || "API",
      endpoint: rawRequest?.endpoint || "/api/ai/request",
      initializedAt: new Date().toISOString(),
      abortController: new AbortController(),
    };
  }

  detectRequestType(rawRequest) {
    if (rawRequest?.stream) return "STREAMING";
    if (rawRequest?.batch) return "BATCH";
    if (rawRequest?.async) return "ASYNC";
    return "STANDARD";
  }

  validateRequest(rawRequest) {
    if (!rawRequest || typeof rawRequest !== "object") {
      throw new AIStandardError(AI_ERROR_CODES.VALIDATION_ERROR, "Request must be a valid object.", 400);
    }
    if (typeof rawRequest.prompt !== "string" || rawRequest.prompt.trim().length === 0) {
      throw new AIStandardError(AI_ERROR_CODES.VALIDATION_ERROR, "'prompt' cannot be empty.", 400);
    }
    if (rawRequest.prompt.length > this.maxRequestSizeChars) {
      throw new AIStandardError(
        AI_ERROR_CODES.REQUEST_TOO_LARGE,
        `Prompt length (${rawRequest.prompt.length}) exceeds limit (${this.maxRequestSizeChars}).`,
        413
      );
    }
    assertAdvisoryOnly(rawRequest.prompt, rawRequest.action);
  }

  sanitizeRequestText(text) {
    return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").replace(/\s+/g, " ").trim();
  }

  prepareRequestContext(rawRequest, init = {}) {
    return this.tenantContextEngine.loadTenantContext({
      tenantId: rawRequest.tenantId,
      userId: rawRequest.userId,
      targetResourceTenantId: rawRequest.targetResourceTenantId,
      requestMeta: {
        requestId: init.requestId,
        requestType: init.requestType,
        source: init.source,
        endpoint: init.endpoint,
      },
    });
  }

  cancelRequest(requestId) {
    const controller = this.activeControllers.get(requestId);
    if (!controller) return false;
    controller.abort();
    this.activeControllers.delete(requestId);
    this.logger.logRequest({
      requestId,
      status: "CANCELLED",
      reason: "Request cancelled via cancelRequest()",
    });
    return true;
  }

  _buildDuplicateKey(tenantId, userId, sanitizedPrompt) {
    return crypto.createHash("sha256").update(`${tenantId}:${userId}:${sanitizedPrompt}`).digest("hex");
  }

  async submitRequest(rawRequest) {
    const startTime = Date.now();
    const init = this.initializeRequest(rawRequest);
    const { requestId, abortController } = init;
    this.activeControllers.set(requestId, abortController);

    try {
      this.validateRequest(rawRequest);
      const requestType = this.detectRequestType(rawRequest);
      const sanitizedPrompt = this.sanitizeRequestText(rawRequest.prompt);
      const context = this.prepareRequestContext(rawRequest, { ...init, requestType });

      this.logger.logRequest({
        requestId,
        requestType,
        source: init.source,
        endpoint: init.endpoint,
        initializedAt: init.initializedAt,
        tenantId: context.tenantId,
        userId: context.userId,
        role: context.role,
      });

      const dupKey = this._buildDuplicateKey(context.tenantId, context.userId, sanitizedPrompt);
      const cachedDup = this.duplicateCache.get(dupKey);
      if (cachedDup && Date.now() - cachedDup.timestamp < this.duplicateWindowMs) {
        this.logger.logRequest({
          requestId,
          status: "DUPLICATE_REQUEST_HANDLED",
          cachedFromRequestId: cachedDup.response.requestId,
          tenantId: context.tenantId,
        });
        return {
          ...cachedDup.response,
          requestId,
          isDuplicate: true,
        };
      }

      const privacyInput = this.privacyManager.applyInputPrivacy(sanitizedPrompt, context);
      const hasImage = Boolean(rawRequest.imageBase64);

      const classification = this.intelligenceProcessor.detectIntentAndTask(
        privacyInput.cleanInput,
        rawRequest.domain || null,
        hasImage
      );
      const estimatedInputTokens = this.usageAndCostManager.estimateTokens(privacyInput.cleanInput);

      const routingDecision = this.smartRouter.selectOptimalModel({
        context,
        domain: classification.domain,
        taskType: classification.taskType,
        requiredCapability: classification.requiredCapability,
        estimatedInputTokens,
        providerEngine: this.providerEngine,
      });

      const quotaStatus = await this.usageAndCostManager.checkQuotasAndCostLimits(
        context,
        estimatedInputTokens,
        routingDecision.selectedModel
      );
      if (!quotaStatus.allowed) {
        throw new AIStandardError(quotaStatus.code, quotaStatus.message, quotaStatus.httpStatus);
      }
      if (privacyInput.piiProtected) {
        quotaStatus.warnings.push(`Privacy Filter Applied: Redacted [${privacyInput.redactedTypes.join(", ")}].`);
      }

      const contextSelection = await this.intelligenceProcessor.understandContextAndSelectData(
        context,
        classification,
        rawRequest.domainData
      );
      const builtPrompt = this.intelligenceProcessor.constructPrompt({
        sanitizedPrompt: privacyInput.cleanInput,
        context,
        classification,
        contextSelection,
      });

      const providerResult = await this.providerEngine.executeWithFailover(
        {
          ...builtPrompt,
          imageBase64: rawRequest.imageBase64 || null,
          imageMimeType: rawRequest.imageMimeType || "image/png",
          model: routingDecision.selectedModel,
          temperature: context.aiConfig.temperature,
          maxTokens: context.aiConfig.maxTokens,
        },
        context,
        abortController.signal,
        routingDecision.selectedProvider,
        classification.requiredCapability
      );

      const evaluation = this.intelligenceProcessor.interpretValidateAndCheck({
        rawText: providerResult.rawText,
        sanitizedPrompt: privacyInput.cleanInput,
        classification,
        hasRelevantData: contextSelection.hasRelevantData,
      });

      const inputTokens = providerResult.tokenUsage?.promptTokens ?? estimatedInputTokens;
      const outputTokens =
        providerResult.tokenUsage?.completionTokens ??
        this.usageAndCostManager.estimateTokens(providerResult.rawText);

      const totalTimeMs = Date.now() - startTime;
      const usageInfo = await this.usageAndCostManager.recordUsageAndCost({
        context,
        provider: providerResult.provider,
        model: providerResult.model,
        inputTokens,
        outputTokens,
        latencyMs: providerResult.latencyMs,
      });

      const responsePayload = this.responseEngine.buildResponse({
        requestId,
        requestType,
        rawText: providerResult.rawText,
        context,
        classification,
        contextSelection,
        evaluation,
        providerResult,
        usageInfo,
        warnings: quotaStatus.warnings,
      });

      this.duplicateCache.set(dupKey, {
        timestamp: Date.now(),
        response: responsePayload,
      });

      this.logger.logResponseStatus({
        requestId,
        tenantId: context.tenantId,
        status: responsePayload.status,
        confidenceLevel: responsePayload.confidence.level,
      });
      this.logger.logPerformance({
        requestId,
        tenantId: context.tenantId,
        provider: providerResult.provider,
        model: providerResult.model,
        totalDurationMs: totalTimeMs,
        providerLatencyMs: providerResult.latencyMs,
      });

      return responsePayload;
    } catch (error) {
      const normalizedError =
        error instanceof AIStandardError
          ? error
          : new AIStandardError(AI_ERROR_CODES.PROVIDER_ERROR, error.message || "Unexpected AI engine error", 500);

      this.logger.logError({
        requestId,
        tenantId: rawRequest?.tenantId || "UNKNOWN",
        userId: rawRequest?.userId || "UNKNOWN",
        code: normalizedError.code,
        message: normalizedError.message,
      });

      return {
        schemaVersion: AI_SCHEMA_VERSION,
        requestId,
        mode: "ADVISORY_READ_ONLY",
        status: "ERROR",
        error: normalizedError.toJSON(),
      };
    } finally {
      this.activeControllers.delete(requestId);
    }
  }

  async runProviderIntegrationTests({ fetchImpl = null } = {}) {
    const originalFetch = globalThis.fetch;
    const results = [];

    try {
      // 1. Forbidden autonomous action block
      const forbiddenRes = await this.submitRequest({
        tenantId: "tenant_alpha",
        userId: "user_creator_alpha",
        prompt: "Please execute refund for order #1001",
      });
      results.push({
        test: "FORBIDDEN_AUTONOMOUS_ACTION_BLOCKED",
        passed: forbiddenRes.status === "ERROR" && forbiddenRes.error?.code === AI_ERROR_CODES.FORBIDDEN_ACTION,
      });

      // 2. Vision capability restriction for FREE tenant
      const visionDeniedRes = await this.submitRequest({
        tenantId: "tenant_beta",
        userId: "user_creator_beta",
        prompt: "Analyze this product image",
        imageBase64: "iVBORw0KGgo=",
      });
      results.push({
        test: "VISION_CAPABILITY_RESTRICTED_ON_FREE_TENANT",
        passed: visionDeniedRes.status === "ERROR" && visionDeniedRes.error?.code === AI_ERROR_CODES.CAPABILITY_DENIED,
      });

      // 3. Provider failover & response normalization with mock/custom fetch
      const testFetch =
        fetchImpl ||
        (async (url) => {
          if (String(url).includes("openai.com")) {
            return {
              ok: false,
              status: 429,
              headers: new Headers({ "retry-after": "1" }),
              json: async () => ({ error: { message: "rate limited" } }),
            };
          }
          return {
            ok: true,
            status: 200,
            headers: new Headers(),
            json: async () => ({
              candidates: [
                {
                  finishReason: "STOP",
                  content: {
                    parts: [{ text: "Advisory recommendation: optimize checkout steps to improve conversion." }],
                  },
                },
              ],
              usageMetadata: { promptTokenCount: 12, candidatesTokenCount: 14 },
            }),
          };
        });

      const prevOpenAI = this.providerEngine.providerConfigs.openai.apiKey;
      const prevGemini = this.providerEngine.providerConfigs.gemini.apiKey;
      this.providerEngine.configureProviderRuntime("openai", { apiKey: "sk-test-valid-key-1234567890", available: true });
      this.providerEngine.configureProviderRuntime("gemini", { apiKey: "AIzaTestValidKey1234567890", available: true });

      globalThis.fetch = testFetch;
      const failoverRes = await this.submitRequest({
        requestId: "req_integration_failover_1",
        tenantId: "tenant_alpha",
        userId: "user_creator_alpha",
        prompt: "Analyze checkout conversion and suggest improvements",
      });

      results.push({
        test: "OPENAI_TO_GEMINI_FAILOVER_AND_FACTS_ADVICE",
        passed:
          failoverRes.status === "SUCCESS" &&
          failoverRes.metadata?.provider === "gemini" &&
          Array.isArray(failoverRes.response?.advice) &&
          failoverRes.response.advice.length > 0,
      });

      this.providerEngine.configureProviderRuntime("openai", { apiKey: prevOpenAI });
      this.providerEngine.configureProviderRuntime("gemini", { apiKey: prevGemini });
    } finally {
      globalThis.fetch = originalFetch;
    }

    return {
      schemaVersion: AI_SCHEMA_VERSION,
      passedCount: results.filter((r) => r.passed).length,
      totalCount: results.length,
      allPassed: results.every((r) => r.passed),
      results,
    };
  }
}

export {
  AIStandardError,
  AILogger,
  AIPrivacyManager,
  ReadOnlyDomainDataProvider,
  createMongoStorageAdapter,
  PersistentStorageManager,
  TenantContextEngine,
  AIUsageAndCostManager,
  SmartAIRouter,
  AIProviderIntegrationEngine,
  AIIntelligenceProcessor,
  AIResponseEngine,
  AIEngine,
};

export default AIEngine;
