
/**
 * AIController.js
 * مکمل AI Request, Access & Backend Integration Controller
 * Covers all 100 requirements across:
 *   Part 1: Multi-Tenant & Tenant Isolation (25)
 *   Part 2: Authentication, Roles & Permissions (25)
 *   Part 3: Read-Only Protection & Data Safety (25)
 *   Part 4: SaaS Models & Business Data Integration (25)
 */

'use strict';

const crypto = require('crypto');
const mongoose = require('mongoose');

// ============================================================================
// CUSTOM ERROR & CONSTANTS
// ============================================================================

class AIError extends Error {
  constructor({
    code = 'INTERNAL_SERVER_ERROR',
    statusCode = 500,
    message = 'Internal server error',
    clientMessage = 'An unexpected error occurred while processing your AI request.',
    details = null,
    retryable = false,
  }) {
    super(message);
    this.name = 'AIError';
    this.code = code;
    this.statusCode = statusCode;
    this.clientMessage = clientMessage;
    this.details = details;
    this.retryable = retryable;
    this.timestamp = new Date().toISOString();
  }
}

const ROLES = Object.freeze({
  CUSTOMER: 'customer',
  CREATOR: 'creator',
  ADMIN: 'admin',
  SUPER_ADMIN: 'superadmin',
});

const ROLE_HIERARCHY = Object.freeze({
  [ROLES.CUSTOMER]: 1,
  [ROLES.CREATOR]: 2,
  [ROLES.ADMIN]: 3,
  [ROLES.SUPER_ADMIN]: 4,
});

const REQUEST_TYPES = Object.freeze({
  LOGO_ADVISOR: 'logo_advisor',
  BUSINESS_ADVISOR: 'business_advisor',
  PRODUCT_ADVISOR: 'product_advisor',
  CUSTOMER_ADVISOR: 'customer_advisor',
  SALES_ADVISOR: 'sales_advisor',
  MARKETING_ADVISOR: 'marketing_advisor',
  SUBSCRIPTION_ADVISOR: 'subscription_advisor',
  STOREFRONT_ADVISOR: 'storefront_advisor',
  CREATOR_ADVISOR: 'creator_advisor',
  SECURITY_ADVISOR: 'security_advisor',
  SYSTEM_ADVISOR: 'system_advisor',
});

const ADVISOR_PERMISSION_MATRIX = Object.freeze({
  [REQUEST_TYPES.LOGO_ADVISOR]: [ROLES.CREATOR, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.BUSINESS_ADVISOR]: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.PRODUCT_ADVISOR]: [ROLES.CUSTOMER, ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.CUSTOMER_ADVISOR]: [ROLES.CUSTOMER, ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.SALES_ADVISOR]: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.MARKETING_ADVISOR]: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.SUBSCRIPTION_ADVISOR]: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.STOREFRONT_ADVISOR]: [ROLES.CUSTOMER, ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.CREATOR_ADVISOR]: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.SECURITY_ADVISOR]: [ROLES.ADMIN, ROLES.SUPER_ADMIN],
  [REQUEST_TYPES.SYSTEM_ADVISOR]: [ROLES.SUPER_ADMIN],
});

const ENDPOINT_PERMISSION_MATRIX = Object.freeze([
  { pattern: /^\/api\/ai\/superadmin/i, roles: [ROLES.SUPER_ADMIN] },
  { pattern: /^\/api\/ai\/system/i, roles: [ROLES.SUPER_ADMIN] },
  { pattern: /^\/api\/ai\/security/i, roles: [ROLES.ADMIN, ROLES.SUPER_ADMIN] },
  { pattern: /^\/api\/ai\/admin/i, roles: [ROLES.ADMIN, ROLES.SUPER_ADMIN] },
  { pattern: /^\/api\/ai\/creator/i, roles: [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN] },
  {
    pattern: /^\/api\/ai\/customer/i,
    roles: [ROLES.CUSTOMER, ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  },
  {
    pattern: /^\/api\/ai/i,
    roles: [ROLES.CUSTOMER, ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN],
  },
]);

const CENTRAL_WRITE_DENY_LIST = Object.freeze(
  new Set([
    'save',
    'create',
    'insert',
    'insertOne',
    'insertMany',
    'update',
    'updateOne',
    'updateMany',
    'replaceOne',
    'findOneAndUpdate',
    'findOneAndReplace',
    'findOneAndDelete',
    'findByIdAndUpdate',
    'findByIdAndDelete',
    'findByIdAndRemove',
    'delete',
    'deleteOne',
    'deleteMany',
    'remove',
    'bulkWrite',
    'bulkSave',
    'drop',
    'dropCollection',
    'dropDatabase',
    'truncate',
    'set',
    'clear',
    'commitTransaction',
    'abortTransaction',
    'startTransaction',
    'withTransaction',
    'createStripePaymentIntent',
    'createStripeRefund',
    'chargeJazzCashMWallet',
    'refundJazzCashTransaction',
    'chargeEasyPaisaMobileAccount',
    'refundEasyPaisaTransaction',
    'executePayoutDisbursement',
    'processPayout',
    'approvePayout',
    'changeSubscriptionPlan',
    'updateProductPrice',
    'updateProductStock',
    'updateOrderStatus',
    'suspendAccount',
    'changeUserRole',
  ])
);

const ALLOWED_READ_METHODS = Object.freeze(
  new Set([
    'find',
    'findOne',
    'findById',
    'countDocuments',
    'estimatedDocumentCount',
    'distinct',
    'aggregate',
    'exists',
  ])
);

const SENSITIVE_KEYS = new Set([
  'password',
  'passwordHash',
  'salt',
  'secret',
  'jwtSecret',
  'apiKey',
  'privateKey',
  'accessToken',
  'refreshToken',
  'refreshTokenJti',
  'resetPasswordTokenHash',
  'token',
  'tokenVersion',
  'ssn',
  'cnic',
  'creditCard',
  'cardNumber',
  'cvv',
  'pin',
  'mpin',
  'bankAccount',
  'iban',
  'ibanOrAccount',
  'mobileAccount',
  'payoutCredentials',
  'webhookSecret',
  'email',
  'phone',
]);

// ============================================================================
// AI CONTROLLER
// ============================================================================

class AIController {
  constructor(deps = {}) {
    this.nodeEnv = deps.nodeEnv || process.env.NODE_ENV || 'development';
    this.jwtSecret = deps.jwtSecret || process.env.JWT_SECRET || null;
    this.jwtPublicKey = deps.jwtPublicKey || process.env.JWT_PUBLIC_KEY || null;
    this.jwtIssuer = deps.jwtIssuer || process.env.JWT_ISSUER || null;
    this.jwtAudience = deps.jwtAudience || process.env.JWT_AUDIENCE || null;

    this.authMiddleware = deps.authMiddleware || null;
    this.jwtVerifier = deps.jwtVerifier || null;
    this.defaultTenantId = this._normalizeTenantSlug(
      deps.defaultTenantId || process.env.DEFAULT_TENANT_ID || 'default-tenant'
    );

    this.maxRequestBytes = deps.maxRequestBytes || 64 * 1024;
    this.maxPromptLength = deps.maxPromptLength || 12000;
    this.providerTimeoutMs = deps.providerTimeoutMs || 25000;
    this.duplicateWindowMs = deps.duplicateWindowMs || 5000;
    this.defaultPageLimit = deps.defaultPageLimit || 25;
    this.maxPageLimit = deps.maxPageLimit || 100;

    this.rateLimits = {
      userPerMinute: deps.rateLimits?.userPerMinute || 30,
      tenantPerMinute: deps.rateLimits?.tenantPerMinute || 120,
      endpointPerMinute: deps.rateLimits?.endpointPerMinute || 60,
      burstMax: deps.rateLimits?.burstMax || 8,
      burstWindowMs: deps.rateLimits?.burstWindowMs || 5000,
    };

    this.mongooseConnection =
      deps.mongooseConnection || deps.dbConnection || mongoose.connection || null;
    this.requireRealModels =
      deps.requireRealModels !== undefined
        ? Boolean(deps.requireRealModels)
        : this.nodeEnv === 'production';

    this.models = this._resolveAndValidateModels(deps);
    this.db = deps.db || null;

    this.subscriptionModule =
      deps.subscriptionModule ||
      deps.subscriptionService ||
      deps.subscriptionController ||
      null;
    this.auditLogService = deps.auditLogService || null;

    this.aiProvider = deps.aiProvider || null;
    this.advisors = deps.advisors || {};

    this.permissionCache = new Map();
    this.responseCache = new Map();
    this.rateLimitBuckets = {
      user: new Map(),
      tenant: new Map(),
      endpoint: new Map(),
      burst: new Map(),
    };
    this.recentRequests = new Map();

    this.monitoring = {
      requests: [],
      userActivity: new Map(),
      tenantActivity: new Map(),
      usage: [],
      providerCostByTenant: new Map(),
      failedRequests: [],
      errors: [],
      securityEvents: [],
      performance: [],
    };

    this._enforceReadOnlyArchitecture();
  }

  // --------------------------------------------------------------------------
  // PART 4: SAAS MODELS RESOLUTION & CONNECTION CHECKS
  // --------------------------------------------------------------------------
  _resolveAndValidateModels(deps) {
    const pickModel = (explicit, registeredName, safeRequirePath, exportKey) => {
      if (explicit) return explicit;
      if (mongoose.models && mongoose.models[registeredName]) {
        return mongoose.models[registeredName];
      }
      if (safeRequirePath) {
        try {
          const loaded = require(safeRequirePath);
          if (exportKey && loaded && loaded[exportKey]) return loaded[exportKey];
          if (loaded && loaded.modelName) return loaded;
        } catch {
          // Checked below when required
        }
      }
      return null;
    };

    const resolved = {
      Creator: pickModel(
        deps.CreatorModel || deps.models?.Creator,
        'Creator',
        './models/UserModels',
        'Creator'
      ),
      Customer: pickModel(
        deps.CustomerModel || deps.models?.Customer,
        'Customer',
        './models/UserModels',
        'Customer'
      ),
      User: deps.UserModel || deps.models?.User || null,
      Tenant: pickModel(deps.TenantModel || deps.models?.Tenant, 'Tenant', null, null),
      Store: pickModel(deps.StoreModel || deps.models?.Store, 'Store', null, null),
      Product: pickModel(
        deps.ProductModel || deps.models?.Product,
        'Product',
        './models/Product',
        null
      ),
      Order: pickModel(
        deps.OrderModel || deps.models?.Order,
        'Order',
        './models/orderAndCoupon.saas',
        'Order'
      ),
      Coupon: pickModel(
        deps.CouponModel || deps.models?.Coupon,
        'Coupon',
        './models/orderAndCoupon.saas',
        'Coupon'
      ),
      SettlementLedger: pickModel(
        deps.SettlementLedgerModel || deps.models?.SettlementLedger,
        'SettlementLedger',
        './models/orderAndCoupon.saas',
        'SettlementLedger'
      ),
      Sale: pickModel(
        deps.SaleModel || deps.models?.Sale || deps.SalesModel,
        'Sale',
        null,
        null
      ),
      Payout: pickModel(
        deps.PayoutModel || deps.models?.Payout,
        'Payout',
        './models/Payout',
        null
      ),
      Subscription: pickModel(
        deps.SubscriptionModel || deps.models?.Subscription,
        'Subscription',
        null,
        null
      ),
      AuditLog: pickModel(
        deps.AuditLogModel || deps.models?.AuditLog,
        'AuditLog',
        './models/AuditLog',
        'AuditLog'
      ),
    };

    const expectedModelNames = {
      Creator: 'Creator',
      Customer: 'Customer',
      Product: 'Product',
      Order: 'Order',
      Coupon: 'Coupon',
      SettlementLedger: 'SettlementLedger',
      Payout: 'Payout',
      AuditLog: 'AuditLog',
    };

    for (const [key, expectedName] of Object.entries(expectedModelNames)) {
      const m = resolved[key];
      if (m && m.modelName && m.modelName !== expectedName) {
        throw new AIError({
          code: 'MODEL_MISMATCH',
          statusCode: 500,
          message: `Model name mismatch for ${key}: expected '${expectedName}', got '${m.modelName}'`,
          clientMessage: 'Internal model configuration error.',
        });
      }
    }

    if (this.requireRealModels) {
      const critical = ['Creator', 'Customer', 'Product', 'Order', 'Payout', 'AuditLog'];
      const missing = critical.filter((k) => !resolved[k]);
      if (missing.length > 0) {
        throw new AIError({
          code: 'MISSING_MODELS',
          statusCode: 500,
          message: `Critical SaaS models missing in AIController: ${missing.join(', ')}`,
          clientMessage: 'AI service dependencies are incomplete.',
        });
      }
    }

    return resolved;
  }

  _ensureMongoConnectionReady(model = null) {
    if (this.db && !model) return;
    const conn = model?.db || this.mongooseConnection;
    if (conn && conn.readyState !== undefined && conn.readyState !== 1) {
      throw new AIError({
        code: 'DATABASE_UNAVAILABLE',
        statusCode: 503,
        message: `MongoDB connection not ready (readyState=${conn.readyState})`,
        clientMessage: 'Database service is temporarily unavailable.',
        retryable: true,
      });
    }
  }

  // --------------------------------------------------------------------------
  // PART 3: READ-ONLY PROTECTION & DATA SAFETY
  // --------------------------------------------------------------------------
  _enforceReadOnlyArchitecture() {
    if (this.nodeEnv === 'production' && this.db) {
      throw new AIError({
        code: 'INVALID_PRODUCTION_CONFIG',
        statusCode: 500,
        message: 'In-memory mock db is prohibited in production mode.',
        clientMessage: 'Invalid service configuration.',
      });
    }

    this.readOnlyPolicy = Object.freeze({
      databaseReadAccess: true,
      databaseWritePrevention: true,
      productUpdatePrevention: true,
      logoUpdatePrevention: true,
      storeSettingUpdatePrevention: true,
      orderUpdatePrevention: true,
      paymentUpdatePrevention: true,
      payoutUpdatePrevention: true,
      accountUpdatePrevention: true,
      subscriptionUpdatePrevention: true,
      adviceAndReportsOnly: true,
      enforcedInProduction: true,
      mode: 'ADVICE_AND_REPORTS_ONLY',
    });

    this.readOnlyModels = this._createReadOnlyModelsProxy(this.models);
    this.readOnlyDb = this.db ? this._createReadOnlyCollectionProxy(this.db, 'db') : null;
  }

  _createReadOnlyModelsProxy(modelsMap) {
    const self = this;
    const proxied = {};

    for (const [modelName, model] of Object.entries(modelsMap || {})) {
      if (!model || (typeof model !== 'object' && typeof model !== 'function')) {
        proxied[modelName] = model;
        continue;
      }
      proxied[modelName] = self._wrapModelReadOnlyAdapter(model, modelName);
    }

    return new Proxy(proxied, {
      get(target, prop, receiver) {
        if (typeof prop === 'symbol') return Reflect.get(target, prop, receiver);
        const val = Reflect.get(target, prop, receiver);
        if (val && typeof val === 'object') {
          return self._wrapModelReadOnlyAdapter(val, String(prop));
        }
        return val;
      },
      set(_, prop) {
        self._denyReadOnlyWrite(`models.${String(prop)}`);
        return false;
      },
      deleteProperty(_, prop) {
        self._denyReadOnlyWrite(`delete models.${String(prop)}`);
        return false;
      },
      defineProperty(_, prop) {
        self._denyReadOnlyWrite(`defineProperty models.${String(prop)}`);
        return false;
      },
      setPrototypeOf() {
        self._denyReadOnlyWrite('setPrototypeOf models');
        return false;
      },
    });
  }

  _wrapModelReadOnlyAdapter(model, modelLabel, depth = 0) {
    if (!model || (typeof model !== 'object' && typeof model !== 'function') || depth > 4) {
      return model;
    }

    const self = this;

    return new Proxy(model, {
      get(target, prop, receiver) {
        if (typeof prop === 'symbol') {
          return Reflect.get(target, prop, receiver);
        }

        const propName = String(prop);

        if (CENTRAL_WRITE_DENY_LIST.has(propName)) {
          return () => self._denyReadOnlyWrite(`${modelLabel}.${propName}`);
        }

        if (propName === 'collection' || propName === 'db') {
          const nested = Reflect.get(target, prop, receiver);
          return self._createReadOnlyCollectionProxy(nested, `${modelLabel}.${propName}`, depth + 1);
        }

        if (propName === 'aggregate') {
          return function guardedAggregate(pipeline = [], options = {}) {
            self._validateReadOnlyAggregationPipeline(pipeline, modelLabel);
            const origAgg = Reflect.get(target, prop, receiver);
            return origAgg.call(target, pipeline, options);
          };
        }

        if (ALLOWED_READ_METHODS.has(propName)) {
          const origFn = Reflect.get(target, prop, receiver);
          if (typeof origFn === 'function') {
            return function guardedRead(...args) {
              const queryOrResult = origFn.apply(target, args);
              return self._wrapQueryBuilderReadOnly(queryOrResult, `${modelLabel}.${propName}`);
            };
          }
        }

        const val = Reflect.get(target, prop, receiver);
        if (typeof val === 'function') {
          return val.bind(target);
        }
        if (val && typeof val === 'object') {
          return self._wrapModelReadOnlyAdapter(val, `${modelLabel}.${propName}`, depth + 1);
        }
        return val;
      },
      construct(_, args) {
        self._denyReadOnlyWrite(`new ${modelLabel}(${args?.length || 0} args)`);
      },
      set(_, prop) {
        self._denyReadOnlyWrite(`${modelLabel}.${String(prop)}`);
        return false;
      },
      deleteProperty(_, prop) {
        self._denyReadOnlyWrite(`delete ${modelLabel}.${String(prop)}`);
        return false;
      },
      defineProperty(_, prop) {
        self._denyReadOnlyWrite(`defineProperty ${modelLabel}.${String(prop)}`);
        return false;
      },
      setPrototypeOf() {
        self._denyReadOnlyWrite(`setPrototypeOf ${modelLabel}`);
        return false;
      },
    });
  }

  _wrapQueryBuilderReadOnly(queryObj, label) {
    if (!queryObj || typeof queryObj !== 'object') return queryObj;
    const self = this;

    return new Proxy(queryObj, {
      get(target, prop, receiver) {
        if (typeof prop === 'symbol') return Reflect.get(target, prop, receiver);
        const propName = String(prop);

        if (CENTRAL_WRITE_DENY_LIST.has(propName)) {
          return () => self._denyReadOnlyWrite(`${label}.${propName}`);
        }

        const val = Reflect.get(target, prop, receiver);
        if (typeof val === 'function') {
          return function (...args) {
            const res = val.apply(target, args);
            if (res === target) return receiver;
            return res;
          };
        }
        return val;
      },
      set(_, prop) {
        self._denyReadOnlyWrite(`${label}.${String(prop)}`);
        return false;
      },
    });
  }

  _createReadOnlyCollectionProxy(target, label, depth = 0) {
    if (!target || typeof target !== 'object' || depth > 4) return target;
    const self = this;

    return new Proxy(target, {
      get(obj, prop, receiver) {
        if (typeof prop === 'symbol') return Reflect.get(obj, prop, receiver);
        const propName = String(prop);

        if (
          CENTRAL_WRITE_DENY_LIST.has(propName) ||
          /^(insert|update|delete|remove|drop|replace|bulk|write|create|rename|modify|commit|abort)/i.test(
            propName
          )
        ) {
          return () => self._denyReadOnlyWrite(`${label}.${propName}`);
        }

        if (propName === 'aggregate') {
          return function (pipeline = [], options = {}) {
            self._validateReadOnlyAggregationPipeline(pipeline, label);
            return obj.aggregate(pipeline, options);
          };
        }

        const val = Reflect.get(obj, prop, receiver);
        if (typeof val === 'function') return val.bind(obj);
        if (val && typeof val === 'object') {
          return self._createReadOnlyCollectionProxy(val, `${label}.${propName}`, depth + 1);
        }
        return val;
      },
      set(_, prop) {
        self._denyReadOnlyWrite(`${label}.${String(prop)}`);
        return false;
      },
      deleteProperty(_, prop) {
        self._denyReadOnlyWrite(`delete ${label}.${String(prop)}`);
        return false;
      },
    });
  }

  _validateReadOnlyAggregationPipeline(pipeline, label) {
    if (!Array.isArray(pipeline)) {
      this._denyReadOnlyWrite(`${label}.aggregate(non_array_pipeline)`);
    }
    for (const stage of pipeline) {
      if (!stage || typeof stage !== 'object') continue;
      if (Object.prototype.hasOwnProperty.call(stage, '$out')) {
        this._denyReadOnlyWrite(`${label}.aggregate($out)`);
      }
      if (Object.prototype.hasOwnProperty.call(stage, '$merge')) {
        this._denyReadOnlyWrite(`${label}.aggregate($merge)`);
      }
    }
  }

  _denyReadOnlyWrite(actionName) {
    this._recordSecurityEvent('READ_ONLY_WRITE_BLOCKED', {
      actionName,
      policy: 'ADVICE_AND_REPORTS_ONLY',
    });
    throw new AIError({
      code: 'READ_ONLY_ENFORCED',
      statusCode: 403,
      message: `AI write/mutation operation blocked: ${actionName}`,
      clientMessage:
        'AI operates in strict read-only mode (advice and reports only). Database mutations, price/stock edits, order updates, payments, refunds, payouts, and role/account changes are strictly prohibited.',
    });
  }

  _assertReadOnlyGuards(requestPayload, preparedContext) {
    const opts = requestPayload.options || {};
    if (
      opts.mutate === true ||
      opts.write === true ||
      opts.update === true ||
      opts.delete === true ||
      opts.executeAction === true
    ) {
      this._denyReadOnlyWrite('explicit_mutation_flag_in_request_options');
    }

    if (
      !preparedContext ||
      !preparedContext.readOnly ||
      preparedContext.readOnly.adviceAndReportsOnly !== true ||
      preparedContext.readOnly.databaseWritePrevention !== true
    ) {
      this._denyReadOnlyWrite('missing_read_only_context_policy');
    }
  }

  _deepFreezeReadOnly(obj, seen = new WeakSet()) {
    if (!obj || typeof obj !== 'object' || seen.has(obj)) return obj;
    seen.add(obj);
    if (Array.isArray(obj)) {
      for (const item of obj) this._deepFreezeReadOnly(item, seen);
    } else {
      for (const key of Object.keys(obj)) {
        this._deepFreezeReadOnly(obj[key], seen);
      }
    }
    return Object.freeze(obj);
  }

  // --------------------------------------------------------------------------
  // EXPRESS MIDDLEWARE & PROGRAMMATIC EXECUTION
  // --------------------------------------------------------------------------
  handleRequest() {
    return async (req, res, next) => {
      const startTime = Date.now();
      const requestId = this._generateRequestId();
      const endpoint = req.originalUrl || req.url || '/api/ai';

      let authContext = null;
      let tenantContext = null;
      let requestPayload = null;
      let preparedContext = null;

      try {
        requestPayload = this._receiveRequest(req, requestId, endpoint);
        this._validateRequest(requestPayload);

        authContext = await this._authenticateRequest(req);
        tenantContext = await this._resolveAndVerifyTenant(req, requestPayload, authContext);
        this._verifyRoleAndPermissions(authContext, tenantContext, requestPayload, endpoint);

        this._enforceRateLimits({
          userId: authContext.user.id,
          tenantId: tenantContext.tenant.id,
          endpoint,
          requestType: requestPayload.requestType,
        });
        this._preventDuplicateRequest(authContext.user.id, tenantContext.tenant.id, requestPayload);

        const subscriptionState = await this._verifySubscriptionAndLimits(
          authContext,
          tenantContext,
          requestPayload
        );

        preparedContext = await this._prepareSecureContext({
          authContext,
          tenantContext,
          requestPayload,
          subscriptionState,
        });
        this._assertReadOnlyGuards(requestPayload, preparedContext);

        this._recordRequestActivity({
          requestId,
          user: authContext.user,
          tenant: tenantContext.tenant,
          endpoint,
          requestType: requestPayload.requestType,
        });

        await this._emitAuditEvent('AI_REQUEST_EVENT', {
          requestId,
          userId: authContext.user.id,
          tenantId: tenantContext.tenant.id,
          role: authContext.user.role,
          requestType: requestPayload.requestType,
          endpoint,
          isCrossTenantSuperAdmin: Boolean(tenantContext.isCrossTenantSuperAdmin),
        });

        if (authContext.user.role === ROLES.SUPER_ADMIN) {
          await this._emitAuditEvent('SUPERADMIN_AI_ACCESS', {
            requestId,
            userId: authContext.user.id,
            tenantId: tenantContext.tenant.id,
            requestType: requestPayload.requestType,
            endpoint,
            crossTenant: Boolean(tenantContext.isCrossTenantSuperAdmin),
          });
        }

        const rawAiOutput = await this._dispatchToAdvisor(requestPayload, preparedContext, {
          requestId,
          user: authContext.user,
          tenant: tenantContext.tenant,
          subscriptionState,
        });

        const usageInfo = await this._recordUsageAndCost({
          tenant: tenantContext.tenant,
          user: authContext.user,
          subscriptionState,
          rawAiOutput,
          requestId,
        });

        const responseBody = this._buildClientResponse({
          requestId,
          tenantId: tenantContext.tenant.id,
          requestType: requestPayload.requestType,
          rawAiOutput,
          usageInfo,
          subscriptionState,
          startTime,
        });

        this._recordPerformanceActivity({
          requestId,
          userId: authContext.user.id,
          tenantId: tenantContext.tenant.id,
          requestType: requestPayload.requestType,
          durationMs: Date.now() - startTime,
          success: true,
        });

        await this._emitAuditEvent('AI_ANALYSIS_EVENT', {
          requestId,
          userId: authContext.user.id,
          tenantId: tenantContext.tenant.id,
          requestType: requestPayload.requestType,
          durationMs: Date.now() - startTime,
          tokensUsed: usageInfo.totalTokens,
        });

        return res.status(200).json(responseBody);
      } catch (err) {
        const handled = await this._handleError(err, {
          requestId,
          endpoint,
          startTime,
          user: authContext?.user || null,
          tenant: tenantContext?.tenant || null,
          requestType: requestPayload?.requestType || null,
        });

        if (res && typeof res.status === 'function') {
          return res.status(handled.statusCode).json(handled.body);
        }
        if (typeof next === 'function') {
          return next(handled.error);
        }
        throw handled.error;
      }
    };
  }

  async execute(input = {}) {
    const req = {
      headers: input.headers || {},
      body: input.body || {},
      query: input.query || {},
      params: input.params || {},
      originalUrl: input.endpoint || '/api/ai/execute',
      user: input.user,
      ip: input.ip || '127.0.0.1',
    };

    let capturedStatus = 200;
    let capturedJson = null;

    const res = {
      status(code) {
        capturedStatus = code;
        return this;
      },
      json(payload) {
        capturedJson = payload;
        return payload;
      },
    };

    const mw = this.handleRequest();
    await mw(req, res, (err) => {
      if (err) throw err;
    });

    return {
      statusCode: capturedStatus,
      body: capturedJson,
    };
  }

  // --------------------------------------------------------------------------
  // PART 2: AUTHENTICATION, ROLES & PERMISSIONS
  // --------------------------------------------------------------------------
  async _authenticateRequest(req) {
    this._rejectHeaderIdentitySpoofing(req);

    let claims = null;
    let token = null;

    if (typeof this.authMiddleware === 'function') {
      claims = await this._runExistingAuthMiddleware(req);
    } else if (typeof this.jwtVerifier === 'function') {
      token = this._extractTokenFromHeader(req);
      claims = await this.jwtVerifier(token, req);
      this._validateJwtClaims(claims);
    } else {
      token = this._extractTokenFromHeader(req);
      claims = this._verifyJwtSignatureAndStructure(token);
      this._validateJwtClaims(claims);
    }

    if (!claims || typeof claims !== 'object') {
      throw this._createUniformAuthError('Invalid authentication claims.');
    }

    const identity = this._extractIdentityFromClaims(claims);
    const freshUser = await this._fetchFreshUserFromDatabase(identity);

    this._verifyUserAccountStatus(freshUser);
    this._verifyTokenVersionNotRevoked(claims, freshUser);

    const role = this._normalizeRole(freshUser.role);
    if (!role) {
      throw this._createUniformAuthError('Invalid or missing user role.');
    }

    this._syncPermissionCache(freshUser.id, role, freshUser.tokenVersion);

    return {
      token,
      claims,
      user: freshUser,
    };
  }

  _rejectHeaderIdentitySpoofing(req) {
    const headers = req.headers || {};
    const forbiddenHeaders = [
      'x-user-id',
      'x-userid',
      'x-role',
      'x-user-role',
      'x-creator-id',
      'x-customer-id',
    ];
    for (const h of forbiddenHeaders) {
      if (headers[h] !== undefined) {
        this._recordSecurityEvent('HEADER_IDENTITY_SPOOF_ATTEMPT', { header: h });
        throw this._createUniformAuthError('Untrusted identity headers are not permitted.');
      }
    }
  }

  async _runExistingAuthMiddleware(req) {
    return await new Promise((resolve, reject) => {
      const mockRes = {
        status(code) {
          this._statusCode = code;
          return this;
        },
        json() {
          reject(this._createUniformAuthError('Authentication failed.'));
          return this;
        },
        send() {
          reject(this._createUniformAuthError('Authentication failed.'));
          return this;
        },
      };

      Promise.resolve()
        .then(() =>
          this.authMiddleware(req, mockRes, (err) => {
            if (err) return reject(this._createUniformAuthError('Authentication failed.'));
            const authUser = req.creator || req.customer || req.user || req.auth;
            if (!authUser) {
              return reject(this._createUniformAuthError('Authentication failed.'));
            }
            resolve(authUser);
          })
        )
        .catch(() => reject(this._createUniformAuthError('Authentication failed.')));
    });
  }

  _extractTokenFromHeader(req) {
    const header = req.headers?.authorization || req.headers?.Authorization;
    if (!header || typeof header !== 'string') {
      throw this._createUniformAuthError('Authentication required.');
    }

    const parts = header.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer' || !parts[1]) {
      throw this._createUniformAuthError('Authentication required.');
    }

    return parts[1];
  }

  _verifyJwtSignatureAndStructure(token) {
    if (!this.jwtSecret && !this.jwtPublicKey) {
      throw new AIError({
        code: 'CONFIGURATION_ERROR',
        statusCode: 500,
        message: 'JWT secret or public key is not configured',
        clientMessage: 'Authentication service is unavailable.',
      });
    }

    try {
      const segments = token.split('.');
      if (segments.length !== 3) {
        throw new Error('Malformed JWT');
      }

      const [encodedHeader, encodedPayload, signature] = segments;
      const header = JSON.parse(this._base64UrlDecode(encodedHeader));
      const payload = JSON.parse(this._base64UrlDecode(encodedPayload));
      const unsignedToken = `${encodedHeader}.${encodedPayload}`;

      if (header.alg === 'HS256') {
        if (!this.jwtSecret) throw new Error('HS256 secret missing');
        const expectedSig = crypto
          .createHmac('sha256', this.jwtSecret)
          .update(unsignedToken)
          .digest('base64')
          .replace(/=/g, '')
          .replace(/\+/g, '-')
          .replace(/\//g, '_');

        const sigBuf = Buffer.from(signature);
        const expBuf = Buffer.from(expectedSig);
        if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
          throw new Error('Invalid HMAC signature');
        }
      } else if (header.alg === 'RS256') {
        if (!this.jwtPublicKey) throw new Error('RS256 public key missing');
        const verifier = crypto.createVerify('RSA-SHA256');
        verifier.update(unsignedToken);
        verifier.end();
        const sigBuf = Buffer.from(signature.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
        if (!verifier.verify(this.jwtPublicKey, sigBuf)) {
          throw new Error('Invalid RSA signature');
        }
      } else {
        throw new Error('Unsupported JWT algorithm');
      }

      return payload;
    } catch {
      throw this._createUniformAuthError('Authentication failed.');
    }
  }

  _validateJwtClaims(claims) {
    if (!claims || typeof claims !== 'object') {
      throw this._createUniformAuthError('Authentication failed.');
    }

    const nowSec = Math.floor(Date.now() / 1000);

    if (claims.exp !== undefined) {
      if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
        throw this._createUniformAuthError('Authentication failed.');
      }
    }

    if (claims.nbf !== undefined) {
      if (typeof claims.nbf !== 'number' || claims.nbf > nowSec) {
        throw this._createUniformAuthError('Authentication failed.');
      }
    }

    if (this.jwtIssuer) {
      if (claims.iss !== this.jwtIssuer) {
        throw this._createUniformAuthError('Authentication failed.');
      }
    }

    if (this.jwtAudience) {
      const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
      if (!audList.includes(this.jwtAudience)) {
        throw this._createUniformAuthError('Authentication failed.');
      }
    }
  }

  _extractIdentityFromClaims(claims) {
    if (claims.creatorId) {
      return { id: String(claims.creatorId).trim(), principalType: 'Creator' };
    }
    if (claims.customerId) {
      return { id: String(claims.customerId).trim(), principalType: 'Customer' };
    }
    const genericId = claims.sub || claims.userId || claims._id || claims.id;
    if (!genericId || String(genericId).trim() === '') {
      throw this._createUniformAuthError('Authentication failed.');
    }
    return {
      id: String(genericId).trim(),
      principalType: claims.principalType || null,
    };
  }

  async _fetchFreshUserFromDatabase(identity) {
    const { id, principalType } = identity;

    const CreatorModel = this.readOnlyModels.Creator;
    if (CreatorModel && (!principalType || principalType === 'Creator')) {
      this._ensureMongoConnectionReady(CreatorModel);
      const doc = await this._safeFindByIdOrField(CreatorModel, id, '_id');
      if (doc) {
        return this._normalizeFreshUserRecord(doc, 'Creator');
      }
    }

    const CustomerModel = this.readOnlyModels.Customer;
    if (CustomerModel && (!principalType || principalType === 'Customer')) {
      this._ensureMongoConnectionReady(CustomerModel);
      const doc = await this._safeFindByIdOrField(CustomerModel, id, '_id');
      if (doc) {
        return this._normalizeFreshUserRecord(doc, 'Customer', ROLES.CUSTOMER);
      }
    }

    const UserModel = this.readOnlyModels.User;
    if (UserModel) {
      this._ensureMongoConnectionReady(UserModel);
      const doc = await this._safeFindByIdOrField(UserModel, id, '_id');
      if (doc) {
        return this._normalizeFreshUserRecord(doc, 'User');
      }
    }

    if (!this.requireRealModels && this.readOnlyDb?.users instanceof Map) {
      const testUser = this.readOnlyDb.users.get(id);
      if (testUser) {
        return this._normalizeFreshUserRecord(testUser, 'TestUser');
      }
    }

    throw this._createUniformAuthError('Authentication failed.');
  }

  async _safeFindByIdOrField(Model, id, fieldName) {
    try {
      if (mongoose.Types.ObjectId.isValid(id) && typeof Model.findById === 'function') {
        const byId = await Model.findById(id).lean();
        if (byId) return byId;
      }
      if (typeof Model.findOne === 'function') {
        return await Model.findOne({ [fieldName]: id }).lean();
      }
      return null;
    } catch (err) {
      throw this._mapDatabaseError(err, 'Failed to query user record');
    }
  }

  _normalizeFreshUserRecord(doc, modelType, forcedRole = null) {
    const normalizedRole = forcedRole || this._normalizeRole(doc.role);
    const tenantId = doc.tenantId ? this._normalizeTenantSlug(doc.tenantId) : null;

    return {
      id: String(doc._id || doc.id),
      modelType,
      name: doc.fullName || doc.ownerName || doc.name || null,
      storeName: doc.storeName || null,
      storeSlug: doc.storeSlug || null,
      role: normalizedRole,
      accountStatus: String(doc.accountStatus || doc.status || 'Active').toLowerCase(),
      isVerified: doc.isVerified !== undefined ? Boolean(doc.isVerified) : true,
      isDeleted: Boolean(doc.isDeleted),
      tokenVersion: Number.isSafeInteger(doc.tokenVersion) ? doc.tokenVersion : 0,
      tenantId,
      tenantIds: this._toStringArray(doc.tenantIds || (tenantId ? [tenantId] : [])),
      ownedTenantIds: this._toStringArray(
        doc.ownedTenantIds || (normalizedRole === ROLES.CREATOR && tenantId ? [tenantId] : [])
      ),
      customerTenantIds: this._toStringArray(
        doc.customerTenantIds || (normalizedRole === ROLES.CUSTOMER && tenantId ? [tenantId] : [])
      ),
      subscription: doc.subscription || null,
    };
  }

  _verifyUserAccountStatus(user) {
    if (user.isDeleted) {
      throw this._createUniformAuthError('Authentication failed.');
    }
    if (user.accountStatus !== 'active') {
      this._recordSecurityEvent('INACTIVE_USER_BLOCKED', {
        userId: user.id,
        accountStatus: user.accountStatus,
      });
      throw this._createUniformAuthError('Authentication failed.');
    }
    if (
      [ROLES.CREATOR, ROLES.ADMIN, ROLES.SUPER_ADMIN].includes(user.role) &&
      user.isVerified === false
    ) {
      this._recordSecurityEvent('UNVERIFIED_ACCOUNT_BLOCKED', {
        userId: user.id,
        role: user.role,
      });
      throw this._createUniformAuthError('Authentication failed.');
    }
  }

  _verifyTokenVersionNotRevoked(claims, freshUser) {
    if (claims.tokenVersion !== undefined) {
      if (
        !Number.isSafeInteger(claims.tokenVersion) ||
        claims.tokenVersion !== freshUser.tokenVersion
      ) {
        this._recordSecurityEvent('REVOKED_TOKEN_VERSION_BLOCKED', {
          userId: freshUser.id,
          tokenVersion: claims.tokenVersion,
          currentVersion: freshUser.tokenVersion,
        });
        throw this._createUniformAuthError('Authentication failed.');
      }
    }
  }

  _syncPermissionCache(userId, role, tokenVersion) {
    const existing = this.permissionCache.get(userId);
    if (existing && (existing.role !== role || existing.tokenVersion !== tokenVersion)) {
      this.permissionCache.delete(userId);
    }
    const allowedAdvisors = Object.entries(ADVISOR_PERMISSION_MATRIX)
      .filter(([, roles]) => roles.includes(role))
      .map(([advisor]) => advisor);

    this.permissionCache.set(userId, {
      role,
      tokenVersion,
      allowedAdvisors,
      updatedAt: Date.now(),
    });
  }

  invalidateUserPermissionCache(userId) {
    if (userId) {
      this.permissionCache.delete(String(userId));
    }
  }

  _normalizeRole(role) {
    if (!role || typeof role !== 'string') return null;
    const cleaned = role.trim().toLowerCase().replace(/[-_\s]/g, '');
    if (cleaned === 'customer' || cleaned === 'user' || cleaned === 'buyer') {
      return ROLES.CUSTOMER;
    }
    if (
      cleaned === 'creator' ||
      cleaned === 'seller' ||
      cleaned === 'vendor' ||
      cleaned === 'brand' ||
      cleaned === 'owner'
    ) {
      return ROLES.CREATOR;
    }
    if (cleaned === 'admin' || cleaned === 'moderator' || cleaned === 'manager') {
      return ROLES.ADMIN;
    }
    if (cleaned === 'superadmin' || cleaned === 'root' || cleaned === 'platformadmin') {
      return ROLES.SUPER_ADMIN;
    }
    return null;
  }

  _verifyRoleAndPermissions(authContext, tenantContext, requestPayload, endpoint) {
    const { user } = authContext;

    if (!user || !user.role || !ROLE_HIERARCHY[user.role]) {
      throw this._createUniformForbiddenError();
    }

    const ep = String(endpoint || '').split('?')[0];
    const matchedRule = ENDPOINT_PERMISSION_MATRIX.find((rule) => rule.pattern.test(ep));
    if (!matchedRule || !matchedRule.roles.includes(user.role)) {
      this._recordSecurityEvent('ENDPOINT_PERMISSION_DENIED', {
        userId: user.id,
        role: user.role,
        endpoint: ep,
      });
      throw this._createUniformForbiddenError();
    }

    const allowedRolesForAdvisor = ADVISOR_PERMISSION_MATRIX[requestPayload.requestType];
    if (!Array.isArray(allowedRolesForAdvisor) || !allowedRolesForAdvisor.includes(user.role)) {
      this._recordSecurityEvent('ADVISOR_PERMISSION_DENIED', {
        userId: user.id,
        role: user.role,
        requestType: requestPayload.requestType,
        tenantId: tenantContext.tenant.id,
      });
      throw this._createUniformForbiddenError();
    }

    if (user.role === ROLES.CUSTOMER) {
      if (
        ['admin_analytics', 'security', 'internal', 'creator_analytics'].includes(
          requestPayload.scope
        )
      ) {
        this._recordSecurityEvent('CUSTOMER_SCOPE_DENIED', {
          userId: user.id,
          scope: requestPayload.scope,
        });
        throw this._createUniformForbiddenError();
      }
    }

    if (user.role === ROLES.CREATOR) {
      if (
        requestPayload.filters?.creatorId &&
        String(requestPayload.filters.creatorId) !== String(user.id)
      ) {
        this._recordSecurityEvent('CREATOR_CROSS_ANALYTICS_DENIED', {
          userId: user.id,
          targetCreatorId: String(requestPayload.filters.creatorId),
        });
        throw this._createUniformForbiddenError();
      }
    }
  }

  _createUniformAuthError(internalMessage) {
    return new AIError({
      code: 'AUTHENTICATION_FAILED',
      statusCode: 401,
      message: internalMessage,
      clientMessage: 'Authentication failed.',
    });
  }

  _createUniformForbiddenError(internalMessage = 'Access denied by RBAC/tenant policy') {
    return new AIError({
      code: 'ACCESS_DENIED',
      statusCode: 403,
      message: internalMessage,
      clientMessage: 'Access denied.',
    });
  }

  // --------------------------------------------------------------------------
  // PART 1: MULTI-TENANT & TENANT ISOLATION
  // --------------------------------------------------------------------------
  async _resolveAndVerifyTenant(req, requestPayload, authContext) {
    const { user } = authContext;
    const requestedCandidate =
      requestPayload.tenantId ||
      req.headers?.['x-tenant-id'] ||
      req.headers?.['X-Tenant-Id'] ||
      req.params?.tenantId ||
      req.query?.tenantId ||
      null;

    const authenticatedTenantId = user.tenantId || null;

    let resolvedRawTenant = null;
    if (user.role === ROLES.SUPER_ADMIN) {
      resolvedRawTenant = requestedCandidate || authenticatedTenantId || this.defaultTenantId;
    } else if (user.role === ROLES.ADMIN) {
      resolvedRawTenant = requestedCandidate || authenticatedTenantId;
    } else {
      if (requestedCandidate && authenticatedTenantId) {
        const normalizedCandidate = this._normalizeTenantSlug(requestedCandidate);
        const userKnownTenants = new Set([
          authenticatedTenantId,
          ...user.tenantIds,
          ...user.ownedTenantIds,
          ...user.customerTenantIds,
        ]);
        if (!userKnownTenants.has(normalizedCandidate)) {
          this._recordSecurityEvent('UNTRUSTED_BODY_TENANT_REJECTED', {
            userId: user.id,
            role: user.role,
            requestedTenant: normalizedCandidate,
          });
          throw this._createUniformForbiddenError();
        }
        resolvedRawTenant = normalizedCandidate;
      } else {
        resolvedRawTenant = authenticatedTenantId || requestedCandidate;
      }
    }

    if (!resolvedRawTenant) {
      throw new AIError({
        code: 'TENANT_REQUIRED',
        statusCode: 400,
        message: 'Tenant identifier could not be resolved',
        clientMessage: 'Tenant context is required.',
      });
    }

    const tenantRecord = await this._resolveAuthenticTenantFromSaaSDb(resolvedRawTenant);

    if (!tenantRecord) {
      throw new AIError({
        code: 'INVALID_TENANT',
        statusCode: 404,
        message: `Tenant not found in SaaS database: ${resolvedRawTenant}`,
        clientMessage: 'The specified tenant does not exist.',
      });
    }

    if (tenantRecord.isDeleted || tenantRecord.status !== 'active') {
      this._recordSecurityEvent('INACTIVE_OR_DELETED_TENANT_BLOCKED', {
        tenantId: tenantRecord.id,
        status: tenantRecord.status,
        isDeleted: tenantRecord.isDeleted,
        userId: user.id,
      });
      throw new AIError({
        code: 'TENANT_INACTIVE',
        statusCode: 403,
        message: `Tenant ${tenantRecord.id} is ${tenantRecord.isDeleted ? 'deleted' : tenantRecord.status}`,
        clientMessage: 'AI access is disabled for this tenant.',
      });
    }

    const mapping = await this._verifyUserTenantMapping(tenantRecord, user);

    return {
      tenant: tenantRecord,
      ...mapping,
    };
  }

  async _resolveAuthenticTenantFromSaaSDb(rawIdentifier) {
    const cleanInput = String(rawIdentifier).trim();
    if (!cleanInput || cleanInput.length > 64) {
      throw new AIError({
        code: 'INVALID_TENANT_FORMAT',
        statusCode: 400,
        message: 'Invalid tenant identifier format',
        clientMessage: 'Invalid tenant identifier.',
      });
    }

    const normalizedSlug = this._normalizeTenantSlug(cleanInput);
    const isObjectId = mongoose.Types.ObjectId.isValid(cleanInput);

    const TenantModel = this.readOnlyModels.Tenant;
    if (TenantModel && typeof TenantModel.findOne === 'function') {
      this._ensureMongoConnectionReady(TenantModel);
      const query = isObjectId
        ? { $or: [{ _id: cleanInput }, { slug: normalizedSlug }, { tenantId: normalizedSlug }] }
        : { $or: [{ slug: normalizedSlug }, { tenantId: normalizedSlug }, { id: cleanInput }] };

      const tDoc = await TenantModel.findOne(query)
        .lean()
        .catch((err) => {
          throw this._mapDatabaseError(err, 'Tenant lookup failed');
        });

      if (tDoc) {
        const canonicalId = this._normalizeTenantSlug(tDoc.tenantId || tDoc.slug || tDoc._id);
        return {
          id: canonicalId,
          objectId: tDoc._id ? String(tDoc._id) : null,
          slug: this._normalizeTenantSlug(tDoc.slug || canonicalId),
          name: tDoc.name || tDoc.storeName || canonicalId,
          ownerId: tDoc.ownerId ? String(tDoc.ownerId) : null,
          status: String(tDoc.status || 'active').toLowerCase(),
          isDeleted: Boolean(tDoc.isDeleted),
        };
      }
    }

    const CreatorModel = this.readOnlyModels.Creator;
    if (CreatorModel && typeof CreatorModel.findOne === 'function') {
      this._ensureMongoConnectionReady(CreatorModel);
      const creatorQuery = isObjectId
        ? {
            $or: [
              { _id: cleanInput },
              { tenantId: normalizedSlug },
              { storeSlug: normalizedSlug },
            ],
          }
        : {
            $or: [{ tenantId: normalizedSlug }, { storeSlug: normalizedSlug }],
          };

      const creatorDoc = await CreatorModel.findOne(creatorQuery)
        .select('_id tenantId storeSlug storeName accountStatus isDeleted isVerified')
        .lean()
        .catch((err) => {
          throw this._mapDatabaseError(err, 'Creator tenant lookup failed');
        });

      if (creatorDoc) {
        const canonicalTenantId = this._normalizeTenantSlug(creatorDoc.tenantId);
        const mappedStatus = creatorDoc.isDeleted
          ? 'deleted'
          : String(creatorDoc.accountStatus || 'Active').toLowerCase() === 'active'
          ? 'active'
          : 'suspended';

        return {
          id: canonicalTenantId,
          objectId: String(creatorDoc._id),
          slug: this._normalizeTenantSlug(creatorDoc.storeSlug || canonicalTenantId),
          name: creatorDoc.storeName || canonicalTenantId,
          ownerId: String(creatorDoc._id),
          status: mappedStatus,
          isDeleted: Boolean(creatorDoc.isDeleted),
        };
      }
    }

    if (!this.requireRealModels && this.readOnlyDb?.tenants instanceof Map) {
      const t =
        this.readOnlyDb.tenants.get(normalizedSlug) ||
        this.readOnlyDb.tenants.get(cleanInput);
      if (t) {
        const canonicalId = this._normalizeTenantSlug(t.tenantId || t.slug || t.id);
        return {
          id: canonicalId,
          objectId: t._id ? String(t._id) : null,
          slug: this._normalizeTenantSlug(t.slug || canonicalId),
          name: t.name || canonicalId,
          ownerId: t.ownerId ? String(t.ownerId) : null,
          status: String(t.status || 'active').toLowerCase(),
          isDeleted: Boolean(t.isDeleted),
        };
      }
    }

    return null;
  }

  async _verifyUserTenantMapping(tenantRecord, user) {
    const canonicalTenantId = tenantRecord.id;
    const tenantKeys = new Set(
      [canonicalTenantId, tenantRecord.slug, tenantRecord.objectId].filter(Boolean)
    );

    if (user.role === ROLES.SUPER_ADMIN) {
      const isOwnTenant =
        (user.tenantId && tenantKeys.has(user.tenantId)) ||
        user.tenantIds.some((tid) => tenantKeys.has(tid));
      return {
        isOwner: false,
        isMember: true,
        isSuperAdmin: true,
        isCrossTenantSuperAdmin: !isOwnTenant,
      };
    }

    if (user.role === ROLES.ADMIN) {
      const assigned = new Set([
        ...(user.tenantId ? [user.tenantId] : []),
        ...user.tenantIds,
      ]);
      const hasAdminAccess = Array.from(assigned).some((tid) => tenantKeys.has(tid));
      if (!hasAdminAccess) {
        this._recordSecurityEvent('ADMIN_CROSS_TENANT_DENIED', {
          userId: user.id,
          targetTenantId: canonicalTenantId,
        });
        throw this._createUniformForbiddenError();
      }
      return {
        isOwner: false,
        isMember: true,
        isSuperAdmin: false,
        isCrossTenantSuperAdmin: false,
      };
    }

    if (user.role === ROLES.CREATOR) {
      const isOwner =
        (tenantRecord.ownerId && String(tenantRecord.ownerId) === String(user.id)) ||
        user.ownedTenantIds.some((tid) => tenantKeys.has(tid)) ||
        (user.tenantId && tenantKeys.has(user.tenantId));

      if (!isOwner) {
        this._recordSecurityEvent('CREATOR_CROSS_TENANT_DENIED', {
          userId: user.id,
          targetTenantId: canonicalTenantId,
        });
        throw this._createUniformForbiddenError();
      }
      return {
        isOwner: true,
        isMember: true,
        isSuperAdmin: false,
        isCrossTenantSuperAdmin: false,
      };
    }

    if (user.role === ROLES.CUSTOMER) {
      let isMember =
        (user.tenantId && tenantKeys.has(user.tenantId)) ||
        user.tenantIds.some((tid) => tenantKeys.has(tid)) ||
        user.customerTenantIds.some((tid) => tenantKeys.has(tid));

      if (
        !isMember &&
        this.readOnlyModels.Order &&
        typeof this.readOnlyModels.Order.exists === 'function'
      ) {
        const hasOrder = await this.readOnlyModels.Order.exists({
          tenantId: canonicalTenantId,
          customerId: user.id,
        }).catch(() => null);
        if (hasOrder) isMember = true;
      }

      if (!isMember) {
        this._recordSecurityEvent('CUSTOMER_CROSS_TENANT_DENIED', {
          userId: user.id,
          targetTenantId: canonicalTenantId,
        });
        throw this._createUniformForbiddenError();
      }

      return {
        isOwner: false,
        isMember: true,
        isSuperAdmin: false,
        isCrossTenantSuperAdmin: false,
      };
    }

    throw this._createUniformForbiddenError();
  }

  _enforceMandatoryTenantFilter(baseFilter, tenantId, operationName = 'query') {
    if (!tenantId || typeof tenantId !== 'string' || !tenantId.trim()) {
      this._recordSecurityEvent('FAIL_CLOSED_MISSING_TENANT_FILTER', { operationName });
      throw new AIError({
        code: 'TENANT_FILTER_MISSING',
        statusCode: 500,
        message: `Fail-closed: missing tenantId filter on ${operationName}`,
        clientMessage: 'Security policy prevented data retrieval.',
      });
    }
    const cleanTenantId = this._normalizeTenantSlug(tenantId);
    return {
      ...(baseFilter || {}),
      tenantId: cleanTenantId,
    };
  }

  // --------------------------------------------------------------------------
  // REQUEST INTAKE, VALIDATION & DUPLICATE GUARD
  // --------------------------------------------------------------------------
  _receiveRequest(req, requestId, endpoint) {
    const body = req.body;

    let sizeBytes = 0;
    try {
      sizeBytes = Buffer.byteLength(JSON.stringify(body ?? {}), 'utf8');
    } catch {
      throw new AIError({
        code: 'INVALID_REQUEST',
        statusCode: 400,
        message: 'Invalid JSON body',
        clientMessage: 'Request body is invalid.',
      });
    }

    if (sizeBytes > this.maxRequestBytes) {
      throw new AIError({
        code: 'REQUEST_TOO_LARGE',
        statusCode: 413,
        message: `Payload size ${sizeBytes} exceeds ${this.maxRequestBytes}`,
        clientMessage: `Request exceeds maximum allowed size (${this.maxRequestBytes} bytes).`,
      });
    }

    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new AIError({
        code: 'EMPTY_REQUEST',
        statusCode: 400,
        message: 'Empty request body',
        clientMessage: 'Request body cannot be empty.',
      });
    }

    const requestType = this._identifyRequestType(body, endpoint);

    return {
      requestId,
      rawBody: body,
      requestType,
      prompt: body.prompt ?? body.query ?? body.message,
      tenantId: body.tenantId,
      options: body.options,
      filters: body.filters,
      pagination: body.pagination,
      scope: body.scope,
      format: body.format,
      idempotencyKey: body.idempotencyKey,
    };
  }

  _identifyRequestType(body, endpoint = '') {
    const raw = body.requestType || body.advisor || body.type;
    if (typeof raw === 'string' && raw.trim()) {
      const normalized = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
      if (Object.values(REQUEST_TYPES).includes(normalized)) {
        return normalized;
      }
      const aliasMap = {
        logo: REQUEST_TYPES.LOGO_ADVISOR,
        business: REQUEST_TYPES.BUSINESS_ADVISOR,
        product: REQUEST_TYPES.PRODUCT_ADVISOR,
        customer: REQUEST_TYPES.CUSTOMER_ADVISOR,
        sales: REQUEST_TYPES.SALES_ADVISOR,
        marketing: REQUEST_TYPES.MARKETING_ADVISOR,
        subscription: REQUEST_TYPES.SUBSCRIPTION_ADVISOR,
        storefront: REQUEST_TYPES.STOREFRONT_ADVISOR,
        store: REQUEST_TYPES.STOREFRONT_ADVISOR,
        creator: REQUEST_TYPES.CREATOR_ADVISOR,
        security: REQUEST_TYPES.SECURITY_ADVISOR,
        system: REQUEST_TYPES.SYSTEM_ADVISOR,
      };
      return aliasMap[normalized] || null;
    }

    const lowerEp = String(endpoint).toLowerCase();
    for (const type of Object.values(REQUEST_TYPES)) {
      const prefix = type.replace('_advisor', '');
      if (lowerEp.includes(`/${type}`) || lowerEp.includes(`/${prefix}`)) {
        return type;
      }
    }

    return REQUEST_TYPES.BUSINESS_ADVISOR;
  }

  _validateRequest(payload) {
    if (
      payload.prompt === undefined ||
      payload.prompt === null ||
      String(payload.prompt).trim() === ''
    ) {
      throw new AIError({
        code: 'REQUIRED_FIELDS_MISSING',
        statusCode: 400,
        message: 'Required field "prompt" is missing',
        clientMessage: '"prompt" is required.',
      });
    }

    if (typeof payload.prompt !== 'string') {
      throw new AIError({
        code: 'DATA_TYPE_INVALID',
        statusCode: 400,
        message: '"prompt" must be a string',
        clientMessage: '"prompt" must be a string.',
      });
    }

    payload.prompt = payload.prompt.trim();

    if (payload.prompt.length > this.maxPromptLength) {
      throw new AIError({
        code: 'PROMPT_TOO_LONG',
        statusCode: 400,
        message: `Prompt exceeds ${this.maxPromptLength} chars`,
        clientMessage: `Prompt is too long (max ${this.maxPromptLength} characters).`,
      });
    }

    if (!payload.requestType || !Object.values(REQUEST_TYPES).includes(payload.requestType)) {
      throw new AIError({
        code: 'INVALID_REQUEST_TYPE',
        statusCode: 400,
        message: 'Invalid advisor requestType',
        clientMessage: 'Invalid request type.',
      });
    }

    payload.tenantId =
      typeof payload.tenantId === 'string' && payload.tenantId.trim()
        ? payload.tenantId.trim()
        : null;

    payload.options =
      payload.options && typeof payload.options === 'object' && !Array.isArray(payload.options)
        ? payload.options
        : {};

    payload.filters =
      payload.filters && typeof payload.filters === 'object' && !Array.isArray(payload.filters)
        ? payload.filters
        : {};

    const rawPage = Number(payload.pagination?.page ?? payload.filters?.page ?? 1);
    const rawLimit = Number(
      payload.pagination?.limit ?? payload.filters?.limit ?? this.defaultPageLimit
    );
    payload.pagination = {
      page: Number.isSafeInteger(rawPage) && rawPage >= 1 ? rawPage : 1,
      limit:
        Number.isSafeInteger(rawLimit) && rawLimit >= 1
          ? Math.min(rawLimit, this.maxPageLimit)
          : this.defaultPageLimit,
    };

    payload.scope =
      typeof payload.scope === 'string' && /^[a-zA-Z0-9_-]{1,40}$/.test(payload.scope)
        ? payload.scope
        : 'default';

    const allowedFormats = ['summary', 'detailed', 'report', 'json'];
    payload.format =
      typeof payload.format === 'string' && allowedFormats.includes(payload.format.toLowerCase())
        ? payload.format.toLowerCase()
        : 'report';

    payload.idempotencyKey =
      typeof payload.idempotencyKey === 'string' && payload.idempotencyKey.length <= 128
        ? payload.idempotencyKey
        : null;
  }

  _preventDuplicateRequest(userId, tenantId, requestPayload) {
    const digest =
      requestPayload.idempotencyKey ||
      crypto
        .createHash('sha256')
        .update(`${tenantId}:${userId}:${requestPayload.requestType}:${requestPayload.prompt}`)
        .digest('hex');

    const key = `${tenantId}:${userId}:${digest}`;
    const now = Date.now();

    for (const [k, ts] of this.recentRequests.entries()) {
      if (now - ts > this.duplicateWindowMs * 2) {
        this.recentRequests.delete(k);
      }
    }

    const lastSeen = this.recentRequests.get(key);
    if (lastSeen && now - lastSeen < this.duplicateWindowMs) {
      throw new AIError({
        code: 'DUPLICATE_REQUEST',
        statusCode: 409,
        message: 'Duplicate request blocked',
        clientMessage: 'Duplicate request detected. Please wait briefly before retrying.',
      });
    }

    this.recentRequests.set(key, now);
  }

  // --------------------------------------------------------------------------
  // SUBSCRIPTION & TENANT QUOTA VERIFICATION
  // --------------------------------------------------------------------------
  async _verifySubscriptionAndLimits(authContext, tenantContext, requestPayload) {
    const tenantId = tenantContext.tenant.id;
    let subRecord = null;

    if (this.subscriptionModule) {
      for (const method of ['getSubscription', 'getTenantSubscription', 'findByTenantId']) {
        if (typeof this.subscriptionModule[method] === 'function') {
          subRecord = await this.subscriptionModule[method](tenantId, tenantContext.tenant);
          break;
        }
      }
    }

    if (!subRecord && authContext.user.subscription) {
      subRecord = {
        plan: authContext.user.subscription.planCode || 'FREE',
        status: authContext.user.subscription.status || 'ACTIVE',
        expiresAt: authContext.user.subscription.expiresAt || null,
      };
    }

    if (!subRecord && !this.subscriptionModule) {
      throw new AIError({
        code: 'SUBSCRIPTION_UNAVAILABLE',
        statusCode: 500,
        message: 'Subscription module or subscription record not available',
        clientMessage: 'Unable to verify subscription status.',
      });
    }

    const status = String(subRecord?.status || 'ACTIVE').toLowerCase();
    const expMs = subRecord?.expiresAt ? new Date(subRecord.expiresAt).getTime() : null;
    if (status === 'expired' || (expMs !== null && !Number.isNaN(expMs) && expMs <= Date.now())) {
      throw new AIError({
        code: 'SUBSCRIPTION_EXPIRED',
        statusCode: 402,
        message: `Subscription expired for tenant ${tenantId}`,
        clientMessage: 'Subscription has expired. Please renew to use AI features.',
      });
    }

    if (!['active', 'trialing'].includes(status)) {
      throw new AIError({
        code: 'SUBSCRIPTION_INACTIVE',
        statusCode: 402,
        message: `Subscription status '${status}' for tenant ${tenantId}`,
        clientMessage: 'Active subscription is required.',
      });
    }

    const planName = String(subRecord?.plan || subRecord?.planCode || 'FREE')
      .toLowerCase()
      .trim();

    let planConfig = subRecord?.limits || null;
    if (!planConfig && this.subscriptionModule) {
      if (typeof this.subscriptionModule.getPlanConfig === 'function') {
        planConfig = await this.subscriptionModule.getPlanConfig(planName);
      } else if (typeof this.subscriptionModule.getPlan === 'function') {
        planConfig = await this.subscriptionModule.getPlan(planName);
      } else if (this.subscriptionModule.plans) {
        planConfig =
          this.subscriptionModule.plans[planName] ||
          this.subscriptionModule.plans[planName.toUpperCase()] ||
          null;
      }
    }

    if (!planConfig) {
      planConfig = {
        dailyRequestLimit: Infinity,
        monthlyRequestLimit: Infinity,
        dailyTokenLimit: Infinity,
        monthlyTokenLimit: Infinity,
        maxContextItems: this.defaultPageLimit,
      };
    }

    const allowedAdvisors = Array.isArray(planConfig.allowedAdvisors)
      ? planConfig.allowedAdvisors
      : null;
    if (allowedAdvisors && !allowedAdvisors.includes(requestPayload.requestType)) {
      throw new AIError({
        code: 'PLAN_FEATURE_RESTRICTED',
        statusCode: 403,
        message: `Advisor '${requestPayload.requestType}' not included in plan '${planName}'`,
        clientMessage: 'This AI advisor is not available on your current plan.',
      });
    }

    const usage = await this._fetchTenantUsage(tenantId);
    const estimatedTokens = this._estimateTokens(requestPayload.prompt);

    const limits = {
      dailyRequestLimit: planConfig.dailyRequestLimit ?? Infinity,
      monthlyRequestLimit: planConfig.monthlyRequestLimit ?? Infinity,
      dailyTokenLimit: planConfig.dailyTokenLimit ?? Infinity,
      monthlyTokenLimit: planConfig.monthlyTokenLimit ?? Infinity,
    };

    if (
      usage.dailyRequests >= limits.dailyRequestLimit ||
      usage.monthlyRequests >= limits.monthlyRequestLimit ||
      usage.dailyTokens + estimatedTokens > limits.dailyTokenLimit ||
      usage.monthlyTokens + estimatedTokens > limits.monthlyTokenLimit
    ) {
      throw new AIError({
        code: 'QUOTA_EXCEEDED',
        statusCode: 429,
        message: `AI quota exceeded for tenant ${tenantId}`,
        clientMessage: 'AI usage quota exceeded for your subscription plan.',
      });
    }

    return {
      planName,
      limits,
      isActive: true,
      usage,
      estimatedTokens,
      maxContextItems: Math.min(
        planConfig.maxContextItems ?? this.defaultPageLimit,
        this.maxPageLimit
      ),
    };
  }

  async _fetchTenantUsage(tenantId) {
    if (this.subscriptionModule && typeof this.subscriptionModule.getUsage === 'function') {
      const u = await this.subscriptionModule.getUsage(tenantId);
      if (u && typeof u === 'object') {
        return {
          dailyRequests: Number(u.dailyRequests ?? 0),
          monthlyRequests: Number(u.monthlyRequests ?? 0),
          dailyTokens: Number(u.dailyTokens ?? 0),
          monthlyTokens: Number(u.monthlyTokens ?? 0),
        };
      }
    }

    const now = new Date();
    const dayKey = `usage:${tenantId}:day:${now.toISOString().slice(0, 10)}`;
    const monthKey = `usage:${tenantId}:month:${now.toISOString().slice(0, 7)}`;
    const day = this.rateLimitBuckets.tenant.get(dayKey) || { requests: 0, tokens: 0 };
    const month = this.rateLimitBuckets.tenant.get(monthKey) || { requests: 0, tokens: 0 };

    return {
      dailyRequests: day.requests,
      monthlyRequests: month.requests,
      dailyTokens: day.tokens,
      monthlyTokens: month.tokens,
    };
  }

  // --------------------------------------------------------------------------
  // PART 1 & PART 4: SECURE BUSINESS CONTEXT QUERIES
  // --------------------------------------------------------------------------
  async _prepareSecureContext({ authContext, tenantContext, requestPayload, subscriptionState }) {
    const { user } = authContext;
    const tenantId = tenantContext.tenant.id;
    const page = requestPayload.pagination.page;
    const limit = Math.min(requestPayload.pagination.limit, subscriptionState.maxContextItems);
    const skip = (page - 1) * limit;

    const [storeData, productData, orderData, salesData, payoutData, securityData] =
      await Promise.all([
        this._queryTenantStoreContext(user, tenantId),
        this._queryTenantProductContext(user, tenantId, requestPayload.filters, { skip, limit }),
        this._queryTenantOrderContext(user, tenantId, requestPayload.filters, { skip, limit }),
        this._queryTenantSalesAggregation(user, tenantId, requestPayload.filters),
        this._queryTenantPayoutContext(user, tenantId, { skip, limit }),
        this._queryTenantAuditSecurityContext(user, tenantId, { skip, limit }),
      ]);

    const contextData = {
      userData: {
        id: user.id,
        name: user.name,
        role: user.role,
        isOwner: tenantContext.isOwner,
      },
      tenantData: {
        id: tenantId,
        slug: tenantContext.tenant.slug,
        name: tenantContext.tenant.name,
        status: tenantContext.tenant.status,
      },
      pagination: { page, limit },
      storeData,
      productData,
      orderData,
      salesData,
      payoutData,
      securityData,
      subscriptionData: {
        plan: subscriptionState.planName,
        active: subscriptionState.isActive,
        dailyUsage: subscriptionState.usage.dailyRequests,
        dailyLimit: subscriptionState.limits.dailyRequestLimit,
        monthlyUsage: subscriptionState.usage.monthlyRequests,
        monthlyLimit: subscriptionState.limits.monthlyRequestLimit,
      },
      readOnly: this.readOnlyPolicy,
    };

    const sanitized = this._filterSensitiveData(contextData, tenantId, limit);
    return this._deepFreezeReadOnly(sanitized);
  }

  async _queryTenantStoreContext(user, tenantId) {
    const CreatorModel = this.readOnlyModels.Creator;
    if (CreatorModel && typeof CreatorModel.findOne === 'function') {
      this._ensureMongoConnectionReady(CreatorModel);
      const filter = this._enforceMandatoryTenantFilter(
        {
          isDeleted: false,
          ...(user.role === ROLES.CREATOR ? { _id: user.id } : {}),
        },
        tenantId,
        'StoreContext'
      );

      const projection =
        user.role === ROLES.CUSTOMER
          ? 'tenantId storeName storeSlug isVerified'
          : 'tenantId storeName storeSlug ownerName accountStatus isVerified subscription.planCode subscription.status';

      const storeDoc = await CreatorModel.findOne(filter)
        .select(projection)
        .lean()
        .catch((err) => {
          throw this._mapDatabaseError(err, 'Store context query failed');
        });

      if (!storeDoc) return { tenantId, available: false };

      return {
        tenantId,
        storeId: String(storeDoc._id),
        storeName: storeDoc.storeName,
        storeSlug: storeDoc.storeSlug,
        isVerified: Boolean(storeDoc.isVerified),
        ...(user.role !== ROLES.CUSTOMER
          ? {
              accountStatus: storeDoc.accountStatus,
              planCode: storeDoc.subscription?.planCode || 'FREE',
            }
          : {}),
      };
    }

    return { tenantId, available: false };
  }

  async _queryTenantProductContext(user, tenantId, filters = {}, { skip = 0, limit = 25 } = {}) {
    const ProductModel = this.readOnlyModels.Product;
    if (!ProductModel || typeof ProductModel.find !== 'function') {
      return [];
    }

    this._ensureMongoConnectionReady(ProductModel);
    const baseFilter = {
      isDeleted: false,
      ...(user.role === ROLES.CUSTOMER ? { isActive: true } : {}),
      ...(user.role === ROLES.CREATOR ? { creatorId: user.id } : {}),
    };

    if (filters.category && typeof filters.category === 'string') {
      baseFilter.category = filters.category.trim();
    }

    const filter = this._enforceMandatoryTenantFilter(baseFilter, tenantId, 'ProductContext');

    const projection =
      user.role === ROLES.CUSTOMER
        ? '_id tenantId name slug category subcategory price currency stock ratingsAverage ratingsQuantity isActive'
        : '_id tenantId creatorId name slug sku category subcategory price compareAtPrice currency stock lowStockThreshold ratingsAverage ratingsQuantity isActive createdAt';

    const products = await ProductModel.find(filter)
      .select(projection)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean()
      .catch((err) => {
        throw this._mapDatabaseError(err, 'Product context query failed');
      });

    return products
      .filter((p) => String(p.tenantId) === tenantId)
      .map((p) => ({
        id: String(p._id),
        tenantId: p.tenantId,
        name: p.name,
        slug: p.slug,
        category: p.category,
        subcategory: p.subcategory || '',
        priceMinor: Number(p.price) || 0,
        currency: p.currency || 'PKR',
        inStock: (Number(p.stock) || 0) > 0,
        ratingsAverage: Number(p.ratingsAverage) || 0,
        ratingsQuantity: Number(p.ratingsQuantity) || 0,
        ...(user.role !== ROLES.CUSTOMER
          ? {
              sku: p.sku,
              stock: Number(p.stock) || 0,
              lowStockThreshold: Number(p.lowStockThreshold) || 3,
              isActive: Boolean(p.isActive),
            }
          : {}),
      }));
  }

  async _queryTenantOrderContext(user, tenantId, filters = {}, { skip = 0, limit = 25 } = {}) {
    const OrderModel = this.readOnlyModels.Order;
    if (!OrderModel || typeof OrderModel.find !== 'function') {
      return [];
    }

    this._ensureMongoConnectionReady(OrderModel);

    const baseFilter = {};
    if (user.role === ROLES.CUSTOMER) {
      baseFilter.customerId = user.id;
    } else if (user.role === ROLES.CREATOR) {
      baseFilter.creatorId = user.id;
    }

    if (filters.status && typeof filters.status === 'string') {
      baseFilter.orderStatus = filters.status.trim();
    }

    const filter = this._enforceMandatoryTenantFilter(baseFilter, tenantId, 'OrderContext');

    const projection =
      '_id tenantId orderNumber orderStatus paymentStatus paymentMethod currency subtotal deliveryCharges discountAmount platformCommission creatorEarnings totalAmount refundAmount netCreatorEarnings createdAt';

    const orders = await OrderModel.find(filter)
      .select(projection)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean()
      .catch((err) => {
        throw this._mapDatabaseError(err, 'Order context query failed');
      });

    return orders
      .filter((o) => String(o.tenantId) === tenantId)
      .map((o) => {
        const totalAmount = Number(o.totalAmount) || 0;
        const subtotal = Number(o.subtotal) || 0;
        const discountAmount = Number(o.discountAmount) || 0;
        const deliveryCharges = Number(o.deliveryCharges) || 0;
        const creatorEarnings = Number(o.creatorEarnings) || 0;
        const platformCommission = Number(o.platformCommission) || 0;
        const refundAmount = Number(o.refundAmount) || 0;

        const computedTotal = Math.max(0, subtotal - discountAmount + deliveryCharges);
        const financialVerified = computedTotal === totalAmount;

        const base = {
          id: String(o._id),
          tenantId: o.tenantId,
          orderNumber: o.orderNumber,
          orderStatus: o.orderStatus,
          paymentStatus: o.paymentStatus,
          paymentMethod: o.paymentMethod,
          currency: o.currency || 'PKR',
          subtotalMinor: subtotal,
          discountAmountMinor: discountAmount,
          deliveryChargesMinor: deliveryCharges,
          totalAmountMinor: totalAmount,
          refundAmountMinor: refundAmount,
          createdAt: o.createdAt || null,
        };

        if (user.role === ROLES.CUSTOMER) {
          return base;
        }

        return {
          ...base,
          platformCommissionMinor: platformCommission,
          creatorEarningsMinor: creatorEarnings,
          netCreatorEarningsMinor:
            o.netCreatorEarnings !== undefined
              ? Number(o.netCreatorEarnings)
              : Math.max(0, creatorEarnings - refundAmount),
          financialVerified,
        };
      });
  }

  async _queryTenantSalesAggregation(user, tenantId, filters = {}) {
    if (user.role === ROLES.CUSTOMER) {
      this._recordSecurityEvent('CUSTOMER_SALES_AGGREGATION_BLOCKED', {
        userId: user.id,
        tenantId,
      });
      return null;
    }

    const OrderModel = this.readOnlyModels.Order;
    if (!OrderModel || typeof OrderModel.aggregate !== 'function') {
      return { tenantId, totalOrders: 0, grossRevenueMinor: 0, netCreatorEarningsMinor: 0 };
    }

    this._ensureMongoConnectionReady(OrderModel);

    const matchStage = this._enforceMandatoryTenantFilter(
      {
        orderStatus: { $ne: 'Cancelled' },
        ...(user.role === ROLES.CREATOR && mongoose.Types.ObjectId.isValid(user.id)
          ? { creatorId: new mongoose.Types.ObjectId(user.id) }
          : {}),
      },
      tenantId,
      'SalesAggregation'
    );

    const pipeline = [
      { $match: matchStage },
      {
        $group: {
          _id: '$tenantId',
          totalOrders: { $sum: 1 },
          grossSubtotalMinor: { $sum: { $ifNull: ['$subtotal', 0] } },
          totalDiscountsMinor: { $sum: { $ifNull: ['$discountAmount', 0] } },
          grossRevenueMinor: { $sum: { $ifNull: ['$totalAmount', 0] } },
          totalCommissionMinor: { $sum: { $ifNull: ['$platformCommission', 0] } },
          totalCreatorEarningsMinor: { $sum: { $ifNull: ['$creatorEarnings', 0] } },
          totalRefundedMinor: { $sum: { $ifNull: ['$refundAmount', 0] } },
        },
      },
    ];

    const aggResults = await OrderModel.aggregate(pipeline).catch((err) => {
      throw this._mapDatabaseError(err, 'Sales aggregation failed');
    });

    const summary = aggResults[0] || {
      totalOrders: 0,
      grossSubtotalMinor: 0,
      totalDiscountsMinor: 0,
      grossRevenueMinor: 0,
      totalCommissionMinor: 0,
      totalCreatorEarningsMinor: 0,
      totalRefundedMinor: 0,
    };

    const netRevenueMinor = Math.max(
      0,
      (Number(summary.grossRevenueMinor) || 0) - (Number(summary.totalRefundedMinor) || 0)
    );

    return {
      tenantId,
      period: filters.period || 'all_time',
      totalOrders: Number(summary.totalOrders) || 0,
      grossSubtotalMinor: Number(summary.grossSubtotalMinor) || 0,
      totalDiscountsMinor: Number(summary.totalDiscountsMinor) || 0,
      grossRevenueMinor: Number(summary.grossRevenueMinor) || 0,
      totalRefundedMinor: Number(summary.totalRefundedMinor) || 0,
      netRevenueMinor,
      totalCommissionMinor: Number(summary.totalCommissionMinor) || 0,
      totalCreatorEarningsMinor: Number(summary.totalCreatorEarningsMinor) || 0,
    };
  }

  async _queryTenantPayoutContext(user, tenantId, { skip = 0, limit = 25 } = {}) {
    if (user.role === ROLES.CUSTOMER) {
      return null;
    }

    const CreatorModel = this.readOnlyModels.Creator;
    const PayoutModel = this.readOnlyModels.Payout;

    let walletBalances = null;
    if (CreatorModel && typeof CreatorModel.findOne === 'function' && user.role === ROLES.CREATOR) {
      const creatorFilter = this._enforceMandatoryTenantFilter(
        { _id: user.id, isDeleted: false },
        tenantId,
        'CreatorWalletRead'
      );
      const cDoc = await CreatorModel.findOne(creatorFilter)
        .select(
          'tenantId pendingBalance earningsBalance payoutLockedBalance platformAdjustmentBalance'
        )
        .lean()
        .catch(() => null);

      if (cDoc) {
        walletBalances = {
          pendingBalanceMinor: Number(cDoc.pendingBalance) || 0,
          earningsBalanceMinor: Number(cDoc.earningsBalance) || 0,
          payoutLockedBalanceMinor: Number(cDoc.payoutLockedBalance) || 0,
          platformAdjustmentBalanceMinor: Number(cDoc.platformAdjustmentBalance) || 0,
        };
      }
    }

    let recentPayouts = [];
    if (PayoutModel && typeof PayoutModel.find === 'function') {
      const tenantCreatorIds = await this._getTenantCreatorObjectIds(tenantId, user);
      if (tenantCreatorIds.length > 0) {
        const payoutFilter = {
          creatorId:
            user.role === ROLES.CREATOR && mongoose.Types.ObjectId.isValid(user.id)
              ? new mongoose.Types.ObjectId(user.id)
              : { $in: tenantCreatorIds },
        };

        const docs = await PayoutModel.find(payoutFilter)
          .select('_id creatorId amount method status createdAt updatedAt')
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .lean()
          .catch((err) => {
            throw this._mapDatabaseError(err, 'Payout context query failed');
          });

        recentPayouts = docs.map((p) => ({
          id: String(p._id),
          creatorId: String(p.creatorId),
          amountMinor: Number(p.amount) || 0,
          method: p.method || null,
          status: p.status || 'PENDING',
          createdAt: p.createdAt || null,
        }));
      }
    }

    return {
      tenantId,
      walletBalances,
      recentPayouts,
    };
  }

  async _getTenantCreatorObjectIds(tenantId, user) {
    if (user.role === ROLES.CREATOR && mongoose.Types.ObjectId.isValid(user.id)) {
      return [new mongoose.Types.ObjectId(user.id)];
    }
    const CreatorModel = this.readOnlyModels.Creator;
    if (!CreatorModel || typeof CreatorModel.find !== 'function') return [];
    const filter = this._enforceMandatoryTenantFilter({ isDeleted: false }, tenantId, 'TenantCreators');
    const creators = await CreatorModel.find(filter)
      .select('_id')
      .limit(this.maxPageLimit)
      .lean()
      .catch(() => []);
    return creators.map((c) => c._id);
  }

  async _queryTenantAuditSecurityContext(user, tenantId, { skip = 0, limit = 25 } = {}) {
    if (ROLE_HIERARCHY[user.role] < ROLE_HIERARCHY[ROLES.ADMIN]) {
      return null;
    }

    const AuditLogModel = this.readOnlyModels.AuditLog;
    if (!AuditLogModel || typeof AuditLogModel.find !== 'function') {
      return {
        tenantId,
        scope: user.role === ROLES.SUPER_ADMIN ? 'superadmin' : 'tenant_admin',
        recentLogs: [],
      };
    }

    this._ensureMongoConnectionReady(AuditLogModel);
    const filter = this._enforceMandatoryTenantFilter({}, tenantId, 'AuditLogSecurityContext');

    const logs = await AuditLogModel.find(filter)
      .select('_id tenantId actorRole action targetModel metadata.retention createdAt')
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean()
      .catch((err) => {
        throw this._mapDatabaseError(err, 'AuditLog security context query failed');
      });

    return {
      tenantId,
      scope: user.role === ROLES.SUPER_ADMIN ? 'superadmin' : 'tenant_admin',
      recentLogs: logs.map((l) => ({
        id: String(l._id),
        tenantId: l.tenantId,
        actorRole: l.actorRole,
        action: l.action,
        targetModel: l.targetModel,
        category: l.metadata?.retention?.category || 'standard',
        createdAt: l.createdAt || null,
      })),
    };
  }

  _filterSensitiveData(obj, tenantId, maxItems, seen = new WeakSet()) {
    if (obj === null || obj === undefined) return obj;
    if (typeof obj === 'string') {
      return obj
        .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]')
        .replace(/\b(?:\+92|0092|0)?3\d{9}\b/g, '[REDACTED_PHONE]');
    }
    if (typeof obj !== 'object') return obj;
    if (obj instanceof Date) return obj.toISOString();
    if (seen.has(obj)) return '[Circular]';
    seen.add(obj);

    if (Array.isArray(obj)) {
      return obj
        .slice(0, maxItems)
        .map((item) => this._filterSensitiveData(item, tenantId, maxItems, seen));
    }

    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      const lk = k.toLowerCase();
      if (
        SENSITIVE_KEYS.has(k) ||
        lk.includes('password') ||
        lk.includes('secret') ||
        lk.includes('private') ||
        lk.includes('token') ||
        lk.includes('iban') ||
        lk.includes('accountnumber')
      ) {
        continue;
      }
      if (k === 'tenantId' && v && this._normalizeTenantSlug(v) !== tenantId) {
        continue;
      }
      out[k] = this._filterSensitiveData(v, tenantId, maxItems, seen);
    }
    return out;
  }

  // --------------------------------------------------------------------------
  // ADVISOR DISPATCH & TENANT-ISOLATED CACHE
  // --------------------------------------------------------------------------
  async _dispatchToAdvisor(requestPayload, preparedContext, meta) {
    const tenantId = meta.tenant.id;
    const cacheKey = this._buildTenantCacheKey(tenantId, meta.user.role, requestPayload);

    if (requestPayload.options?.useCache !== false && this.responseCache.has(cacheKey)) {
      const cached = this.responseCache.get(cacheKey);
      if (cached && cached.tenantId === tenantId && cached.expiresAt > Date.now()) {
        return { ...cached.output, fromCache: true };
      }
      this.responseCache.delete(cacheKey);
    }

    const advisorHandlers = {
      [REQUEST_TYPES.LOGO_ADVISOR]: () =>
        this._invokeAdvisor('logo', 'logoAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.BUSINESS_ADVISOR]: () =>
        this._invokeAdvisor('business', 'businessAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.PRODUCT_ADVISOR]: () =>
        this._invokeAdvisor('product', 'productAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.CUSTOMER_ADVISOR]: () =>
        this._invokeAdvisor('customer', 'customerAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.SALES_ADVISOR]: () =>
        this._invokeAdvisor('sales', 'salesAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.MARKETING_ADVISOR]: () =>
        this._invokeAdvisor('marketing', 'marketingAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.SUBSCRIPTION_ADVISOR]: () =>
        this._invokeAdvisor(
          'subscription',
          'subscriptionAdvisor',
          requestPayload,
          preparedContext,
          meta
        ),
      [REQUEST_TYPES.STOREFRONT_ADVISOR]: () =>
        this._invokeAdvisor(
          'storefront',
          'storefrontAdvisor',
          requestPayload,
          preparedContext,
          meta
        ),
      [REQUEST_TYPES.CREATOR_ADVISOR]: () =>
        this._invokeAdvisor('creator', 'creatorAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.SECURITY_ADVISOR]: () =>
        this._invokeAdvisor('security', 'securityAdvisor', requestPayload, preparedContext, meta),
      [REQUEST_TYPES.SYSTEM_ADVISOR]: () =>
        this._invokeAdvisor('system', 'systemAdvisor', requestPayload, preparedContext, meta),
    };

    const handler = advisorHandlers[requestPayload.requestType];
    if (!handler) {
      throw new AIError({
        code: 'ADVISOR_NOT_FOUND',
        statusCode: 400,
        message: `Unknown advisor: ${requestPayload.requestType}`,
        clientMessage: 'Requested advisor does not exist.',
      });
    }

    const output = await this._runWithTimeoutGuard(handler);

    if (requestPayload.options?.cacheTtlMs > 0) {
      this.responseCache.set(cacheKey, {
        tenantId,
        output,
        expiresAt: Date.now() + Math.min(Number(requestPayload.options.cacheTtlMs), 300000),
      });
    }

    return output;
  }

  _buildTenantCacheKey(tenantId, role, requestPayload) {
    const hash = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          tenantId,
          role,
          requestType: requestPayload.requestType,
          prompt: requestPayload.prompt,
          filters: requestPayload.filters,
          pagination: requestPayload.pagination,
        })
      )
      .digest('hex');
    return `ai_cache:${tenantId}:${role}:${hash}`;
  }

  async _invokeAdvisor(shortKey, fullKey, requestPayload, preparedContext, meta) {
    const advisorFn =
      this.advisors[requestPayload.requestType] ||
      this.advisors[fullKey] ||
      this.advisors[shortKey] ||
      null;

    if (typeof advisorFn === 'function') {
      return await advisorFn({ request: requestPayload, context: preparedContext, meta });
    }

    if (advisorFn && typeof advisorFn.run === 'function') {
      return await advisorFn.run({ request: requestPayload, context: preparedContext, meta });
    }

    if (typeof this.aiProvider === 'function') {
      return await this.aiProvider({
        advisor: requestPayload.requestType,
        tenantId: meta.tenant.id,
        request: requestPayload,
        context: preparedContext,
        meta,
      });
    }

    if (this.aiProvider && typeof this.aiProvider.generate === 'function') {
      return await this.aiProvider.generate({
        advisor: requestPayload.requestType,
        tenantId: meta.tenant.id,
        request: requestPayload,
        context: preparedContext,
        meta,
      });
    }

    throw new AIError({
      code: 'PROVIDER_UNAVAILABLE',
      statusCode: 503,
      message: `No AI advisor or provider configured for '${requestPayload.requestType}'`,
      clientMessage: 'AI service provider is currently unavailable.',
      retryable: true,
    });
  }

  async _runWithTimeoutGuard(fn) {
    let timer;
    try {
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(
            new AIError({
              code: 'PROVIDER_TIMEOUT',
              statusCode: 504,
              message: `AI request timed out after ${this.providerTimeoutMs}ms`,
              clientMessage: 'AI request timed out. Please try again.',
              retryable: true,
            })
          );
        }, this.providerTimeoutMs);
      });
      return await Promise.race([Promise.resolve().then(fn), timeout]);
    } catch (err) {
      if (err instanceof AIError) throw err;
      throw new AIError({
        code: 'PROVIDER_ERROR',
        statusCode: 502,
        message: `AI provider error: ${err.message}`,
        clientMessage: 'AI provider failed to process the request.',
        retryable: true,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  // --------------------------------------------------------------------------
  // USAGE & COST ATTRIBUTION
  // --------------------------------------------------------------------------
  async _recordUsageAndCost({ tenant, user, subscriptionState, rawAiOutput, requestId }) {
    const promptTokens = Number(rawAiOutput.promptTokens) || subscriptionState.estimatedTokens;
    const completionTokens =
      Number(rawAiOutput.completionTokens) ||
      this._estimateTokens(rawAiOutput.advice || rawAiOutput.summary || '');
    const totalTokens = promptTokens + completionTokens;
    const providerCostUsd = Number(rawAiOutput.costUsd) || 0;

    if (this.subscriptionModule && typeof this.subscriptionModule.recordUsage === 'function') {
      await this.subscriptionModule.recordUsage(tenant.id, {
        userId: user.id,
        requestId,
        requests: 1,
        promptTokens,
        completionTokens,
        tokens: totalTokens,
        costUsd: providerCostUsd,
      });
    }

    const now = new Date();
    const dayKey = `usage:${tenant.id}:day:${now.toISOString().slice(0, 10)}`;
    const monthKey = `usage:${tenant.id}:month:${now.toISOString().slice(0, 7)}`;

    const prevDay = this.rateLimitBuckets.tenant.get(dayKey) || { requests: 0, tokens: 0 };
    const prevMonth = this.rateLimitBuckets.tenant.get(monthKey) || { requests: 0, tokens: 0 };

    const nextDay = { requests: prevDay.requests + 1, tokens: prevDay.tokens + totalTokens };
    const nextMonth = { requests: prevMonth.requests + 1, tokens: prevMonth.tokens + totalTokens };

    this.rateLimitBuckets.tenant.set(dayKey, nextDay);
    this.rateLimitBuckets.tenant.set(monthKey, nextMonth);

    const prevCost = this.monitoring.providerCostByTenant.get(tenant.id) || {
      totalTokens: 0,
      totalCostUsd: 0,
      requests: 0,
    };
    this.monitoring.providerCostByTenant.set(tenant.id, {
      totalTokens: prevCost.totalTokens + totalTokens,
      totalCostUsd: Number((prevCost.totalCostUsd + providerCostUsd).toFixed(6)),
      requests: prevCost.requests + 1,
    });

    this.monitoring.usage.push({
      requestId,
      tenantId: tenant.id,
      userId: user.id,
      plan: subscriptionState.planName,
      promptTokens,
      completionTokens,
      totalTokens,
      providerCostUsd,
      timestamp: now.toISOString(),
    });

    await this._emitAuditEvent('AI_USAGE_AND_COST_EVENT', {
      requestId,
      tenantId: tenant.id,
      userId: user.id,
      totalTokens,
      providerCostUsd,
    });

    return {
      promptTokens,
      completionTokens,
      totalTokens,
      providerCostUsd,
      dailyRequestsUsed: nextDay.requests,
      dailyRequestLimit: subscriptionState.limits.dailyRequestLimit,
      monthlyRequestsUsed: nextMonth.requests,
      monthlyRequestLimit: subscriptionState.limits.monthlyRequestLimit,
      dailyTokensUsed: nextDay.tokens,
      dailyTokenLimit: subscriptionState.limits.dailyTokenLimit,
      monthlyTokensUsed: nextMonth.tokens,
      monthlyTokenLimit: subscriptionState.limits.monthlyTokenLimit,
    };
  }

  // --------------------------------------------------------------------------
  // RESPONSE BUILDING, LEAK SCAN & ADVISORY SANITIZATION
  // --------------------------------------------------------------------------
  _buildClientResponse({
    requestId,
    tenantId,
    requestType,
    rawAiOutput,
    usageInfo,
    subscriptionState,
    startTime,
  }) {
    if (!rawAiOutput || typeof rawAiOutput !== 'object' || Array.isArray(rawAiOutput)) {
      throw new AIError({
        code: 'RESPONSE_ERROR',
        statusCode: 502,
        message: 'Invalid response object received from AI provider',
        clientMessage: 'Invalid AI response received.',
        retryable: true,
      });
    }

    const hasContent = Boolean(
      rawAiOutput.summary ||
        rawAiOutput.advice ||
        rawAiOutput.report ||
        (Array.isArray(rawAiOutput.recommendations) && rawAiOutput.recommendations.length > 0) ||
        rawAiOutput.metrics ||
        rawAiOutput.data
    );

    if (!hasContent) {
      throw new AIError({
        code: 'PROVIDER_ERROR',
        statusCode: 502,
        message: 'Empty response content received from AI provider',
        clientMessage: 'AI provider returned no content.',
        retryable: true,
      });
    }

    this._scanResponseForCrossTenantLeaks(rawAiOutput, tenantId);
    const sanitized = this._sanitizeAdvisoryResponse(rawAiOutput);
    const durationMs = Math.max(0, Date.now() - startTime);

    return {
      success: true,
      status: 'completed',
      requestId,
      tenantId,
      requestType,
      plan: subscriptionState.planName,
      readOnly: true,
      mode: 'ADVICE_AND_REPORTS_ONLY',
      responseTime: {
        durationMs,
        timestamp: new Date().toISOString(),
      },
      usage: {
        promptTokens: usageInfo.promptTokens,
        completionTokens: usageInfo.completionTokens,
        totalTokens: usageInfo.totalTokens,
        dailyRequests: {
          used: usageInfo.dailyRequestsUsed,
          limit: usageInfo.dailyRequestLimit,
        },
        monthlyRequests: {
          used: usageInfo.monthlyRequestsUsed,
          limit: usageInfo.monthlyRequestLimit,
        },
      },
      report: {
        title: sanitized.title || null,
        summary: sanitized.summary || null,
        advice: sanitized.advice || null,
        recommendations: this._normalizeTextRecommendations(sanitized.recommendations),
        metrics: sanitized.metrics || sanitized.data || null,
      },
    };
  }

  _scanResponseForCrossTenantLeaks(payload, expectedTenantId, seen = new WeakSet()) {
    if (!payload || typeof payload !== 'object' || seen.has(payload)) return;
    seen.add(payload);

    if (Array.isArray(payload)) {
      for (const item of payload) {
        this._scanResponseForCrossTenantLeaks(item, expectedTenantId, seen);
      }
      return;
    }

    for (const [k, v] of Object.entries(payload)) {
      if (
        (k === 'tenantId' || k === 'storeSlug') &&
        typeof v === 'string' &&
        v.trim() &&
        this._normalizeTenantSlug(v) !== expectedTenantId
      ) {
        this._recordSecurityEvent('CROSS_TENANT_RESPONSE_LEAK_BLOCKED', {
          expectedTenantId,
          leakedKey: k,
        });
        throw new AIError({
          code: 'TENANT_ISOLATION_VIOLATION',
          statusCode: 500,
          message: 'Cross-tenant identifier detected in AI response',
          clientMessage: 'Response blocked due to tenant isolation policy.',
        });
      }
      if (v && typeof v === 'object') {
        this._scanResponseForCrossTenantLeaks(v, expectedTenantId, seen);
      }
    }
  }

  _sanitizeAdvisoryResponse(val, seen = new WeakSet()) {
    if (val === null || val === undefined) return val;
    if (typeof val === 'string') {
      return val
        .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '[REMOVED]')
        .replace(/javascript:/gi, '');
    }
    if (typeof val !== 'object') return val;
    if (seen.has(val)) return '[Circular]';
    seen.add(val);

    if (Array.isArray(val)) {
      return val.map((item) => this._sanitizeAdvisoryResponse(item, seen));
    }

    const executableKeys = new Set([
      'actionPayload',
      'executable',
      'command',
      'sql',
      'mongoQuery',
      'mutation',
      'webhookCall',
      'httpRequest',
      'script',
      'codeExecution',
    ]);

    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (SENSITIVE_KEYS.has(k) || executableKeys.has(k)) continue;
      out[k] = this._sanitizeAdvisoryResponse(v, seen);
    }
    return out;
  }

  _normalizeTextRecommendations(recs) {
    if (!Array.isArray(recs)) return [];
    return recs
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object') {
          return {
            title: typeof item.title === 'string' ? item.title : null,
            description:
              typeof item.description === 'string'
                ? item.description
                : typeof item.text === 'string'
                ? item.text
                : null,
            priority: typeof item.priority === 'string' ? item.priority : 'medium',
            category: typeof item.category === 'string' ? item.category : null,
          };
        }
        return null;
      })
      .filter(Boolean);
  }

  // --------------------------------------------------------------------------
  // ERROR HANDLING, RATE LIMITING & AUDIT LOGGING
  // --------------------------------------------------------------------------
  async _handleError(err, meta) {
    const aiError = this._mapToAIError(err);
    this._recordFailedAndErrorActivity(aiError, meta);

    await this._emitAuditEvent('AI_ERROR_EVENT', {
      requestId: meta.requestId,
      userId: meta.user?.id || null,
      tenantId: meta.tenant?.id || null,
      requestType: meta.requestType || null,
      errorCode: aiError.code,
      statusCode: aiError.statusCode,
      message: aiError.message,
    });

    if ([401, 403].includes(aiError.statusCode)) {
      await this._emitAuditEvent('AI_SECURITY_EVENT', {
        requestId: meta.requestId,
        userId: meta.user?.id || null,
        tenantId: meta.tenant?.id || null,
        errorCode: aiError.code,
        statusCode: aiError.statusCode,
        endpoint: meta.endpoint,
      });
    }

    return {
      statusCode: aiError.statusCode,
      error: aiError,
      body: {
        success: false,
        status: 'error',
        requestId: meta.requestId,
        error: {
          code: aiError.code,
          message:
            aiError.statusCode === 401
              ? 'Authentication failed.'
              : aiError.statusCode === 403 && aiError.code !== 'READ_ONLY_ENFORCED'
              ? 'Access denied.'
              : aiError.clientMessage,
          retryable: aiError.retryable,
        },
        responseTime: {
          durationMs: Math.max(0, Date.now() - meta.startTime),
          timestamp: new Date().toISOString(),
        },
      },
    };
  }

  _mapDatabaseError(err, contextMsg) {
    return new AIError({
      code: 'DATABASE_ERROR',
      statusCode: 500,
      message: `${contextMsg}: ${err?.message || 'Unknown DB error'}`,
      clientMessage: 'A database error occurred while retrieving data.',
      retryable: true,
    });
  }

  _mapToAIError(err) {
    if (err instanceof AIError) return err;
    const msg = String(err?.message || 'Internal server error');
    const lower = msg.toLowerCase();

    if (
      err?.name === 'MongoError' ||
      err?.name === 'MongoServerError' ||
      err?.name === 'CastError' ||
      lower.includes('mongoose') ||
      lower.includes('mongo')
    ) {
      return this._mapDatabaseError(err, 'Database operation failed');
    }

    return new AIError({
      code: 'INTERNAL_SERVER_ERROR',
      statusCode: 500,
      message: msg,
      clientMessage: 'An unexpected error occurred while processing your AI request.',
    });
  }

  _enforceRateLimits({ userId, tenantId, endpoint, requestType }) {
    const now = Date.now();
    const minuteMs = 60 * 1000;

    this._checkRateBucket(
      this.rateLimitBuckets.user,
      `rl:user:${tenantId}:${userId}`,
      this.rateLimits.userPerMinute,
      minuteMs,
      now,
      'USER_RATE_LIMIT'
    );
    this._checkRateBucket(
      this.rateLimitBuckets.tenant,
      `rl:tenant:${tenantId}`,
      this.rateLimits.tenantPerMinute,
      minuteMs,
      now,
      'TENANT_RATE_LIMIT'
    );
    this._checkRateBucket(
      this.rateLimitBuckets.endpoint,
      `rl:endpoint:${tenantId}:${endpoint}:${requestType}`,
      this.rateLimits.endpointPerMinute,
      minuteMs,
      now,
      'ENDPOINT_RATE_LIMIT'
    );
    this._checkRateBucket(
      this.rateLimitBuckets.burst,
      `rl:burst:${tenantId}:${userId}`,
      this.rateLimits.burstMax,
      this.rateLimits.burstWindowMs,
      now,
      'BURST_RATE_LIMIT'
    );
  }

  _checkRateBucket(bucket, key, limit, windowMs, now, code) {
    const timestamps = (bucket.get(key) || []).filter((ts) => now - ts < windowMs);
    timestamps.push(now);
    bucket.set(key, timestamps);

    if (timestamps.length > limit) {
      throw new AIError({
        code,
        statusCode: 429,
        message: `Rate limit exceeded for ${key}`,
        clientMessage: 'Too many requests. Please slow down.',
        retryable: true,
      });
    }
  }

  _recordRequestActivity(entry) {
    const timestamp = new Date().toISOString();
    this.monitoring.requests.push({
      requestId: entry.requestId,
      tenantId: entry.tenant.id,
      userId: entry.user.id,
      role: entry.user.role,
      requestType: entry.requestType,
      timestamp,
    });
    const uid = `${entry.tenant.id}:${entry.user.id}`;
    this.monitoring.userActivity.set(uid, (this.monitoring.userActivity.get(uid) || 0) + 1);
    const tid = entry.tenant.id;
    this.monitoring.tenantActivity.set(tid, (this.monitoring.tenantActivity.get(tid) || 0) + 1);
  }

  _recordPerformanceActivity(perf) {
    this.monitoring.performance.push({ ...perf, timestamp: new Date().toISOString() });
  }

  _recordFailedAndErrorActivity(aiError, meta) {
    const record = {
      requestId: meta.requestId,
      userId: meta.user?.id || null,
      tenantId: meta.tenant?.id || null,
      requestType: meta.requestType || null,
      code: aiError.code,
      statusCode: aiError.statusCode,
      timestamp: new Date().toISOString(),
    };
    this.monitoring.failedRequests.push(record);
    this.monitoring.errors.push(record);
  }

  _recordSecurityEvent(eventName, details) {
    this.monitoring.securityEvents.push({
      eventName,
      ...details,
      timestamp: new Date().toISOString(),
    });
    this._emitAuditEvent('AI_SECURITY_EVENT', { eventName, ...details }).catch(() => {});
  }

  async _emitAuditEvent(eventType, payload) {
    const tenantId = payload?.tenantId
      ? this._normalizeTenantSlug(payload.tenantId)
      : this.defaultTenantId;
    const safePayload = this._filterSensitiveData(payload, tenantId, 50);

    const entry = {
      tenantId,
      actorId: safePayload.userId || 'SYSTEM',
      actorRole: this._mapAuditActorRole(safePayload.role),
      action: eventType,
      targetModel: 'System',
      targetId: null,
      metadata: {
        reason: safePayload.eventName || eventType,
        context: {
          requestId: safePayload.requestId || '',
          route: safePayload.endpoint || '',
          method: 'POST',
        },
        extra: {
          tags: ['ai-controller', 'read-only'],
          details: safePayload,
        },
        retention: {
          category:
            eventType.includes('SECURITY') || eventType.includes('SUPERADMIN')
              ? 'security'
              : 'standard',
          archiveAfterDays: 365,
        },
      },
      timestamp: new Date().toISOString(),
    };

    if (this.auditLogService) {
      if (typeof this.auditLogService.record === 'function') {
        await this.auditLogService.record(entry).catch(() => {});
      } else if (typeof this.auditLogService.create === 'function') {
        await this.auditLogService.create(entry).catch(() => {});
      }
    }

    return entry;
  }

  _mapAuditActorRole(role) {
    if (role === ROLES.CUSTOMER) return 'Customer';
    if (role === ROLES.CREATOR) return 'Creator';
    if (role === ROLES.ADMIN) return 'Admin';
    if (role === ROLES.SUPER_ADMIN) return 'SuperAdmin';
    return 'System';
  }

  // --------------------------------------------------------------------------
  // UTILITIES & MONITORING SNAPSHOT
  // --------------------------------------------------------------------------
  _normalizeTenantSlug(val) {
    return (
      String(val || '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, '')
        .slice(0, 64) || 'default-tenant'
    );
  }

  _generateRequestId() {
    return `req_${crypto.randomUUID()}`;
  }

  _estimateTokens(text = '') {
    if (!text) return 0;
    return Math.max(1, Math.ceil(String(text).length / 4));
  }

  _toStringArray(arr) {
    return Array.isArray(arr) ? arr.filter(Boolean).map((v) => this._normalizeTenantSlug(v)) : [];
  }

  _base64UrlDecode(str) {
    let padded = str.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4) padded += '=';
    return Buffer.from(padded, 'base64').toString('utf8');
  }

  getMonitoringSnapshot(tenantId = null) {
    if (tenantId) {
      const cleanTid = this._normalizeTenantSlug(tenantId);
      return {
        tenantId: cleanTid,
        requests: this.monitoring.requests.filter((r) => r.tenantId === cleanTid),
        usage: this.monitoring.usage.filter((u) => u.tenantId === cleanTid),
        providerCost: this.monitoring.providerCostByTenant.get(cleanTid) || {
          totalTokens: 0,
          totalCostUsd: 0,
          requests: 0,
        },
        failedRequests: this.monitoring.failedRequests.filter((f) => f.tenantId === cleanTid),
      };
    }

    return {
      requestActivityCount: this.monitoring.requests.length,
      tenantActivity: Object.fromEntries(this.monitoring.tenantActivity.entries()),
      providerCostByTenant: Object.fromEntries(this.monitoring.providerCostByTenant.entries()),
      usageActivityCount: this.monitoring.usage.length,
      failedRequestCount: this.monitoring.failedRequests.length,
      errorActivityCount: this.monitoring.errors.length,
      securityEventCount: this.monitoring.securityEvents.length,
      performanceActivity: this.monitoring.performance.slice(-100),
    };
  }
}

module.exports = {
  AIController,
  AIError,
  ROLES,
  ROLE_HIERARCHY,
  REQUEST_TYPES,
  ADVISOR_PERMISSION_MATRIX,
  ENDPOINT_PERMISSION_MATRIX,
  CENTRAL_WRITE_DENY_LIST,
};
