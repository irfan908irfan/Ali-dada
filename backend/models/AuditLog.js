'use strict';

const mongoose = require('mongoose');
const { EventEmitter } = require('events');

// --------------------------------------------------
// 1. Constants & Validation Rules
// --------------------------------------------------

const DEFAULT_TENANT_ID = 'default-tenant';

const ALLOWED_ACTOR_MODELS = ['Creator', 'Customer', 'SystemActor'];
const ALLOWED_ACTOR_ROLES = ['Creator', 'Admin', 'SuperAdmin', 'Customer', 'System'];
const ACTOR_ROLE_ALIAS_MAP = Object.freeze({
  creator: 'Creator',
  customer: 'Customer',
  admin: 'Admin',
  superadmin: 'SuperAdmin',
  super_admin: 'SuperAdmin',
  'super-admin': 'SuperAdmin',
  system: 'System'
});

// Includes 'Payout' so payout targetId & history remain linked to Payout instead of falling back to 'System'
const ALLOWED_TARGET_MODELS = [
  'Creator',
  'Customer',
  'Order',
  'Payment',
  'Refund',
  'Payout',
  'Product',
  'Subscription',
  'Coupon',
  'Tenant',
  'System'
];

const ALLOWED_RETENTION_CATEGORIES = [
  'standard',
  'financial',
  'security',
  'compliance',
  'critical'
];

const ALLOWED_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

const SUBSCRIPTION_AUDIT_ACTIONS = Object.freeze({
  SUBSCRIPTION_ACTIVATED: 'SUBSCRIPTION_ACTIVATED',
  SUBSCRIPTION_EXPIRED: 'SUBSCRIPTION_EXPIRED',
  SUBSCRIPTION_RENEWED: 'SUBSCRIPTION_RENEWED',
  SUBSCRIPTION_UPGRADED: 'SUBSCRIPTION_UPGRADED',
  SUBSCRIPTION_DOWNGRADED: 'SUBSCRIPTION_DOWNGRADED',
  SUBSCRIPTION_PAYMENT: 'SUBSCRIPTION_PAYMENT',
  PLAN_FEATURE_ACCESS_DENIED: 'PLAN_FEATURE_ACCESS_DENIED',
  ADMIN_PLAN_CHANGE: 'ADMIN_PLAN_CHANGE',
  SUBSCRIPTION_REFUND: 'SUBSCRIPTION_REFUND'
});

const ACTION_PATTERN = /^(?:[A-Z0-9]{2}|[A-Z0-9][A-Z0-9_.-]{0,98}[A-Z0-9])$/;

const MAX_TAG_LENGTH = 50;
const MAX_TAGS = 20;
const MAX_FIELDS_CHANGED = 100;
const MAX_DETAILS_DEPTH = 10;
const MAX_KEYS_PER_OBJECT = 250;
const MAX_ARRAY_ITEMS = 200;
const MAX_STRING_LENGTH = 1000;

const REDACTED_KEYS = new Set([
  'password',
  'passwordhash',
  'passwd',
  'token',
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'secret',
  'clientsecret',
  'client_secret',
  'authorization',
  'cookie',
  'setcookie',
  'apikey',
  'api_key',
  'accesskey',
  'access_key',
  'secretkey',
  'secret_key',
  'privatekey',
  'private_key',
  'credential',
  'credentials',
  'cardnumber',
  'card_number',
  'pan',
  'iban',
  'accountnumber',
  'account_number',
  'routingnumber',
  'routing_number',
  'cvv',
  'cvc',
  'securitycode',
  'security_code',
  'pin',
  'ssn'
]);

const MUTATING_QUERY_OPS = [
  'updateOne',
  'updateMany',
  'findOneAndUpdate',
  'findOneAndReplace',
  'replaceOne',
  'deleteOne',
  'deleteMany',
  'findOneAndDelete'
];

// Event bus for decoupling AuditLog from Notification services
const auditNotificationBus = new EventEmitter();

// --------------------------------------------------
// 2. Helpers: Sanitization & Normalization
// --------------------------------------------------

function isPlainObject(value) {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function stripControlChars(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return value
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim();
}

function normalizeTenantId(value) {
  if (value === null || value === undefined || typeof value !== 'string') {
    return DEFAULT_TENANT_ID;
  }
  const cleaned = stripControlChars(value)
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64);

  return cleaned || DEFAULT_TENANT_ID;
}

function normalizeAction(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return stripControlChars(value)
    .toUpperCase()
    .replace(/\s+/g, '_')
    .replace(/[^A-Z0-9_.-]/g, '')
    .replace(/_{2,}/g, '_')
    .replace(/^[_.-]+|[_.-]+$/g, '')
    .slice(0, 100);
}

function sanitizeAuditTag(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return stripControlChars(value)
    .toLowerCase()
    .replace(/[^a-z0-9_.:-]/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_TAG_LENGTH);
}

function isSensitiveKey(key) {
  if (typeof key !== 'string') {
    return false;
  }
  const lower = key.toLowerCase();
  if (REDACTED_KEYS.has(lower)) {
    return true;
  }
  return /(?:password|passwd|token|secret|authorization|cookie|api.?key|access.?key|secret.?key|private.?key|refresh|credential|card.?number|account.?number|routing.?number|iban|cvv|cvc|security.?code|pin|ssn)/i.test(
    lower
  );
}

function sanitizeDetails(input, depth = 0, seen = new WeakSet()) {
  if (input === null || input === undefined) {
    return null;
  }

  if (typeof input === 'string') {
    return stripControlChars(input).slice(0, MAX_STRING_LENGTH);
  }

  if (typeof input === 'number' || typeof input === 'boolean') {
    return input;
  }

  if (typeof input === 'bigint') {
    return input.toString();
  }

  if (typeof input === 'function') {
    return '[FunctionOmitted]';
  }

  if (typeof input === 'symbol') {
    return '[SymbolOmitted]';
  }

  if (input instanceof Date) {
    return Number.isNaN(input.getTime()) ? null : input.toISOString();
  }

  if (input instanceof mongoose.Types.ObjectId) {
    return input.toString();
  }

  if (Buffer.isBuffer(input)) {
    return '[BinaryDataOmitted]';
  }

  if (depth >= MAX_DETAILS_DEPTH) {
    return { _truncatedAtDepth: MAX_DETAILS_DEPTH };
  }

  if (typeof input !== 'object') {
    return '[UnsupportedValue]';
  }

  if (seen.has(input)) {
    return '[CircularReference]';
  }

  seen.add(input);

  if (Array.isArray(input)) {
    const sliced = input
      .slice(0, MAX_ARRAY_ITEMS)
      .map((item) => sanitizeDetails(item, depth + 1, seen));

    if (input.length > MAX_ARRAY_ITEMS) {
      sliced.push({
        _truncatedArrayItems: input.length - MAX_ARRAY_ITEMS
      });
    }

    seen.delete(input);
    return sliced;
  }

  if (isPlainObject(input)) {
    const output = {};
    const entries = Object.entries(input);
    const limit = Math.min(entries.length, MAX_KEYS_PER_OBJECT);

    for (let i = 0; i < limit; i += 1) {
      const [rawKey, rawVal] = entries[i];
      const cleanKey = stripControlChars(String(rawKey)).slice(0, 80);

      if (!cleanKey || cleanKey.startsWith('$') || cleanKey.includes('.')) {
        continue;
      }

      if (isSensitiveKey(cleanKey)) {
        output[cleanKey] = '[REDACTED]';
        continue;
      }

      output[cleanKey] = sanitizeDetails(rawVal, depth + 1, seen);
    }

    if (entries.length > MAX_KEYS_PER_OBJECT) {
      output._truncatedKeysCount = entries.length - MAX_KEYS_PER_OBJECT;
    }

    seen.delete(input);
    return output;
  }

  seen.delete(input);
  return '[UnsupportedObject]';
}

function normalizeActorRole(value) {
  if (typeof value !== 'string') {
    return '';
  }
  const cleaned = stripControlChars(value).toLowerCase();
  return ACTOR_ROLE_ALIAS_MAP[cleaned] || '';
}

function normalizeTargetModel(value) {
  if (typeof value !== 'string') {
    return '';
  }
  const cleaned = stripControlChars(value);
  const matched = ALLOWED_TARGET_MODELS.find(
    (model) => model.toLowerCase() === cleaned.toLowerCase()
  );
  return matched || '';
}

function validateTargetScope(doc) {
  if (!doc.targetModel) {
    throw new Error('targetModel is required for audit events.');
  }

  if (doc.targetModel !== 'System') {
    if (!doc.targetId || !mongoose.Types.ObjectId.isValid(doc.targetId)) {
      throw new Error(`Valid targetId is required when targetModel is ${doc.targetModel}.`);
    }
    doc.targetId = new mongoose.Types.ObjectId(doc.targetId);
  }
}

function normalizeCreatorScope(doc) {
  if (doc.creatorId && mongoose.Types.ObjectId.isValid(doc.creatorId)) {
    doc.creatorId = new mongoose.Types.ObjectId(doc.creatorId);
    return;
  }

  if (
    doc.targetModel === 'Creator' &&
    doc.targetId &&
    mongoose.Types.ObjectId.isValid(doc.targetId)
  ) {
    doc.creatorId = new mongoose.Types.ObjectId(doc.targetId);
    return;
  }

  if (
    doc.actorRole === 'Creator' &&
    doc.actorId &&
    mongoose.Types.ObjectId.isValid(doc.actorId)
  ) {
    doc.creatorId = new mongoose.Types.ObjectId(doc.actorId);
    return;
  }

  doc.creatorId = null;
}

function normalizeActorFields(doc) {
  const normalizedRole = normalizeActorRole(doc.actorRole);
  if (normalizedRole) {
    doc.actorRole = normalizedRole;
  }

  if (doc.actorRole === 'System' || doc.actorId === 'SYSTEM') {
    doc.actorRole = 'System';
    doc.actorId = doc.actorId || 'SYSTEM';
    doc.actorModel = 'SystemActor';
    return;
  }

  if (!doc.actorId) {
    throw new Error('actorId is required for non-system audit events.');
  }

  if (doc.actorRole === 'Customer') {
    doc.actorModel = 'Customer';
    return;
  }

  if (
    doc.actorRole === 'Creator' ||
    doc.actorRole === 'Admin' ||
    doc.actorRole === 'SuperAdmin'
  ) {
    doc.actorModel = 'Creator';
    return;
  }

  throw new Error('Invalid audit actor role.');
}

function inferDefaultRetentionCategory(doc) {
  const action = String(doc.action || '');
  const target = String(doc.targetModel || '');

  if (
    target === 'Payout' ||
    target === 'Payment' ||
    target === 'Refund' ||
    /(?:PAYOUT|PAYMENT|REFUND|INVOICE|LEDGER|BALANCE|SETTLEMENT)/i.test(action)
  ) {
    return 'financial';
  }

  if (
    /(?:LOGIN_FAILED|UNAUTHORIZED|FORBIDDEN|SECURITY|SUSPICIOUS|TOKEN|PERMISSION|ROLE|PASSWORD|ACCOUNT_STATUS|LOCKED|BANNED|FEATURE_ACCESS_DENIED)/i.test(
      action
    )
  ) {
    return 'security';
  }

  if (target === 'System' || /(?:SYSTEM_ERROR|WEBHOOK_FAILED|CRASH)/i.test(action)) {
    return 'critical';
  }

  return 'standard';
}

function normalizeMetadata(doc) {
  if (!isPlainObject(doc.metadata)) {
    doc.metadata = {};
  }

  const metadata = doc.metadata;

  metadata.reason =
    typeof metadata.reason === 'string'
      ? stripControlChars(metadata.reason).slice(0, 300)
      : '';

  if (!isPlainObject(metadata.changes)) {
    metadata.changes = {};
  }

  metadata.changes.before = Object.prototype.hasOwnProperty.call(metadata.changes, 'before')
    ? sanitizeDetails(metadata.changes.before)
    : null;

  metadata.changes.after = Object.prototype.hasOwnProperty.call(metadata.changes, 'after')
    ? sanitizeDetails(metadata.changes.after)
    : null;

  if (!Array.isArray(metadata.changes.fields)) {
    metadata.changes.fields = [];
  } else {
    if (metadata.changes.fields.length > MAX_FIELDS_CHANGED) {
      throw new Error(`Maximum ${MAX_FIELDS_CHANGED} changed fields allowed per audit log.`);
    }

    metadata.changes.fields = metadata.changes.fields.map((entry) => {
      const safeEntry = isPlainObject(entry) ? entry : {};
      return {
        field:
          typeof safeEntry.field === 'string'
            ? stripControlChars(safeEntry.field).slice(0, 120)
            : '',
        oldValue: Object.prototype.hasOwnProperty.call(safeEntry, 'oldValue')
          ? sanitizeDetails(safeEntry.oldValue)
          : null,
        newValue: Object.prototype.hasOwnProperty.call(safeEntry, 'newValue')
          ? sanitizeDetails(safeEntry.newValue)
          : null
      };
    });
  }

  if (!isPlainObject(metadata.financial)) {
    metadata.financial = {};
  }
  metadata.financial.amount =
    typeof metadata.financial.amount === 'number' && Number.isFinite(metadata.financial.amount)
      ? metadata.financial.amount
      : null;
  metadata.financial.currency =
    typeof metadata.financial.currency === 'string'
      ? stripControlChars(metadata.financial.currency).toUpperCase().slice(0, 10)
      : '';
  metadata.financial.referenceId =
    typeof metadata.financial.referenceId === 'string'
      ? stripControlChars(metadata.financial.referenceId).slice(0, 120)
      : '';
  metadata.financial.provider =
    typeof metadata.financial.provider === 'string'
      ? stripControlChars(metadata.financial.provider).slice(0, 60)
      : '';
  metadata.financial.status =
    typeof metadata.financial.status === 'string'
      ? stripControlChars(metadata.financial.status).toUpperCase().slice(0, 40)
      : '';

  if (!isPlainObject(metadata.security)) {
    metadata.security = {};
  }
  const rawSeverity =
    typeof metadata.security.severity === 'string'
      ? stripControlChars(metadata.security.severity).toLowerCase()
      : 'info';
  metadata.security.severity = ALLOWED_SEVERITIES.includes(rawSeverity)
    ? rawSeverity
    : 'info';
  metadata.security.eventType =
    typeof metadata.security.eventType === 'string'
      ? stripControlChars(metadata.security.eventType).toUpperCase().slice(0, 60)
      : '';
  metadata.security.threatIndicator =
    typeof metadata.security.threatIndicator === 'string'
      ? stripControlChars(metadata.security.threatIndicator).slice(0, 160)
      : '';

  if (!isPlainObject(metadata.context)) {
    metadata.context = {};
  }

  metadata.context.requestId =
    typeof metadata.context.requestId === 'string'
      ? stripControlChars(metadata.context.requestId).slice(0, 120)
      : '';

  metadata.context.route =
    typeof metadata.context.route === 'string'
      ? stripControlChars(metadata.context.route).slice(0, 200)
      : '';

  metadata.context.method =
    typeof metadata.context.method === 'string'
      ? stripControlChars(metadata.context.method).toUpperCase().slice(0, 16)
      : '';

  if (!isPlainObject(metadata.context.client)) {
    metadata.context.client = {};
  }

  metadata.context.client.platform =
    typeof metadata.context.client.platform === 'string'
      ? stripControlChars(metadata.context.client.platform).slice(0, 50)
      : '';

  metadata.context.client.appVersion =
    typeof metadata.context.client.appVersion === 'string'
      ? stripControlChars(metadata.context.client.appVersion).slice(0, 30)
      : '';

  metadata.context.client.deviceId =
    typeof metadata.context.client.deviceId === 'string'
      ? stripControlChars(metadata.context.client.deviceId).slice(0, 120)
      : '';

  if (!isPlainObject(metadata.extra)) {
    metadata.extra = {};
  }

  if (!Array.isArray(metadata.extra.tags)) {
    metadata.extra.tags = [];
  } else {
    const cleanedTags = metadata.extra.tags
      .map(sanitizeAuditTag)
      .filter(Boolean);
    metadata.extra.tags = [...new Set(cleanedTags)].slice(0, MAX_TAGS);
  }

  metadata.extra.details = isPlainObject(metadata.extra.details)
    ? sanitizeDetails(metadata.extra.details)
    : {};

  if (!isPlainObject(metadata.retention)) {
    metadata.retention = {};
  }

  const inferredCategory = inferDefaultRetentionCategory(doc);
  const rawCategory =
    typeof metadata.retention.category === 'string'
      ? stripControlChars(metadata.retention.category).toLowerCase()
      : inferredCategory;

  metadata.retention.category = ALLOWED_RETENTION_CATEGORIES.includes(rawCategory)
    ? rawCategory
    : inferredCategory;

  const defaultDaysByCategory = {
    standard: 365,
    financial: 2555,
    security: 730,
    compliance: 2555,
    critical: 1095
  };

  const fallbackDays = defaultDaysByCategory[metadata.retention.category] || 365;
  const rawArchiveDays = metadata.retention.archiveAfterDays;

  metadata.retention.archiveAfterDays =
    typeof rawArchiveDays === 'number' &&
    Number.isSafeInteger(rawArchiveDays) &&
    rawArchiveDays >= 1
      ? Math.min(rawArchiveDays, 3650)
      : fallbackDays;
}

function classifyNotificationChannel(doc) {
  const action = String(doc.action || '');
  const target = String(doc.targetModel || '');
  const severity = doc.metadata?.security?.severity || 'info';

  if (
    /(?:LOGIN_FAILED|FAILED_LOGIN|UNAUTHORIZED|FORBIDDEN|SECURITY_ALERT|SUSPICIOUS|TOKEN_COMPROMISE|BRUTE_FORCE|FEATURE_ACCESS_DENIED)/i.test(
      action
    ) ||
    ['high', 'critical'].includes(severity)
  ) {
    return 'SECURITY_ALERT';
  }

  if (target === 'Payout' || /PAYOUT/i.test(action)) {
    return 'PAYOUT_NOTIFICATION';
  }

  if (
    target === 'Payment' ||
    target === 'Refund' ||
    /(?:PAYMENT|REFUND|SUBSCRIPTION_ACTIVATED|SUBSCRIPTION_EXPIRED|SUBSCRIPTION_RENEWED|SUBSCRIPTION_UPGRADED|SUBSCRIPTION_DOWNGRADED|ADMIN_PLAN_CHANGE)/i.test(
      action
    )
  ) {
    return 'PAYMENT_NOTIFICATION';
  }

  if (target === 'System' || /(?:SYSTEM_ERROR|WEBHOOK_FAILED)/i.test(action)) {
    return 'SYSTEM_ALERT';
  }

  return null;
}

function preventAuditMutation() {
  throw new Error(
    'AuditLog records are immutable and cannot be modified or deleted.'
  );
}

// --------------------------------------------------
// 3. Nested Metadata Sub-Schemas
// --------------------------------------------------

const auditChangeEntrySchema = new mongoose.Schema(
  {
    field: {
      type: String,
      trim: true,
      maxlength: 120,
      set: stripControlChars,
      default: ''
    },
    oldValue: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    },
    newValue: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    }
  },
  { _id: false, strict: 'throw' }
);

const auditFinancialMetaSchema = new mongoose.Schema(
  {
    amount: {
      type: Number,
      default: null
    },
    currency: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 10,
      set: (value) => stripControlChars(value).toUpperCase(),
      default: ''
    },
    referenceId: {
      type: String,
      trim: true,
      maxlength: 120,
      set: stripControlChars,
      default: ''
    },
    provider: {
      type: String,
      trim: true,
      maxlength: 60,
      set: stripControlChars,
      default: ''
    },
    status: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 40,
      set: (value) => stripControlChars(value).toUpperCase(),
      default: ''
    }
  },
  { _id: false, strict: 'throw' }
);

const auditSecurityMetaSchema = new mongoose.Schema(
  {
    severity: {
      type: String,
      trim: true,
      lowercase: true,
      enum: ALLOWED_SEVERITIES,
      default: 'info'
    },
    eventType: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 60,
      set: (value) => stripControlChars(value).toUpperCase(),
      default: ''
    },
    threatIndicator: {
      type: String,
      trim: true,
      maxlength: 160,
      set: stripControlChars,
      default: ''
    }
  },
  { _id: false, strict: 'throw' }
);

const auditClientContextSchema = new mongoose.Schema(
  {
    platform: {
      type: String,
      trim: true,
      maxlength: 50,
      set: stripControlChars,
      default: ''
    },
    appVersion: {
      type: String,
      trim: true,
      maxlength: 30,
      set: stripControlChars,
      default: ''
    },
    deviceId: {
      type: String,
      trim: true,
      maxlength: 120,
      set: stripControlChars,
      default: ''
    }
  },
  { _id: false, strict: 'throw' }
);

const auditRequestContextSchema = new mongoose.Schema(
  {
    requestId: {
      type: String,
      trim: true,
      maxlength: 120,
      set: stripControlChars,
      default: ''
    },
    route: {
      type: String,
      trim: true,
      maxlength: 200,
      set: stripControlChars,
      default: ''
    },
    method: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 16,
      set: (value) => stripControlChars(value).toUpperCase(),
      default: ''
    },
    client: {
      type: auditClientContextSchema,
      default: () => ({})
    }
  },
  { _id: false, strict: 'throw' }
);

const auditChangesSchema = new mongoose.Schema(
  {
    before: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    },
    after: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    },
    fields: {
      type: [auditChangeEntrySchema],
      default: []
    }
  },
  { _id: false, strict: 'throw' }
);

const auditRetentionSchema = new mongoose.Schema(
  {
    category: {
      type: String,
      trim: true,
      lowercase: true,
      enum: ALLOWED_RETENTION_CATEGORIES,
      default: 'standard'
    },
    archiveAfterDays: {
      type: Number,
      min: 1,
      max: 3650,
      default: 365,
      validate: {
        validator: Number.isSafeInteger,
        message: 'Retention days must be a safe integer.'
      }
    }
  },
  { _id: false, strict: 'throw' }
);

const auditExtraSchema = new mongoose.Schema(
  {
    tags: {
      type: [
        {
          type: String,
          trim: true,
          maxlength: MAX_TAG_LENGTH,
          set: sanitizeAuditTag
        }
      ],
      default: []
    },
    details: {
      type: mongoose.Schema.Types.Mixed,
      default: {}
    }
  },
  { _id: false, strict: 'throw' }
);

const auditLogMetadataSchema = new mongoose.Schema(
  {
    reason: {
      type: String,
      trim: true,
      maxlength: 300,
      set: stripControlChars,
      default: ''
    },
    changes: {
      type: auditChangesSchema,
      default: () => ({})
    },
    financial: {
      type: auditFinancialMetaSchema,
      default: () => ({})
    },
    security: {
      type: auditSecurityMetaSchema,
      default: () => ({})
    },
    context: {
      type: auditRequestContextSchema,
      default: () => ({})
    },
    extra: {
      type: auditExtraSchema,
      default: () => ({})
    },
    retention: {
      type: auditRetentionSchema,
      default: () => ({})
    }
  },
  { _id: false, strict: 'throw' }
);

// --------------------------------------------------
// 4. Main AuditLog Schema
// --------------------------------------------------

const auditLogSchema = new mongoose.Schema(
  {
    tenantId: {
      type: String,
      required: true,
      default: DEFAULT_TENANT_ID,
      trim: true,
      minlength: 1,
      maxlength: 64,
      set: normalizeTenantId,
      index: true
    },
    creatorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },
    actorId: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
      required: function () {
        return this.actorRole !== 'System';
      }
    },
    actorModel: {
      type: String,
      enum: ALLOWED_ACTOR_MODELS,
      default: function () {
        if (this.actorRole === 'Customer') return 'Customer';
        if (this.actorRole === 'System') return 'SystemActor';
        return 'Creator';
      }
    },
    actorRole: {
      type: String,
      required: true,
      trim: true,
      enum: ALLOWED_ACTOR_ROLES,
      set: (value) => normalizeActorRole(value) || value,
      default: 'Creator'
    },
    action: {
      type: String,
      required: true,
      trim: true,
      uppercase: true,
      minlength: 2,
      maxlength: 100,
      set: normalizeAction,
      match: [ACTION_PATTERN, 'Invalid audit action format.']
    },
    targetModel: {
      type: String,
      required: true,
      enum: ALLOWED_TARGET_MODELS,
      set: normalizeTargetModel
    },
    targetId: {
      type: mongoose.Schema.Types.ObjectId,
      default: null,
      required: function () {
        return this.targetModel !== 'System';
      }
    },
    ipAddress: {
      type: String,
      trim: true,
      maxlength: 64,
      set: stripControlChars,
      default: ''
    },
    userAgent: {
      type: String,
      trim: true,
      maxlength: 500,
      set: stripControlChars,
      default: ''
    },
    metadata: {
      type: auditLogMetadataSchema,
      default: () => ({})
    }
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    strict: 'throw'
  }
);

// --------------------------------------------------
// 5. Hooks & Immutability Guards
// --------------------------------------------------

auditLogSchema.pre('validate', async function () {
  this.tenantId = normalizeTenantId(this.tenantId);

  if (this.targetModel) {
    this.targetModel = normalizeTargetModel(this.targetModel);
  }

  normalizeActorFields(this);
  validateTargetScope(this);
  normalizeCreatorScope(this);

  if (this.action) {
    this.action = normalizeAction(this.action);
  }
  if (this.ipAddress) {
    this.ipAddress = stripControlChars(this.ipAddress);
  }
  if (this.userAgent) {
    this.userAgent = stripControlChars(this.userAgent);
  }

  normalizeMetadata(this);
});

auditLogSchema.post('save', function (doc) {
  const channel = classifyNotificationChannel(doc);
  if (!channel) {
    return;
  }

  setImmediate(() => {
    auditNotificationBus.emit('audit:notification', {
      channel,
      log: doc.toObject()
    });
  });
});

auditLogSchema.pre(MUTATING_QUERY_OPS, preventAuditMutation);

auditLogSchema.pre(
  'deleteOne',
  { document: true, query: false },
  preventAuditMutation
);

auditLogSchema.pre('bulkWrite', preventAuditMutation);

auditLogSchema.pre('aggregate', function () {
  const pipeline = this.pipeline() || [];
  const mutatingStage = pipeline.find(
    (stage) =>
      stage &&
      (Object.prototype.hasOwnProperty.call(stage, '$out') ||
        Object.prototype.hasOwnProperty.call(stage, '$merge'))
  );
  if (mutatingStage) {
    throw new Error('AuditLog cannot be mutated via $out or $merge aggregation stages.');
  }
});

// --------------------------------------------------
// 6. Search, Filtering & History Statics
// --------------------------------------------------

auditLogSchema.statics.searchLogs = async function (filters = {}, options = {}) {
  const query = {
    tenantId: normalizeTenantId(filters.tenantId)
  };

  if (filters.creatorId && mongoose.Types.ObjectId.isValid(filters.creatorId)) {
    query.creatorId = new mongoose.Types.ObjectId(filters.creatorId);
  }

  if (filters.actorId !== undefined && filters.actorId !== null && filters.actorId !== '') {
    query.actorId = filters.actorId;
  }

  if (filters.actorRole) {
    const normalizedFilterRole = normalizeActorRole(filters.actorRole);
    if (normalizedFilterRole && ALLOWED_ACTOR_ROLES.includes(normalizedFilterRole)) {
      query.actorRole = normalizedFilterRole;
    }
  }

  if (filters.targetModel) {
    const normalizedTarget = normalizeTargetModel(filters.targetModel);
    if (normalizedTarget) {
      query.targetModel = normalizedTarget;
    }
  }

  if (filters.targetId && mongoose.Types.ObjectId.isValid(filters.targetId)) {
    query.targetId = new mongoose.Types.ObjectId(filters.targetId);
  }

  if (filters.action) {
    const normalizedAction = normalizeAction(filters.action);
    if (normalizedAction) {
      query.action = normalizedAction;
    }
  }

  if (filters.retentionCategory) {
    const cat = stripControlChars(filters.retentionCategory).toLowerCase();
    if (ALLOWED_RETENTION_CATEGORIES.includes(cat)) {
      query['metadata.retention.category'] = cat;
    }
  }

  if (filters.severity) {
    const sev = stripControlChars(filters.severity).toLowerCase();
    if (ALLOWED_SEVERITIES.includes(sev)) {
      query['metadata.security.severity'] = sev;
    }
  }

  if (filters.ipAddress) {
    query.ipAddress = stripControlChars(filters.ipAddress);
  }

  if (Array.isArray(filters.tags) && filters.tags.length > 0) {
    const cleanTags = filters.tags.map(sanitizeAuditTag).filter(Boolean);
    if (cleanTags.length > 0) {
      query['metadata.extra.tags'] = { $in: cleanTags };
    }
  }

  if (filters.from || filters.to) {
    query.createdAt = {};
    if (filters.from) {
      const fromDate = new Date(filters.from);
      if (!Number.isNaN(fromDate.getTime())) {
        query.createdAt.$gte = fromDate;
      }
    }
    if (filters.to) {
      const toDate = new Date(filters.to);
      if (!Number.isNaN(toDate.getTime())) {
        query.createdAt.$lte = toDate;
      }
    }
    if (Object.keys(query.createdAt).length === 0) {
      delete query.createdAt;
    }
  }

  const page = Math.max(parseInt(options.page, 10) || 1, 1);
  const limit = Math.min(Math.max(parseInt(options.limit, 10) || 25, 1), 200);
  const skip = (page - 1) * limit;

  const [items, total] = await Promise.all([
    this.find(query).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
    this.countDocuments(query)
  ]);

  return {
    items,
    pagination: {
      total,
      page,
      limit,
      totalPages: Math.ceil(total / limit)
    }
  };
};

auditLogSchema.statics.getPayoutHistory = async function (payoutId, options = {}) {
  if (!payoutId || !mongoose.Types.ObjectId.isValid(payoutId)) {
    throw new Error('Valid payoutId is required to fetch payout audit history.');
  }

  const query = {
    targetModel: 'Payout',
    targetId: new mongoose.Types.ObjectId(payoutId)
  };

  if (options.tenantId) {
    query.tenantId = normalizeTenantId(options.tenantId);
  }

  const limit = Math.min(Math.max(parseInt(options.limit, 10) || 100, 1), 500);
  return this.find(query).sort({ createdAt: -1 }).limit(limit).lean();
};

auditLogSchema.statics.getSubscriptionHistory = async function (subscriptionId, options = {}) {
  if (!subscriptionId || !mongoose.Types.ObjectId.isValid(subscriptionId)) {
    throw new Error('Valid subscriptionId is required to fetch subscription audit history.');
  }

  const query = {
    targetModel: 'Subscription',
    targetId: new mongoose.Types.ObjectId(subscriptionId)
  };

  if (options.tenantId) {
    query.tenantId = normalizeTenantId(options.tenantId);
  }

  const limit = Math.min(Math.max(parseInt(options.limit, 10) || 100, 1), 500);
  return this.find(query).sort({ createdAt: -1 }).limit(limit).lean();
};

// --------------------------------------------------
// 7. Indexes
// --------------------------------------------------

auditLogSchema.index({ tenantId: 1, creatorId: 1, createdAt: -1 });
auditLogSchema.index({ tenantId: 1, actorId: 1, createdAt: -1 });
auditLogSchema.index({ tenantId: 1, targetModel: 1, targetId: 1, createdAt: -1 });
auditLogSchema.index({ tenantId: 1, action: 1, createdAt: -1 });
auditLogSchema.index({ tenantId: 1, 'metadata.retention.category': 1, createdAt: -1 });
auditLogSchema.index({ createdAt: -1 });

// --------------------------------------------------
// 8. Model, Transactional & Subscription Audit Helpers
// --------------------------------------------------

const AuditLog =
  mongoose.models.AuditLog ||
  mongoose.model('AuditLog', auditLogSchema);

async function recordAuditLog(payload = {}, options = {}) {
  const { session = null } = options || {};

  const doc = {
    tenantId: normalizeTenantId(payload.tenantId),
    creatorId: payload.creatorId || null,
    actorId: payload.actorId !== undefined ? payload.actorId : 'SYSTEM',
    actorModel: payload.actorModel,
    actorRole: payload.actorRole || (payload.actorId ? 'Creator' : 'System'),
    action: payload.action,
    targetModel: payload.targetModel,
    targetId: payload.targetId !== undefined ? payload.targetId : null,
    ipAddress: payload.ipAddress || '',
    userAgent: payload.userAgent || '',
    metadata: isPlainObject(payload.metadata)
      ? payload.metadata
      : {
          reason: payload.reason || '',
          changes: payload.changes || {},
          financial: payload.financial || {},
          security: payload.security || {},
          context: payload.context || {},
          extra: {
            tags: payload.tags || [],
            details: payload.details || {}
          },
          retention: payload.retention || {}
        }
  };

  const createOptions = session ? { session } : undefined;
  const created = await AuditLog.create([doc], createOptions);
  return created[0];
}

function buildSubscriptionAuditPayload(action, data = {}, defaults = {}) {
  const planCode =
    typeof data.planCode === 'string'
      ? stripControlChars(data.planCode).toUpperCase()
      : '';
  const previousPlanCode =
    typeof data.previousPlanCode === 'string'
      ? stripControlChars(data.previousPlanCode).toUpperCase()
      : '';
  const featureKey =
    typeof data.featureKey === 'string'
      ? stripControlChars(data.featureKey)
      : '';

  const tags = [
    'subscription',
    ...(planCode ? [`plan:${planCode.toLowerCase()}`] : []),
    ...(previousPlanCode ? [`from-plan:${previousPlanCode.toLowerCase()}`] : []),
    ...(featureKey ? [`feature:${featureKey.toLowerCase()}`] : []),
    ...(Array.isArray(data.tags) ? data.tags : [])
  ];

  const fields = Array.isArray(data.fields) ? [...data.fields] : [];
  if (previousPlanCode || planCode) {
    fields.push({
      field: 'plan',
      oldValue: previousPlanCode || null,
      newValue: planCode || null
    });
  }
  if (data.previousStatus !== undefined || data.status !== undefined) {
    fields.push({
      field: 'status',
      oldValue: data.previousStatus ?? null,
      newValue: data.status ?? null
    });
  }
  if (data.periodEnd !== undefined) {
    fields.push({
      field: 'currentPeriodEnd',
      oldValue: data.previousPeriodEnd ?? null,
      newValue: data.periodEnd ?? null
    });
  }

  return {
    tenantId: data.tenantId,
    creatorId: data.creatorId || null,
    actorId: data.actorId !== undefined ? data.actorId : defaults.actorId || 'SYSTEM',
    actorRole: data.actorRole || defaults.actorRole || 'System',
    action,
    targetModel: 'Subscription',
    targetId: data.subscriptionId || data.targetId || null,
    ipAddress: data.ipAddress || '',
    userAgent: data.userAgent || '',
    metadata: {
      reason: data.reason || defaults.reason || '',
      changes: {
        before: data.before ?? null,
        after: data.after ?? null,
        fields
      },
      financial: {
        amount: typeof data.amount === 'number' ? data.amount : null,
        currency: data.currency || '',
        referenceId: data.referenceId || '',
        provider: data.provider || '',
        status: data.paymentStatus || data.status || ''
      },
      security: {
        severity: data.severity || defaults.severity || 'info',
        eventType: data.eventType || action,
        threatIndicator: data.threatIndicator || ''
      },
      context: data.context || {},
      extra: {
        tags,
        details: {
          subscriptionId: data.subscriptionId ? String(data.subscriptionId) : null,
          planCode: planCode || null,
          previousPlanCode: previousPlanCode || null,
          featureKey: featureKey || null,
          billingCycle: data.billingCycle || null,
          ...(isPlainObject(data.details) ? data.details : {})
        }
      },
      retention: {
        category: data.retentionCategory || defaults.retentionCategory || 'standard',
        ...(data.archiveAfterDays ? { archiveAfterDays: data.archiveAfterDays } : {})
      }
    }
  };
}

// 1. Subscription Activated Audit
async function recordSubscriptionActivatedAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_ACTIVATED,
    { ...data, status: data.status || 'ACTIVE' },
    { actorRole: 'Creator', retentionCategory: 'financial' }
  );
  return recordAuditLog(payload, options);
}

// 2. Subscription Expired Audit
async function recordSubscriptionExpiredAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_EXPIRED,
    { ...data, status: data.status || 'EXPIRED' },
    { actorId: 'SYSTEM', actorRole: 'System', retentionCategory: 'standard' }
  );
  return recordAuditLog(payload, options);
}

// 3. Subscription Renewed Audit
async function recordSubscriptionRenewedAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_RENEWED,
    { ...data, status: data.status || 'ACTIVE' },
    { actorId: 'SYSTEM', actorRole: 'System', retentionCategory: 'financial' }
  );
  return recordAuditLog(payload, options);
}

// 4. Subscription Upgraded Audit
async function recordSubscriptionUpgradedAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_UPGRADED,
    { ...data, status: data.status || 'ACTIVE' },
    { actorRole: 'Creator', retentionCategory: 'financial' }
  );
  return recordAuditLog(payload, options);
}

// 5. Subscription Downgraded Audit
async function recordSubscriptionDowngradedAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_DOWNGRADED,
    { ...data, status: data.status || 'ACTIVE' },
    { actorRole: 'Creator', retentionCategory: 'financial' }
  );
  return recordAuditLog(payload, options);
}

// 6. Subscription Payment Audit
async function recordSubscriptionPaymentAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_PAYMENT,
    { ...data, paymentStatus: data.paymentStatus || data.status || 'PAID' },
    { actorRole: 'System', retentionCategory: 'financial' }
  );
  return recordAuditLog(payload, options);
}

// 7. Plan Feature Access Denied Audit
async function recordPlanFeatureAccessDeniedAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.PLAN_FEATURE_ACCESS_DENIED,
    data,
    {
      actorRole: 'Creator',
      severity: 'medium',
      retentionCategory: 'security',
      reason: data.reason || 'Plan feature access denied due to subscription tier limits.'
    }
  );
  return recordAuditLog(payload, options);
}

// 8. Admin Plan Change Audit
async function recordAdminPlanChangeAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.ADMIN_PLAN_CHANGE,
    data,
    {
      actorRole: data.actorRole || 'Admin',
      severity: 'high',
      retentionCategory: 'compliance',
      reason: data.reason || 'Subscription plan modified by administrator.'
    }
  );
  return recordAuditLog(payload, options);
}

// 9. Subscription Refund Audit
async function recordSubscriptionRefundAudit(data = {}, options = {}) {
  const payload = buildSubscriptionAuditPayload(
    SUBSCRIPTION_AUDIT_ACTIONS.SUBSCRIPTION_REFUND,
    { ...data, paymentStatus: data.paymentStatus || data.status || 'REFUNDED' },
    {
      actorRole: data.actorRole || 'Admin',
      retentionCategory: 'financial'
    }
  );
  return recordAuditLog(payload, options);
}

module.exports = {
  AuditLog,
  ALLOWED_ACTOR_ROLES,
  ALLOWED_TARGET_MODELS,
  ALLOWED_RETENTION_CATEGORIES,
  ALLOWED_SEVERITIES,
  SUBSCRIPTION_AUDIT_ACTIONS,
  auditNotificationBus,
  normalizeActorRole,
  sanitizeDetails,
  recordAuditLog,
  recordSubscriptionActivatedAudit,
  recordSubscriptionExpiredAudit,
  recordSubscriptionRenewedAudit,
  recordSubscriptionUpgradedAudit,
  recordSubscriptionDowngradedAudit,
  recordSubscriptionPaymentAudit,
  recordPlanFeatureAccessDeniedAudit,
  recordAdminPlanChangeAudit,
  recordSubscriptionRefundAudit
};
