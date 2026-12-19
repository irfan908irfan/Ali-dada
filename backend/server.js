'use strict';

const dotenv = require('dotenv');
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');

mongoose.set('bufferCommands', false);

const {
  Creator,
  Customer,
  Notification,
  normalizeRole,
  normalizeCreatorRole,
  toAuditActorRole,
  expandRoleQueryValues
} = require('./models/UserModels');
const Product = require('./models/Product');
const Payout = require('./models/Payout');
const AuditLogModule = require('./models/AuditLog');
const AuditLog = AuditLogModule.AuditLog || AuditLogModule;

const {
  Order,
  Coupon,
  SettlementLedger,
  DomainInvariantError,
  OptimisticLockError
} = require('./models/Order');

dotenv.config();

// ==================================================
// PART 1: APPLICATION CONFIGURATION & CONSTANTS
// ==================================================

class ApiError extends Error {
  constructor(statusCode, message, details = null) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.isOperational = true;
    if (details) {
      this.details = details;
    }
  }
}

const PORT =
  Number(process.env.APP_PORT) ||
  (Number(process.env.PORT) && Number(process.env.PORT) !== 8080
    ? Number(process.env.PORT)
    : 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const MONGO_URI =
  process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/creator_storefront_saas';
const DEFAULT_TENANT_ID =
  (process.env.DEFAULT_TENANT_ID || 'default-tenant')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64) || 'default-tenant';

const parsedProxyHops = Number(process.env.TRUST_PROXY_HOPS);
const TRUST_PROXY_HOPS =
  Number.isSafeInteger(parsedProxyHops) && parsedProxyHops >= 0
    ? parsedProxyHops
    : 1;

const ENFORCE_HTTPS_IN_PROD = process.env.ENFORCE_HTTPS_IN_PROD !== 'false';

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

const MINOR_UNIT_FACTOR = Number(process.env.MINOR_UNIT_FACTOR) || 100;
const PRICE_IS_IN_PKR = process.env.PRICE_IS_IN_PKR === 'true';
const COMMISSION_BPS = Number(process.env.COMMISSION_BPS) || 1000;
const DELIVERY_CHARGES_MINOR =
  Number(process.env.DELIVERY_CHARGES_MINOR) || 200 * MINOR_UNIT_FACTOR;
const MIN_PAYOUT_AMOUNT_MINOR =
  Number(process.env.MIN_PAYOUT_AMOUNT_MINOR) || 500 * MINOR_UNIT_FACTOR;
const RETAIN_DELIVERY_ON_PRE_DELIVERY_REFUND =
  process.env.RETAIN_DELIVERY_ON_PRE_DELIVERY_REFUND === 'true';

const RESET_TOKEN_TTL_MS =
  (Number(process.env.RESET_TOKEN_TTL_MINUTES) || 15) * 60 * 1000;
const OTP_COOLDOWN_MS =
  (Number(process.env.OTP_COOLDOWN_SECONDS) || 60) * 1000;

const NOTIFICATION_RETENTION_DAYS =
  Number(process.env.NOTIFICATION_RETENTION_DAYS) || 90;
const NOTIFICATION_DEDUP_WINDOW_MS =
  (Number(process.env.NOTIFICATION_DEDUP_WINDOW_SECONDS) || 120) * 1000;
const SUBSCRIPTION_EXPIRY_WARN_DAYS =
  Number(process.env.SUBSCRIPTION_EXPIRY_WARN_DAYS) || 5;

const BUILTIN_PROMO_COUPONS = {
  WELCOME10: {
    code: 'WELCOME10',
    discountType: 'Percentage',
    discountValue: 1000,
    maxDiscountAmount: 1000 * MINOR_UNIT_FACTOR,
    minSubtotal: 500 * MINOR_UNIT_FACTOR,
    creatorId: null,
    expiresAt: null,
    isActive: true
  },
  FLAT200: {
    code: 'FLAT200',
    discountType: 'Fixed',
    discountValue: 200 * MINOR_UNIT_FACTOR,
    maxDiscountAmount: 200 * MINOR_UNIT_FACTOR,
    minSubtotal: 1000 * MINOR_UNIT_FACTOR,
    creatorId: null,
    expiresAt: null,
    isActive: true
  }
};

const JWT_SECRET = process.env.JWT_SECRET ? String(process.env.JWT_SECRET) : '';

if (
  NODE_ENV === 'production' &&
  (!JWT_SECRET ||
    JWT_SECRET === 'dev_secret_change_in_production' ||
    Buffer.byteLength(JWT_SECRET, 'utf8') < 32)
) {
  throw new Error(
    'Production requires a strong JWT_SECRET of at least 32 bytes.'
  );
}

const PLAN_TIER_RANK = {
  FREE: 0,
  STARTER: 1,
  PRO: 2
};

const SUBSCRIPTION_PLANS = {
  FREE: {
    code: 'FREE',
    tierRank: 0,
    name: 'Free Starter',
    price: 0,
    durationDays: 0,
    maxProducts: Number(process.env.PLAN_FREE_MAX_PRODUCTS) || 10,
    features: {
      storeCustomization: false,
      advancedAnalytics: false,
      reportsAccess: false,
      coupons: false,
      notifications: false,
      payouts: false
    }
  },
  STARTER: {
    code: 'STARTER',
    tierRank: 1,
    name: 'Creator Starter',
    price: Number(process.env.PLAN_STARTER_PRICE) || 1999,
    durationDays: Number(process.env.PLAN_STARTER_DAYS) || 30,
    maxProducts: Number(process.env.PLAN_STARTER_MAX_PRODUCTS) || 100,
    features: {
      storeCustomization: true,
      advancedAnalytics: false,
      reportsAccess: true,
      coupons: true,
      notifications: true,
      payouts: true
    }
  },
  PRO: {
    code: 'PRO',
    tierRank: 2,
    name: 'Creator Pro',
    price: Number(process.env.PLAN_PRO_PRICE) || 4999,
    durationDays: Number(process.env.PLAN_PRO_DAYS) || 45,
    maxProducts: Number(process.env.PLAN_PRO_MAX_PRODUCTS) || 1000,
    features: {
      storeCustomization: true,
      advancedAnalytics: true,
      reportsAccess: true,
      coupons: true,
      notifications: true,
      payouts: true
    }
  }
};

const VALID_PLAN_CODES = Object.keys(SUBSCRIPTION_PLANS);

const rawStorefrontMode = (
  process.env.EXPIRED_PLAN_STOREFRONT_MODE || 'ALL_ACTIVE'
)
  .trim()
  .toUpperCase();
const EXPIRED_PLAN_STOREFRONT_MODE = ['ALL_ACTIVE', 'QUOTA_CAPPED'].includes(
  rawStorefrontMode
)
  ? rawStorefrontMode
  : 'ALL_ACTIVE';

const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';
const STRIPE_CURRENCY = (process.env.STRIPE_CURRENCY || 'pkr').toLowerCase();
const STRIPE_AMOUNT_MULTIPLIER =
  Number(process.env.STRIPE_AMOUNT_MULTIPLIER) || 1;
const STRIPE_WEBHOOK_TOLERANCE_SEC =
  Number(process.env.STRIPE_WEBHOOK_TOLERANCE_SEC) || 300;
const STRIPE_PAYMENT_INTENTS_URL = 'https://api.stripe.com/v1/payment_intents';
const STRIPE_REFUNDS_URL = 'https://api.stripe.com/v1/refunds';

const JAZZCASH_MERCHANT_ID = process.env.JAZZCASH_MERCHANT_ID || '';
const JAZZCASH_PASSWORD = process.env.JAZZCASH_PASSWORD || '';
const JAZZCASH_INTEGRITY_SALT = process.env.JAZZCASH_INTEGRITY_SALT || '';
const JAZZCASH_RETURN_URL = process.env.JAZZCASH_RETURN_URL || '';
const JAZZCASH_MWALLET_URL =
  process.env.JAZZCASH_MWALLET_URL ||
  'https://sandbox.jazzcash.com.pk/ApplicationAPI/API/2.0/Purchase/DoMWalletTransaction';
const JAZZCASH_REFUND_URL = process.env.JAZZCASH_REFUND_URL || '';
const JAZZCASH_AMOUNT_MULTIPLIER =
  Number(process.env.JAZZCASH_AMOUNT_MULTIPLIER) || 1;
const JAZZCASH_VERIFY_RESPONSE_HASH =
  process.env.JAZZCASH_VERIFY_RESPONSE_HASH !== 'false';
const JAZZCASH_VERIFY_RESPONSE_AMOUNT =
  process.env.JAZZCASH_VERIFY_RESPONSE_AMOUNT !== 'false';

const EASYPAISA_STORE_ID = process.env.EASYPAISA_STORE_ID || '';
const EASYPAISA_USERNAME = process.env.EASYPAISA_USERNAME || '';
const EASYPAISA_PASSWORD = process.env.EASYPAISA_PASSWORD || '';
const EASYPAISA_HASH_KEY = process.env.EASYPAISA_HASH_KEY || '';
const EASYPAISA_MA_PAYMENT_URL =
  process.env.EASYPAISA_MA_PAYMENT_URL ||
  'https://easypayments.easypaisa.com.pk/easypay-service/rest/v4/initiate-ma-transaction';
const EASYPAISA_REFUND_URL = process.env.EASYPAISA_REFUND_URL || '';
const EASYPAISA_AMOUNT_MULTIPLIER =
  Number(process.env.EASYPAISA_AMOUNT_MULTIPLIER) || 1;
const EASYPAISA_VERIFY_RESPONSE_HASH =
  process.env.EASYPAISA_VERIFY_RESPONSE_HASH !== 'false';
const EASYPAISA_VERIFY_RESPONSE_AMOUNT =
  process.env.EASYPAISA_VERIFY_RESPONSE_AMOUNT !== 'false';

const PAYOUT_DISBURSEMENT_URL = process.env.PAYOUT_DISBURSEMENT_URL || '';
const PAYOUT_DISBURSEMENT_API_KEY = process.env.PAYOUT_DISBURSEMENT_API_KEY || '';
const PAYOUT_ALLOW_MANUAL_DISBURSEMENT =
  process.env.PAYOUT_ALLOW_MANUAL_DISBURSEMENT === 'true' ||
  !PAYOUT_DISBURSEMENT_URL;

const GLOBAL_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const GLOBAL_RATE_LIMIT_MAX = Number(process.env.GLOBAL_RATE_LIMIT_MAX) || 200;
const AUTH_RATE_LIMIT_MAX = Number(process.env.AUTH_RATE_LIMIT_MAX) || 10;
const CHECKOUT_RATE_LIMIT_MAX = Number(process.env.CHECKOUT_RATE_LIMIT_MAX) || 30;
const WEBHOOK_RATE_LIMIT_MAX = Number(process.env.WEBHOOK_RATE_LIMIT_MAX) || 300;

const VALID_ORDER_STATUSES = [
  'Pending',
  'Confirmed',
  'Dispatched',
  'Shipped',
  'Delivered',
  'Cancelled'
];
const VALID_PAYMENT_STATUSES = [
  'Pending',
  'Processing',
  'Paid',
  'Failed',
  'PartiallyRefunded',
  'Refunded'
];
const VALID_PAYMENT_METHODS = ['COD', 'JAZZCASH', 'EASYPAISA', 'CARD'];
const VALID_SUBSCRIPTION_PAYMENT_METHODS = ['JAZZCASH', 'EASYPAISA', 'CARD'];
const VALID_REFUNDABLE_PAYMENT_METHODS = ['CARD', 'JAZZCASH', 'EASYPAISA'];
const VALID_PAYOUT_METHODS = ['BANK_TRANSFER', 'JAZZCASH', 'EASYPAISA'];
const VALID_PAYOUT_STATUSES = [
  'PENDING',
  'PROCESSING',
  'APPROVED',
  'PAID',
  'REJECTED',
  'FAILED',
  'CANCELLED'
];

const AUDIT_ALLOWED_TARGET_MODELS = [
  'Creator',
  'Customer',
  'Order',
  'Product',
  'Coupon',
  'Payout',
  'System'
];
const AUDIT_ALLOWED_ACTOR_ROLES = [
  'Creator',
  'Admin',
  'SuperAdmin',
  'Customer',
  'System'
];

const processedWebhookEventsMemory = new Map();
const recentNotificationDedupMemory = new Map();
const fallbackNotificationsMemory = [];

// ==================================================
// PART 2: CORE HELPERS, VALIDATORS & GATEWAYS
// ==================================================

function normalizeTenantId(value) {
  if (typeof value !== 'string' || !value.trim()) return DEFAULT_TENANT_ID;
  const cleaned = value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64);
  return cleaned || DEFAULT_TENANT_ID;
}

function normalizeStrictTenantId(value) {
  if (value === undefined || value === null) return '';
  const raw =
    typeof value === 'object' && typeof value.toHexString === 'function'
      ? value.toHexString()
      : String(value);
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64);
}

function resolveStrictPayoutTenantId(actor) {
  const tenantId = normalizeStrictTenantId(actor?.tenantId);
  if (!tenantId) {
    throw new ApiError(
      403,
      'Tenant ownership is required for payout operations.'
    );
  }
  return tenantId;
}

function extractRequestedPayoutTenantInput(req) {
  const candidates = [
    { source: 'header', value: req?.headers?.['x-tenant-id'] },
    { source: 'query', value: req?.query?.tenantId },
    { source: 'body', value: req?.body?.tenantId }
  ];
  const resolved = [];
  for (const entry of candidates) {
    if (
      entry.value !== undefined &&
      entry.value !== null &&
      String(entry.value).trim() !== ''
    ) {
      const normalized = normalizeStrictTenantId(entry.value);
      if (!normalized) {
        throw new ApiError(400, `Invalid ${entry.source} tenantId.`);
      }
      resolved.push(normalized);
    }
  }
  if (resolved.length > 1 && new Set(resolved).size > 1) {
    throw new ApiError(400, 'Conflicting tenantId values in request.');
  }
  return resolved[0] || '';
}

async function assertPayoutTenantScope(
  req,
  actorTenantId,
  { allowSuperAdminCrossTenant = false } = {}
) {
  const requestedTenantId = extractRequestedPayoutTenantInput(req);
  if (!requestedTenantId) {
    return actorTenantId;
  }
  if (allowSuperAdminCrossTenant && isSuperAdminRole(req.creatorRole)) {
    return requestedTenantId;
  }
  if (requestedTenantId !== actorTenantId) {
    await triggerUnauthorizedAccessAlert({
      tenantId: actorTenantId,
      actorId: req.creatorId || null,
      actorRole: req.creatorRole || 'Unknown',
      path: req.originalUrl,
      method: req.method,
      ipAddress: req.ip,
      reason: `Cross-tenant payout access denied (actor=${actorTenantId}, requested=${requestedTenantId})`
    }).catch(() => {});
    throw new ApiError(403, 'Cross-tenant payout access denied.');
  }
  return actorTenantId;
}

const CANONICAL_TO_LEGACY_PAYOUT_STATUS = {
  PENDING: 'Pending',
  PROCESSING: 'Processing',
  APPROVED: 'Approved',
  PAID: 'Paid',
  REJECTED: 'Rejected',
  FAILED: 'Failed',
  CANCELLED: 'Cancelled'
};

const ACTIVE_PAYOUT_QUERY_STATUSES = [
  'PENDING',
  'PROCESSING',
  'APPROVED',
  'Pending',
  'Processing',
  'Approved'
];

function normalizePayoutStatus(value) {
  if (typeof value !== 'string') return '';
  const upper = value.trim().toUpperCase();
  return VALID_PAYOUT_STATUSES.includes(upper) ? upper : '';
}

function expandPayoutStatusQueryValues(statusValue) {
  const canonical = normalizePayoutStatus(statusValue);
  if (!canonical) return [];
  const legacy = CANONICAL_TO_LEGACY_PAYOUT_STATUS[canonical];
  return legacy && legacy !== canonical ? [canonical, legacy] : [canonical];
}

function resolvePayoutAmountMinor(payoutDoc) {
  if (!payoutDoc) return null;
  if (Number.isSafeInteger(payoutDoc.amountMinor) && payoutDoc.amountMinor > 0) {
    return payoutDoc.amountMinor;
  }
  if (Number.isSafeInteger(payoutDoc.amount) && payoutDoc.amount > 0) {
    return payoutDoc.amount;
  }
  return null;
}

function serializePayoutResponse(payoutDoc) {
  if (!payoutDoc) return null;
  const plain =
    typeof payoutDoc.toObject === 'function'
      ? payoutDoc.toObject({ virtuals: true })
      : { ...payoutDoc };
  const resolvedAmountMinor = resolvePayoutAmountMinor(plain);
  if (resolvedAmountMinor !== null) {
    if (!Number.isSafeInteger(plain.amountMinor)) {
      plain.amountMinor = resolvedAmountMinor;
    }
    if (!Number.isSafeInteger(plain.amount)) {
      plain.amount = resolvedAmountMinor;
    }
  }
  return plain;
}

function getCustomerDisplayName(customerDoc) {
  return customerDoc?.fullName || customerDoc?.name || '';
}

function isSuperAdminRole(role) {
  return normalizeCreatorRole(role) === 'SUPER_ADMIN';
}

function isAdminRole(role) {
  const canonical = normalizeCreatorRole(role);
  return canonical === 'ADMIN' || canonical === 'SUPER_ADMIN';
}

function isCreatorRole(role) {
  return normalizeCreatorRole(role) === 'CREATOR';
}

function isCustomerRole(role) {
  return normalizeRole(role) === 'CUSTOMER';
}

function toMinorUnits(amount) {
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) {
    throw new ApiError(400, 'Invalid monetary amount.');
  }
  const minor = Math.round(amount * MINOR_UNIT_FACTOR);
  if (!Number.isSafeInteger(minor)) {
    throw new ApiError(400, 'Monetary amount exceeds safe integer bounds.');
  }
  return minor;
}

function normalizeStoredAmountToMinor(amount) {
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) {
    throw new ApiError(400, 'Invalid stored monetary amount.');
  }
  const minor = PRICE_IS_IN_PKR
    ? Math.round(amount * MINOR_UNIT_FACTOR)
    : Math.round(amount);
  if (!Number.isSafeInteger(minor)) {
    throw new ApiError(400, 'Stored monetary amount exceeds safe integer bounds.');
  }
  return minor;
}

function resolveProductUnitPriceMinor(product, variant = null) {
  const baseMinor = normalizeStoredAmountToMinor(product.price);
  const extraMinor = variant
    ? normalizeStoredAmountToMinor(variant.additionalPrice || 0)
    : 0;
  const totalMinor = baseMinor + extraMinor;
  if (!Number.isSafeInteger(totalMinor) || totalMinor < 0) {
    throw new ApiError(400, 'Invalid product unit price.');
  }
  return totalMinor;
}

function validEmail(value) {
  return (
    typeof value === 'string' &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim())
  );
}

function validPassword(value) {
  return (
    typeof value === 'string' &&
    Buffer.byteLength(value, 'utf8') >= 8 &&
    Buffer.byteLength(value, 'utf8') <= 72
  );
}

function safeInteger(value, minimum = 0) {
  return Number.isSafeInteger(value) && value >= minimum;
}

function computeGatewayMinorAmount(amountMinor, multiplier) {
  if (!Number.isSafeInteger(amountMinor) || amountMinor <= 0) {
    throw new ApiError(400, 'Invalid transaction amount.');
  }
  if (!Number.isFinite(multiplier) || multiplier <= 0) {
    throw new ApiError(500, 'Invalid gateway amount multiplier configuration.');
  }
  const minor = Math.round(amountMinor * multiplier);
  if (!Number.isSafeInteger(minor) || minor <= 0) {
    throw new ApiError(400, 'Computed gateway amount is out of safe bounds.');
  }
  return minor;
}

function validObjectId(value) {
  return mongoose.isValidObjectId(value);
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function createToken(payload, expiresIn) {
  if (!JWT_SECRET || JWT_SECRET === 'dev_secret_change_in_production') {
    throw new ApiError(503, 'JWT_SECRET is not configured.');
  }
  return jwt.sign(payload, JWT_SECRET, { expiresIn });
}

function verifyAuthToken(token) {
  if (!JWT_SECRET || JWT_SECRET === 'dev_secret_change_in_production') {
    throw new ApiError(503, 'JWT_SECRET is not configured.');
  }
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    throw new ApiError(401, 'Invalid or expired token.');
  }
}

function hashResetToken(rawToken) {
  return crypto
    .createHash('sha256')
    .update(String(rawToken), 'utf8')
    .digest('hex');
}

function validDateString(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [year, month, day] = value.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  );
}

function validImageUrl(value) {
  if (value === undefined || value === '') return true;
  if (typeof value !== 'string') return false;
  try {
    const parsed = new URL(value);
    if (NODE_ENV === 'production') {
      return parsed.protocol === 'https:' && Boolean(parsed.hostname);
    }
    return ['http:', 'https:'].includes(parsed.protocol) && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function validPkMobile(value) {
  return typeof value === 'string' && /^03\d{9}$/.test(value.trim());
}

function maskPkMobile(mobile) {
  if (typeof mobile !== 'string' || !/^03\d{9}$/.test(mobile.trim())) {
    return '';
  }
  const clean = mobile.trim();
  return `${clean.slice(0, 4)}***${clean.slice(-4)}`;
}

function validCnicLast6(value) {
  return typeof value === 'string' && /^\d{6}$/.test(value.trim());
}

function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function sanitizeSensitiveData(input) {
  const sensitiveKeyPattern =
    /(password|secret|token|mpin|pin|cvv|cvc|card|pan|cnic|hash|auth|authorization|cookie|key)/i;

  if (input === null || input === undefined) {
    return input;
  }
  if (Array.isArray(input)) {
    return input.slice(0, 50).map((item) => sanitizeSensitiveData(item));
  }
  if (typeof input === 'object') {
    const out = {};
    for (const [key, val] of Object.entries(input)) {
      if (sensitiveKeyPattern.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = sanitizeSensitiveData(val);
      }
    }
    return out;
  }
  return input;
}

// ==================================================
// NOTIFICATION & ALERT ENGINE
// ==================================================

function isDuplicateNotification(dedupKey, nowMs = Date.now()) {
  if (!dedupKey) return false;
  for (const [key, expiresAt] of recentNotificationDedupMemory.entries()) {
    if (expiresAt <= nowMs) {
      recentNotificationDedupMemory.delete(key);
    }
  }
  const existingExpiry = recentNotificationDedupMemory.get(dedupKey);
  if (existingExpiry && existingExpiry > nowMs) {
    return true;
  }
  recentNotificationDedupMemory.set(
    dedupKey,
    nowMs + NOTIFICATION_DEDUP_WINDOW_MS
  );
  if (recentNotificationDedupMemory.size > 15000) {
    const oldestKey = recentNotificationDedupMemory.keys().next().value;
    recentNotificationDedupMemory.delete(oldestKey);
  }
  return false;
}

function buildRetentionExpiresAt(days = NOTIFICATION_RETENTION_DAYS, now = new Date()) {
  const safeDays =
    Number.isSafeInteger(days) && days > 0 && days <= 3650 ? days : 90;
  return new Date(now.getTime() + safeDays * 24 * 60 * 60 * 1000);
}

async function createNotification(
  {
    tenantId,
    recipientId = null,
    recipientRole = 'System',
    recipientModel = null,
    creatorId = null,
    category = 'SYSTEM',
    severity = 'INFO',
    title,
    message,
    dedupKey = '',
    metadata = {},
    retentionDays = NOTIFICATION_RETENTION_DAYS,
    session = null
  } = {}
) {
  try {
    const cleanTenantId = normalizeTenantId(tenantId);
    const cleanTitle =
      typeof title === 'string' && title.trim()
        ? title.trim().slice(0, 160)
        : 'System Notification';
    const cleanMessage =
      typeof message === 'string' && message.trim()
        ? message.trim().slice(0, 1000)
        : cleanTitle;

    const canonicalRecipientRole = normalizeRole(recipientRole) || 'SYSTEM';
    const cleanCategory = String(category || 'SYSTEM').trim().toUpperCase() || 'SYSTEM';
    const cleanRecipientId =
      canonicalRecipientRole === 'SYSTEM' ? null : recipientId || null;

    const effectiveDedupKey =
      typeof dedupKey === 'string' && dedupKey.trim()
        ? dedupKey.trim().slice(0, 200)
        : `${cleanTenantId}:${canonicalRecipientRole}:${cleanRecipientId || 'broadcast'}:${cleanCategory}:${cleanTitle}`;

    if (isDuplicateNotification(effectiveDedupKey)) {
      return { deduplicated: true, notification: null };
    }

    const now = new Date();
    const expiresAt = buildRetentionExpiresAt(retentionDays, now);
    const resolvedModel =
      recipientModel ||
      (canonicalRecipientRole === 'CUSTOMER'
        ? 'Customer'
        : ['CREATOR', 'ADMIN', 'SUPER_ADMIN'].includes(canonicalRecipientRole)
          ? 'Creator'
          : 'System');

    const docPayload = {
      tenantId: cleanTenantId,
      recipientId: cleanRecipientId,
      recipientRole: canonicalRecipientRole,
      ...(resolvedModel ? { recipientModel: resolvedModel } : {}),
      creatorId: creatorId || null,
      type: cleanCategory,
      category: cleanCategory,
      severity: String(severity || 'INFO').toUpperCase(),
      title: cleanTitle,
      message: cleanMessage,
      dedupKey: effectiveDedupKey,
      isRead: false,
      readAt: null,
      metadata: sanitizeSensitiveData(metadata || {}),
      expiresAt,
      createdAt: now
    };

    if (Notification) {
      if (session) {
        const created = await Notification.create([docPayload], { session });
        return { deduplicated: false, notification: created[0] };
      }
      const created = await Notification.create(docPayload);
      return { deduplicated: false, notification: created };
    }

    const memDoc = {
      _id: new mongoose.Types.ObjectId(),
      ...docPayload
    };
    fallbackNotificationsMemory.unshift(memDoc);
    if (fallbackNotificationsMemory.length > 5000) {
      fallbackNotificationsMemory.length = 5000;
    }
    return { deduplicated: false, notification: memDoc };
  } catch (err) {
    console.error('Failed to dispatch notification:', err?.message || err);
    return { deduplicated: false, notification: null, error: err };
  }
}

async function notifyStaffByRoles(
  roles,
  {
    tenantId,
    creatorId = null,
    category,
    severity = 'INFO',
    title,
    message,
    dedupPrefix = '',
    metadata = {},
    session = null
  }
) {
  const targetRoles = expandRoleQueryValues(Array.isArray(roles) ? roles : [roles]);
  const cleanTenant = normalizeTenantId(tenantId);
  const staffList = await Creator.find({
    role: { $in: targetRoles },
    isDeleted: false,
    accountStatus: 'Active'
  })
    .select('_id role tenantId')
    .lean();

  for (const staff of staffList) {
    const staffTenant = normalizeTenantId(staff.tenantId);
    const staffCanonicalRole = normalizeCreatorRole(staff.role);
    if (!isSuperAdminRole(staffCanonicalRole) && staffTenant !== cleanTenant) {
      continue;
    }
    await createNotification({
      tenantId: cleanTenant,
      recipientId: staff._id,
      recipientRole: normalizeCreatorRole(staff.role) || 'ADMIN',
      recipientModel: 'Creator',
      creatorId: creatorId || null,
      category,
      severity,
      title,
      message,
      dedupKey: dedupPrefix
        ? `${dedupPrefix}:${staff._id.toString()}`
        : undefined,
      metadata,
      session
    });
  }
}

// Specific Notification & Alert Triggers
async function notifyCustomer(customerId, payload, tenantId = null, session = null) {
  return createNotification({
    tenantId,
    recipientId: customerId,
    recipientRole: 'CUSTOMER',
    recipientModel: 'Customer',
    ...payload,
    session
  });
}

async function notifyCreator(creatorId, payload, tenantId = null, session = null) {
  return createNotification({
    tenantId,
    recipientId: creatorId,
    recipientRole: 'CREATOR',
    recipientModel: 'Creator',
    creatorId,
    ...payload,
    session
  });
}

async function notifyAdmin(payload, tenantId = null, session = null) {
  return notifyStaffByRoles(['ADMIN'], { tenantId, ...payload, session });
}

async function notifySuperAdmin(payload, tenantId = null, session = null) {
  return notifyStaffByRoles(['SUPER_ADMIN'], { tenantId, ...payload, session });
}

async function notifySystem(payload, tenantId = null, session = null) {
  await createNotification({
    tenantId,
    recipientId: null,
    recipientRole: 'SYSTEM',
    recipientModel: 'System',
    category: payload.category || 'SYSTEM',
    severity: payload.severity || 'INFO',
    title: payload.title || 'System Event',
    message: payload.message || 'System event recorded.',
    dedupKey: payload.dedupKey,
    metadata: payload.metadata || {},
    session
  });
  await notifySuperAdmin(
    {
      category: payload.category || 'SYSTEM',
      severity: payload.severity || 'INFO',
      title: payload.title || 'System Alert',
      message: payload.message || 'System alert triggered.',
      dedupPrefix: payload.dedupKey || '',
      metadata: payload.metadata || {}
    },
    tenantId,
    session
  );
}

async function triggerSecurityAlert({
  tenantId,
  title,
  message,
  actorId = null,
  creatorId = null,
  dedupKey = '',
  metadata = {},
  session = null
}) {
  await notifySuperAdmin(
    {
      category: 'SECURITY_ALERT',
      severity: 'HIGH',
      title: title || 'Security Alert',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata: { ...metadata, actorId }
    },
    tenantId,
    session
  );
}

async function triggerPaymentAlert({
  tenantId,
  customerId = null,
  creatorId = null,
  title,
  message,
  severity = 'INFO',
  dedupKey = '',
  metadata = {},
  session = null
}) {
  if (customerId) {
    await notifyCustomer(
      customerId,
      {
        category: 'PAYMENT_ALERT',
        severity,
        title: title || 'Payment Update',
        message,
        creatorId,
        dedupKey: dedupKey ? `${dedupKey}:cust` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'PAYMENT_ALERT',
        severity,
        title: title || 'Store Payment Update',
        message,
        dedupKey: dedupKey ? `${dedupKey}:creator` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  await notifySuperAdmin(
    {
      category: 'PAYMENT_ALERT',
      severity,
      title: title || 'Payment Alert',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata
    },
    tenantId,
    session
  );
}

async function triggerOrderAlert({
  tenantId,
  customerId = null,
  creatorId = null,
  title,
  message,
  severity = 'INFO',
  dedupKey = '',
  metadata = {},
  session = null
}) {
  if (customerId) {
    await notifyCustomer(
      customerId,
      {
        category: 'ORDER_ALERT',
        severity,
        title: title || 'Order Update',
        message,
        creatorId,
        dedupKey: dedupKey ? `${dedupKey}:cust` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'ORDER_ALERT',
        severity,
        title: title || 'New / Updated Store Order',
        message,
        dedupKey: dedupKey ? `${dedupKey}:creator` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  await notifyAdmin(
    {
      category: 'ORDER_ALERT',
      severity,
      title: title || 'Order Alert',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata
    },
    tenantId,
    session
  );
}

async function triggerPayoutAlert({
  tenantId,
  creatorId,
  title,
  message,
  severity = 'INFO',
  dedupKey = '',
  metadata = {},
  session = null
}) {
  const cleanTenantId = normalizeStrictTenantId(tenantId);
  if (!cleanTenantId) {
    throw new ApiError(500, 'tenantId is required for payout alerts.');
  }
  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'PAYOUT_ALERT',
        severity,
        title: title || 'Payout Update',
        message,
        dedupKey: dedupKey ? `${dedupKey}:creator` : undefined,
        metadata
      },
      cleanTenantId,
      session
    );
  }
  await notifySuperAdmin(
    {
      category: 'PAYOUT_ALERT',
      severity,
      title: title || 'Payout Alert',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata
    },
    cleanTenantId,
    session
  );
}

async function triggerRefundAlert({
  tenantId,
  customerId = null,
  creatorId = null,
  title,
  message,
  severity = 'WARNING',
  dedupKey = '',
  metadata = {},
  session = null
}) {
  if (customerId) {
    await notifyCustomer(
      customerId,
      {
        category: 'REFUND_ALERT',
        severity,
        title: title || 'Refund Update',
        message,
        creatorId,
        dedupKey: dedupKey ? `${dedupKey}:cust` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'REFUND_ALERT',
        severity,
        title: title || 'Order Refund & Balance Adjustment',
        message,
        dedupKey: dedupKey ? `${dedupKey}:creator` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  await notifySuperAdmin(
    {
      category: 'REFUND_ALERT',
      severity,
      title: title || 'Refund Alert',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata
    },
    tenantId,
    session
  );
}

async function triggerSubscriptionAlert({
  tenantId,
  creatorId,
  title,
  message,
  severity = 'INFO',
  dedupKey = '',
  metadata = {},
  session = null
}) {
  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'SUBSCRIPTION_ALERT',
        severity,
        title: title || 'Subscription Update',
        message,
        dedupKey: dedupKey ? `${dedupKey}:creator` : undefined,
        metadata
      },
      tenantId,
      session
    );
  }
  await notifySuperAdmin(
    {
      category: 'SUBSCRIPTION_ALERT',
      severity,
      title: title || 'Subscription Event',
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata
    },
    tenantId,
    session
  );
}

async function triggerStockAlert({
  tenantId,
  creatorId,
  product,
  alertKind = 'LOW_STOCK',
  session = null
}) {
  const isOut = alertKind === 'OUT_OF_STOCK' || (product?.stock ?? 0) <= 0;
  const category = isOut ? 'OUT_OF_STOCK_ALERT' : 'LOW_STOCK_ALERT';
  const severity = isOut ? 'HIGH' : 'WARNING';
  const title = isOut
    ? `Out of Stock: ${product.name}`
    : `Low Stock Alert: ${product.name}`;
  const message = isOut
    ? `Product "${product.name}" (SKU: ${product.sku}) is now out of stock.`
    : `Product "${product.name}" (SKU: ${product.sku}) stock is low (${product.stock} left; threshold ${product.lowStockThreshold ?? 3}).`;
  const dedupKey = `stock:${product._id.toString()}:${category}:${product.stock}`;

  await notifyCreator(
    creatorId,
    {
      category,
      severity,
      title,
      message,
      dedupKey,
      metadata: {
        productId: product._id,
        sku: product.sku,
        stock: product.stock,
        lowStockThreshold: product.lowStockThreshold ?? 3
      }
    },
    tenantId,
    session
  );

  await notifyAdmin(
    {
      category,
      severity,
      title,
      message,
      creatorId,
      dedupPrefix: dedupKey,
      metadata: {
        productId: product._id,
        sku: product.sku,
        stock: product.stock
      }
    },
    tenantId,
    session
  );
}

async function checkAndEmitStockAlerts(session, productDoc) {
  if (!productDoc) return;
  const tenantId = normalizeTenantId(productDoc.tenantId);
  const creatorId = productDoc.creatorId;
  const threshold = Number.isSafeInteger(productDoc.lowStockThreshold)
    ? productDoc.lowStockThreshold
    : 3;

  if (productDoc.variants && productDoc.variants.length > 0) {
    for (const v of productDoc.variants) {
      if ((v.stock ?? 0) <= 0) {
        await triggerStockAlert({
          tenantId,
          creatorId,
          product: {
            _id: productDoc._id,
            name: `${productDoc.name} (${[v.size, v.color].filter(Boolean).join('/') || 'Variant'})`,
            sku: productDoc.sku,
            stock: v.stock ?? 0,
            lowStockThreshold: threshold
          },
          alertKind: 'OUT_OF_STOCK',
          session
        });
      } else if ((v.stock ?? 0) <= threshold) {
        await triggerStockAlert({
          tenantId,
          creatorId,
          product: {
            _id: productDoc._id,
            name: `${productDoc.name} (${[v.size, v.color].filter(Boolean).join('/') || 'Variant'})`,
            sku: productDoc.sku,
            stock: v.stock ?? 0,
            lowStockThreshold: threshold
          },
          alertKind: 'LOW_STOCK',
          session
        });
      }
    }
  }

  if ((productDoc.stock ?? 0) <= 0) {
    await triggerStockAlert({
      tenantId,
      creatorId,
      product: productDoc,
      alertKind: 'OUT_OF_STOCK',
      session
    });
  } else if ((productDoc.stock ?? 0) <= threshold) {
    await triggerStockAlert({
      tenantId,
      creatorId,
      product: productDoc,
      alertKind: 'LOW_STOCK',
      session
    });
  }
}

async function triggerAccountVerificationAlert({
  tenantId,
  creatorId,
  storeName,
  session = null
}) {
  await notifyCreator(
    creatorId,
    {
      category: 'ACCOUNT_VERIFICATION_ALERT',
      severity: 'INFO',
      title: 'Account Verified & Active',
      message: `Your creator account and storefront "${storeName || ''}" have been verified and activated.`,
      dedupKey: `acct-verified:${creatorId.toString()}`,
      metadata: { creatorId }
    },
    tenantId,
    session
  );
}

async function triggerAccountSuspensionAlert({
  tenantId,
  userId,
  userType = 'CREATOR',
  blocked = true,
  reason = '',
  session = null
}) {
  const title = blocked ? 'Account Suspended' : 'Account Reactivated';
  const message = blocked
    ? `Your account has been suspended.${reason ? ` Reason: ${reason}` : ''}`
    : 'Your account has been unblocked and restored to active status.';

  if (userType === 'CUSTOMER') {
    await notifyCustomer(
      userId,
      {
        category: 'ACCOUNT_SUSPENSION_ALERT',
        severity: blocked ? 'HIGH' : 'INFO',
        title,
        message,
        dedupKey: `acct-susp:cust:${userId.toString()}:${blocked}`,
        metadata: { userId, blocked, reason }
      },
      tenantId,
      session
    );
  } else {
    await notifyCreator(
      userId,
      {
        category: 'ACCOUNT_SUSPENSION_ALERT',
        severity: blocked ? 'HIGH' : 'INFO',
        title,
        message,
        dedupKey: `acct-susp:creator:${userId.toString()}:${blocked}`,
        metadata: { userId, blocked, reason }
      },
      tenantId,
      session
    );
  }

  await triggerSecurityAlert({
    tenantId,
    title: `User ${blocked ? 'Blocked' : 'Unblocked'} (${userType})`,
    message: `User ${userId} (${userType}) was ${blocked ? 'blocked' : 'unblocked'}.${reason ? ` Reason: ${reason}` : ''}`,
    creatorId: userType === 'CREATOR' ? userId : null,
    dedupKey: `sec-susp:${userType}:${userId.toString()}:${blocked}`,
    metadata: { userId, userType, blocked, reason },
    session
  });
}

async function triggerLoginFailureAlert({
  tenantId = null,
  email,
  userType,
  ipAddress = '',
  reason = 'Invalid credentials'
}) {
  const safeEmail = typeof email === 'string' ? email.trim().toLowerCase() : 'unknown';
  await triggerSecurityAlert({
    tenantId,
    title: `Failed ${userType} Login Attempt`,
    message: `Failed login for ${safeEmail} (${userType}) from IP ${ipAddress || 'unknown'}: ${reason}.`,
    dedupKey: `login-fail:${userType}:${safeEmail}:${ipAddress || 'na'}`,
    metadata: { email: safeEmail, userType, ipAddress, reason }
  });
}

async function triggerUnauthorizedAccessAlert({
  tenantId = null,
  actorId = null,
  actorRole = 'Unknown',
  path = '',
  method = '',
  ipAddress = '',
  reason = 'Access denied'
}) {
  await triggerSecurityAlert({
    tenantId,
    actorId,
    creatorId: isCreatorRole(actorRole) || isAdminRole(actorRole) ? actorId : null,
    title: 'Unauthorized Access Attempt',
    message: `Unauthorized ${method} ${path} by ${actorRole} (${actorId || 'anonymous'}) from IP ${ipAddress || 'unknown'}: ${reason}.`,
    dedupKey: `unauth:${actorId || 'anon'}:${method}:${path}`,
    metadata: { actorId, actorRole, path, method, ipAddress, reason }
  });
}

async function triggerWebhookFailureAlert({
  provider,
  eventId = '',
  reason,
  metadata = {}
}) {
  await notifySystem({
    category: 'WEBHOOK_FAILURE_ALERT',
    severity: 'HIGH',
    title: `${provider} Webhook Failure`,
    message: `${provider} webhook event ${eventId || 'unknown'} failed: ${reason}`,
    dedupKey: `wh-fail:${provider}:${eventId || crypto.randomBytes(4).toString('hex')}`,
    metadata: { provider, eventId, reason, ...metadata }
  });
}

async function triggerDatabaseConnectionAlert(reason) {
  await notifySystem({
    category: 'DATABASE_CONNECTION_ALERT',
    severity: 'CRITICAL',
    title: 'Database Connection Issue',
    message: `MongoDB connection issue detected: ${reason}`,
    dedupKey: `db-conn:${String(reason).slice(0, 80)}`,
    metadata: { reason, readyState: mongoose.connection.readyState }
  });
}

async function triggerTransactionFailureAlert({
  tenantId = null,
  customerId = null,
  creatorId = null,
  context,
  reason,
  metadata = {}
}) {
  await triggerTransactionFailureAlertCore({
    tenantId,
    customerId,
    creatorId,
    context,
    reason,
    metadata
  });
}

async function triggerTransactionFailureAlertCore({
  tenantId = null,
  customerId = null,
  creatorId = null,
  context,
  reason,
  metadata = {}
}) {
  const title = `Transaction Failure (${context || 'Operation'})`;
  const message = `Transaction failed during ${context || 'operation'}: ${reason}`;
  const dedupKey = `tx-fail:${context || 'op'}:${creatorId || customerId || 'sys'}:${String(reason).slice(0, 60)}`;

  if (creatorId) {
    await notifyCreator(
      creatorId,
      {
        category: 'TRANSACTION_FAILURE_ALERT',
        severity: 'HIGH',
        title,
        message,
        dedupKey: `${dedupKey}:creator`,
        metadata
      },
      tenantId
    );
  }

  await notifySystem({
    category: 'TRANSACTION_FAILURE_ALERT',
    severity: 'HIGH',
    title,
    message,
    dedupKey,
    metadata: { customerId, creatorId, context, reason, ...metadata }
  });
}

async function runNotificationRetentionCleanup() {
  try {
    const cutoff = new Date(
      Date.now() - NOTIFICATION_RETENTION_DAYS * 24 * 60 * 60 * 1000
    );
    const now = new Date();
    if (Notification) {
      await Notification.deleteMany({
        $or: [{ expiresAt: { $lte: now } }, { createdAt: { $lt: cutoff } }]
      });
    }
    for (let i = fallbackNotificationsMemory.length - 1; i >= 0; i--) {
      const item = fallbackNotificationsMemory[i];
      if (
        (item.expiresAt && new Date(item.expiresAt) <= now) ||
        (item.createdAt && new Date(item.createdAt) < cutoff)
      ) {
        fallbackNotificationsMemory.splice(i, 1);
      }
    }
  } catch (err) {
    console.error('Notification retention cleanup failed:', err?.message || err);
  }
}

// ==================================================
// PAYMENT VALIDATORS & GATEWAYS
// ==================================================

function validatePaymentMethodAndDetails(
  method,
  paymentDetails,
  allowedMethods = VALID_PAYMENT_METHODS
) {
  if (typeof method !== 'string' || !allowedMethods.includes(method)) {
    throw new ApiError(
      400,
      `Invalid payment method. Supported: ${allowedMethods.join(', ')}.`
    );
  }

  if (
    paymentDetails &&
    typeof paymentDetails === 'object' &&
    ('cardNumber' in paymentDetails ||
      'cvv' in paymentDetails ||
      'cvc' in paymentDetails ||
      'mpin' in paymentDetails ||
      'pin' in paymentDetails)
  ) {
    throw new ApiError(
      400,
      'Raw card numbers, CVV, or MPINs are not accepted by this server.'
    );
  }

  if (method === 'JAZZCASH') {
    if (
      !validPkMobile(paymentDetails?.mobileNumber) ||
      !validCnicLast6(paymentDetails?.cnicLast6)
    ) {
      throw new ApiError(
        400,
        'Valid JazzCash mobileNumber (03XXXXXXXXX) and cnicLast6 are required.'
      );
    }
    return {
      mobileNumber: paymentDetails.mobileNumber.trim(),
      cnicLast6: paymentDetails.cnicLast6.trim(),
      maskedMobile: maskPkMobile(paymentDetails.mobileNumber.trim())
    };
  }

  if (method === 'EASYPAISA') {
    if (!validPkMobile(paymentDetails?.mobileNumber)) {
      throw new ApiError(
        400,
        'Valid EasyPaisa mobileNumber (03XXXXXXXXX) is required.'
      );
    }
    const email =
      typeof paymentDetails?.email === 'string' && paymentDetails.email.trim()
        ? paymentDetails.email.trim().toLowerCase()
        : '';
    if (email && !validEmail(email)) {
      throw new ApiError(400, 'Invalid EasyPaisa customer email.');
    }
    return {
      mobileNumber: paymentDetails.mobileNumber.trim(),
      email,
      maskedMobile: maskPkMobile(paymentDetails.mobileNumber.trim())
    };
  }

  return {};
}

function normalizeStoreSlug(rawSlug) {
  if (typeof rawSlug !== 'string') return '';
  return rawSlug.trim().toLowerCase();
}

function validateStoreSlug(rawSlug) {
  const cleanSlug = normalizeStoreSlug(rawSlug);
  if (
    !cleanSlug ||
    cleanSlug.length > 80 ||
    !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(cleanSlug)
  ) {
    throw new ApiError(400, 'Invalid store slug.');
  }
  return cleanSlug;
}

function buildPublicStoreProfile(creatorDoc) {
  const resolvedSub = resolveEffectiveSubscription(creatorDoc);
  return {
    id: creatorDoc._id,
    tenantId: normalizeTenantId(creatorDoc.tenantId),
    storeName: creatorDoc.storeName,
    storeSlug: creatorDoc.storeSlug,
    ownerName: creatorDoc.ownerName,
    isVerified: Boolean(creatorDoc.isVerified),
    accountStatus: creatorDoc.accountStatus,
    subscriptionPlan: resolvedSub.effectivePlanCode,
    storefrontVisibilityPolicy: EXPIRED_PLAN_STOREFRONT_MODE
  };
}

function parsePagination(query, defaultLimit = 20, maxLimit = 100) {
  const page = Number(query?.page ?? 1);
  const limit = Number(query?.limit ?? defaultLimit);
  if (
    !Number.isSafeInteger(page) ||
    page < 1 ||
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > maxLimit
  ) {
    throw new ApiError(400, 'Invalid pagination values.');
  }
  return { page, limit, skip: (page - 1) * limit };
}

function buildPaginationMeta(page, limit, total) {
  return { page, limit, total, pages: Math.ceil(total / limit) };
}

function validateCreatorSignupInput(body) {
  const { storeName, storeSlug, ownerName, email, password, phone, tenantId } =
    body || {};
  if (
    typeof storeName !== 'string' ||
    storeName.trim().length < 2 ||
    storeName.trim().length > 100 ||
    typeof ownerName !== 'string' ||
    ownerName.trim().length < 2 ||
    ownerName.trim().length > 100 ||
    typeof storeSlug !== 'string' ||
    !validEmail(email) ||
    !validPassword(password)
  ) {
    throw new ApiError(400, 'Invalid signup information.');
  }
  const cleanPhone =
    typeof phone === 'string' && phone.trim() ? phone.trim() : '03000000000';
  if (!validPkMobile(cleanPhone) && !/^\+?[0-9]{10,15}$/.test(cleanPhone)) {
    throw new ApiError(400, 'Valid phone number is required.');
  }
  const cleanSlug = validateStoreSlug(storeSlug);
  return {
    tenantId: normalizeTenantId(tenantId),
    storeName: storeName.trim(),
    storeSlug: cleanSlug,
    ownerName: ownerName.trim(),
    email: email.trim().toLowerCase(),
    phone: cleanPhone,
    password
  };
}

function validateAddressPayload(body, { requireAll = true } = {}) {
  const updates = {};
  const fields = ['title', 'street', 'city', 'phone'];
  const limits = { title: 50, street: 150, city: 50, phone: 20 };

  for (const field of fields) {
    const val = body?.[field];
    if (requireAll || val !== undefined) {
      if (
        typeof val !== 'string' ||
        !val.trim() ||
        val.trim().length > limits[field]
      ) {
        throw new ApiError(400, `Invalid ${field} in address.`);
      }
      updates[field] = val.trim();
    }
  }

  if (body?.isDefault !== undefined) {
    if (typeof body.isDefault !== 'boolean') {
      throw new ApiError(400, 'isDefault must be a boolean.');
    }
    updates.isDefault = body.isDefault;
  }

  if (!requireAll && Object.keys(updates).length === 0) {
    throw new ApiError(400, 'No valid address fields provided.');
  }

  return updates;
}

function validateProductPayload(body, req) {
  const {
    creatorId,
    name,
    sku,
    imageUrl,
    images,
    category,
    subcategory,
    price,
    stock,
    description,
    variants,
    brand,
    tags,
    weight,
    lowStockThreshold
  } = body || {};
  if (
    typeof name !== 'string' ||
    name.trim().length < 2 ||
    name.trim().length > 100 ||
    typeof sku !== 'string' ||
    typeof category !== 'string' ||
    !category.trim() ||
    category.trim().length > 80 ||
    !safeInteger(price) ||
    !safeInteger(stock)
  ) {
    throw new ApiError(400, 'Invalid product information.');
  }
  const cleanSku = sku.trim().toUpperCase();
  if (!/^[A-Z0-9_-]{2,50}$/.test(cleanSku)) {
    throw new ApiError(400, 'Invalid SKU format.');
  }
  if (!validImageUrl(imageUrl || '')) {
    throw new ApiError(400, 'Invalid image URL.');
  }
  if (
    images !== undefined &&
    (!Array.isArray(images) || images.length > 10 || !images.every(validImageUrl))
  ) {
    throw new ApiError(400, 'Invalid images list.');
  }
  if (variants !== undefined && (!Array.isArray(variants) || variants.length > 50)) {
    throw new ApiError(400, 'Invalid variants list.');
  }
  if (
    tags !== undefined &&
    (!Array.isArray(tags) || tags.length > 20 || !tags.every((v) => typeof v === 'string'))
  ) {
    throw new ApiError(400, 'Invalid tags list.');
  }
  if (
    weight !== undefined &&
    (typeof weight !== 'number' || !Number.isFinite(weight) || weight < 0)
  ) {
    throw new ApiError(400, 'Invalid product weight.');
  }
  if (lowStockThreshold !== undefined && !safeInteger(lowStockThreshold)) {
    throw new ApiError(400, 'Invalid low stock threshold.');
  }

  let targetCreatorId = req.creatorId;
  if (isAdminRole(req.creatorRole)) {
    if (!validObjectId(creatorId)) {
      throw new ApiError(400, 'Admin must provide a valid creatorId.');
    }
    targetCreatorId = creatorId;
  }

  return {
    targetCreatorId,
    doc: {
      name: name.trim(),
      sku: cleanSku,
      imageUrl: imageUrl || '',
      images: images || [],
      category: category.trim(),
      subcategory: subcategory || '',
      price,
      stock,
      description: description || '',
      variants: variants || [],
      brand: brand || '',
      tags: tags || [],
      weight: weight || 0,
      lowStockThreshold: lowStockThreshold ?? 3
    }
  };
}

function applyProductIdentityAndPricingFields(body, updates) {
  if (body.name !== undefined) {
    if (
      typeof body.name !== 'string' ||
      body.name.trim().length < 2 ||
      body.name.trim().length > 100
    ) {
      throw new ApiError(400, 'Invalid product name.');
    }
    updates.name = body.name.trim();
  }

  if (body.sku !== undefined) {
    if (typeof body.sku !== 'string') {
      throw new ApiError(400, 'Invalid SKU format.');
    }
    const cleanSku = body.sku.trim().toUpperCase();
    if (!/^[A-Z0-9_-]{2,50}$/.test(cleanSku)) {
      throw new ApiError(400, 'Invalid SKU format.');
    }
    updates.sku = cleanSku;
  }

  if (body.category !== undefined) {
    if (
      typeof body.category !== 'string' ||
      !body.category.trim() ||
      body.category.trim().length > 80
    ) {
      throw new ApiError(400, 'Invalid product category.');
    }
    updates.category = body.category.trim();
  }

  if (body.subcategory !== undefined) {
    if (typeof body.subcategory !== 'string' || body.subcategory.trim().length > 80) {
      throw new ApiError(400, 'Invalid product subcategory.');
    }
    updates.subcategory = body.subcategory.trim();
  }

  if (body.price !== undefined) {
    if (!safeInteger(body.price)) {
      throw new ApiError(400, 'Invalid product price.');
    }
    updates.price = body.price;
  }
}

function applyProductStockAndMediaFields(body, updates) {
  if (body.stock !== undefined) {
    if (!safeInteger(body.stock)) {
      throw new ApiError(400, 'Invalid product stock.');
    }
    updates.stock = body.stock;
  }

  if (body.lowStockThreshold !== undefined) {
    if (!safeInteger(body.lowStockThreshold)) {
      throw new ApiError(400, 'Invalid low stock threshold.');
    }
    updates.lowStockThreshold = body.lowStockThreshold;
  }

  if (body.imageUrl !== undefined) {
    if (!validImageUrl(body.imageUrl)) {
      throw new ApiError(400, 'Invalid image URL.');
    }
    updates.imageUrl = body.imageUrl;
  }

  if (body.images !== undefined) {
    if (
      !Array.isArray(body.images) ||
      body.images.length > 10 ||
      !body.images.every(validImageUrl)
    ) {
      throw new ApiError(400, 'Invalid images list.');
    }
    updates.images = body.images;
  }

  if (body.variants !== undefined) {
    if (!Array.isArray(body.variants) || body.variants.length > 50) {
      throw new ApiError(400, 'Invalid variants list.');
    }
    updates.variants = body.variants;
  }
}

function applyProductExtraAndStatusFields(body, updates) {
  if (body.description !== undefined) {
    if (typeof body.description !== 'string' || body.description.length > 2000) {
      throw new ApiError(400, 'Invalid product description.');
    }
    updates.description = body.description;
  }

  if (body.brand !== undefined) {
    if (typeof body.brand !== 'string' || body.brand.trim().length > 80) {
      throw new ApiError(400, 'Invalid product brand.');
    }
    updates.brand = body.brand.trim();
  }

  if (body.tags !== undefined) {
    if (
      !Array.isArray(body.tags) ||
      body.tags.length > 20 ||
      !body.tags.every((v) => typeof v === 'string')
    ) {
      throw new ApiError(400, 'Invalid tags list.');
    }
    updates.tags = body.tags;
  }

  if (body.weight !== undefined) {
    if (
      typeof body.weight !== 'number' ||
      !Number.isFinite(body.weight) ||
      body.weight < 0
    ) {
      throw new ApiError(400, 'Invalid product weight.');
    }
    updates.weight = body.weight;
  }

  if (body.isActive !== undefined) {
    if (typeof body.isActive !== 'boolean') {
      throw new ApiError(400, 'isActive must be a boolean.');
    }
    updates.isActive = body.isActive;
  }
}

function validateProductUpdatePayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'Invalid product update payload.');
  }

  const updates = {};
  applyProductIdentityAndPricingFields(body, updates);
  applyProductStockAndMediaFields(body, updates);
  applyProductExtraAndStatusFields(body, updates);

  if (Object.keys(updates).length === 0) {
    throw new ApiError(400, 'No valid product fields provided for update.');
  }

  return updates;
}

function addItemToCreatorGroup(groupedMap, rawItem, fallbackCreatorId) {
  if (
    !rawItem ||
    !validObjectId(rawItem.productId) ||
    !safeInteger(rawItem.quantity, 1) ||
    rawItem.quantity > 1000 ||
    (rawItem.variantId && !validObjectId(rawItem.variantId))
  ) {
    throw new ApiError(400, 'Invalid cart item.');
  }

  const itemCreatorId = rawItem.creatorId || fallbackCreatorId;
  if (!itemCreatorId || !validObjectId(itemCreatorId)) {
    throw new ApiError(400, 'Each cart item requires a valid creatorId.');
  }

  const key = String(itemCreatorId);
  if (!groupedMap.has(key)) {
    groupedMap.set(key, { creatorId: itemCreatorId, items: [] });
  }
  groupedMap.get(key).items.push({
    productId: rawItem.productId,
    variantId: rawItem.variantId || null,
    quantity: rawItem.quantity
  });
}

function validateAndGroupCheckoutItems(items, fallbackCreatorId) {
  if (!Array.isArray(items) || items.length === 0 || items.length > 50) {
    throw new ApiError(400, 'Invalid checkout items.');
  }

  const groupedMap = new Map();
  for (const rawItem of items) {
    addItemToCreatorGroup(groupedMap, rawItem, fallbackCreatorId);
  }

  if (groupedMap.size > 20) {
    throw new ApiError(400, 'Too many distinct sellers in a single checkout.');
  }

  return Array.from(groupedMap.values());
}

function calculateChildOrderFinancialsMinor(
  subtotalMinor,
  discountAmountMinor = 0,
  deliveryChargesMinor = DELIVERY_CHARGES_MINOR,
  commissionBps = COMMISSION_BPS,
  platformSubsidyMinor = 0
) {
  if (!Number.isSafeInteger(subtotalMinor) || subtotalMinor < 0) {
    throw new ApiError(400, 'Invalid order subtotal.');
  }
  if (
    !Number.isSafeInteger(discountAmountMinor) ||
    discountAmountMinor < 0 ||
    discountAmountMinor > subtotalMinor
  ) {
    throw new ApiError(400, 'Invalid order discount amount.');
  }
  if (!Number.isSafeInteger(platformSubsidyMinor) || platformSubsidyMinor < 0) {
    throw new ApiError(400, 'Invalid platform subsidy amount.');
  }

  const discountedSubtotal = subtotalMinor - discountAmountMinor;
  const totalAmount = discountedSubtotal + deliveryChargesMinor;
  const distributableAmount = totalAmount + platformSubsidyMinor;

  const rawCommission = Math.round((discountedSubtotal * commissionBps) / 10000);
  const platformCommission = Math.max(0, Math.min(rawCommission, distributableAmount));
  const creatorEarnings = Math.max(0, distributableAmount - platformCommission);

  if (
    !Number.isSafeInteger(platformCommission) ||
    !Number.isSafeInteger(creatorEarnings) ||
    !Number.isSafeInteger(totalAmount) ||
    platformCommission + creatorEarnings > distributableAmount
  ) {
    throw new ApiError(400, 'Order financial calculation invariant violated.');
  }

  return {
    subtotal: subtotalMinor,
    deliveryCharges: deliveryChargesMinor,
    discountAmount: discountAmountMinor,
    platformSubsidy: platformSubsidyMinor,
    platformCommission,
    creatorEarnings,
    totalAmount
  };
}

async function resolveCouponRecord(
  cleanCode,
  session = null,
  tenantId = DEFAULT_TENANT_ID
) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (Coupon) {
    const query = Coupon.findOne({ code: cleanCode, tenantId: normalizedTenant });
    if (session) {
      query.session(session);
    } else {
      query.lean();
    }
    const dbCoupon = await query;
    if (dbCoupon) {
      return { source: 'DATABASE', coupon: dbCoupon };
    }
  }
  if (BUILTIN_PROMO_COUPONS[cleanCode]) {
    return { source: 'BUILTIN', coupon: BUILTIN_PROMO_COUPONS[cleanCode] };
  }
  return null;
}

function evaluateCouponDiscountMinor(coupon, subtotalMinor, creatorId = null) {
  if (!coupon || coupon.isActive === false) {
    throw new ApiError(400, 'Coupon is inactive or invalid.');
  }
  const now = new Date();
  if (coupon.startsAt && new Date(coupon.startsAt) > now) {
    throw new ApiError(400, 'Coupon is not active yet.');
  }
  const effectiveExpiry = coupon.expiryDate || coupon.expiresAt;
  if (effectiveExpiry && new Date(effectiveExpiry) <= now) {
    throw new ApiError(400, 'Coupon has expired.');
  }
  if (
    Number.isSafeInteger(coupon.usageLimit) &&
    Number.isSafeInteger(coupon.usedCount) &&
    coupon.usedCount >= coupon.usageLimit
  ) {
    throw new ApiError(400, 'Coupon usage limit reached.');
  }
  const isCreatorScoped =
    coupon.scope === 'Creator' || Boolean(coupon.creatorId);
  if (
    isCreatorScoped &&
    coupon.creatorId &&
    creatorId &&
    String(coupon.creatorId) !== String(creatorId)
  ) {
    throw new ApiError(400, 'Coupon is not valid for this store.');
  }
  if (isCreatorScoped && !creatorId) {
    throw new ApiError(400, 'Specify creatorId for store-specific coupon.');
  }
  const minSubtotal = Number(coupon.minOrderAmount ?? coupon.minSubtotal) || 0;
  if (subtotalMinor < minSubtotal) {
    throw new ApiError(
      400,
      `Minimum order subtotal of ${minSubtotal} minor units is required for this coupon.`
    );
  }

  const normalizedType = String(coupon.discountType || '').toLowerCase();
  let rawDiscount = 0;

  if (normalizedType === 'percentage' || normalizedType === 'bps') {
    const bps = Number(coupon.discountValue) || 0;
    if (bps <= 0 || bps > 10000) {
      throw new ApiError(400, 'Invalid percentage basis points coupon configuration.');
    }
    rawDiscount = Math.round((subtotalMinor * bps) / 10000);
  } else if (normalizedType === 'fixed') {
    rawDiscount = Number(coupon.discountValue) || 0;
  } else {
    throw new ApiError(400, 'Unsupported coupon discount type.');
  }

  const maxCap = coupon.maxDiscount ?? coupon.maxDiscountAmount;
  if (Number.isSafeInteger(maxCap) && maxCap > 0) {
    rawDiscount = Math.min(rawDiscount, maxCap);
  }

  const discountAmount = Math.max(
    0,
    Math.min(subtotalMinor, Math.round(rawDiscount))
  );
  const discountedSubtotal = subtotalMinor - discountAmount;

  return {
    subtotal: subtotalMinor,
    discountAmount,
    discountedSubtotal
  };
}

function resolveEffectiveSubscription(creatorDoc, now = new Date()) {
  const sub = creatorDoc?.subscription || {};
  const rawCode = VALID_PLAN_CODES.includes(sub.planCode) ? sub.planCode : 'FREE';
  const expiresAt = sub.expiresAt ? new Date(sub.expiresAt) : null;
  const isPaidPlan = rawCode !== 'FREE';
  const isExpired =
    isPaidPlan &&
    (!expiresAt || Number.isNaN(expiresAt.getTime()) || expiresAt <= now);

  const effectivePlanCode = isExpired ? 'FREE' : rawCode;
  const effectivePlan = SUBSCRIPTION_PLANS[effectivePlanCode];
  const effectiveStatus = isExpired ? 'EXPIRED' : sub.status || 'ACTIVE';

  const daysRemaining =
    isPaidPlan && !isExpired && expiresAt
      ? Math.max(0, Math.ceil((expiresAt.getTime() - now.getTime()) / (24 * 60 * 60 * 1000)))
      : 0;

  return {
    configuredPlanCode: rawCode,
    effectivePlanCode,
    effectiveStatus,
    plan: effectivePlan,
    features: effectivePlan.features,
    startedAt: sub.startedAt || null,
    expiresAt: isPaidPlan ? expiresAt : null,
    daysRemaining,
    isExpired
  };
}

function hasPlanFeature(creatorDoc, featureKey) {
  const resolved = resolveEffectiveSubscription(creatorDoc);
  return Boolean(resolved.plan?.features?.[featureKey]);
}

function requirePlanFeature(featureKey) {
  return async (req, res, next) => {
    try {
      if (!req.creator) {
        return next(new ApiError(401, 'Authentication required.'));
      }
      if (isAdminRole(req.creatorRole)) {
        return next();
      }
      const resolved = resolveEffectiveSubscription(req.creator);
      if (!resolved.plan?.features?.[featureKey]) {
        return next(
          new ApiError(
            403,
            `Feature "${featureKey}" is not available on your ${resolved.effectivePlanCode} plan. Please upgrade your subscription.`
          )
        );
      }
      return next();
    } catch (err) {
      next(err);
    }
  };
}

function classifySubscriptionTransition(prevPlanCode, nextPlanCode, isRenewal = false) {
  const prevRank = PLAN_TIER_RANK[prevPlanCode] ?? 0;
  const nextRank = PLAN_TIER_RANK[nextPlanCode] ?? 0;
  if (isRenewal && prevPlanCode === nextPlanCode && nextRank > 0) {
    return 'RENEWAL';
  }
  if (nextRank > prevRank) return 'UPGRADE';
  if (nextRank < prevRank) return 'DOWNGRADE';
  return 'CHANGE';
}

function hasSubscriptionPaymentReference(creatorDoc, paymentRef) {
  if (!paymentRef) return false;
  if (
    creatorDoc?.subscription?.paymentReference === paymentRef ||
    creatorDoc?.subscription?.lastPaymentIntentId === paymentRef
  ) {
    return true;
  }
  const history = Array.isArray(creatorDoc?.subscription?.billingHistory)
    ? creatorDoc.subscription.billingHistory
    : [];
  return history.some((entry) => entry && entry.paymentReference === paymentRef);
}

function recordPendingSubscriptionReference(
  creatorDoc,
  { planCode, amount, paymentMethod, paymentReference, actionType = 'SUBSCRIBE', now = new Date() }
) {
  const plan = SUBSCRIPTION_PLANS[planCode];
  const existingSub =
    creatorDoc.subscription && typeof creatorDoc.subscription.toObject === 'function'
      ? creatorDoc.subscription.toObject()
      : { ...(creatorDoc.subscription || {}) };

  const history = Array.isArray(existingSub.billingHistory)
    ? [...existingSub.billingHistory]
    : [];

  if (paymentReference) {
    const existingIdx = history.findIndex(
      (entry) => entry && entry.paymentReference === paymentReference
    );
    const resolvedAmount = plan ? plan.price : amount || 0;
    const pendingEntry = {
      planCode: plan ? plan.code : planCode,
      actionType,
      amountMinor: normalizeStoredAmountToMinor(resolvedAmount),
      amount: resolvedAmount,
      paymentMethod: paymentMethod || 'MANUAL',
      paymentReference,
      status: 'PROCESSING',
      recordedAt: now
    };
    if (existingIdx >= 0) {
      history[existingIdx] = { ...history[existingIdx], ...pendingEntry };
    } else {
      history.push(pendingEntry);
    }
  }

  creatorDoc.subscription = {
    ...existingSub,
    pendingPlanCode: plan ? plan.code : planCode,
    pendingPlanStatus: 'PENDING',
    pendingActionType: actionType,
    pendingPaymentReference:
      paymentReference || existingSub.pendingPaymentReference || '',
    pendingPaymentMethod:
      paymentMethod || existingSub.pendingPaymentMethod || null,
    pendingRequestedAt: existingSub.pendingRequestedAt || now,
    pendingUpdatedAt: now,
    billingHistory: history.slice(-50)
  };

  return creatorDoc.subscription;
}

function recordFailedSubscriptionPayment(
  creatorDoc,
  { planCode, paymentMethod, paymentReference, reason, now = new Date() }
) {
  const existingSub =
    creatorDoc.subscription && typeof creatorDoc.subscription.toObject === 'function'
      ? creatorDoc.subscription.toObject()
      : { ...(creatorDoc.subscription || {}) };
  const history = Array.isArray(existingSub.billingHistory)
    ? [...existingSub.billingHistory]
    : [];

  const idx = paymentReference
    ? history.findIndex((e) => e && e.paymentReference === paymentReference)
    : -1;

  const resolvedPlanCode =
    (planCode && SUBSCRIPTION_PLANS[planCode]?.code) ||
    (existingSub.pendingPlanCode && SUBSCRIPTION_PLANS[existingSub.pendingPlanCode]?.code) ||
    'FREE';
  const resolvedPrice = SUBSCRIPTION_PLANS[resolvedPlanCode]?.price || 0;

  const failedEntry = {
    planCode: resolvedPlanCode,
    amountMinor: normalizeStoredAmountToMinor(resolvedPrice),
    amount: resolvedPrice,
    paymentMethod: paymentMethod || existingSub.pendingPaymentMethod || 'MANUAL',
    paymentReference: paymentReference || existingSub.pendingPaymentReference || '',
    status: 'FAILED',
    failureReason: String(reason || 'Payment failed').slice(0, 240),
    failedAt: now
  };

  if (idx >= 0) {
    history[idx] = { ...history[idx], ...failedEntry };
  } else {
    history.push(failedEntry);
  }

  creatorDoc.subscription = {
    ...existingSub,
    pendingPlanCode: null,
    pendingPlanStatus: 'NONE',
    pendingPaymentReference: '',
    pendingPaymentMethod: null,
    lastPaymentStatus: 'FAILED',
    lastPaymentFailureReason: failedEntry.failureReason,
    billingHistory: history.slice(-50)
  };
  return creatorDoc.subscription;
}

function activateSubscriptionOnCreator(
  creatorDoc,
  planCode,
  paymentRef = '',
  paymentMethod = '',
  now = new Date(),
  { isRenewal = false, isDowngrade = false } = {}
) {
  const plan = SUBSCRIPTION_PLANS[planCode];
  if (!plan) {
    throw new ApiError(400, 'Invalid subscription plan.');
  }

  const prevEffective = resolveEffectiveSubscription(creatorDoc, now);
  const transitionType = classifySubscriptionTransition(
    prevEffective.effectivePlanCode,
    plan.code,
    isRenewal
  );

  const currentExpires = creatorDoc.subscription?.expiresAt
    ? new Date(creatorDoc.subscription.expiresAt)
    : null;
  const shouldStack =
    plan.durationDays > 0 &&
    !isDowngrade &&
    currentExpires &&
    !Number.isNaN(currentExpires.getTime()) &&
    currentExpires > now &&
    (isRenewal || prevEffective.configuredPlanCode === plan.code);

  const baseDate = shouldStack ? currentExpires : now;
  const newExpiresAt =
    plan.durationDays > 0
      ? new Date(baseDate.getTime() + plan.durationDays * 24 * 60 * 60 * 1000)
      : null;

  const history = Array.isArray(creatorDoc.subscription?.billingHistory)
    ? [...creatorDoc.subscription.billingHistory]
    : [];

  const effectivePaymentMethod =
    paymentMethod ||
    creatorDoc.subscription?.lastPaymentMethod ||
    (plan.code === 'FREE' ? 'FREE' : 'SYSTEM');
  const effectivePaymentRef =
    paymentRef ||
    creatorDoc.subscription?.paymentReference ||
    creatorDoc.subscription?.lastPaymentIntentId ||
    (plan.code === 'FREE' ? 'FREE-TIER' : '');

  if (paymentRef) {
    const existingIdx = history.findIndex(
      (entry) => entry && entry.paymentReference === paymentRef
    );
    const completedEntry = {
      planCode: plan.code,
      actionType: transitionType,
      amountMinor: normalizeStoredAmountToMinor(plan.price),
      amount: plan.price,
      paymentMethod: effectivePaymentMethod,
      paymentReference: paymentRef,
      status: 'PAID',
      paidAt: now,
      activatedAt: now,
      expiresAt: newExpiresAt
    };
    if (existingIdx >= 0) {
      history[existingIdx] = { ...history[existingIdx], ...completedEntry };
    } else {
      history.push(completedEntry);
    }
  }

  creatorDoc.subscription = {
    planCode: plan.code,
    status: 'ACTIVE',
    startedAt: creatorDoc.subscription?.startedAt || now,
    lastRenewedAt: now,
    renewedAt: now,
    expiresAt: newExpiresAt,
    durationDays: plan.durationDays > 0 ? plan.durationDays : null,
    lastActionType: transitionType,
    paymentReference: effectivePaymentRef,
    lastPaymentIntentId:
      paymentRef || creatorDoc.subscription?.lastPaymentIntentId || effectivePaymentRef,
    lastPaymentMethod: effectivePaymentMethod,
    lastPaymentStatus: plan.price > 0 ? 'PAID' : 'FREE',
    lastPaymentFailureReason: '',
    paymentVerified: true,
    paymentVerifiedAt: now,
    pendingPlanCode: null,
    pendingPlanStatus: 'NONE',
    pendingActionType: '',
    pendingPaymentReference: '',
    pendingPaymentMethod: null,
    pendingUpdatedAt: null,
    billingHistory: history.slice(-50)
  };

  return {
    subscription: creatorDoc.subscription,
    transitionType,
    previousPlanCode: prevEffective.effectivePlanCode
  };
}

async function emitSubscriptionTransitionNotification(
  session,
  creatorDoc,
  { transitionType, previousPlanCode, newPlanCode, expiresAt }
) {
  const tenantId = normalizeTenantId(creatorDoc.tenantId);
  const expText = expiresAt
    ? `Valid until ${new Date(expiresAt).toISOString().slice(0, 10)}.`
    : 'No expiry date.';

  if (transitionType === 'UPGRADE') {
    await triggerSubscriptionAlert({
      tenantId,
      creatorId: creatorDoc._id,
      title: `Subscription Upgraded to ${newPlanCode}`,
      message: `Your subscription upgraded from ${previousPlanCode} to ${newPlanCode}. ${expText}`,
      severity: 'INFO',
      dedupKey: `sub-upgrade:${creatorDoc._id.toString()}:${newPlanCode}:${Date.now()}`,
      metadata: { previousPlanCode, newPlanCode, expiresAt },
      session
    });
  } else if (transitionType === 'RENEWAL') {
    await triggerSubscriptionAlert({
      tenantId,
      creatorId: creatorDoc._id,
      title: `Subscription Renewed (${newPlanCode})`,
      message: `Your ${newPlanCode} subscription has been renewed. ${expText}`,
      severity: 'INFO',
      dedupKey: `sub-renew:${creatorDoc._id.toString()}:${newPlanCode}:${Date.now()}`,
      metadata: { previousPlanCode, newPlanCode, expiresAt },
      session
    });
  } else if (transitionType === 'DOWNGRADE') {
    await triggerSubscriptionAlert({
      tenantId,
      creatorId: creatorDoc._id,
      title: `Subscription Changed to ${newPlanCode}`,
      message: `Your subscription plan changed from ${previousPlanCode} to ${newPlanCode}. ${expText}`,
      severity: 'WARNING',
      dedupKey: `sub-downgrade:${creatorDoc._id.toString()}:${newPlanCode}:${Date.now()}`,
      metadata: { previousPlanCode, newPlanCode, expiresAt },
      session
    });
  }
}

async function enforceSubscriptionExpiryAndNotify(creatorDoc, session = null) {
  if (!creatorDoc || creatorDoc.isDeleted) return resolveEffectiveSubscription(creatorDoc);
  const now = new Date();
  const sub = creatorDoc.subscription || {};
  const rawCode = VALID_PLAN_CODES.includes(sub.planCode) ? sub.planCode : 'FREE';
  const expiresAt = sub.expiresAt ? new Date(sub.expiresAt) : null;

  if (
    rawCode !== 'FREE' &&
    expiresAt &&
    !Number.isNaN(expiresAt.getTime()) &&
    expiresAt <= now
  ) {
    creatorDoc.subscription = {
      ...(typeof sub.toObject === 'function' ? sub.toObject() : sub),
      planCode: 'FREE',
      status: 'EXPIRED',
      expiredFromPlanCode: rawCode,
      expiredAt: now,
      expiresAt: null
    };
    await creatorDoc.save(session ? { session } : undefined);
    await triggerSubscriptionAlert({
      tenantId: normalizeTenantId(creatorDoc.tenantId),
      creatorId: creatorDoc._id,
      title: `${rawCode} Subscription Expired`,
      message: `Your ${rawCode} subscription expired and your account reverted to the FREE plan. Renew or upgrade to restore paid limits.`,
      severity: 'WARNING',
      dedupKey: `sub-expired:${creatorDoc._id.toString()}:${expiresAt.toISOString().slice(0, 10)}`,
      metadata: { expiredPlanCode: rawCode, expiredAt: now },
      session
    });
  } else if (
    rawCode !== 'FREE' &&
    expiresAt &&
    !Number.isNaN(expiresAt.getTime()) &&
    expiresAt > now
  ) {
    const msLeft = expiresAt.getTime() - now.getTime();
    const daysLeft = Math.ceil(msLeft / (24 * 60 * 60 * 1000));
    if (daysLeft <= SUBSCRIPTION_EXPIRY_WARN_DAYS) {
      await triggerSubscriptionAlert({
        tenantId: normalizeTenantId(creatorDoc.tenantId),
        creatorId: creatorDoc._id,
        title: `${rawCode} Subscription Expiring Soon`,
        message: `Your ${rawCode} subscription expires in ${daysLeft} day(s) on ${expiresAt.toISOString().slice(0, 10)}. Renew early to avoid interruption.`,
        severity: 'WARNING',
        dedupKey: `sub-exp-soon:${creatorDoc._id.toString()}:${expiresAt.toISOString().slice(0, 10)}`,
        metadata: { planCode: rawCode, daysLeft, expiresAt },
        session
      });
    }
  }

  return resolveEffectiveSubscription(creatorDoc, now);
}

async function assertProductQuotaAvailable(session, creatorDoc) {
  const resolved = resolveEffectiveSubscription(creatorDoc);
  const currentCount = await Product.countDocuments({
    tenantId: normalizeTenantId(creatorDoc.tenantId),
    creatorId: creatorDoc._id,
    isDeleted: false
  }).session(session);
  if (currentCount >= resolved.plan.maxProducts) {
    throw new ApiError(
      403,
      `Product limit reached (${currentCount}/${resolved.plan.maxProducts}) for ${resolved.effectivePlanCode} plan. Upgrade subscription to add more products.`
    );
  }
  return { resolved, currentCount };
}

function shouldCapProductsForCreatorSubscription(resolvedSub) {
  return (
    EXPIRED_PLAN_STOREFRONT_MODE === 'QUOTA_CAPPED' &&
    resolvedSub.effectivePlanCode === 'FREE'
  );
}

async function fetchVisibleProductsForCreator(
  creatorDoc,
  baseFilter,
  { page, limit, skip }
) {
  const resolvedSub = resolveEffectiveSubscription(creatorDoc);
  const capByQuota = shouldCapProductsForCreatorSubscription(resolvedSub);
  const scopedFilter = {
    ...baseFilter,
    tenantId: normalizeTenantId(creatorDoc.tenantId),
    creatorId: creatorDoc._id,
    isDeleted: false
  };

  if (!capByQuota) {
    const [products, totalProducts] = await Promise.all([
      Product.find(scopedFilter)
        .select('-__v')
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      Product.countDocuments(scopedFilter)
    ]);
    return {
      products,
      totalProducts,
      quotaCapApplied: false,
      visibleQuotaLimit: null
    };
  }

  const quotaLimit = Math.max(0, resolvedSub.plan.maxProducts);
  const allowedProducts = await Product.find(scopedFilter)
    .select('-__v')
    .sort({ createdAt: -1 })
    .limit(quotaLimit)
    .lean();

  const totalProducts = allowedProducts.length;
  const paginatedProducts = allowedProducts.slice(skip, skip + limit);

  return {
    products: paginatedProducts,
    totalProducts,
    quotaCapApplied: true,
    visibleQuotaLimit: quotaLimit
  };
}

function normalizeAuditTargetModel(targetModel, targetId, extraDetails) {
  if (AUDIT_ALLOWED_TARGET_MODELS.includes(targetModel)) {
    return { schemaTargetModel: targetModel, schemaTargetId: targetId || null };
  }
  if (targetModel && targetId) {
    extraDetails.originalTargetModel = String(targetModel);
    extraDetails.originalTargetId = String(targetId);
  }
  return { schemaTargetModel: 'System', schemaTargetId: null };
}

function resolveActorContext(actorId, req, metadata = {}) {
  let actorRole = metadata.actorRole;
  let actorModel = metadata.actorModel;

  if (!actorRole) {
    if (req?.creatorRole) {
      actorRole = req.creatorRole;
    } else if (req?.customerId) {
      actorRole = 'Customer';
    } else if (!actorId) {
      actorRole = 'System';
    } else {
      actorRole = 'Creator';
    }
  }

  actorRole = toAuditActorRole(actorRole) || actorRole;

  if (actorRole === 'System') {
    return {
      tenantId: normalizeTenantId(metadata.tenantId || req?.creator?.tenantId || req?.customer?.tenantId),
      actorId: actorId || 'SYSTEM',
      actorRole: 'System',
      actorModel: 'SystemActor',
      creatorId: metadata.creatorId || null,
      rawMeta: metadata
    };
  }

  if (!actorModel || actorModel === 'System') {
    actorModel = actorRole === 'Customer' ? 'Customer' : 'Creator';
  }

  const creatorId =
    metadata.creatorId !== undefined
      ? metadata.creatorId
      : actorModel === 'Creator' && isCreatorRole(actorRole)
        ? actorId
        : null;

  return {
    tenantId: normalizeTenantId(metadata.tenantId || req?.creator?.tenantId || req?.customer?.tenantId),
    actorId: actorId || null,
    actorRole,
    actorModel,
    creatorId,
    rawMeta: metadata
  };
}

function extractRequestAuditContext(req, metadata = {}) {
  const reqIdHeader = req?.headers?.['x-request-id'];
  const platformHeader = req?.headers?.['x-client-platform'];
  const appVersionHeader = req?.headers?.['x-app-version'];
  const deviceIdHeader = req?.headers?.['x-device-id'];

  return {
    requestId:
      metadata.context?.requestId ||
      (typeof reqIdHeader === 'string' ? reqIdHeader.slice(0, 100) : ''),
    route: metadata.context?.route || req?.originalUrl || req?.path || '',
    method: metadata.context?.method || req?.method || '',
    client: {
      platform:
        metadata.context?.client?.platform ||
        (typeof platformHeader === 'string' ? platformHeader.slice(0, 50) : ''),
      appVersion:
        metadata.context?.client?.appVersion ||
        (typeof appVersionHeader === 'string' ? appVersionHeader.slice(0, 50) : ''),
      deviceId:
        metadata.context?.client?.deviceId ||
        (typeof deviceIdHeader === 'string' ? deviceIdHeader.slice(0, 100) : '')
    }
  };
}

function buildAuditMetadata(req, metadata = {}) {
  const details = { ...(metadata.extra?.details || {}) };
  const reservedKeys = new Set([
    'tenantId',
    'actorRole',
    'actorModel',
    'creatorId',
    'reason',
    'changes',
    'context',
    'extra',
    'retention'
  ]);

  for (const [k, v] of Object.entries(metadata)) {
    if (!reservedKeys.has(k)) {
      details[k] = v;
    }
  }

  const sanitizedDetails = sanitizeSensitiveData(details);
  const sanitizedChanges = sanitizeSensitiveData(
    metadata.changes || { before: null, after: null, fields: [] }
  );

  const reason =
    typeof metadata.reason === 'string'
      ? metadata.reason.slice(0, 300)
      : typeof sanitizedDetails.cancellationReason === 'string'
        ? sanitizedDetails.cancellationReason.slice(0, 300)
        : '';

  return {
    reason,
    changes: sanitizedChanges,
    context: extractRequestAuditContext(req, metadata),
    extra: {
      tags: Array.isArray(metadata.extra?.tags)
        ? metadata.extra.tags.slice(0, 20)
        : [],
      details: sanitizedDetails
    },
    retention: metadata.retention || { category: 'standard', archiveAfterDays: 365 }
  };
}

function buildAuditPayload(actorId, action, targetModel, targetId, req, metadata = {}) {
  const ctx = resolveActorContext(actorId, req, metadata);
  const builtMeta = buildAuditMetadata(req, ctx.rawMeta);
  const { schemaTargetModel, schemaTargetId } = normalizeAuditTargetModel(
    targetModel,
    targetId,
    builtMeta.extra.details
  );
  const uaHeader = req?.headers?.['user-agent'];

  const payload = {
    tenantId: ctx.tenantId,
    creatorId: ctx.creatorId || null,
    actorId: ctx.actorId,
    actorRole: ctx.actorRole,
    action,
    targetModel: schemaTargetModel,
    targetId: schemaTargetId,
    ipAddress: req?.ip || '',
    userAgent: typeof uaHeader === 'string' ? uaHeader.slice(0, 300) : '',
    metadata: builtMeta
  };

  if (ctx.actorModel) {
    payload.actorModel = ctx.actorModel;
  }

  return payload;
}

async function writeAudit(session, actorId, action, targetModel, targetId, req, metadata = {}) {
  const entry = buildAuditPayload(actorId, action, targetModel, targetId, req, metadata);
  if (session) {
    await AuditLog.create([entry], { session });
  } else {
    await AuditLog.create(entry);
  }
}

function applyAuditIdentityFilters(query, filter) {
  if (query.tenantId !== undefined && query.tenantId !== '') {
    filter.tenantId = normalizeTenantId(query.tenantId);
  }

  if (query.creatorId !== undefined && query.creatorId !== '') {
    if (!validObjectId(query.creatorId)) {
      throw new ApiError(400, 'Invalid creatorId filter.');
    }
    filter.creatorId = new mongoose.Types.ObjectId(query.creatorId);
  }

  if (query.actorId !== undefined && query.actorId !== '') {
    if (!validObjectId(query.actorId)) {
      throw new ApiError(400, 'Invalid actorId filter.');
    }
    filter.actorId = new mongoose.Types.ObjectId(query.actorId);
  }

  if (query.targetId !== undefined && query.targetId !== '') {
    if (!validObjectId(query.targetId)) {
      throw new ApiError(400, 'Invalid targetId filter.');
    }
    filter.targetId = new mongoose.Types.ObjectId(query.targetId);
  }
}

function applyAuditActionAndTagFilters(query, filter) {
  if (query.actorRole !== undefined && query.actorRole !== '') {
    const normalizedAuditRole =
      typeof query.actorRole === 'string' ? toAuditActorRole(query.actorRole) : '';
    if (
      !normalizedAuditRole ||
      !AUDIT_ALLOWED_ACTOR_ROLES.includes(normalizedAuditRole)
    ) {
      throw new ApiError(400, 'Invalid actorRole filter.');
    }
    filter.actorRole = normalizedAuditRole;
  }

  if (query.targetModel !== undefined && query.targetModel !== '') {
    if (
      typeof query.targetModel !== 'string' ||
      !AUDIT_ALLOWED_TARGET_MODELS.includes(query.targetModel)
    ) {
      throw new ApiError(400, 'Invalid targetModel filter.');
    }
    filter.targetModel = query.targetModel;
  }

  if (typeof query.action === 'string' && query.action.trim()) {
    const cleanAction = query.action.trim().toUpperCase().slice(0, 100);
    if (!/^[A-Z0-9_.-]+$/.test(cleanAction)) {
      throw new ApiError(400, 'Invalid action filter format.');
    }
    filter.action = new RegExp(`^${escapeRegex(cleanAction)}`);
  }

  if (typeof query.tag === 'string' && query.tag.trim()) {
    const cleanTag = query.tag.trim().toLowerCase().slice(0, 50);
    if (!/^[a-z0-9_.:-]+$/.test(cleanTag)) {
      throw new ApiError(400, 'Invalid tag filter format.');
    }
    filter['metadata.extra.tags'] = cleanTag;
  }
}

function applyAuditDateRangeFilter(query, filter) {
  const { startDate, endDate } = query;
  if (!startDate && !endDate) return;

  if (
    (startDate && !validDateString(startDate)) ||
    (endDate && !validDateString(endDate))
  ) {
    throw new ApiError(400, 'Dates must be valid YYYY-MM-DD dates.');
  }

  const start = startDate ? new Date(`${startDate}T00:00:00.000Z`) : new Date(0);
  const end = endDate ? new Date(`${endDate}T23:59:59.999Z`) : new Date();
  if (start > end) {
    throw new ApiError(400, 'Invalid date range.');
  }

  filter.createdAt = { $gte: start, $lte: end };
}

function buildAuditLogQueryFilter(query = {}) {
  const filter = {};
  applyAuditIdentityFilters(query, filter);
  applyAuditActionAndTagFilters(query, filter);
  applyAuditDateRangeFilter(query, filter);
  return filter;
}

async function claimWebhookEventIdempotency(provider, eventId, payloadSnapshot = null) {
  if (!eventId || typeof eventId !== 'string' || !eventId.trim()) {
    return { alreadyProcessed: false, key: '' };
  }
  const cleanId = eventId.trim().slice(0, 160);
  const key = `${provider}:${cleanId}`;

  if (processedWebhookEventsMemory.has(key)) {
    return { alreadyProcessed: true, key };
  }
  processedWebhookEventsMemory.set(key, {
    status: 'PROCESSING',
    timestamp: Date.now(),
    payload: sanitizeSensitiveData(payloadSnapshot)
  });
  if (processedWebhookEventsMemory.size > 10000) {
    const oldestKey = processedWebhookEventsMemory.keys().next().value;
    processedWebhookEventsMemory.delete(oldestKey);
  }
  return { alreadyProcessed: false, key };
}

async function markWebhookEventCompleted(provider, eventId) {
  if (!eventId) return;
  const cleanId = eventId.trim().slice(0, 160);
  const key = `${provider}:${cleanId}`;
  const current = processedWebhookEventsMemory.get(key);
  if (current) {
    processedWebhookEventsMemory.set(key, {
      ...current,
      status: 'PROCESSED',
      timestamp: Date.now()
    });
  }
}

async function releaseWebhookEventIdempotency(provider, eventId) {
  if (!eventId || typeof eventId !== 'string' || !eventId.trim()) {
    return;
  }
  const cleanId = eventId.trim().slice(0, 160);
  const key = `${provider}:${cleanId}`;
  processedWebhookEventsMemory.delete(key);
}

function verifyStripeWebhookSignature(rawBodyBuffer, sigHeader, secret) {
  const parts = sigHeader.split(',').reduce((acc, item) => {
    const [k, v] = item.trim().split('=');
    if (k && v) {
      acc[k] = acc[k] ? [...acc[k], v] : [v];
    }
    return acc;
  }, {});

  const timestamp = parts.t?.[0];
  const signatures = parts.v1 || [];
  if (!timestamp || !/^\d+$/.test(timestamp) || signatures.length === 0) {
    throw new ApiError(400, 'Malformed Stripe signature.');
  }

  const ageSeconds = Math.floor(Date.now() / 1000) - Number(timestamp);
  if (Math.abs(ageSeconds) > STRIPE_WEBHOOK_TOLERANCE_SEC) {
    throw new ApiError(400, 'Stripe webhook timestamp outside tolerance window.');
  }

  const signedPayload = `${timestamp}.${rawBodyBuffer.toString('utf8')}`;
  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(signedPayload, 'utf8')
    .digest('hex');

  const matched = signatures.some(
    (sig) =>
      /^[0-9a-fA-F]+$/.test(sig) &&
      timingSafeEqualStrings(sig.toLowerCase(), expectedHex.toLowerCase())
  );

  if (!matched) {
    throw new ApiError(401, 'Invalid Stripe webhook signature.');
  }
}

async function createStripePaymentIntent({
  amountMinor,
  currency,
  metadata = {},
  idempotencyKey
}) {
  if (!STRIPE_SECRET_KEY) {
    throw new ApiError(503, 'Stripe payment gateway is not configured.');
  }

  const gatewayAmount = computeGatewayMinorAmount(
    amountMinor,
    STRIPE_AMOUNT_MULTIPLIER
  );

  const formBody = new URLSearchParams();
  formBody.append('amount', String(gatewayAmount));
  formBody.append('currency', currency);
  for (const [key, val] of Object.entries(metadata)) {
    if (val !== undefined && val !== null) {
      formBody.append(`metadata[${key}]`, String(val));
    }
  }
  formBody.append('automatic_payment_methods[enabled]', 'true');

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(STRIPE_PAYMENT_INTENTS_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${STRIPE_SECRET_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Idempotency-Key': idempotencyKey
      },
      body: formBody.toString(),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(
        502,
        data.error?.message || 'Stripe PaymentIntent creation failed.'
      );
    }
    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'Stripe gateway timed out.'
        : 'Stripe gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

async function createStripeRefund({
  paymentIntentId,
  amountMinor,
  reason,
  metadata = {},
  idempotencyKey
}) {
  if (!STRIPE_SECRET_KEY) {
    throw new ApiError(503, 'Stripe payment gateway is not configured.');
  }

  const formBody = new URLSearchParams();
  formBody.append('payment_intent', paymentIntentId);
  if (Number.isSafeInteger(amountMinor) && amountMinor > 0) {
    const gatewayRefundAmount = computeGatewayMinorAmount(
      amountMinor,
      STRIPE_AMOUNT_MULTIPLIER
    );
    formBody.append('amount', String(gatewayRefundAmount));
  }
  formBody.append('reason', 'requested_by_customer');
  if (reason) {
    formBody.append('metadata[refundReason]', reason.slice(0, 200));
  }
  for (const [key, val] of Object.entries(metadata)) {
    if (val !== undefined && val !== null) {
      formBody.append(`metadata[${key}]`, String(val));
    }
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(STRIPE_REFUNDS_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${STRIPE_SECRET_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Idempotency-Key': idempotencyKey
      },
      body: formBody.toString(),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(502, data.error?.message || 'Stripe refund failed.');
    }
    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'Stripe refund timed out.'
        : 'Stripe refund gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

function formatGatewayTimestamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

function signJazzCashPayload(paramsObject, integritySalt) {
  if (!integritySalt || typeof integritySalt !== 'string') {
    throw new ApiError(503, 'JazzCash integrity salt is not configured.');
  }
  const sortedKeys = Object.keys(paramsObject)
    .filter(
      (k) =>
        k.startsWith('pp_') &&
        k !== 'pp_SecureHash' &&
        paramsObject[k] !== '' &&
        paramsObject[k] !== undefined &&
        paramsObject[k] !== null
    )
    .sort();
  const payloadString = [
    integritySalt,
    ...sortedKeys.map((k) => String(paramsObject[k]))
  ].join('&');
  return crypto
    .createHmac('sha256', integritySalt)
    .update(payloadString, 'utf8')
    .digest('hex')
    .toUpperCase();
}

function validateJazzCashResponseIntegrity(responseData, expectedAmountUnit) {
  if (!responseData || typeof responseData !== 'object') {
    throw new ApiError(502, 'Malformed JazzCash gateway response.');
  }

  if (JAZZCASH_VERIFY_RESPONSE_HASH) {
    if (!responseData.pp_SecureHash) {
      throw new ApiError(502, 'JazzCash response missing pp_SecureHash.');
    }
    const computedHash = signJazzCashPayload(
      responseData,
      JAZZCASH_INTEGRITY_SALT
    );
    const receivedHash = String(responseData.pp_SecureHash).toUpperCase();
    if (!timingSafeEqualStrings(receivedHash, computedHash)) {
      throw new ApiError(502, 'JazzCash response signature mismatch.');
    }
  }

  if (
    JAZZCASH_VERIFY_RESPONSE_AMOUNT &&
    responseData.pp_Amount !== undefined &&
    responseData.pp_Amount !== ''
  ) {
    const normalizedReturnedAmount = String(responseData.pp_Amount).trim();
    if (normalizedReturnedAmount !== String(expectedAmountUnit)) {
      throw new ApiError(
        502,
        `JazzCash response amount (${normalizedReturnedAmount}) does not match charged amount (${expectedAmountUnit}).`
      );
    }
  }
}

async function chargeJazzCashMWallet({
  amountUnit,
  txnRefNo,
  billRefNo,
  description,
  mobileNumber,
  cnicLast6
}) {
  if (
    !JAZZCASH_MERCHANT_ID ||
    !JAZZCASH_PASSWORD ||
    !JAZZCASH_INTEGRITY_SALT ||
    !JAZZCASH_RETURN_URL
  ) {
    throw new ApiError(503, 'JazzCash gateway credentials are not configured.');
  }

  if (!Number.isSafeInteger(amountUnit) || amountUnit <= 0) {
    throw new ApiError(400, 'Invalid JazzCash transaction amount.');
  }

  const now = new Date();
  const expiryDate = new Date(now.getTime() + 24 * 60 * 60 * 1000);

  const payload = {
    pp_Version: '2.0',
    pp_TxnType: 'MWALLET',
    pp_Language: 'EN',
    pp_MerchantID: JAZZCASH_MERCHANT_ID,
    pp_Password: JAZZCASH_PASSWORD,
    pp_TxnRefNo: txnRefNo,
    pp_Amount: String(amountUnit),
    pp_TxnCurrency: 'PKR',
    pp_TxnDateTime: formatGatewayTimestamp(now),
    pp_BillReference: billRefNo,
    pp_Description: description.slice(0, 100),
    pp_TxnExpiryDateTime: formatGatewayTimestamp(expiryDate),
    pp_ReturnURL: JAZZCASH_RETURN_URL,
    pp_MobileNumber: mobileNumber,
    pp_CNIC: cnicLast6
  };

  payload.pp_SecureHash = signJazzCashPayload(payload, JAZZCASH_INTEGRITY_SALT);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(JAZZCASH_MWALLET_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(
        502,
        data.pp_ResponseMessage || 'JazzCash gateway request failed.'
      );
    }
    validateJazzCashResponseIntegrity(data, amountUnit);
    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'JazzCash gateway timed out.'
        : 'JazzCash gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

async function refundJazzCashTransaction({
  originalTxnRefNo,
  refundAmountMinor,
  refundTxnRefNo,
  reason
}) {
  const amountUnit = computeGatewayMinorAmount(
    refundAmountMinor,
    JAZZCASH_AMOUNT_MULTIPLIER
  );

  if (!JAZZCASH_REFUND_URL) {
    return {
      gatewayExecuted: false,
      requiresManualSettlement: true,
      refundReference: refundTxnRefNo
    };
  }

  if (
    !JAZZCASH_MERCHANT_ID ||
    !JAZZCASH_PASSWORD ||
    !JAZZCASH_INTEGRITY_SALT
  ) {
    throw new ApiError(503, 'JazzCash refund gateway credentials are missing.');
  }

  const payload = {
    pp_Version: '2.0',
    pp_TxnType: 'REFUND',
    pp_Language: 'EN',
    pp_MerchantID: JAZZCASH_MERCHANT_ID,
    pp_Password: JAZZCASH_PASSWORD,
    pp_TxnRefNo: refundTxnRefNo,
    pp_OriginalTxnRefNo: originalTxnRefNo,
    pp_Amount: String(amountUnit),
    pp_TxnCurrency: 'PKR',
    pp_TxnDateTime: formatGatewayTimestamp(new Date()),
    pp_Description: (reason || 'Order refund').slice(0, 100)
  };
  payload.pp_SecureHash = signJazzCashPayload(payload, JAZZCASH_INTEGRITY_SALT);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(JAZZCASH_REFUND_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(
        502,
        data.pp_ResponseMessage || 'JazzCash refund gateway request failed.'
      );
    }
    validateJazzCashResponseIntegrity(data, amountUnit);
    if (data.pp_ResponseCode !== '000') {
      throw new ApiError(
        502,
        `JazzCash refund declined: ${data.pp_ResponseMessage || data.pp_ResponseCode || 'Failed'}`
      );
    }
    return {
      gatewayExecuted: true,
      requiresManualSettlement: false,
      refundReference:
        data.pp_RetrievalReferenceNo || data.pp_TxnRefNo || refundTxnRefNo
    };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'JazzCash refund gateway timed out.'
        : 'JazzCash refund gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

function signEasyPaisaPayload(paramsObject, hashKey) {
  if (!hashKey || typeof hashKey !== 'string') {
    throw new ApiError(503, 'EasyPaisa hash key is not configured.');
  }
  const sortedKeys = Object.keys(paramsObject)
    .filter(
      (k) =>
        k !== 'merchantHashedReq' &&
        paramsObject[k] !== '' &&
        paramsObject[k] !== undefined &&
        paramsObject[k] !== null
    )
    .sort();
  const canonical = sortedKeys
    .map((k) => `${k}=${String(paramsObject[k])}`)
    .join('&');
  return crypto
    .createHmac('sha256', hashKey)
    .update(canonical, 'utf8')
    .digest('hex')
    .toUpperCase();
}

function validateEasyPaisaResponseIntegrity(responseData, expectedAmountUnit) {
  if (!responseData || typeof responseData !== 'object') {
    throw new ApiError(502, 'Malformed EasyPaisa gateway response.');
  }

  if (EASYPAISA_VERIFY_RESPONSE_HASH) {
    if (!responseData.responseHash) {
      throw new ApiError(502, 'EasyPaisa response missing responseHash.');
    }
    const unsignedCopy = { ...responseData };
    delete unsignedCopy.responseHash;
    const computedHash = signEasyPaisaPayload(unsignedCopy, EASYPAISA_HASH_KEY);
    const receivedHash = String(responseData.responseHash).toUpperCase();
    if (!timingSafeEqualStrings(receivedHash, computedHash)) {
      throw new ApiError(502, 'EasyPaisa response signature mismatch.');
    }
  }

  if (
    EASYPAISA_VERIFY_RESPONSE_AMOUNT &&
    responseData.amount !== undefined &&
    responseData.amount !== ''
  ) {
    const rawAmountStr = String(responseData.amount).trim();
    const returnedNum = Number(rawAmountStr);
    if (!Number.isFinite(returnedNum)) {
      throw new ApiError(
        502,
        `EasyPaisa response amount (${rawAmountStr}) is non-numeric.`
      );
    }
    if (Math.round(returnedNum) !== Number(expectedAmountUnit)) {
      throw new ApiError(
        502,
        `EasyPaisa response amount (${returnedNum}) does not match charged amount (${expectedAmountUnit}).`
      );
    }
  }
}

async function chargeEasyPaisaMobileAccount({
  amountMinor,
  orderRefNum,
  mobileNumber,
  email = '',
  description = 'Storefront payment'
}) {
  if (
    !EASYPAISA_STORE_ID ||
    !EASYPAISA_USERNAME ||
    !EASYPAISA_PASSWORD ||
    !EASYPAISA_HASH_KEY
  ) {
    throw new ApiError(503, 'EasyPaisa gateway credentials are not configured.');
  }

  const amountUnit = computeGatewayMinorAmount(
    amountMinor,
    EASYPAISA_AMOUNT_MULTIPLIER
  );
  const now = new Date();
  const expiry = new Date(now.getTime() + 15 * 60 * 1000);

  const payload = {
    storeId: EASYPAISA_STORE_ID,
    username: EASYPAISA_USERNAME,
    password: EASYPAISA_PASSWORD,
    orderId: orderRefNum,
    transactionAmount: String(amountUnit),
    transactionType: 'MA',
    mobileAccountNo: mobileNumber,
    emailAddress: email,
    expiryDate: formatGatewayTimestamp(expiry),
    description: description.slice(0, 120),
    currency: 'PKR'
  };

  payload.merchantHashedReq = signEasyPaisaPayload(payload, EASYPAISA_HASH_KEY);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(EASYPAISA_MA_PAYMENT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(
        502,
        data.responseDesc || data.message || 'EasyPaisa gateway request failed.'
      );
    }
    validateEasyPaisaResponseIntegrity(data, amountUnit);
    return data;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'EasyPaisa gateway timed out.'
        : 'EasyPaisa gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

async function refundEasyPaisaTransaction({
  originalOrderRefNum,
  refundAmountMinor,
  refundRefNum,
  reason
}) {
  const amountUnit = computeGatewayMinorAmount(
    refundAmountMinor,
    EASYPAISA_AMOUNT_MULTIPLIER
  );

  if (!EASYPAISA_REFUND_URL) {
    return {
      gatewayExecuted: false,
      requiresManualSettlement: true,
      refundReference: refundRefNum
    };
  }

  if (
    !EASYPAISA_STORE_ID ||
    !EASYPAISA_USERNAME ||
    !EASYPAISA_PASSWORD ||
    !EASYPAISA_HASH_KEY
  ) {
    throw new ApiError(503, 'EasyPaisa refund gateway credentials are missing.');
  }

  const payload = {
    storeId: EASYPAISA_STORE_ID,
    username: EASYPAISA_USERNAME,
    password: EASYPAISA_PASSWORD,
    orderId: originalOrderRefNum,
    refundOrderId: refundRefNum,
    refundAmount: String(amountUnit),
    currency: 'PKR',
    reason: (reason || 'Order refund').slice(0, 120)
  };
  payload.merchantHashedReq = signEasyPaisaPayload(payload, EASYPAISA_HASH_KEY);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(EASYPAISA_REFUND_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new ApiError(
        502,
        data.responseDesc || data.message || 'EasyPaisa refund failed.'
      );
    }
    validateEasyPaisaResponseIntegrity(data, amountUnit);
    const code = String(data.responseCode || '');
    if (code !== '0000' && code !== '000') {
      throw new ApiError(
        502,
        `EasyPaisa refund declined: ${data.responseDesc || code || 'Failed'}`
      );
    }
    return {
      gatewayExecuted: true,
      requiresManualSettlement: false,
      refundReference: data.transactionId || data.refundId || refundRefNum
    };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'EasyPaisa refund gateway timed out.'
        : 'EasyPaisa refund gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

async function executePayoutDisbursement({
  payoutId,
  creatorId,
  amountMinor,
  methodSnapshot
}) {
  if (!Number.isSafeInteger(amountMinor) || amountMinor < MIN_PAYOUT_AMOUNT_MINOR) {
    throw new ApiError(400, 'Invalid payout disbursement amount.');
  }

  if (!PAYOUT_DISBURSEMENT_URL) {
    return {
      mode: 'MANUAL_ADMIN_SETTLEMENT',
      disbursedImmediately: false
    };
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  try {
    const response = await fetch(PAYOUT_DISBURSEMENT_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(PAYOUT_DISBURSEMENT_API_KEY
          ? { Authorization: `Bearer ${PAYOUT_DISBURSEMENT_API_KEY}` }
          : {}),
        'Idempotency-Key': `payout-disburse-${String(payoutId)}`
      },
      body: JSON.stringify({
        payoutId: String(payoutId),
        creatorId: String(creatorId),
        amount: amountMinor,
        currency: 'PKR',
        methodType: methodSnapshot.methodType,
        accountTitle: methodSnapshot.accountTitle,
        accountNumber: methodSnapshot.accountNumber,
        bankName: methodSnapshot.bankName || ''
      }),
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data?.success === false) {
      throw new ApiError(
        502,
        data?.message || data?.error || 'Payout disbursement gateway failed.'
      );
    }
    return {
      mode: 'GATEWAY_API',
      disbursedImmediately: Boolean(data?.settled || data?.referenceId),
      referenceId:
        data?.referenceId ||
        data?.transactionId ||
        `DISB-${String(payoutId).slice(-8).toUpperCase()}`
    };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw new ApiError(
      502,
      err.name === 'AbortError'
        ? 'Payout disbursement gateway timed out.'
        : 'Payout disbursement gateway unreachable.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

// ==================================================
// PART 3: COMMERCE ENGINE & ROLE GUARD MIDDLEWARES
// ==================================================

let standaloneTransactionUnsupported = false;

function isStandaloneTransactionError(err) {
  const msg = String(err?.message || '');
  return (
    msg.includes('Transaction numbers are only allowed on a replica set member or mongos') ||
    msg.includes('Transactions are not supported')
  );
}

async function withTransaction(callback) {
  if (standaloneTransactionUnsupported) {
    return callback(null);
  }

  const session = await mongoose.startSession();
  try {
    let result;
    await session.withTransaction(async () => {
      result = await callback(session);
    });
    return result;
  } catch (err) {
    if (isStandaloneTransactionError(err)) {
      standaloneTransactionUnsupported = true;
      return callback(null);
    }
    throw err;
  } finally {
    await session.endSession();
  }
}

async function reserveOrderItemsAndComputeSubtotalMinor(session, tenantId, creatorId, items) {
  const orderItems = [];
  let subtotalMinor = 0;

  for (const item of items) {
    const product = await Product.findOne({
      _id: item.productId,
      tenantId: normalizeTenantId(tenantId),
      creatorId,
      isActive: true,
      isDeleted: false
    }).session(session);
    if (!product) {
      throw new ApiError(404, 'A product is unavailable.');
    }

    let unitPriceMinor = resolveProductUnitPriceMinor(product, null);
    let variantInfo = '';
    let variant = null;

    if (product.variants.length > 0) {
      if (!item.variantId) {
        throw new ApiError(400, 'Select a product variant.');
      }
      variant = product.variants.id(item.variantId);
      if (!variant) {
        throw new ApiError(404, 'Product variant not found.');
      }
      if (variant.stock < item.quantity) {
        throw new ApiError(400, 'Insufficient variant stock.');
      }
      unitPriceMinor = resolveProductUnitPriceMinor(product, variant);
      variantInfo = [variant.size, variant.color].filter(Boolean).join(' / ');
      variant.stock -= item.quantity;
    } else {
      if (item.variantId) {
        throw new ApiError(400, 'This product has no variants.');
      }
      if (product.stock < item.quantity) {
        throw new ApiError(400, 'Insufficient product stock.');
      }
      product.stock -= item.quantity;
    }
    await product.save(session ? { session } : undefined);
    await checkAndEmitStockAlerts(session, product);

    const itemSubtotalMinor = unitPriceMinor * item.quantity;
    if (!Number.isSafeInteger(itemSubtotalMinor)) {
      throw new ApiError(400, 'Order amount is too large.');
    }
    const nextSubtotalMinor = subtotalMinor + itemSubtotalMinor;
    if (!Number.isSafeInteger(nextSubtotalMinor)) {
      throw new ApiError(400, 'Order subtotal is too large.');
    }
    subtotalMinor = nextSubtotalMinor;

    orderItems.push({
      productId: product._id,
      variantId: variant ? variant._id : null,
      name: product.name,
      variantInfo,
      priceAtPurchase: unitPriceMinor,
      quantity: item.quantity,
      itemSubtotal: itemSubtotalMinor
    });
  }

  return { orderItems, subtotalMinor };
}

async function computeGroupDiscountsMinor(
  creatorGroups,
  rawCouponCode,
  session = null,
  customerTenantId = DEFAULT_TENANT_ID
) {
  const normalizedCustomerTenant = normalizeTenantId(customerTenantId);
  const discountsByCreator = new Map();
  if (
    !rawCouponCode ||
    typeof rawCouponCode !== 'string' ||
    !rawCouponCode.trim()
  ) {
    return { discountsByCreator, couponRecord: null, appliedCoupon: null };
  }

  const cleanCode = rawCouponCode.trim().toUpperCase().slice(0, 40);
  const resolved = await resolveCouponRecord(
    cleanCode,
    session,
    normalizedCustomerTenant
  );
  if (!resolved) {
    throw new ApiError(404, 'Coupon not found.');
  }

  const groupSubtotals = [];
  let combinedSubtotalMinor = 0;

  for (const group of creatorGroups) {
    let subMinor = 0;
    for (const item of group.items) {
      const productQuery = Product.findOne({
        _id: item.productId,
        tenantId: normalizedCustomerTenant,
        creatorId: group.creatorId,
        isActive: true,
        isDeleted: false
      });
      if (session) {
        productQuery.session(session);
      } else {
        productQuery.lean();
      }
      const product = await productQuery;
      if (!product) {
        throw new ApiError(404, 'A product is unavailable.');
      }
      let unitPriceMinor = resolveProductUnitPriceMinor(product, null);
      if (product.variants?.length > 0) {
        if (!item.variantId) {
          throw new ApiError(400, 'Select a product variant.');
        }
        const variant = product.variants.find(
          (v) => String(v._id) === String(item.variantId)
        );
        if (!variant) {
          throw new ApiError(404, 'Product variant not found.');
        }
        unitPriceMinor = resolveProductUnitPriceMinor(product, variant);
      }
      subMinor += unitPriceMinor * item.quantity;
    }
    groupSubtotals.push({ creatorId: String(group.creatorId), subtotal: subMinor });
    combinedSubtotalMinor += subMinor;
  }

  if (resolved.coupon.creatorId) {
    const targetCreatorStr = String(resolved.coupon.creatorId);
    const targetGroup = groupSubtotals.find(
      (g) => g.creatorId === targetCreatorStr
    );
    if (!targetGroup) {
      throw new ApiError(400, 'Coupon is not valid for the selected store(s).');
    }
    const evalRes = evaluateCouponDiscountMinor(
      resolved.coupon,
      targetGroup.subtotal,
      targetCreatorStr
    );
    discountsByCreator.set(targetCreatorStr, evalRes.discountAmount);
    return {
      discountsByCreator,
      couponRecord: resolved.coupon,
      appliedCoupon: {
        code: resolved.coupon.code,
        discountType: resolved.coupon.discountType,
        discountValue: resolved.coupon.discountValue,
        discountAmount: evalRes.discountAmount
      }
    };
  }

  const evalRes = evaluateCouponDiscountMinor(
    resolved.coupon,
    combinedSubtotalMinor,
    null
  );
  let remainingDiscount = evalRes.discountAmount;
  let actualAllocatedTotal = 0;

  for (let i = 0; i < groupSubtotals.length; i++) {
    const g = groupSubtotals[i];
    if (remainingDiscount <= 0 || combinedSubtotalMinor <= 0) {
      discountsByCreator.set(g.creatorId, 0);
      continue;
    }
    const share =
      i === groupSubtotals.length - 1
        ? Math.min(remainingDiscount, g.subtotal)
        : Math.min(
            g.subtotal,
            Math.round((evalRes.discountAmount * g.subtotal) / combinedSubtotalMinor)
          );
    discountsByCreator.set(g.creatorId, share);
    remainingDiscount -= share;
    actualAllocatedTotal += share;
  }

  return {
    discountsByCreator,
    couponRecord: resolved.coupon,
    appliedCoupon: {
      code: resolved.coupon.code,
      discountType: resolved.coupon.discountType,
      discountValue: resolved.coupon.discountValue,
      discountAmount: actualAllocatedTotal
    }
  };
}

async function createSingleChildOrderViaSaaSModel(
  session,
  {
    checkoutGroupId,
    primaryOrderId,
    isPrimaryChildOrder,
    index,
    customerId,
    customerTenantId = DEFAULT_TENANT_ID,
    customerName,
    address,
    group,
    discountAmountMinor = 0,
    couponRecord = null,
    redeemCouponOnThisOrder = false,
    paymentMethod
  }
) {
  const normalizedCustomerTenant = normalizeTenantId(customerTenantId);
  const creator = await Creator.findOne({
    _id: group.creatorId,
    isDeleted: false,
    isVerified: true,
    accountStatus: 'Active'
  }).session(session);
  if (!creator) {
    throw new ApiError(404, 'One of the stores is unavailable.');
  }

  const creatorTenantId = normalizeTenantId(creator.tenantId);
  if (creatorTenantId !== normalizedCustomerTenant) {
    throw new ApiError(403, 'Cross-tenant store checkout is forbidden.');
  }

  const { orderItems, subtotalMinor } =
    await reserveOrderItemsAndComputeSubtotalMinor(
      session,
      creatorTenantId,
      creator._id,
      group.items
    );

  const itemsSum = orderItems.reduce((acc, it) => acc + it.itemSubtotal, 0);
  if (itemsSum !== subtotalMinor) {
    throw new ApiError(400, 'Cart items subtotal mismatch.');
  }

  const hasDiscount = discountAmountMinor > 0 && Boolean(couponRecord);
  const couponFundedBy = hasDiscount
    ? couponRecord.fundedBy || 'Platform'
    : 'Platform';
  const platformFundedAmount = !hasDiscount
    ? 0
    : couponFundedBy === 'Creator'
      ? 0
      : couponFundedBy === 'Shared'
        ? Math.floor(discountAmountMinor / 2)
        : discountAmountMinor;
  const creatorFundedAmount = hasDiscount
    ? discountAmountMinor - platformFundedAmount
    : 0;

  const financials = calculateChildOrderFinancialsMinor(
    subtotalMinor,
    discountAmountMinor,
    DELIVERY_CHARGES_MINOR,
    COMMISSION_BPS,
    platformFundedAmount
  );

  const orderNumber = `ORD-${crypto.randomBytes(6).toString('hex').toUpperCase()}-${index + 1}`;
  const isDbCouponForThisOrder =
    hasDiscount && Boolean(couponRecord?._id) && Boolean(redeemCouponOnThisOrder);
  const minOrderGapOnSplit =
    isDbCouponForThisOrder &&
    Number(couponRecord.minOrderAmount || 0) > subtotalMinor;

  const appliedCouponPayload = hasDiscount
    ? {
        ...(isDbCouponForThisOrder && !minOrderGapOnSplit
          ? { couponId: couponRecord._id }
          : {}),
        code: couponRecord.code,
        scope: couponRecord.scope || 'Platform',
        discountType: couponRecord.discountType,
        discountValue: couponRecord.discountValue,
        fundedBy: couponFundedBy,
        platformFundedAmount,
        creatorFundedAmount
      }
    : {};

  const orderPayload = {
    tenantId: creatorTenantId,
    orderNumber,
    checkoutGroupId,
    parentOrderId: primaryOrderId,
    isPrimaryChildOrder,
    creatorId: creator._id,
    customerId,
    cartItems: orderItems,
    shippingAddress: {
      fullName: customerName || address.fullName || 'Customer',
      title: address.title,
      street: address.street,
      city: address.city,
      country: 'PK',
      phone: address.phone
    },
    currency: 'PKR',
    subtotal: financials.subtotal,
    deliveryCharges: financials.deliveryCharges,
    discountAmount: financials.discountAmount,
    discountFundedBy: couponFundedBy,
    platformSubsidy: financials.platformSubsidy,
    platformCommission: financials.platformCommission,
    creatorEarnings: financials.creatorEarnings,
    totalAmount: financials.totalAmount,
    paymentMethod,
    paymentStatus: 'Pending',
    orderStatus: 'Pending',
    couponCode: hasDiscount ? couponRecord.code : undefined,
    couponId: isDbCouponForThisOrder ? couponRecord._id : undefined
  };

  if (typeof Order.createOrderWithCouponCheckout !== 'function') {
    throw new ApiError(
      500,
      'Order.createOrderWithCouponCheckout is not defined on Order model.'
    );
  }

  const res = await Order.createOrderWithCouponCheckout({
    tenantId: orderPayload.tenantId,
    orderData: {
      ...orderPayload,
      appliedCoupon: appliedCouponPayload
    },
    actorId: customerId,
    actorRole: 'Customer',
    session
  });

  const childOrderDoc =
    res?.order || (Array.isArray(res) ? res[0] : res);

  if (!childOrderDoc || !childOrderDoc._id) {
    throw new ApiError(500, 'Failed to create order via SaaS checkout.');
  }

  if (isDbCouponForThisOrder && minOrderGapOnSplit && Coupon?.redeemAtomically) {
    await Coupon.redeemAtomically({
      tenantId: creatorTenantId,
      couponId: couponRecord._id,
      customerId,
      orderId: childOrderDoc._id,
      discountAmount: discountAmountMinor,
      platformFundedAmount,
      creatorFundedAmount,
      session
    });
  }

  const persistedOrder = await Order.findById(childOrderDoc._id).session(session);
  if (
    persistedOrder &&
    isPrimaryChildOrder &&
    String(persistedOrder.parentOrderId) !== String(persistedOrder._id)
  ) {
    persistedOrder.parentOrderId = persistedOrder._id;
    await persistedOrder.save(session ? { session } : undefined);
  }

  if (paymentMethod === 'COD') {
    const balanceUpdate = await Creator.updateOne(
      { _id: creator._id, tenantId: creatorTenantId },
      { $inc: { pendingBalance: financials.creatorEarnings } },
      session ? { session, allowSensitiveUpdate: true } : { allowSensitiveUpdate: true }
    );
    if (balanceUpdate.modifiedCount !== 1) {
      throw new ApiError(409, 'Could not update creator pendingBalance.');
    }
  }

  await triggerOrderAlert({
    tenantId: creatorTenantId,
    customerId,
    creatorId: creator._id,
    title: `Order Placed (${persistedOrder.orderNumber})`,
    message: `Order ${persistedOrder.orderNumber} placed via ${paymentMethod} for ${persistedOrder.totalAmount} minor units.`,
    severity: 'INFO',
    dedupKey: `order-placed:${persistedOrder._id.toString()}`,
    metadata: {
      orderId: persistedOrder._id,
      orderNumber: persistedOrder.orderNumber,
      paymentMethod,
      totalAmount: persistedOrder.totalAmount
    },
    session
  });

  return persistedOrder || childOrderDoc;
}

async function createMultiVendorChildOrders(
  session,
  {
    customerId,
    customerTenantId = DEFAULT_TENANT_ID,
    customerName,
    address,
    creatorGroups,
    paymentMethod,
    couponCode
  }
) {
  const normalizedCustomerTenant = normalizeTenantId(customerTenantId);
  const sellerIds = creatorGroups.map((g) => g.creatorId);
  const activeCreators = await Creator.find({
    _id: { $in: sellerIds },
    isDeleted: false,
    isVerified: true,
    accountStatus: 'Active'
  })
    .select('_id tenantId')
    .session(session)
    .lean();

  if (activeCreators.length !== sellerIds.length) {
    throw new ApiError(404, 'One of the stores is unavailable.');
  }
  const hasCrossTenantSeller = activeCreators.some(
    (c) => normalizeTenantId(c.tenantId) !== normalizedCustomerTenant
  );
  if (hasCrossTenantSeller) {
    throw new ApiError(403, 'Cross-tenant checkout is forbidden.');
  }

  const { discountsByCreator, couponRecord, appliedCoupon } =
    await computeGroupDiscountsMinor(
      creatorGroups,
      couponCode,
      session,
      normalizedCustomerTenant
    );

  const checkoutGroupId =
    'GRP-' + crypto.randomBytes(10).toString('hex').toUpperCase();
  const createdOrders = [];
  let grandTotalAmountMinor = 0;
  let dbCouponRedeemed = false;

  for (let i = 0; i < creatorGroups.length; i++) {
    const isPrimary = i === 0;
    const primaryOrderId = isPrimary ? null : createdOrders[0]._id;
    const groupDiscountMinor =
      discountsByCreator.get(String(creatorGroups[i].creatorId)) || 0;
    const shouldRedeemHere =
      Boolean(couponRecord?._id) && groupDiscountMinor > 0 && !dbCouponRedeemed;

    const childOrder = await createSingleChildOrderViaSaaSModel(session, {
      checkoutGroupId,
      primaryOrderId,
      isPrimaryChildOrder: isPrimary,
      index: i,
      customerId,
      customerTenantId: normalizedCustomerTenant,
      customerName,
      address,
      group: creatorGroups[i],
      discountAmountMinor: groupDiscountMinor,
      couponRecord: groupDiscountMinor > 0 ? couponRecord : null,
      redeemCouponOnThisOrder: shouldRedeemHere,
      paymentMethod
    });

    if (shouldRedeemHere) {
      dbCouponRedeemed = true;
    }

    const nextTotal = grandTotalAmountMinor + Number(childOrder.totalAmount || 0);
    if (!Number.isSafeInteger(nextTotal)) {
      throw new ApiError(400, 'Total checkout amount is too large.');
    }
    grandTotalAmountMinor = nextTotal;
    createdOrders.push(childOrder);
  }

  return {
    checkoutGroupId,
    primaryOrder: createdOrders[0],
    childOrders: createdOrders,
    grandTotalAmountMinor,
    appliedCoupon
  };
}

async function reconcileOrderPaymentViaModel(
  session,
  order,
  {
    outcome,
    paymentReference,
    expectedAmountMinor = null,
    failureReason,
    actorId,
    req
  }
) {
  if (
    order.paymentStatus === 'Paid' ||
    order.paymentStatus === 'Refunded' ||
    order.paymentStatus === 'PartiallyRefunded' ||
    order.orderStatus === 'Cancelled'
  ) {
    return order;
  }

  const nextPaymentStatus =
    outcome === 'PAID'
      ? 'Paid'
      : outcome === 'PROCESSING'
        ? 'Processing'
        : 'Failed';

  const resolvedPaymentRef = paymentReference || order.paymentReference || '';
  const amountToVerify =
    Number.isSafeInteger(expectedAmountMinor) && expectedAmountMinor > 0
      ? expectedAmountMinor
      : Number(order.totalAmount) || 0;
  const computedGatewayEventId = resolvedPaymentRef
    ? `${order.paymentMethod}:${order._id.toString()}:${nextPaymentStatus}:${resolvedPaymentRef}`
    : `${order.paymentMethod}:${order._id.toString()}:${nextPaymentStatus}`;

  let updatedOrder = order;
  let isIdempotentReplay = false;
  if (typeof Order.reconcilePaymentCallback === 'function') {
    const res = await Order.reconcilePaymentCallback({
      tenantId: normalizeTenantId(order.tenantId),
      provider: order.paymentMethod,
      gatewayEventId: computedGatewayEventId,
      orderId: order._id,
      paymentStatus: nextPaymentStatus,
      paymentReference: resolvedPaymentRef,
      amountMinor: amountToVerify,
      expectedAmountMinor: amountToVerify,
      autoConfirmOnPaid: outcome === 'PAID',
      actorId: actorId || null,
      actorRole: actorId ? 'Customer' : 'System',
      note: failureReason || '',
      session
    });
    updatedOrder = res?.order || res || order;
    isIdempotentReplay = Boolean(res?.idempotentReplay);
  } else if (typeof Order.updatePaymentStatusAndReconcile === 'function') {
    const res = await Order.updatePaymentStatusAndReconcile(
      {
        tenantId: normalizeTenantId(order.tenantId),
        provider: order.paymentMethod,
        gatewayEventId: computedGatewayEventId,
        orderId: order._id,
        paymentStatus: nextPaymentStatus,
        paymentReference: resolvedPaymentRef,
        amountMinor: amountToVerify,
        expectedAmountMinor: amountToVerify,
        autoConfirmOnPaid: outcome === 'PAID',
        actorId: actorId || null,
        actorRole: actorId ? 'Customer' : 'System',
        note: failureReason || '',
        session
      },
      session ? { session } : undefined
    );
    updatedOrder = res?.order || res || order;
    isIdempotentReplay = Boolean(res?.idempotentReplay);
  } else {
    if (paymentReference) order.paymentReference = paymentReference;
    order.paymentStatus = nextPaymentStatus;
    if (outcome === 'PAID' && order.orderStatus === 'Pending') {
      order.orderStatus = 'Confirmed';
    }
    await order.save(session ? { session } : undefined);
    updatedOrder = order;
  }

  if (outcome === 'PAID' && !isIdempotentReplay) {
    const balanceUpdate = await Creator.updateOne(
      { _id: order.creatorId, tenantId: normalizeTenantId(order.tenantId) },
      { $inc: { pendingBalance: Number(order.creatorEarnings) || 0 } },
      session ? { session, allowSensitiveUpdate: true } : { allowSensitiveUpdate: true }
    );
    if (balanceUpdate.modifiedCount !== 1) {
      throw new ApiError(409, 'Failed to credit creator pendingBalance.');
    }

    await writeAudit(
      session,
      actorId || order.customerId,
      `${order.paymentMethod}_PAYMENT_PAID`,
      'Order',
      order._id,
      req,
      {
        tenantId: normalizeTenantId(order.tenantId),
        actorRole: actorId ? 'Customer' : 'System',
        actorModel: actorId ? 'Customer' : 'System',
        creatorId: order.creatorId,
        checkoutGroupId: order.checkoutGroupId,
        paymentReference: paymentReference || '',
        amountMinor: amountToVerify
      }
    );

    await triggerPaymentAlert({
      tenantId: normalizeTenantId(order.tenantId),
      customerId: order.customerId,
      creatorId: order.creatorId,
      title: `Payment Confirmed (${order.orderNumber})`,
      message: `Payment via ${order.paymentMethod} confirmed for order ${order.orderNumber} (${order.totalAmount} minor units).`,
      severity: 'INFO',
      dedupKey: `pay-paid:${order._id.toString()}:${resolvedPaymentRef}`,
      metadata: {
        orderId: order._id,
        orderNumber: order.orderNumber,
        paymentMethod: order.paymentMethod,
        paymentReference: resolvedPaymentRef,
        amountMinor: amountToVerify
      },
      session
    });
  } else if (outcome === 'PROCESSING') {
    await writeAudit(
      session,
      actorId || order.customerId,
      `${order.paymentMethod}_PAYMENT_PROCESSING`,
      'Order',
      order._id,
      req,
      {
        tenantId: normalizeTenantId(order.tenantId),
        actorRole: actorId ? 'Customer' : 'System',
        actorModel: actorId ? 'Customer' : 'System',
        creatorId: order.creatorId,
        checkoutGroupId: order.checkoutGroupId,
        paymentReference: paymentReference || '',
        reason: failureReason || ''
      }
    );

    await triggerPaymentAlert({
      tenantId: normalizeTenantId(order.tenantId),
      customerId: order.customerId,
      creatorId: order.creatorId,
      title: `Payment Processing (${order.orderNumber})`,
      message: `Payment via ${order.paymentMethod} is currently processing for order ${order.orderNumber}.`,
      severity: 'INFO',
      dedupKey: `pay-proc:${order._id.toString()}:${resolvedPaymentRef}`,
      metadata: {
        orderId: order._id,
        orderNumber: order.orderNumber,
        paymentMethod: order.paymentMethod,
        paymentReference: resolvedPaymentRef
      },
      session
    });
  } else {
    if (order.paymentMethod === 'COD') {
      await restoreStockAndReleasePending(session, order);
    } else {
      await restoreStockOnly(session, order);
    }
    if (updatedOrder.orderStatus !== 'Cancelled') {
      updatedOrder.orderStatus = 'Cancelled';
      updatedOrder.cancellationReason =
        failureReason || `${order.paymentMethod} payment failed.`;
      await updatedOrder.save(session ? { session } : undefined);
    }

    await writeAudit(
      session,
      actorId || order.customerId,
      `${order.paymentMethod}_PAYMENT_FAILED`,
      'Order',
      order._id,
      req,
      {
        tenantId: normalizeTenantId(order.tenantId),
        actorRole: actorId ? 'Customer' : 'System',
        actorModel: actorId ? 'Customer' : 'System',
        creatorId: order.creatorId,
        checkoutGroupId: order.checkoutGroupId,
        reason:
          updatedOrder.cancellationReason ||
          failureReason ||
          `${order.paymentMethod} payment failed.`
      }
    );

    await triggerPaymentAlert({
      tenantId: normalizeTenantId(order.tenantId),
      customerId: order.customerId,
      creatorId: order.creatorId,
      title: `Payment Failed (${order.orderNumber})`,
      message: `Payment via ${order.paymentMethod} failed for order ${order.orderNumber}: ${updatedOrder.cancellationReason}`,
      severity: 'HIGH',
      dedupKey: `pay-fail:${order._id.toString()}:${resolvedPaymentRef}`,
      metadata: {
        orderId: order._id,
        orderNumber: order.orderNumber,
        paymentMethod: order.paymentMethod,
        reason: updatedOrder.cancellationReason
      },
      session
    });
  }

  return updatedOrder;
}

async function settleCheckoutGroupPayment(
  session,
  {
    checkoutGroupId,
    fallbackOrderId,
    outcome,
    approved,
    paymentReference,
    expectedAmountMinor = null,
    failureReason,
    actorId,
    req
  }
) {
  const resolvedOutcome =
    outcome || (approved === true ? 'PAID' : approved === false ? 'FAILED' : 'FAILED');
  const query = checkoutGroupId ? { checkoutGroupId } : { _id: fallbackOrderId };
  const orders = await Order.find(query).session(session);
  if (!orders || orders.length === 0) {
    throw new ApiError(404, 'Orders not found during payment settlement.');
  }

  const groupTotalMinor = orders.reduce(
    (sum, o) => sum + (Number(o.totalAmount) || 0),
    0
  );

  if (
    resolvedOutcome === 'PAID' &&
    Number.isSafeInteger(expectedAmountMinor) &&
    expectedAmountMinor > 0 &&
    expectedAmountMinor !== groupTotalMinor
  ) {
    throw new ApiError(
      422,
      `Payment callback amount (${expectedAmountMinor}) does not match checkout group total (${groupTotalMinor}).`
    );
  }

  const results = [];
  for (const order of orders) {
    const settled = await reconcileOrderPaymentViaModel(session, order, {
      outcome: resolvedOutcome,
      paymentReference,
      expectedAmountMinor: Number(order.totalAmount) || 0,
      failureReason,
      actorId,
      req
    });
    results.push(settled);
  }

  return results;
}

async function cancelOrderViaSaaSModel(
  session,
  order,
  { reason, actorId, actorRole, req }
) {
  if (!['Pending', 'Confirmed'].includes(order.orderStatus)) {
    throw new ApiError(400, 'Order can no longer be cancelled.');
  }
  if (order.paymentStatus === 'Paid') {
    throw new ApiError(
      400,
      'Paid order must use refund endpoint before cancellation.'
    );
  }

  const cleanReason =
    typeof reason === 'string' && reason.trim()
      ? reason.trim().slice(0, 300)
      : `Cancelled by ${actorRole}`;

  if (order.paymentMethod === 'COD') {
    await restoreStockAndReleasePending(session, order);
  } else {
    await restoreStockOnly(session, order);
  }

  if (typeof Order.cancelAndReverseCoupon === 'function') {
    await Order.cancelAndReverseCoupon({
      tenantId: normalizeTenantId(order.tenantId),
      orderId: order._id,
      reason: cleanReason,
      actorId,
      actorRole,
      session
    });
  } else if (typeof order.cancelAndReverseCoupon === 'function') {
    await order.cancelAndReverseCoupon({
      reason: cleanReason,
      actorId,
      actorRole,
      session
    });
  } else {
    order.orderStatus = 'Cancelled';
    order.cancellationReason = cleanReason;
    await order.save(session ? { session } : undefined);
  }

  const refreshed = await Order.findById(order._id).session(session);

  await writeAudit(
    session,
    actorId,
    `${String(actorRole || 'System').toUpperCase()}_CANCEL_ORDER`,
    'Order',
    order._id,
    req,
    {
      tenantId: normalizeTenantId(order.tenantId),
      actorRole,
      actorModel: actorRole === 'Customer' ? 'Customer' : 'Creator',
      creatorId: order.creatorId,
      checkoutGroupId: order.checkoutGroupId || '',
      cancellationReason: cleanReason
    }
  );

  await triggerOrderAlert({
    tenantId: normalizeTenantId(order.tenantId),
    customerId: order.customerId,
    creatorId: order.creatorId,
    title: `Order Cancelled (${order.orderNumber})`,
    message: `Order ${order.orderNumber} was cancelled (${actorRole}). Reason: ${cleanReason}`,
    severity: 'WARNING',
    dedupKey: `order-cancel:${order._id.toString()}`,
    metadata: {
      orderId: order._id,
      orderNumber: order.orderNumber,
      actorRole,
      reason: cleanReason
    },
    session
  });

  return refreshed || order;
}

function getOrderRefundedMinor(order) {
  return Number(order?.refundAmount) || 0;
}

function computeRefundDeltaMinor(
  order,
  {
    retainDelivery = RETAIN_DELIVERY_ON_PRE_DELIVERY_REFUND,
    requestedRefundAmountMinor = null
  } = {}
) {
  const existingRefunded = getOrderRefundedMinor(order);
  const orderTotal = Number(order.totalAmount) || 0;
  const orderDelivery = Number(order.deliveryCharges) || 0;
  const maxRefundableBase = Math.max(
    0,
    orderTotal - (retainDelivery ? orderDelivery : 0)
  );
  const remainingRefundable = Math.max(0, maxRefundableBase - existingRefunded);

  let refundDeltaMinor = remainingRefundable;
  if (
    requestedRefundAmountMinor !== null &&
    requestedRefundAmountMinor !== undefined
  ) {
    if (
      !Number.isSafeInteger(requestedRefundAmountMinor) ||
      requestedRefundAmountMinor <= 0
    ) {
      throw new ApiError(400, 'Refund amount must be a positive minor-unit integer.');
    }
    if (requestedRefundAmountMinor > remainingRefundable) {
      throw new ApiError(
        400,
        `Requested refund (${requestedRefundAmountMinor}) exceeds remaining refundable amount (${remainingRefundable}).`
      );
    }
    refundDeltaMinor = requestedRefundAmountMinor;
  }

  const cumulativeRefundedAmount = existingRefunded + refundDeltaMinor;
  const isFullRefund = cumulativeRefundedAmount >= maxRefundableBase;

  const discountedSubtotal = Math.max(
    0,
    (Number(order.subtotal) || 0) - (Number(order.discountAmount) || 0)
  );
  const ratio =
    discountedSubtotal > 0
      ? Math.min(1, refundDeltaMinor / discountedSubtotal)
      : 1;

  const clawbackDeltaMinor = isFullRefund
    ? Math.max(0, (Number(order.creatorEarnings) || 0) - (Number(order.clawbackAmount) || 0))
    : Math.min(
        Number(order.creatorEarnings) || 0,
        Math.round((Number(order.creatorEarnings) || 0) * ratio)
      );

  const commissionReversalDeltaMinor = isFullRefund
    ? Math.max(
        0,
        (Number(order.platformCommission) || 0) -
          (Number(order.reversedCommission) || 0)
      )
    : Math.min(
        Number(order.platformCommission) || 0,
        Math.round((Number(order.platformCommission) || 0) * ratio)
      );

  return {
    refundDeltaMinor,
    cumulativeRefundedAmount,
    isFullRefund,
    clawbackDeltaMinor,
    commissionReversalDeltaMinor
  };
}

async function applyRefundAndClawbackViaSaaSModel(
  session,
  order,
  {
    refundDelta,
    gatewayRefundRef,
    reason,
    actorId,
    actorRole,
    req,
    allowBalanceDeficitHold = true
  }
) {
  const orderTenantId = normalizeTenantId(order.tenantId);
  const wasAlreadyFullyRefunded = order.paymentStatus === 'Refunded';
  let refundRes = null;

  if (typeof Order.recordRefundAndClawback === 'function') {
    refundRes = await Order.recordRefundAndClawback({
      tenantId: orderTenantId,
      orderId: order._id,
      additionalRefundAmount: refundDelta.refundDeltaMinor,
      refundReference: gatewayRefundRef || '',
      actorId: actorId || null,
      actorRole: actorRole || 'SuperAdmin',
      note: reason,
      session
    });
    if (refundRes?.idempotentReplay) {
      return refundRes.order || order;
    }
  } else if (typeof order.recordRefundAndClawback === 'function') {
    refundRes = await order.recordRefundAndClawback({
      tenantId: orderTenantId,
      orderId: order._id,
      additionalRefundAmount: refundDelta.refundDeltaMinor,
      refundReference: gatewayRefundRef || '',
      actorId: actorId || null,
      actorRole: actorRole || 'SuperAdmin',
      note: reason,
      session
    });
    if (refundRes?.idempotentReplay) {
      return refundRes.order || order;
    }
  } else {
    if (
      gatewayRefundRef &&
      ((order.lastRefundReference && order.lastRefundReference === gatewayRefundRef) ||
        (Array.isArray(order.refundReferences) &&
          order.refundReferences.includes(gatewayRefundRef)))
    ) {
      return order;
    }
    order.refundAmount = refundDelta.cumulativeRefundedAmount;
    order.clawbackAmount =
      (Number(order.clawbackAmount) || 0) + refundDelta.clawbackDeltaMinor;
    order.reversedCommission =
      (Number(order.reversedCommission) || 0) +
      refundDelta.commissionReversalDeltaMinor;
    order.netCreatorEarnings = Math.max(
      0,
      (Number(order.creatorEarnings) || 0) - (Number(order.clawbackAmount) || 0)
    );
    order.netPlatformCommission = Math.max(
      0,
      (Number(order.platformCommission) || 0) -
        (Number(order.reversedCommission) || 0)
    );
    if (refundDelta.isFullRefund) {
      order.paymentStatus = 'Refunded';
      order.orderStatus = 'Cancelled';
      order.cancellationReason = `Refunded: ${reason}`;
    } else {
      order.paymentStatus = 'PartiallyRefunded';
    }
    if (gatewayRefundRef) {
      order.lastRefundReference = gatewayRefundRef;
      order.refundReferences = Array.isArray(order.refundReferences)
        ? [...order.refundReferences, gatewayRefundRef]
        : [gatewayRefundRef];
    }
    await order.save(session ? { session } : undefined);
  }

  await clawbackCreatorEarningsForRefund(session, order, {
    clawbackAmountMinor: refundDelta.clawbackDeltaMinor,
    allowBalanceDeficitHold
  });

  if (refundDelta.isFullRefund && !wasAlreadyFullyRefunded) {
    await restoreStockOnly(session, order);
  }

  const updatedOrder = await Order.findById(order._id).session(session);

  await writeAudit(
    session,
    actorId || null,
    refundDelta.isFullRefund ? 'REFUND_ORDER' : 'PARTIAL_REFUND_ORDER',
    'Order',
    order._id,
    req,
    {
      tenantId: orderTenantId,
      actorRole: actorRole || 'SuperAdmin',
      actorModel: actorId ? 'Creator' : 'System',
      creatorId: order.creatorId,
      checkoutGroupId: order.checkoutGroupId || '',
      paymentMethod: order.paymentMethod,
      refundReference: gatewayRefundRef || '',
      refundDelta,
      reason
    }
  );

  await triggerRefundAlert({
    tenantId: orderTenantId,
    customerId: order.customerId,
    creatorId: order.creatorId,
    title: `${refundDelta.isFullRefund ? 'Full' : 'Partial'} Refund Issued (${order.orderNumber})`,
    message: `Refund of ${refundDelta.refundDeltaMinor} minor units processed for order ${order.orderNumber}. Reason: ${reason}`,
    severity: 'WARNING',
    dedupKey: `refund:${order._id.toString()}:${gatewayRefundRef || refundDelta.cumulativeRefundedAmount}`,
    metadata: {
      orderId: order._id,
      orderNumber: order.orderNumber,
      refundDelta,
      gatewayRefundRef,
      reason
    },
    session
  });

  return updatedOrder || order;
}

async function restoreStockOnly(session, order) {
  for (const item of order.cartItems) {
    const product = await Product.findOne({
      _id: item.productId,
      tenantId: normalizeTenantId(order.tenantId),
      creatorId: order.creatorId
    })
      .setOptions({ includeDeleted: true })
      .session(session);
    if (!product) {
      throw new ApiError(409, 'Product missing; manual review required.');
    }
    if (item.variantId) {
      const variant = product.variants.id(item.variantId);
      if (!variant) {
        throw new ApiError(409, 'Variant missing; manual review required.');
      }
      variant.stock += item.quantity;
    } else {
      product.stock += item.quantity;
    }
    await product.save(session ? { session } : undefined);
  }
}

async function restoreStockAndReleasePending(session, order) {
  await restoreStockOnly(session, order);
  const pendingToRelease = Number(order.creatorEarnings) || 0;

  const balanceUpdate = await Creator.updateOne(
    {
      _id: order.creatorId,
      tenantId: normalizeTenantId(order.tenantId),
      pendingBalance: { $gte: pendingToRelease }
    },
    { $inc: { pendingBalance: -pendingToRelease } },
    session ? { session, allowSensitiveUpdate: true } : { allowSensitiveUpdate: true }
  );
  if (balanceUpdate.modifiedCount !== 1) {
    throw new ApiError(409, 'Creator balance reconciliation failed.');
  }
}

async function clawbackCreatorEarningsForRefund(
  session,
  order,
  { clawbackAmountMinor = null, allowBalanceDeficitHold = false } = {}
) {
  const amount =
    clawbackAmountMinor !== null && clawbackAmountMinor !== undefined
      ? clawbackAmountMinor
      : Number(order.creatorEarnings) || 0;
  if (!Number.isSafeInteger(amount) || amount < 0) {
    throw new ApiError(400, 'Invalid creator earnings amount.');
  }
  if (amount === 0) {
    return;
  }

  const orderTenantId = normalizeTenantId(order.tenantId);
  const creator = await Creator.findOne({
    _id: order.creatorId,
    tenantId: orderTenantId
  }).session(session);
  if (!creator) {
    throw new ApiError(404, 'Creator not found during refund balance clawback.');
  }

  const pendingBal = Number(creator.pendingBalance) || 0;
  const earningsBal = Number(creator.earningsBalance) || 0;

  const fromPending = Math.min(pendingBal, amount);
  const desiredFromEarnings = amount - fromPending;
  const availableFromEarnings = Math.min(earningsBal, desiredFromEarnings);
  const uncoveredDeficit = Math.max(0, desiredFromEarnings - availableFromEarnings);

  if (uncoveredDeficit > 0 && !allowBalanceDeficitHold) {
    throw new ApiError(
      409,
      'Insufficient available creator balance to cover refund clawback.'
    );
  }

  const filter = {
    _id: creator._id,
    tenantId: orderTenantId,
    pendingBalance: { $gte: fromPending },
    earningsBalance: { $gte: availableFromEarnings }
  };
  const inc = {};
  if (fromPending > 0) inc.pendingBalance = -fromPending;
  if (availableFromEarnings > 0) inc.earningsBalance = -availableFromEarnings;
  if (uncoveredDeficit > 0) {
    inc.refundHoldBalance = uncoveredDeficit;
  }

  const updated = await Creator.updateOne(
    filter,
    { $inc: inc },
    session ? { session, allowSensitiveUpdate: true } : { allowSensitiveUpdate: true }
  );
  if (updated.modifiedCount !== 1) {
    throw new ApiError(
      409,
      'Concurrent balance change prevented safe refund clawback.'
    );
  }
}

async function applyOrderStatusTransition(
  session,
  order,
  nextStatus,
  options,
  actorId,
  actorRole,
  req
) {
  const { codCollected, trackingNumber, cancellationReason } = options || {};
  const transitions = {
    Pending: ['Confirmed', 'Cancelled'],
    Confirmed: ['Dispatched', 'Cancelled'],
    Dispatched: ['Shipped'],
    Shipped: ['Delivered'],
    Delivered: [],
    Cancelled: []
  };

  const allowed = transitions[order.orderStatus] || [];
  if (!allowed.includes(nextStatus)) {
    throw new ApiError(
      400,
      `Cannot transition order from ${order.orderStatus} to ${nextStatus}.`
    );
  }

  if (trackingNumber !== undefined) {
    if (typeof trackingNumber !== 'string' || trackingNumber.trim().length > 100) {
      throw new ApiError(400, 'Invalid tracking number.');
    }
    order.trackingNumber = trackingNumber.trim();
  }

  if (nextStatus === 'Cancelled') {
    return cancelOrderViaSaaSModel(session, order, {
      reason: cancellationReason,
      actorId,
      actorRole,
      req
    });
  }

  if (
    codCollected === true &&
    (nextStatus !== 'Delivered' || order.paymentMethod !== 'COD')
  ) {
    throw new ApiError(
      400,
      'COD collection can only be confirmed on delivery for COD orders.'
    );
  }

  const earningsToSettle = Number(order.creatorEarnings) || 0;
  const orderTenantId = normalizeTenantId(order.tenantId);

  if (nextStatus === 'Delivered') {
    if (order.paymentMethod === 'COD') {
      if (codCollected !== true) {
        throw new ApiError(
          400,
          'Confirm COD collection before delivery completion.'
        );
      }
      if (order.paymentStatus !== 'Pending') {
        throw new ApiError(409, 'COD order payment is already processed.');
      }
      order.paymentStatus = 'Paid';
    } else if (order.paymentStatus !== 'Paid') {
      throw new ApiError(400, 'Online payment is not yet settled.');
    }

    const balanceResult = await Creator.updateOne(
      {
        _id: order.creatorId,
        tenantId: orderTenantId,
        pendingBalance: { $gte: earningsToSettle }
      },
      {
        $inc: {
          pendingBalance: -earningsToSettle,
          earningsBalance: earningsToSettle
        }
      },
      session ? { session, allowSensitiveUpdate: true } : { allowSensitiveUpdate: true }
    );
    if (balanceResult.modifiedCount !== 1) {
      throw new ApiError(409, 'Creator balance reconciliation failed.');
    }
  }

  const previousStatus = order.orderStatus;
  order.orderStatus = nextStatus;
  try {
    await order.save(session ? { session } : undefined);
  } catch (saveErr) {
    if (!session && nextStatus === 'Delivered' && earningsToSettle > 0) {
      await Creator.updateOne(
        {
          _id: order.creatorId,
          tenantId: orderTenantId,
          earningsBalance: { $gte: earningsToSettle }
        },
        {
          $inc: {
            pendingBalance: earningsToSettle,
            earningsBalance: -earningsToSettle
          }
        },
        { allowSensitiveUpdate: true }
      ).catch(() => {});
    }
    throw saveErr;
  }

  await writeAudit(
    session,
    actorId,
    'UPDATE_ORDER_STATUS',
    'Order',
    order._id,
    req,
    {
      tenantId: normalizeTenantId(order.tenantId),
      actorRole,
      actorModel: 'Creator',
      creatorId: order.creatorId,
      previousStatus,
      orderStatus: nextStatus,
      codCollected: codCollected === true
    }
  );

  await triggerOrderAlert({
    tenantId: normalizeTenantId(order.tenantId),
    customerId: order.customerId,
    creatorId: order.creatorId,
    title: `Order ${nextStatus} (${order.orderNumber})`,
    message: `Order ${order.orderNumber} status updated from ${previousStatus} to ${nextStatus}.${order.trackingNumber ? ` Tracking: ${order.trackingNumber}` : ''}`,
    severity: 'INFO',
    dedupKey: `order-status:${order._id.toString()}:${nextStatus}`,
    metadata: {
      orderId: order._id,
      orderNumber: order.orderNumber,
      previousStatus,
      orderStatus: nextStatus,
      trackingNumber: order.trackingNumber || ''
    },
    session
  });

  return order;
}

/**
 * SuperAdmin کے اختیار - صرف SuperAdmin کے پاس ہوں گے
 */
function AdminRoleGuard(allowedRoles = ['SUPER_ADMIN']) {
  const normalizedAllowed = new Set(
    (Array.isArray(allowedRoles) ? allowedRoles : [allowedRoles])
      .map((r) => normalizeCreatorRole(r))
      .filter(Boolean)
  );

  return (req, res, next) => {
    try {
      const canonicalRole = normalizeCreatorRole(req.creatorRole);
      if (!req.creatorRole) {
        return next(new ApiError(401, 'Authentication required.'));
      }
      if (canonicalRole === 'SUPER_ADMIN') {
        return next();
      }
      if (!canonicalRole || !normalizedAllowed.has(canonicalRole)) {
        triggerUnauthorizedAccessAlert({
          tenantId: req.creator?.tenantId || null,
          actorId: req.creatorId || null,
          actorRole: req.creatorRole || 'Unknown',
          path: req.originalUrl,
          method: req.method,
          ipAddress: req.ip,
          reason: 'SuperAdmin role required'
        }).catch(() => {});
        return next(
          new ApiError(
            403,
            'Access denied: this action is restricted to SuperAdmin only.'
          )
        );
      }
      return next();
    } catch (error) {
      next(error);
    }
  };
}

const SuperAdminOnlyGuard = AdminRoleGuard(['SUPER_ADMIN']);

function authenticateCreator(allowedRoles = ['CREATOR', 'ADMIN', 'SUPER_ADMIN']) {
  const normalizedAllowed = new Set(
    (Array.isArray(allowedRoles) ? allowedRoles : [allowedRoles])
      .map((r) => normalizeCreatorRole(r))
      .filter(Boolean)
  );

  return async (req, res, next) => {
    try {
      const header = req.headers.authorization;
      if (!header || !header.startsWith('Bearer ')) {
        throw new ApiError(401, 'Authentication token required.');
      }
      const decoded = verifyAuthToken(header.substring(7).trim());
      if (!decoded.creatorId) {
        throw new ApiError(401, 'Invalid creator token.');
      }
      const creator = await Creator.findById(decoded.creatorId);
      if (!creator || creator.isDeleted) {
        throw new ApiError(401, 'Account not found.');
      }
      if (creator.accountStatus !== 'Active') {
        throw new ApiError(403, 'Account is suspended.');
      }
      const canonicalCreatorRole = normalizeCreatorRole(creator.role);
      if (!canonicalCreatorRole || !normalizedAllowed.has(canonicalCreatorRole)) {
        await triggerUnauthorizedAccessAlert({
          tenantId: creator.tenantId,
          actorId: creator._id,
          actorRole: creator.role,
          path: req.originalUrl,
          method: req.method,
          ipAddress: req.ip,
          reason: `Role ${creator.role} not in [${Array.from(normalizedAllowed).join(', ')}]`
        });
        throw new ApiError(403, 'Insufficient permissions.');
      }
      if (!creator.isVerified) {
        throw new ApiError(403, 'Account is awaiting verification.');
      }
      if (
        !Number.isSafeInteger(decoded.tokenVersion) ||
        decoded.tokenVersion !== creator.tokenVersion
      ) {
        throw new ApiError(401, 'Session revoked. Login again.');
      }

      if (isCreatorRole(canonicalCreatorRole)) {
        await enforceSubscriptionExpiryAndNotify(creator);
      }

      req.creator = creator;
      req.creatorId = creator._id;
      req.creatorRole = canonicalCreatorRole;
      next();
    } catch (error) {
      next(error);
    }
  };
}

async function authenticateCustomer(req, res, next) {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      throw new ApiError(401, 'Authentication token required.');
    }
    const decoded = verifyAuthToken(header.substring(7).trim());
    if (!decoded.customerId) {
      throw new ApiError(401, 'Invalid customer token.');
    }
    const customer = await Customer.findById(decoded.customerId);
    if (!customer || customer.isDeleted) {
      throw new ApiError(401, 'Customer account not found.');
    }
    if (customer.accountStatus !== 'Active') {
      throw new ApiError(403, 'Customer account is suspended.');
    }
    if (
      !Number.isSafeInteger(decoded.tokenVersion) ||
      decoded.tokenVersion !== customer.tokenVersion
    ) {
      throw new ApiError(401, 'Session revoked. Login again.');
    }
    req.customer = customer;
    req.customerId = customer._id;
    next();
  } catch (error) {
    next(error);
  }
}

async function resolveAuthenticatedActorFromBearer(req) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    throw new ApiError(401, 'Authentication token required.');
  }
  const decoded = verifyAuthToken(header.substring(7).trim());

  if (decoded.creatorId) {
    const creator = await Creator.findById(decoded.creatorId);
    if (!creator || creator.isDeleted) {
      throw new ApiError(401, 'Creator account unavailable.');
    }
    if (creator.accountStatus !== 'Active') {
      throw new ApiError(403, 'Account is suspended.');
    }
    if (!creator.isVerified) {
      throw new ApiError(403, 'Account is awaiting verification.');
    }
    if (
      !Number.isSafeInteger(decoded.tokenVersion) ||
      decoded.tokenVersion !== creator.tokenVersion
    ) {
      throw new ApiError(401, 'Session revoked. Login again.');
    }
    const role = normalizeCreatorRole(creator.role);
    return {
      type: 'Creator',
      doc: creator,
      actorId: creator._id,
      role,
      tenantId: normalizeTenantId(creator.tenantId)
    };
  }

  if (decoded.customerId) {
    const customer = await Customer.findById(decoded.customerId);
    if (!customer || customer.isDeleted) {
      throw new ApiError(401, 'Customer account unavailable.');
    }
    if (customer.accountStatus !== 'Active') {
      throw new ApiError(403, 'Customer account is suspended.');
    }
    if (
      !Number.isSafeInteger(decoded.tokenVersion) ||
      decoded.tokenVersion !== customer.tokenVersion
    ) {
      throw new ApiError(401, 'Session revoked. Login again.');
    }
    return {
      type: 'Customer',
      doc: customer,
      actorId: customer._id,
      role: 'CUSTOMER',
      tenantId: normalizeTenantId(customer.tenantId)
    };
  }

  throw new ApiError(401, 'Invalid token payload.');
}

// ==================================================
// PART 4: EXPRESS APP, ROUTES & SERVER LIFECYCLE
// ==================================================

const app = express();
app.use(express.static('public'));

app.disable('x-powered-by');
if (NODE_ENV === 'production') {
  app.set('trust proxy', TRUST_PROXY_HOPS);
}

const cspDefaultDirectives = helmet.contentSecurityPolicy.getDefaultDirectives();
if (NODE_ENV === 'production') {
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          ...cspDefaultDirectives,
          'img-src': ["'self'", 'data:', 'https:']
        }
      }
    })
  );
} else {
  const aiStudioPreviewOrigin =
    process.env.AI_STUDIO_PREVIEW_ORIGIN || 'https://aistudio.google.com';
  const devDirectives = {
    ...cspDefaultDirectives,
    'img-src': ["'self'", 'data:', 'https:'],
    'frame-ancestors': ["'self'", aiStudioPreviewOrigin]
  };
  delete devDirectives['upgrade-insecure-requests'];
  app.use(
    helmet({
      xFrameOptions: false,
      contentSecurityPolicy: {
        directives: devDirectives
      }
    })
  );
}

app.use(
  cors((req, callback) => {
    const origin = req.headers.origin;
    if (!origin) {
      return callback(null, { origin: true, credentials: true });
    }
    if (ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, { origin: true, credentials: true });
    }
    try {
      const parsedOrigin = new URL(origin);
      const reqHost = String(
        req.headers['x-forwarded-host'] || req.headers.host || ''
      )
        .split(',')[0]
        .trim()
        .toLowerCase();
      const reqProto = String(
        req.headers['x-forwarded-proto'] || req.protocol || ''
      )
        .split(',')[0]
        .trim()
        .toLowerCase();
      const originProto = parsedOrigin.protocol.replace(/:$/, '').toLowerCase();
      if (
        reqHost &&
        parsedOrigin.host.toLowerCase() === reqHost &&
        (!reqProto || originProto === reqProto)
      ) {
        return callback(null, { origin: true, credentials: true });
      }
    } catch {
      // Malformed Origin header falls through to rejection
    }
    return callback(new ApiError(403, 'Origin not allowed.'));
  })
);

if (NODE_ENV === 'production' && ENFORCE_HTTPS_IN_PROD) {
  app.use((req, res, next) => {
    const proto = req.headers['x-forwarded-proto'];
    if (typeof proto === 'string' && proto.split(',')[0].trim() !== 'https') {
      return next(new ApiError(426, 'HTTPS is required in production.'));
    }
    next();
  });
}

const globalLimiter = rateLimit({
  windowMs: GLOBAL_RATE_LIMIT_WINDOW_MS,
  limit: GLOBAL_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false
});
const authLimiter = rateLimit({
  windowMs: GLOBAL_RATE_LIMIT_WINDOW_MS,
  limit: AUTH_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Try later.' }
});
const checkoutLimiter = rateLimit({
  windowMs: GLOBAL_RATE_LIMIT_WINDOW_MS,
  limit: CHECKOUT_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many checkout requests. Try later.' }
});
const webhookLimiter = rateLimit({
  windowMs: GLOBAL_RATE_LIMIT_WINDOW_MS,
  limit: WEBHOOK_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false
});

// --- Sub-Part 4.1: Stripe Webhook ---

app.post(
  '/api/webhooks/stripe',
  webhookLimiter,
  express.raw({ type: 'application/json', limit: '256kb' }),
  async (req, res, next) => {
    let claimedEventId = '';
    try {
      if (!STRIPE_WEBHOOK_SECRET) {
        throw new ApiError(503, 'Stripe webhook is not configured.');
      }
      const sigHeader = req.headers['stripe-signature'];
      if (typeof sigHeader !== 'string' || !sigHeader.trim()) {
        throw new ApiError(400, 'Missing Stripe signature header.');
      }
      if (!Buffer.isBuffer(req.body)) {
        throw new ApiError(400, 'Invalid raw webhook payload.');
      }

      verifyStripeWebhookSignature(req.body, sigHeader, STRIPE_WEBHOOK_SECRET);

      let event;
      try {
        event = JSON.parse(req.body.toString('utf8'));
      } catch {
        throw new ApiError(400, 'Invalid webhook JSON.');
      }

      if (
        !event ||
        typeof event.type !== 'string' ||
        !event.data ||
        !event.data.object
      ) {
        throw new ApiError(400, 'Malformed Stripe event.');
      }

      const effectiveEventId =
        typeof event.id === 'string' && event.id.trim()
          ? event.id.trim()
          : crypto
              .createHash('sha256')
              .update(req.body)
              .digest('hex');

      const idemp = await claimWebhookEventIdempotency(
        'STRIPE',
        effectiveEventId,
        { type: event.type, id: effectiveEventId }
      );
      if (idemp.alreadyProcessed) {
        return res.json({ received: true, duplicate: true });
      }
      claimedEventId = effectiveEventId;

      const obj = event.data.object;

      if (event.type === 'refund.created' || event.type === 'refund.updated') {
        const rawPaymentIntentId =
          typeof obj.payment_intent === 'string' ? obj.payment_intent.trim() : '';
        const rawMetaOrderId =
          typeof obj.metadata?.orderId === 'string'
            ? obj.metadata.orderId.trim()
            : '';
        const rawMetaTenantId =
          typeof obj.metadata?.tenantId === 'string' && obj.metadata.tenantId.trim()
            ? normalizeTenantId(obj.metadata.tenantId)
            : '';

        let order = null;
        if (rawMetaOrderId) {
          if (!validObjectId(rawMetaOrderId)) {
            await markWebhookEventCompleted('STRIPE', claimedEventId);
            return res.json({
              received: true,
              ignored: 'invalid_refund_order_metadata'
            });
          }

          const candidateOrder = await Order.findById(rawMetaOrderId);
          if (!candidateOrder) {
            await markWebhookEventCompleted('STRIPE', claimedEventId);
            return res.json({
              received: true,
              ignored: 'refund_order_not_found'
            });
          }

          const orderTenantId = normalizeTenantId(candidateOrder.tenantId);
          if (rawMetaTenantId && orderTenantId !== rawMetaTenantId) {
            await triggerSecurityAlert({
              tenantId: orderTenantId,
              title: 'Cross-Tenant Stripe Refund Rejected',
              message: `Stripe refund webhook metadata tenantId (${rawMetaTenantId}) does not match order ${candidateOrder._id.toString()} tenant (${orderTenantId}).`,
              dedupKey: `stripe-refund-cross-tenant:${candidateOrder._id.toString()}:${rawMetaTenantId}`,
              metadata: {
                orderId: candidateOrder._id.toString(),
                metadataTenantId: rawMetaTenantId,
                orderTenantId,
                paymentIntentId: rawPaymentIntentId
              }
            });
            throw new ApiError(403, 'Cross-tenant refund metadata rejected.');
          }

          if (
            rawPaymentIntentId &&
            candidateOrder.paymentReference &&
            String(candidateOrder.paymentReference).trim() !== rawPaymentIntentId
          ) {
            await triggerSecurityAlert({
              tenantId: orderTenantId,
              title: 'Stripe Refund Payment Intent Mismatch',
              message: `Stripe refund webhook payment_intent (${rawPaymentIntentId}) does not match order ${candidateOrder._id.toString()} paymentReference.`,
              dedupKey: `stripe-refund-pi-mismatch:${candidateOrder._id.toString()}:${rawPaymentIntentId}`,
              metadata: {
                orderId: candidateOrder._id.toString(),
                paymentIntentId: rawPaymentIntentId
              }
            });
            throw new ApiError(
              403,
              'Refund payment intent does not match target order.'
            );
          }

          order = candidateOrder;
        } else if (rawPaymentIntentId) {
          const fallbackQuery = Order.find({
            paymentReference: rawPaymentIntentId
          });
          const candidates = Array.isArray(fallbackQuery)
            ? fallbackQuery.slice(0, 2)
            : typeof fallbackQuery?.limit === 'function'
              ? await fallbackQuery.limit(2)
              : await fallbackQuery;

          if (Array.isArray(candidates) && candidates.length > 1) {
            await triggerWebhookFailureAlert({
              provider: 'STRIPE',
              eventId: claimedEventId,
              reason: `Ambiguous multi-vendor Stripe refund webhook missing metadata.orderId for payment_intent ${rawPaymentIntentId}.`
            });
            await markWebhookEventCompleted('STRIPE', claimedEventId);
            return res.json({
              received: true,
              ignored: 'ambiguous_multi_vendor_refund'
            });
          }

          if (Array.isArray(candidates) && candidates.length === 1) {
            const candidateOrder = candidates[0];
            const orderTenantId = normalizeTenantId(candidateOrder.tenantId);
            if (rawMetaTenantId && orderTenantId !== rawMetaTenantId) {
              await triggerSecurityAlert({
                tenantId: orderTenantId,
                title: 'Cross-Tenant Stripe Refund Rejected',
                message: `Stripe refund webhook metadata tenantId (${rawMetaTenantId}) does not match order ${candidateOrder._id.toString()} tenant (${orderTenantId}).`,
                dedupKey: `stripe-refund-cross-tenant:${candidateOrder._id.toString()}:${rawMetaTenantId}`,
                metadata: {
                  orderId: candidateOrder._id.toString(),
                  metadataTenantId: rawMetaTenantId,
                  orderTenantId,
                  paymentIntentId: rawPaymentIntentId
                }
              });
              throw new ApiError(403, 'Cross-tenant refund metadata rejected.');
            }
            order = candidateOrder;
          }
        }

        if (order && obj.status === 'succeeded') {
          const resolvedTenantId = normalizeTenantId(order.tenantId);
          const rawMinor = Number(obj.amount);
          const refundedMinor = Number.isSafeInteger(rawMinor)
            ? Math.round(rawMinor / STRIPE_AMOUNT_MULTIPLIER)
            : 0;
          const refundRef = String(obj.id || effectiveEventId || '').trim();
          const alreadyTrackedOnSnapshot =
            Boolean(refundRef) &&
            ((order.lastRefundReference && order.lastRefundReference === refundRef) ||
              (Array.isArray(order.refundReferences) &&
                order.refundReferences.includes(refundRef)));

          if (refundedMinor > 0 && !alreadyTrackedOnSnapshot) {
            const webhookLockToken = `wh_${crypto.randomBytes(12).toString('hex')}`;
            const staleBefore = new Date(Date.now() - 5 * 60 * 1000);
            const lockedSnapshot = await Order.findOneAndUpdate(
              {
                _id: order._id,
                tenantId: resolvedTenantId,
                $or: [
                  { refundInProgress: { $ne: true } },
                  { refundLockedAt: { $lt: staleBefore } }
                ]
              },
              {
                $set: {
                  refundInProgress: true,
                  refundLockToken: webhookLockToken,
                  refundLockedAt: new Date()
                }
              },
              { new: true }
            ).lean();

            if (!lockedSnapshot) {
              if (claimedEventId) {
                await releaseWebhookEventIdempotency('STRIPE', claimedEventId);
                claimedEventId = '';
              }
              throw new ApiError(
                409,
                'Another refund request is already in progress for this order.'
              );
            }

            try {
              await withTransaction(async (session) => {
                const freshOrder = await Order.findById(order._id).session(session);
                if (
                  !freshOrder ||
                  normalizeTenantId(freshOrder.tenantId) !== resolvedTenantId ||
                  freshOrder.paymentStatus === 'Refunded'
                ) {
                  return;
                }
                const existingRefs = Array.isArray(freshOrder.refundReferences)
                  ? freshOrder.refundReferences
                  : [];
                if (
                  refundRef &&
                  ((freshOrder.lastRefundReference &&
                    freshOrder.lastRefundReference === refundRef) ||
                    existingRefs.includes(refundRef))
                ) {
                  return;
                }
                if (SettlementLedger && refundRef) {
                  const ledgerQuery = SettlementLedger.findOne({
                    tenantId: resolvedTenantId,
                    orderId: freshOrder._id,
                    idempotencyKey: `refund:${freshOrder._id.toString()}:${refundRef}:customer-refund`
                  });
                  if (session) ledgerQuery.session(session);
                  if (await ledgerQuery) {
                    return;
                  }
                }

                const existingRefunded = getOrderRefundedMinor(freshOrder);
                const maxRefundableBase = Math.max(
                  0,
                  (Number(freshOrder.totalAmount) || 0) -
                    (RETAIN_DELIVERY_ON_PRE_DELIVERY_REFUND
                      ? Number(freshOrder.deliveryCharges) || 0
                      : 0)
                );
                const remainingRefundable = Math.max(0, maxRefundableBase - existingRefunded);
                const appliedDeltaMinor = Math.min(refundedMinor, remainingRefundable);
                if (appliedDeltaMinor <= 0) {
                  return;
                }

                const refundDelta = computeRefundDeltaMinor(freshOrder, {
                  requestedRefundAmountMinor: appliedDeltaMinor
                });
                await applyRefundAndClawbackViaSaaSModel(session, freshOrder, {
                  refundDelta,
                  gatewayRefundRef: refundRef || freshOrder.lastRefundReference || '',
                  reason: obj.metadata?.refundReason || 'Stripe webhook refund settled',
                  actorId: null,
                  actorRole: 'System',
                  req,
                  allowBalanceDeficitHold: true
                });
              });
            } finally {
              await Order.updateOne(
                { _id: order._id, refundLockToken: webhookLockToken },
                {
                  $set: {
                    refundInProgress: false,
                    refundLockToken: '',
                    refundLockedAt: null
                  }
                }
              ).catch(() => {});
            }
          }
        }
        await markWebhookEventCompleted('STRIPE', claimedEventId);
        return res.json({ received: true });
      }

      const purpose = obj.metadata?.purpose || 'ORDER';

      if (purpose === 'SUBSCRIPTION') {
        const creatorId = obj.metadata?.creatorId;
        const planCode = obj.metadata?.planCode;
        const actionType = obj.metadata?.actionType || 'SUBSCRIBE';
        if (
          !creatorId ||
          !validObjectId(creatorId) ||
          !planCode ||
          !SUBSCRIPTION_PLANS[planCode]
        ) {
          await markWebhookEventCompleted('STRIPE', claimedEventId);
          return res.json({
            received: true,
            ignored: 'invalid_subscription_metadata'
          });
        }
        if (event.type === 'payment_intent.succeeded') {
          await withTransaction(async (session) => {
            const creator = await Creator.findById(creatorId).session(session);
            if (!creator) {
              return;
            }
            if (hasSubscriptionPaymentReference(creator, obj.id)) {
              return;
            }
            const activated = activateSubscriptionOnCreator(
              creator,
              planCode,
              obj.id,
              'CARD',
              new Date(),
              {
                isRenewal: actionType === 'RENEWAL',
                isDowngrade: actionType === 'DOWNGRADE'
              }
            );
            await creator.save(session ? { session } : undefined);

            await writeAudit(
              session,
              creator._id,
              'SUBSCRIPTION_ACTIVATED_STRIPE',
              'Creator',
              creator._id,
              req,
              {
                tenantId: normalizeTenantId(creator.tenantId),
                actorRole: 'System',
                actorModel: 'System',
                creatorId: creator._id,
                planCode,
                transitionType: activated.transitionType,
                paymentIntentId: obj.id,
                expiresAt: activated.subscription.expiresAt
              }
            );

            await emitSubscriptionTransitionNotification(session, creator, {
              transitionType: activated.transitionType,
              previousPlanCode: activated.previousPlanCode,
              newPlanCode: planCode,
              expiresAt: activated.subscription.expiresAt
            });
          });
        } else if (
          event.type === 'payment_intent.payment_failed' ||
          event.type === 'payment_intent.canceled'
        ) {
          const reason = obj.last_payment_error?.message
            ? String(obj.last_payment_error.message).slice(0, 240)
            : 'Subscription card payment failed.';
          await withTransaction(async (session) => {
            const creator = await Creator.findById(creatorId).session(session);
            if (!creator) return;
            recordFailedSubscriptionPayment(creator, {
              planCode,
              paymentMethod: 'CARD',
              paymentReference: obj.id,
              reason
            });
            await creator.save(session ? { session } : undefined);
            await triggerSubscriptionAlert({
              tenantId: normalizeTenantId(creator.tenantId),
              creatorId: creator._id,
              title: `Subscription Payment Failed (${planCode})`,
              message: `Card payment failed for ${planCode} plan: ${reason}`,
              severity: 'HIGH',
              dedupKey: `sub-pay-fail:${creator._id.toString()}:${obj.id}`,
              metadata: { planCode, paymentIntentId: obj.id, reason },
              session
            });
          });
        }
        await markWebhookEventCompleted('STRIPE', claimedEventId);
        return res.json({ received: true });
      }

      const orderId = obj.metadata?.orderId;
      const checkoutGroupId = obj.metadata?.checkoutGroupId || '';
      if ((!orderId || !validObjectId(orderId)) && !checkoutGroupId) {
        await markWebhookEventCompleted('STRIPE', claimedEventId);
        return res.json({ received: true, ignored: 'missing_order_metadata' });
      }

      const stripePaidMinor = Number.isSafeInteger(Number(obj.amount_received || obj.amount))
        ? Math.round(Number(obj.amount_received || obj.amount) / STRIPE_AMOUNT_MULTIPLIER)
        : null;

      if (event.type === 'payment_intent.succeeded') {
        await withTransaction(async (session) => {
          await settleCheckoutGroupPayment(session, {
            checkoutGroupId,
            fallbackOrderId: orderId,
            outcome: 'PAID',
            paymentReference: obj.id,
            expectedAmountMinor: stripePaidMinor,
            actorId: null,
            req
          });
        });
      } else if (
        event.type === 'payment_intent.payment_failed' ||
        event.type === 'payment_intent.canceled'
      ) {
        const reason = obj.last_payment_error?.message
          ? `Card payment failed: ${String(obj.last_payment_error.message).slice(0, 240)}`
          : event.type === 'payment_intent.canceled'
            ? 'Card payment intent cancelled.'
            : 'Card payment failed.';
        await withTransaction(async (session) => {
          await settleCheckoutGroupPayment(session, {
            checkoutGroupId,
            fallbackOrderId: orderId,
            outcome: 'FAILED',
            paymentReference: obj.id,
            failureReason: reason,
            actorId: null,
            req
          });
        });
      }

      await markWebhookEventCompleted('STRIPE', claimedEventId);
      return res.json({ received: true });
    } catch (error) {
      await triggerWebhookFailureAlert({
        provider: 'STRIPE',
        eventId: claimedEventId,
        reason: error?.message || 'Webhook error'
      });
      if (
        claimedEventId &&
        (!(error instanceof ApiError) || error.statusCode >= 500)
      ) {
        await releaseWebhookEventIdempotency('STRIPE', claimedEventId);
      }
      next(error);
    }
  }
);

app.use(globalLimiter);
app.use(express.json({ limit: '10kb' }));

// Mount read-only AI advisory routes strictly under /api/(v1|v2/)?ai so the AI router's 404 handler never intercepts marketplace routes.
const aiRouter = require('./AI/AIRoutes');
const AI_ROUTE_PREFIX_REGEX = /^\/api\/(?:v[12]\/)?ai(?:\/|$)/i;
app.use((req, res, next) => {
  if (AI_ROUTE_PREFIX_REGEX.test(req.path)) {
    return aiRouter(req, res, next);
  }
  return next();
});

// --- Sub-Part 4.2: Health, Auth, Password Reset & Logout Routes ---

app.get('/health', (req, res) => {
  res.json({
    status: 'UP',
    database:
      mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
    timestamp: new Date().toISOString()
  });
});

app.post('/api/creator/signup', authLimiter, async (req, res, next) => {
  try {
    const input = validateCreatorSignupInput(req.body);
    const now = new Date();
    const creator = await Creator.create({
      tenantId: input.tenantId,
      storeName: input.storeName,
      storeSlug: input.storeSlug,
      ownerName: input.ownerName,
      email: input.email,
      phone: input.phone,
      passwordHash: await bcrypt.hash(input.password, 12),
      role: 'CREATOR',
      accountStatus: 'Pending',
      isVerified: false,
      subscription: {
        planCode: 'FREE',
        status: 'ACTIVE',
        startedAt: now,
        expiresAt: null
      }
    });
    await notifySuperAdmin(
      {
        category: 'ACCOUNT_VERIFICATION_ALERT',
        severity: 'INFO',
        title: 'New Creator Awaiting Verification',
        message: `Creator "${creator.storeName}" (${creator.email}) registered and awaits verification.`,
        creatorId: creator._id,
        dedupPrefix: `new-creator:${creator._id.toString()}`,
        metadata: { creatorId: creator._id, storeSlug: creator.storeSlug }
      },
      creator.tenantId
    );
    res.status(201).json({
      message: 'Registration successful. Awaiting verification.',
      creatorId: creator._id
    });
  } catch (error) {
    if (error.code === 11000) {
      return next(new ApiError(409, 'Email or store slug already exists.'));
    }
    next(error);
  }
});

app.post('/api/creator/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string') {
      throw new ApiError(400, 'Valid email and password are required.');
    }
    const creator = await Creator.findOne({
      email: email.trim().toLowerCase(),
      isDeleted: false
    }).select('+passwordHash');
    if (
      !creator ||
      !creator.passwordHash ||
      !(await bcrypt.compare(password, creator.passwordHash))
    ) {
      await triggerLoginFailureAlert({
        tenantId: creator?.tenantId || null,
        email,
        userType: 'CREATOR',
        ipAddress: req.ip,
        reason: 'Invalid credentials'
      });
      throw new ApiError(401, 'Invalid email or password.');
    }
    if (creator.accountStatus !== 'Active') {
      await triggerLoginFailureAlert({
        tenantId: creator.tenantId,
        email,
        userType: 'CREATOR',
        ipAddress: req.ip,
        reason: `Account status is ${creator.accountStatus}`
      });
      throw new ApiError(403, 'Account suspended.');
    }
    if (!creator.isVerified) {
      throw new ApiError(403, 'Account awaiting verification.');
    }
    if (isCreatorRole(creator.role)) {
      await enforceSubscriptionExpiryAndNotify(creator);
    }
    const token = createToken(
      { creatorId: creator._id.toString(), tokenVersion: creator.tokenVersion },
      '1d'
    );
    res.json({
      message: 'Login successful.',
      token,
      role: normalizeCreatorRole(creator.role) || creator.role
    });
  } catch (error) {
    next(error);
  }
});

app.post('/api/customer/signup', authLimiter, async (req, res, next) => {
  try {
    const { name, fullName, email, password, phone, tenantId } = req.body || {};
    const displayName =
      typeof fullName === 'string' && fullName.trim()
        ? fullName.trim()
        : typeof name === 'string'
          ? name.trim()
          : '';
    if (
      displayName.length < 2 ||
      displayName.length > 100 ||
      !validEmail(email) ||
      !validPassword(password)
    ) {
      throw new ApiError(400, 'Invalid customer signup information.');
    }
    const cleanPhone =
      typeof phone === 'string' && phone.trim() ? phone.trim() : '03000000000';
    if (!validPkMobile(cleanPhone) && !/^\+?[0-9]{10,15}$/.test(cleanPhone)) {
      throw new ApiError(400, 'Valid phone number is required.');
    }
    const cleanTenant = normalizeTenantId(tenantId);
    const customer = await Customer.create({
      tenantId: cleanTenant,
      fullName: displayName,
      email: email.trim().toLowerCase(),
      phone: cleanPhone,
      passwordHash: await bcrypt.hash(password, 12)
    });
    await notifyCustomer(
      customer._id,
      {
        category: 'SYSTEM',
        severity: 'INFO',
        title: 'Welcome to the Storefront',
        message: `Welcome ${customer.fullName}! Your customer account is ready.`,
        dedupKey: `cust-welcome:${customer._id.toString()}`
      },
      cleanTenant
    );
    res
      .status(201)
      .json({ message: 'Customer registered.', customerId: customer._id });
  } catch (error) {
    if (error.code === 11000) {
      return next(new ApiError(409, 'Email already registered.'));
    }
    next(error);
  }
});

app.post('/api/customer/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string') {
      throw new ApiError(400, 'Valid email and password are required.');
    }
    const customer = await Customer.findOne({
      email: email.trim().toLowerCase(),
      isDeleted: false
    }).select('+passwordHash');
    if (
      !customer ||
      !customer.passwordHash ||
      !(await bcrypt.compare(password, customer.passwordHash))
    ) {
      await triggerLoginFailureAlert({
        tenantId: customer?.tenantId || null,
        email,
        userType: 'CUSTOMER',
        ipAddress: req.ip,
        reason: 'Invalid credentials'
      });
      throw new ApiError(401, 'Invalid email or password.');
    }
    if (customer.accountStatus !== 'Active') {
      await triggerLoginFailureAlert({
        tenantId: customer.tenantId,
        email,
        userType: 'CUSTOMER',
        ipAddress: req.ip,
        reason: `Account status is ${customer.accountStatus}`
      });
      throw new ApiError(403, 'Customer account suspended.');
    }
    const token = createToken(
      {
        customerId: customer._id.toString(),
        tokenVersion: customer.tokenVersion
      },
      '7d'
    );
    res.json({ message: 'Customer login successful.', token });
  } catch (error) {
    next(error);
  }
});

app.post('/api/customer/logout', authenticateCustomer, async (req, res, next) => {
  try {
    await Customer.updateOne(
      { _id: req.customerId, tenantId: normalizeTenantId(req.customer.tenantId) },
      { $inc: { tokenVersion: 1 } },
      { allowSensitiveUpdate: true }
    );
    await writeAudit(
      null,
      req.customerId,
      'CUSTOMER_LOGOUT',
      'Customer',
      req.customerId,
      req,
      {
        tenantId: normalizeTenantId(req.customer.tenantId),
        actorRole: 'Customer',
        actorModel: 'Customer'
      }
    );
    res.json({ message: 'Customer logged out successfully.' });
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/forgot-password', authLimiter, async (req, res, next) => {
  try {
    const { email, userType } = req.body || {};
    if (!validEmail(email)) {
      throw new ApiError(400, 'Valid email is required.');
    }

    const normalizedType =
      typeof userType === 'string' ? userType.trim().toUpperCase() : 'CUSTOMER';
    if (!['CUSTOMER', 'CREATOR'].includes(normalizedType)) {
      throw new ApiError(400, 'userType must be CUSTOMER or CREATOR.');
    }

    const normalizedEmail = email.trim().toLowerCase();
    const Model = normalizedType === 'CREATOR' ? Creator : Customer;
    const userDoc = await Model.findOne({
      email: normalizedEmail,
      isDeleted: false
    }).select('+otpCooldownUntil');

    const genericResponse = {
      message:
        'If an active account matches that email, password reset instructions have been issued.'
    };

    if (!userDoc || userDoc.accountStatus !== 'Active') {
      return res.json(genericResponse);
    }

    const now = new Date();
    if (
      userDoc.otpCooldownUntil &&
      new Date(userDoc.otpCooldownUntil) > now
    ) {
      return res.json(genericResponse);
    }

    const rawResetToken = crypto.randomBytes(24).toString('hex');
    userDoc.resetPasswordTokenHash = hashResetToken(rawResetToken);
    userDoc.resetPasswordExpiresAt = new Date(
      now.getTime() + RESET_TOKEN_TTL_MS
    );
    userDoc.otpCooldownUntil = new Date(now.getTime() + OTP_COOLDOWN_MS);
    await userDoc.save();

    await writeAudit(
      null,
      userDoc._id,
      'FORGOT_PASSWORD_REQUESTED',
      normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
      userDoc._id,
      req,
      {
        tenantId: normalizeTenantId(userDoc.tenantId),
        actorRole: normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
        actorModel: normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
        creatorId: normalizedType === 'CREATOR' ? userDoc._id : null,
        expiresAt: userDoc.resetPasswordExpiresAt
      }
    );

    if (NODE_ENV !== 'production') {
      genericResponse.devResetToken = rawResetToken;
      genericResponse.expiresAt = userDoc.resetPasswordExpiresAt;
    }

    return res.json(genericResponse);
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/reset-password', authLimiter, async (req, res, next) => {
  try {
    const { email, token, newPassword, userType } = req.body || {};
    if (
      !validEmail(email) ||
      typeof token !== 'string' ||
      token.trim().length < 10 ||
      !validPassword(newPassword)
    ) {
      throw new ApiError(
        400,
        'Valid email, reset token, and password (8-72 bytes) are required.'
      );
    }

    const normalizedType =
      typeof userType === 'string' ? userType.trim().toUpperCase() : 'CUSTOMER';
    if (!['CUSTOMER', 'CREATOR'].includes(normalizedType)) {
      throw new ApiError(400, 'userType must be CUSTOMER or CREATOR.');
    }

    const normalizedEmail = email.trim().toLowerCase();
    const tokenHash = hashResetToken(token.trim());
    const Model = normalizedType === 'CREATOR' ? Creator : Customer;

    const updated = await withTransaction(async (session) => {
      const userDoc = await Model.findOne({
        email: normalizedEmail,
        isDeleted: false
      })
        .select('+passwordHash +resetPasswordTokenHash +resetPasswordExpiresAt')
        .session(session);
      if (!userDoc || userDoc.accountStatus !== 'Active') {
        throw new ApiError(400, 'Invalid or expired reset token.');
      }
      if (
        !userDoc.resetPasswordTokenHash ||
        !userDoc.resetPasswordExpiresAt ||
        new Date(userDoc.resetPasswordExpiresAt) <= new Date()
      ) {
        throw new ApiError(400, 'Reset token has expired or is invalid.');
      }

      if (!timingSafeEqualStrings(userDoc.resetPasswordTokenHash, tokenHash)) {
        throw new ApiError(400, 'Invalid or expired reset token.');
      }

      userDoc.passwordHash = await bcrypt.hash(newPassword, 12);
      userDoc.resetPasswordTokenHash = null;
      userDoc.resetPasswordExpiresAt = null;
      userDoc.lastPasswordChangedAt = new Date();
      userDoc.tokenVersion = (userDoc.tokenVersion || 0) + 1;
      await userDoc.save(session ? { session } : undefined);

      await writeAudit(
        session,
        userDoc._id,
        'PASSWORD_RESET_COMPLETED',
        normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
        userDoc._id,
        req,
        {
          tenantId: normalizeTenantId(userDoc.tenantId),
          actorRole: normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
          actorModel: normalizedType === 'CREATOR' ? 'Creator' : 'Customer',
          creatorId: normalizedType === 'CREATOR' ? userDoc._id : null
        }
      );

      await triggerSecurityAlert({
        tenantId: normalizeTenantId(userDoc.tenantId),
        actorId: userDoc._id,
        creatorId: normalizedType === 'CREATOR' ? userDoc._id : null,
        title: `Password Reset Completed (${normalizedType})`,
        message: `Password was reset for ${normalizedType} account ${userDoc.email}. All active sessions revoked.`,
        dedupKey: `pwd-reset:${userDoc._id.toString()}:${Date.now()}`,
        metadata: { userId: userDoc._id, userType: normalizedType },
        session
      });

      return userDoc;
    });

    return res.json({
      message: 'Password reset successful. Please login with your new password.',
      userId: updated._id
    });
  } catch (error) {
    next(error);
  }
});

app.post('/api/admin/login', authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};
    if (!validEmail(email) || typeof password !== 'string') {
      throw new ApiError(400, 'Valid email and password are required.');
    }
    const admin = await Creator.findOne({
      email: email.trim().toLowerCase(),
      isDeleted: false,
      role: { $in: expandRoleQueryValues(['ADMIN', 'SUPER_ADMIN']) }
    }).select('+passwordHash');
    if (
      !admin ||
      !admin.passwordHash ||
      !(await bcrypt.compare(password, admin.passwordHash))
    ) {
      await triggerLoginFailureAlert({
        tenantId: admin?.tenantId || null,
        email,
        userType: 'ADMIN',
        ipAddress: req.ip,
        reason: 'Invalid admin credentials'
      });
      throw new ApiError(401, 'Invalid admin credentials.');
    }
    if (admin.accountStatus !== 'Active' || !admin.isVerified) {
      await triggerLoginFailureAlert({
        tenantId: admin.tenantId,
        email,
        userType: 'ADMIN',
        ipAddress: req.ip,
        reason: 'Admin account inactive'
      });
      throw new ApiError(403, 'Admin account is inactive.');
    }
    const token = createToken(
      { creatorId: admin._id.toString(), tokenVersion: admin.tokenVersion },
      '1d'
    );
    res.json({
      message: 'Admin login successful.',
      token,
      role: normalizeCreatorRole(admin.role) || admin.role
    });
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/logout', authenticateCreator(), async (req, res, next) => {
  try {
    await Creator.updateOne(
      { _id: req.creatorId, tenantId: normalizeTenantId(req.creator.tenantId) },
      { $inc: { tokenVersion: 1 } },
      { allowSensitiveUpdate: true }
    );
    res.json({ message: 'Logged out successfully.' });
  } catch (error) {
    next(error);
  }
});

// --- SuperAdmin-Only: Admin Management, Block/Unblock, Ledger, Settings & Stuck Recovery ---

app.post(
  '/api/superadmin/admins',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      const { storeName, storeSlug, ownerName, email, password, phone, tenantId } =
        req.body || {};
      if (
        typeof ownerName !== 'string' ||
        ownerName.trim().length < 2 ||
        !validEmail(email) ||
        !validPassword(password)
      ) {
        throw new ApiError(400, 'Valid ownerName, email, and password are required.');
      }
      const cleanPhone =
        typeof phone === 'string' && phone.trim() ? phone.trim() : '03000000000';
      const slugSource =
        typeof storeSlug === 'string' && storeSlug.trim()
          ? storeSlug
          : `admin-${crypto.randomBytes(3).toString('hex')}`;
      const cleanSlug = validateStoreSlug(slugSource);
      const cleanTenant = normalizeTenantId(tenantId);

      const adminDoc = await Creator.create({
        tenantId: cleanTenant,
        storeName:
          typeof storeName === 'string' && storeName.trim()
            ? storeName.trim().slice(0, 100)
            : 'Operations Admin',
        storeSlug: cleanSlug,
        ownerName: ownerName.trim().slice(0, 100),
        email: email.trim().toLowerCase(),
        phone: cleanPhone,
        passwordHash: await bcrypt.hash(password, 12),
        role: 'ADMIN',
        isVerified: true,
        accountStatus: 'Active'
      });

      await writeAudit(
        null,
        req.creatorId,
        'CREATE_ADMIN',
        'Creator',
        adminDoc._id,
        req,
        {
          tenantId: cleanTenant,
          actorRole: 'SuperAdmin',
          actorModel: 'Creator',
          targetUserId: adminDoc._id,
          newRole: 'ADMIN'
        }
      );

      res.status(201).json({
        message: 'Admin created successfully.',
        admin: {
          id: adminDoc._id,
          email: adminDoc.email,
          ownerName: adminDoc.ownerName,
          role: normalizeCreatorRole(adminDoc.role) || adminDoc.role,
          tenantId: adminDoc.tenantId
        }
      });
    } catch (error) {
      if (error.code === 11000) {
        return next(new ApiError(409, 'Email or slug already exists.'));
      }
      next(error);
    }
  }
);

app.patch(
  '/api/superadmin/users/:id/role',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid user ID.');
      }
      const { role } = req.body || {};
      const canonicalRole = normalizeCreatorRole(role);
      if (!canonicalRole) {
        throw new ApiError(400, 'Role must be Creator, Admin, or SuperAdmin.');
      }
      if (String(req.params.id) === String(req.creatorId) && canonicalRole !== 'SUPER_ADMIN') {
        throw new ApiError(400, 'SuperAdmin cannot demote self.');
      }

      const target = await Creator.findOneAndUpdate(
        { _id: req.params.id, isDeleted: false },
        {
          $set: { role: canonicalRole, isVerified: true, accountStatus: 'Active' },
          $inc: { tokenVersion: 1 }
        },
        { new: true, runValidators: true, allowSensitiveUpdate: true }
      ).select('-passwordHash -tokenVersion -refreshTokenJti');

      if (!target) {
        throw new ApiError(404, 'User not found.');
      }

      await writeAudit(
        null,
        req.creatorId,
        'CHANGE_USER_ROLE',
        'Creator',
        target._id,
        req,
        {
          tenantId: normalizeTenantId(target.tenantId),
          actorRole: 'SuperAdmin',
          actorModel: 'Creator',
          targetUserId: target._id,
          newRole: canonicalRole
        }
      );

      await triggerSecurityAlert({
        tenantId: normalizeTenantId(target.tenantId),
        actorId: req.creatorId,
        creatorId: target._id,
        title: 'User Role Changed',
        message: `User ${target.email} role was updated to ${canonicalRole} by SuperAdmin.`,
        dedupKey: `role-chg:${target._id.toString()}:${canonicalRole}`,
        metadata: { targetUserId: target._id, newRole: canonicalRole }
      });

      res.json({ message: 'User role updated.', user: target });
    } catch (error) {
      next(error);
    }
  }
);

app.delete(
  '/api/superadmin/admins/:id',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid admin ID.');
      }
      if (String(req.params.id) === String(req.creatorId)) {
        throw new ApiError(400, 'SuperAdmin cannot remove self.');
      }

      const removed = await Creator.findOneAndUpdate(
        { _id: req.params.id, role: { $in: expandRoleQueryValues(['ADMIN']) }, isDeleted: false },
        {
          $set: { isDeleted: true, accountStatus: 'Suspended' },
          $inc: { tokenVersion: 1 }
        },
        { new: true, allowSensitiveUpdate: true }
      ).select('-passwordHash -tokenVersion -refreshTokenJti');

      if (!removed) {
        throw new ApiError(404, 'Admin not found.');
      }

      await writeAudit(
        null,
        req.creatorId,
        'REMOVE_ADMIN',
        'Creator',
        removed._id,
        req,
        {
          tenantId: normalizeTenantId(removed.tenantId),
          actorRole: 'SuperAdmin',
          actorModel: 'Creator',
          targetUserId: removed._id
        }
      );

      res.json({ message: 'Admin removed successfully.', adminId: removed._id });
    } catch (error) {
      next(error);
    }
  }
);

app.patch(
  '/api/superadmin/users/:id/block-status',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid user ID.');
      }
      const { blocked, userType, reason } = req.body || {};
      if (typeof blocked !== 'boolean') {
        throw new ApiError(400, 'blocked must be a boolean.');
      }
      if (String(req.params.id) === String(req.creatorId) && blocked) {
        throw new ApiError(400, 'SuperAdmin cannot block self.');
      }

      const normalizedType =
        typeof userType === 'string' ? userType.trim().toUpperCase() : 'CREATOR';
      const Model = normalizedType === 'CUSTOMER' ? Customer : Creator;
      const targetModelName = normalizedType === 'CUSTOMER' ? 'Customer' : 'Creator';

      const nextStatus = blocked ? 'Suspended' : 'Active';
      const updated = await Model.findOneAndUpdate(
        { _id: req.params.id, isDeleted: false },
        {
          $set: { accountStatus: nextStatus },
          $inc: { tokenVersion: 1 }
        },
        { new: true, runValidators: true, allowSensitiveUpdate: true }
      ).select('-passwordHash -tokenVersion -refreshTokenJti');

      if (!updated) {
        throw new ApiError(404, 'User not found.');
      }

      const cleanReason = typeof reason === 'string' ? reason.trim().slice(0, 300) : '';

      await writeAudit(
        null,
        req.creatorId,
        blocked ? 'BLOCK_USER' : 'UNBLOCK_USER',
        targetModelName,
        updated._id,
        req,
        {
          tenantId: normalizeTenantId(updated.tenantId),
          actorRole: 'SuperAdmin',
          actorModel: 'Creator',
          targetUserId: updated._id,
          blocked,
          reason: cleanReason
        }
      );

      await triggerAccountSuspensionAlert({
        tenantId: normalizeTenantId(updated.tenantId),
        userId: updated._id,
        userType: normalizedType,
        blocked,
        reason: cleanReason
      });

      res.json({
        message: blocked ? 'User blocked.' : 'User unblocked.',
        user: updated
      });
    } catch (error) {
      next(error);
    }
  }
);

app.patch(
  '/api/admin/creators/:id/verify',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid creator ID.');
      }
      const creator = await Creator.findOneAndUpdate(
        { _id: req.params.id, role: { $in: expandRoleQueryValues(['CREATOR']) }, isDeleted: false },
        { $set: { isVerified: true, accountStatus: 'Active' } },
        { new: true, runValidators: true, allowSensitiveUpdate: true }
      ).select('-passwordHash -tokenVersion -refreshTokenJti');
      if (!creator) {
        throw new ApiError(404, 'Creator not found.');
      }
      await writeAudit(
        null,
        req.creatorId,
        'VERIFY_CREATOR',
        'Creator',
        creator._id,
        req,
        {
          tenantId: normalizeTenantId(creator.tenantId),
          actorRole: req.creatorRole,
          actorModel: 'Creator',
          creatorId: creator._id
        }
      );
      await triggerAccountVerificationAlert({
        tenantId: normalizeTenantId(creator.tenantId),
        creatorId: creator._id,
        storeName: creator.storeName
      });
      res.json({ message: 'Creator verified successfully.', creator });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/superadmin/ledger/adjust',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      const { creatorId, pendingDelta, earningsDelta, holdDelta, reason } =
        req.body || {};
      if (!validObjectId(creatorId)) {
        throw new ApiError(400, 'Valid creatorId is required.');
      }
      const pDelta = pendingDelta !== undefined ? Number(pendingDelta) : 0;
      const eDelta = earningsDelta !== undefined ? Number(earningsDelta) : 0;
      const hDelta = holdDelta !== undefined ? Number(holdDelta) : 0;
      if (
        !Number.isSafeInteger(pDelta) ||
        !Number.isSafeInteger(eDelta) ||
        !Number.isSafeInteger(hDelta)
      ) {
        throw new ApiError(400, 'Ledger deltas must be safe integers.');
      }
      if (
        typeof reason !== 'string' ||
        reason.trim().length < 3 ||
        reason.trim().length > 300
      ) {
        throw new ApiError(400, 'Ledger adjustment reason is required.');
      }

      const updatedCreator = await withTransaction(async (session) => {
        const doc = await Creator.findOne({
          _id: creatorId,
          isDeleted: false
        }).session(session);
        if (!doc) {
          throw new ApiError(404, 'Creator not found.');
        }

        const nextPending = (Number(doc.pendingBalance) || 0) + pDelta;
        const nextEarnings = (Number(doc.earningsBalance) || 0) + eDelta;
        const nextHold = (Number(doc.refundHoldBalance) || 0) + hDelta;
        if (nextPending < 0 || nextEarnings < 0 || nextHold < 0) {
          throw new ApiError(400, 'Ledger adjustment cannot result in negative balance.');
        }

        const before = {
          pendingBalance: Number(doc.pendingBalance) || 0,
          earningsBalance: Number(doc.earningsBalance) || 0,
          refundHoldBalance: Number(doc.refundHoldBalance) || 0
        };

        doc.pendingBalance = nextPending;
        doc.earningsBalance = nextEarnings;
        doc.refundHoldBalance = nextHold;
        await doc.save(session ? { session } : undefined);

        await writeAudit(
          session,
          req.creatorId,
          'SUPERADMIN_LEDGER_ADJUST',
          'Creator',
          doc._id,
          req,
          {
            tenantId: normalizeTenantId(doc.tenantId),
            actorRole: 'SuperAdmin',
            actorModel: 'Creator',
            creatorId: doc._id,
            reason: reason.trim(),
            changes: {
              before,
              after: {
                pendingBalance: nextPending,
                earningsBalance: nextEarnings,
                refundHoldBalance: nextHold
              }
            }
          }
        );

        await notifyCreator(
          doc._id,
          {
            category: 'PAYOUT_ALERT',
            severity: 'WARNING',
            title: 'Ledger Balance Adjusted',
            message: `Your account ledger was adjusted by SuperAdmin. Reason: ${reason.trim()}`,
            dedupKey: `ledger-adj:${doc._id.toString()}:${Date.now()}`,
            metadata: { before, after: { pendingBalance: nextPending, earningsBalance: nextEarnings, refundHoldBalance: nextHold }, reason: reason.trim() }
          },
          doc.tenantId,
          session
        );

        return doc;
      });

      res.json({
        message: 'Ledger adjusted by SuperAdmin.',
        creatorId: updatedCreator._id,
        balances: {
          pendingBalance: updatedCreator.pendingBalance,
          earningsBalance: updatedCreator.earningsBalance,
          refundHoldBalance: updatedCreator.refundHoldBalance
        }
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/superadmin/orders/:id/recover',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid order ID.');
      }
      const { action, reason, paymentReference } = req.body || {};
      if (!['MARK_PAID', 'CANCEL_AND_RESTORE', 'DELETE_DELIVERED'].includes(action)) {
        throw new ApiError(
          400,
          'action must be MARK_PAID, CANCEL_AND_RESTORE, or DELETE_DELIVERED.'
        );
      }

      const cleanReason =
        typeof reason === 'string' && reason.trim()
          ? reason.trim().slice(0, 300)
          : 'Recovered by SuperAdmin';

      const outcome = await withTransaction(async (session) => {
        const order = await Order.findById(req.params.id).session(session);
        if (!order) {
          throw new ApiError(404, 'Order not found.');
        }

        if (action === 'MARK_PAID') {
          if (order.paymentStatus === 'Paid') {
            return { order, action };
          }
          const settled = await reconcileOrderPaymentViaModel(session, order, {
            outcome: 'PAID',
            paymentReference:
              typeof paymentReference === 'string' && paymentReference.trim()
                ? paymentReference.trim()
                : order.paymentReference || `RECOV-${Date.now()}`,
            expectedAmountMinor: Number(order.totalAmount) || 0,
            actorId: req.creatorId,
            req
          });
          return { order: settled, action };
        }

        if (action === 'CANCEL_AND_RESTORE') {
          if (
            order.paymentStatus === 'Paid' ||
            order.paymentStatus === 'PartiallyRefunded' ||
            order.paymentStatus === 'Refunded' ||
            (Number(order.refundAmount) || 0) > 0
          ) {
            throw new ApiError(400, 'Paid or refunded order requires refund accounting and cannot be cancelled via recovery.');
          }
          if (order.orderStatus !== 'Cancelled') {
            if (order.paymentMethod === 'COD') {
              await restoreStockAndReleasePending(session, order);
            } else {
              await restoreStockOnly(session, order);
            }
            order.orderStatus = 'Cancelled';
            order.cancellationReason = cleanReason;
            await order.save(session ? { session } : undefined);
          }
          await writeAudit(
            session,
            req.creatorId,
            'SUPERADMIN_RECOVER_CANCEL_ORDER',
            'Order',
            order._id,
            req,
            {
              tenantId: normalizeTenantId(order.tenantId),
              actorRole: 'SuperAdmin',
              actorModel: 'Creator',
              creatorId: order.creatorId,
              reason: cleanReason
            }
          );
          return { order, action };
        }

        if (action === 'DELETE_DELIVERED') {
          throw new ApiError(
            403,
            'Physical deletion of financial Order records is forbidden.'
          );
        }
      });

      res.json({ message: 'Order recovery action completed.', ...outcome });
    } catch (error) {
      next(error);
    }
  }
);

// --- Sub-Part 4.3: Public Storefront Route ---

app.get('/api/store/:slug', async (req, res, next) => {
  try {
    const cleanSlug = validateStoreSlug(req.params.slug);
    const { page, limit, skip } = parsePagination(req.query);

    const creator = await Creator.findOne({
      storeSlug: cleanSlug,
      role: { $in: expandRoleQueryValues(['CREATOR']) },
      isDeleted: false,
      isVerified: true,
      accountStatus: 'Active'
    }).lean();

    if (!creator) {
      throw new ApiError(404, 'Store not found.');
    }

    const productFilter = {
      tenantId: normalizeTenantId(creator.tenantId),
      creatorId: creator._id,
      isActive: true,
      isDeleted: false
    };
    if (typeof req.query.category === 'string' && req.query.category.trim()) {
      productFilter.category = req.query.category.trim();
    }

    const visibleResult = await fetchVisibleProductsForCreator(
      creator,
      productFilter,
      { page, limit, skip }
    );

    res.json({
      store: buildPublicStoreProfile(creator),
      products: visibleResult.products,
      visibility: {
        policy: EXPIRED_PLAN_STOREFRONT_MODE,
        quotaCapApplied: visibleResult.quotaCapApplied,
        visibleQuotaLimit: visibleResult.visibleQuotaLimit
      },
      pagination: buildPaginationMeta(page, limit, visibleResult.totalProducts)
    });
  } catch (error) {
    next(error);
  }
});

// --- Sub-Part 4.4: Tiered Subscription Plans, Features & Billing Routes ---

app.get('/api/subscription/plans', (req, res) => {
  res.json({ plans: Object.values(SUBSCRIPTION_PLANS) });
});

app.get('/api/subscription/features', (req, res) => {
  const matrix = {};
  for (const code of VALID_PLAN_CODES) {
    matrix[code] = {
      maxProducts: SUBSCRIPTION_PLANS[code].maxProducts,
      durationDays: SUBSCRIPTION_PLANS[code].durationDays,
      features: SUBSCRIPTION_PLANS[code].features
    };
  }
  res.json({
    plans: Object.values(SUBSCRIPTION_PLANS),
    featureMatrix: matrix
  });
});

app.get(
  '/api/creator/subscription',
  authenticateCreator(['Creator']),
  async (req, res, next) => {
    try {
      const resolved = resolveEffectiveSubscription(req.creator);
      const usedProducts = await Product.countDocuments({
        tenantId: normalizeTenantId(req.creator.tenantId),
        creatorId: req.creatorId,
        isDeleted: false
      });
      const remainingProducts = Math.max(
        0,
        resolved.plan.maxProducts - usedProducts
      );

      res.json({
        subscription: {
          configuredPlanCode: resolved.configuredPlanCode,
          effectivePlanCode: resolved.effectivePlanCode,
          effectiveStatus: resolved.effectiveStatus,
          isExpired: resolved.isExpired,
          daysRemaining: resolved.daysRemaining,
          startedAt: resolved.startedAt,
          expiresAt: resolved.expiresAt,
          plan: resolved.plan,
          features: resolved.features,
          pendingPaymentReference:
            req.creator.subscription?.pendingPaymentReference || '',
          pendingPlanCode: req.creator.subscription?.pendingPlanCode || '',
          billingHistory: req.creator.subscription?.billingHistory || []
        },
        quota: {
          usedProducts,
          maxProducts: resolved.plan.maxProducts,
          remainingProducts
        },
        storefrontVisibilityPolicy: EXPIRED_PLAN_STOREFRONT_MODE
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/creator/subscription/subscribe',
  authenticateCreator(['Creator']),
  async (req, res, next) => {
    try {
      const { planCode, paymentMethod, paymentDetails, action } = req.body || {};
      if (typeof planCode !== 'string' || !SUBSCRIPTION_PLANS[planCode]) {
        throw new ApiError(
          400,
          'Invalid planCode. Supported: FREE, STARTER, PRO.'
        );
      }

      const targetPlan = SUBSCRIPTION_PLANS[planCode];
      const currentResolved = resolveEffectiveSubscription(req.creator);
      const isRenewal =
        String(action || '').toUpperCase() === 'RENEW' ||
        currentResolved.effectivePlanCode === targetPlan.code;
      const isDowngrade =
        (PLAN_TIER_RANK[targetPlan.code] ?? 0) <
        (PLAN_TIER_RANK[currentResolved.effectivePlanCode] ?? 0);

      if (targetPlan.price === 0) {
        const updated = await withTransaction(async (session) => {
          const creator = await Creator.findById(req.creatorId).session(session);
          if (!creator) {
            throw new ApiError(404, 'Creator not found.');
          }
          const activated = activateSubscriptionOnCreator(
            creator,
            targetPlan.code,
            'FREE_PLAN',
            'FREE',
            new Date(),
            { isRenewal: false, isDowngrade: true }
          );
          await creator.save(session ? { session } : undefined);
          await writeAudit(
            session,
            req.creatorId,
            'SUBSCRIBE_FREE_PLAN',
            'Creator',
            creator._id,
            req,
            {
              tenantId: normalizeTenantId(creator.tenantId),
              actorRole: 'Creator',
              actorModel: 'Creator',
              creatorId: creator._id,
              planCode: targetPlan.code,
              transitionType: activated.transitionType
            }
          );
          await emitSubscriptionTransitionNotification(session, creator, {
            transitionType: activated.transitionType,
            previousPlanCode: activated.previousPlanCode,
            newPlanCode: targetPlan.code,
            expiresAt: activated.subscription.expiresAt
          });
          return creator;
        });
        return res.json({
          message: 'Subscription switched to FREE plan.',
          subscription: resolveEffectiveSubscription(updated)
        });
      }

      const validatedDetails = validatePaymentMethodAndDetails(
        paymentMethod,
        paymentDetails,
        VALID_SUBSCRIPTION_PAYMENT_METHODS
      );

      const planMinorAmount = normalizeStoredAmountToMinor(targetPlan.price);
      const intentActionType = isDowngrade
        ? 'DOWNGRADE'
        : isRenewal
          ? 'RENEWAL'
          : 'UPGRADE';

      if (paymentMethod === 'JAZZCASH') {
        const txnRefNo = `SJC${crypto.randomBytes(7).toString('hex').toUpperCase()}`;
        const jcAmount = computeGatewayMinorAmount(
          planMinorAmount,
          JAZZCASH_AMOUNT_MULTIPLIER
        );
        const jcResponse = await chargeJazzCashMWallet({
          amountUnit: jcAmount,
          txnRefNo,
          billRefNo: `SUB-${targetPlan.code}`.slice(-20),
          description: `Subscription ${targetPlan.code}`,
          mobileNumber: validatedDetails.mobileNumber,
          cnicLast6: validatedDetails.cnicLast6
        });

        const respCode = String(jcResponse?.pp_ResponseCode || '');
        const refId =
          jcResponse?.pp_TxnRefNo ||
          jcResponse?.pp_RetrievalReferenceNo ||
          txnRefNo;

        if (respCode === '124' || respCode === '157') {
          await withTransaction(async (session) => {
            const creator = await Creator.findById(req.creatorId).session(session);
            if (!creator) {
              throw new ApiError(404, 'Creator not found.');
            }
            recordPendingSubscriptionReference(creator, {
              planCode: targetPlan.code,
              amount: targetPlan.price,
              paymentMethod: 'JAZZCASH',
              paymentReference: refId,
              actionType: intentActionType
            });
            await creator.save(session ? { session } : undefined);
            await writeAudit(
              session,
              req.creatorId,
              'SUBSCRIPTION_PROCESSING_JAZZCASH',
              'Creator',
              creator._id,
              req,
              {
                tenantId: normalizeTenantId(creator.tenantId),
                actorRole: 'Creator',
                actorModel: 'Creator',
                creatorId: creator._id,
                planCode: targetPlan.code,
                paymentReference: refId,
                maskedMobile: validatedDetails.maskedMobile
              }
            );
          });

          return res.status(202).json({
            message:
              'JazzCash subscription payment is pending MPIN confirmation on mobile.',
            status: 'Processing',
            txnRefNo,
            paymentReference: refId
          });
        }

        if (respCode !== '000') {
          const failMsg = `JazzCash subscription payment failed: ${jcResponse?.pp_ResponseMessage || 'Declined'}`;
          await withTransaction(async (session) => {
            const creator = await Creator.findById(req.creatorId).session(session);
            if (!creator) return;
            recordFailedSubscriptionPayment(creator, {
              planCode: targetPlan.code,
              paymentMethod: 'JAZZCASH',
              paymentReference: refId,
              reason: failMsg
            });
            await creator.save(session ? { session } : undefined);
            await triggerSubscriptionAlert({
              tenantId: normalizeTenantId(creator.tenantId),
              creatorId: creator._id,
              title: `Subscription Payment Failed (${targetPlan.code})`,
              message: failMsg,
              severity: 'HIGH',
              dedupKey: `sub-fail:${creator._id.toString()}:${refId}`,
              metadata: { planCode: targetPlan.code, paymentReference: refId },
              session
            });
          });
          throw new ApiError(402, failMsg);
        }

        const updated = await withTransaction(async (session) => {
          const creator = await Creator.findById(req.creatorId).session(session);
          if (!creator) {
            throw new ApiError(404, 'Creator not found.');
          }
          const activated = activateSubscriptionOnCreator(
            creator,
            targetPlan.code,
            refId,
            'JAZZCASH',
            new Date(),
            { isRenewal, isDowngrade }
          );
          await creator.save(session ? { session } : undefined);
          await writeAudit(
            session,
            req.creatorId,
            'SUBSCRIPTION_PAID_JAZZCASH',
            'Creator',
            creator._id,
            req,
            {
              tenantId: normalizeTenantId(creator.tenantId),
              actorRole: 'Creator',
              actorModel: 'Creator',
              creatorId: creator._id,
              planCode: targetPlan.code,
              transitionType: activated.transitionType,
              paymentReference: refId,
              maskedMobile: validatedDetails.maskedMobile
            }
          );
          await emitSubscriptionTransitionNotification(session, creator, {
            transitionType: activated.transitionType,
            previousPlanCode: activated.previousPlanCode,
            newPlanCode: targetPlan.code,
            expiresAt: activated.subscription.expiresAt
          });
          return creator;
        });

        return res.json({
          message: `Subscription ${targetPlan.code} activated via JazzCash.`,
          subscription: resolveEffectiveSubscription(updated)
        });
      }

      if (paymentMethod === 'EASYPAISA') {
        const orderRefNum = `SEP${crypto.randomBytes(7).toString('hex').toUpperCase()}`;
        const epResponse = await chargeEasyPaisaMobileAccount({
          amountMinor: planMinorAmount,
          orderRefNum,
          mobileNumber: validatedDetails.mobileNumber,
          email: validatedDetails.email || req.creator.email,
          description: `Subscription ${targetPlan.code}`
        });

        const respCode = String(epResponse?.responseCode || '');
        const refId =
          epResponse?.transactionId || epResponse?.orderId || orderRefNum;

        if (respCode === '0001' || respCode === 'PENDING') {
          await withTransaction(async (session) => {
            const creator = await Creator.findById(req.creatorId).session(session);
            if (!creator) {
              throw new ApiError(404, 'Creator not found.');
            }
            recordPendingSubscriptionReference(creator, {
              planCode: targetPlan.code,
              amount: targetPlan.price,
              paymentMethod: 'EASYPAISA',
              paymentReference: refId,
              actionType: intentActionType
            });
            await creator.save(session ? { session } : undefined);
            await writeAudit(
              session,
              req.creatorId,
              'SUBSCRIPTION_PROCESSING_EASYPAISA',
              'Creator',
              creator._id,
              req,
              {
                tenantId: normalizeTenantId(creator.tenantId),
                actorRole: 'Creator',
                actorModel: 'Creator',
                creatorId: creator._id,
                planCode: targetPlan.code,
                paymentReference: refId,
                maskedMobile: validatedDetails.maskedMobile
              }
            );
          });

          return res.status(202).json({
            message:
              'EasyPaisa subscription payment is pending mobile wallet approval.',
            status: 'Processing',
            orderRefNum,
            paymentReference: refId
          });
        }

        if (respCode !== '0000' && respCode !== '000') {
          const failMsg = `EasyPaisa subscription payment failed: ${epResponse?.responseDesc || 'Declined'}`;
          await withTransaction(async (session) => {
            const creator = await Creator.findById(req.creatorId).session(session);
            if (!creator) return;
            recordFailedSubscriptionPayment(creator, {
              planCode: targetPlan.code,
              paymentMethod: 'EASYPAISA',
              paymentReference: refId,
              reason: failMsg
            });
            await creator.save(session ? { session } : undefined);
            await triggerSubscriptionAlert({
              tenantId: normalizeTenantId(creator.tenantId),
              creatorId: creator._id,
              title: `Subscription Payment Failed (${targetPlan.code})`,
              message: failMsg,
              severity: 'HIGH',
              dedupKey: `sub-fail:${creator._id.toString()}:${refId}`,
              metadata: { planCode: targetPlan.code, paymentReference: refId },
              session
            });
          });
          throw new ApiError(402, failMsg);
        }

        const updated = await withTransaction(async (session) => {
          const creator = await Creator.findById(req.creatorId).session(session);
          if (!creator) {
            throw new ApiError(404, 'Creator not found.');
          }
          const activated = activateSubscriptionOnCreator(
            creator,
            targetPlan.code,
            refId,
            'EASYPAISA',
            new Date(),
            { isRenewal, isDowngrade }
          );
          await creator.save(session ? { session } : undefined);
          await writeAudit(
            session,
            req.creatorId,
            'SUBSCRIPTION_PAID_EASYPAISA',
            'Creator',
            creator._id,
            req,
            {
              tenantId: normalizeTenantId(creator.tenantId),
              actorRole: 'Creator',
              actorModel: 'Creator',
              creatorId: creator._id,
              planCode: targetPlan.code,
              transitionType: activated.transitionType,
              paymentReference: refId,
              maskedMobile: validatedDetails.maskedMobile
            }
          );
          await emitSubscriptionTransitionNotification(session, creator, {
            transitionType: activated.transitionType,
            previousPlanCode: activated.previousPlanCode,
            newPlanCode: targetPlan.code,
            expiresAt: activated.subscription.expiresAt
          });
          return creator;
        });

        return res.json({
          message: `Subscription ${targetPlan.code} activated via EasyPaisa.`,
          subscription: resolveEffectiveSubscription(updated)
        });
      }

      if (paymentMethod === 'CARD') {
        const idempotencySeed = crypto.randomBytes(6).toString('hex');
        const intent = await createStripePaymentIntent({
          amountMinor: planMinorAmount,
          currency: STRIPE_CURRENCY,
          metadata: {
            purpose: 'SUBSCRIPTION',
            creatorId: req.creatorId.toString(),
            planCode: targetPlan.code,
            actionType: intentActionType
          },
          idempotencyKey: `sub-${req.creatorId.toString()}-${targetPlan.code}-${idempotencySeed}`
        });

        await withTransaction(async (session) => {
          const creator = await Creator.findById(req.creatorId).session(session);
          if (creator) {
            recordPendingSubscriptionReference(creator, {
              planCode: targetPlan.code,
              amount: targetPlan.price,
              paymentMethod: 'CARD',
              paymentReference: intent.id,
              actionType: intentActionType
            });
            await creator.save(session ? { session } : undefined);
          }
        });

        return res.status(201).json({
          message:
            'Subscription card payment intent created. Complete payment on client; webhook activates plan.',
          payment: {
            provider: 'STRIPE',
            planCode: targetPlan.code,
            actionType: intentActionType,
            amountMinor: planMinorAmount,
            paymentIntentId: intent.id,
            clientSecret: intent.client_secret,
            status: intent.status
          }
        });
      }
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/creator/subscription/verify-payment',
  authenticateCreator(['Creator']),
  async (req, res, next) => {
    try {
      const { paymentReference, planCode } = req.body || {};
      if (typeof paymentReference !== 'string' || !paymentReference.trim()) {
        throw new ApiError(400, 'paymentReference is required for verification.');
      }
      const ref = paymentReference.trim();
      const history = Array.isArray(req.creator.subscription?.billingHistory)
        ? req.creator.subscription.billingHistory
        : [];
      const matched = history.find((e) => e && e.paymentReference === ref);
      const resolvedPlanCode =
        planCode && SUBSCRIPTION_PLANS[planCode]
          ? planCode
          : matched?.planCode || req.creator.subscription?.pendingPlanCode || '';

      const isVerifiedPaid =
        matched?.status === 'PAID' ||
        req.creator.subscription?.lastPaymentIntentId === ref ||
        (Boolean(req.creator.subscription?.paymentVerified) &&
          req.creator.subscription?.paymentReference === ref);

      res.json({
        paymentReference: ref,
        planCode: resolvedPlanCode,
        verified: Boolean(isVerifiedPaid),
        status: matched?.status || (isVerifiedPaid ? 'PAID' : 'PENDING'),
        subscription: resolveEffectiveSubscription(req.creator)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/creator/subscription/renew',
  authenticateCreator(['Creator']),
  async (req, res, next) => {
    const resolved = resolveEffectiveSubscription(req.creator);
    const targetPlanCode =
      req.body?.planCode && SUBSCRIPTION_PLANS[req.body.planCode]
        ? req.body.planCode
        : resolved.configuredPlanCode !== 'FREE'
          ? resolved.configuredPlanCode
          : 'STARTER';
    req.body = {
      ...req.body,
      planCode: targetPlanCode,
      action: 'RENEW'
    };
    return app._router.handle(req, res, next);
  }
);

app.patch(
  '/api/admin/creators/:id/subscription',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid creator ID.');
      }
      const { planCode, durationDays } = req.body || {};

      if (typeof planCode !== 'string' || !SUBSCRIPTION_PLANS[planCode]) {
        throw new ApiError(400, 'Invalid planCode.');
      }
      const days =
        durationDays === undefined
          ? SUBSCRIPTION_PLANS[planCode].durationDays
          : Number(durationDays);
      if (!Number.isSafeInteger(days) || days < 0 || days > 3650) {
        throw new ApiError(400, 'Invalid durationDays.');
      }

      const updated = await withTransaction(async (session) => {
        const creator = await Creator.findOne({
          _id: req.params.id,
          role: { $in: expandRoleQueryValues(['CREATOR']) },
          isDeleted: false
        }).session(session);
        if (!creator) {
          throw new ApiError(404, 'Creator not found.');
        }

        const prevSub = resolveEffectiveSubscription(creator);
        const now = new Date();
        const expiresAt =
          days > 0 ? new Date(now.getTime() + days * 24 * 60 * 60 * 1000) : null;
        const adminGrantRef = `ADMIN_GRANT_${req.creatorId.toString()}`;
        const existingSub =
          creator.subscription && typeof creator.subscription.toObject === 'function'
            ? creator.subscription.toObject()
            : { ...(creator.subscription || {}) };

        creator.subscription = {
          ...existingSub,
          planCode,
          status: 'ACTIVE',
          startedAt: creator.subscription?.startedAt || now,
          lastRenewedAt: now,
          renewedAt: now,
          expiresAt,
          durationDays: days > 0 ? days : null,
          paymentReference: adminGrantRef,
          lastPaymentIntentId: adminGrantRef,
          lastPaymentMethod: 'ADMIN_GRANT',
          lastPaymentStatus: 'ADMIN_GRANT',
          lastActionType: 'ADMIN_OVERRIDE',
          paymentVerified: true,
          paymentVerifiedAt: now,
          paymentVerifiedBy: req.creatorId,
          pendingPlanCode: null,
          pendingPlanStatus: 'NONE',
          pendingPaymentMethod: null
        };

        await creator.save(session ? { session } : undefined);
        await writeAudit(
          session,
          req.creatorId,
          'ADMIN_UPDATE_SUBSCRIPTION',
          'Creator',
          creator._id,
          req,
          {
            tenantId: normalizeTenantId(creator.tenantId),
            actorRole: req.creatorRole,
            actorModel: 'Creator',
            creatorId: creator._id,
            planCode,
            durationDays: days
          }
        );

        const transitionType = classifySubscriptionTransition(
          prevSub.effectivePlanCode,
          planCode,
          false
        );
        await emitSubscriptionTransitionNotification(session, creator, {
          transitionType,
          previousPlanCode: prevSub.effectivePlanCode,
          newPlanCode: planCode,
          expiresAt
        });

        return creator;
      });

      res.json({
        message: 'Creator subscription updated.',
        subscription: resolveEffectiveSubscription(updated)
      });
    } catch (error) {
      next(error);
    }
  }
);

// --- Sub-Part 4.5: Payout Method, Wallet, Withdrawal & Disbursement Routes ---

app.put(
  '/api/creator/payout-method',
  authenticateCreator(['Creator']),
  requirePlanFeature('payouts'),
  async (req, res, next) => {
    try {
      const { methodType, accountTitle, accountNumber, bankName } = req.body || {};
      if (
        typeof methodType !== 'string' ||
        !VALID_PAYOUT_METHODS.includes(methodType)
      ) {
        throw new ApiError(
          400,
          'Invalid payout method. Supported: BANK_TRANSFER, JAZZCASH, EASYPAISA.'
        );
      }
      if (
        typeof accountTitle !== 'string' ||
        accountTitle.trim().length < 2 ||
        accountTitle.trim().length > 100
      ) {
        throw new ApiError(400, 'Valid accountTitle is required.');
      }
      if (typeof accountNumber !== 'string') {
        throw new ApiError(400, 'Valid accountNumber is required.');
      }
      const cleanAccount = accountNumber.trim();
      if (methodType === 'JAZZCASH' || methodType === 'EASYPAISA') {
        if (!validPkMobile(cleanAccount)) {
          throw new ApiError(
            400,
            'Wallet accountNumber must be a valid 03XXXXXXXXX number.'
          );
        }
      } else if (!/^[A-Z0-9]{8,34}$/i.test(cleanAccount)) {
        throw new ApiError(400, 'Invalid bank account or IBAN format.');
      }

      const cleanBankName =
        typeof bankName === 'string' ? bankName.trim().slice(0, 80) : '';
      if (methodType === 'BANK_TRANSFER' && !cleanBankName) {
        throw new ApiError(400, 'bankName is required for BANK_TRANSFER.');
      }

      const creatorTenantId = resolveStrictPayoutTenantId(req.creator);
      await assertPayoutTenantScope(req, creatorTenantId);

      const updated = await Creator.findOneAndUpdate(
        { _id: req.creatorId, tenantId: creatorTenantId },
        {
          $set: {
            payoutMethod: {
              methodType,
              accountTitle: accountTitle.trim(),
              mobileAccount:
                methodType === 'JAZZCASH' || methodType === 'EASYPAISA'
                  ? cleanAccount
                  : '',
              bankName: cleanBankName,
              ibanOrAccount:
                methodType === 'BANK_TRANSFER' ? cleanAccount.toUpperCase() : '',
              isConfigured: true
            }
          }
        },
        { new: true, runValidators: true }
      ).select(
        'payoutMethod earningsBalance pendingBalance payoutLockedBalance refundHoldBalance'
      );
      if (!updated) {
        throw new ApiError(404, 'Creator not found in tenant scope.');
      }

      await writeAudit(
        null,
        req.creatorId,
        'UPDATE_PAYOUT_METHOD',
        'Creator',
        req.creatorId,
        req,
        {
          tenantId: creatorTenantId,
          actorRole: 'Creator',
          actorModel: 'Creator',
          creatorId: req.creatorId,
          methodType
        }
      );

      res.json({ message: 'Payout method updated.', wallet: updated });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/creator/payouts',
  authenticateCreator(['Creator']),
  requirePlanFeature('payouts'),
  async (req, res, next) => {
    let clientIdempotencyKey = '';
    let requestedAmountMinor = null;
    let creatorTenantId = '';

    try {
      creatorTenantId = resolveStrictPayoutTenantId(req.creator);
      await assertPayoutTenantScope(req, creatorTenantId);

      const { amount, idempotencyKey: bodyIdempotencyKey } = req.body || {};
      const headerIdempotencyKey = req.headers?.['idempotency-key'];
      const hasHeaderKey =
        typeof headerIdempotencyKey === 'string' && headerIdempotencyKey.trim() !== '';
      const hasBodyKey =
        typeof bodyIdempotencyKey === 'string' && bodyIdempotencyKey.trim() !== '';

      if (hasHeaderKey && hasBodyKey && headerIdempotencyKey.trim() !== bodyIdempotencyKey.trim()) {
        throw new ApiError(400, 'Conflicting idempotencyKey values in request.');
      }

      if (
        (headerIdempotencyKey !== undefined && typeof headerIdempotencyKey !== 'string') ||
        (bodyIdempotencyKey !== undefined && typeof bodyIdempotencyKey !== 'string')
      ) {
        throw new ApiError(400, 'idempotencyKey must be a string.');
      }

      const providedKey = hasHeaderKey
        ? headerIdempotencyKey.trim()
        : hasBodyKey
          ? bodyIdempotencyKey.trim()
          : '';

      if (providedKey) {
        if (providedKey.length < 8 || providedKey.length > 160 || /[\u0000-\u001F\u007F]/.test(providedKey)) {
          throw new ApiError(
            400,
            'idempotencyKey must be between 8 and 160 printable characters.'
          );
        }
        clientIdempotencyKey = providedKey;
      }

      const amountMinor = safeInteger(amount, MIN_PAYOUT_AMOUNT_MINOR)
        ? amount
        : typeof amount === 'number' && amount >= MIN_PAYOUT_AMOUNT_MINOR / MINOR_UNIT_FACTOR
          ? toMinorUnits(amount)
          : null;

      if (!safeInteger(amountMinor, MIN_PAYOUT_AMOUNT_MINOR)) {
        throw new ApiError(
          400,
          `Payout amount must be a safe integer of at least ${MIN_PAYOUT_AMOUNT_MINOR} minor units.`
        );
      }
      requestedAmountMinor = amountMinor;

      const resolvedIdempotencyKey =
        clientIdempotencyKey || `payout-${req.creatorId.toString()}-${crypto.randomUUID()}`;

      const outcome = await withTransaction(async (session) => {
        if (clientIdempotencyKey) {
          const existingByKey = await Payout.findOne({
            tenantId: creatorTenantId,
            idempotencyKey: clientIdempotencyKey
          }).session(session);
          if (existingByKey) {
            if (
              String(existingByKey.creatorId) !== String(req.creatorId) ||
              resolvePayoutAmountMinor(existingByKey) !== amountMinor
            ) {
              throw new ApiError(
                409,
                'Idempotency key already used for a different payout request.'
              );
            }
            return { payout: existingByKey, idempotentReplay: true };
          }
        }

        const creator = await Creator.findOne({
          _id: req.creatorId,
          tenantId: creatorTenantId
        }).session(session);
        if (!creator) {
          throw new ApiError(404, 'Creator not found.');
        }
        if ((creator.refundHoldBalance || 0) > 0) {
          throw new ApiError(
            409,
            'Payouts are on hold due to an active refund balance deficit.'
          );
        }
        const resolvedAccount =
          creator.payoutMethod?.methodType === 'BANK_TRANSFER'
            ? String(creator.payoutMethod?.ibanOrAccount || '').trim().toUpperCase()
            : String(creator.payoutMethod?.mobileAccount || '').trim();
        if (!creator.payoutMethod?.methodType || !resolvedAccount) {
          throw new ApiError(
            400,
            'Configure a valid payout method before requesting withdrawal.'
          );
        }

        const accountTitle = String(creator.payoutMethod?.accountTitle || '').trim();
        const bankName = String(creator.payoutMethod?.bankName || '').trim();
        if (accountTitle.length < 2) {
          throw new ApiError(
            400,
            'Configured payout method is missing a valid account holder title.'
          );
        }
        if (creator.payoutMethod.methodType === 'BANK_TRANSFER') {
          if (bankName.length < 2 || !/^[A-Z0-9]{8,34}$/i.test(resolvedAccount.replace(/\s+/g, ''))) {
            throw new ApiError(
              400,
              'Configured bank payout method details are invalid. Please update payout method.'
            );
          }
        } else if (!/^(03\d{9}|923\d{9})$/.test(resolvedAccount.replace(/[\s-]/g, ''))) {
          throw new ApiError(
            400,
            `Configured ${creator.payoutMethod.methodType} mobile account is invalid. Please update payout method.`
          );
        }

        const resolvedSub = resolveEffectiveSubscription(creator);
        const planPerms =
          typeof Payout.getPlanPermissions === 'function'
            ? Payout.getPlanPermissions(resolvedSub.effectivePlanCode)
            : null;
        if (
          planPerms &&
          Number.isSafeInteger(planPerms.maxSinglePayoutMinor) &&
          amountMinor > planPerms.maxSinglePayoutMinor
        ) {
          throw new ApiError(
            400,
            `Payout amount (${amountMinor}) exceeds maximum single payout limit (${planPerms.maxSinglePayoutMinor}) for ${resolvedSub.effectivePlanCode} plan.`
          );
        }
        const effectiveMinPayoutMinor = planPerms
          ? planPerms.allowCustomMinimumThreshold
            ? Math.max(MIN_PAYOUT_AMOUNT_MINOR, planPerms.minPayoutMinor)
            : planPerms.minPayoutMinor
          : MIN_PAYOUT_AMOUNT_MINOR;

        if (amountMinor < effectiveMinPayoutMinor) {
          throw new ApiError(
            400,
            `Payout amount must be at least ${effectiveMinPayoutMinor} minor units for your plan.`
          );
        }

        const existingPending = await Payout.countDocuments({
          tenantId: creatorTenantId,
          creatorId: creator._id,
          status: { $in: ACTIVE_PAYOUT_QUERY_STATUSES }
        }).session(session);
        if (existingPending > 0) {
          throw new ApiError(
            409,
            'You already have an active payout request in progress.'
          );
        }

        const debit = await Creator.updateOne(
          {
            _id: creator._id,
            tenantId: creatorTenantId,
            earningsBalance: { $gte: amountMinor }
          },
          { $inc: { earningsBalance: -amountMinor, payoutLockedBalance: amountMinor } },
          { allowSensitiveUpdate: true, ...(session ? { session } : {}) }
        );
        if (debit.modifiedCount !== 1) {
          throw new ApiError(
            400,
            'Insufficient available earningsBalance for this payout.'
          );
        }

        const payoutPayload = {
          tenantId: creatorTenantId,
          creatorId: creator._id,
          planContext: {
            subscriptionPlan: resolvedSub.configuredPlanCode,
            effectivePlan: resolvedSub.effectivePlanCode,
            subscriptionExpiresAt: resolvedSub.expiresAt || null,
            subscriptionExpired: Boolean(resolvedSub.isExpired),
            requestedFeatures: ['BASIC_PAYOUT']
          },
          amountMinor,
          currencyUnit: 'PKR_MINOR',
          minimumPayoutMinor: effectiveMinPayoutMinor,
          methodSnapshot: {
            methodType: creator.payoutMethod.methodType,
            accountTitle,
            accountNumber: resolvedAccount,
            bankName,
            ibanOrRoutingCode:
              creator.payoutMethod.methodType === 'BANK_TRANSFER' ? resolvedAccount : ''
          },
          status: 'PENDING',
          idempotencyKey: resolvedIdempotencyKey,
          balanceLocked: true,
          lockedAmountMinor: amountMinor
        };

        let createdDoc;
        try {
          const created = session
            ? await Payout.create([payoutPayload], { session })
            : [await Payout.create(payoutPayload)];
          createdDoc = created[0];

          await writeAudit(
            session,
            req.creatorId,
            'REQUEST_PAYOUT',
            'Payout',
            createdDoc._id,
            req,
            {
              tenantId: creatorTenantId,
              actorRole: 'Creator',
              actorModel: 'Creator',
              creatorId: creator._id,
              amount: amountMinor,
              amountMinor,
              idempotencyKey: resolvedIdempotencyKey,
              methodType: creator.payoutMethod.methodType
            }
          );

          await triggerPayoutAlert({
            tenantId: creatorTenantId,
            creatorId: creator._id,
            title: 'Payout Request Submitted',
            message: `Withdrawal request of ${amountMinor} minor units via ${creator.payoutMethod.methodType} submitted for approval.`,
            severity: 'INFO',
            dedupKey: `payout-req:${createdDoc._id.toString()}`,
            metadata: {
              payoutId: createdDoc._id,
              amount: amountMinor,
              amountMinor,
              methodType: creator.payoutMethod.methodType
            },
            session
          });
        } catch (createErr) {
          if (!session) {
            const compensate = await Creator.updateOne(
              {
                _id: creator._id,
                tenantId: creatorTenantId,
                payoutLockedBalance: { $gte: amountMinor }
              },
              {
                $inc: {
                  payoutLockedBalance: -amountMinor,
                  earningsBalance: amountMinor
                }
              },
              { allowSensitiveUpdate: true }
            );
            if (compensate.modifiedCount !== 1) {
              throw new ApiError(
                500,
                `Payout creation failed (${createErr?.message || 'DB error'}) and wallet balance compensation did not complete.`
              );
            }
          }
          throw createErr;
        }

        return { payout: createdDoc, idempotentReplay: false };
      });

      if (outcome.idempotentReplay) {
        return res.status(200).json({
          message: 'Payout request already submitted.',
          payout: serializePayoutResponse(outcome.payout),
          idempotentReplay: true
        });
      }

      res.status(201).json({
        message: 'Payout request submitted.',
        payout: serializePayoutResponse(outcome.payout)
      });
    } catch (error) {
      if (error?.code === 11000) {
        try {
          if (clientIdempotencyKey && creatorTenantId) {
            const existing = await Payout.findOne({
              tenantId: creatorTenantId,
              idempotencyKey: clientIdempotencyKey
            }).lean();
            if (existing) {
              if (
                String(existing.creatorId) !== String(req.creatorId) ||
                resolvePayoutAmountMinor(existing) !== requestedAmountMinor
              ) {
                return next(
                  new ApiError(
                    409,
                    'Idempotency key already used for a different payout request.'
                  )
                );
              }
              return res.status(200).json({
                message: 'Payout request already submitted.',
                payout: serializePayoutResponse(existing),
                idempotentReplay: true
              });
            }
          }
          return next(
            new ApiError(409, 'You already have an active payout request in progress.')
          );
        } catch (lookupErr) {
          return next(lookupErr);
        }
      }
      next(error);
    }
  }
);

app.get(
  '/api/creator/payouts',
  authenticateCreator(['Creator']),
  async (req, res, next) => {
    try {
      const creatorTenantId = resolveStrictPayoutTenantId(req.creator);
      await assertPayoutTenantScope(req, creatorTenantId);

      const { page, limit, skip } = parsePagination(req.query);

      const filter = { tenantId: creatorTenantId, creatorId: req.creatorId };
      if (req.query.status !== undefined && req.query.status !== '') {
        if (typeof req.query.status !== 'string' || !normalizePayoutStatus(req.query.status)) {
          throw new ApiError(400, 'Invalid payout status filter.');
        }
        filter.status = { $in: expandPayoutStatusQueryValues(req.query.status) };
      }

      const [creatorDoc, payouts, total] = await Promise.all([
        Creator.findOne({ _id: req.creatorId, tenantId: creatorTenantId })
          .select(
            'earningsBalance pendingBalance payoutLockedBalance refundHoldBalance payoutMethod'
          )
          .lean(),
        Payout.find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .lean(),
        Payout.countDocuments(filter)
      ]);
      if (!creatorDoc) {
        throw new ApiError(404, 'Creator not found in tenant scope.');
      }

      res.json({
        wallet: creatorDoc,
        payouts: payouts.map(serializePayoutResponse),
        pagination: buildPaginationMeta(page, limit, total)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.get(
  '/api/admin/payouts',
  authenticateCreator(['Admin', 'SuperAdmin']),
  AdminRoleGuard(['Admin', 'SuperAdmin']),
  async (req, res, next) => {
    try {
      const actorTenantId = resolveStrictPayoutTenantId(req.creator);
      const isSuperAdmin = isSuperAdminRole(req.creatorRole);
      const requestedTenantId = extractRequestedPayoutTenantInput(req);
      const scopedTenantId = await assertPayoutTenantScope(req, actorTenantId, {
        allowSuperAdminCrossTenant: true
      });

      const { page, limit, skip } = parsePagination(req.query);
      const filter = {};
      if (!isSuperAdmin) {
        filter.tenantId = scopedTenantId;
      } else if (requestedTenantId) {
        filter.tenantId = scopedTenantId;
      }

      if (req.query.status !== undefined && req.query.status !== '') {
        if (typeof req.query.status !== 'string' || !normalizePayoutStatus(req.query.status)) {
          throw new ApiError(400, 'Invalid payout status filter.');
        }
        filter.status = { $in: expandPayoutStatusQueryValues(req.query.status) };
      }
      if (req.query.creatorId) {
        if (!validObjectId(req.query.creatorId)) {
          throw new ApiError(400, 'Invalid creatorId filter.');
        }
        if (filter.tenantId) {
          const targetCreator = await Creator.findById(req.query.creatorId)
            .select('_id tenantId')
            .lean();
          if (
            targetCreator &&
            normalizeStrictTenantId(targetCreator.tenantId) !== filter.tenantId
          ) {
            await triggerUnauthorizedAccessAlert({
              tenantId: actorTenantId,
              actorId: req.creatorId || null,
              actorRole: req.creatorRole || 'Unknown',
              path: req.originalUrl,
              method: req.method,
              ipAddress: req.ip,
              reason: `Cross-tenant creator payout filter blocked (targetCreator=${req.query.creatorId})`
            }).catch(() => {});
            throw new ApiError(403, 'Cross-tenant creator payout access denied.');
          }
        }
        filter.creatorId = req.query.creatorId;
      }

      const [payouts, total] = await Promise.all([
        Payout.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
        Payout.countDocuments(filter)
      ]);

      res.json({
        payouts: payouts.map(serializePayoutResponse),
        pagination: buildPaginationMeta(page, limit, total)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.patch(
  '/api/admin/payouts/:id',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid payout ID.');
      }
      const actorTenantId = resolveStrictPayoutTenantId(req.creator);
      const isSuperAdmin = isSuperAdminRole(req.creatorRole);
      const requestedTenantId = extractRequestedPayoutTenantInput(req);
      const scopedTenantId = await assertPayoutTenantScope(req, actorTenantId, {
        allowSuperAdminCrossTenant: true
      });

      const { status, payoutReference, rejectionReason } = req.body || {};
      const normalizedDecision = normalizePayoutStatus(status);

      if (!['PAID', 'REJECTED'].includes(normalizedDecision)) {
        throw new ApiError(
          400,
          'Payout decision status must be Paid or Rejected.'
        );
      }

      const payoutSnapshot = await Payout.findById(req.params.id).lean();
      if (!payoutSnapshot) {
        throw new ApiError(404, 'Payout request not found.');
      }
      const payoutTenantId = normalizeStrictTenantId(payoutSnapshot.tenantId);
      if (!payoutTenantId) {
        throw new ApiError(
          409,
          'Payout record is missing tenant ownership metadata.'
        );
      }
      if (!isSuperAdmin && payoutTenantId !== actorTenantId) {
        await triggerUnauthorizedAccessAlert({
          tenantId: actorTenantId,
          actorId: req.creatorId || null,
          actorRole: req.creatorRole || 'Unknown',
          path: req.originalUrl,
          method: req.method,
          ipAddress: req.ip,
          reason: `Cross-tenant payout decision blocked (payout=${req.params.id})`
        }).catch(() => {});
        throw new ApiError(403, 'Cross-tenant payout access denied.');
      }
      if (requestedTenantId && requestedTenantId !== scopedTenantId) {
        throw new ApiError(403, 'Cross-tenant payout access denied.');
      }
      if (requestedTenantId && requestedTenantId !== payoutTenantId) {
        throw new ApiError(403, 'Cross-tenant payout access denied.');
      }

      const payoutAmountMinor = resolvePayoutAmountMinor(payoutSnapshot);
      if (
        !Number.isSafeInteger(payoutAmountMinor) ||
        !Number.isSafeInteger(payoutSnapshot.amountMinor) ||
        typeof payoutSnapshot.idempotencyKey !== 'string' ||
        payoutSnapshot.idempotencyKey.trim().length < 8
      ) {
        throw new ApiError(
          409,
          'Payout record is missing required schema fields (amountMinor or idempotencyKey); database migration is required before processing.'
        );
      }

      const payoutCreator = await Creator.findOne({
        _id: payoutSnapshot.creatorId,
        tenantId: payoutTenantId
      })
        .select('_id tenantId')
        .lean();
      if (!payoutCreator) {
        throw new ApiError(
          409,
          'Payout creator ownership does not match payout tenant.'
        );
      }

      const currentSnapshotStatus = normalizePayoutStatus(payoutSnapshot.status);
      if (!['PENDING', 'PROCESSING', 'APPROVED'].includes(currentSnapshotStatus)) {
        throw new ApiError(
          409,
          `Payout is already ${payoutSnapshot.status}.`
        );
      }

      let gatewayDisbursementRef =
        typeof payoutReference === 'string' && payoutReference.trim()
          ? payoutReference.trim().slice(0, 120)
          : '';

      if (normalizedDecision === 'PAID') {
        if (
          gatewayDisbursementRef &&
          !/^[A-Za-z0-9._-]{4,120}$/.test(gatewayDisbursementRef)
        ) {
          throw new ApiError(
            400,
            'payoutReference must be 4-120 characters using letters, numbers, dots, underscores, or hyphens.'
          );
        }

        if (
          !gatewayDisbursementRef &&
          !PAYOUT_DISBURSEMENT_URL &&
          !PAYOUT_ALLOW_MANUAL_DISBURSEMENT
        ) {
          throw new ApiError(
            400,
            'Valid payoutReference is required when marking Paid.'
          );
        }

        const tentativeRef =
          gatewayDisbursementRef ||
          `PROC-${String(payoutSnapshot._id).slice(-8).toUpperCase()}`;

        await withTransaction(async (session) => {
          const p = await Payout.findOne({
            _id: req.params.id,
            tenantId: payoutTenantId
          }).session(session);
          if (
            !p ||
            !['PENDING', 'PROCESSING', 'APPROVED'].includes(
              normalizePayoutStatus(p.status)
            )
          ) {
            throw new ApiError(409, 'Payout could not be locked for processing.');
          }
          p.status = 'PROCESSING';
          p.payoutReference = tentativeRef;
          p.processedBy = req.creatorId;
          await p.save(session ? { session } : undefined);
        });

        let disbursement;
        try {
          disbursement = await executePayoutDisbursement({
            payoutId: payoutSnapshot._id,
            creatorId: payoutSnapshot.creatorId,
            amountMinor: payoutAmountMinor,
            methodSnapshot: payoutSnapshot.methodSnapshot
          });
        } catch (disbErr) {
          const failureMsg = `Disbursement attempt failed: ${String(disbErr?.message || 'Gateway error').slice(0, 240)}`;
          try {
            await withTransaction(async (session) => {
              const failedPayout = await Payout.findOne({
                _id: req.params.id,
                tenantId: payoutTenantId
              }).session(session);
              if (!failedPayout) {
                throw new ApiError(
                  404,
                  'Payout request not found during disbursement failure rollback.'
                );
              }
              if (normalizePayoutStatus(failedPayout.status) !== 'PROCESSING') {
                throw new ApiError(
                  409,
                  `Unexpected payout status during rollback: ${failedPayout.status}.`
                );
              }

              const restore = await Creator.updateOne(
                {
                  _id: failedPayout.creatorId,
                  tenantId: payoutTenantId,
                  payoutLockedBalance: { $gte: payoutAmountMinor }
                },
                {
                  $inc: {
                    payoutLockedBalance: -payoutAmountMinor,
                    earningsBalance: payoutAmountMinor
                  }
                },
                { allowSensitiveUpdate: true, ...(session ? { session } : {}) }
              );
              if (restore.modifiedCount !== 1) {
                throw new ApiError(
                  409,
                  'Failed to restore creator locked balance after disbursement error.'
                );
              }

              try {
                failedPayout.status = 'FAILED';
                failedPayout.failureReason = failureMsg;
                failedPayout.processedBy = req.creatorId;
                failedPayout.processedAt = new Date();
                await failedPayout.save(session ? { session } : undefined);
              } catch (saveErr) {
                if (!session) {
                  const relock = await Creator.updateOne(
                    {
                      _id: failedPayout.creatorId,
                      tenantId: payoutTenantId,
                      earningsBalance: { $gte: payoutAmountMinor }
                    },
                    {
                      $inc: {
                        payoutLockedBalance: payoutAmountMinor,
                        earningsBalance: -payoutAmountMinor
                      }
                    },
                    { allowSensitiveUpdate: true }
                  );
                  if (relock.modifiedCount !== 1) {
                    throw new ApiError(
                      500,
                      `Disbursement failure save aborted and compensating relock failed: ${saveErr?.message || 'Unknown error'}`
                    );
                  }
                }
                throw saveErr;
              }

              await writeAudit(
                session,
                req.creatorId,
                'PAYOUT_FAILED',
                'Payout',
                failedPayout._id,
                req,
                {
                  tenantId: payoutTenantId,
                  actorRole: req.creatorRole,
                  actorModel: 'Creator',
                  creatorId: failedPayout.creatorId,
                  amount: payoutAmountMinor,
                  amountMinor: payoutAmountMinor,
                  failureReason: failureMsg
                }
              );

              await triggerPayoutAlert({
                tenantId: payoutTenantId,
                creatorId: failedPayout.creatorId,
                title: 'Payout Disbursement Failed',
                message: `Payout disbursement failed for ${payoutAmountMinor} minor units: ${disbErr?.message || 'Gateway error'}. Balance unlocked.`,
                severity: 'HIGH',
                dedupKey: `payout-disb-err:${failedPayout._id.toString()}:${Date.now()}`,
                metadata: {
                  payoutId: failedPayout._id,
                  amount: payoutAmountMinor,
                  amountMinor: payoutAmountMinor
                },
                session
              });
            });
          } catch (rollbackErr) {
            console.error(
              '[PAYOUT_DISBURSEMENT_ROLLBACK_ERROR]',
              rollbackErr?.message || rollbackErr
            );
            throw new ApiError(
              500,
              `Payout disbursement failed (${disbErr?.message || 'Gateway error'}) and failure rollback failed: ${rollbackErr?.message || 'Unknown error'}`
            );
          }
          throw disbErr;
        }

        if (
          disbursement.disbursedImmediately &&
          typeof disbursement.referenceId === 'string' &&
          /^[A-Za-z0-9._-]{4,120}$/.test(disbursement.referenceId.trim())
        ) {
          gatewayDisbursementRef = disbursement.referenceId.trim();
        } else if (!gatewayDisbursementRef) {
          gatewayDisbursementRef = `MANUAL-SET-${String(payoutSnapshot._id).slice(-8).toUpperCase()}`;
        }
      }

      const updatedPayout = await withTransaction(async (session) => {
        const payout = await Payout.findOne({
          _id: req.params.id,
          tenantId: payoutTenantId
        }).session(session);
        if (!payout) {
          throw new ApiError(404, 'Payout request not found.');
        }
        const currentStatus = normalizePayoutStatus(payout.status);
        if (!['PENDING', 'PROCESSING', 'APPROVED'].includes(currentStatus)) {
          throw new ApiError(409, `Payout is already ${payout.status}.`);
        }

        const amountMinor = resolvePayoutAmountMinor(payout);
        if (!Number.isSafeInteger(amountMinor) || amountMinor <= 0) {
          throw new ApiError(409, 'Payout record has an invalid amountMinor.');
        }

        let balanceAdjustedNonTx = false;
        let balanceCompInc = null;

        if (normalizedDecision === 'PAID') {
          const releaseLock = await Creator.updateOne(
            {
              _id: payout.creatorId,
              tenantId: payoutTenantId,
              payoutLockedBalance: { $gte: amountMinor }
            },
            { $inc: { payoutLockedBalance: -amountMinor } },
            { allowSensitiveUpdate: true, ...(session ? { session } : {}) }
          );
          if (releaseLock.modifiedCount !== 1) {
            throw new ApiError(409, 'Creator locked balance mismatch.');
          }
          balanceAdjustedNonTx = !session;
          balanceCompInc = { payoutLockedBalance: amountMinor };

          payout.status = 'PAID';
          payout.payoutReference = gatewayDisbursementRef;
          payout.disbursementKey =
            payout.disbursementKey || `disb-${payout._id.toString()}`;
          payout.processedBy = req.creatorId;
          payout.processedAt = new Date();
        } else {
          const reason =
            typeof rejectionReason === 'string' && rejectionReason.trim()
              ? rejectionReason.trim().slice(0, 300)
              : 'Rejected by SuperAdmin';

          const refundLock = await Creator.updateOne(
            {
              _id: payout.creatorId,
              tenantId: payoutTenantId,
              payoutLockedBalance: { $gte: amountMinor }
            },
            {
              $inc: {
                payoutLockedBalance: -amountMinor,
                earningsBalance: amountMinor
              }
            },
            { allowSensitiveUpdate: true, ...(session ? { session } : {}) }
          );
          if (refundLock.modifiedCount !== 1) {
            throw new ApiError(
              409,
              'Failed to unlock creator balance on rejection.'
            );
          }
          balanceAdjustedNonTx = !session;
          balanceCompInc = {
            payoutLockedBalance: amountMinor,
            earningsBalance: -amountMinor
          };

          payout.status = 'REJECTED';
          payout.rejectionReason = reason;
          payout.processedBy = req.creatorId;
          payout.processedAt = new Date();
        }

        try {
          await payout.save(session ? { session } : undefined);
          await writeAudit(
            session,
            req.creatorId,
            `PAYOUT_${normalizedDecision}`,
            'Payout',
            payout._id,
            req,
            {
              tenantId: payoutTenantId,
              actorRole: req.creatorRole,
              actorModel: 'Creator',
              creatorId: payout.creatorId,
              amount: amountMinor,
              amountMinor,
              payoutReference: payout.payoutReference || '',
              rejectionReason: payout.rejectionReason || ''
            }
          );

          await triggerPayoutAlert({
            tenantId: payoutTenantId,
            creatorId: payout.creatorId,
            title:
              normalizedDecision === 'PAID'
                ? `Payout Approved & Disbursed (${amountMinor})`
                : `Payout Rejected (${amountMinor})`,
            message:
              normalizedDecision === 'PAID'
                ? `Your payout of ${amountMinor} minor units has been paid (Ref: ${payout.payoutReference}).`
                : `Your payout of ${amountMinor} minor units was rejected: ${payout.rejectionReason}. Balance unlocked.`,
            severity: normalizedDecision === 'PAID' ? 'INFO' : 'WARNING',
            dedupKey: `payout-dec:${payout._id.toString()}:${normalizedDecision}`,
            metadata: {
              payoutId: payout._id,
              amount: amountMinor,
              amountMinor,
              status: normalizedDecision,
              payoutReference: payout.payoutReference || '',
              rejectionReason: payout.rejectionReason || ''
            },
            session
          });
        } catch (persistErr) {
          if (balanceAdjustedNonTx && balanceCompInc) {
            const compFilter = {
              _id: payout.creatorId,
              tenantId: payoutTenantId
            };
            if (normalizedDecision === 'REJECTED') {
              compFilter.earningsBalance = { $gte: amountMinor };
            }
            const compResult = await Creator.updateOne(
              compFilter,
              { $inc: balanceCompInc },
              { allowSensitiveUpdate: true }
            );
            if (compResult.modifiedCount !== 1) {
              throw new ApiError(
                500,
                `Payout settlement aborted (${persistErr?.message || 'DB error'}) and wallet balance compensation did not complete.`
              );
            }
          }
          throw persistErr;
        }

        return payout;
      });

      res.json({
        message: `Payout ${normalizedDecision.toLowerCase()} successfully.`,
        payout: serializePayoutResponse(updatedPayout)
      });
    } catch (error) {
      next(error);
    }
  }
);

// --- Sub-Part 4.6: Customer Profile & Addresses ---

app.patch(
  '/api/customer/profile',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      const { name, fullName, phone } = req.body || {};
      const nextName =
        typeof fullName === 'string' && fullName.trim()
          ? fullName.trim()
          : typeof name === 'string'
            ? name.trim()
            : undefined;
      const updates = {};

      if (nextName !== undefined) {
        if (nextName.length < 2 || nextName.length > 100) {
          throw new ApiError(400, 'Name must be between 2 and 100 characters.');
        }
        updates.fullName = nextName;
      }

      if (phone !== undefined) {
        if (typeof phone !== 'string' || !phone.trim() || phone.trim().length > 20) {
          throw new ApiError(400, 'Invalid phone number.');
        }
        updates.phone = phone.trim();
      }

      if (Object.keys(updates).length === 0) {
        throw new ApiError(400, 'No valid profile fields provided.');
      }

      const updatedCustomer = await withTransaction(async (session) => {
        const customer = await Customer.findById(req.customerId).session(session);
        if (!customer) {
          throw new ApiError(404, 'Customer account not found.');
        }
        const before = {
          fullName: getCustomerDisplayName(customer),
          phone: customer.phone || ''
        };
        Object.assign(customer, updates);
        await customer.save(session ? { session } : undefined);

        await writeAudit(
          session,
          req.customerId,
          'UPDATE_CUSTOMER_PROFILE',
          'Customer',
          customer._id,
          req,
          {
            tenantId: normalizeTenantId(customer.tenantId),
            actorRole: 'Customer',
            actorModel: 'Customer',
            changes: {
              before,
              after: {
                fullName: getCustomerDisplayName(customer),
                phone: customer.phone || ''
              }
            }
          }
        );

        return customer;
      });

      const resolvedName = getCustomerDisplayName(updatedCustomer);
      res.json({
        message: 'Customer profile updated.',
        profile: {
          id: updatedCustomer._id,
          name: resolvedName,
          fullName: resolvedName,
          email: updatedCustomer.email,
          phone: updatedCustomer.phone || ''
        }
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/customer/addresses',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      const validated = validateAddressPayload(req.body, { requireAll: true });
      const savedAddress = await withTransaction(async (session) => {
        const customer = await Customer.findById(req.customerId).session(session);
        if (validated.isDefault === true) {
          customer.addresses.forEach((address) => {
            address.isDefault = false;
          });
        }
        customer.addresses.push({
          label: validated.title,
          recipientName: getCustomerDisplayName(customer) || 'Customer',
          line1: validated.street,
          city: validated.city,
          phone: validated.phone,
          isDefault: validated.isDefault === true || customer.addresses.length === 0
        });
        await customer.save(session ? { session } : undefined);
        return customer.addresses[customer.addresses.length - 1];
      });

      res
        .status(201)
        .json({ message: 'Address saved.', address: savedAddress });
    } catch (error) {
      next(error);
    }
  }
);

app.get(
  '/api/customer/addresses',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      res.json({ addresses: req.customer.addresses });
    } catch (error) {
      next(error);
    }
  }
);

app.patch(
  '/api/customer/addresses/:addressId',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.addressId)) {
        throw new ApiError(400, 'Invalid address ID.');
      }
      const updates = validateAddressPayload(req.body, { requireAll: false });

      const updatedAddress = await withTransaction(async (session) => {
        const customer = await Customer.findById(req.customerId).session(session);
        if (!customer) {
          throw new ApiError(404, 'Customer account not found.');
        }
        const target = customer.addresses.id(req.params.addressId);
        if (!target) {
          throw new ApiError(404, 'Address not found.');
        }

        if (updates.isDefault === true) {
          customer.addresses.forEach((addr) => {
            addr.isDefault = String(addr._id) === String(target._id);
          });
        }

        if (updates.title !== undefined) target.label = updates.title;
        if (updates.street !== undefined) target.line1 = updates.street;
        if (updates.city !== undefined) target.city = updates.city;
        if (updates.phone !== undefined) target.phone = updates.phone;
        if (updates.isDefault !== undefined) target.isDefault = updates.isDefault;

        await customer.save(session ? { session } : undefined);
        await writeAudit(
          session,
          req.customerId,
          'UPDATE_CUSTOMER_ADDRESS',
          'Customer',
          customer._id,
          req,
          {
            tenantId: normalizeTenantId(customer.tenantId),
            actorRole: 'Customer',
            actorModel: 'Customer',
            addressId: target._id
          }
        );

        return target;
      });

      res.json({ message: 'Address updated.', address: updatedAddress });
    } catch (error) {
      next(error);
    }
  }
);

app.delete(
  '/api/customer/addresses/:addressId',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.addressId)) {
        throw new ApiError(400, 'Invalid address ID.');
      }

      const result = await withTransaction(async (session) => {
        const customer = await Customer.findById(req.customerId).session(session);
        if (!customer) {
          throw new ApiError(404, 'Customer account not found.');
        }
        const target = customer.addresses.id(req.params.addressId);
        if (!target) {
          throw new ApiError(404, 'Address not found.');
        }

        const wasDefault = Boolean(target.isDefault);
        const removedId = target._id;
        target.deleteOne();

        if (wasDefault && customer.addresses.length > 0) {
          customer.addresses[0].isDefault = true;
        }

        await customer.save(session ? { session } : undefined);
        await writeAudit(
          session,
          req.customerId,
          'DELETE_CUSTOMER_ADDRESS',
          'Customer',
          customer._id,
          req,
          {
            tenantId: normalizeTenantId(customer.tenantId),
            actorRole: 'Customer',
            actorModel: 'Customer',
            addressId: removedId,
            remainingAddresses: customer.addresses.length
          }
        );

        return {
          deletedAddressId: removedId,
          addresses: customer.addresses
        };
      });

      res.json({
        message: 'Address deleted.',
        deletedAddressId: result.deletedAddressId,
        addresses: result.addresses
      });
    } catch (error) {
      next(error);
    }
  }
);

// --- Sub-Part 4.7: Product Routes, Reviews & Quota ---

app.post('/api/products', authenticateCreator(), async (req, res, next) => {
  try {
    const { targetCreatorId, doc } = validateProductPayload(req.body, req);

    const product = await withTransaction(async (session) => {
      const targetCreator = await Creator.findOne({
        _id: targetCreatorId,
        isDeleted: false,
        isVerified: true,
        accountStatus: 'Active'
      }).session(session);
      if (!targetCreator) {
        throw new ApiError(404, 'Target creator is unavailable.');
      }

      await assertProductQuotaAvailable(session, targetCreator);
      const creatorTenantId = normalizeTenantId(targetCreator.tenantId);
      if (
        !isSuperAdminRole(req.creatorRole) &&
        creatorTenantId !== normalizeTenantId(req.creator.tenantId)
      ) {
        await triggerUnauthorizedAccessAlert({
          tenantId: normalizeTenantId(req.creator.tenantId),
          actorId: req.creatorId,
          actorRole: req.creatorRole,
          path: req.originalUrl,
          method: req.method,
          ipAddress: req.ip,
          reason: `Cross-tenant product create denied for creator ${targetCreator._id}`
        }).catch(() => {});
        throw new ApiError(403, 'Cross-tenant product management is forbidden.');
      }

      const created = session
        ? await Product.create(
            [
              {
                tenantId: creatorTenantId,
                creatorId: targetCreator._id,
                ...doc
              }
            ],
            { session }
          )
        : [
            await Product.create({
              tenantId: creatorTenantId,
              creatorId: targetCreator._id,
              ...doc
            })
          ];

      await writeAudit(
        session,
        req.creatorId,
        'CREATE_PRODUCT',
        'Product',
        created[0]._id,
        req,
        {
          tenantId: creatorTenantId,
          actorRole: req.creatorRole,
          actorModel: 'Creator',
          creatorId: targetCreator._id,
          sku: doc.sku
        }
      );
      await checkAndEmitStockAlerts(session, created[0]);
      return created[0];
    });

    res
      .status(201)
      .json({ message: 'Product created successfully.', product });
  } catch (error) {
    if (error.code === 11000) {
      return next(new ApiError(409, 'Product SKU already exists.'));
    }
    next(error);
  }
});

app.get('/api/products', async (req, res, next) => {
  try {
    const { page, limit, skip } = parsePagination(req.query);
    const filter = { isActive: true, isDeleted: false };
    if (typeof req.query.tenantId === 'string' && req.query.tenantId.trim()) {
      filter.tenantId = normalizeTenantId(req.query.tenantId);
    }
    if (req.query.creatorId) {
      if (!validObjectId(req.query.creatorId)) {
        throw new ApiError(400, 'Invalid creator ID.');
      }
      filter.creatorId = req.query.creatorId;
    }
    if (typeof req.query.category === 'string' && req.query.category.trim()) {
      filter.category = req.query.category.trim();
    }

    if (filter.creatorId) {
      const creatorQuery = {
        _id: filter.creatorId,
        isDeleted: false,
        isVerified: true,
        accountStatus: 'Active'
      };
      if (filter.tenantId) {
        creatorQuery.tenantId = filter.tenantId;
      }
      const creator = await Creator.findOne(creatorQuery).lean();

      if (!creator) {
        return res.json({
          products: [],
          pagination: buildPaginationMeta(page, limit, 0)
        });
      }

      const visibleResult = await fetchVisibleProductsForCreator(
        creator,
        { ...filter, tenantId: normalizeTenantId(creator.tenantId) },
        { page, limit, skip }
      );
      return res.json({
        products: visibleResult.products,
        visibility: {
          policy: EXPIRED_PLAN_STOREFRONT_MODE,
          quotaCapApplied: visibleResult.quotaCapApplied,
          visibleQuotaLimit: visibleResult.visibleQuotaLimit
        },
        pagination: buildPaginationMeta(
          page,
          limit,
          visibleResult.totalProducts
        )
      });
    }

    const [products, total] = await Promise.all([
      Product.find(filter)
        .select('-__v')
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      Product.countDocuments(filter)
    ]);
    res.json({
      products,
      pagination: buildPaginationMeta(page, limit, total)
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/products/:id/reviews', async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid product ID.');
    }
    const { page, limit, skip } = parsePagination(req.query, 10, 50);

    const product = await Product.findOne({
      _id: req.params.id,
      isDeleted: false
    })
      .select('name reviews ratingsAverage ratingsQuantity')
      .lean();

    if (!product) {
      throw new ApiError(404, 'Product not found.');
    }

    const allReviews = Array.isArray(product.reviews)
      ? [...product.reviews].reverse()
      : [];
    const paginatedReviews = allReviews.slice(skip, skip + limit);

    res.json({
      productId: product._id,
      productName: product.name,
      averageRating: product.ratingsAverage ?? 0,
      reviewCount: product.ratingsQuantity ?? allReviews.length,
      reviews: paginatedReviews,
      pagination: buildPaginationMeta(page, limit, allReviews.length)
    });
  } catch (error) {
    next(error);
  }
});

app.post(
  '/api/products/:id/reviews',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid product ID.');
      }
      const { rating, comment } = req.body || {};

      if (!Number.isSafeInteger(rating) || rating < 1 || rating > 5) {
        throw new ApiError(400, 'Rating must be an integer between 1 and 5.');
      }
      if (comment !== undefined && typeof comment !== 'string') {
        throw new ApiError(400, 'Comment must be a string.');
      }
      const cleanComment =
        typeof comment === 'string' ? comment.trim().slice(0, 1000) : '';

      const reviewOutcome = await withTransaction(async (session) => {
        const customerTenantId = normalizeTenantId(req.customer.tenantId);
        const product = await Product.findOne({
          _id: req.params.id,
          isDeleted: false
        }).session(session);
        if (!product) {
          throw new ApiError(404, 'Product not found.');
        }
        if (normalizeTenantId(product.tenantId) !== customerTenantId) {
          throw new ApiError(403, 'Cross-tenant product review is forbidden.');
        }

        const deliveredPurchase = await Order.exists({
          tenantId: customerTenantId,
          customerId: req.customerId,
          orderStatus: 'Delivered',
          'cartItems.productId': product._id
        }).session(session);

        if (!deliveredPurchase) {
          throw new ApiError(
            403,
            'Only customers with a delivered order for this product can submit a review.'
          );
        }

        if (!Array.isArray(product.reviews)) {
          product.reviews = [];
        }

        const existingIndex = product.reviews.findIndex(
          (r) => String(r.customerId) === String(req.customerId)
        );

        const reviewEntry = {
          customerId: req.customerId,
          customerName: getCustomerDisplayName(req.customer),
          rating,
          comment: cleanComment,
          updatedAt: new Date()
        };

        if (existingIndex >= 0) {
          product.reviews[existingIndex] = {
            ...product.reviews[existingIndex].toObject?.(),
            ...reviewEntry
          };
        } else {
          product.reviews.push(reviewEntry);
        }

        const count = product.reviews.length;
        const sum = product.reviews.reduce(
          (acc, item) => acc + (Number(item.rating) || 0),
          0
        );
        product.ratingsQuantity = count;
        product.ratingsAverage =
          count > 0 ? Number((sum / count).toFixed(2)) : 0;

        await product.save(session ? { session } : undefined);

        await writeAudit(
          session,
          req.customerId,
          existingIndex >= 0
            ? 'UPDATE_PRODUCT_REVIEW'
            : 'CREATE_PRODUCT_REVIEW',
          'Product',
          product._id,
          req,
          {
            tenantId: normalizeTenantId(product.tenantId),
            actorRole: 'Customer',
            actorModel: 'Customer',
            creatorId: product.creatorId,
            rating
          }
        );

        return {
          productId: product._id,
          averageRating: product.ratingsAverage,
          reviewCount: product.ratingsQuantity,
          review: reviewEntry,
          updatedExisting: existingIndex >= 0
        };
      });

      res.status(reviewOutcome.updatedExisting ? 200 : 201).json({
        message: reviewOutcome.updatedExisting
          ? 'Review updated successfully.'
          : 'Review submitted successfully.',
        ...reviewOutcome
      });
    } catch (error) {
      next(error);
    }
  }
);

app.patch('/api/products/:id', authenticateCreator(), async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid product ID.');
    }
    const updates = validateProductUpdatePayload(req.body);

    const updated = await withTransaction(async (session) => {
      const filter = { _id: req.params.id, isDeleted: false };
      if (!isSuperAdminRole(req.creatorRole)) {
        filter.tenantId = normalizeTenantId(req.creator.tenantId);
      }
      if (!isAdminRole(req.creatorRole)) {
        filter.creatorId = req.creatorId;
      }

      const product = await Product.findOne(filter).session(session);
      if (!product) {
        throw new ApiError(404, 'Product not found.');
      }

      const beforeSnapshot = {
        name: product.name,
        sku: product.sku,
        price: product.price,
        stock: product.stock,
        isActive: product.isActive
      };

      Object.assign(product, updates);
      await product.save(session ? { session } : undefined);

      await writeAudit(
        session,
        req.creatorId,
        'UPDATE_PRODUCT',
        'Product',
        product._id,
        req,
        {
          tenantId: normalizeTenantId(product.tenantId),
          actorRole: req.creatorRole,
          actorModel: 'Creator',
          creatorId: product.creatorId,
          changes: {
            before: beforeSnapshot,
            after: {
              name: product.name,
              sku: product.sku,
              price: product.price,
              stock: product.stock,
              isActive: product.isActive
            }
          }
        }
      );

      await checkAndEmitStockAlerts(session, product);

      return product;
    });

    res.json({ message: 'Product updated successfully.', product: updated });
  } catch (error) {
    if (error.code === 11000) {
      return next(new ApiError(409, 'Product SKU already exists.'));
    }
    next(error);
  }
});

app.delete('/api/products/:id', authenticateCreator(), async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid product ID.');
    }

    const deletedProduct = await withTransaction(async (session) => {
      const filter = { _id: req.params.id, isDeleted: false };
      if (!isSuperAdminRole(req.creatorRole)) {
        filter.tenantId = normalizeTenantId(req.creator.tenantId);
      }
      if (!isAdminRole(req.creatorRole)) {
        filter.creatorId = req.creatorId;
      }

      const product = await Product.findOne(filter).session(session);
      if (!product) {
        throw new ApiError(404, 'Product not found.');
      }

      product.isDeleted = true;
      product.isActive = false;
      await product.save(session ? { session } : undefined);

      await writeAudit(
        session,
        req.creatorId,
        'DELETE_PRODUCT',
        'Product',
        product._id,
        req,
        {
          tenantId: normalizeTenantId(product.tenantId),
          actorRole: req.creatorRole,
          actorModel: 'Creator',
          creatorId: product.creatorId,
          sku: product.sku
        }
      );

      return product;
    });

    res.json({
      message: 'Product deleted successfully.',
      productId: deletedProduct._id
    });
  } catch (error) {
    next(error);
  }
});

// --- Sub-Part 4.8: Coupons, Multi-Vendor Checkout, Tracking, Refund & Cancellation ---

app.post(
  '/api/coupons/verify',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      const { code, items, creatorId } = req.body || {};
      if (typeof code !== 'string' || !code.trim()) {
        throw new ApiError(400, 'Coupon code is required.');
      }
      if (
        creatorId !== undefined &&
        creatorId !== null &&
        creatorId !== '' &&
        !validObjectId(creatorId)
      ) {
        throw new ApiError(400, 'Invalid creatorId.');
      }

      const creatorGroups = validateAndGroupCheckoutItems(items, creatorId);
      const cleanCode = code.trim().toUpperCase().slice(0, 40);
      const customerTenantId = normalizeTenantId(req.customer.tenantId);

      const sellerIds = creatorGroups.map((g) => g.creatorId);
      const activeCreators = await Creator.find({
        _id: { $in: sellerIds },
        isDeleted: false,
        isVerified: true,
        accountStatus: 'Active'
      })
        .select('_id tenantId')
        .lean();
      if (activeCreators.length !== sellerIds.length) {
        throw new ApiError(404, 'One of the stores is unavailable.');
      }
      if (
        activeCreators.some(
          (c) => normalizeTenantId(c.tenantId) !== customerTenantId
        )
      ) {
        throw new ApiError(403, 'Cross-tenant store access denied.');
      }

      let calculatedSubtotalMinor = 0;
      for (const group of creatorGroups) {
        for (const item of group.items) {
          const product = await Product.findOne({
            _id: item.productId,
            tenantId: customerTenantId,
            creatorId: group.creatorId,
            isActive: true,
            isDeleted: false
          }).lean();
          if (!product) {
            throw new ApiError(404, 'One of the cart products is unavailable.');
          }
          let unitPriceMinor = resolveProductUnitPriceMinor(product, null);
          if (product.variants?.length > 0) {
            if (!item.variantId) {
              throw new ApiError(400, 'Select a product variant.');
            }
            const variant = product.variants.find(
              (v) => String(v._id) === String(item.variantId)
            );
            if (!variant) {
              throw new ApiError(404, 'Product variant not found.');
            }
            unitPriceMinor = resolveProductUnitPriceMinor(product, variant);
          }
          calculatedSubtotalMinor += unitPriceMinor * item.quantity;
        }
      }

      const resolvedCoupon = await resolveCouponRecord(
        cleanCode,
        null,
        customerTenantId
      );
      if (!resolvedCoupon) {
        throw new ApiError(404, 'Coupon not found.');
      }

      const scopeCreatorId =
        creatorId ||
        (creatorGroups.length === 1 ? creatorGroups[0].creatorId : null);

      const pricing = evaluateCouponDiscountMinor(
        resolvedCoupon.coupon,
        calculatedSubtotalMinor,
        scopeCreatorId
      );

      res.json({
        valid: true,
        unit: 'minor',
        coupon: {
          code: resolvedCoupon.coupon.code,
          discountType: resolvedCoupon.coupon.discountType,
          discountValue: resolvedCoupon.coupon.discountValue,
          source: resolvedCoupon.source
        },
        pricing
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  '/api/orders',
  checkoutLimiter,
  authenticateCustomer,
  async (req, res, next) => {
    let batch = null;
    let activeGatewayRef = '';
    let gatewayAttemptStarted = false;

    try {
      const {
        creatorId,
        addressId,
        items,
        paymentMethod,
        paymentDetails,
        couponCode
      } = req.body || {};
      const method = paymentMethod === undefined ? 'COD' : paymentMethod;

      if (!validObjectId(addressId)) {
        throw new ApiError(400, 'Invalid addressId.');
      }
      if (
        creatorId !== undefined &&
        creatorId !== null &&
        creatorId !== '' &&
        !validObjectId(creatorId)
      ) {
        throw new ApiError(400, 'Invalid creatorId.');
      }

      const validatedDetails = validatePaymentMethodAndDetails(
        method,
        paymentDetails,
        VALID_PAYMENT_METHODS
      );

      const creatorGroups = validateAndGroupCheckoutItems(items, creatorId);

      const address = req.customer.addresses.id(addressId);
      if (!address) {
        throw new ApiError(400, 'Shipping address not found.');
      }

      const normalizedAddress = {
        fullName: address.recipientName || getCustomerDisplayName(req.customer),
        title: address.label || 'Home',
        street: address.line1,
        city: address.city,
        phone: address.phone
      };

      const customerTenantId = normalizeTenantId(req.customer.tenantId);

      batch = await withTransaction(async (session) => {
        return createMultiVendorChildOrders(session, {
          customerId: req.customerId,
          customerTenantId,
          customerName: getCustomerDisplayName(req.customer),
          address: normalizedAddress,
          creatorGroups,
          paymentMethod: method,
          couponCode
        });
      });

      if (method === 'COD') {
        return res.status(201).json({
          message: 'COD orders placed successfully.',
          checkoutGroupId: batch.checkoutGroupId,
          appliedCoupon: batch.appliedCoupon,
          order: batch.primaryOrder,
          orders: batch.childOrders
        });
      }

      if (method === 'JAZZCASH') {
        const jcAmount = computeGatewayMinorAmount(
          batch.grandTotalAmountMinor,
          JAZZCASH_AMOUNT_MULTIPLIER
        );
        const attemptNonce = crypto.randomBytes(2).toString('hex').toUpperCase();
        const txnRefNo = `T${batch.checkoutGroupId.replace(/[^A-Z0-9]/gi, '').slice(-14)}${attemptNonce}`;
        activeGatewayRef = txnRefNo;

        await Order.updateMany(
          {
            checkoutGroupId: batch.checkoutGroupId,
            customerId: req.customerId,
            tenantId: customerTenantId
          },
          { $set: { paymentReference: txnRefNo } }
        );
        gatewayAttemptStarted = true;

        const jcResponse = await chargeJazzCashMWallet({
          amountUnit: jcAmount,
          txnRefNo,
          billRefNo: batch.checkoutGroupId.slice(-20),
          description: `Group ${batch.checkoutGroupId}`,
          mobileNumber: validatedDetails.mobileNumber,
          cnicLast6: validatedDetails.cnicLast6
        });

        const respCode = String(jcResponse?.pp_ResponseCode || '');
        const refId =
          jcResponse?.pp_TxnRefNo ||
          jcResponse?.pp_RetrievalReferenceNo ||
          txnRefNo;
        activeGatewayRef = refId;

        if (respCode === '124' || respCode === '157') {
          const processingOrders = await withTransaction(async (session) => {
            return settleCheckoutGroupPayment(session, {
              checkoutGroupId: batch.checkoutGroupId,
              fallbackOrderId: batch.primaryOrder._id,
              outcome: 'PROCESSING',
              paymentReference: refId,
              expectedAmountMinor: batch.grandTotalAmountMinor,
              actorId: req.customerId,
              req
            });
          });

          return res.status(202).json({
            message:
              'JazzCash payment is processing. Await mobile MPIN confirmation.',
            checkoutGroupId: batch.checkoutGroupId,
            appliedCoupon: batch.appliedCoupon,
            order: processingOrders[0],
            orders: processingOrders
          });
        }

        const approved = respCode === '000';
        const failMsg = `JazzCash declined: ${String(jcResponse?.pp_ResponseMessage || 'Payment failed').slice(0, 220)}`;

        const settledOrders = await withTransaction(async (session) => {
          return settleCheckoutGroupPayment(session, {
            checkoutGroupId: batch.checkoutGroupId,
            fallbackOrderId: batch.primaryOrder._id,
            outcome: approved ? 'PAID' : 'FAILED',
            paymentReference: refId,
            expectedAmountMinor: batch.grandTotalAmountMinor,
            failureReason: failMsg,
            actorId: req.customerId,
            req
          });
        });

        if (!approved) {
          return res.status(402).json({
            error: failMsg,
            checkoutGroupId: batch.checkoutGroupId,
            order: settledOrders[0],
            orders: settledOrders
          });
        }

        return res.status(201).json({
          message: 'JazzCash payment confirmed and orders placed.',
          checkoutGroupId: batch.checkoutGroupId,
          appliedCoupon: batch.appliedCoupon,
          order: settledOrders[0],
          orders: settledOrders
        });
      }

      if (method === 'EASYPAISA') {
        const orderRefNum = `EP-${batch.checkoutGroupId.replace(/[^A-Z0-9]/gi, '').slice(-12)}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        activeGatewayRef = orderRefNum;

        await Order.updateMany(
          {
            checkoutGroupId: batch.checkoutGroupId,
            customerId: req.customerId,
            tenantId: customerTenantId
          },
          { $set: { paymentReference: orderRefNum } }
        );
        gatewayAttemptStarted = true;

        const epResponse = await chargeEasyPaisaMobileAccount({
          amountMinor: batch.grandTotalAmountMinor,
          orderRefNum,
          mobileNumber: validatedDetails.mobileNumber,
          email: validatedDetails.email || req.customer.email,
          description: `Group ${batch.checkoutGroupId}`
        });

        const respCode = String(epResponse?.responseCode || '');
        const refId =
          epResponse?.transactionId || epResponse?.orderId || orderRefNum;
        activeGatewayRef = refId;

        if (respCode === '0001' || respCode === 'PENDING') {
          const processingOrders = await withTransaction(async (session) => {
            return settleCheckoutGroupPayment(session, {
              checkoutGroupId: batch.checkoutGroupId,
              fallbackOrderId: batch.primaryOrder._id,
              outcome: 'PROCESSING',
              paymentReference: refId,
              expectedAmountMinor: batch.grandTotalAmountMinor,
              actorId: req.customerId,
              req
            });
          });

          return res.status(202).json({
            message:
              'EasyPaisa payment is processing. Await customer mobile wallet approval.',
            checkoutGroupId: batch.checkoutGroupId,
            appliedCoupon: batch.appliedCoupon,
            order: processingOrders[0],
            orders: processingOrders
          });
        }

        const approved = respCode === '0000' || respCode === '000';
        const failMsg = `EasyPaisa declined: ${String(epResponse?.responseDesc || epResponse?.message || 'Payment failed').slice(0, 220)}`;

        const settledOrders = await withTransaction(async (session) => {
          return settleCheckoutGroupPayment(session, {
            checkoutGroupId: batch.checkoutGroupId,
            fallbackOrderId: batch.primaryOrder._id,
            outcome: approved ? 'PAID' : 'FAILED',
            paymentReference: refId,
            expectedAmountMinor: batch.grandTotalAmountMinor,
            failureReason: failMsg,
            actorId: req.customerId,
            req
          });
        });

        if (!approved) {
          return res.status(402).json({
            error: failMsg,
            checkoutGroupId: batch.checkoutGroupId,
            order: settledOrders[0],
            orders: settledOrders
          });
        }

        return res.status(201).json({
          message: 'EasyPaisa payment confirmed and orders placed.',
          checkoutGroupId: batch.checkoutGroupId,
          appliedCoupon: batch.appliedCoupon,
          order: settledOrders[0],
          orders: settledOrders
        });
      }

      if (method === 'CARD') {
        gatewayAttemptStarted = true;
        const intent = await createStripePaymentIntent({
          amountMinor: batch.grandTotalAmountMinor,
          currency: STRIPE_CURRENCY,
          metadata: {
            purpose: 'ORDER',
            checkoutGroupId: batch.checkoutGroupId,
            orderId: batch.primaryOrder._id.toString(),
            orderNumber: batch.primaryOrder.orderNumber
          },
          idempotencyKey: `group-create-${batch.checkoutGroupId}`
        });
        activeGatewayRef = intent.id;

        const updatedOrders = await withTransaction(async (session) => {
          await Order.updateMany(
            {
              checkoutGroupId: batch.checkoutGroupId,
              customerId: req.customerId,
              tenantId: customerTenantId
            },
            { $set: { paymentReference: intent.id } },
            session ? { session } : undefined
          );
          return Order.find({
            checkoutGroupId: batch.checkoutGroupId,
            customerId: req.customerId,
            tenantId: customerTenantId
          }).session(session);
        });

        return res.status(201).json({
          message: 'Card payment intent created. Complete payment on client.',
          checkoutGroupId: batch.checkoutGroupId,
          appliedCoupon: batch.appliedCoupon,
          payment: {
            provider: 'STRIPE',
            paymentIntentId: intent.id,
            clientSecret: intent.client_secret,
            status: intent.status
          },
          order: updatedOrders[0],
          orders: updatedOrders
        });
      }
    } catch (error) {
      await triggerTransactionFailureAlert({
        tenantId: req.customer?.tenantId || null,
        customerId: req.customerId,
        context: 'ORDER_CHECKOUT',
        reason: error?.message || 'Checkout failed',
        metadata: {
          checkoutGroupId: batch?.checkoutGroupId || '',
          paymentReference: activeGatewayRef,
          gatewayAttemptStarted
        }
      });
      if (batch?.checkoutGroupId && gatewayAttemptStarted) {
        await withTransaction(async (session) => {
          await settleCheckoutGroupPayment(session, {
            checkoutGroupId: batch.checkoutGroupId,
            fallbackOrderId: batch.primaryOrder._id,
            outcome: 'FAILED',
            paymentReference: activeGatewayRef,
            failureReason: `Payment failed: ${String(error?.message || 'Gateway error').slice(0, 220)}`,
            actorId: req.customerId,
            req
          });
        }).catch(() => {});
      }
      next(error);
    }
  }
);

// --- Notification & Alert Routes (Tenant & Account Scoped) ---

app.get('/api/notifications', async (req, res, next) => {
  try {
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const { page, limit, skip } = parsePagination(req.query, 20, 100);
    const filter = { tenantId: actor.tenantId };

    if (actor.type === 'Creator' && isSuperAdminRole(actor.role)) {
      if (req.query.allTenant === 'true') {
        delete filter.tenantId;
      }
      if (req.query.recipientRole) {
        const canonicalFilterRole = normalizeRole(
          String(req.query.recipientRole).trim()
        );
        if (!canonicalFilterRole) {
          throw new ApiError(400, 'Invalid recipientRole filter.');
        }
        filter.recipientRole = {
          $in: expandRoleQueryValues([canonicalFilterRole])
        };
      }
    } else if (actor.type === 'Creator' && isAdminRole(actor.role)) {
      filter.$or = [
        { recipientId: actor.actorId },
        {
          recipientId: null,
          recipientRole: { $in: expandRoleQueryValues(['ADMIN']) }
        }
      ];
    } else {
      filter.recipientId = actor.actorId;
    }

    if (req.query.unreadOnly === 'true') {
      filter.isRead = false;
    }
    if (typeof req.query.category === 'string' && req.query.category.trim()) {
      filter.category = req.query.category.trim().toUpperCase();
    }

    if (Notification) {
      const [items, total, unreadCount] = await Promise.all([
        Notification.find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .lean(),
        Notification.countDocuments(filter),
        Notification.countDocuments({ ...filter, isRead: false })
      ]);

      return res.json({
        notifications: items,
        unreadCount,
        pagination: buildPaginationMeta(page, limit, total)
      });
    }

    const matched = fallbackNotificationsMemory.filter((n) => {
      if (filter.tenantId && n.tenantId !== filter.tenantId) return false;
      if (filter.recipientId && String(n.recipientId) !== String(filter.recipientId))
        return false;
      if (
        filter.recipientRole &&
        normalizeRole(n.recipientRole) !==
          normalizeRole(
            typeof filter.recipientRole === 'string'
              ? filter.recipientRole
              : req.query.recipientRole
          )
      ) {
        return false;
      }
      if (filter.$or) {
        const matchesOr = filter.$or.some(
          (clause) =>
            (clause.recipientId &&
              String(n.recipientId) === String(clause.recipientId)) ||
            (clause.recipientId === null &&
              n.recipientId == null &&
              clause.recipientRole &&
              normalizeRole(n.recipientRole) === 'ADMIN')
        );
        if (!matchesOr) return false;
      }
      if (filter.isRead === false && n.isRead) return false;
      if (filter.category && n.category !== filter.category) return false;
      return true;
    });

    const unreadCount = matched.filter((n) => !n.isRead).length;
    return res.json({
      notifications: matched.slice(skip, skip + limit),
      unreadCount,
      pagination: buildPaginationMeta(page, limit, matched.length)
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/notifications/unread-count', async (req, res, next) => {
  try {
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const filter = { isRead: false };

    if (actor.type === 'Creator' && isSuperAdminRole(actor.role)) {
      if (req.query.allTenant !== 'true') {
        filter.tenantId = actor.tenantId;
      }
    } else {
      filter.tenantId = actor.tenantId;
      filter.recipientId = actor.actorId;
    }

    const unreadCount = Notification
      ? await Notification.countDocuments(filter)
      : fallbackNotificationsMemory.filter(
          (n) =>
            !n.isRead &&
            (!filter.tenantId || n.tenantId === filter.tenantId) &&
            (!filter.recipientId || String(n.recipientId) === String(filter.recipientId))
        ).length;

    res.json({ unreadCount });
  } catch (error) {
    next(error);
  }
});

app.patch('/api/notifications/:id/read', async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid notification ID.');
    }
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const isSuperAdmin =
      actor.type === 'Creator' && isSuperAdminRole(actor.role);

    const now = new Date();
    if (Notification) {
      const findFilter = {
        _id: req.params.id,
        recipientId: actor.actorId
      };
      if (!isSuperAdmin) {
        findFilter.tenantId = actor.tenantId;
      }
      const notif = await Notification.findOne(findFilter);
      if (!notif) {
        throw new ApiError(404, 'Notification not found.');
      }
      notif.isRead = true;
      notif.readAt = now;
      await notif.save();
      return res.json({ message: 'Notification marked as read.', notification: notif });
    }

    const idx = fallbackNotificationsMemory.findIndex(
      (n) =>
        String(n._id) === String(req.params.id) &&
        String(n.recipientId) === String(actor.actorId) &&
        (isSuperAdmin || n.tenantId === actor.tenantId)
    );
    if (idx === -1) {
      throw new ApiError(404, 'Notification not found.');
    }
    fallbackNotificationsMemory[idx].isRead = true;
    fallbackNotificationsMemory[idx].readAt = now;
    res.json({
      message: 'Notification marked as read.',
      notification: fallbackNotificationsMemory[idx]
    });
  } catch (error) {
    next(error);
  }
});

app.patch('/api/notifications/read-all', async (req, res, next) => {
  try {
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const isSuperAdmin =
      actor.type === 'Creator' && isSuperAdminRole(actor.role);

    const now = new Date();
    if (Notification) {
      const updateFilter = { recipientId: actor.actorId, isRead: false };
      if (!isSuperAdmin) {
        updateFilter.tenantId = actor.tenantId;
      }
      const result = await Notification.updateMany(updateFilter, {
        $set: { isRead: true, readAt: now }
      });
      return res.json({
        message: 'All notifications marked as read.',
        modifiedCount: result.modifiedCount ?? 0
      });
    }

    let modifiedCount = 0;
    for (const n of fallbackNotificationsMemory) {
      if (
        String(n.recipientId) === String(actor.actorId) &&
        !n.isRead &&
        (isSuperAdmin || n.tenantId === actor.tenantId)
      ) {
        n.isRead = true;
        n.readAt = now;
        modifiedCount += 1;
      }
    }
    res.json({ message: 'All notifications marked as read.', modifiedCount });
  } catch (error) {
    next(error);
  }
});

app.delete('/api/notifications/:id', async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid notification ID.');
    }
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const isSuperAdmin =
      actor.type === 'Creator' && isSuperAdminRole(actor.role);

    if (Notification) {
      const deleteFilter = {
        _id: req.params.id,
        recipientId: actor.actorId
      };
      if (!isSuperAdmin) {
        deleteFilter.tenantId = actor.tenantId;
      }
      const deleted = await Notification.findOneAndDelete(deleteFilter);
      if (!deleted) {
        throw new ApiError(404, 'Notification not found.');
      }
      return res.json({
        message: 'Notification deleted.',
        notificationId: deleted._id
      });
    }

    const idx = fallbackNotificationsMemory.findIndex(
      (n) =>
        String(n._id) === String(req.params.id) &&
        String(n.recipientId) === String(actor.actorId) &&
        (isSuperAdmin || n.tenantId === actor.tenantId)
    );
    if (idx === -1) {
      throw new ApiError(404, 'Notification not found.');
    }
    const [removed] = fallbackNotificationsMemory.splice(idx, 1);
    res.json({ message: 'Notification deleted.', notificationId: removed._id });
  } catch (error) {
    next(error);
  }
});

// --- Order Listing, Tracking, Refund, Cancellation & Audit Log ---

app.get('/api/orders', async (req, res, next) => {
  try {
    const actor = await resolveAuthenticatedActorFromBearer(req);
    const { page, limit, skip } = parsePagination(req.query);
    const filter = {};

    if (actor.type === 'Creator') {
      if (!isSuperAdminRole(actor.role)) {
        filter.tenantId = actor.tenantId;
      }
      if (!isAdminRole(actor.role)) {
        filter.creatorId = actor.actorId;
      }
    } else {
      filter.tenantId = actor.tenantId;
      filter.customerId = actor.actorId;
    }

    if (
      typeof req.query.orderStatus === 'string' &&
      VALID_ORDER_STATUSES.includes(req.query.orderStatus)
    ) {
      filter.orderStatus = req.query.orderStatus;
    }
    if (
      typeof req.query.paymentStatus === 'string' &&
      VALID_PAYMENT_STATUSES.includes(req.query.paymentStatus)
    ) {
      filter.paymentStatus = req.query.paymentStatus;
    }
    if (typeof req.query.checkoutGroupId === 'string' && req.query.checkoutGroupId.trim()) {
      filter.checkoutGroupId = req.query.checkoutGroupId.trim();
    }

    const [orders, total] = await Promise.all([
      Order.find(filter)
        .select('-__v')
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      Order.countDocuments(filter)
    ]);

    res.json({
      orders,
      pagination: buildPaginationMeta(page, limit, total)
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/orders/:id/track', async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid order ID.');
    }
    const actor = await resolveAuthenticatedActorFromBearer(req);

    const order = await Order.findById(req.params.id).lean();
    if (!order) {
      throw new ApiError(404, 'Order not found.');
    }

    const orderTenantId = normalizeTenantId(order.tenantId);
    let authorized = false;
    if (actor.type === 'Customer') {
      authorized =
        orderTenantId === actor.tenantId &&
        String(order.customerId) === String(actor.actorId);
    } else if (actor.type === 'Creator') {
      if (isSuperAdminRole(actor.role)) {
        authorized = true;
      } else if (isAdminRole(actor.role)) {
        authorized = orderTenantId === actor.tenantId;
      } else {
        authorized =
          orderTenantId === actor.tenantId &&
          String(order.creatorId) === String(actor.actorId);
      }
    }

    if (!authorized) {
      throw new ApiError(403, 'Not authorized to view this order.');
    }

    res.json({
      orderId: order._id,
      orderNumber: order.orderNumber,
      checkoutGroupId: order.checkoutGroupId || '',
      orderStatus: order.orderStatus,
      paymentStatus: order.paymentStatus,
      paymentMethod: order.paymentMethod,
      trackingNumber: order.trackingNumber || '',
      totalAmount: order.totalAmount,
      refundAmount: order.refundAmount || 0,
      cancellationReason: order.cancellationReason || '',
      statusHistory: order.statusHistory || [],
      updatedAt: order.updatedAt
    });
  } catch (error) {
    next(error);
  }
});

app.patch('/api/orders/:id/status', authenticateCreator(), async (req, res, next) => {
  try {
    if (!validObjectId(req.params.id)) {
      throw new ApiError(400, 'Invalid order ID.');
    }
    const { status, codCollected, trackingNumber, cancellationReason } =
      req.body || {};
    if (
      typeof status !== 'string' ||
      !VALID_ORDER_STATUSES.includes(status)
    ) {
      throw new ApiError(400, 'Invalid order status.');
    }

    const updated = await withTransaction(async (session) => {
      const filter = { _id: req.params.id };
      if (!isSuperAdminRole(req.creatorRole)) {
        filter.tenantId = normalizeTenantId(req.creator.tenantId);
      }
      if (!isAdminRole(req.creatorRole)) {
        filter.creatorId = req.creatorId;
      }

      const order = await Order.findOne(filter).session(session);
      if (!order) {
        throw new ApiError(404, 'Order not found.');
      }

      if (
        order.orderStatus === 'Delivered' &&
        status === 'Cancelled' &&
        !isSuperAdminRole(req.creatorRole)
      ) {
        throw new ApiError(
          403,
          'Only SuperAdmin can cancel a Delivered order.'
        );
      }

      return applyOrderStatusTransition(
        session,
        order,
        status,
        { codCollected, trackingNumber, cancellationReason },
        req.creatorId,
        toAuditActorRole(req.creatorRole) || 'Creator',
        req
      );
    });

    res.json({
      message: 'Order status updated successfully.',
      order: updated
    });
  } catch (error) {
    next(error);
  }
});

app.post(
  '/api/orders/:id/refund',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    let acquiredLockToken = '';
    let lockedOrderId = null;

    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid order ID.');
      }

      const {
        reason,
        refundAmount,
        retainDelivery = RETAIN_DELIVERY_ON_PRE_DELIVERY_REFUND
      } = req.body || {};
      const cleanReason =
        typeof reason === 'string' && reason.trim()
          ? reason.trim().slice(0, 300)
          : 'Order refund approved by SuperAdmin';

      const requestedRefundMinor =
        refundAmount !== undefined && refundAmount !== null
          ? Number(refundAmount)
          : null;

      const candidateToken = crypto.randomBytes(16).toString('hex');
      const staleBefore = new Date(Date.now() - 5 * 60 * 1000);
      const lockedSnapshot = await Order.findOneAndUpdate(
        {
          _id: req.params.id,
          $or: [
            { refundInProgress: { $ne: true } },
            { refundLockedAt: { $lt: staleBefore } }
          ]
        },
        {
          $set: {
            refundInProgress: true,
            refundLockToken: candidateToken,
            refundLockedAt: new Date()
          }
        },
        { new: true }
      ).lean();

      if (!lockedSnapshot) {
        const exists = await Order.exists({ _id: req.params.id });
        if (!exists) {
          throw new ApiError(404, 'Order not found.');
        }
        throw new ApiError(
          409,
          'Another refund request is already in progress for this order.'
        );
      }

      acquiredLockToken = candidateToken;
      lockedOrderId = lockedSnapshot._id;

      if (!['Paid', 'PartiallyRefunded'].includes(lockedSnapshot.paymentStatus)) {
        throw new ApiError(
          400,
          'Only Paid or PartiallyRefunded orders can be refunded.'
        );
      }
      if (
        !VALID_REFUNDABLE_PAYMENT_METHODS.includes(lockedSnapshot.paymentMethod)
      ) {
        throw new ApiError(
          400,
          `Payment method ${lockedSnapshot.paymentMethod} is not eligible for gateway refund.`
        );
      }
      if (!lockedSnapshot.paymentReference) {
        throw new ApiError(
          400,
          'Order is missing paymentReference for gateway refund.'
        );
      }

      const refundDelta = computeRefundDeltaMinor(lockedSnapshot, {
        retainDelivery: Boolean(retainDelivery),
        requestedRefundAmountMinor: requestedRefundMinor
      });

      if (refundDelta.refundDeltaMinor <= 0) {
        throw new ApiError(400, 'No refundable balance remaining on this order.');
      }

      let gatewayRefundRef = '';
      const idempKey = `refund-${lockedSnapshot._id.toString()}-${lockedSnapshot.refundAmount || 0}-${refundDelta.refundDeltaMinor}`;
      const deterministicRefSuffix = crypto
        .createHash('sha256')
        .update(idempKey)
        .digest('hex')
        .slice(0, 12)
        .toUpperCase();

      if (lockedSnapshot.paymentMethod === 'CARD') {
        const stripeRefund = await createStripeRefund({
          paymentIntentId: lockedSnapshot.paymentReference,
          amountMinor: refundDelta.refundDeltaMinor,
          reason: cleanReason,
          metadata: {
            orderId: lockedSnapshot._id.toString(),
            orderNumber: lockedSnapshot.orderNumber,
            tenantId: normalizeTenantId(lockedSnapshot.tenantId)
          },
          idempotencyKey: idempKey
        });
        gatewayRefundRef = stripeRefund.id;
      } else if (lockedSnapshot.paymentMethod === 'JAZZCASH') {
        const jcRefund = await refundJazzCashTransaction({
          originalTxnRefNo: lockedSnapshot.paymentReference,
          refundAmountMinor: refundDelta.refundDeltaMinor,
          refundTxnRefNo: `RJC${deterministicRefSuffix}`,
          reason: cleanReason
        });
        gatewayRefundRef = jcRefund.refundReference;
      } else if (lockedSnapshot.paymentMethod === 'EASYPAISA') {
        const epRefund = await refundEasyPaisaTransaction({
          originalOrderRefNum: lockedSnapshot.paymentReference,
          refundAmountMinor: refundDelta.refundDeltaMinor,
          refundRefNum: `REP${deterministicRefSuffix}`,
          reason: cleanReason
        });
        gatewayRefundRef = epRefund.refundReference;
      }

      const refundedOrder = await withTransaction(async (session) => {
        const freshOrder = await Order.findById(lockedSnapshot._id).session(session);
        if (!freshOrder) {
          throw new ApiError(404, 'Order not found during refund settlement.');
        }
        return applyRefundAndClawbackViaSaaSModel(session, freshOrder, {
          refundDelta,
          gatewayRefundRef,
          reason: cleanReason,
          actorId: req.creatorId,
          actorRole: toAuditActorRole(req.creatorRole) || 'SuperAdmin',
          req,
          allowBalanceDeficitHold: true
        });
      });

      res.json({
        message: refundDelta.isFullRefund
          ? 'Order refunded and creator earnings reconciled.'
          : 'Partial order refund processed and creator earnings reconciled.',
        refundAmountMinor: refundDelta.refundDeltaMinor,
        totalRefundedMinor: refundDelta.cumulativeRefundedAmount,
        refundReference: gatewayRefundRef,
        order: refundedOrder
      });
    } catch (error) {
      next(error);
    } finally {
      if (lockedOrderId && acquiredLockToken) {
        await Order.updateOne(
          { _id: lockedOrderId, refundLockToken: acquiredLockToken },
          {
            $set: {
              refundInProgress: false,
              refundLockToken: '',
              refundLockedAt: null
            }
          }
        ).catch(() => {});
      }
    }
  }
);

app.post(
  '/api/orders/:id/cancel',
  authenticateCustomer,
  async (req, res, next) => {
    try {
      if (!validObjectId(req.params.id)) {
        throw new ApiError(400, 'Invalid order ID.');
      }
      const { reason } = req.body || {};

      const cancelled = await withTransaction(async (session) => {
        const order = await Order.findOne({
          _id: req.params.id,
          customerId: req.customerId,
          tenantId: normalizeTenantId(req.customer.tenantId)
        }).session(session);
        if (!order) {
          throw new ApiError(404, 'Order not found.');
        }
        return cancelOrderViaSaaSModel(session, order, {
          reason,
          actorId: req.customerId,
          actorRole: 'Customer',
          req
        });
      });

      res.json({ message: 'Order cancelled.', order: cancelled });
    } catch (error) {
      next(error);
    }
  }
);

app.get(
  '/api/audit-logs',
  authenticateCreator(['SuperAdmin']),
  SuperAdminOnlyGuard,
  async (req, res, next) => {
    try {
      const { page, limit, skip } = parsePagination(req.query);
      const filter = buildAuditLogQueryFilter(req.query);

      const [logs, total] = await Promise.all([
        AuditLog.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
        AuditLog.countDocuments(filter)
      ]);
      res.json({
        logs,
        pagination: buildPaginationMeta(page, limit, total)
      });
    } catch (error) {
      next(error);
    }
  }
);

// --- Sub-Part 4.9: Frontend Static Assets, 404 & Error Handler ---

const frontendDistPath = path.resolve(__dirname, '../frontend/dist');
app.use(express.static(frontendDistPath));

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api') || req.path === '/health') {
    return next();
  }
  res.sendFile(path.join(frontendDistPath, 'index.html'), (err) => {
    if (err) next();
  });
});

app.use((req, res) => {
  res.status(404).json({ error: 'Route not found.' });
});

app.use((err, req, res, next) => {
  if (
    err?.name === 'MongooseError' ||
    err?.name === 'MongoNetworkError' ||
    err?.name === 'MongoServerSelectionError' ||
    (err?.message && err.message.includes('buffering timed out'))
  ) {
    return res.status(503).json({
      error: 'Database unavailable. Request cannot be processed.'
    });
  }
  if (
    err instanceof DomainInvariantError ||
    err?.name === 'DomainInvariantError'
  ) {
    return res.status(400).json({ error: err.message });
  }
  if (
    err instanceof OptimisticLockError ||
    err?.name === 'OptimisticLockError'
  ) {
    return res
      .status(409)
      .json({ error: 'Concurrent modification conflict. Please retry.' });
  }
  if (err instanceof ApiError) {
    const response = { error: err.message };
    if (err.details) response.details = err.details;
    return res.status(err.statusCode).json(response);
  }
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON payload.' });
  }
  if (err.name === 'ValidationError' || err.name === 'CastError') {
    return res.status(400).json({ error: 'Invalid request data.' });
  }
  if (err.code === 11000) {
    return res.status(409).json({ error: 'Duplicate record exists.' });
  }
  console.error('Unhandled error:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

// --- Sub-Part 4.10: Database Connection & Server Startup ---

let server;
let retentionCleanupTimer = null;
let devDbRetryTimer = null;
const DEV_DB_RETRY_INTERVAL_MS = 30000;

async function connectDB() {
  try {
    await mongoose.connect(MONGO_URI, {
      serverSelectionTimeoutMS: 5000,
      maxPoolSize: 20
    });
    console.log('MongoDB connected.');
  } catch (err) {
    console.error('MongoDB connection error:', err.message);
    await triggerDatabaseConnectionAlert(err.message).catch(() => {});
    throw err;
  }
}

function scheduleDevDatabaseRetry() {
  if (NODE_ENV === 'production' || devDbRetryTimer) {
    return;
  }
  devDbRetryTimer = setInterval(async () => {
    if (mongoose.connection.readyState === 1) {
      clearInterval(devDbRetryTimer);
      devDbRetryTimer = null;
      return;
    }
    try {
      await connectDB();
      clearInterval(devDbRetryTimer);
      devDbRetryTimer = null;
    } catch {
      // Logged by connectDB; next retry remains scheduled in development only.
    }
  }, DEV_DB_RETRY_INTERVAL_MS);
  if (typeof devDbRetryTimer.unref === 'function') {
    devDbRetryTimer.unref();
  }
}

mongoose.connection.on('disconnected', () => {
  triggerDatabaseConnectionAlert('MongoDB disconnected').catch(() => {});
  if (NODE_ENV !== 'production') {
    scheduleDevDatabaseRetry();
  }
});

mongoose.connection.on('error', (err) => {
  triggerDatabaseConnectionAlert(err?.message || 'MongoDB error').catch(() => {});
});

function startServer() {
  server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT} (${NODE_ENV})`);
  });
  server.requestTimeout = 30000;
  server.headersTimeout = 35000;

  runNotificationRetentionCleanup().catch(() => {});
  retentionCleanupTimer = setInterval(
    () => {
      runNotificationRetentionCleanup().catch(() => {});
    },
    6 * 60 * 60 * 1000
  );
  if (typeof retentionCleanupTimer.unref === 'function') {
    retentionCleanupTimer.unref();
  }
}

async function shutdown(signal) {
  console.log(`${signal} received. Shutting down...`);
  if (retentionCleanupTimer) {
    clearInterval(retentionCleanupTimer);
    retentionCleanupTimer = null;
  }
  if (devDbRetryTimer) {
    clearInterval(devDbRetryTimer);
    devDbRetryTimer = null;
  }
  if (server) {
    server.close(async () => {
      await mongoose.connection.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10000).unref();
  } else {
    await mongoose.connection.close();
    process.exit(0);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

if (require.main === module) {
  (async () => {
    if (NODE_ENV === 'production') {
      try {
        await connectDB();
        startServer();
      } catch {
        process.exit(1);
      }
      return;
    }

    startServer();
    try {
      await connectDB();
    } catch (err) {
      console.error(
        'MongoDB unavailable in development — HTTP server running in DB-offline mode (DB-dependent routes return 503):',
        err?.message || err
      );
      scheduleDevDatabaseRetry();
    }
  })();
}

module.exports = { app, connectDB, startServer, shutdown };
