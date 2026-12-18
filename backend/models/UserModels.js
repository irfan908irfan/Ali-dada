'use strict';

const mongoose = require('mongoose');
const crypto = require('crypto');
const net = require('net');

const MAX_ADDRESSES_PER_CUSTOMER = 10;

const pkMobilePattern = /^03\d{9}$/;
const internationalPhonePattern = /^\+?[0-9]{10,15}$/;
const emailPattern = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const bcryptHashPattern = /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;
const slugPattern = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ibanPattern = /^PK\d{2}[A-Z0-9]{4,30}$/;

const SUBSCRIPTION_PLAN_CODES = ['FREE', 'STARTER', 'PRO', 'ENTERPRISE'];
const SUBSCRIPTION_STATUSES = ['ACTIVE', 'PENDING', 'EXPIRED', 'SUSPENDED', 'CANCELLED'];
const SUBSCRIPTION_PAYMENT_METHODS = [
  'FREE',
  'STRIPE',
  'CARD',
  'JAZZCASH',
  'EASYPAISA',
  'BANK_TRANSFER',
  'COD',
  'MANUAL',
  'SYSTEM',
  'ADMIN_GRANT'
];

// Subscription plan policies (prices in minor units / paisa for PKR)
const SUBSCRIPTION_PLANS = {
  FREE: {
    code: 'FREE',
    priceMinor: 0,
    durationDays: null,
    maxProducts: 10,
    allowCustomDomain: false,
    allowPriorityPayout: false
  },
  STARTER: {
    code: 'STARTER',
    priceMinor: 199900,
    durationDays: 30,
    maxProducts: 100,
    allowCustomDomain: false,
    allowPriorityPayout: true
  },
  PRO: {
    code: 'PRO',
    priceMinor: 499900,
    durationDays: 30,
    maxProducts: 1000,
    allowCustomDomain: true,
    allowPriorityPayout: true
  },
  ENTERPRISE: {
    code: 'ENTERPRISE',
    priceMinor: 1499900,
    durationDays: 30,
    maxProducts: null,
    allowCustomDomain: true,
    allowPriorityPayout: true
  }
};

const NOTIFICATION_TYPES = [
  'CREATOR_SIGNUP',
  'CREATOR_VERIFIED',
  'CREATOR_SUSPENDED',
  'CREATOR_RESTORED',
  'CUSTOMER_SIGNUP',
  'CUSTOMER_SECURITY_ALERT',
  'PASSWORD_RESET',
  'LOGIN_SECURITY_ALERT',
  'SUBSCRIPTION_PENDING',
  'SUBSCRIPTION_ACTIVATED',
  'SUBSCRIPTION_EXPIRING',
  'SUBSCRIPTION_EXPIRED',
  'SUBSCRIPTION_RENEWED',
  'SUBSCRIPTION_CHANGED',
  'PAYOUT_METHOD_CHANGED',
  'PROFILE_CHANGED',
  'SYSTEM',
  'PAYMENT_ALERT',
  'ORDER_ALERT',
  'PAYOUT_ALERT',
  'REFUND_ALERT',
  'SUBSCRIPTION_ALERT',
  'LOW_STOCK_ALERT',
  'OUT_OF_STOCK_ALERT',
  'ACCOUNT_VERIFICATION_ALERT',
  'ACCOUNT_SUSPENSION_ALERT',
  'SECURITY_ALERT',
  'WEBHOOK_FAILURE_ALERT',
  'DATABASE_CONNECTION_ALERT',
  'TRANSACTION_FAILURE_ALERT'
];

const CANONICAL_CREATOR_ROLES = Object.freeze(['CREATOR', 'ADMIN', 'SUPER_ADMIN']);
const RECIPIENT_ROLES = ['CREATOR', 'CUSTOMER', 'ADMIN', 'SUPER_ADMIN', 'SYSTEM'];

const ROLE_ALIAS_TO_CANONICAL = Object.freeze({
  creator: 'CREATOR',
  customer: 'CUSTOMER',
  admin: 'ADMIN',
  superadmin: 'SUPER_ADMIN',
  super_admin: 'SUPER_ADMIN',
  'super-admin': 'SUPER_ADMIN',
  system: 'SYSTEM'
});

const CANONICAL_TO_AUDIT_ROLE = Object.freeze({
  CREATOR: 'Creator',
  CUSTOMER: 'Customer',
  ADMIN: 'Admin',
  SUPER_ADMIN: 'SuperAdmin',
  SYSTEM: 'System'
});

const CANONICAL_TO_LEGACY_QUERY_ALIASES = Object.freeze({
  CREATOR: ['CREATOR', 'Creator'],
  CUSTOMER: ['CUSTOMER', 'Customer'],
  ADMIN: ['ADMIN', 'Admin'],
  SUPER_ADMIN: ['SUPER_ADMIN', 'SuperAdmin'],
  SYSTEM: ['SYSTEM', 'System']
});

function normalizeRole(value) {
  if (typeof value !== 'string') return '';
  const cleaned = value
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .trim()
    .toLowerCase();
  return ROLE_ALIAS_TO_CANONICAL[cleaned] || '';
}

function normalizeCreatorRole(value) {
  const canonical = normalizeRole(value);
  return CANONICAL_CREATOR_ROLES.includes(canonical) ? canonical : '';
}

function toAuditActorRole(value) {
  const canonical = normalizeRole(value);
  return CANONICAL_TO_AUDIT_ROLE[canonical] || '';
}

function expandRoleQueryValues(roles) {
  const list = Array.isArray(roles) ? roles : [roles];
  const expanded = new Set();
  for (const item of list) {
    const canonical = normalizeRole(item);
    if (canonical && CANONICAL_TO_LEGACY_QUERY_ALIASES[canonical]) {
      for (const alias of CANONICAL_TO_LEGACY_QUERY_ALIASES[canonical]) {
        expanded.add(alias);
      }
    } else if (typeof item === 'string' && item.trim()) {
      expanded.add(item.trim());
    }
  }
  return Array.from(expanded);
}

const CREATOR_PROTECTED_FIELDS = [
  'role',
  'isVerified',
  'accountStatus',
  'tokenVersion',
  'earningsBalance',
  'pendingBalance',
  'payoutLockedBalance',
  'refundHoldBalance',
  'platformAdjustmentBalance',
  'refreshTokenJti',
  'resetPasswordTokenHash',
  'resetPasswordExpiresAt',
  'otpCooldownUntil',
  'isDeleted',
  'deletedAt',
  'subscription',
  'payoutMethodAudit'
];

const CUSTOMER_PROTECTED_FIELDS = [
  'role',
  'accountStatus',
  'tokenVersion',
  'refreshTokenJti',
  'resetPasswordTokenHash',
  'resetPasswordExpiresAt',
  'otpCooldownUntil',
  'isDeleted',
  'deletedAt'
];

const CUSTOMER_IMMUTABLE_PROFILE_FIELDS = ['email', 'passwordHash', 'tenantId', 'role'];
const CREATOR_IMMUTABLE_PROFILE_FIELDS = ['email', 'passwordHash', 'tenantId', 'storeSlug', 'role'];

// --------------------------------------------------
// 1. Common Helpers & Security Validators
// --------------------------------------------------

function stripControlCharacters(value) {
  if (typeof value !== 'string') return '';

  return value
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim();
}

/**
 * Consistent tenantId normalizer shared across user, creator, order, coupon, and ledger modules.
 */
function normalizeTenantId(value) {
  if (typeof value === 'string') {
    const cleaned = stripControlCharacters(value)
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '')
      .slice(0, 64);
    return cleaned || 'default-tenant';
  }
  if (value === null || value === undefined) {
    return 'default-tenant';
  }
  const fallback = String(value)
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64);
  return fallback || 'default-tenant';
}

function hasMinTrimmedLength(value, minLength) {
  if (typeof value !== 'string') return false;
  return stripControlCharacters(value).length >= minLength;
}

function isSafeInteger(value) {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

function isBcryptHash(value) {
  return typeof value === 'string' && bcryptHashPattern.test(value.trim());
}

function isPrivateIPv4(hostname) {
  const parts = hostname.split('.').map(Number);

  if (
    parts.length !== 4 ||
    parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
  ) {
    return false;
  }

  const [a, b] = parts;

  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function isBlockedHostname(hostname) {
  if (!hostname || typeof hostname !== 'string') {
    return true;
  }

  const host = stripControlCharacters(hostname)
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');

  if (
    !host ||
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  const ipType = net.isIP(host);

  if (ipType === 4 && isPrivateIPv4(host)) {
    return true;
  }

  if (ipType === 6) {
    if (
      host === '::' ||
      host === '::1' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      /^fe[89ab]/.test(host) ||
      host.startsWith('::ffff:')
    ) {
      return true;
    }
  }

  return false;
}

function isHttpUrlAllowed() {
  return (
    process.env.NODE_ENV !== 'production' ||
    process.env.ALLOW_HTTP_URLS === 'true'
  );
}

function validUrl(value) {
  if (value === undefined || value === null || value === '') {
    return true;
  }

  if (typeof value !== 'string') {
    return false;
  }

  const cleaned = stripControlCharacters(value);

  if (!cleaned) {
    return true;
  }

  if (
    cleaned.length > 2048 ||
    /[\s"'<>`^|{}\\]/.test(cleaned)
  ) {
    return false;
  }

  try {
    const parsed = new URL(cleaned);
    const allowedProtocols = isHttpUrlAllowed()
      ? ['https:', 'http:']
      : ['https:'];

    if (!allowedProtocols.includes(parsed.protocol)) {
      return false;
    }

    if (parsed.username || parsed.password) {
      return false;
    }

    if (isBlockedHostname(parsed.hostname)) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
}

function normalizePhoneByContext(rawPhone, { preferPk = true } = {}) {
  if (!rawPhone || typeof rawPhone !== 'string') return '';
  let cleaned = stripControlCharacters(rawPhone).replace(/[\s\-()]/g, '');

  if (cleaned.startsWith('+92')) {
    cleaned = '0' + cleaned.slice(3).replace(/^0+/, '');
  } else if (cleaned.startsWith('0092')) {
    cleaned = '0' + cleaned.slice(4).replace(/^0+/, '');
  } else if (cleaned.startsWith('92') && cleaned.length >= 11) {
    cleaned = '0' + cleaned.slice(2).replace(/^0+/, '');
  }

  if (preferPk && pkMobilePattern.test(cleaned)) return cleaned;
  return cleaned;
}

function isValidPhone(val) {
  if (typeof val !== 'string') return false;
  const normalized = normalizePhoneByContext(val, { preferPk: true });
  return pkMobilePattern.test(normalized) || internationalPhonePattern.test(normalized);
}

function normalizeDefaultAddresses(addresses) {
  if (!Array.isArray(addresses) || addresses.length === 0) {
    return [];
  }

  let lastDefaultIndex = -1;

  addresses.forEach((address, index) => {
    if (address && address.isDefault === true) {
      lastDefaultIndex = index;
    }
  });

  if (lastDefaultIndex === -1) {
    lastDefaultIndex = 0;
  }

  return addresses.map((address, index) => {
    const plain =
      address && typeof address.toObject === 'function'
        ? address.toObject()
        : { ...(address || {}) };

    if (typeof plain.label === 'string') plain.label = stripControlCharacters(plain.label);
    if (typeof plain.recipientName === 'string') {
      plain.recipientName = stripControlCharacters(plain.recipientName);
    }
    if (typeof plain.line1 === 'string') plain.line1 = stripControlCharacters(plain.line1);
    if (typeof plain.line2 === 'string') plain.line2 = stripControlCharacters(plain.line2);
    if (typeof plain.city === 'string') plain.city = stripControlCharacters(plain.city);
    if (typeof plain.province === 'string') {
      plain.province = stripControlCharacters(plain.province);
    }
    if (typeof plain.postalCode === 'string') {
      plain.postalCode = stripControlCharacters(plain.postalCode);
    }
    if (typeof plain.country === 'string') {
      plain.country = stripControlCharacters(plain.country);
    }

    return {
      ...plain,
      isDefault: index === lastDefaultIndex
    };
  });
}

function normalizeIsoCountryCode(rawCountry) {
  const cleaned = stripControlCharacters(rawCountry || '').toUpperCase();
  if (!cleaned || cleaned === 'PAKISTAN') return 'PK';
  if (/^[A-Z]{2,3}$/.test(cleaned)) return cleaned;
  return 'PK';
}

/**
 * Maps a Customer address entry into Order.shippingAddress snapshot format.
 */
function mapCustomerAddressToOrderShipping(address) {
  if (!address || typeof address !== 'object') {
    throw new Error('Valid customer address is required for order shipping snapshot.');
  }

  const plain = typeof address.toObject === 'function' ? address.toObject() : address;
  const combinedStreet = [
    stripControlCharacters(plain.line1 || ''),
    stripControlCharacters(plain.line2 || '')
  ]
    .filter(Boolean)
    .join(', ');

  return {
    fullName: stripControlCharacters(plain.recipientName || ''),
    title: stripControlCharacters(plain.label || 'Home') || 'Home',
    street: combinedStreet,
    landmark: '',
    city: stripControlCharacters(plain.city || ''),
    state: stripControlCharacters(plain.province || ''),
    postalCode: stripControlCharacters(plain.postalCode || ''),
    country: normalizeIsoCountryCode(plain.country),
    phone: normalizePhoneByContext(plain.phone || '', { preferPk: true }),
    alternatePhone: '',
    deliveryInstructions: ''
  };
}

function assertValidCredentialsInput({ email, password }) {
  const normalizedEmail = stripControlCharacters(email || '').toLowerCase();
  if (!emailPattern.test(normalizedEmail)) {
    throw new Error('Valid email address is required.');
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new Error('Password must be between 8 and 128 characters.');
  }
  return normalizedEmail;
}

function validateCreatorSignupPayload(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Creator signup payload is required.');
  }
  assertValidCredentialsInput({ email: payload.email, password: payload.password || 'Pass@1234' });
  if (!hasMinTrimmedLength(payload.storeName, 2)) {
    throw new Error('Valid storeName is required.');
  }
  if (!hasMinTrimmedLength(payload.ownerName, 2)) {
    throw new Error('Valid ownerName is required.');
  }
  const normalizedSlug = stripControlCharacters(payload.storeSlug || '').toLowerCase();
  if (!slugPattern.test(normalizedSlug)) {
    throw new Error('Valid storeSlug is required.');
  }
  if (!isValidPhone(payload.phone || '')) {
    throw new Error('Valid creator phone number is required.');
  }
}

function validateCustomerSignupPayload(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Customer signup payload is required.');
  }
  assertValidCredentialsInput({ email: payload.email, password: payload.password || 'Pass@1234' });
  if (!hasMinTrimmedLength(payload.fullName, 2)) {
    throw new Error('Valid fullName is required.');
  }
  if (!isValidPhone(payload.phone || '')) {
    throw new Error('Valid customer phone number is required.');
  }
  if (Array.isArray(payload.addresses) && payload.addresses.length > MAX_ADDRESSES_PER_CUSTOMER) {
    throw new Error(`Maximum ${MAX_ADDRESSES_PER_CUSTOMER} addresses allowed.`);
  }
}

function issueSessionJti() {
  return crypto.randomBytes(24).toString('hex');
}

// --------------------------------------------------
// 2. Subscription, Payout & Balance Helpers
// --------------------------------------------------

function getPlanConfig(planCode) {
  const normalized = stripControlCharacters(planCode || 'FREE').toUpperCase();
  const plan = SUBSCRIPTION_PLANS[normalized];
  if (!plan) {
    throw new Error(`Invalid subscription plan: ${planCode}`);
  }
  return plan;
}

function normalizePaymentMethod(method, fallback = 'MANUAL') {
  const cleaned = stripControlCharacters(method || '').toUpperCase();
  if (SUBSCRIPTION_PAYMENT_METHODS.includes(cleaned)) {
    return cleaned;
  }
  return fallback;
}

function buildPlanPermissionsSnapshot(planConfig, overrides = {}) {
  const base = planConfig || SUBSCRIPTION_PLANS.FREE;
  const maxProducts =
    overrides.maxProducts === null || isSafeInteger(overrides.maxProducts)
      ? overrides.maxProducts
      : base.maxProducts;

  return {
    maxProducts,
    allowCustomDomain:
      typeof overrides.allowCustomDomain === 'boolean'
        ? overrides.allowCustomDomain
        : Boolean(base.allowCustomDomain),
    allowPriorityPayout:
      typeof overrides.allowPriorityPayout === 'boolean'
        ? overrides.allowPriorityPayout
        : Boolean(base.allowPriorityPayout)
  };
}

function computeExpiryDate(startDate, durationDays) {
  if (!durationDays || !isSafeInteger(durationDays) || durationDays <= 0) {
    return null;
  }
  const base = startDate ? new Date(startDate) : new Date();
  return new Date(base.getTime() + durationDays * 24 * 60 * 60 * 1000);
}

function computeRemainingDays(expiresAt, now = new Date()) {
  if (!expiresAt) return null;
  const exp = new Date(expiresAt);
  if (Number.isNaN(exp.getTime())) return null;
  const diffMs = exp.getTime() - now.getTime();
  if (diffMs <= 0) return 0;
  return Math.ceil(diffMs / (24 * 60 * 60 * 1000));
}

function normalizeBillingHistory(entries) {
  if (!Array.isArray(entries)) return [];
  return entries
    .filter((item) => item && typeof item === 'object')
    .map((item) => {
      const normalizedStatus = stripControlCharacters(item.status || '').toUpperCase();
      const amountMinor = isSafeInteger(item.amountMinor)
        ? Math.max(0, item.amountMinor)
        : isSafeInteger(item.amount)
          ? Math.max(0, item.amount)
          : 0;
      return {
        planCode: SUBSCRIPTION_PLAN_CODES.includes(
          stripControlCharacters(item.planCode || '').toUpperCase()
        )
          ? stripControlCharacters(item.planCode).toUpperCase()
          : 'FREE',
        actionType: stripControlCharacters(item.actionType || '').slice(0, 40),
        amountMinor,
        ...(typeof item.amount === 'number' && Number.isFinite(item.amount)
          ? { amount: item.amount }
          : {}),
        currency: stripControlCharacters(item.currency || 'PKR').toUpperCase() || 'PKR',
        paymentMethod: normalizePaymentMethod(item.paymentMethod, 'MANUAL'),
        paymentReference: stripControlCharacters(item.paymentReference || ''),
        status: ['PAID', 'PENDING', 'PROCESSING', 'FAILED', 'REFUNDED'].includes(normalizedStatus)
          ? normalizedStatus
          : 'PAID',
        paidAt: item.paidAt
          ? new Date(item.paidAt)
          : item.activatedAt
            ? new Date(item.activatedAt)
            : item.recordedAt
              ? new Date(item.recordedAt)
              : new Date(),
        recordedAt: item.recordedAt ? new Date(item.recordedAt) : null,
        activatedAt: item.activatedAt ? new Date(item.activatedAt) : null,
        expiresAt: item.expiresAt ? new Date(item.expiresAt) : null,
        failedAt: item.failedAt ? new Date(item.failedAt) : null,
        failureReason: stripControlCharacters(item.failureReason || '').slice(0, 240),
        recordedBy: item.recordedBy || null,
        note: stripControlCharacters(item.note || '').slice(0, 240)
      };
    });
}

function normalizeRenewalHistory(entries) {
  if (!Array.isArray(entries)) return [];
  return entries
    .filter((item) => item && typeof item === 'object')
    .map((item) => ({
      planCode: SUBSCRIPTION_PLAN_CODES.includes(
        stripControlCharacters(item.planCode || '').toUpperCase()
      )
        ? stripControlCharacters(item.planCode).toUpperCase()
        : 'FREE',
      durationDays:
        item.durationDays === null || isSafeInteger(item.durationDays)
          ? item.durationDays
          : 30,
      previousExpiresAt: item.previousExpiresAt ? new Date(item.previousExpiresAt) : null,
      newExpiresAt: item.newExpiresAt ? new Date(item.newExpiresAt) : null,
      paymentMethod: normalizePaymentMethod(item.paymentMethod, 'MANUAL'),
      paymentReference: stripControlCharacters(item.paymentReference || ''),
      amountMinor: isSafeInteger(item.amountMinor) ? Math.max(0, item.amountMinor) : 0,
      isAutoRenew: Boolean(item.isAutoRenew),
      renewedAt: item.renewedAt ? new Date(item.renewedAt) : new Date(),
      renewedBy: item.renewedBy || null,
      note: stripControlCharacters(item.note || '').slice(0, 240)
    }));
}

function normalizePlanChangeHistory(entries) {
  if (!Array.isArray(entries)) return [];
  return entries
    .filter((item) => item && typeof item === 'object')
    .map((item) => ({
      fromPlanCode: SUBSCRIPTION_PLAN_CODES.includes(
        stripControlCharacters(item.fromPlanCode || '').toUpperCase()
      )
        ? stripControlCharacters(item.fromPlanCode).toUpperCase()
        : 'FREE',
      toPlanCode: SUBSCRIPTION_PLAN_CODES.includes(
        stripControlCharacters(item.toPlanCode || '').toUpperCase()
      )
        ? stripControlCharacters(item.toPlanCode).toUpperCase()
        : 'FREE',
      changeType: ['INITIAL', 'UPGRADE', 'DOWNGRADE', 'RENEWAL', 'EXPIRY', 'ADMIN_OVERRIDE'].includes(
        stripControlCharacters(item.changeType || '').toUpperCase()
      )
        ? stripControlCharacters(item.changeType).toUpperCase()
        : 'UPGRADE',
      reason: stripControlCharacters(item.reason || '').slice(0, 240),
      paymentReference: stripControlCharacters(item.paymentReference || ''),
      changedAt: item.changedAt ? new Date(item.changedAt) : new Date(),
      changedBy: item.changedBy || null,
      actorRole: normalizeRole(item.actorRole) || 'CREATOR'
    }));
}

function normalizeCreatorSubscription(sub, now = new Date()) {
  const current =
    sub && typeof sub.toObject === 'function'
      ? sub.toObject()
      : { ...(sub || {}) };

  const planConfig = getPlanConfig(current.planCode || 'FREE');
  const planCode = planConfig.code;
  let status = SUBSCRIPTION_STATUSES.includes(current.status) ? current.status : 'ACTIVE';
  const startedAt = current.startedAt ? new Date(current.startedAt) : now;
  const expiresAt = current.expiresAt ? new Date(current.expiresAt) : null;
  const durationDays =
    current.durationDays === null || isSafeInteger(current.durationDays)
      ? current.durationDays
      : planConfig.durationDays;

  const lastPaymentIntentId = stripControlCharacters(current.lastPaymentIntentId || '');
  const paymentReference = stripControlCharacters(current.paymentReference || lastPaymentIntentId || '');
  const lastPaymentMethod = normalizePaymentMethod(
    current.lastPaymentMethod,
    planCode === 'FREE' ? 'FREE' : 'MANUAL'
  );
  const paymentVerified = Boolean(current.paymentVerified);
  const paymentVerifiedAt = current.paymentVerifiedAt
    ? new Date(current.paymentVerifiedAt)
    : null;
  const paymentVerifiedBy = current.paymentVerifiedBy || null;

  const rawPendingPlan = stripControlCharacters(current.pendingPlanCode || '').toUpperCase();
  const pendingPlanCode = SUBSCRIPTION_PLAN_CODES.includes(rawPendingPlan)
    ? rawPendingPlan
    : null;
  const pendingPlanStatus = ['NONE', 'PENDING', 'APPROVED', 'REJECTED', 'CANCELLED'].includes(
    stripControlCharacters(current.pendingPlanStatus || '').toUpperCase()
  )
    ? stripControlCharacters(current.pendingPlanStatus).toUpperCase()
    : pendingPlanCode
      ? 'PENDING'
      : 'NONE';
  const pendingPaymentReference = stripControlCharacters(current.pendingPaymentReference || '');
  const pendingPaymentMethod = current.pendingPaymentMethod
    ? normalizePaymentMethod(current.pendingPaymentMethod, 'MANUAL')
    : null;
  const pendingRequestedAt = current.pendingRequestedAt
    ? new Date(current.pendingRequestedAt)
    : current.pendingUpdatedAt
      ? new Date(current.pendingUpdatedAt)
      : null;
  const pendingActionType = stripControlCharacters(current.pendingActionType || '').slice(0, 40);
  const pendingUpdatedAt = current.pendingUpdatedAt ? new Date(current.pendingUpdatedAt) : null;

  const activeProductCount = isSafeInteger(current.activeProductCount)
    ? Math.max(0, current.activeProductCount)
    : 0;
  const autoRenew = Boolean(current.autoRenew);

  const permissions = buildPlanPermissionsSnapshot(
    planConfig,
    current.permissions && typeof current.permissions === 'object' ? current.permissions : {}
  );
  const maxProducts =
    permissions.maxProducts !== undefined ? permissions.maxProducts : planConfig.maxProducts;

  const billingHistory = normalizeBillingHistory(current.billingHistory);
  const renewalHistory = normalizeRenewalHistory(current.renewalHistory);
  const planChangeHistory = normalizePlanChangeHistory(current.planChangeHistory);
  const expiryNotifiedAt = current.expiryNotifiedAt
    ? new Date(current.expiryNotifiedAt)
    : null;

  const lastRenewedAt = current.lastRenewedAt
    ? new Date(current.lastRenewedAt)
    : current.renewedAt
      ? new Date(current.renewedAt)
      : null;
  const renewedAt = current.renewedAt ? new Date(current.renewedAt) : lastRenewedAt;
  const lastActionType = stripControlCharacters(current.lastActionType || '').slice(0, 40);
  const lastPaymentStatus = stripControlCharacters(current.lastPaymentStatus || '').slice(0, 40);
  const lastPaymentFailureReason = stripControlCharacters(
    current.lastPaymentFailureReason || ''
  ).slice(0, 240);
  const rawExpiredFromPlan = stripControlCharacters(current.expiredFromPlanCode || '').toUpperCase();
  const expiredFromPlanCode = SUBSCRIPTION_PLAN_CODES.includes(rawExpiredFromPlan)
    ? rawExpiredFromPlan
    : null;
  const expiredAt = current.expiredAt ? new Date(current.expiredAt) : null;

  if (planCode === 'FREE') {
    return {
      planCode: 'FREE',
      status:
        status === 'SUSPENDED' || status === 'CANCELLED' || status === 'EXPIRED'
          ? status
          : 'ACTIVE',
      startedAt,
      expiresAt: null,
      durationDays: null,
      autoRenew: false,
      paymentReference: paymentReference || 'FREE-TIER',
      lastPaymentIntentId: lastPaymentIntentId || paymentReference || '',
      lastPaymentMethod: 'FREE',
      lastPaymentStatus: lastPaymentStatus || 'FREE',
      lastPaymentFailureReason,
      lastActionType,
      paymentVerified: true,
      paymentVerifiedAt: paymentVerifiedAt || startedAt,
      paymentVerifiedBy,
      pendingPlanCode,
      pendingPlanStatus,
      pendingActionType,
      pendingPaymentReference,
      pendingPaymentMethod,
      pendingRequestedAt,
      pendingUpdatedAt,
      maxProducts,
      activeProductCount,
      permissions: buildPlanPermissionsSnapshot(SUBSCRIPTION_PLANS.FREE, permissions),
      lastRenewedAt,
      renewedAt,
      expiredFromPlanCode,
      expiredAt,
      expiryNotifiedAt,
      billingHistory,
      renewalHistory,
      planChangeHistory
    };
  }

  if (expiresAt && !Number.isNaN(expiresAt.getTime()) && expiresAt <= now) {
    if (autoRenew && paymentVerified && paymentReference) {
      const effectiveDuration = durationDays || planConfig.durationDays || 30;
      const renewedStart = now;
      const renewedExpiry = computeExpiryDate(renewedStart, effectiveDuration);
      const nextRenewalEntry = {
        planCode,
        durationDays: effectiveDuration,
        previousExpiresAt: expiresAt,
        newExpiresAt: renewedExpiry,
        paymentMethod: lastPaymentMethod,
        paymentReference,
        amountMinor: planConfig.priceMinor,
        isAutoRenew: true,
        renewedAt: renewedStart,
        renewedBy: paymentVerifiedBy,
        note: 'Automatic renewal on plan expiry'
      };
      const nextBillingEntry = {
        planCode,
        amountMinor: planConfig.priceMinor,
        currency: 'PKR',
        paymentMethod: lastPaymentMethod,
        paymentReference,
        status: 'PAID',
        paidAt: renewedStart,
        recordedBy: paymentVerifiedBy,
        note: 'Auto-renew subscription charge'
      };
      const nextPlanChangeEntry = {
        fromPlanCode: planCode,
        toPlanCode: planCode,
        changeType: 'RENEWAL',
        reason: 'Auto-renewal applied',
        paymentReference,
        changedAt: renewedStart,
        changedBy: paymentVerifiedBy,
        actorRole: 'CREATOR'
      };

      return {
        planCode,
        status: 'ACTIVE',
        startedAt: renewedStart,
        expiresAt: renewedExpiry,
        durationDays: effectiveDuration,
        autoRenew: true,
        paymentReference,
        lastPaymentIntentId: lastPaymentIntentId || paymentReference,
        lastPaymentMethod,
        lastPaymentStatus: lastPaymentStatus || 'PAID',
        lastPaymentFailureReason: '',
        lastActionType: 'RENEWAL',
        paymentVerified: true,
        paymentVerifiedAt: paymentVerifiedAt || renewedStart,
        paymentVerifiedBy,
        pendingPlanCode,
        pendingPlanStatus,
        pendingActionType,
        pendingPaymentReference,
        pendingPaymentMethod,
        pendingRequestedAt,
        pendingUpdatedAt,
        maxProducts,
        activeProductCount,
        permissions,
        lastRenewedAt: renewedStart,
        renewedAt: renewedStart,
        expiredFromPlanCode,
        expiredAt,
        expiryNotifiedAt: null,
        billingHistory: [...billingHistory, nextBillingEntry],
        renewalHistory: [...renewalHistory, nextRenewalEntry],
        planChangeHistory: [...planChangeHistory, nextPlanChangeEntry]
      };
    }

    if (status === 'ACTIVE') {
      status = 'EXPIRED';
    }
  }

  return {
    planCode,
    status,
    startedAt,
    expiresAt,
    durationDays,
    autoRenew,
    paymentReference,
    lastPaymentIntentId: lastPaymentIntentId || paymentReference,
    lastPaymentMethod,
    lastPaymentStatus,
    lastPaymentFailureReason,
    lastActionType,
    paymentVerified,
    paymentVerifiedAt,
    paymentVerifiedBy,
    pendingPlanCode,
    pendingPlanStatus,
    pendingActionType,
    pendingPaymentReference,
    pendingPaymentMethod,
    pendingRequestedAt,
    pendingUpdatedAt,
    maxProducts,
    activeProductCount,
    permissions,
    lastRenewedAt,
    renewedAt,
    expiredFromPlanCode,
    expiredAt,
    expiryNotifiedAt,
    billingHistory,
    renewalHistory,
    planChangeHistory
  };
}

function validateSubscriptionStrict(sub) {
  if (!sub) return;
  const planConfig = getPlanConfig(sub.planCode || 'FREE');

  if (sub.status && !SUBSCRIPTION_STATUSES.includes(sub.status)) {
    throw new Error(`Invalid subscription status: ${sub.status}`);
  }

  if (sub.pendingPlanCode) {
    getPlanConfig(sub.pendingPlanCode);
  }

  if (planConfig.code !== 'FREE') {
    if (!sub.paymentReference || sub.paymentReference.length < 4) {
      throw new Error(
        `paymentReference is required for ${planConfig.code} subscription plan.`
      );
    }
    if (sub.status === 'ACTIVE' && !sub.paymentVerified) {
      throw new Error(
        `paymentVerified must be true before activating ${planConfig.code} subscription.`
      );
    }
    if (
      sub.expiresAt &&
      !(sub.expiresAt instanceof Date) &&
      Number.isNaN(new Date(sub.expiresAt).getTime())
    ) {
      throw new Error('Invalid subscription expiresAt date.');
    }
  }

  if (
    planConfig.maxProducts !== null &&
    isSafeInteger(sub.activeProductCount) &&
    sub.activeProductCount > planConfig.maxProducts
  ) {
    throw new Error(
      `Product quota exceeded for ${planConfig.code} plan (max ${planConfig.maxProducts} products).`
    );
  }
}

function isSubscriptionActive(sub, now = new Date()) {
  const normalized = normalizeCreatorSubscription(sub, now);
  if (normalized.planCode === 'FREE') {
    return normalized.status === 'ACTIVE';
  }
  if (normalized.status !== 'ACTIVE') return false;
  if (normalized.expiresAt && new Date(normalized.expiresAt) <= now) return false;
  return true;
}

function assertCreatorCanCreateProduct(creator, additionalProducts = 1, now = new Date()) {
  if (!creator || creator.isDeleted || creator.accountStatus !== 'Active') {
    throw new Error('Creator account must be Active to manage products.');
  }

  const sub = normalizeCreatorSubscription(creator.subscription, now);

  if (sub.planCode !== 'FREE' && !isSubscriptionActive(sub, now)) {
    throw new Error(
      'Subscription has expired. Renew your plan to add new products.'
    );
  }

  if (!isSafeInteger(additionalProducts) || additionalProducts < 1) {
    throw new Error('additionalProducts must be a positive integer.');
  }

  const quota =
    sub.permissions && sub.permissions.maxProducts !== undefined
      ? sub.permissions.maxProducts
      : sub.maxProducts;

  if (quota !== null && quota !== undefined) {
    const projectedCount = (sub.activeProductCount || 0) + additionalProducts;
    if (projectedCount > quota) {
      throw new Error(
        `Product quota reached (${sub.activeProductCount}/${quota}) for ${sub.planCode} plan.`
      );
    }
  }

  return true;
}

function normalizeCreatorPayoutMethod(method) {
  const m =
    method && typeof method.toObject === 'function'
      ? method.toObject()
      : { ...(method || {}) };

  const methodType = stripControlCharacters(m.methodType || 'JAZZCASH').toUpperCase();
  const accountTitle = stripControlCharacters(m.accountTitle || '');
  const mobileAccount = m.mobileAccount
    ? normalizePhoneByContext(m.mobileAccount, { preferPk: true })
    : '';
  const bankName = stripControlCharacters(m.bankName || '');
  const ibanOrAccount = stripControlCharacters(m.ibanOrAccount || '')
    .replace(/\s+/g, '')
    .toUpperCase();

  const hasAnyDetails = Boolean(
    accountTitle || mobileAccount || bankName || ibanOrAccount
  );

  if (methodType === 'BANK_TRANSFER') {
    return {
      methodType: 'BANK_TRANSFER',
      accountTitle,
      mobileAccount: '',
      bankName,
      ibanOrAccount,
      isConfigured: Boolean(m.isConfigured || hasAnyDetails),
      isVerified: Boolean(m.isVerified)
    };
  }

  return {
    methodType: methodType === 'EASYPAISA' ? 'EASYPAISA' : 'JAZZCASH',
    accountTitle,
    mobileAccount,
    bankName: '',
    ibanOrAccount: '',
    isConfigured: Boolean(m.isConfigured || hasAnyDetails),
    isVerified: Boolean(m.isVerified)
  };
}

function validatePayoutMethodStrict(method) {
  if (!method || !method.isConfigured) return;

  if (!method.accountTitle || hasMinTrimmedLength(method.accountTitle, 2) === false) {
    throw new Error('accountTitle is required for configured payout method.');
  }

  if (method.methodType === 'BANK_TRANSFER') {
    if (!method.bankName || hasMinTrimmedLength(method.bankName, 2) === false) {
      throw new Error('bankName is required for BANK_TRANSFER payout method.');
    }
    if (!method.ibanOrAccount || method.ibanOrAccount.length < 6) {
      throw new Error('ibanOrAccount is required for BANK_TRANSFER payout method.');
    }
    if (method.ibanOrAccount.startsWith('PK') && !ibanPattern.test(method.ibanOrAccount)) {
      throw new Error('Invalid Pakistani IBAN format.');
    }
  } else if (method.methodType === 'JAZZCASH' || method.methodType === 'EASYPAISA') {
    if (!pkMobilePattern.test(method.mobileAccount || '')) {
      throw new Error(
        `Valid Pakistani mobile account (03XXXXXXXXX) is required for ${method.methodType}.`
      );
    }
  } else {
    throw new Error(`Unsupported payout method type: ${method.methodType}`);
  }
}

function assertFinancialBalanceIntegrity(creator) {
  const buckets = [
    creator.pendingBalance,
    creator.earningsBalance,
    creator.payoutLockedBalance,
    creator.refundHoldBalance,
    creator.platformAdjustmentBalance
  ];
  if (!buckets.every(isSafeInteger)) {
    throw new Error('Financial balance integrity failed: non-safe integer detected.');
  }
  if (
    creator.pendingBalance < 0 ||
    creator.earningsBalance < 0 ||
    creator.payoutLockedBalance < 0 ||
    creator.refundHoldBalance < 0
  ) {
    throw new Error('Financial balance integrity failed: negative restricted balance.');
  }
}

function buildPayoutAuditEntry({
  previousMethod = null,
  nextMethod = null,
  actorId = null,
  actorRole = 'CREATOR',
  reason = 'Payout method updated'
}) {
  const prev = previousMethod ? normalizeCreatorPayoutMethod(previousMethod) : null;
  const next = nextMethod ? normalizeCreatorPayoutMethod(nextMethod) : null;

  return {
    changedAt: new Date(),
    changedBy: actorId || null,
    actorRole,
    reason: stripControlCharacters(reason).slice(0, 240),
    previousMethod: prev
      ? {
          methodType: prev.methodType,
          accountTitle: prev.accountTitle,
          mobileAccount: prev.mobileAccount,
          bankName: prev.bankName,
          ibanOrAccount: prev.ibanOrAccount
        }
      : null,
    newMethod: next
      ? {
          methodType: next.methodType,
          accountTitle: next.accountTitle,
          mobileAccount: next.mobileAccount,
          bankName: next.bankName,
          ibanOrAccount: next.ibanOrAccount
        }
      : null
  };
}

async function recordSubscriptionAudit({
  tenantId = 'default-tenant',
  creatorId,
  action,
  fromPlanCode = null,
  toPlanCode = null,
  paymentReference = '',
  paymentMethod = '',
  amountMinor = 0,
  reason = '',
  actorId = null,
  actorRole = 'SYSTEM',
  metadata = {},
  session = null
}) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (mongoose.models.AuditLog) {
    const AuditLogModel = mongoose.model('AuditLog');
    const resolvedAuditRole = toAuditActorRole(actorRole) || 'System';
    const resolvedActorId =
      resolvedAuditRole === 'System' ? actorId || 'SYSTEM' : actorId || creatorId;
    const resolvedActorModel =
      resolvedAuditRole === 'System'
        ? 'SystemActor'
        : resolvedAuditRole === 'Customer'
          ? 'Customer'
          : 'Creator';

    try {
      const entry = new AuditLogModel({
        tenantId: normalizedTenant,
        creatorId,
        actorId: resolvedActorId,
        actorModel: resolvedActorModel,
        actorRole: resolvedAuditRole,
        action,
        targetModel: 'Subscription',
        targetId: creatorId,
        metadata: {
          reason: stripControlCharacters(reason).slice(0, 300),
          financial: {
            amount: isSafeInteger(amountMinor) ? amountMinor : null,
            currency: 'PKR',
            referenceId: stripControlCharacters(paymentReference || '').slice(0, 120),
            provider: stripControlCharacters(paymentMethod || '').slice(0, 60)
          },
          extra: {
            tags: ['subscription'],
            details: {
              fromPlanCode,
              toPlanCode,
              paymentReference,
              paymentMethod,
              amountMinor,
              ...metadata
            }
          }
        }
      });
      return session ? await entry.save({ session }) : await entry.save();
    } catch {
      // Non-blocking if AuditLog cannot be persisted in offline/schema-mismatch contexts
    }
  }
  return null;
}

function getUpdatePaths(update) {
  if (!update || typeof update !== 'object' || Array.isArray(update)) {
    return [];
  }

  const paths = [];

  for (const [key, value] of Object.entries(update)) {
    if (key.startsWith('$')) {
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        for (const nestedKey of Object.keys(value)) {
          paths.push(nestedKey);
        }
      }
    } else {
      paths.push(key);
    }
  }

  return paths;
}

function updateContainsPath(update, fieldName) {
  return getUpdatePaths(update).some(
    (path) => path === fieldName || path.startsWith(`${fieldName}.`)
  );
}

function rejectProtectedQueryUpdates(update, protectedFields) {
  for (const field of protectedFields) {
    if (updateContainsPath(update, field)) {
      throw new Error(
        `${field} cannot be changed through a generic query update.`
      );
    }
  }
}

function removeCreatedAtFromUpdate(update) {
  if (!update || typeof update !== 'object') return;

  delete update.createdAt;

  if (update.$set && typeof update.$set === 'object') {
    delete update.$set.createdAt;
  }

  if (update.$setOnInsert && typeof update.$setOnInsert === 'object') {
    delete update.$setOnInsert.createdAt;
  }
}

function rejectUnsafeAddressUpdates(update) {
  if (updateContainsPath(update, 'addresses')) {
    const hasRootArray = Array.isArray(update.addresses);
    const hasSetArray =
      update.$set && Array.isArray(update.$set.addresses);

    if (!hasRootArray && !hasSetArray) {
      throw new Error(
        'Address changes must replace the complete addresses array. Use the address service for add, edit, and remove operations.'
      );
    }
  }
}

function normalizeAddressReplacement(update) {
  const targets = [];

  if (Array.isArray(update.addresses)) {
    targets.push(update.addresses);
  }

  if (update.$set && Array.isArray(update.$set.addresses)) {
    targets.push(update.$set.addresses);
  }

  for (let i = 0; i < targets.length; i++) {
    const list = targets[i];
    if (list.length > MAX_ADDRESSES_PER_CUSTOMER) {
      throw new Error(
        `Maximum ${MAX_ADDRESSES_PER_CUSTOMER} addresses allowed.`
      );
    }
    const normalized = normalizeDefaultAddresses(list);
    if (i === 0 && Array.isArray(update.addresses)) {
      update.addresses = normalized;
    }
    if (update.$set && Array.isArray(update.$set.addresses) && update.$set.addresses === list) {
      update.$set.addresses = normalized;
    }
  }
}

// --------------------------------------------------
// 3. Nested Schemas
// --------------------------------------------------

const customerAddressSchema = new mongoose.Schema(
  {
    label: {
      type: String,
      trim: true,
      maxlength: 40,
      default: 'Home'
    },
    recipientName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 2),
        message: 'Recipient name must contain at least 2 characters.'
      }
    },
    phone: {
      type: String,
      required: true,
      trim: true,
      set: (val) => normalizePhoneByContext(val, { preferPk: true }),
      validate: {
        validator: isValidPhone,
        message:
          'Invalid phone number format. Use 03XXXXXXXXX or valid international format.'
      }
    },
    line1: {
      type: String,
      required: true,
      trim: true,
      minlength: 4,
      maxlength: 200,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 4),
        message: 'Address line1 must contain at least 4 characters.'
      }
    },
    line2: {
      type: String,
      trim: true,
      maxlength: 200,
      default: ''
    },
    city: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 80,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 2),
        message: 'City must contain at least 2 characters.'
      }
    },
    province: {
      type: String,
      trim: true,
      maxlength: 80,
      default: 'Punjab'
    },
    postalCode: {
      type: String,
      trim: true,
      maxlength: 20,
      default: ''
    },
    country: {
      type: String,
      trim: true,
      maxlength: 60,
      default: 'Pakistan'
    },
    isDefault: {
      type: Boolean,
      default: false
    }
  },
  {
    _id: true,
    timestamps: true,
    strict: 'throw'
  }
);

const subscriptionPermissionsSnapshotSchema = new mongoose.Schema(
  {
    maxProducts: {
      type: Number,
      default: 10,
      validate: {
        validator: (v) => v === null || isSafeInteger(v),
        message: 'permissions.maxProducts must be a safe integer or null.'
      }
    },
    allowCustomDomain: {
      type: Boolean,
      default: false
    },
    allowPriorityPayout: {
      type: Boolean,
      default: false
    }
  },
  {
    _id: false,
    strict: 'throw'
  }
);

const subscriptionBillingEntrySchema = new mongoose.Schema(
  {
    planCode: {
      type: String,
      enum: SUBSCRIPTION_PLAN_CODES,
      required: true
    },
    actionType: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },
    amountMinor: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'billingHistory.amountMinor must be a safe integer.'
      }
    },
    amount: {
      type: Number,
      default: null,
      min: 0
    },
    currency: {
      type: String,
      trim: true,
      default: 'PKR'
    },
    paymentMethod: {
      type: String,
      enum: SUBSCRIPTION_PAYMENT_METHODS,
      default: 'MANUAL'
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    status: {
      type: String,
      enum: ['PAID', 'PENDING', 'PROCESSING', 'FAILED', 'REFUNDED'],
      default: 'PAID'
    },
    paidAt: {
      type: Date,
      default: Date.now
    },
    recordedAt: {
      type: Date,
      default: null
    },
    activatedAt: {
      type: Date,
      default: null
    },
    expiresAt: {
      type: Date,
      default: null
    },
    failedAt: {
      type: Date,
      default: null
    },
    failureReason: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    },
    recordedBy: {
      type: mongoose.Schema.Types.ObjectId,
      default: null
    },
    note: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    }
  },
  {
    _id: true,
    strict: 'throw'
  }
);

const subscriptionRenewalEntrySchema = new mongoose.Schema(
  {
    planCode: {
      type: String,
      enum: SUBSCRIPTION_PLAN_CODES,
      required: true
    },
    durationDays: {
      type: Number,
      default: 30,
      validate: {
        validator: (v) => v === null || isSafeInteger(v),
        message: 'renewalHistory.durationDays must be a safe integer or null.'
      }
    },
    previousExpiresAt: {
      type: Date,
      default: null
    },
    newExpiresAt: {
      type: Date,
      default: null
    },
    paymentMethod: {
      type: String,
      enum: SUBSCRIPTION_PAYMENT_METHODS,
      default: 'MANUAL'
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    amountMinor: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'renewalHistory.amountMinor must be a safe integer.'
      }
    },
    isAutoRenew: {
      type: Boolean,
      default: false
    },
    renewedAt: {
      type: Date,
      default: Date.now
    },
    renewedBy: {
      type: mongoose.Schema.Types.ObjectId,
      default: null
    },
    note: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    }
  },
  {
    _id: true,
    strict: 'throw'
  }
);

const subscriptionPlanChangeEntrySchema = new mongoose.Schema(
  {
    fromPlanCode: {
      type: String,
      enum: SUBSCRIPTION_PLAN_CODES,
      required: true
    },
    toPlanCode: {
      type: String,
      enum: SUBSCRIPTION_PLAN_CODES,
      required: true
    },
    changeType: {
      type: String,
      enum: ['INITIAL', 'UPGRADE', 'DOWNGRADE', 'RENEWAL', 'EXPIRY', 'ADMIN_OVERRIDE'],
      default: 'UPGRADE'
    },
    reason: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    changedAt: {
      type: Date,
      default: Date.now
    },
    changedBy: {
      type: mongoose.Schema.Types.ObjectId,
      default: null
    },
    actorRole: {
      type: String,
      enum: RECIPIENT_ROLES,
      default: 'CREATOR'
    }
  },
  {
    _id: true,
    strict: 'throw'
  }
);

const creatorSubscriptionSchema = new mongoose.Schema(
  {
    planCode: {
      type: String,
      enum: SUBSCRIPTION_PLAN_CODES,
      default: 'FREE'
    },
    status: {
      type: String,
      enum: SUBSCRIPTION_STATUSES,
      default: 'ACTIVE'
    },
    startedAt: {
      type: Date,
      default: Date.now
    },
    expiresAt: {
      type: Date,
      default: null
    },
    durationDays: {
      type: Number,
      default: null,
      validate: {
        validator: (v) => v === null || isSafeInteger(v),
        message: 'durationDays must be a safe integer or null.'
      }
    },
    autoRenew: {
      type: Boolean,
      default: false
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 120,
      default: 'FREE-TIER'
    },
    lastPaymentIntentId: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    lastPaymentMethod: {
      type: String,
      enum: SUBSCRIPTION_PAYMENT_METHODS,
      default: 'FREE'
    },
    lastPaymentStatus: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },
    lastPaymentFailureReason: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    },
    lastActionType: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },
    paymentVerified: {
      type: Boolean,
      default: true
    },
    paymentVerifiedAt: {
      type: Date,
      default: Date.now
    },
    paymentVerifiedBy: {
      type: mongoose.Schema.Types.ObjectId,
      default: null
    },
    pendingPlanCode: {
      type: String,
      enum: [...SUBSCRIPTION_PLAN_CODES, null],
      default: null
    },
    pendingPlanStatus: {
      type: String,
      enum: ['NONE', 'PENDING', 'APPROVED', 'REJECTED', 'CANCELLED'],
      default: 'NONE'
    },
    pendingActionType: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },
    pendingPaymentReference: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    pendingPaymentMethod: {
      type: String,
      enum: [...SUBSCRIPTION_PAYMENT_METHODS, null],
      default: null
    },
    pendingRequestedAt: {
      type: Date,
      default: null
    },
    pendingUpdatedAt: {
      type: Date,
      default: null
    },
    maxProducts: {
      type: Number,
      default: 10,
      validate: {
        validator: (v) => v === null || isSafeInteger(v),
        message: 'maxProducts must be a safe integer or null.'
      }
    },
    activeProductCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'activeProductCount must be a safe integer.'
      }
    },
    permissions: {
      type: subscriptionPermissionsSnapshotSchema,
      default: () => ({})
    },
    lastRenewedAt: {
      type: Date,
      default: null
    },
    renewedAt: {
      type: Date,
      default: null
    },
    expiredFromPlanCode: {
      type: String,
      enum: [...SUBSCRIPTION_PLAN_CODES, null],
      default: null
    },
    expiredAt: {
      type: Date,
      default: null
    },
    expiryNotifiedAt: {
      type: Date,
      default: null
    },
    billingHistory: {
      type: [subscriptionBillingEntrySchema],
      default: []
    },
    renewalHistory: {
      type: [subscriptionRenewalEntrySchema],
      default: []
    },
    planChangeHistory: {
      type: [subscriptionPlanChangeEntrySchema],
      default: []
    }
  },
  {
    _id: false,
    strict: 'throw'
  }
);

const creatorPayoutMethodSchema = new mongoose.Schema(
  {
    methodType: {
      type: String,
      enum: ['JAZZCASH', 'EASYPAISA', 'BANK_TRANSFER'],
      default: 'JAZZCASH'
    },
    accountTitle: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    mobileAccount: {
      type: String,
      trim: true,
      default: '',
      set: (val) =>
        val ? normalizePhoneByContext(val, { preferPk: true }) : ''
    },
    bankName: {
      type: String,
      trim: true,
      maxlength: 100,
      default: ''
    },
    ibanOrAccount: {
      type: String,
      trim: true,
      maxlength: 64,
      default: ''
    },
    isConfigured: {
      type: Boolean,
      default: false
    },
    isVerified: {
      type: Boolean,
      default: false
    }
  },
  {
    _id: false,
    strict: 'throw'
  }
);

const payoutMethodAuditSchema = new mongoose.Schema(
  {
    changedAt: {
      type: Date,
      default: Date.now,
      required: true
    },
    changedBy: {
      type: mongoose.Schema.Types.ObjectId,
      default: null
    },
    actorRole: {
      type: String,
      enum: RECIPIENT_ROLES,
      default: 'CREATOR'
    },
    reason: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    },
    previousMethod: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    },
    newMethod: {
      type: mongoose.Schema.Types.Mixed,
      default: null
    }
  },
  {
    _id: true,
    strict: 'throw'
  }
);

// --------------------------------------------------
// 4. Creator, Customer & Notification Schemas
// --------------------------------------------------

const creatorSchema = new mongoose.Schema(
  {
    tenantId: {
      type: String,
      required: true,
      default: 'default-tenant',
      trim: true,
      minlength: 1,
      maxlength: 64,
      set: normalizeTenantId
    },
    storeSlug: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      minlength: 2,
      maxlength: 80,
      match: slugPattern
    },
    storeName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 120,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 2),
        message: 'Store name must contain at least 2 characters.'
      }
    },
    storeDescription: {
      type: String,
      trim: true,
      maxlength: 500,
      default: ''
    },
    storeLogoUrl: {
      type: String,
      trim: true,
      default: '',
      validate: {
        validator: validUrl,
        message: 'Invalid storeLogoUrl.'
      }
    },
    ownerName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 2),
        message: 'Owner name must contain at least 2 characters.'
      }
    },
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      minlength: 5,
      maxlength: 254,
      match: emailPattern
    },
    phone: {
      type: String,
      required: true,
      trim: true,
      set: (val) => normalizePhoneByContext(val, { preferPk: true }),
      validate: {
        validator: isValidPhone,
        message: 'Invalid creator phone number.'
      }
    },
    passwordHash: {
      type: String,
      required: true,
      select: false,
      validate: {
        validator: isBcryptHash,
        message: 'passwordHash must be a valid bcrypt hash.'
      }
    },
    role: {
      type: String,
      enum: ['CREATOR', 'ADMIN', 'SUPER_ADMIN'],
      default: 'CREATOR',
      set: (val) => normalizeCreatorRole(val) || val
    },
    accountStatus: {
      type: String,
      enum: ['Pending', 'Active', 'Suspended', 'Banned'],
      default: 'Pending'
    },
    statusReason: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    isVerified: {
      type: Boolean,
      default: false
    },
    subscription: {
      type: creatorSubscriptionSchema,
      default: () => ({})
    },
    payoutMethod: {
      type: creatorPayoutMethodSchema,
      default: () => ({})
    },
    payoutMethodAudit: {
      type: [payoutMethodAuditSchema],
      default: []
    },
    // All balances are stored as safe integer minor currency units (paisa for PKR).
    pendingBalance: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'pendingBalance must be a safe integer.'
      }
    },
    earningsBalance: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'earningsBalance must be a safe integer.'
      }
    },
    payoutLockedBalance: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'payoutLockedBalance must be a safe integer.'
      }
    },
    refundHoldBalance: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'refundHoldBalance must be a safe integer.'
      }
    },
    platformAdjustmentBalance: {
      type: Number,
      default: 0,
      validate: {
        validator: isSafeInteger,
        message: 'platformAdjustmentBalance must be a safe integer.'
      }
    },
    tokenVersion: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'tokenVersion must be a safe integer.'
      }
    },
    refreshTokenJti: {
      type: String,
      default: null,
      select: false
    },
    resetPasswordTokenHash: {
      type: String,
      default: null,
      select: false
    },
    resetPasswordExpiresAt: {
      type: Date,
      default: null,
      select: false
    },
    otpCooldownUntil: {
      type: Date,
      default: null,
      select: false
    },
    lastLoginAt: {
      type: Date,
      default: null
    },
    lastPasswordChangedAt: {
      type: Date,
      default: null
    },
    isDeleted: {
      type: Boolean,
      default: false
    },
    deletedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    strict: 'throw'
  }
);

const customerSchema = new mongoose.Schema(
  {
    tenantId: {
      type: String,
      required: true,
      default: 'default-tenant',
      trim: true,
      minlength: 1,
      maxlength: 64,
      set: normalizeTenantId
    },
    fullName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
      validate: {
        validator: (val) => hasMinTrimmedLength(val, 2),
        message: 'fullName must contain at least 2 characters.'
      }
    },
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      minlength: 5,
      maxlength: 254,
      match: emailPattern
    },
    phone: {
      type: String,
      required: true,
      trim: true,
      set: (val) => normalizePhoneByContext(val, { preferPk: true }),
      validate: {
        validator: isValidPhone,
        message: 'Invalid customer phone number.'
      }
    },
    passwordHash: {
      type: String,
      required: true,
      select: false,
      validate: {
        validator: isBcryptHash,
        message: 'passwordHash must be a valid bcrypt hash.'
      }
    },
    role: {
      type: String,
      enum: ['CUSTOMER'],
      default: 'CUSTOMER',
      set: (val) => (normalizeRole(val) === 'CUSTOMER' ? 'CUSTOMER' : val)
    },
    addresses: {
      type: [customerAddressSchema],
      default: [],
      validate: {
        validator: (arr) =>
          Array.isArray(arr) && arr.length <= MAX_ADDRESSES_PER_CUSTOMER,
        message: `Maximum ${MAX_ADDRESSES_PER_CUSTOMER} addresses allowed per customer.`
      }
    },
    accountStatus: {
      type: String,
      enum: ['Active', 'Suspended', 'Banned'],
      default: 'Active'
    },
    statusReason: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    tokenVersion: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'tokenVersion must be a safe integer.'
      }
    },
    refreshTokenJti: {
      type: String,
      default: null,
      select: false
    },
    resetPasswordTokenHash: {
      type: String,
      default: null,
      select: false
    },
    resetPasswordExpiresAt: {
      type: Date,
      default: null,
      select: false
    },
    otpCooldownUntil: {
      type: Date,
      default: null,
      select: false
    },
    lastLoginAt: {
      type: Date,
      default: null
    },
    lastPasswordChangedAt: {
      type: Date,
      default: null
    },
    isDeleted: {
      type: Boolean,
      default: false
    },
    deletedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    strict: 'throw'
  }
);

const notificationSchema = new mongoose.Schema(
  {
    tenantId: {
      type: String,
      required: true,
      default: 'default-tenant',
      trim: true,
      minlength: 1,
      maxlength: 64,
      set: normalizeTenantId
    },
    recipientId: {
      type: mongoose.Schema.Types.ObjectId,
      default: null,
      required: function () {
        return normalizeRole(this.recipientRole) !== 'SYSTEM';
      }
    },
    recipientRole: {
      type: String,
      enum: RECIPIENT_ROLES,
      required: true,
      set: (val) => normalizeRole(val) || val
    },
    recipientModel: {
      type: String,
      enum: ['Creator', 'Customer', 'System', null],
      default: null
    },
    creatorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },
    type: {
      type: String,
      enum: NOTIFICATION_TYPES,
      required: true,
      default: function () {
        return this.category || 'SYSTEM';
      }
    },
    category: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 64,
      default: function () {
        return this.type || 'SYSTEM';
      }
    },
    severity: {
      type: String,
      trim: true,
      uppercase: true,
      enum: ['INFO', 'WARNING', 'HIGH', 'CRITICAL'],
      default: 'INFO'
    },
    title: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 160
    },
    message: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 1000
    },
    dedupKey: {
      type: String,
      trim: true,
      maxlength: 240,
      default: ''
    },
    metadata: {
      type: mongoose.Schema.Types.Mixed,
      default: {}
    },
    isRead: {
      type: Boolean,
      default: false
    },
    readAt: {
      type: Date,
      default: null
    },
    expiresAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    strict: 'throw'
  }
);

// --------------------------------------------------
// 5. Document & Query Hooks
// --------------------------------------------------

creatorSchema.pre('validate', async function () {
  this.tenantId = normalizeTenantId(this.tenantId || 'default-tenant');
  if (!this.tenantId) {
    throw new Error('Invalid tenantId.');
  }

  if (typeof this.storeName === 'string') {
    this.storeName = stripControlCharacters(this.storeName);
  }
  if (typeof this.storeDescription === 'string') {
    this.storeDescription = stripControlCharacters(this.storeDescription);
  }
  if (typeof this.ownerName === 'string') {
    this.ownerName = stripControlCharacters(this.ownerName);
  }
  if (typeof this.statusReason === 'string') {
    this.statusReason = stripControlCharacters(this.statusReason);
  }

  assertFinancialBalanceIntegrity(this);

  this.subscription = normalizeCreatorSubscription(this.subscription);
  validateSubscriptionStrict(this.subscription);

  const prevPayout = this.isNew
    ? null
    : normalizeCreatorPayoutMethod(this._originalPayoutMethod || this.payoutMethod);
  this.payoutMethod = normalizeCreatorPayoutMethod(this.payoutMethod);
  validatePayoutMethodStrict(this.payoutMethod);

  if (
    !this.isNew &&
    this.isModified('payoutMethod') &&
    JSON.stringify(prevPayout) !== JSON.stringify(this.payoutMethod)
  ) {
    this.payoutMethodAudit.push(
      buildPayoutAuditEntry({
        previousMethod: prevPayout,
        nextMethod: this.payoutMethod,
        actorId: this._auditActorId || this._id,
        actorRole: this._auditActorRole || 'CREATOR',
        reason: this._auditReason || 'Payout method updated'
      })
    );
  }
});

creatorSchema.post('init', function (doc) {
  doc._originalPayoutMethod = normalizeCreatorPayoutMethod(doc.payoutMethod);
});

creatorSchema.pre('save', async function () {
  if (
    this.accountStatus === 'Suspended' ||
    this.accountStatus === 'Banned'
  ) {
    this.isVerified = false;
  }

  if (this.isDeleted && !this.deletedAt) {
    this.deletedAt = new Date();
    this.isVerified = false;
  } else if (!this.isDeleted) {
    this.deletedAt = null;
  }
});

customerSchema.pre('validate', async function () {
  this.tenantId = normalizeTenantId(this.tenantId || 'default-tenant');
  if (!this.tenantId) {
    throw new Error('Invalid tenantId.');
  }

  if (typeof this.fullName === 'string') {
    this.fullName = stripControlCharacters(this.fullName);
  }
  if (typeof this.statusReason === 'string') {
    this.statusReason = stripControlCharacters(this.statusReason);
  }

  this.addresses = normalizeDefaultAddresses(this.addresses);

  if (this.addresses.length > MAX_ADDRESSES_PER_CUSTOMER) {
    throw new Error(
      `Customer cannot have more than ${MAX_ADDRESSES_PER_CUSTOMER} addresses.`
    );
  }
});

customerSchema.pre('save', async function () {
  if (this.isDeleted && !this.deletedAt) {
    this.deletedAt = new Date();
  } else if (!this.isDeleted) {
    this.deletedAt = null;
  }
});

notificationSchema.pre('validate', async function () {
  this.tenantId = normalizeTenantId(this.tenantId || 'default-tenant');
  this.recipientRole = normalizeRole(this.recipientRole) || this.recipientRole;
  if (!this.type && this.category) {
    this.type = stripControlCharacters(this.category).toUpperCase();
  }
  if (!this.category && this.type) {
    this.category = stripControlCharacters(this.type).toUpperCase();
  }
  this.title = stripControlCharacters(this.title || '');
  this.message = stripControlCharacters(this.message || '');
  if (this.isRead && !this.readAt) {
    this.readAt = new Date();
  } else if (!this.isRead) {
    this.readAt = null;
  }
});

function createSafeQueryUpdateMiddleware(protectedFields, isCustomer) {
  return async function prepareSafeQueryUpdate() {
    const options = this.getOptions ? this.getOptions() || {} : {};
    const nextOptions = {
      ...options,
      runValidators: true
    };

    if (this.op === 'findOneAndUpdate' && options.new === undefined) {
      nextOptions.new = true;
    }

    this.setOptions(nextOptions);

    const update = this.getUpdate();

    if (!update || typeof update !== 'object' || Array.isArray(update)) {
      throw new Error('Invalid update operation.');
    }

    removeCreatedAtFromUpdate(update);

    if (!options.allowSensitiveUpdate) {
      rejectProtectedQueryUpdates(update, protectedFields);
    }

    const setObj =
      update.$set && typeof update.$set === 'object' && !Array.isArray(update.$set)
        ? { ...update.$set }
        : {};

    if (!isCustomer) {
      if (setObj.subscription) {
        setObj.subscription = normalizeCreatorSubscription(setObj.subscription);
        validateSubscriptionStrict(setObj.subscription);
      }
      if (setObj.payoutMethod) {
        setObj.payoutMethod = normalizeCreatorPayoutMethod(setObj.payoutMethod);
        validatePayoutMethodStrict(setObj.payoutMethod);
      }
      if (
        setObj.accountStatus === 'Suspended' ||
        setObj.accountStatus === 'Banned'
      ) {
        setObj.isVerified = false;
      }
      if (Object.prototype.hasOwnProperty.call(setObj, 'isDeleted')) {
        if (setObj.isDeleted) {
          setObj.deletedAt = setObj.deletedAt || new Date();
          setObj.isVerified = false;
        } else {
          setObj.deletedAt = null;
        }
      }
      if (Object.keys(setObj).length > 0) {
        update.$set = setObj;
      }
    }

    if (isCustomer) {
      if (Object.prototype.hasOwnProperty.call(setObj, 'isDeleted')) {
        if (setObj.isDeleted) {
          setObj.deletedAt = setObj.deletedAt || new Date();
        } else {
          setObj.deletedAt = null;
        }
        update.$set = setObj;
      }
      rejectUnsafeAddressUpdates(update);
      normalizeAddressReplacement(update);
    }
  };
}

creatorSchema.pre(
  ['findOneAndUpdate', 'updateOne'],
  createSafeQueryUpdateMiddleware(CREATOR_PROTECTED_FIELDS, false)
);

customerSchema.pre(
  ['findOneAndUpdate', 'updateOne'],
  createSafeQueryUpdateMiddleware(CUSTOMER_PROTECTED_FIELDS, true)
);

creatorSchema.pre('updateMany', async function () {
  throw new Error(
    'Bulk creator updates are disabled. Use a dedicated authorized service.'
  );
});

customerSchema.pre('updateMany', async function () {
  throw new Error(
    'Bulk customer updates are disabled. Use a dedicated authorized service.'
  );
});

// --------------------------------------------------
// 6. Auth, Lifecycle, Subscription, Wallet & Notification Services
// --------------------------------------------------

async function createNotification({
  tenantId = 'default-tenant',
  recipientId = null,
  recipientRole,
  type,
  title,
  message,
  metadata = {},
  session = null
}) {
  const canonicalRole = normalizeRole(recipientRole);
  if (!canonicalRole || !RECIPIENT_ROLES.includes(canonicalRole)) {
    throw new Error(`Invalid recipientRole: ${recipientRole}`);
  }
  if (
    canonicalRole !== 'SYSTEM' &&
    (!recipientId || !mongoose.Types.ObjectId.isValid(String(recipientId)))
  ) {
    throw new Error('Valid recipientId is required for notification.');
  }
  if (!NOTIFICATION_TYPES.includes(type)) {
    throw new Error(`Invalid notification type: ${type}`);
  }

  const NotificationModel = mongoose.model('Notification');
  const doc = new NotificationModel({
    tenantId: normalizeTenantId(tenantId),
    recipientId: recipientId || null,
    recipientRole: canonicalRole,
    type,
    category: type,
    title,
    message,
    metadata
  });

  return session ? doc.save({ session }) : doc.save();
}

async function notifyAdminsAndSuperAdmins({
  tenantId = 'default-tenant',
  type,
  title,
  message,
  metadata = {},
  session = null
}) {
  const CreatorModel = mongoose.model('Creator');
  const normalizedTenant = normalizeTenantId(tenantId);
  const query = CreatorModel.find({
    tenantId: normalizedTenant,
    role: { $in: expandRoleQueryValues(['ADMIN', 'SUPER_ADMIN']) },
    isDeleted: false,
    accountStatus: 'Active'
  }).select('_id role');

  if (session) query.session(session);
  const staff = await query;

  const created = [];
  for (const admin of staff) {
    const n = await createNotification({
      tenantId: normalizedTenant,
      recipientId: admin._id,
      recipientRole: normalizeCreatorRole(admin.role) || 'ADMIN',
      type,
      title,
      message,
      metadata,
      session
    });
    created.push(n);
  }
  return created;
}

async function markNotificationAsRead({
  tenantId = 'default-tenant',
  notificationId,
  actorId,
  actorRole
}) {
  if (!mongoose.Types.ObjectId.isValid(String(notificationId))) {
    throw new Error('Invalid notificationId.');
  }
  if (!actorId || !mongoose.Types.ObjectId.isValid(String(actorId))) {
    throw new Error('Valid actorId is required.');
  }
  const canonicalActorRole = normalizeRole(actorRole);
  if (!canonicalActorRole || !RECIPIENT_ROLES.includes(canonicalActorRole)) {
    throw new Error('Invalid actorRole.');
  }

  const NotificationModel = mongoose.model('Notification');
  const notification = await NotificationModel.findOne({
    _id: notificationId,
    tenantId: normalizeTenantId(tenantId)
  });

  if (!notification) {
    throw new Error('Notification not found.');
  }

  const isOwner =
    String(notification.recipientId) === String(actorId) &&
    normalizeRole(notification.recipientRole) === canonicalActorRole;

  if (!isOwner && canonicalActorRole !== 'SUPER_ADMIN') {
    throw new Error('Access denied: notification does not belong to this recipient.');
  }

  if (!notification.isRead) {
    notification.isRead = true;
    notification.readAt = new Date();
    await notification.save();
  }

  return notification;
}

async function getUnreadNotificationsCount({
  tenantId = 'default-tenant',
  recipientId,
  recipientRole
}) {
  if (!recipientId || !mongoose.Types.ObjectId.isValid(String(recipientId))) {
    throw new Error('Valid recipientId is required.');
  }
  const NotificationModel = mongoose.model('Notification');
  const roleFilter = expandRoleQueryValues(recipientRole);
  return NotificationModel.countDocuments({
    tenantId: normalizeTenantId(tenantId),
    recipientId,
    recipientRole: roleFilter.length > 0 ? { $in: roleFilter } : recipientRole,
    isRead: false
  });
}

async function registerCreator({
  tenantId = 'default-tenant',
  storeSlug,
  storeName,
  storeDescription = '',
  storeLogoUrl = '',
  ownerName,
  email,
  phone,
  passwordHash,
  session = null
}) {
  validateCreatorSignupPayload({
    storeSlug,
    storeName,
    ownerName,
    email,
    phone
  });
  if (!isBcryptHash(passwordHash)) {
    throw new Error('Valid bcrypt passwordHash is required.');
  }

  const CreatorModel = mongoose.model('Creator');
  const doc = new CreatorModel({
    tenantId: normalizeTenantId(tenantId),
    storeSlug,
    storeName,
    storeDescription,
    storeLogoUrl,
    ownerName,
    email,
    phone,
    passwordHash,
    role: 'CREATOR',
    accountStatus: 'Pending',
    isVerified: false
  });

  await (session ? doc.save({ session }) : doc.save());

  await createNotification({
    tenantId: doc.tenantId,
    recipientId: doc._id,
    recipientRole: 'CREATOR',
    type: 'CREATOR_SIGNUP',
    title: 'Creator Account Created',
    message: `Welcome ${doc.ownerName}! Storefront "${doc.storeName}" is pending verification.`,
    metadata: { storeSlug: doc.storeSlug },
    session
  });

  await notifyAdminsAndSuperAdmins({
    tenantId: doc.tenantId,
    type: 'CREATOR_SIGNUP',
    title: 'New Creator Registration',
    message: `Creator "${doc.storeName}" (${doc.email}) signed up.`,
    metadata: { creatorId: doc._id, storeSlug: doc.storeSlug },
    session
  });

  return doc;
}

async function registerCustomer({
  tenantId = 'default-tenant',
  fullName,
  email,
  phone,
  passwordHash,
  addresses = [],
  session = null
}) {
  validateCustomerSignupPayload({ fullName, email, phone, addresses });
  if (!isBcryptHash(passwordHash)) {
    throw new Error('Valid bcrypt passwordHash is required.');
  }

  const CustomerModel = mongoose.model('Customer');
  const doc = new CustomerModel({
    tenantId: normalizeTenantId(tenantId),
    fullName,
    email,
    phone,
    passwordHash,
    addresses,
    accountStatus: 'Active'
  });

  await (session ? doc.save({ session }) : doc.save());

  await createNotification({
    tenantId: doc.tenantId,
    recipientId: doc._id,
    recipientRole: 'CUSTOMER',
    type: 'CUSTOMER_SIGNUP',
    title: 'Welcome to the Storefront',
    message: `Hello ${doc.fullName}, your customer account is active.`,
    session
  });

  return doc;
}

async function authenticateAccount({
  modelName,
  defaultRole,
  tenantId = 'default-tenant',
  email,
  password,
  verifyPasswordFn,
  session = null
}) {
  const normalizedEmail = assertValidCredentialsInput({ email, password });
  if (typeof verifyPasswordFn !== 'function') {
    throw new Error('verifyPasswordFn is required for authentication.');
  }

  const Model = mongoose.model(modelName);
  const query = Model.findOne({
    tenantId: normalizeTenantId(tenantId),
    email: normalizedEmail
  }).select('+passwordHash +refreshTokenJti');

  if (session) query.session(session);
  const account = await query;

  if (!account || account.isDeleted) {
    throw new Error('Invalid credentials.');
  }

  const role = account.role || defaultRole;
  const securityAlertType =
    defaultRole === 'CUSTOMER' ? 'CUSTOMER_SECURITY_ALERT' : 'LOGIN_SECURITY_ALERT';

  if (account.accountStatus === 'Suspended' || account.accountStatus === 'Banned') {
    await createNotification({
      tenantId: account.tenantId,
      recipientId: account._id,
      recipientRole: role,
      type: securityAlertType,
      title: 'Blocked Login Attempt',
      message: `A sign-in attempt was blocked because your account status is ${account.accountStatus}.`,
      session
    });
    throw new Error(`Account is ${account.accountStatus}.`);
  }

  const valid = await verifyPasswordFn(password, account.passwordHash);
  if (!valid) {
    await createNotification({
      tenantId: account.tenantId,
      recipientId: account._id,
      recipientRole: role,
      type: securityAlertType,
      title: 'Failed Sign-In Attempt',
      message: 'An unsuccessful sign-in attempt occurred on your account.',
      session
    });
    throw new Error('Invalid credentials.');
  }

  const jti = issueSessionJti();
  account.lastLoginAt = new Date();
  account.refreshTokenJti = jti;
  await (session ? account.save({ session }) : account.save());

  return { account, sessionJti: jti };
}

async function authenticateCreator(params) {
  const { account, sessionJti } = await authenticateAccount({
    ...params,
    modelName: 'Creator',
    defaultRole: 'CREATOR'
  });
  return { creator: account, sessionJti };
}

async function authenticateCustomer(params) {
  const { account, sessionJti } = await authenticateAccount({
    ...params,
    modelName: 'Customer',
    defaultRole: 'CUSTOMER'
  });
  return { customer: account, sessionJti };
}

async function resetAccountPassword({
  modelType,
  tenantId = 'default-tenant',
  userId,
  newPasswordHash,
  session = null
}) {
  if (!isBcryptHash(newPasswordHash)) {
    throw new Error('newPasswordHash must be a valid bcrypt hash.');
  }
  const isCustomer = modelType === 'CUSTOMER';
  const Model = mongoose.model(isCustomer ? 'Customer' : 'Creator');
  const updated = await Model.findOneAndUpdate(
    { _id: userId, tenantId: normalizeTenantId(tenantId), isDeleted: false },
    {
      $set: {
        passwordHash: newPasswordHash,
        lastPasswordChangedAt: new Date(),
        refreshTokenJti: null
      },
      $inc: { tokenVersion: 1 }
    },
    {
      new: true,
      runValidators: true,
      allowSensitiveUpdate: true,
      ...(session ? { session } : {})
    }
  );
  if (!updated) {
    throw new Error('Account not found or deleted.');
  }

  await createNotification({
    tenantId: updated.tenantId,
    recipientId: updated._id,
    recipientRole: isCustomer ? 'CUSTOMER' : updated.role,
    type: 'PASSWORD_RESET',
    title: 'Password Changed',
    message: 'Your password was updated and previous active sessions were revoked.',
    session
  });

  return updated;
}

async function updateSafeProfile({
  modelType,
  tenantId = 'default-tenant',
  userId,
  updates = {},
  session = null
}) {
  const isCustomer = modelType === 'CUSTOMER';
  const Model = mongoose.model(isCustomer ? 'Customer' : 'Creator');
  const blocked = isCustomer
    ? [...CUSTOMER_IMMUTABLE_PROFILE_FIELDS, ...CUSTOMER_PROTECTED_FIELDS]
    : [...CREATOR_IMMUTABLE_PROFILE_FIELDS, ...CREATOR_PROTECTED_FIELDS];

  const cleanUpdates = {};
  for (const [key, val] of Object.entries(updates || {})) {
    if (blocked.includes(key) || key === 'payoutMethod' || key === 'addresses') {
      continue;
    }
    cleanUpdates[key] = val;
  }

  const updated = await Model.findOneAndUpdate(
    { _id: userId, tenantId: normalizeTenantId(tenantId), isDeleted: false },
    { $set: cleanUpdates },
    {
      new: true,
      runValidators: true,
      ...(session ? { session } : {})
    }
  );

  if (!updated) {
    throw new Error('Account not found or deleted.');
  }

  await createNotification({
    tenantId: updated.tenantId,
    recipientId: updated._id,
    recipientRole: isCustomer ? 'CUSTOMER' : updated.role,
    type: 'PROFILE_CHANGED',
    title: 'Account Profile Updated',
    message: 'Your profile details were successfully updated.',
    metadata: { updatedFields: Object.keys(cleanUpdates) },
    session
  });

  return updated;
}

async function softDeleteCustomerAccount({
  tenantId = 'default-tenant',
  customerId,
  reason = 'Customer requested account deletion',
  session = null
}) {
  const CustomerModel = mongoose.model('Customer');
  const q = CustomerModel.findOne({
    _id: customerId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const customer = await q;
  if (!customer) throw new Error('Customer not found.');

  customer.isDeleted = true;
  customer.deletedAt = new Date();
  customer.statusReason = stripControlCharacters(reason).slice(0, 300);
  customer.tokenVersion += 1;
  customer.refreshTokenJti = null;

  await (session ? customer.save({ session }) : customer.save());

  await createNotification({
    tenantId: customer.tenantId,
    recipientId: customer._id,
    recipientRole: 'CUSTOMER',
    type: 'CUSTOMER_SECURITY_ALERT',
    title: 'Account Deactivated',
    message: 'Your customer account has been soft-deleted and active sessions have been closed.',
    session
  });

  return customer;
}

async function revokeUserSession({
  modelType,
  tenantId = 'default-tenant',
  userId,
  session = null
}) {
  const Model = mongoose.model(modelType === 'CUSTOMER' ? 'Customer' : 'Creator');
  const updated = await Model.findOneAndUpdate(
    { _id: userId, tenantId: normalizeTenantId(tenantId) },
    {
      $inc: { tokenVersion: 1 },
      $set: { refreshTokenJti: null }
    },
    {
      new: true,
      runValidators: true,
      allowSensitiveUpdate: true,
      ...(session ? { session } : {})
    }
  );
  if (!updated) {
    throw new Error('Account not found for session revocation.');
  }
  return updated;
}

async function setCreatorAccountStatus({
  tenantId = 'default-tenant',
  creatorId,
  nextStatus,
  reason = '',
  actorId = null,
  actorRole = 'ADMIN',
  session = null
}) {
  if (!['Pending', 'Active', 'Suspended', 'Banned'].includes(nextStatus)) {
    throw new Error(`Invalid creator status: ${nextStatus}`);
  }
  const canonicalActorRole = normalizeCreatorRole(actorRole);
  if (!['ADMIN', 'SUPER_ADMIN'].includes(canonicalActorRole)) {
    throw new Error('Only ADMIN or SUPER_ADMIN can change creator status.');
  }

  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  const prevStatus = creator.accountStatus;
  creator.accountStatus = nextStatus;
  creator.statusReason = stripControlCharacters(reason).slice(0, 300);

  if (nextStatus === 'Suspended' || nextStatus === 'Banned') {
    creator.isVerified = false;
    creator.tokenVersion += 1;
    creator.refreshTokenJti = null;
  }

  await (session ? creator.save({ session }) : creator.save());

  if (nextStatus === 'Suspended' || nextStatus === 'Banned') {
    await createNotification({
      tenantId: creator.tenantId,
      recipientId: creator._id,
      recipientRole: creator.role,
      type: 'CREATOR_SUSPENDED',
      title: `Account ${nextStatus}`,
      message:
        creator.statusReason ||
        `Your creator account has been marked as ${nextStatus}. Active sessions have been revoked.`,
      metadata: { previousStatus: prevStatus, nextStatus, actorId },
      session
    });
  } else if (prevStatus !== 'Active' && nextStatus === 'Active') {
    await createNotification({
      tenantId: creator.tenantId,
      recipientId: creator._id,
      recipientRole: creator.role,
      type: 'CREATOR_RESTORED',
      title: 'Creator Account Restored',
      message: 'Your creator account is now Active.',
      metadata: { previousStatus: prevStatus, nextStatus, actorId },
      session
    });
  }

  return creator;
}

async function verifyCreatorAccount({
  tenantId = 'default-tenant',
  creatorId,
  actorId = null,
  actorRole = 'ADMIN',
  session = null
}) {
  const canonicalActorRole = normalizeCreatorRole(actorRole);
  if (!['ADMIN', 'SUPER_ADMIN'].includes(canonicalActorRole)) {
    throw new Error('Only ADMIN or SUPER_ADMIN can verify a creator.');
  }

  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  if (creator.accountStatus === 'Suspended' || creator.accountStatus === 'Banned') {
    throw new Error('Cannot verify a Suspended or Banned creator.');
  }

  creator.isVerified = true;
  if (creator.accountStatus === 'Pending') {
    creator.accountStatus = 'Active';
  }
  await (session ? creator.save({ session }) : creator.save());

  await createNotification({
    tenantId: creator.tenantId,
    recipientId: creator._id,
    recipientRole: creator.role,
    type: 'CREATOR_VERIFIED',
    title: 'Creator Account Verified',
    message: 'Congratulations! Your creator profile and storefront have been verified.',
    metadata: { verifiedBy: actorId },
    session
  });

  return creator;
}

async function requestPendingSubscription({
  tenantId = 'default-tenant',
  creatorId,
  planCode,
  paymentReference = '',
  paymentMethod = 'MANUAL',
  actorId = null,
  actorRole = 'CREATOR',
  session = null
}) {
  const plan = getPlanConfig(planCode);
  const cleanRef = stripControlCharacters(paymentReference || '');
  const cleanMethod = normalizePaymentMethod(
    paymentMethod,
    plan.code === 'FREE' ? 'FREE' : 'MANUAL'
  );

  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  const now = new Date();
  const currentSub = normalizeCreatorSubscription(creator.subscription, now);

  creator.subscription = {
    ...currentSub,
    pendingPlanCode: plan.code,
    pendingPlanStatus: 'PENDING',
    pendingPaymentReference: cleanRef,
    pendingPaymentMethod: cleanMethod,
    pendingRequestedAt: now
  };

  await (session ? creator.save({ session }) : creator.save());

  await recordSubscriptionAudit({
    tenantId: creator.tenantId,
    creatorId: creator._id,
    action: 'SUBSCRIPTION_PENDING_REQUESTED',
    fromPlanCode: currentSub.planCode,
    toPlanCode: plan.code,
    paymentReference: cleanRef,
    paymentMethod: cleanMethod,
    amountMinor: plan.priceMinor,
    reason: `Pending subscription request for ${plan.code}`,
    actorId: actorId || creator._id,
    actorRole,
    session
  });

  await createNotification({
    tenantId: creator.tenantId,
    recipientId: creator._id,
    recipientRole: creator.role,
    type: 'SUBSCRIPTION_PENDING',
    title: `Subscription Pending (${plan.code})`,
    message: `Your request for the ${plan.code} plan is pending payment confirmation.`,
    metadata: {
      planCode: plan.code,
      paymentReference: cleanRef,
      paymentMethod: cleanMethod
    },
    session
  });

  return creator;
}

async function activateOrRenewCreatorSubscription({
  tenantId = 'default-tenant',
  creatorId,
  planCode,
  paymentReference,
  paymentMethod = 'MANUAL',
  amountMinor = null,
  durationDays = null,
  paymentVerified = false,
  autoRenew = false,
  actorId = null,
  actorRole = 'CREATOR',
  isRenewal = false,
  reason = '',
  session = null
}) {
  const plan = getPlanConfig(planCode);
  const cleanRef = stripControlCharacters(paymentReference || '');
  const cleanMethod = normalizePaymentMethod(
    paymentMethod,
    plan.code === 'FREE' ? 'FREE' : 'MANUAL'
  );

  if (plan.code !== 'FREE' && cleanRef.length < 4) {
    throw new Error('Valid paymentReference is required for paid subscription plans.');
  }
  if (plan.code !== 'FREE' && !paymentVerified) {
    throw new Error('Subscription payment must be verified before activation.');
  }

  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  const now = new Date();
  const currentSub = normalizeCreatorSubscription(creator.subscription, now);

  if (
    plan.maxProducts !== null &&
    (currentSub.activeProductCount || 0) > plan.maxProducts
  ) {
    throw new Error(
      `Cannot switch to ${plan.code}: active products (${currentSub.activeProductCount}) exceed plan limit (${plan.maxProducts}).`
    );
  }

  const effectiveDuration =
    plan.code === 'FREE'
      ? null
      : isSafeInteger(durationDays) && durationDays > 0
        ? durationDays
        : plan.durationDays || 30;

  const baseStart =
    isRenewal &&
    currentSub.planCode === plan.code &&
    currentSub.expiresAt &&
    new Date(currentSub.expiresAt) > now
      ? new Date(currentSub.expiresAt)
      : now;

  const expiresAt =
    plan.code === 'FREE' || !effectiveDuration
      ? null
      : computeExpiryDate(baseStart, effectiveDuration);

  const effectiveAmount =
    isSafeInteger(amountMinor) && amountMinor >= 0 ? amountMinor : plan.priceMinor;
  const effectiveRef = plan.code === 'FREE' ? 'FREE-TIER' : cleanRef;

  const normalizedActorRole = normalizeRole(actorRole) || 'CREATOR';
  const planOrder = { FREE: 0, STARTER: 1, PRO: 2, ENTERPRISE: 3 };
  const isSamePlan = currentSub.planCode === plan.code;
  const changeType = isRenewal
    ? 'RENEWAL'
    : normalizedActorRole === 'ADMIN' || normalizedActorRole === 'SUPER_ADMIN'
      ? 'ADMIN_OVERRIDE'
      : isSamePlan
        ? 'INITIAL'
        : planOrder[plan.code] > planOrder[currentSub.planCode]
          ? 'UPGRADE'
          : 'DOWNGRADE';

  const billingEntry = {
    planCode: plan.code,
    amountMinor: effectiveAmount,
    currency: 'PKR',
    paymentMethod: cleanMethod,
    paymentReference: effectiveRef,
    status: 'PAID',
    paidAt: now,
    recordedBy: actorId || null,
    note:
      stripControlCharacters(reason) ||
      (isRenewal ? `Renewal payment for ${plan.code}` : `Activation payment for ${plan.code}`)
  };

  const renewalEntry = isRenewal
    ? {
        planCode: plan.code,
        durationDays: effectiveDuration,
        previousExpiresAt: currentSub.expiresAt || null,
        newExpiresAt: expiresAt,
        paymentMethod: cleanMethod,
        paymentReference: effectiveRef,
        amountMinor: effectiveAmount,
        isAutoRenew: Boolean(autoRenew),
        renewedAt: now,
        renewedBy: actorId || null,
        note: stripControlCharacters(reason) || `Renewed ${plan.code} plan`
      }
    : null;

  const planChangeEntry = {
    fromPlanCode: currentSub.planCode,
    toPlanCode: plan.code,
    changeType,
    reason:
      stripControlCharacters(reason) ||
      `${changeType}: ${currentSub.planCode} -> ${plan.code}`,
    paymentReference: effectiveRef,
    changedAt: now,
    changedBy: actorId || null,
    actorRole
  };

  const permissions = buildPlanPermissionsSnapshot(plan);

  creator.subscription = {
    ...currentSub,
    planCode: plan.code,
    status: 'ACTIVE',
    startedAt: isRenewal && isSamePlan ? currentSub.startedAt : now,
    expiresAt,
    durationDays: effectiveDuration,
    autoRenew: plan.code === 'FREE' ? false : Boolean(autoRenew),
    paymentReference: effectiveRef,
    lastPaymentMethod: cleanMethod,
    paymentVerified: true,
    paymentVerifiedAt: now,
    paymentVerifiedBy: actorId || null,
    pendingPlanCode:
      currentSub.pendingPlanCode === plan.code ? null : currentSub.pendingPlanCode,
    pendingPlanStatus:
      currentSub.pendingPlanCode === plan.code ? 'APPROVED' : currentSub.pendingPlanStatus,
    pendingPaymentReference:
      currentSub.pendingPlanCode === plan.code ? '' : currentSub.pendingPaymentReference,
    pendingPaymentMethod:
      currentSub.pendingPlanCode === plan.code ? null : currentSub.pendingPaymentMethod,
    pendingRequestedAt:
      currentSub.pendingPlanCode === plan.code ? null : currentSub.pendingRequestedAt,
    maxProducts: permissions.maxProducts,
    activeProductCount: currentSub.activeProductCount || 0,
    permissions,
    lastRenewedAt: isRenewal ? now : currentSub.lastRenewedAt,
    expiryNotifiedAt: null,
    billingHistory: [...(currentSub.billingHistory || []), billingEntry],
    renewalHistory: renewalEntry
      ? [...(currentSub.renewalHistory || []), renewalEntry]
      : currentSub.renewalHistory || [],
    planChangeHistory: [...(currentSub.planChangeHistory || []), planChangeEntry]
  };

  await (session ? creator.save({ session }) : creator.save());

  await recordSubscriptionAudit({
    tenantId: creator.tenantId,
    creatorId: creator._id,
    action: isRenewal ? 'SUBSCRIPTION_RENEWED' : 'SUBSCRIPTION_ACTIVATED',
    fromPlanCode: currentSub.planCode,
    toPlanCode: plan.code,
    paymentReference: effectiveRef,
    paymentMethod: cleanMethod,
    amountMinor: effectiveAmount,
    reason: planChangeEntry.reason,
    actorId: actorId || creator._id,
    actorRole,
    metadata: { expiresAt, durationDays: effectiveDuration, changeType },
    session
  });

  const notifType = isRenewal
    ? 'SUBSCRIPTION_RENEWED'
    : changeType === 'UPGRADE' || changeType === 'DOWNGRADE'
      ? 'SUBSCRIPTION_CHANGED'
      : 'SUBSCRIPTION_ACTIVATED';

  await createNotification({
    tenantId: creator.tenantId,
    recipientId: creator._id,
    recipientRole: creator.role,
    type: notifType,
    title: isRenewal
      ? `Subscription Renewed (${plan.code})`
      : `Subscription Activated (${plan.code})`,
    message:
      plan.code === 'FREE'
        ? 'Your account is now on the FREE plan.'
        : `Your ${plan.code} plan is active (Ref: ${effectiveRef}) until ${expiresAt.toISOString()}.`,
    metadata: {
      planCode: plan.code,
      paymentReference: effectiveRef,
      paymentMethod: cleanMethod,
      expiresAt,
      actorId,
      actorRole
    },
    session
  });

  return creator;
}

async function checkAndNotifySubscriptionLifecycle({
  tenantId = 'default-tenant',
  creatorId,
  expiringWindowDays = 3,
  now = new Date(),
  session = null
}) {
  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  const sub = normalizeCreatorSubscription(creator.subscription, now);
  if (sub.planCode === 'FREE' || !sub.expiresAt) {
    return { creator, state: 'FREE', remainingDays: null };
  }

  const remainingDays = computeRemainingDays(sub.expiresAt, now);
  const msRemaining = new Date(sub.expiresAt).getTime() - now.getTime();
  const windowMs = expiringWindowDays * 24 * 60 * 60 * 1000;

  if (msRemaining <= 0 && !sub.autoRenew) {
    const planChangeEntry = {
      fromPlanCode: sub.planCode,
      toPlanCode: sub.planCode,
      changeType: 'EXPIRY',
      reason: 'Subscription term expired',
      paymentReference: sub.paymentReference,
      changedAt: now,
      changedBy: null,
      actorRole: 'CREATOR'
    };

    creator.subscription = {
      ...sub,
      status: 'EXPIRED',
      expiryNotifiedAt: now,
      planChangeHistory: [...(sub.planChangeHistory || []), planChangeEntry]
    };
    await (session ? creator.save({ session }) : creator.save());

    await recordSubscriptionAudit({
      tenantId: creator.tenantId,
      creatorId: creator._id,
      action: 'SUBSCRIPTION_EXPIRED',
      fromPlanCode: sub.planCode,
      toPlanCode: sub.planCode,
      paymentReference: sub.paymentReference,
      paymentMethod: sub.lastPaymentMethod,
      reason: 'Subscription expired',
      actorRole: 'CREATOR',
      session
    });

    await createNotification({
      tenantId: creator.tenantId,
      recipientId: creator._id,
      recipientRole: creator.role,
      type: 'SUBSCRIPTION_EXPIRED',
      title: 'Subscription Expired',
      message: `Your ${sub.planCode} plan has expired. Renew to restore full quotas.`,
      metadata: { planCode: sub.planCode, expiresAt: sub.expiresAt },
      session
    });
    return { creator, state: 'EXPIRED', remainingDays: 0 };
  }

  if (msRemaining > 0 && msRemaining <= windowMs) {
    creator.subscription = {
      ...sub,
      expiryNotifiedAt: now
    };
    await (session ? creator.save({ session }) : creator.save());

    await createNotification({
      tenantId: creator.tenantId,
      recipientId: creator._id,
      recipientRole: creator.role,
      type: 'SUBSCRIPTION_EXPIRING',
      title: 'Subscription Expiring Soon',
      message: `Your ${sub.planCode} plan will expire on ${new Date(sub.expiresAt).toISOString()}.`,
      metadata: { planCode: sub.planCode, expiresAt: sub.expiresAt, remainingDays },
      session
    });
    return { creator, state: 'EXPIRING', remainingDays };
  }

  return { creator, state: 'ACTIVE', remainingDays };
}

async function updateCreatorPayoutMethodWithAudit({
  tenantId = 'default-tenant',
  creatorId,
  payoutMethodInput,
  reason = 'Payout method updated',
  actorId = null,
  actorRole = 'CREATOR',
  session = null
}) {
  const CreatorModel = mongoose.model('Creator');
  const q = CreatorModel.findOne({
    _id: creatorId,
    tenantId: normalizeTenantId(tenantId)
  });
  if (session) q.session(session);
  const creator = await q;
  if (!creator) throw new Error('Creator not found.');

  const previous = normalizeCreatorPayoutMethod(creator.payoutMethod);
  const next = normalizeCreatorPayoutMethod({
    ...payoutMethodInput,
    isConfigured: true
  });
  validatePayoutMethodStrict(next);

  creator._auditActorId = actorId || creator._id;
  creator._auditActorRole = actorRole;
  creator._auditReason = reason;
  creator.payoutMethod = next;

  await (session ? creator.save({ session }) : creator.save());

  await createNotification({
    tenantId: creator.tenantId,
    recipientId: creator._id,
    recipientRole: creator.role,
    type: 'PAYOUT_METHOD_CHANGED',
    title: 'Payout Method Updated',
    message: `Your payout method was changed from ${previous.methodType} to ${next.methodType}.`,
    metadata: {
      previousMethodType: previous.methodType,
      newMethodType: next.methodType,
      reason,
      actorId,
      actorRole
    },
    session
  });

  await notifyAdminsAndSuperAdmins({
    tenantId: creator.tenantId,
    type: 'PAYOUT_METHOD_CHANGED',
    title: 'Creator Payout Method Changed',
    message: `Creator ${creator.storeSlug} updated payout method to ${next.methodType}.`,
    metadata: { creatorId: creator._id, storeSlug: creator.storeSlug, actorId },
    session
  });

  return creator;
}

/**
 * Ensures both customer and creator accounts are active and not soft-deleted before checkout.
 */
async function assertActiveCustomerAndCreator({
  tenantId = 'default-tenant',
  customerId,
  creatorId,
  session = null
}) {
  const normalizedTenant = normalizeTenantId(tenantId);
  const CustomerModel = mongoose.model('Customer');
  const CreatorModel = mongoose.model('Creator');

  const customerQuery = CustomerModel.findOne({ _id: customerId, tenantId: normalizedTenant });
  const creatorQuery = CreatorModel.findOne({ _id: creatorId, tenantId: normalizedTenant });
  if (session) {
    customerQuery.session(session);
    creatorQuery.session(session);
  }

  const [customer, creator] = await Promise.all([customerQuery, creatorQuery]);

  if (!customer || customer.isDeleted || customer.accountStatus !== 'Active') {
    throw new Error('Customer account is inactive, suspended, or deleted.');
  }

  if (!creator || creator.isDeleted || creator.accountStatus !== 'Active') {
    throw new Error('Creator storefront is inactive, suspended, or deleted.');
  }

  return { customer, creator };
}

/**
 * Synchronizes Creator balance buckets (including refundHoldBalance) with SettlementLedger entries.
 * Deltas are safe integers in minor units (paisa).
 */
async function syncCreatorBalancesWithLedger({
  tenantId = 'default-tenant',
  creatorId,
  orderId = null,
  customerId = null,
  currency = 'PKR',
  deltas = {},
  ledgerEntry = null,
  session = null
}) {
  const normalizedTenant = normalizeTenantId(tenantId);
  const CreatorModel = mongoose.model('Creator');

  const pendingDelta = deltas.pendingBalanceDelta || 0;
  const earningsDelta = deltas.earningsBalanceDelta || 0;
  const lockedDelta = deltas.payoutLockedBalanceDelta || 0;
  const refundHoldDelta = deltas.refundHoldBalanceDelta || 0;
  const adjustmentDelta = deltas.platformAdjustmentBalanceDelta || 0;

  if (
    ![
      pendingDelta,
      earningsDelta,
      lockedDelta,
      refundHoldDelta,
      adjustmentDelta
    ].every(isSafeInteger)
  ) {
    throw new Error('All creator balance deltas must be safe integers.');
  }

  if (
    ledgerEntry &&
    mongoose.models.SettlementLedger &&
    typeof mongoose.models.SettlementLedger.appendEntry === 'function'
  ) {
    await mongoose.models.SettlementLedger.appendEntry({
      tenantId: normalizedTenant,
      orderId,
      creatorId,
      customerId,
      currency,
      entryType: ledgerEntry.entryType,
      direction: ledgerEntry.direction,
      amountMinor: ledgerEntry.amountMinor,
      idempotencyKey: ledgerEntry.idempotencyKey,
      referenceId: ledgerEntry.referenceId || '',
      note: ledgerEntry.note || '',
      actorId: ledgerEntry.actorId || null,
      actorRole: ledgerEntry.actorRole || 'System',
      session
    });
  }

  const incFields = {};
  const filter = { _id: creatorId, tenantId: normalizedTenant };

  if (pendingDelta !== 0) {
    incFields.pendingBalance = pendingDelta;
    if (pendingDelta < 0) {
      filter.pendingBalance = { $gte: Math.abs(pendingDelta) };
    }
  }
  if (earningsDelta !== 0) {
    incFields.earningsBalance = earningsDelta;
    if (earningsDelta < 0) {
      filter.earningsBalance = { $gte: Math.abs(earningsDelta) };
    }
  }
  if (lockedDelta !== 0) {
    incFields.payoutLockedBalance = lockedDelta;
    if (lockedDelta < 0) {
      filter.payoutLockedBalance = { $gte: Math.abs(lockedDelta) };
    }
  }
  if (refundHoldDelta !== 0) {
    incFields.refundHoldBalance = refundHoldDelta;
    if (refundHoldDelta < 0) {
      filter.refundHoldBalance = { $gte: Math.abs(refundHoldDelta) };
    }
  }
  if (adjustmentDelta !== 0) {
    incFields.platformAdjustmentBalance = adjustmentDelta;
  }

  if (Object.keys(incFields).length === 0) {
    const q = CreatorModel.findOne({ _id: creatorId, tenantId: normalizedTenant });
    if (session) q.session(session);
    return q;
  }

  const query = CreatorModel.findOneAndUpdate(
    filter,
    { $inc: incFields },
    {
      new: true,
      runValidators: true,
      allowSensitiveUpdate: true,
      ...(session ? { session } : {})
    }
  );

  const updated = await query;
  if (!updated) {
    throw new Error('Insufficient creator balance or creator not found for ledger sync.');
  }

  return updated;
}

// --------------------------------------------------
// 7. Safe JSON Output & Indexes
// --------------------------------------------------

function removeSensitiveUserFields(document, result) {
  delete result.passwordHash;
  delete result.tokenVersion;
  delete result.refreshTokenJti;
  delete result.resetPasswordTokenHash;
  delete result.resetPasswordExpiresAt;
  delete result.otpCooldownUntil;
  delete result.__v;

  return result;
}

creatorSchema.set('toJSON', { transform: removeSensitiveUserFields });
creatorSchema.set('toObject', { transform: removeSensitiveUserFields });

customerSchema.set('toJSON', { transform: removeSensitiveUserFields });
customerSchema.set('toObject', { transform: removeSensitiveUserFields });

creatorSchema.index({ tenantId: 1, storeSlug: 1 }, { unique: true });
creatorSchema.index({ tenantId: 1, email: 1 }, { unique: true });
creatorSchema.index({ tenantId: 1, accountStatus: 1, isDeleted: 1 });
creatorSchema.index({ tenantId: 1, 'subscription.planCode': 1, 'subscription.status': 1 });
creatorSchema.index({ tenantId: 1, 'subscription.expiresAt': 1 });
creatorSchema.index({ role: 1 });

customerSchema.index({ tenantId: 1, email: 1 }, { unique: true });
customerSchema.index({ tenantId: 1, accountStatus: 1, isDeleted: 1 });
customerSchema.index({ role: 1 });

notificationSchema.index({
  tenantId: 1,
  recipientId: 1,
  recipientRole: 1,
  isRead: 1,
  createdAt: -1
});
notificationSchema.index({ expiresAt: 1 });

const Creator =
  mongoose.models.Creator || mongoose.model('Creator', creatorSchema);

const Customer =
  mongoose.models.Customer || mongoose.model('Customer', customerSchema);

const Notification =
  mongoose.models.Notification || mongoose.model('Notification', notificationSchema);

module.exports = {
  Creator,
  Customer,
  Notification,
  customerAddressSchema,
  subscriptionPermissionsSnapshotSchema,
  subscriptionBillingEntrySchema,
  subscriptionRenewalEntrySchema,
  subscriptionPlanChangeEntrySchema,
  creatorSubscriptionSchema,
  creatorPayoutMethodSchema,
  payoutMethodAuditSchema,
  notificationSchema,
  SUBSCRIPTION_PLANS,
  SUBSCRIPTION_PLAN_CODES,
  SUBSCRIPTION_STATUSES,
  SUBSCRIPTION_PAYMENT_METHODS,
  NOTIFICATION_TYPES,
  CANONICAL_CREATOR_ROLES,
  RECIPIENT_ROLES,
  ROLE_ALIAS_TO_CANONICAL,
  CANONICAL_TO_AUDIT_ROLE,
  normalizeRole,
  normalizeCreatorRole,
  toAuditActorRole,
  expandRoleQueryValues,
  pkMobilePattern,
  internationalPhonePattern,
  emailPattern,
  bcryptHashPattern,
  ibanPattern,
  MAX_ADDRESSES_PER_CUSTOMER,
  validUrl,
  isSafeInteger,
  isBcryptHash,
  normalizeTenantId,
  normalizePhoneByContext,
  normalizeDefaultAddresses,
  normalizeIsoCountryCode,
  mapCustomerAddressToOrderShipping,
  assertValidCredentialsInput,
  validateCreatorSignupPayload,
  validateCustomerSignupPayload,
  issueSessionJti,
  getPlanConfig,
  normalizePaymentMethod,
  buildPlanPermissionsSnapshot,
  computeExpiryDate,
  computeRemainingDays,
  normalizeCreatorSubscription,
  validateSubscriptionStrict,
  isSubscriptionActive,
  assertCreatorCanCreateProduct,
  normalizeCreatorPayoutMethod,
  validatePayoutMethodStrict,
  assertFinancialBalanceIntegrity,
  buildPayoutAuditEntry,
  recordSubscriptionAudit,
  createNotification,
  notifyAdminsAndSuperAdmins,
  markNotificationAsRead,
  getUnreadNotificationsCount,
  registerCreator,
  registerCustomer,
  authenticateCreator,
  authenticateCustomer,
  resetAccountPassword,
  updateSafeProfile,
  softDeleteCustomerAccount,
  revokeUserSession,
  setCreatorAccountStatus,
  verifyCreatorAccount,
  requestPendingSubscription,
  activateOrRenewCreatorSubscription,
  checkAndNotifySubscriptionLifecycle,
  updateCreatorPayoutMethodWithAudit,
  assertActiveCustomerAndCreator,
  syncCreatorBalancesWithLedger
};
