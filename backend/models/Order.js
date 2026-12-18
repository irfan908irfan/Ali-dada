
const crypto = require('node:crypto');
const mongoose = require('mongoose');

const { Schema } = mongoose;

/**
 * Custom 409 Conflict error for Optimistic Concurrency Control (__v) mismatches.
 */
class OptimisticLockError extends Error {
  constructor(message = 'Order was modified by another operation. Please refresh and retry.') {
    super(message);
    this.name = 'OptimisticLockError';
    this.statusCode = 409;
    this.code = 'OPTIMISTIC_LOCK_CONFLICT';
  }
}

/**
 * Custom domain error for financial, accounting, state machine, or ledger rule violations.
 */
class DomainInvariantError extends Error {
  constructor(message, code = 'DOMAIN_INVARIANT_ERROR', statusCode = 422) {
    super(message);
    this.name = 'DomainInvariantError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Throws OptimisticLockError when an optimistic-locked query update matches 0 documents.
 */
function assertOptimisticUpdate(updatedDoc, message) {
  if (!updatedDoc) {
    throw new OptimisticLockError(message);
  }
  return updatedDoc;
}

/**
 * Normalizes order numbers, SKUs, and coupon codes for case-insensitive lookup & consistency.
 */
function normalizeUpperCode(value) {
  if (typeof value !== 'string') return '';
  return value.trim().toUpperCase();
}

/**
 * Normalizes tenantId consistently across queries, models, and indexes.
 */
function normalizeTenantId(tenantId) {
  if (typeof tenantId === 'string') {
    const trimmed = tenantId.trim().toLowerCase();
    return trimmed || 'default-tenant';
  }
  if (tenantId === null || tenantId === undefined) {
    return 'default-tenant';
  }
  return String(tenantId).trim().toLowerCase() || 'default-tenant';
}

/**
 * Safe minor-unit integer helper (paisa / cents / basis points) for exact financial math.
 */
function isSafeMinorInteger(value) {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

/**
 * Deep clone preserving Date, ObjectId, RegExp, and primitive types.
 */
function clonePreservingTypes(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (value instanceof Date) {
    return new Date(value.getTime());
  }
  if (value instanceof mongoose.Types.ObjectId) {
    return new mongoose.Types.ObjectId(value.toString());
  }
  if (value instanceof RegExp) {
    return new RegExp(value.source, value.flags);
  }
  if (Array.isArray(value)) {
    return value.map((item) => clonePreservingTypes(item));
  }
  const cloned = {};
  for (const [k, v] of Object.entries(value)) {
    cloned[k] = clonePreservingTypes(v);
  }
  return cloned;
}

/**
 * Timing-safe HMAC SHA-256 signature verification for payment webhooks & callbacks.
 */
function verifyWebhookSignature({ payload, signature, secret }) {
  if (!secret) {
    return true;
  }
  if (!signature || typeof signature !== 'string') {
    return false;
  }
  const raw = typeof payload === 'string' ? payload : JSON.stringify(payload || {});
  const expectedHex = crypto.createHmac('sha256', String(secret)).update(raw).digest('hex');
  const providedHex = signature.trim().toLowerCase().replace(/^sha256=/, '');
  if (expectedHex.length !== providedHex.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(expectedHex, 'utf8'), Buffer.from(providedHex, 'utf8'));
}

/**
 * Executes an async unit of work inside a Mongoose transaction when supported,
 * with clean session propagation and fallback on standalone MongoDB instances that
 * do not support multi-document transactions.
 */
async function runInTransaction(workFn, externalSession = null) {
  if (externalSession) {
    return workFn(externalSession);
  }

  const session = await mongoose.startSession();
  try {
    let result;
    await session.withTransaction(async () => {
      result = await workFn(session);
    });
    return result;
  } catch (err) {
    const msg = String(err && err.message ? err.message : '');
    const isStandaloneTxUnsupported =
      msg.includes('Transaction numbers are only allowed on a replica set member or mongos') ||
      msg.includes('This MongoDB deployment does not support retryable writes') ||
      err?.codeName === 'IllegalOperation';

    if (isStandaloneTxUnsupported) {
      return workFn(null);
    }
    throw err;
  } finally {
    await session.endSession();
  }
}

const PAYMENT_METHODS = ['COD', 'JAZZCASH', 'EASYPAISA', 'CARD', 'WALLET', 'SPLIT', 'STRIPE'];
const ONLINE_PAYMENT_METHODS = new Set(['JAZZCASH', 'EASYPAISA', 'CARD', 'WALLET', 'SPLIT', 'STRIPE']);
const SUBSCRIPTION_PAYMENT_METHODS = new Set(['JAZZCASH', 'EASYPAISA', 'CARD', 'WALLET', 'STRIPE']);
const SUBSCRIPTION_PLANS = ['FREE', 'STARTER', 'PRO', 'ENTERPRISE'];
const SUBSCRIPTION_BILLING_CYCLES = ['MONTHLY', 'YEARLY', 'ONE_TIME'];
const SUBSCRIPTION_PAYMENT_STATUSES = [
  'Pending',
  'Processing',
  'Authorized',
  'Paid',
  'PartiallyRefunded',
  'Refunded',
  'Failed',
  'Cancelled'
];

const PAYMENT_STATUSES = [
  'Pending',
  'Processing',
  'Authorized',
  'Paid',
  'PartiallyRefunded',
  'Refunded',
  'Failed',
  'Cancelled'
];
const PAYOUT_STATUSES = ['Pending', 'Eligible', 'OnHold', 'PaidOut', 'Cancelled'];
const ORDER_STATUSES = ['Pending', 'Confirmed', 'Dispatched', 'Shipped', 'Delivered', 'Cancelled'];
const ACTOR_ROLES = ['Customer', 'Creator', 'Admin', 'SuperAdmin', 'System'];
const MAX_PAYMENT_RETRIES = 5;

const LEDGER_ENTRY_TYPES = [
  'ORDER_GROSS_CHARGE',
  'PLATFORM_SUBSIDY',
  'PLATFORM_COMMISSION',
  'CREATOR_EARNING',
  'PAYOUT_DISBURSED',
  'PAYOUT_HOLD',
  'REFUND_ISSUED',
  'COMMISSION_ADJUSTMENT',
  'EARNING_ADJUSTMENT',
  'CLAWBACK_DUE',
  'CLAWBACK_SETTLED',
  'COUPON_REVERSAL_NOTE',
  // Subscription Ledger Entry Types (integrated with existing SettlementLedger structure)
  'SUBSCRIPTION_GROSS_CHARGE',
  'SUBSCRIPTION_REFUND_ISSUED',
  'SUBSCRIPTION_PAYMENT_FAILED_NOTE',
  'SUBSCRIPTION_RENEWAL_CHARGE'
];

const NOTIFICATION_EVENT_TYPES = [
  'ORDER_CREATED',
  'ORDER_CONFIRMED',
  'ORDER_DISPATCHED',
  'ORDER_SHIPPED',
  'ORDER_DELIVERED',
  'ORDER_CANCELLED',
  'PAYMENT_PROCESSING',
  'PAYMENT_SUCCESSFUL',
  'PAYMENT_FAILED',
  'REFUND_REQUESTED',
  'REFUND_SUCCESSFUL',
  'PARTIAL_REFUND',
  'CREATOR_EARNINGS_PENDING',
  'CREATOR_EARNINGS_AVAILABLE',
  'REFUND_BALANCE_HOLD',
  // Subscription Notification Events
  'SUBSCRIPTION_PAYMENT_SUCCESSFUL',
  'SUBSCRIPTION_PAYMENT_FAILED',
  'SUBSCRIPTION_REFUND_ISSUED'
];

const ALLOWED_ORDER_TRANSITIONS = {
  Pending: new Set(['Pending', 'Confirmed', 'Dispatched', 'Shipped', 'Delivered', 'Cancelled']),
  Confirmed: new Set(['Confirmed', 'Dispatched', 'Shipped', 'Cancelled']),
  Dispatched: new Set(['Dispatched', 'Shipped', 'Delivered', 'Cancelled']),
  Shipped: new Set(['Shipped', 'Delivered', 'Cancelled']),
  Delivered: new Set(['Delivered']),
  Cancelled: new Set(['Cancelled'])
};

const ALLOWED_PAYMENT_TRANSITIONS = {
  Pending: new Set(['Pending', 'Processing', 'Authorized', 'Paid', 'Failed', 'Cancelled']),
  Processing: new Set(['Processing', 'Authorized', 'Paid', 'Failed', 'Cancelled']),
  Authorized: new Set(['Authorized', 'Paid', 'PartiallyRefunded', 'Refunded', 'Cancelled']),
  Paid: new Set(['Paid', 'PartiallyRefunded', 'Refunded']),
  PartiallyRefunded: new Set(['PartiallyRefunded', 'Refunded']),
  Refunded: new Set(['Refunded']),
  Failed: new Set(['Failed', 'Pending', 'Processing']),
  Cancelled: new Set(['Cancelled'])
};

/**
 * Payout state machine:
 * - Pending -> Pending, Eligible, OnHold, Cancelled
 * - Eligible -> Eligible, OnHold, PaidOut, Cancelled
 * - OnHold -> OnHold, Eligible, PaidOut, Cancelled
 * - PaidOut -> PaidOut, OnHold (when post-payout refund/clawback occurs; never back to Pending/Cancelled)
 * - Cancelled -> Cancelled
 */
const ALLOWED_PAYOUT_TRANSITIONS = {
  Pending: new Set(['Pending', 'Eligible', 'OnHold', 'Cancelled']),
  Eligible: new Set(['Eligible', 'OnHold', 'PaidOut', 'Cancelled']),
  OnHold: new Set(['OnHold', 'Eligible', 'PaidOut', 'Cancelled']),
  PaidOut: new Set(['PaidOut', 'OnHold']),
  Cancelled: new Set(['Cancelled'])
};

const IMMUTABLE_POST_SETTLEMENT_FIELDS = [
  'subtotal',
  'deliveryCharges',
  'taxAmount',
  'discountAmount',
  'platformCommission',
  'creatorEarnings',
  'totalAmount',
  'shippingPaidBy',
  'discountFundedBy',
  'commissionType',
  'commissionRate'
];

const IMMUTABLE_ALWAYS_FIELDS = new Set([
  'tenantId',
  'orderNumber',
  'creatorId',
  'customerId',
  'currency',
  'cartItems',
  'parentOrderId',
  'checkoutGroupId',
  'isSplitChild',
  'isPrimaryChildOrder'
]);

const PROTECTED_BULK_UPDATE_FIELDS = new Set([
  ...IMMUTABLE_POST_SETTLEMENT_FIELDS,
  ...IMMUTABLE_ALWAYS_FIELDS,
  'orderStatus',
  'paymentStatus',
  'payoutStatus',
  'refundAmount',
  'refundReferences',
  'clawbackAmount',
  'clawbackSettledAmount',
  'statusHistory',
  'isDeleted'
]);

const FORBIDDEN_UPDATE_OPERATORS = new Set([
  '$rename',
  '$bit',
  '$currentDate'
]);

function isUnsafeKey(key) {
  return key === '__proto__' || key === 'constructor' || key === 'prototype';
}

function setNestedPath(target, path, value) {
  const parts = path.split('.');
  let curr = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (isUnsafeKey(key)) return;
    const nextKey = parts[i + 1];
    const nextIsIndex = /^\d+$/.test(nextKey);

    if (Array.isArray(curr)) {
      const idx = Number(key);
      if (!Number.isInteger(idx) || idx < 0) return;
      if (!curr[idx] || typeof curr[idx] !== 'object') {
        curr[idx] = nextIsIndex ? [] : {};
      }
      curr = curr[idx];
    } else {
      if (!Object.prototype.hasOwnProperty.call(curr, key) || !curr[key] || typeof curr[key] !== 'object') {
        curr[key] = nextIsIndex ? [] : {};
      }
      curr = curr[key];
    }
  }

  const lastKey = parts[parts.length - 1];
  if (isUnsafeKey(lastKey)) return;
  if (Array.isArray(curr) && /^\d+$/.test(lastKey)) {
    curr[Number(lastKey)] = value;
  } else {
    curr[lastKey] = value;
  }
}

function deleteNestedPath(target, path) {
  const parts = path.split('.');
  let curr = target;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (isUnsafeKey(key) || !curr || typeof curr !== 'object') return;
    curr = Array.isArray(curr) ? curr[Number(key)] : curr[key];
  }
  const lastKey = parts[parts.length - 1];
  if (isUnsafeKey(lastKey)) return;
  if (Array.isArray(curr) && /^\d+$/.test(lastKey)) {
    const idx = Number(lastKey);
    if (idx >= 0 && idx < curr.length) {
      delete curr[idx];
    }
  } else if (curr && typeof curr === 'object') {
    delete curr[lastKey];
  }
}

function getNestedPath(source, path) {
  const parts = path.split('.');
  let curr = source;
  for (const key of parts) {
    if (isUnsafeKey(key) || curr === null || curr === undefined) return undefined;
    curr = Array.isArray(curr) ? curr[Number(key)] : curr[key];
  }
  return curr;
}

/**
 * Subscription Payment Reference Validator:
 * Enforces strict provider-specific reference format & prevents invalid/empty gateway references
 * for paid subscription transactions (Stripe, JazzCash, EasyPaisa, Card, Wallet).
 */
function validateSubscriptionPaymentReference({ paymentMethod, paymentStatus, paymentReference, amountMinor = 0 }) {
  const method = normalizeUpperCode(paymentMethod);
  if (!SUBSCRIPTION_PAYMENT_METHODS.has(method)) {
    throw new DomainInvariantError(
      `Unsupported subscription paymentMethod "${paymentMethod}". Allowed: ${Array.from(SUBSCRIPTION_PAYMENT_METHODS).join(', ')}.`,
      'INVALID_SUBSCRIPTION_PAYMENT_METHOD',
      422
    );
  }

  const ref = typeof paymentReference === 'string' ? paymentReference.trim() : '';

  if (paymentStatus === 'Paid' && amountMinor > 0) {
    if (ref.length < 4 || ref.length > 140) {
      throw new DomainInvariantError(
        `Subscription payment with status "Paid" requires a valid paymentReference (4-140 chars) for ${method}.`,
        'INVALID_SUBSCRIPTION_PAYMENT_REFERENCE',
        422
      );
    }

    // Reject placeholder/dummy tokens
    if (/^(null|undefined|none|n\/a|test|0000+)$/i.test(ref)) {
      throw new DomainInvariantError(
        `Placeholder paymentReference "${ref}" is not permitted for Paid subscription payments.`,
        'INVALID_SUBSCRIPTION_PAYMENT_REFERENCE',
        422
      );
    }

    // Provider-aware structural sanity checks
    if (method === 'STRIPE' && !/^(pi_|ch_|in_|cs_|sub_|pay_)[A-Za-z0-9_-]{4,}$/.test(ref)) {
      throw new DomainInvariantError(
        `Stripe paymentReference "${ref}" must match standard Stripe ID format (e.g. pi_..., ch_..., in_..., cs_...).`,
        'INVALID_STRIPE_REFERENCE',
        422
      );
    }
    if ((method === 'JAZZCASH' || method === 'EASYPAISA') && !/^[A-Za-z0-9._:-]{4,140}$/.test(ref)) {
      throw new DomainInvariantError(
        `${method} paymentReference "${ref}" contains invalid characters.`,
        'INVALID_GATEWAY_REFERENCE',
        422
      );
    }
  }

  return ref;
}

/**
 * Pure financial calculator for exact minor-unit order amounts, commission, delivery, and creator earnings.
 */
function calculateOrderFinancials({
  cartItems = [],
  deliveryCharges = 0,
  shippingPaidBy = 'Customer',
  extraOrderTax = 0,
  discountAmount = 0,
  discountFundedBy = 'Platform',
  platformFundedDiscount = 0,
  creatorFundedDiscount = 0,
  commissionType = 'Percentage',
  commissionRate = 0
}) {
  if (!isSafeMinorInteger(deliveryCharges) || deliveryCharges < 0) {
    throw new DomainInvariantError('deliveryCharges must be a non-negative safe integer.');
  }
  if (!isSafeMinorInteger(extraOrderTax) || extraOrderTax < 0) {
    throw new DomainInvariantError('extraOrderTax must be a non-negative safe integer.');
  }
  if (!isSafeMinorInteger(discountAmount) || discountAmount < 0) {
    throw new DomainInvariantError('discountAmount must be a non-negative safe integer.');
  }

  let subtotal = 0;
  let itemsTax = 0;
  for (const item of cartItems) {
    const expectedLine = item.priceAtPurchase * item.quantity - (item.itemDiscount || 0) + (item.itemTax || 0);
    if (item.itemSubtotal !== expectedLine) {
      throw new DomainInvariantError(`Line item "${item.name}" itemSubtotal (${item.itemSubtotal}) != expected (${expectedLine}).`);
    }
    subtotal += item.itemSubtotal;
    itemsTax += item.itemTax || 0;
  }

  const taxAmount = itemsTax + extraOrderTax;
  const customerShippingCharge = shippingPaidBy === 'Customer' ? deliveryCharges : 0;
  const grossOrderValue = subtotal + customerShippingCharge + extraOrderTax;

  if (discountAmount > grossOrderValue) {
    throw new DomainInvariantError('discountAmount cannot exceed gross order value.');
  }

  const totalAmount = grossOrderValue - discountAmount;

  let effectivePlatformSubsidy = 0;
  let effectiveCreatorDiscountCost = 0;
  if (discountFundedBy === 'Platform') {
    effectivePlatformSubsidy = discountAmount;
  } else if (discountFundedBy === 'Creator') {
    effectiveCreatorDiscountCost = discountAmount;
  } else if (discountFundedBy === 'Shared') {
    if (platformFundedDiscount + creatorFundedDiscount !== discountAmount) {
      throw new DomainInvariantError('Shared coupon funding split must equal discountAmount.');
    }
    effectivePlatformSubsidy = platformFundedDiscount;
    effectiveCreatorDiscountCost = creatorFundedDiscount;
  }

  const commissionableBase = Math.max(0, subtotal - itemsTax - effectiveCreatorDiscountCost);
  let platformCommission = 0;
  if (commissionType === 'Fixed') {
    platformCommission = Math.min(commissionRate, commissionableBase);
  } else {
    platformCommission = Number((BigInt(commissionableBase) * BigInt(commissionRate)) / 10000n);
  }

  const creatorShippingDeduction = shippingPaidBy === 'Creator' ? deliveryCharges : 0;
  const creatorEarnings = Math.max(0, commissionableBase - platformCommission - creatorShippingDeduction);

  return {
    subtotal,
    deliveryCharges: customerShippingCharge,
    taxAmount,
    discountAmount,
    totalAmount,
    platformCommission,
    creatorEarnings,
    effectivePlatformSubsidy
  };
}

/**
 * Deeply inspect and normalize ALL MongoDB update operators ($set, $inc, $unset, $pull, $pop, $push, $addToSet, $mul, $min, $max)
 * so no query update can bypass financial, structural, or audit-log invariants.
 */
function parseAndValidateUpdateOperators(update, existingDoc, isBulk = false) {
  if (!update || typeof update !== 'object') {
    return { setUpdates: {}, unsetPaths: [], modifiedPaths: new Set(), error: null };
  }

  if (Array.isArray(update)) {
    return {
      setUpdates: {},
      unsetPaths: [],
      modifiedPaths: new Set(),
      error: new DomainInvariantError('Aggregation pipeline updates are forbidden on Order documents.')
    };
  }

  const setUpdates = {};
  const unsetPaths = [];
  const modifiedPaths = new Set();

  for (const op of Object.keys(update)) {
    if (op.startsWith('$') && FORBIDDEN_UPDATE_OPERATORS.has(op)) {
      return {
        setUpdates,
        unsetPaths,
        modifiedPaths,
        error: new DomainInvariantError(`Update operator "${op}" is forbidden on Order documents.`)
      };
    }
  }

  for (const [key, val] of Object.entries(update)) {
    if (!key.startsWith('$')) {
      const root = key.split('.')[0];
      if (!isBulk && IMMUTABLE_ALWAYS_FIELDS.has(root)) {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError(`Field "${root}" is immutable after order creation.`)
        };
      }
      setUpdates[key] = val;
      modifiedPaths.add(root);
    }
  }

  if (update.$set && typeof update.$set === 'object') {
    for (const [key, val] of Object.entries(update.$set)) {
      const root = key.split('.')[0];
      if (!isBulk && IMMUTABLE_ALWAYS_FIELDS.has(root)) {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError(`Field "${root}" is immutable after order creation.`)
        };
      }
      if (root === 'statusHistory') {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError('statusHistory is append-only and cannot be overwritten via $set.')
        };
      }
      setUpdates[key] = val;
      modifiedPaths.add(root);
    }
  }

  if (update.$setOnInsert && typeof update.$setOnInsert === 'object') {
    for (const key of Object.keys(update.$setOnInsert)) {
      modifiedPaths.add(key.split('.')[0]);
    }
  }

  if (update.$inc && typeof update.$inc === 'object') {
    for (const [key, delta] of Object.entries(update.$inc)) {
      const root = key.split('.')[0];
      if (!isBulk && IMMUTABLE_ALWAYS_FIELDS.has(root)) {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError(`Field "${root}" cannot be modified via $inc.`)
        };
      }
      if (typeof delta !== 'number' || !Number.isFinite(delta)) {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError(`Invalid numeric delta for $inc on "${key}".`)
        };
      }
      if (key !== '__v') {
        const currentVal = existingDoc ? Number(getNestedPath(existingDoc, key) || 0) : 0;
        setUpdates[key] = currentVal + delta;
        modifiedPaths.add(root);
      }
    }
  }

  for (const numOp of ['$mul', '$min', '$max']) {
    if (update[numOp] && typeof update[numOp] === 'object') {
      for (const [key, operand] of Object.entries(update[numOp])) {
        const root = key.split('.')[0];
        if (!isBulk && IMMUTABLE_ALWAYS_FIELDS.has(root)) {
          return {
            setUpdates,
            unsetPaths,
            modifiedPaths,
            error: new DomainInvariantError(`Field "${root}" cannot be modified via ${numOp}.`)
          };
        }
        if (typeof operand !== 'number' || !Number.isFinite(operand)) {
          return {
            setUpdates,
            unsetPaths,
            modifiedPaths,
            error: new DomainInvariantError(`Invalid numeric operand for ${numOp} on "${key}".`)
          };
        }
        const currentVal = existingDoc ? Number(getNestedPath(existingDoc, key) || 0) : 0;
        if (numOp === '$mul') setUpdates[key] = currentVal * operand;
        if (numOp === '$min') setUpdates[key] = Math.min(currentVal, operand);
        if (numOp === '$max') setUpdates[key] = Math.max(currentVal, operand);
        modifiedPaths.add(root);
      }
    }
  }

  if (update.$unset && typeof update.$unset === 'object') {
    for (const key of Object.keys(update.$unset)) {
      const root = key.split('.')[0];
      modifiedPaths.add(root);
      if (
        PROTECTED_BULK_UPDATE_FIELDS.has(root) ||
        IMMUTABLE_ALWAYS_FIELDS.has(root) ||
        root === 'shippingAddress' ||
        root === 'statusHistory'
      ) {
        return {
          setUpdates,
          unsetPaths,
          modifiedPaths,
          error: new DomainInvariantError(`$unset is forbidden on protected field "${key}".`)
        };
      }
      unsetPaths.push(key);
    }
  }

  for (const arrOp of ['$pull', '$pullAll', '$pop']) {
    if (update[arrOp] && typeof update[arrOp] === 'object') {
      for (const key of Object.keys(update[arrOp])) {
        const root = key.split('.')[0];
        modifiedPaths.add(root);
        if (root === 'cartItems' || root === 'statusHistory') {
          return {
            setUpdates,
            unsetPaths,
            modifiedPaths,
            error: new DomainInvariantError(`${arrOp} is forbidden on "${root}" to preserve order and audit integrity.`)
          };
        }
      }
    }
  }

  for (const pushOp of ['$push', '$addToSet']) {
    if (update[pushOp] && typeof update[pushOp] === 'object') {
      for (const key of Object.keys(update[pushOp])) {
        const root = key.split('.')[0];
        modifiedPaths.add(root);
        if (root === 'cartItems') {
          return {
            setUpdates,
            unsetPaths,
            modifiedPaths,
            error: new DomainInvariantError(`${pushOp} is forbidden on "cartItems" after order creation.`)
          };
        }
      }
    }
  }

  return { setUpdates, unsetPaths, modifiedPaths, error: null };
}

/**
 * 1. ORDER ITEM SCHEMA
 */
const orderItemSchema = new Schema(
  {
    productId: {
      type: Schema.Types.ObjectId,
      ref: 'Product',
      required: true,
      index: true
    },
    categoryId: {
      type: Schema.Types.ObjectId,
      ref: 'Category',
      default: null,
      index: true
    },
    variantId: {
      type: Schema.Types.ObjectId,
      default: null
    },
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },
    name: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 140
    },
    variantInfo: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    sku: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 64,
      default: ''
    },
    fulfillmentType: {
      type: String,
      enum: ['Physical', 'Digital', 'Service'],
      default: 'Physical'
    },
    priceAtPurchase: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'priceAtPurchase must be a safe integer in minor units.'
      }
    },
    quantity: {
      type: Number,
      required: true,
      min: 1,
      validate: {
        validator: isSafeMinorInteger,
        message: 'quantity must be a safe integer.'
      }
    },
    itemDiscount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'itemDiscount must be a safe integer in minor units.'
      }
    },
    itemTax: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'itemTax must be a safe integer in minor units.'
      }
    },
    itemSubtotal: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'itemSubtotal must be a safe integer in minor units.'
      }
    },
    returnedQuantity: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'returnedQuantity must be a safe integer.'
      }
    },
    refundedAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundedAmount must be a safe integer in minor units.'
      }
    }
  },
  { _id: false, strict: true, minimize: false }
);

/**
 * 2. ADDRESS SNAPSHOT SCHEMA
 */
const addressSnapshotSchema = new Schema(
  {
    fullName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100
    },
    title: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 50
    },
    street: {
      type: String,
      required: true,
      trim: true,
      minlength: 3,
      maxlength: 200
    },
    landmark: {
      type: String,
      trim: true,
      maxlength: 150,
      default: ''
    },
    city: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 60
    },
    state: {
      type: String,
      trim: true,
      maxlength: 60,
      default: ''
    },
    postalCode: {
      type: String,
      trim: true,
      maxlength: 20,
      default: ''
    },
    country: {
      type: String,
      required: true,
      trim: true,
      uppercase: true,
      minlength: 2,
      maxlength: 3,
      default: 'PK'
    },
    phone: {
      type: String,
      required: true,
      trim: true,
      match: [/^\+?[0-9\-\s()]{7,20}$/, 'Invalid phone number format.']
    },
    alternatePhone: {
      type: String,
      trim: true,
      default: '',
      validate: {
        validator: (val) => val === '' || /^\+?[0-9\-\s()]{7,20}$/.test(val),
        message: 'Invalid alternate phone number format.'
      }
    },
    deliveryInstructions: {
      type: String,
      trim: true,
      maxlength: 250,
      default: ''
    }
  },
  { _id: false, strict: true, minimize: false }
);

/**
 * 3. APPLIED COUPON SNAPSHOT SCHEMA
 */
const appliedCouponSchema = new Schema(
  {
    couponId: {
      type: Schema.Types.ObjectId,
      ref: 'Coupon',
      default: null
    },
    code: {
      type: String,
      trim: true,
      uppercase: true,
      maxlength: 40,
      default: ''
    },
    scope: {
      type: String,
      enum: ['Platform', 'Creator'],
      default: 'Platform'
    },
    discountType: {
      type: String,
      enum: ['Percentage', 'Fixed'],
      default: 'Fixed'
    },
    discountValue: {
      type: Number,
      min: 0,
      default: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'discountValue must be a safe integer (minor units or basis points).'
      }
    },
    fundedBy: {
      type: String,
      enum: ['Platform', 'Creator', 'Shared'],
      default: 'Platform'
    },
    platformFundedAmount: {
      type: Number,
      min: 0,
      default: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'platformFundedAmount must be a safe integer.'
      }
    },
    creatorFundedAmount: {
      type: Number,
      min: 0,
      default: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'creatorFundedAmount must be a safe integer.'
      }
    }
  },
  { _id: false, strict: true, minimize: false }
);

/**
 * 4. STATUS HISTORY / AUDIT TRAIL SCHEMA
 */
const statusHistorySchema = new Schema(
  {
    previousStatus: {
      type: String,
      enum: ['None', ...ORDER_STATUSES],
      default: 'None'
    },
    status: {
      type: String,
      enum: ORDER_STATUSES,
      required: true
    },
    actorId: {
      type: Schema.Types.ObjectId,
      default: null
    },
    actorRole: {
      type: String,
      enum: ACTOR_ROLES,
      default: 'System'
    },
    note: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    changedAt: {
      type: Date,
      default: () => new Date()
    }
  },
  { _id: false, strict: true, minimize: false }
);

/**
 * 5A. COUPON REDEMPTION LOG SCHEMA (Immutable Audit Ledger)
 */
const couponRedemptionLogSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    couponId: {
      type: Schema.Types.ObjectId,
      ref: 'Coupon',
      required: true,
      index: true
    },
    code: {
      type: String,
      required: true,
      uppercase: true,
      trim: true
    },
    customerId: {
      type: Schema.Types.ObjectId,
      ref: 'Customer',
      required: true,
      index: true
    },
    orderId: {
      type: Schema.Types.ObjectId,
      ref: 'Order',
      required: true,
      index: true
    },
    discountAmount: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'discountAmount must be a safe integer in minor units.'
      }
    },
    platformFundedAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'platformFundedAmount must be a safe integer in minor units.'
      }
    },
    creatorFundedAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'creatorFundedAmount must be a safe integer in minor units.'
      }
    },
    refundedDiscountAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundedDiscountAmount must be a safe integer in minor units.'
      }
    },
    status: {
      type: String,
      enum: ['Applied', 'PartiallyRefunded', 'Reversed'],
      default: 'Applied'
    },
    reversalReason: {
      type: String,
      trim: true,
      maxlength: 200,
      default: ''
    },
    redeemedAt: {
      type: Date,
      default: () => new Date()
    },
    reversedAt: {
      type: Date,
      default: null
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

couponRedemptionLogSchema.index({ tenantId: 1, couponId: 1, customerId: 1, status: 1 });
couponRedemptionLogSchema.index({ tenantId: 1, couponId: 1, orderId: 1 }, { unique: true });

function attachFinancialDeleteProtection(schema, modelLabel) {
  function blockPhysicalDelete() {
    throw new DomainInvariantError(
      `${modelLabel} records are immutable financial records and cannot be physically deleted.`,
      'FINANCIAL_DELETE_FORBIDDEN',
      403
    );
  }
  schema.pre('deleteOne', { document: true, query: true }, blockPhysicalDelete);
  schema.pre(['deleteMany', 'findOneAndDelete', 'bulkWrite'], blockPhysicalDelete);
}

attachFinancialDeleteProtection(couponRedemptionLogSchema, 'CouponRedemptionLog');

/**
 * 5B. COUPON USER USAGE COUNTER SCHEMA (Atomic Per-User Limit Lock)
 */
const couponUserUsageSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    couponId: {
      type: Schema.Types.ObjectId,
      ref: 'Coupon',
      required: true
    },
    customerId: {
      type: Schema.Types.ObjectId,
      ref: 'Customer',
      required: true
    },
    appliedCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'appliedCount must be a safe integer.'
      }
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

couponUserUsageSchema.index({ tenantId: 1, couponId: 1, customerId: 1 }, { unique: true });

/**
 * 5C. SETTLEMENT & CLAWBACK LEDGER SCHEMA (End-to-End Financial Audit Trail)
 * Note: orderId is optional for subscription entries (where subscriptionPaymentId is used instead)
 * while remaining required for order-scoped entries.
 */
const settlementLedgerSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    orderId: {
      type: Schema.Types.ObjectId,
      ref: 'Order',
      default: null,
      index: true
    },
    subscriptionPaymentId: {
      type: Schema.Types.ObjectId,
      ref: 'SubscriptionPayment',
      default: null,
      index: true
    },
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      required: true,
      index: true
    },
    customerId: {
      type: Schema.Types.ObjectId,
      ref: 'Customer',
      default: null
    },
    currency: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      default: 'PKR'
    },
    entryType: {
      type: String,
      enum: LEDGER_ENTRY_TYPES,
      required: true,
      index: true
    },
    direction: {
      type: String,
      enum: ['CREDIT', 'DEBIT', 'MEMO'],
      required: true
    },
    amountMinor: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'amountMinor must be a safe integer in minor units.'
      }
    },
    idempotencyKey: {
      type: String,
      required: true,
      trim: true,
      maxlength: 160
    },
    referenceId: {
      type: String,
      trim: true,
      maxlength: 160,
      default: ''
    },
    note: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    actorId: {
      type: Schema.Types.ObjectId,
      default: null
    },
    actorRole: {
      type: String,
      enum: ACTOR_ROLES,
      default: 'System'
    },
    recordedAt: {
      type: Date,
      default: () => new Date()
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

settlementLedgerSchema.index({ tenantId: 1, idempotencyKey: 1 }, { unique: true });
settlementLedgerSchema.index({ tenantId: 1, orderId: 1, createdAt: 1 });
settlementLedgerSchema.index({ tenantId: 1, subscriptionPaymentId: 1, createdAt: 1 });
settlementLedgerSchema.index({ tenantId: 1, creatorId: 1, entryType: 1, createdAt: -1 });

settlementLedgerSchema.pre('validate', function onLedgerValidate(next) {
  if (!this.orderId && !this.subscriptionPaymentId) {
    return next(
      new DomainInvariantError(
        'SettlementLedger entry must reference either orderId or subscriptionPaymentId.',
        'MISSING_LEDGER_SOURCE_REF',
        422
      )
    );
  }
  return next();
});

attachFinancialDeleteProtection(settlementLedgerSchema, 'SettlementLedger');

settlementLedgerSchema.statics.appendEntry = async function appendEntry({
  tenantId = 'default-tenant',
  orderId = null,
  subscriptionPaymentId = null,
  creatorId,
  customerId = null,
  currency = 'PKR',
  entryType,
  direction,
  amountMinor,
  idempotencyKey,
  referenceId = '',
  note = '',
  actorId = null,
  actorRole = 'System',
  session = null
}) {
  if (!isSafeMinorInteger(amountMinor) || amountMinor < 0) {
    throw new DomainInvariantError('Ledger amountMinor must be a non-negative safe integer.');
  }

  const normalizedTenantId = normalizeTenantId(tenantId);

  try {
    const [entry] = await this.create(
      [
        {
          tenantId: normalizedTenantId,
          orderId,
          subscriptionPaymentId,
          creatorId,
          customerId,
          currency: normalizeUpperCode(currency) || 'PKR',
          entryType,
          direction,
          amountMinor,
          idempotencyKey,
          referenceId,
          note,
          actorId,
          actorRole,
          recordedAt: new Date()
        }
      ],
      session ? { session } : undefined
    );
    return entry;
  } catch (err) {
    if (err && err.code === 11000) {
      const q = this.findOne({ tenantId: normalizedTenantId, idempotencyKey });
      if (session) q.session(session);
      return q;
    }
    throw err;
  }
};

/**
 * Full Creator Financial Reconciliation:
 * Computes gross earned, adjustments, disbursed payouts, pending earnings,
 * available (eligible) earnings, outstanding clawback, subscription fees paid/refunded,
 * and net settled balance.
 */
settlementLedgerSchema.statics.getCreatorNetPosition = async function getCreatorNetPosition({
  tenantId = 'default-tenant',
  creatorId,
  session = null
}) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  const OrderModel = mongoose.model('Order');

  const ledgerPipeline = [
    { $match: { tenantId: normalizedTenantId, creatorId } },
    {
      $group: {
        _id: '$entryType',
        totalMinor: { $sum: '$amountMinor' }
      }
    }
  ];

  const ledgerAgg = this.aggregate(ledgerPipeline);
  if (session) ledgerAgg.session(session);

  const orderPipeline = [
    {
      $match: {
        tenantId: normalizedTenantId,
        creatorId,
        isDeleted: { $ne: true },
        orderStatus: { $ne: 'Cancelled' }
      }
    },
    {
      $group: {
        _id: '$payoutStatus',
        netEarningsMinor: {
          $sum: { $ifNull: ['$netCreatorEarnings', '$creatorEarnings'] }
        }
      }
    }
  ];

  const orderAgg = OrderModel.aggregate(orderPipeline);
  if (session) orderAgg.session(session);

  const [rows, orderRows] = await Promise.all([ledgerAgg, orderAgg]);
  const byType = new Map(rows.map((r) => [r._id, r.totalMinor]));
  const byPayoutStatus = new Map(orderRows.map((r) => [r._id, r.netEarningsMinor]));

  const grossEarned = byType.get('CREATOR_EARNING') || 0;
  const earningAdjustments = byType.get('EARNING_ADJUSTMENT') || 0;
  const payoutDisbursed = byType.get('PAYOUT_DISBURSED') || 0;
  const clawbackDue = byType.get('CLAWBACK_DUE') || 0;
  const clawbackSettled = byType.get('CLAWBACK_SETTLED') || 0;
  const outstandingClawbackMinor = Math.max(0, clawbackDue - clawbackSettled);

  const subscriptionChargesMinor =
    (byType.get('SUBSCRIPTION_GROSS_CHARGE') || 0) + (byType.get('SUBSCRIPTION_RENEWAL_CHARGE') || 0);
  const subscriptionRefundsMinor = byType.get('SUBSCRIPTION_REFUND_ISSUED') || 0;

  const pendingEarningsMinor = (byPayoutStatus.get('Pending') || 0) + (byPayoutStatus.get('OnHold') || 0);
  const availableEarningsMinor = Math.max(0, (byPayoutStatus.get('Eligible') || 0) - outstandingClawbackMinor);

  return {
    grossEarned,
    earningAdjustments,
    payoutDisbursed,
    clawbackDue,
    clawbackSettled,
    outstandingClawbackMinor,
    pendingEarningsMinor,
    availableEarningsMinor,
    subscriptionChargesMinor,
    subscriptionRefundsMinor,
    netSubscriptionPaidMinor: Math.max(0, subscriptionChargesMinor - subscriptionRefundsMinor),
    netSettledBalanceMinor: grossEarned - earningAdjustments - payoutDisbursed - outstandingClawbackMinor
  };
};

/**
 * 5D. PAYMENT WEBHOOK / CALLBACK LOG SCHEMA (Idempotent Gateway Reconciliation)
 * Supports both Order payments and Subscription payments via targetType + orderId / subscriptionPaymentId.
 */
const paymentWebhookLogSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    targetType: {
      type: String,
      enum: ['ORDER', 'SUBSCRIPTION'],
      default: 'ORDER',
      index: true
    },
    provider: {
      type: String,
      enum: PAYMENT_METHODS,
      required: true,
      index: true
    },
    gatewayEventId: {
      type: String,
      required: true,
      trim: true,
      maxlength: 160
    },
    orderId: {
      type: Schema.Types.ObjectId,
      ref: 'Order',
      default: null,
      index: true
    },
    subscriptionPaymentId: {
      type: Schema.Types.ObjectId,
      ref: 'SubscriptionPayment',
      default: null,
      index: true
    },
    paymentStatus: {
      type: String,
      enum: PAYMENT_STATUSES,
      required: true
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    amountMinor: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'amountMinor must be a safe integer in minor units.'
      }
    },
    signatureVerified: {
      type: Boolean,
      default: true
    },
    processedAt: {
      type: Date,
      default: () => new Date()
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

paymentWebhookLogSchema.index({ tenantId: 1, provider: 1, gatewayEventId: 1 }, { unique: true });

paymentWebhookLogSchema.pre('validate', function onWebhookLogValidate(next) {
  if (!this.orderId && !this.subscriptionPaymentId) {
    return next(
      new DomainInvariantError(
        'PaymentWebhookLog must reference either orderId or subscriptionPaymentId.',
        'MISSING_WEBHOOK_TARGET',
        422
      )
    );
  }
  return next();
});

attachFinancialDeleteProtection(paymentWebhookLogSchema, 'PaymentWebhookLog');

/**
 * 5E. IDEMPOTENT NOTIFICATION OUTBOX SCHEMA
 * Guarantees every domain event emits AT MOST ONE notification per recipient & event key,
 * atomically inside the same database transaction as the order/payment/refund state change.
 */
const notificationOutboxSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    idempotencyKey: {
      type: String,
      required: true,
      trim: true,
      maxlength: 200
    },
    eventType: {
      type: String,
      enum: NOTIFICATION_EVENT_TYPES,
      required: true,
      index: true
    },
    recipientRole: {
      type: String,
      enum: ['Customer', 'Creator', 'Admin'],
      required: true,
      index: true
    },
    recipientId: {
      type: Schema.Types.ObjectId,
      required: true,
      index: true
    },
    orderId: {
      type: Schema.Types.ObjectId,
      ref: 'Order',
      default: null,
      index: true
    },
    subscriptionPaymentId: {
      type: Schema.Types.ObjectId,
      ref: 'SubscriptionPayment',
      default: null,
      index: true
    },
    orderNumber: {
      type: String,
      uppercase: true,
      trim: true,
      default: ''
    },
    title: {
      type: String,
      required: true,
      trim: true,
      maxlength: 140
    },
    message: {
      type: String,
      required: true,
      trim: true,
      maxlength: 400
    },
    metadata: {
      type: Schema.Types.Mixed,
      default: {}
    },
    deliveryStatus: {
      type: String,
      enum: ['Pending', 'Sent', 'Failed'],
      default: 'Pending',
      index: true
    },
    emittedAt: {
      type: Date,
      default: () => new Date()
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

notificationOutboxSchema.index({ tenantId: 1, idempotencyKey: 1 }, { unique: true });
notificationOutboxSchema.index({ tenantId: 1, recipientId: 1, createdAt: -1 });

notificationOutboxSchema.statics.emitOnce = async function emitOnce({
  tenantId = 'default-tenant',
  idempotencyKey,
  eventType,
  recipientRole,
  recipientId,
  orderId = null,
  subscriptionPaymentId = null,
  orderNumber = '',
  title,
  message,
  metadata = {},
  session = null
}) {
  if (!recipientId || !idempotencyKey) {
    return null;
  }
  const normalizedTenantId = normalizeTenantId(tenantId);

  try {
    const [created] = await this.create(
      [
        {
          tenantId: normalizedTenantId,
          idempotencyKey: String(idempotencyKey).trim(),
          eventType,
          recipientRole,
          recipientId,
          orderId,
          subscriptionPaymentId,
          orderNumber: normalizeUpperCode(orderNumber),
          title,
          message,
          metadata,
          emittedAt: new Date()
        }
      ],
      session ? { session } : undefined
    );
    return { notification: created, duplicateSuppressed: false };
  } catch (err) {
    if (err && err.code === 11000) {
      const q = this.findOne({ tenantId: normalizedTenantId, idempotencyKey: String(idempotencyKey).trim() });
      if (session) q.session(session);
      const existing = await q;
      return { notification: existing, duplicateSuppressed: true };
    }
    throw err;
  }
};

/**
 * 5F. SUBSCRIPTION PAYMENT LEDGER & RECONCILIATION SCHEMA
 * Note: Actual gateway charging/session creation remains in server.js; this model provides:
 * - Duplicate Subscription Payment Protection (idempotencyKey + unique provider paymentReference + active billingPeriod guard)
 * - Subscription Payment Reference Validation
 * - Subscription Payment Reconciliation (gateway/webhook idempotent settlement)
 * - Subscription Payment Audit Integration (append-only auditTrail + SettlementLedger + AuditLog hook)
 * - Subscription Refund Handling (partial & full refunds with ledger debit & outbox notification)
 * - Subscription Payment Failure Handling (retry counter, failure reason, failure ledger memo & outbox notification)
 */
const subscriptionPaymentAuditEntrySchema = new Schema(
  {
    previousStatus: {
      type: String,
      enum: ['None', ...SUBSCRIPTION_PAYMENT_STATUSES],
      default: 'None'
    },
    status: {
      type: String,
      enum: SUBSCRIPTION_PAYMENT_STATUSES,
      required: true
    },
    event: {
      type: String,
      required: true,
      trim: true,
      maxlength: 80
    },
    referenceId: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    actorId: {
      type: Schema.Types.ObjectId,
      default: null
    },
    actorRole: {
      type: String,
      enum: ACTOR_ROLES,
      default: 'System'
    },
    note: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    recordedAt: {
      type: Date,
      default: () => new Date()
    }
  },
  { _id: false, strict: true, minimize: false }
);

const subscriptionPaymentSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      required: true,
      index: true
    },
    subscriptionId: {
      type: Schema.Types.ObjectId,
      default: null,
      index: true
    },
    plan: {
      type: String,
      enum: SUBSCRIPTION_PLANS,
      required: true,
      uppercase: true,
      trim: true,
      index: true
    },
    previousPlan: {
      type: String,
      enum: ['NONE', ...SUBSCRIPTION_PLANS],
      default: 'NONE',
      uppercase: true,
      trim: true
    },
    billingCycle: {
      type: String,
      enum: SUBSCRIPTION_BILLING_CYCLES,
      default: 'MONTHLY',
      uppercase: true,
      trim: true
    },
    billingPeriodKey: {
      type: String,
      trim: true,
      maxlength: 80,
      default: ''
    },
    idempotencyKey: {
      type: String,
      required: true,
      trim: true,
      maxlength: 160
    },
    invoiceNumber: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      maxlength: 60
    },
    currency: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 3,
      maxlength: 3,
      default: 'PKR'
    },
    amountMinor: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'amountMinor must be a safe integer in minor units.'
      }
    },
    refundedAmountMinor: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundedAmountMinor must be a safe integer in minor units.'
      }
    },
    refundCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundCount must be a safe integer.'
      }
    },
    lastRefundReference: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    paymentMethod: {
      type: String,
      enum: Array.from(SUBSCRIPTION_PAYMENT_METHODS),
      required: true
    },
    paymentStatus: {
      type: String,
      enum: SUBSCRIPTION_PAYMENT_STATUSES,
      required: true,
      default: 'Pending',
      index: true
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    gatewaySessionId: {
      type: String,
      trim: true,
      maxlength: 160,
      default: ''
    },
    failureCode: {
      type: String,
      trim: true,
      maxlength: 80,
      default: ''
    },
    failureReason: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    retryCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'retryCount must be a safe integer.'
      }
    },
    periodStartsAt: {
      type: Date,
      default: null
    },
    periodEndsAt: {
      type: Date,
      default: null
    },
    paidAt: {
      type: Date,
      default: null
    },
    failedAt: {
      type: Date,
      default: null
    },
    refundedAt: {
      type: Date,
      default: null
    },
    auditTrail: {
      type: [subscriptionPaymentAuditEntrySchema],
      default: []
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

// Duplicate Subscription Payment Protection Indexes
subscriptionPaymentSchema.index({ tenantId: 1, idempotencyKey: 1 }, { unique: true });
subscriptionPaymentSchema.index({ tenantId: 1, invoiceNumber: 1 }, { unique: true });
subscriptionPaymentSchema.index(
  { tenantId: 1, paymentMethod: 1, paymentReference: 1 },
  {
    unique: true,
    partialFilterExpression: { paymentReference: { $type: 'string', $gt: '' } }
  }
);
// Prevents double-charging the same creator for the same plan & billingPeriodKey while active/paid
subscriptionPaymentSchema.index(
  { tenantId: 1, creatorId: 1, plan: 1, billingPeriodKey: 1 },
  {
    unique: true,
    partialFilterExpression: {
      billingPeriodKey: { $type: 'string', $gt: '' },
      paymentStatus: { $in: ['Pending', 'Processing', 'Authorized', 'Paid'] }
    }
  }
);
subscriptionPaymentSchema.index({ tenantId: 1, creatorId: 1, createdAt: -1 });

subscriptionPaymentSchema.pre('validate', function onSubscriptionPaymentValidate(next) {
  this.tenantId = normalizeTenantId(this.tenantId);
  this.plan = normalizeUpperCode(this.plan);
  this.billingCycle = normalizeUpperCode(this.billingCycle || 'MONTHLY');
  this.currency = normalizeUpperCode(this.currency || 'PKR');
  this.invoiceNumber = normalizeUpperCode(this.invoiceNumber);

  if (this.refundedAmountMinor > this.amountMinor) {
    return next(
      new DomainInvariantError(
        'Subscription refundedAmountMinor cannot exceed amountMinor.',
        'SUBSCRIPTION_REFUND_EXCEEDS_CHARGE',
        422
      )
    );
  }

  if (this.refundedAmountMinor > 0 && this.refundedAmountMinor < this.amountMinor) {
    if (this.paymentStatus !== 'PartiallyRefunded' && this.paymentStatus !== 'Refunded') {
      return next(
        new DomainInvariantError(
          `Partial subscription refund requires paymentStatus PartiallyRefunded or Refunded, got "${this.paymentStatus}".`,
          'INVALID_SUBSCRIPTION_REFUND_STATUS',
          422
        )
      );
    }
  } else if (this.refundedAmountMinor > 0 && this.refundedAmountMinor === this.amountMinor) {
    if (this.paymentStatus !== 'Refunded') {
      return next(
        new DomainInvariantError(
          `Full subscription refund requires paymentStatus Refunded, got "${this.paymentStatus}".`,
          'INVALID_SUBSCRIPTION_REFUND_STATUS',
          422
        )
      );
    }
  }

  try {
    validateSubscriptionPaymentReference({
      paymentMethod: this.paymentMethod,
      paymentStatus: this.paymentStatus,
      paymentReference: this.paymentReference,
      amountMinor: this.amountMinor
    });
  } catch (err) {
    return next(err);
  }

  return next();
});

attachFinancialDeleteProtection(subscriptionPaymentSchema, 'SubscriptionPayment');

/**
 * Helper to write to central AuditLog model when registered in server.js / app context,
 * without introducing hard circular dependency.
 */
async function recordCentralAuditIfAvailable({
  tenantId,
  action,
  entityType,
  entityId,
  actorId = null,
  actorRole = 'System',
  metadata = {},
  session = null
}) {
  if (!mongoose.models.AuditLog) {
    return null;
  }
  const AuditLogModel = mongoose.model('AuditLog');
  try {
    const payload = {
      tenantId: normalizeTenantId(tenantId),
      action,
      entityType,
      entityId,
      actorId,
      actorRole,
      metadata
    };
    const [created] = await AuditLogModel.create([payload], session ? { session } : undefined);
    return created;
  } catch {
    // Do not break financial commit if external AuditLog schema has custom required fields;
    // primary audit trail is already persisted atomically in SubscriptionPayment.auditTrail & SettlementLedger.
    return null;
  }
}

/**
 * Records or initiates a Subscription Payment with:
 * - Duplicate Subscription Payment Protection (idempotencyKey + billingPeriodKey + paymentReference uniqueness)
 * - Subscription Payment Reference Validation
 * - SettlementLedger integration when immediately Paid
 * - Subscription Payment Audit Integration (auditTrail + central AuditLog hook)
 */
subscriptionPaymentSchema.statics.recordSubscriptionPayment = async function recordSubscriptionPayment({
  tenantId = 'default-tenant',
  creatorId,
  subscriptionId = null,
  plan,
  previousPlan = 'NONE',
  billingCycle = 'MONTHLY',
  billingPeriodKey = '',
  idempotencyKey,
  invoiceNumber,
  currency = 'PKR',
  amountMinor,
  paymentMethod,
  paymentStatus = 'Pending',
  paymentReference = '',
  gatewaySessionId = '',
  periodStartsAt = null,
  periodEndsAt = null,
  isRenewal = false,
  actorId = null,
  actorRole = 'Creator',
  note = '',
  session: externalSession = null
}) {
  const SubPayModel = this;
  const LedgerModel = mongoose.model('SettlementLedger');
  const OutboxModel = mongoose.model('NotificationOutbox');
  const normalizedTenantId = normalizeTenantId(tenantId);

  const trimmedIdem = idempotencyKey ? String(idempotencyKey).trim() : '';
  if (!trimmedIdem) {
    throw new DomainInvariantError(
      'idempotencyKey is required for subscription payment protection.',
      'MISSING_SUBSCRIPTION_IDEMPOTENCY_KEY',
      400
    );
  }

  const normalizedPlan = normalizeUpperCode(plan);
  const normalizedMethod = normalizeUpperCode(paymentMethod);
  const trimmedRef = validateSubscriptionPaymentReference({
    paymentMethod: normalizedMethod,
    paymentStatus,
    paymentReference,
    amountMinor
  });

  return runInTransaction(async (session) => {
    // 1. Idempotency key replay guard
    const existingByIdemQ = SubPayModel.findOne({ tenantId: normalizedTenantId, idempotencyKey: trimmedIdem });
    if (session) existingByIdemQ.session(session);
    const existingByIdem = await existingByIdemQ;
    if (existingByIdem) {
      return { subscriptionPayment: existingByIdem, idempotentReplay: true };
    }

    // 2. Duplicate gateway paymentReference guard
    if (trimmedRef) {
      const existingByRefQ = SubPayModel.findOne({
        tenantId: normalizedTenantId,
        paymentMethod: normalizedMethod,
        paymentReference: trimmedRef
      });
      if (session) existingByRefQ.session(session);
      const existingByRef = await existingByRefQ;
      if (existingByRef) {
        throw new DomainInvariantError(
          `Duplicate subscription paymentReference "${trimmedRef}" for ${normalizedMethod}.`,
          'DUPLICATE_SUBSCRIPTION_PAYMENT_REFERENCE',
          409
        );
      }
    }

    // 3. Duplicate active/paid billing period guard
    const trimmedPeriodKey = billingPeriodKey ? String(billingPeriodKey).trim() : '';
    if (trimmedPeriodKey) {
      const existingPeriodQ = SubPayModel.findOne({
        tenantId: normalizedTenantId,
        creatorId,
        plan: normalizedPlan,
        billingPeriodKey: trimmedPeriodKey,
        paymentStatus: { $in: ['Pending', 'Processing', 'Authorized', 'Paid'] }
      });
      if (session) existingPeriodQ.session(session);
      const existingPeriod = await existingPeriodQ;
      if (existingPeriod) {
        throw new DomainInvariantError(
          `A subscription payment for plan ${normalizedPlan} in period "${trimmedPeriodKey}" already exists (${existingPeriod.paymentStatus}).`,
          'DUPLICATE_SUBSCRIPTION_BILLING_PERIOD',
          409
        );
      }
    }

    const now = new Date();
    const initialAudit = {
      previousStatus: 'None',
      status: paymentStatus,
      event: paymentStatus === 'Paid' ? 'SUBSCRIPTION_PAYMENT_RECORDED_PAID' : 'SUBSCRIPTION_PAYMENT_INITIATED',
      referenceId: trimmedRef || gatewaySessionId || trimmedIdem,
      actorId,
      actorRole,
      note: note || `Subscription ${normalizedPlan} (${billingCycle}) ${paymentStatus}`,
      recordedAt: now
    };

    let created;
    try {
      const [doc] = await SubPayModel.create(
        [
          {
            tenantId: normalizedTenantId,
            creatorId,
            subscriptionId,
            plan: normalizedPlan,
            previousPlan: normalizeUpperCode(previousPlan || 'NONE'),
            billingCycle: normalizeUpperCode(billingCycle || 'MONTHLY'),
            billingPeriodKey: trimmedPeriodKey,
            idempotencyKey: trimmedIdem,
            invoiceNumber: normalizeUpperCode(invoiceNumber),
            currency: normalizeUpperCode(currency || 'PKR'),
            amountMinor,
            paymentMethod: normalizedMethod,
            paymentStatus,
            paymentReference: trimmedRef,
            gatewaySessionId: gatewaySessionId ? String(gatewaySessionId).trim() : '',
            periodStartsAt,
            periodEndsAt,
            paidAt: paymentStatus === 'Paid' ? now : null,
            auditTrail: [initialAudit]
          }
        ],
        session ? { session } : undefined
      );
      created = doc;
    } catch (err) {
      if (err && err.code === 11000) {
        const dupQ = SubPayModel.findOne({ tenantId: normalizedTenantId, idempotencyKey: trimmedIdem });
        if (session) dupQ.session(session);
        const dup = await dupQ;
        if (dup) {
          return { subscriptionPayment: dup, idempotentReplay: true };
        }
        throw new DomainInvariantError(
          'Duplicate subscription payment detected (idempotencyKey, invoiceNumber, paymentReference, or billingPeriodKey conflict).',
          'DUPLICATE_SUBSCRIPTION_PAYMENT',
          409
        );
      }
      throw err;
    }

    if (created.paymentStatus === 'Paid' && created.amountMinor > 0) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        subscriptionPaymentId: created._id,
        creatorId: created.creatorId,
        currency: created.currency,
        entryType: isRenewal ? 'SUBSCRIPTION_RENEWAL_CHARGE' : 'SUBSCRIPTION_GROSS_CHARGE',
        direction: 'CREDIT',
        amountMinor: created.amountMinor,
        idempotencyKey: `subpay:${created._id.toString()}:charge`,
        referenceId: created.paymentReference || created.invoiceNumber,
        note: `Subscription ${created.plan} (${created.billingCycle}) paid via ${created.paymentMethod}`,
        actorId,
        actorRole,
        session
      });

      await OutboxModel.emitOnce({
        tenantId: normalizedTenantId,
        idempotencyKey: `notif:subpay:${created._id.toString()}:Paid`,
        eventType: 'SUBSCRIPTION_PAYMENT_SUCCESSFUL',
        recipientRole: 'Creator',
        recipientId: created.creatorId,
        subscriptionPaymentId: created._id,
        orderNumber: created.invoiceNumber,
        title: 'Subscription Payment Confirmed',
        message: `Your ${created.plan} subscription payment (${created.invoiceNumber}) has been confirmed.`,
        metadata: {
          plan: created.plan,
          billingCycle: created.billingCycle,
          amountMinor: created.amountMinor,
          paymentReference: created.paymentReference
        },
        session
      });
    }

    await recordCentralAuditIfAvailable({
      tenantId: normalizedTenantId,
      action: created.paymentStatus === 'Paid' ? 'SUBSCRIPTION_PAYMENT_PAID' : 'SUBSCRIPTION_PAYMENT_CREATED',
      entityType: 'SubscriptionPayment',
      entityId: created._id,
      actorId,
      actorRole,
      metadata: {
        creatorId: created.creatorId,
        plan: created.plan,
        amountMinor: created.amountMinor,
        paymentMethod: created.paymentMethod,
        paymentStatus: created.paymentStatus,
        paymentReference: created.paymentReference
      },
      session
    });

    return { subscriptionPayment: created, idempotentReplay: false };
  }, externalSession);
};

/**
 * Subscription Payment Reconciliation (called by server.js webhook/callback handlers for Stripe, JazzCash, EasyPaisa, Card):
 * - Verifies optional HMAC signature
 * - Uses PaymentWebhookLog for idempotent event replay protection
 * - Validates paymentReference & exact amountMinor match
 * - Handles Paid, Processing, Authorized, Failed, and Cancelled transitions cleanly
 * - Writes SettlementLedger entry, auditTrail entry, central AuditLog, and Outbox notification once
 */
subscriptionPaymentSchema.statics.reconcileSubscriptionCallback = async function reconcileSubscriptionCallback({
  tenantId = 'default-tenant',
  provider,
  gatewayEventId,
  subscriptionPaymentId = null,
  invoiceNumber = null,
  paymentStatus,
  paymentReference = '',
  amountMinor = null,
  failureCode = '',
  failureReason = '',
  isRenewal = false,
  rawPayload = null,
  signature = null,
  webhookSecret = null,
  actorId = null,
  actorRole = 'System',
  note = '',
  session: externalSession = null
}) {
  const SubPayModel = this;
  const WebhookLogModel = mongoose.model('PaymentWebhookLog');
  const LedgerModel = mongoose.model('SettlementLedger');
  const OutboxModel = mongoose.model('NotificationOutbox');
  const normalizedTenantId = normalizeTenantId(tenantId);

  const normalizedProvider = normalizeUpperCode(provider);
  const eventId = gatewayEventId ? String(gatewayEventId).trim() : '';
  if (!eventId) {
    throw new DomainInvariantError(
      'gatewayEventId is required for idempotent subscription payment reconciliation.',
      'MISSING_EVENT_ID',
      400
    );
  }

  if (webhookSecret && !verifyWebhookSignature({ payload: rawPayload, signature, secret: webhookSecret })) {
    throw new DomainInvariantError('Invalid subscription webhook signature.', 'INVALID_WEBHOOK_SIGNATURE', 401);
  }

  return runInTransaction(async (session) => {
    const existingLogQ = WebhookLogModel.findOne({
      tenantId: normalizedTenantId,
      provider: normalizedProvider,
      gatewayEventId: eventId
    });
    if (session) existingLogQ.session(session);
    const existingLog = await existingLogQ;

    if (existingLog) {
      const subQ = SubPayModel.findOne({
        _id: existingLog.subscriptionPaymentId,
        tenantId: normalizedTenantId
      });
      if (session) subQ.session(session);
      const existingSubPay = await subQ;
      return {
        subscriptionPayment: existingSubPay,
        webhookLog: existingLog,
        idempotentReplay: true
      };
    }

    let subPay = null;
    if (subscriptionPaymentId) {
      const q = SubPayModel.findOne({ _id: subscriptionPaymentId, tenantId: normalizedTenantId });
      if (session) q.session(session);
      subPay = await q;
    } else if (invoiceNumber) {
      const q = SubPayModel.findOne({
        tenantId: normalizedTenantId,
        invoiceNumber: normalizeUpperCode(invoiceNumber)
      });
      if (session) q.session(session);
      subPay = await q;
    }

    if (!subPay) {
      throw new DomainInvariantError(
        'Target SubscriptionPayment not found for callback reconciliation.',
        'SUBSCRIPTION_PAYMENT_NOT_FOUND',
        404
      );
    }

    if (amountMinor !== null && amountMinor !== undefined) {
      if (!isSafeMinorInteger(amountMinor) || amountMinor !== subPay.amountMinor) {
        throw new DomainInvariantError(
          `Subscription callback amountMinor (${amountMinor}) does not match invoice amountMinor (${subPay.amountMinor}).`,
          'SUBSCRIPTION_PAYMENT_AMOUNT_MISMATCH',
          422
        );
      }
    }

    const effectiveRef = paymentReference ? String(paymentReference).trim() : subPay.paymentReference;
    validateSubscriptionPaymentReference({
      paymentMethod: subPay.paymentMethod,
      paymentStatus,
      paymentReference: effectiveRef,
      amountMinor: subPay.amountMinor
    });

    if (!ALLOWED_PAYMENT_TRANSITIONS[subPay.paymentStatus]?.has(paymentStatus)) {
      throw new DomainInvariantError(
        `Invalid subscription payment status transition from ${subPay.paymentStatus} to ${paymentStatus}.`,
        'INVALID_SUBSCRIPTION_STATUS_TRANSITION',
        422
      );
    }

    let createdLog;
    try {
      const [insertedLog] = await WebhookLogModel.create(
        [
          {
            tenantId: normalizedTenantId,
            targetType: 'SUBSCRIPTION',
            provider: normalizedProvider,
            gatewayEventId: eventId,
            subscriptionPaymentId: subPay._id,
            paymentStatus,
            paymentReference: effectiveRef,
            amountMinor: amountMinor ?? subPay.amountMinor,
            signatureVerified: true,
            processedAt: new Date()
          }
        ],
        session ? { session } : undefined
      );
      createdLog = insertedLog;
    } catch (err) {
      if (err && err.code === 11000) {
        const dupLogQ = WebhookLogModel.findOne({
          tenantId: normalizedTenantId,
          provider: normalizedProvider,
          gatewayEventId: eventId
        });
        if (session) dupLogQ.session(session);
        const dupLog = await dupLogQ;
        const dupSubQ = SubPayModel.findOne({
          _id: dupLog?.subscriptionPaymentId || subPay._id,
          tenantId: normalizedTenantId
        });
        if (session) dupSubQ.session(session);
        const dupSub = await dupSubQ;
        return {
          subscriptionPayment: dupSub,
          webhookLog: dupLog,
          idempotentReplay: true
        };
      }
      throw err;
    }

    const prevStatus = subPay.paymentStatus;
    const now = new Date();
    subPay.paymentStatus = paymentStatus;
    if (effectiveRef) {
      subPay.paymentReference = effectiveRef;
    }

    if (paymentStatus === 'Paid' && !subPay.paidAt) {
      subPay.paidAt = now;
    } else if (paymentStatus === 'Failed') {
      subPay.failedAt = now;
      if (failureCode) subPay.failureCode = String(failureCode).trim();
      if (failureReason) subPay.failureReason = String(failureReason).trim();
    }

    subPay.auditTrail.push({
      previousStatus: prevStatus,
      status: paymentStatus,
      event: `WEBHOOK_${normalizedProvider}_${paymentStatus.toUpperCase()}`,
      referenceId: effectiveRef || eventId,
      actorId,
      actorRole,
      note:
        note ||
        `${normalizedProvider} webhook (${eventId}) reconciled subscription payment to ${paymentStatus}`,
      recordedAt: now
    });

    const saved = await subPay.save(session ? { session } : undefined);

    if (saved.paymentStatus === 'Paid' && saved.amountMinor > 0) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        subscriptionPaymentId: saved._id,
        creatorId: saved.creatorId,
        currency: saved.currency,
        entryType: isRenewal ? 'SUBSCRIPTION_RENEWAL_CHARGE' : 'SUBSCRIPTION_GROSS_CHARGE',
        direction: 'CREDIT',
        amountMinor: saved.amountMinor,
        idempotencyKey: `subpay:${saved._id.toString()}:charge`,
        referenceId: saved.paymentReference || saved.invoiceNumber,
        note: `Subscription ${saved.plan} (${saved.billingCycle}) reconciled via ${normalizedProvider}`,
        actorId,
        actorRole,
        session
      });

      await OutboxModel.emitOnce({
        tenantId: normalizedTenantId,
        idempotencyKey: `notif:subpay:${saved._id.toString()}:Paid`,
        eventType: 'SUBSCRIPTION_PAYMENT_SUCCESSFUL',
        recipientRole: 'Creator',
        recipientId: saved.creatorId,
        subscriptionPaymentId: saved._id,
        orderNumber: saved.invoiceNumber,
        title: 'Subscription Payment Confirmed',
        message: `Your ${saved.plan} subscription payment (${saved.invoiceNumber}) has been confirmed.`,
        metadata: {
          plan: saved.plan,
          billingCycle: saved.billingCycle,
          amountMinor: saved.amountMinor,
          paymentReference: saved.paymentReference
        },
        session
      });
    } else if (saved.paymentStatus === 'Failed') {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        subscriptionPaymentId: saved._id,
        creatorId: saved.creatorId,
        currency: saved.currency,
        entryType: 'SUBSCRIPTION_PAYMENT_FAILED_NOTE',
        direction: 'MEMO',
        amountMinor: saved.amountMinor,
        idempotencyKey: `subpay:${saved._id.toString()}:failed:${eventId}`,
        referenceId: eventId,
        note: `Subscription payment failed (${saved.failureCode || 'GATEWAY_FAILED'}): ${saved.failureReason || note}`,
        actorId,
        actorRole,
        session
      });

      await OutboxModel.emitOnce({
        tenantId: normalizedTenantId,
        idempotencyKey: `notif:subpay:${saved._id.toString()}:Failed:${eventId}`,
        eventType: 'SUBSCRIPTION_PAYMENT_FAILED',
        recipientRole: 'Creator',
        recipientId: saved.creatorId,
        subscriptionPaymentId: saved._id,
        orderNumber: saved.invoiceNumber,
        title: 'Subscription Payment Failed',
        message: `Your ${saved.plan} subscription payment (${saved.invoiceNumber}) failed. Please retry to avoid plan downgrade.`,
        metadata: {
          plan: saved.plan,
          failureCode: saved.failureCode,
          failureReason: saved.failureReason
        },
        session
      });
    }

    await recordCentralAuditIfAvailable({
      tenantId: normalizedTenantId,
      action: `SUBSCRIPTION_PAYMENT_${paymentStatus.toUpperCase()}`,
      entityType: 'SubscriptionPayment',
      entityId: saved._id,
      actorId,
      actorRole,
      metadata: {
        provider: normalizedProvider,
        gatewayEventId: eventId,
        creatorId: saved.creatorId,
        plan: saved.plan,
        paymentStatus: saved.paymentStatus,
        paymentReference: saved.paymentReference
      },
      session
    });

    return {
      subscriptionPayment: saved,
      webhookLog: createdLog,
      idempotentReplay: false
    };
  }, externalSession);
};

/**
 * Subscription Payment Failure & Retry Handler:
 * - Records gateway failure code/reason, writes memo ledger entry, emits SUBSCRIPTION_PAYMENT_FAILED notification,
 *   and supports controlled retry attempts up to MAX_PAYMENT_RETRIES.
 */
subscriptionPaymentSchema.statics.handleSubscriptionPaymentFailure = async function handleSubscriptionPaymentFailure({
  tenantId = 'default-tenant',
  subscriptionPaymentId,
  failureCode = 'PAYMENT_FAILED',
  failureReason = 'Subscription payment failed',
  gatewayEventId = '',
  prepareRetry = false,
  actorId = null,
  actorRole = 'System',
  session: externalSession = null
}) {
  const SubPayModel = this;
  const LedgerModel = mongoose.model('SettlementLedger');
  const OutboxModel = mongoose.model('NotificationOutbox');
  const normalizedTenantId = normalizeTenantId(tenantId);

  return runInTransaction(async (session) => {
    const q = SubPayModel.findOne({ _id: subscriptionPaymentId, tenantId: normalizedTenantId });
    if (session) q.session(session);
    const subPay = await q;
    if (!subPay) {
      throw new DomainInvariantError(
        'SubscriptionPayment not found for this tenant.',
        'SUBSCRIPTION_PAYMENT_NOT_FOUND',
        404
      );
    }

    if (['Paid', 'PartiallyRefunded', 'Refunded'].includes(subPay.paymentStatus)) {
      throw new DomainInvariantError(
        `Cannot mark a ${subPay.paymentStatus} subscription payment as Failed.`,
        'INVALID_SUBSCRIPTION_FAILURE_STATE',
        422
      );
    }

    const now = new Date();
    const prevStatus = subPay.paymentStatus;

    if (prepareRetry) {
      if ((subPay.retryCount || 0) + 1 > MAX_PAYMENT_RETRIES) {
        throw new DomainInvariantError(
          `Maximum subscription payment retry attempts (${MAX_PAYMENT_RETRIES}) exceeded.`,
          'MAX_SUBSCRIPTION_RETRIES_EXCEEDED',
          422
        );
      }
      subPay.retryCount = (subPay.retryCount || 0) + 1;
      subPay.paymentStatus = 'Pending';
      subPay.auditTrail.push({
        previousStatus: prevStatus,
        status: 'Pending',
        event: 'SUBSCRIPTION_PAYMENT_RETRY_PREPARED',
        referenceId: gatewayEventId || `retry-${subPay.retryCount}`,
        actorId,
        actorRole,
        note: `Retry #${subPay.retryCount} prepared: ${failureReason}`,
        recordedAt: now
      });

      const retried = await subPay.save(session ? { session } : undefined);
      return { subscriptionPayment: retried, retryPrepared: true };
    }

    subPay.paymentStatus = 'Failed';
    subPay.failedAt = now;
    subPay.failureCode = String(failureCode || 'PAYMENT_FAILED').trim();
    subPay.failureReason = String(failureReason || 'Subscription payment failed').trim();

    const attemptKey = gatewayEventId
      ? String(gatewayEventId).trim()
      : `attempt-${(subPay.retryCount || 0) + 1}`;

    subPay.auditTrail.push({
      previousStatus: prevStatus,
      status: 'Failed',
      event: 'SUBSCRIPTION_PAYMENT_FAILED',
      referenceId: attemptKey,
      actorId,
      actorRole,
      note: `${subPay.failureCode}: ${subPay.failureReason}`,
      recordedAt: now
    });

    const saved = await subPay.save(session ? { session } : undefined);

    await LedgerModel.appendEntry({
      tenantId: normalizedTenantId,
      subscriptionPaymentId: saved._id,
      creatorId: saved.creatorId,
      currency: saved.currency,
      entryType: 'SUBSCRIPTION_PAYMENT_FAILED_NOTE',
      direction: 'MEMO',
      amountMinor: saved.amountMinor,
      idempotencyKey: `subpay:${saved._id.toString()}:failed:${attemptKey}`,
      referenceId: attemptKey,
      note: `Subscription payment failed (${saved.failureCode}): ${saved.failureReason}`,
      actorId,
      actorRole,
      session
    });

    await OutboxModel.emitOnce({
      tenantId: normalizedTenantId,
      idempotencyKey: `notif:subpay:${saved._id.toString()}:Failed:${attemptKey}`,
      eventType: 'SUBSCRIPTION_PAYMENT_FAILED',
      recipientRole: 'Creator',
      recipientId: saved.creatorId,
      subscriptionPaymentId: saved._id,
      orderNumber: saved.invoiceNumber,
      title: 'Subscription Payment Failed',
      message: `Your ${saved.plan} subscription payment (${saved.invoiceNumber}) failed: ${saved.failureReason}`,
      metadata: {
        plan: saved.plan,
        failureCode: saved.failureCode,
        failureReason: saved.failureReason,
        retryCount: saved.retryCount || 0
      },
      session
    });

    await recordCentralAuditIfAvailable({
      tenantId: normalizedTenantId,
      action: 'SUBSCRIPTION_PAYMENT_FAILED',
      entityType: 'SubscriptionPayment',
      entityId: saved._id,
      actorId,
      actorRole,
      metadata: {
        creatorId: saved.creatorId,
        plan: saved.plan,
        failureCode: saved.failureCode,
        failureReason: saved.failureReason
      },
      session
    });

    return { subscriptionPayment: saved, retryPrepared: false };
  }, externalSession);
};

/**
 * Subscription Refund Handling (Partial & Full Refunds):
 * - Enforces idempotency via refundReference
 * - Validates cumulative refund <= amountMinor and paymentStatus is Paid / PartiallyRefunded
 * - Records SUBSCRIPTION_REFUND_ISSUED DEBIT entry in SettlementLedger
 * - Appends auditTrail + central AuditLog and emits idempotent SUBSCRIPTION_REFUND_ISSUED notification
 */
subscriptionPaymentSchema.statics.refundSubscriptionPayment = async function refundSubscriptionPayment({
  tenantId = 'default-tenant',
  subscriptionPaymentId,
  refundAmountMinor,
  refundReference,
  reason = 'Subscription refunded',
  actorId = null,
  actorRole = 'Admin',
  session: externalSession = null
}) {
  const SubPayModel = this;
  const LedgerModel = mongoose.model('SettlementLedger');
  const OutboxModel = mongoose.model('NotificationOutbox');
  const normalizedTenantId = normalizeTenantId(tenantId);

  if (!isSafeMinorInteger(refundAmountMinor) || refundAmountMinor <= 0) {
    throw new DomainInvariantError(
      'refundAmountMinor must be a positive safe integer in minor units.',
      'INVALID_SUBSCRIPTION_REFUND_AMOUNT',
      422
    );
  }
  const trimmedRef = refundReference ? String(refundReference).trim() : '';
  if (trimmedRef.length < 3) {
    throw new DomainInvariantError(
      'refundReference is required for subscription refund idempotency & audit.',
      'MISSING_SUBSCRIPTION_REFUND_REFERENCE',
      422
    );
  }

  return runInTransaction(async (session) => {
    const q = SubPayModel.findOne({ _id: subscriptionPaymentId, tenantId: normalizedTenantId });
    if (session) q.session(session);
    const subPay = await q;
    if (!subPay) {
      throw new DomainInvariantError(
        'SubscriptionPayment not found for this tenant.',
        'SUBSCRIPTION_PAYMENT_NOT_FOUND',
        404
      );
    }

    if (subPay.lastRefundReference && subPay.lastRefundReference === trimmedRef) {
      return { subscriptionPayment: subPay, ledgerEntry: null, idempotentReplay: true };
    }

    if (!['Paid', 'PartiallyRefunded'].includes(subPay.paymentStatus)) {
      throw new DomainInvariantError(
        `Cannot refund subscription payment in status "${subPay.paymentStatus}".`,
        'SUBSCRIPTION_NOT_REFUNDABLE',
        422
      );
    }

    const nextRefundedTotal = (subPay.refundedAmountMinor || 0) + refundAmountMinor;
    if (nextRefundedTotal > subPay.amountMinor) {
      throw new DomainInvariantError(
        `Cumulative subscription refund (${nextRefundedTotal}) exceeds paid amount (${subPay.amountMinor}).`,
        'SUBSCRIPTION_REFUND_EXCEEDS_CHARGE',
        422
      );
    }

    const prevStatus = subPay.paymentStatus;
    const isFullRefund = nextRefundedTotal === subPay.amountMinor;
    const now = new Date();

    subPay.refundedAmountMinor = nextRefundedTotal;
    subPay.refundCount = (subPay.refundCount || 0) + 1;
    subPay.lastRefundReference = trimmedRef;
    subPay.paymentStatus = isFullRefund ? 'Refunded' : 'PartiallyRefunded';
    subPay.refundedAt = now;

    subPay.auditTrail.push({
      previousStatus: prevStatus,
      status: subPay.paymentStatus,
      event: isFullRefund ? 'SUBSCRIPTION_FULL_REFUND' : 'SUBSCRIPTION_PARTIAL_REFUND',
      referenceId: trimmedRef,
      actorId,
      actorRole,
      note: `${reason} (Refunded: ${refundAmountMinor} minor units)`,
      recordedAt: now
    });

    const saved = await subPay.save(session ? { session } : undefined);

    const ledgerEntry = await LedgerModel.appendEntry({
      tenantId: normalizedTenantId,
      subscriptionPaymentId: saved._id,
      creatorId: saved.creatorId,
      currency: saved.currency,
      entryType: 'SUBSCRIPTION_REFUND_ISSUED',
      direction: 'DEBIT',
      amountMinor: refundAmountMinor,
      idempotencyKey: `subpay:${saved._id.toString()}:refund:${trimmedRef}`,
      referenceId: trimmedRef,
      note: `Subscription ${saved.plan} refund: ${reason}`,
      actorId,
      actorRole,
      session
    });

    await OutboxModel.emitOnce({
      tenantId: normalizedTenantId,
      idempotencyKey: `notif:subpay:${saved._id.toString()}:refund:${trimmedRef}`,
      eventType: 'SUBSCRIPTION_REFUND_ISSUED',
      recipientRole: 'Creator',
      recipientId: saved.creatorId,
      subscriptionPaymentId: saved._id,
      orderNumber: saved.invoiceNumber,
      title: isFullRefund ? 'Subscription Refunded' : 'Partial Subscription Refund Issued',
      message: `A ${isFullRefund ? 'full' : 'partial'} refund has been issued for your ${saved.plan} subscription (${saved.invoiceNumber}).`,
      metadata: {
        plan: saved.plan,
        refundAmountMinor,
        refundedAmountMinor: saved.refundedAmountMinor,
        refundReference: trimmedRef
      },
      session
    });

    await recordCentralAuditIfAvailable({
      tenantId: normalizedTenantId,
      action: isFullRefund ? 'SUBSCRIPTION_PAYMENT_REFUNDED' : 'SUBSCRIPTION_PAYMENT_PARTIALLY_REFUNDED',
      entityType: 'SubscriptionPayment',
      entityId: saved._id,
      actorId,
      actorRole,
      metadata: {
        creatorId: saved.creatorId,
        plan: saved.plan,
        refundAmountMinor,
        totalRefundedMinor: saved.refundedAmountMinor,
        refundReference: trimmedRef,
        reason
      },
      session
    });

    return { subscriptionPayment: saved, ledgerEntry, idempotentReplay: false };
  }, externalSession);
};

/**
 * Emits all relevant, non-duplicate notifications for an Order's current state transition.
 */
async function emitOrderLifecycleNotifications({
  order,
  prevOrderStatus = null,
  prevPaymentStatus = null,
  prevPayoutStatus = null,
  prevRefundAmount = 0,
  refundRequested = false,
  session = null
}) {
  const OutboxModel = mongoose.model('NotificationOutbox');
  const baseKey = `notif:order:${order._id.toString()}`;
  const tasks = [];

  // 1. Order Status Notifications
  if (!prevOrderStatus) {
    tasks.push(
      OutboxModel.emitOnce({
        tenantId: order.tenantId,
        idempotencyKey: `${baseKey}:status:Created`,
        eventType: 'ORDER_CREATED',
        recipientRole: 'Customer',
        recipientId: order.customerId,
        orderId: order._id,
        orderNumber: order.orderNumber,
        title: 'Order Placed',
        message: `Your order ${order.orderNumber} has been placed successfully.`,
        metadata: { totalAmount: order.totalAmount, currency: order.currency },
        session
      })
    );
  } else if (prevOrderStatus !== order.orderStatus) {
    const statusMap = {
      Confirmed: {
        eventType: 'ORDER_CONFIRMED',
        title: 'Order Confirmed',
        message: `Your order ${order.orderNumber} has been confirmed.`
      },
      Dispatched: {
        eventType: 'ORDER_DISPATCHED',
        title: 'Order Dispatched',
        message: `Your order ${order.orderNumber} has been dispatched.`
      },
      Shipped: {
        eventType: 'ORDER_SHIPPED',
        title: 'Order Shipped',
        message: `Your order ${order.orderNumber} is on the way${order.trackingNumber ? ` (Tracking: ${order.trackingNumber})` : ''}.`
      },
      Delivered: {
        eventType: 'ORDER_DELIVERED',
        title: 'Order Delivered',
        message: `Your order ${order.orderNumber} has been delivered.`
      },
      Cancelled: {
        eventType: 'ORDER_CANCELLED',
        title: 'Order Cancelled',
        message: `Order ${order.orderNumber} has been cancelled.`
      }
    };

    const spec = statusMap[order.orderStatus];
    if (spec) {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:status:${order.orderStatus}`,
          eventType: spec.eventType,
          recipientRole: 'Customer',
          recipientId: order.customerId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: spec.title,
          message: spec.message,
          metadata: { orderStatus: order.orderStatus },
          session
        })
      );
    }
  }

  // 2. Payment Status Notifications
  if (prevPaymentStatus !== order.paymentStatus) {
    if (order.paymentStatus === 'Processing') {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:payment:Processing`,
          eventType: 'PAYMENT_PROCESSING',
          recipientRole: 'Customer',
          recipientId: order.customerId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: 'Payment Processing',
          message: `Payment for order ${order.orderNumber} is being processed via ${order.paymentMethod}.`,
          metadata: { paymentMethod: order.paymentMethod },
          session
        })
      );
    } else if (order.paymentStatus === 'Paid') {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:payment:Paid`,
          eventType: 'PAYMENT_SUCCESSFUL',
          recipientRole: 'Customer',
          recipientId: order.customerId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: 'Payment Successful',
          message: `Payment received for order ${order.orderNumber}.`,
          metadata: { amountMinor: order.totalAmount, paymentReference: order.paymentReference },
          session
        })
      );
    } else if (order.paymentStatus === 'Failed') {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:payment:Failed:attempt-${order.paymentRetryCount || 0}`,
          eventType: 'PAYMENT_FAILED',
          recipientRole: 'Customer',
          recipientId: order.customerId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: 'Payment Failed',
          message: `Payment for order ${order.orderNumber} failed. Please retry.`,
          metadata: { paymentMethod: order.paymentMethod, retryCount: order.paymentRetryCount || 0 },
          session
        })
      );
    }
  }

  // 3. Refund Notifications
  if (refundRequested) {
    tasks.push(
      OutboxModel.emitOnce({
        tenantId: order.tenantId,
        idempotencyKey: `${baseKey}:refund:requested:${(order.refundCount || 0) + 1}`,
        eventType: 'REFUND_REQUESTED',
        recipientRole: 'Customer',
        recipientId: order.customerId,
        orderId: order._id,
        orderNumber: order.orderNumber,
        title: 'Refund Requested',
        message: `A refund request has been logged for order ${order.orderNumber}.`,
        session
      })
    );
  }

  if ((order.refundAmount || 0) > prevRefundAmount) {
    const isFullRefund = order.refundAmount >= order.totalAmount;
    tasks.push(
      OutboxModel.emitOnce({
        tenantId: order.tenantId,
        idempotencyKey: `${baseKey}:refund:seq-${order.refundCount || 1}:${isFullRefund ? 'full' : 'partial'}`,
        eventType: isFullRefund ? 'REFUND_SUCCESSFUL' : 'PARTIAL_REFUND',
        recipientRole: 'Customer',
        recipientId: order.customerId,
        orderId: order._id,
        orderNumber: order.orderNumber,
        title: isFullRefund ? 'Full Refund Issued' : 'Partial Refund Issued',
        message: isFullRefund
          ? `Full refund has been issued for order ${order.orderNumber}.`
          : `Partial refund has been issued for order ${order.orderNumber}.`,
        metadata: { refundAmount: order.refundAmount, totalAmount: order.totalAmount },
        session
      })
    );
  }

  // 4. Creator Earnings & Hold Notifications
  if (!prevOrderStatus && order.creatorEarnings > 0 && order.payoutStatus === 'Pending') {
    tasks.push(
      OutboxModel.emitOnce({
        tenantId: order.tenantId,
        idempotencyKey: `${baseKey}:creator-earnings:Pending`,
        eventType: 'CREATOR_EARNINGS_PENDING',
        recipientRole: 'Creator',
        recipientId: order.creatorId,
        orderId: order._id,
        orderNumber: order.orderNumber,
        title: 'New Order Earnings Pending',
        message: `Earnings from order ${order.orderNumber} are pending fulfillment.`,
        metadata: { creatorEarnings: order.creatorEarnings, currency: order.currency },
        session
      })
    );
  }

  if (prevPayoutStatus !== order.payoutStatus) {
    if (order.payoutStatus === 'Eligible') {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:creator-earnings:Eligible`,
          eventType: 'CREATOR_EARNINGS_AVAILABLE',
          recipientRole: 'Creator',
          recipientId: order.creatorId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: 'Earnings Available for Payout',
          message: `Your earnings for order ${order.orderNumber} are now available for payout.`,
          metadata: {
            netCreatorEarnings: order.netCreatorEarnings ?? order.creatorEarnings,
            currency: order.currency
          },
          session
        })
      );
    } else if (order.payoutStatus === 'OnHold') {
      tasks.push(
        OutboxModel.emitOnce({
          tenantId: order.tenantId,
          idempotencyKey: `${baseKey}:creator-earnings:OnHold:${order.refundCount || 0}`,
          eventType: 'REFUND_BALANCE_HOLD',
          recipientRole: 'Creator',
          recipientId: order.creatorId,
          orderId: order._id,
          orderNumber: order.orderNumber,
          title: 'Payout Balance Placed on Hold',
          message: `Payout balance for order ${order.orderNumber} is on hold due to a refund or clawback adjustment.`,
          metadata: {
            clawbackAmount: order.clawbackAmount || 0,
            netCreatorEarnings: order.netCreatorEarnings ?? order.creatorEarnings
          },
          session
        })
      );
    }
  }

  return Promise.all(tasks);
}

/**
 * Synchronizes net commission, net creator earnings, clawback, and payout status after refunds.
 */
function synchronizePostRefundSettlement(doc, prevRefundAmount, prevClawbackAmount = 0) {
  const currentRefund = doc.refundAmount || 0;
  if (
    currentRefund === prevRefundAmount &&
    doc.netCreatorEarnings !== null &&
    doc.netPlatformCommission !== null
  ) {
    return;
  }

  if (doc.totalAmount === 0 || currentRefund === 0) {
    doc.netPlatformCommission = doc.platformCommission;
    doc.netCreatorEarnings = doc.creatorEarnings;
    doc.clawbackAmount = prevClawbackAmount || 0;
    return;
  }

  const totalBig = BigInt(doc.totalAmount);
  const refundBig = BigInt(currentRefund);
  const retainedBig = totalBig - refundBig;

  const netComm = Number((BigInt(doc.platformCommission) * retainedBig) / totalBig);
  const netEarn = Number((BigInt(doc.creatorEarnings) * retainedBig) / totalBig);

  doc.netPlatformCommission = netComm;
  doc.netCreatorEarnings = netEarn;

  if (currentRefund > 0) {
    if (doc.payoutStatus === 'PaidOut') {
      const targetClawback = Math.max(0, doc.creatorEarnings - netEarn);
      doc.clawbackAmount = Math.max(prevClawbackAmount || 0, targetClawback);
    } else if (currentRefund >= doc.totalAmount && (prevClawbackAmount || 0) === 0 && doc.payoutStatus !== 'OnHold') {
      doc.payoutStatus = 'Cancelled';
      doc.clawbackAmount = 0;
    } else if (doc.payoutStatus === 'Eligible' || doc.payoutStatus === 'Pending') {
      doc.payoutStatus = 'OnHold';
      doc.clawbackAmount = prevClawbackAmount || 0;
    } else {
      doc.clawbackAmount = prevClawbackAmount || 0;
    }
  }
}

/**
 * Validates payment method, gateway reference rules, and retry guards.
 */
function evaluatePaymentMethodInvariants(doc, isNewDoc, prevPaymentStatus) {
  const method = doc.paymentMethod;
  const status = doc.paymentStatus;

  if (isNewDoc && method === 'COD' && status === 'Paid') {
    return new DomainInvariantError('COD order cannot be created with paymentStatus="Paid" before delivery.');
  }

  if (ONLINE_PAYMENT_METHODS.has(method) && status === 'Paid' && doc.totalAmount > 0) {
    if (!doc.paymentReference || doc.paymentReference.trim().length < 4) {
      return new DomainInvariantError(
        `Online payment method "${method}" requires a valid paymentReference before marking Paid.`
      );
    }
  }

  if (method === 'COD' && status === 'Paid' && doc.orderStatus !== 'Delivered') {
    return new DomainInvariantError('COD payment can only be marked Paid when orderStatus is Delivered.');
  }

  if ((doc.paymentRetryCount || 0) > MAX_PAYMENT_RETRIES) {
    return new DomainInvariantError(`Maximum payment retry attempts (${MAX_PAYMENT_RETRIES}) exceeded.`);
  }

  if (!isNewDoc && prevPaymentStatus === 'Failed' && (status === 'Pending' || status === 'Processing')) {
    doc.paymentRetryCount = (doc.paymentRetryCount || 0) + 1;
    if (doc.paymentRetryCount > MAX_PAYMENT_RETRIES) {
      return new DomainInvariantError(`Maximum payment retry attempts (${MAX_PAYMENT_RETRIES}) exceeded.`);
    }
  }

  return null;
}

/**
 * Evaluates funding-mode-aware distributable funds and pass-through bounds.
 */
function evaluateFundingAndSettlementInvariants(doc) {
  const extraOrderTax = doc.taxAmount - (doc.cartItems || []).reduce((acc, i) => acc + (i.itemTax || 0), 0);
  const grossOrderValue = doc.subtotal + doc.deliveryCharges + extraOrderTax;

  if (doc.discountAmount > grossOrderValue) {
    return new DomainInvariantError('discountAmount cannot exceed subtotal + deliveryCharges + order-level tax.');
  }

  const platformDiscount = doc.appliedCoupon?.platformFundedAmount || 0;
  const creatorDiscount = doc.appliedCoupon?.creatorFundedAmount || 0;
  const couponSplitSum = platformDiscount + creatorDiscount;

  if (doc.appliedCoupon?.code) {
    if (couponSplitSum !== doc.discountAmount) {
      return new DomainInvariantError(
        'Coupon funding split (platformFundedAmount + creatorFundedAmount) must equal discountAmount.'
      );
    }
    if (doc.appliedCoupon.fundedBy !== doc.discountFundedBy) {
      return new DomainInvariantError('appliedCoupon.fundedBy must match order discountFundedBy.');
    }
  }

  if (doc.discountFundedBy === 'Platform' && creatorDiscount > 0) {
    return new DomainInvariantError('Platform-funded discount cannot have creatorFundedAmount > 0.');
  }
  if (doc.discountFundedBy === 'Creator' && platformDiscount > 0) {
    return new DomainInvariantError('Creator-funded discount cannot have platformFundedAmount > 0.');
  }

  const expectedTotal = grossOrderValue - doc.discountAmount;
  if (doc.totalAmount !== expectedTotal) {
    return new DomainInvariantError(
      `totalAmount (${doc.totalAmount}) does not equal subtotal + deliveryCharges + extraOrderTax - discountAmount (${expectedTotal}).`
    );
  }

  let effectivePlatformSubsidy = 0;
  if (doc.discountFundedBy === 'Platform') {
    effectivePlatformSubsidy = doc.discountAmount;
  } else if (doc.discountFundedBy === 'Shared') {
    effectivePlatformSubsidy = platformDiscount;
  }

  const distributableFunds = doc.totalAmount + effectivePlatformSubsidy;
  const commissionAndEarningsSum = doc.platformCommission + doc.creatorEarnings;

  if (commissionAndEarningsSum > distributableFunds) {
    return new DomainInvariantError(
      `Accounting imbalance: platformCommission + creatorEarnings (${commissionAndEarningsSum}) exceeds distributable funds (${distributableFunds}) for funding mode "${doc.discountFundedBy}".`
    );
  }

  const unallocatedPassThrough = distributableFunds - commissionAndEarningsSum;
  const maxAllowedPassThrough = doc.deliveryCharges + doc.taxAmount;
  if (unallocatedPassThrough > maxAllowedPassThrough) {
    return new DomainInvariantError(
      `Accounting imbalance: unallocated funds (${unallocatedPassThrough}) exceed deliveryCharges + taxAmount (${maxAllowedPassThrough}).`
    );
  }

  return null;
}

/**
 * Validates item-level returns & refunds and keeps order/payment/refund statuses coherent.
 */
function evaluateReturnAndRefundInvariants(doc) {
  let computedItemsRefunded = 0;
  let allItemsReturned = (doc.cartItems || []).length > 0;

  for (const item of doc.cartItems || []) {
    const lineGross = item.priceAtPurchase * item.quantity;
    if (item.itemDiscount > lineGross) {
      return new DomainInvariantError('itemDiscount cannot exceed item gross price * quantity.');
    }
    if (item.returnedQuantity > item.quantity) {
      return new DomainInvariantError('returnedQuantity cannot exceed ordered quantity.');
    }
    if (item.refundedAmount > lineGross) {
      return new DomainInvariantError('refundedAmount cannot exceed item gross amount.');
    }
    if (item.returnedQuantity < item.quantity) {
      allItemsReturned = false;
    }
    if (
      item.returnedQuantity === item.quantity &&
      item.refundedAmount === 0 &&
      item.itemSubtotal > 0 &&
      doc.orderStatus !== 'Cancelled'
    ) {
      return new DomainInvariantError(`Fully returned item "${item.name}" must record a non-zero refundedAmount.`);
    }
    const expectedItemSubtotal = lineGross - item.itemDiscount + item.itemTax;
    if (item.itemSubtotal !== expectedItemSubtotal) {
      return new DomainInvariantError('itemSubtotal does not match priceAtPurchase * quantity - itemDiscount + itemTax.');
    }
    computedItemsRefunded += item.refundedAmount;
  }

  if (doc.refundAmount < 0 || doc.refundAmount > doc.totalAmount) {
    return new DomainInvariantError('refundAmount must be between 0 and totalAmount.');
  }

  if (computedItemsRefunded > doc.refundAmount) {
    return new DomainInvariantError('Sum of cartItems.refundedAmount cannot exceed order refundAmount.');
  }

  if (doc.refundAmount > 0 && doc.refundAmount < doc.totalAmount) {
    if (doc.paymentStatus !== 'PartiallyRefunded' && doc.paymentStatus !== 'Refunded') {
      return new DomainInvariantError(
        `Partial refund (${doc.refundAmount}) requires paymentStatus to be PartiallyRefunded or Refunded, got "${doc.paymentStatus}".`
      );
    }
  } else if (doc.refundAmount > 0 && doc.refundAmount === doc.totalAmount) {
    if (doc.paymentStatus !== 'Refunded') {
      return new DomainInvariantError(
        `Full refund (${doc.refundAmount}) requires paymentStatus to be Refunded, got "${doc.paymentStatus}".`
      );
    }
  }

  if ((doc.clawbackSettledAmount || 0) > (doc.clawbackAmount || 0)) {
    return new DomainInvariantError('clawbackSettledAmount cannot exceed clawbackAmount.');
  }

  if (allItemsReturned && doc.refundAmount === 0 && doc.orderStatus !== 'Cancelled') {
    return new DomainInvariantError('Cannot mark all items as returned without recording a refund or cancelling the order.');
  }

  return { computedItemsRefunded };
}

/**
 * Strict Financial, Accounting & Lifecycle Invariant Validator.
 */
function evaluateOrderInvariants(
  doc,
  isNewDoc,
  prevOrderStatus,
  prevPayoutStatus,
  prevPaymentStatus,
  prevRefundAmount,
  isFieldModified,
  prevClawbackAmount = 0
) {
  if (doc.parentOrderId && doc._id && String(doc.parentOrderId) === String(doc._id)) {
    return new DomainInvariantError('parentOrderId cannot reference the order itself.');
  }
  if (doc.isSplitChild && !doc.checkoutGroupId) {
    return new DomainInvariantError('Split child orders must belong to a valid checkoutGroupId.');
  }
  if (doc.isPrimaryChildOrder && !doc.checkoutGroupId) {
    return new DomainInvariantError('Primary child orders must specify checkoutGroupId.');
  }

  let computedSubtotal = 0;
  let computedItemsTax = 0;

  for (const item of doc.cartItems || []) {
    if (item.creatorId && doc.creatorId && String(item.creatorId) !== String(doc.creatorId)) {
      return new DomainInvariantError(`Cart item "${item.name}" creatorId does not match order creatorId.`);
    }
    computedSubtotal += item.itemSubtotal;
    computedItemsTax += item.itemTax;
  }

  if (doc.subtotal !== computedSubtotal) {
    return new DomainInvariantError('Order subtotal does not match sum of cartItems.itemSubtotal.');
  }

  if (doc.taxAmount < computedItemsTax) {
    return new DomainInvariantError('Order taxAmount cannot be less than sum of cartItems.itemTax.');
  }

  const paymentErr = evaluatePaymentMethodInvariants(doc, isNewDoc, prevPaymentStatus);
  if (paymentErr) {
    return paymentErr;
  }

  const fundingErr = evaluateFundingAndSettlementInvariants(doc);
  if (fundingErr) {
    return fundingErr;
  }

  if (doc.refundAmount < (prevRefundAmount || 0)) {
    return new DomainInvariantError('refundAmount cannot decrease once recorded.');
  }

  const refundCheck = evaluateReturnAndRefundInvariants(doc);
  if (refundCheck instanceof Error) {
    return refundCheck;
  }

  if (!isNewDoc) {
    if (prevOrderStatus && !ALLOWED_ORDER_TRANSITIONS[prevOrderStatus]?.has(doc.orderStatus)) {
      return new DomainInvariantError(`Invalid order status transition from ${prevOrderStatus} to ${doc.orderStatus}.`);
    }

    if (
      prevPaymentStatus &&
      doc.paymentStatus &&
      !ALLOWED_PAYMENT_TRANSITIONS[prevPaymentStatus]?.has(doc.paymentStatus)
    ) {
      return new DomainInvariantError(`Invalid payment status transition from ${prevPaymentStatus} to ${doc.paymentStatus}.`);
    }

    const wasSettledOrDelivered =
      prevOrderStatus === 'Delivered' || prevPayoutStatus === 'PaidOut';
    if (wasSettledOrDelivered) {
      for (const field of IMMUTABLE_POST_SETTLEMENT_FIELDS) {
        if (isFieldModified(field)) {
          return new DomainInvariantError(`Cannot modify financial field ${field} after delivery or payout.`);
        }
      }
      if (doc.isDeleted) {
        return new DomainInvariantError('Cannot soft-delete an order that has already been Delivered or PaidOut.');
      }
    }

    if (prevOrderStatus && prevOrderStatus !== doc.orderStatus && Array.isArray(doc.statusHistory)) {
      const lastEntry = doc.statusHistory[doc.statusHistory.length - 1];
      const alreadyRecorded =
        lastEntry &&
        lastEntry.previousStatus === prevOrderStatus &&
        lastEntry.status === doc.orderStatus;

      if (!alreadyRecorded) {
        doc.statusHistory.push({
          previousStatus: prevOrderStatus,
          status: doc.orderStatus,
          actorId: doc.$locals?.statusActorId || null,
          actorRole: doc.$locals?.statusActorRole || 'System',
          note: doc.$locals?.statusNote || `Order status changed from ${prevOrderStatus} to ${doc.orderStatus}`,
          changedAt: new Date()
        });
      }
    }
  }

  synchronizePostRefundSettlement(doc, prevRefundAmount || 0, prevClawbackAmount || 0);

  if (doc.orderStatus === 'Confirmed' && !doc.confirmedAt) {
    doc.confirmedAt = new Date();
  }
  if (doc.orderStatus === 'Dispatched' && !doc.dispatchedAt) {
    doc.dispatchedAt = new Date();
  }
  if (doc.orderStatus === 'Shipped' && !doc.shippedAt) {
    doc.shippedAt = new Date();
  }
  if (doc.orderStatus === 'Delivered') {
    if (!doc.deliveredAt) {
      doc.deliveredAt = new Date();
    }
    if (doc.paymentStatus === 'Paid' && doc.payoutStatus === 'Pending') {
      doc.payoutStatus = 'Eligible';
    }
  }
  if (doc.orderStatus === 'Cancelled') {
    if (prevOrderStatus === 'Delivered') {
      return new DomainInvariantError('Delivered orders cannot be cancelled; process a return and refund instead.');
    }
    if (!doc.cancelledAt) {
      doc.cancelledAt = new Date();
    }
    if (doc.payoutStatus !== 'PaidOut') {
      doc.payoutStatus = 'Cancelled';
    }
    if (
      doc.paymentStatus &&
      !['Paid', 'PartiallyRefunded', 'Refunded'].includes(doc.paymentStatus) &&
      ALLOWED_PAYMENT_TRANSITIONS[doc.paymentStatus]?.has('Cancelled')
    ) {
      doc.paymentStatus = 'Cancelled';
    }
  }

  if (!isNewDoc && prevPayoutStatus && doc.payoutStatus) {
    if (!ALLOWED_PAYOUT_TRANSITIONS[prevPayoutStatus]?.has(doc.payoutStatus)) {
      return new DomainInvariantError(`Invalid payout status transition from ${prevPayoutStatus} to ${doc.payoutStatus}.`);
    }
  }

  if (doc.isDeleted) {
    if (!doc.archivedAt) doc.archivedAt = new Date();
    if (!doc.deletedAt) doc.deletedAt = new Date();
  } else {
    doc.deletedAt = null;
    doc.deletedBy = null;
  }

  if (isNewDoc && Array.isArray(doc.statusHistory) && doc.statusHistory.length === 0) {
    doc.statusHistory.push({
      previousStatus: 'None',
      status: doc.orderStatus,
      actorId: doc.customerId,
      actorRole: 'Customer',
      note: 'Order created',
      changedAt: new Date()
    });
  }

  return null;
}

/**
 * 6. ORDER SCHEMA
 */
const orderSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    orderNumber: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 4,
      maxlength: 40
    },
    idempotencyKey: {
      type: String,
      trim: true,
      maxlength: 120,
      default: null
    },
    parentOrderId: {
      type: Schema.Types.ObjectId,
      ref: 'Order',
      default: null,
      index: true
    },
    checkoutGroupId: {
      type: String,
      trim: true,
      maxlength: 120,
      default: ''
    },
    isPrimaryChildOrder: {
      type: Boolean,
      default: false
    },
    isSplitChild: {
      type: Boolean,
      default: false
    },
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      required: true,
      index: true
    },
    customerId: {
      type: Schema.Types.ObjectId,
      ref: 'Customer',
      required: true,
      index: true
    },
    currency: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 3,
      maxlength: 3,
      default: 'PKR'
    },
    cartItems: {
      type: [orderItemSchema],
      required: true,
      validate: {
        validator: (items) => Array.isArray(items) && items.length > 0,
        message: 'Order must contain at least one item.'
      }
    },
    shippingAddress: {
      type: addressSnapshotSchema,
      required: true
    },
    appliedCoupon: {
      type: appliedCouponSchema,
      default: () => ({})
    },
    subtotal: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'subtotal must be a safe integer in minor units.'
      }
    },
    deliveryCharges: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'deliveryCharges must be a safe integer in minor units.'
      }
    },
    shippingPaidBy: {
      type: String,
      enum: ['Customer', 'Creator', 'Platform'],
      default: 'Customer'
    },
    taxAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'taxAmount must be a safe integer in minor units.'
      }
    },
    discountAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'discountAmount must be a safe integer in minor units.'
      }
    },
    discountFundedBy: {
      type: String,
      enum: ['Platform', 'Creator', 'Shared'],
      default: 'Platform'
    },
    commissionType: {
      type: String,
      enum: ['Percentage', 'Fixed'],
      default: 'Percentage'
    },
    commissionRate: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'commissionRate must be a safe integer (basis points for percentage or minor units for fixed).'
      }
    },
    platformCommission: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'platformCommission must be a safe integer in minor units.'
      }
    },
    creatorEarnings: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'creatorEarnings must be a safe integer in minor units.'
      }
    },
    netPlatformCommission: {
      type: Number,
      default: null,
      min: 0,
      validate: {
        validator: (val) => val === null || isSafeMinorInteger(val),
        message: 'netPlatformCommission must be a safe integer in minor units.'
      }
    },
    netCreatorEarnings: {
      type: Number,
      default: null,
      min: 0,
      validate: {
        validator: (val) => val === null || isSafeMinorInteger(val),
        message: 'netCreatorEarnings must be a safe integer in minor units.'
      }
    },
    clawbackAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'clawbackAmount must be a safe integer in minor units.'
      }
    },
    clawbackSettledAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'clawbackSettledAmount must be a safe integer in minor units.'
      }
    },
    totalAmount: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'totalAmount must be a safe integer in minor units.'
      }
    },
    refundAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundAmount must be a safe integer in minor units.'
      }
    },
    refundCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'refundCount must be a safe integer.'
      }
    },
    lastRefundReference: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    refundReferences: {
      type: [String],
      default: []
    },
    refundInProgress: {
      type: Boolean,
      default: false
    },
    refundLockToken: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    refundLockedAt: {
      type: Date,
      default: null
    },
    paymentMethod: {
      type: String,
      enum: PAYMENT_METHODS,
      required: true,
      default: 'COD'
    },
    paymentStatus: {
      type: String,
      enum: PAYMENT_STATUSES,
      required: true,
      default: 'Pending'
    },
    paymentReference: {
      type: String,
      trim: true,
      maxlength: 140,
      default: ''
    },
    paymentRetryCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'paymentRetryCount must be a safe integer.'
      }
    },
    payoutStatus: {
      type: String,
      enum: PAYOUT_STATUSES,
      required: true,
      default: 'Pending'
    },
    payoutBatchId: {
      type: Schema.Types.ObjectId,
      ref: 'PayoutBatch',
      default: null
    },
    orderStatus: {
      type: String,
      enum: ORDER_STATUSES,
      required: true,
      default: 'Pending'
    },
    statusHistory: {
      type: [statusHistorySchema],
      default: []
    },
    carrierName: {
      type: String,
      trim: true,
      maxlength: 100,
      default: ''
    },
    trackingNumber: {
      type: String,
      trim: true,
      maxlength: 100,
      default: ''
    },
    trackingUrl: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    cancelledBy: {
      type: String,
      enum: ['None', ...ACTOR_ROLES],
      default: 'None'
    },
    cancellationReason: {
      type: String,
      trim: true,
      maxlength: 300,
      default: ''
    },
    orderNotes: {
      type: String,
      trim: true,
      maxlength: 500,
      default: ''
    },
    confirmedAt: {
      type: Date,
      default: null
    },
    dispatchedAt: {
      type: Date,
      default: null
    },
    shippedAt: {
      type: Date,
      default: null
    },
    deliveredAt: {
      type: Date,
      default: null
    },
    cancelledAt: {
      type: Date,
      default: null
    },
    isDeleted: {
      type: Boolean,
      default: false,
      index: true
    },
    deletedAt: {
      type: Date,
      default: null
    },
    deletedBy: {
      type: Schema.Types.ObjectId,
      default: null
    },
    archivedAt: {
      type: Date,
      default: null
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

// Multi-tenant compound unique & lookup indexes
orderSchema.index({ tenantId: 1, orderNumber: 1 }, { unique: true });
orderSchema.index(
  { tenantId: 1, idempotencyKey: 1 },
  { unique: true, partialFilterExpression: { idempotencyKey: { $type: 'string', $gt: '' } } }
);
orderSchema.index({ tenantId: 1, isDeleted: 1, createdAt: 1, orderStatus: 1, paymentStatus: 1 });
orderSchema.index({ tenantId: 1, isDeleted: 1, customerId: 1, createdAt: -1 });
orderSchema.index({ tenantId: 1, isDeleted: 1, creatorId: 1, createdAt: -1, payoutStatus: 1 });
orderSchema.index({ tenantId: 1, parentOrderId: 1, orderStatus: 1 });
orderSchema.index({ tenantId: 1, checkoutGroupId: 1, createdAt: 1 });

/**
 * Enforces strict tenant and actor ownership checks before reads or mutations.
 */
orderSchema.statics.assertTenantAndOwnership = async function assertTenantAndOwnership({
  tenantId = 'default-tenant',
  orderId,
  actorId,
  actorRole,
  session = null
}) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  const q = this.findOne({ _id: orderId, tenantId: normalizedTenantId });
  if (session) q.session(session);
  const order = await q;

  if (!order) {
    throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
  }

  if (actorRole === 'Customer' && String(order.customerId) !== String(actorId)) {
    throw new DomainInvariantError('Customer does not own this order.', 'ORDER_OWNERSHIP_DENIED', 403);
  }
  if (actorRole === 'Creator' && String(order.creatorId) !== String(actorId)) {
    throw new DomainInvariantError('Creator does not own this order.', 'ORDER_OWNERSHIP_DENIED', 403);
  }

  return order;
};

/**
 * Normalized lookup helper by tenantId + orderNumber.
 */
orderSchema.statics.findByOrderNumber = function findByOrderNumber({
  tenantId = 'default-tenant',
  orderNumber,
  includeDeleted = false,
  session = null
}) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  const normalized = normalizeUpperCode(orderNumber);
  const query = this.findOne({ tenantId: normalizedTenantId, orderNumber: normalized });
  if (includeDeleted) {
    query.setOptions({ includeDeleted: true });
  }
  if (session) {
    query.session(session);
  }
  return query;
};

/**
 * Full end-to-end checkout workflow:
 * 1) Checks idempotencyKey & validates parentOrderId / checkoutGroupId if provided.
 * 2) Validates coupon eligibility (including Plan-Based Coupon Access) & computes discount when couponId is present.
 * 3) Atomically redeems coupon inside a transaction.
 * 4) Creates the Order, records initial SettlementLedger entries, and emits idempotent ORDER_CREATED / CREATOR_EARNINGS_PENDING notifications.
 */
orderSchema.statics.createOrderWithCouponCheckout = async function createOrderWithCouponCheckout({
  tenantId = 'default-tenant',
  orderData,
  creatorPlan = null,
  customerPlan = null,
  actorId = null,
  actorRole = 'Customer',
  session: externalSession = null
}) {
  const OrderModel = this;
  const CouponModel = mongoose.model('Coupon');
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  return runInTransaction(async (session) => {
    const normalizedIdem = orderData.idempotencyKey ? String(orderData.idempotencyKey).trim() : null;
    if (normalizedIdem) {
      const existingByIdemQuery = OrderModel.findOne({ tenantId: normalizedTenantId, idempotencyKey: normalizedIdem });
      if (session) existingByIdemQuery.session(session);
      const existingOrder = await existingByIdemQuery;
      if (existingOrder) {
        return { order: existingOrder, couponResult: null, idempotentReplay: true };
      }
    }

    const orderPayload = clonePreservingTypes(orderData);
    orderPayload.tenantId = normalizedTenantId;
    orderPayload.orderNumber = normalizeUpperCode(orderPayload.orderNumber);
    orderPayload.currency = normalizeUpperCode(orderPayload.currency || 'PKR');
    if (orderPayload.shippingAddress && !orderPayload.shippingAddress.country) {
      orderPayload.shippingAddress.country = 'PK';
    }
    if (normalizedIdem) {
      orderPayload.idempotencyKey = normalizedIdem;
    }

    if (orderPayload.parentOrderId) {
      const parentQuery = OrderModel.findOne({
        _id: orderPayload.parentOrderId,
        tenantId: normalizedTenantId
      });
      if (session) parentQuery.session(session);
      const parentOrder = await parentQuery;
      if (!parentOrder) {
        throw new DomainInvariantError('parentOrderId does not exist in this tenant.', 'INVALID_PARENT_ORDER', 422);
      }
      if (orderPayload.checkoutGroupId && parentOrder.checkoutGroupId && parentOrder.checkoutGroupId !== orderPayload.checkoutGroupId) {
        throw new DomainInvariantError('Child order checkoutGroupId must match parent order checkoutGroupId.', 'CHECKOUT_GROUP_MISMATCH', 422);
      }
    }

    const tempOrderId = new mongoose.Types.ObjectId();
    orderPayload._id = tempOrderId;

    let couponResult = null;
    const couponId = orderPayload.appliedCoupon?.couponId;
    if (couponId) {
      const eligibility = await CouponModel.evaluateEligibilityForOrder({
        tenantId: normalizedTenantId,
        couponId,
        customerId: orderPayload.customerId,
        creatorId: orderPayload.creatorId,
        creatorPlan,
        customerPlan,
        currency: orderPayload.currency,
        cartItems: orderPayload.cartItems || [],
        subtotal: orderPayload.subtotal || 0,
        session
      });

      if (!eligibility.eligible) {
        throw new DomainInvariantError(
          eligibility.reason || 'Coupon is not eligible for this order.',
          eligibility.code || 'COUPON_INELIGIBLE',
          422
        );
      }

      const discountMinor =
        typeof orderPayload.discountAmount === 'number' && orderPayload.discountAmount > 0
          ? orderPayload.discountAmount
          : eligibility.discountAmount;

      if (discountMinor > eligibility.discountAmount) {
        throw new DomainInvariantError(
          `Requested discountAmount (${discountMinor}) exceeds maximum eligible discount (${eligibility.discountAmount}).`,
          'COUPON_DISCOUNT_EXCEEDED',
          422
        );
      }

      const fundedBy = eligibility.coupon.fundedBy || orderPayload.discountFundedBy || 'Platform';
      let platformFunded = orderPayload.appliedCoupon?.platformFundedAmount ?? 0;
      let creatorFunded = orderPayload.appliedCoupon?.creatorFundedAmount ?? 0;

      if (platformFunded === 0 && creatorFunded === 0 && discountMinor > 0) {
        if (fundedBy === 'Platform') platformFunded = discountMinor;
        else if (fundedBy === 'Creator') creatorFunded = discountMinor;
        else {
          platformFunded = Math.floor(discountMinor / 2);
          creatorFunded = discountMinor - platformFunded;
        }
      }

      orderPayload.discountAmount = discountMinor;
      orderPayload.discountFundedBy = fundedBy;
      orderPayload.appliedCoupon = {
        ...orderPayload.appliedCoupon,
        couponId: eligibility.coupon._id,
        code: eligibility.coupon.code,
        scope: eligibility.coupon.scope,
        discountType: eligibility.coupon.discountType,
        discountValue: eligibility.coupon.discountValue,
        fundedBy,
        platformFundedAmount: platformFunded,
        creatorFundedAmount: creatorFunded
      };

      const extraOrderTax =
        (orderPayload.taxAmount || 0) -
        (orderPayload.cartItems || []).reduce((acc, i) => acc + (i.itemTax || 0), 0);
      orderPayload.totalAmount =
        (orderPayload.subtotal || 0) + (orderPayload.deliveryCharges || 0) + extraOrderTax - discountMinor;

      couponResult = await CouponModel.redeemAtomically({
        tenantId: normalizedTenantId,
        couponId: eligibility.coupon._id,
        customerId: orderPayload.customerId,
        orderId: tempOrderId,
        discountAmount: discountMinor,
        platformFundedAmount: platformFunded,
        creatorFundedAmount: creatorFunded,
        session
      });
    }

    const [createdOrder] = await OrderModel.create([orderPayload], session ? { session } : undefined);

    const baseKey = `order:${createdOrder._id.toString()}`;
    await LedgerModel.appendEntry({
      tenantId: normalizedTenantId,
      orderId: createdOrder._id,
      creatorId: createdOrder.creatorId,
      customerId: createdOrder.customerId,
      currency: createdOrder.currency,
      entryType: 'ORDER_GROSS_CHARGE',
      direction: 'CREDIT',
      amountMinor: createdOrder.totalAmount,
      idempotencyKey: `${baseKey}:gross`,
      referenceId: createdOrder.orderNumber,
      note: `Order ${createdOrder.orderNumber} total charge (${createdOrder.paymentMethod})`,
      actorId,
      actorRole,
      session
    });

    const subsidyMinor =
      createdOrder.discountFundedBy === 'Platform'
        ? createdOrder.discountAmount || 0
        : createdOrder.discountFundedBy === 'Shared'
          ? createdOrder.appliedCoupon?.platformFundedAmount || 0
          : 0;

    if (subsidyMinor > 0) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: createdOrder._id,
        creatorId: createdOrder.creatorId,
        customerId: createdOrder.customerId,
        currency: createdOrder.currency,
        entryType: 'PLATFORM_SUBSIDY',
        direction: 'CREDIT',
        amountMinor: subsidyMinor,
        idempotencyKey: `${baseKey}:subsidy`,
        referenceId: createdOrder.orderNumber,
        note: `Platform coupon subsidy (${createdOrder.discountFundedBy})`,
        actorId,
        actorRole,
        session
      });
    }

    if (createdOrder.platformCommission > 0) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: createdOrder._id,
        creatorId: createdOrder.creatorId,
        customerId: createdOrder.customerId,
        currency: createdOrder.currency,
        entryType: 'PLATFORM_COMMISSION',
        direction: 'CREDIT',
        amountMinor: createdOrder.platformCommission,
        idempotencyKey: `${baseKey}:commission`,
        referenceId: createdOrder.orderNumber,
        note: 'Platform commission allocation',
        actorId,
        actorRole,
        session
      });
    }

    if (createdOrder.creatorEarnings > 0) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: createdOrder._id,
        creatorId: createdOrder.creatorId,
        customerId: createdOrder.customerId,
        currency: createdOrder.currency,
        entryType: 'CREATOR_EARNING',
        direction: 'CREDIT',
        amountMinor: createdOrder.creatorEarnings,
        idempotencyKey: `${baseKey}:creator-earning`,
        referenceId: createdOrder.orderNumber,
        note: 'Creator gross earnings allocation',
        actorId,
        actorRole,
        session
      });
    }

    await emitOrderLifecycleNotifications({
      order: createdOrder,
      prevOrderStatus: null,
      prevPaymentStatus: null,
      prevPayoutStatus: null,
      prevRefundAmount: 0,
      session
    });

    return { order: createdOrder, couponResult, idempotentReplay: false };
  }, externalSession);
};

/**
 * Transitions order lifecycle status (Confirmed, Dispatched, Shipped, Delivered)
 * and emits idempotent customer & creator notifications inside the same transaction.
 */
orderSchema.statics.transitionOrderStatus = async function transitionOrderStatus({
  tenantId = 'default-tenant',
  orderId,
  nextStatus,
  carrierName = '',
  trackingNumber = '',
  trackingUrl = '',
  actorId = null,
  actorRole = 'System',
  note = '',
  session: externalSession = null
}) {
  const OrderModel = this;
  const normalizedTenantId = normalizeTenantId(tenantId);

  return runInTransaction(async (session) => {
    const query = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) query.session(session);
    const order = await query;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }

    const prevOrderStatus = order.orderStatus;
    const prevPaymentStatus = order.paymentStatus;
    const prevPayoutStatus = order.payoutStatus;
    const prevRefundAmount = order.refundAmount || 0;

    order.$locals.statusActorId = actorId;
    order.$locals.statusActorRole = actorRole;
    order.$locals.statusNote = note || `Order status updated to ${nextStatus}`;

    order.orderStatus = nextStatus;
    if (carrierName) order.carrierName = String(carrierName).trim();
    if (trackingNumber) order.trackingNumber = String(trackingNumber).trim();
    if (trackingUrl) order.trackingUrl = String(trackingUrl).trim();

    const savedOrder = await order.save(session ? { session } : undefined);

    await emitOrderLifecycleNotifications({
      order: savedOrder,
      prevOrderStatus,
      prevPaymentStatus,
      prevPayoutStatus,
      prevRefundAmount,
      session
    });

    return savedOrder;
  }, externalSession);
};

/**
 * Updates payment status (e.g. from JazzCash, EasyPaisa, COD, Card, Wallet callbacks),
 * reconciles coupon redemptions on failure/cancellation, and emits idempotent notifications.
 */
orderSchema.statics.updatePaymentStatusAndReconcile = async function updatePaymentStatusAndReconcile({
  tenantId = 'default-tenant',
  orderId,
  paymentStatus,
  paymentReference = '',
  actorId = null,
  actorRole = 'System',
  note = '',
  session: externalSession = null
}) {
  const OrderModel = this;
  const CouponModel = mongoose.model('Coupon');
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  return runInTransaction(async (session) => {
    const query = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) query.session(session);
    const order = await query;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }

    const prevOrderStatus = order.orderStatus;
    const prevPaymentStatus = order.paymentStatus;
    const prevPayoutStatus = order.payoutStatus;
    const prevRefundAmount = order.refundAmount || 0;

    order.$locals.statusActorId = actorId;
    order.$locals.statusActorRole = actorRole;
    order.$locals.statusNote = note || `Payment status updated to ${paymentStatus}`;

    order.paymentStatus = paymentStatus;
    if (paymentReference) {
      order.paymentReference = String(paymentReference).trim();
    }

    const savedOrder = await order.save(session ? { session } : undefined);

    const reversedLog = await CouponModel.reconcileForOrderLifecycle({
      tenantId: normalizedTenantId,
      couponId: savedOrder.appliedCoupon?.couponId || null,
      orderId: savedOrder._id,
      orderStatus: savedOrder.orderStatus,
      paymentStatus: savedOrder.paymentStatus,
      session
    });

    if (reversedLog) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: savedOrder._id,
        creatorId: savedOrder.creatorId,
        customerId: savedOrder.customerId,
        currency: savedOrder.currency,
        entryType: 'COUPON_REVERSAL_NOTE',
        direction: 'MEMO',
        amountMinor: reversedLog.discountAmount || 0,
        idempotencyKey: `coupon-rev:${savedOrder._id.toString()}:${reversedLog._id.toString()}`,
        referenceId: savedOrder.orderNumber,
        note: `Coupon ${reversedLog.code} reversed due to paymentStatus=${savedOrder.paymentStatus}`,
        actorId,
        actorRole,
        session
      });
    }

    await emitOrderLifecycleNotifications({
      order: savedOrder,
      prevOrderStatus,
      prevPaymentStatus,
      prevPayoutStatus,
      prevRefundAmount,
      session
    });

    return { order: savedOrder, reversedLog };
  }, externalSession);
};

/**
 * Idempotent gateway/COD webhook reconciliation for JazzCash, EasyPaisa, COD, Card, Wallet, and Split flows.
 * Verifies optional HMAC signature, prevents duplicate event replay, reconciles amounts, and emits notifications once.
 */
orderSchema.statics.reconcilePaymentCallback = async function reconcilePaymentCallback({
  tenantId = 'default-tenant',
  provider,
  gatewayEventId,
  orderId = null,
  orderNumber = null,
  paymentStatus,
  paymentReference = '',
  amountMinor = null,
  autoConfirmOnPaid = false,
  rawPayload = null,
  signature = null,
  webhookSecret = null,
  actorId = null,
  actorRole = 'System',
  note = '',
  session: externalSession = null
}) {
  const OrderModel = this;
  const WebhookLogModel = mongoose.model('PaymentWebhookLog');
  const CouponModel = mongoose.model('Coupon');
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  const normalizedProvider = normalizeUpperCode(provider);
  const eventId = gatewayEventId ? String(gatewayEventId).trim() : '';
  if (!eventId) {
    throw new DomainInvariantError('gatewayEventId is required for idempotent payment reconciliation.', 'MISSING_EVENT_ID', 400);
  }

  if (webhookSecret && !verifyWebhookSignature({ payload: rawPayload, signature, secret: webhookSecret })) {
    throw new DomainInvariantError('Invalid webhook signature.', 'INVALID_WEBHOOK_SIGNATURE', 401);
  }

  return runInTransaction(async (session) => {
    const existingLogQuery = WebhookLogModel.findOne({
      tenantId: normalizedTenantId,
      provider: normalizedProvider,
      gatewayEventId: eventId
    });
    if (session) existingLogQuery.session(session);
    const existingLog = await existingLogQuery;

    if (existingLog) {
      const orderQuery = OrderModel.findOne({ _id: existingLog.orderId, tenantId: normalizedTenantId });
      if (session) orderQuery.session(session);
      const existingOrder = await orderQuery;
      return {
        order: existingOrder,
        webhookLog: existingLog,
        reversedLog: null,
        idempotentReplay: true
      };
    }

    let order = null;
    if (orderId) {
      const q = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
      if (session) q.session(session);
      order = await q;
    } else if (orderNumber) {
      order = await OrderModel.findByOrderNumber({ tenantId: normalizedTenantId, orderNumber, session });
    }

    if (!order) {
      throw new DomainInvariantError('Target order not found for payment callback.', 'ORDER_NOT_FOUND', 404);
    }

    if (amountMinor !== null && amountMinor !== undefined) {
      if (!isSafeMinorInteger(amountMinor) || amountMinor !== order.totalAmount) {
        throw new DomainInvariantError(
          `Callback amountMinor (${amountMinor}) does not match order totalAmount (${order.totalAmount}).`,
          'PAYMENT_AMOUNT_MISMATCH',
          422
        );
      }
    }

    let createdLog;
    try {
      const [insertedLog] = await WebhookLogModel.create(
        [
          {
            tenantId: normalizedTenantId,
            targetType: 'ORDER',
            provider: normalizedProvider,
            gatewayEventId: eventId,
            orderId: order._id,
            paymentStatus,
            paymentReference: paymentReference ? String(paymentReference).trim() : order.paymentReference,
            amountMinor: amountMinor ?? order.totalAmount,
            signatureVerified: true,
            processedAt: new Date()
          }
        ],
        session ? { session } : undefined
      );
      createdLog = insertedLog;
    } catch (err) {
      if (err && err.code === 11000) {
        const dupLogQuery = WebhookLogModel.findOne({
          tenantId: normalizedTenantId,
          provider: normalizedProvider,
          gatewayEventId: eventId
        });
        if (session) dupLogQuery.session(session);
        const dupLog = await dupLogQuery;
        const dupOrderQuery = OrderModel.findOne({ _id: dupLog?.orderId || order._id, tenantId: normalizedTenantId });
        if (session) dupOrderQuery.session(session);
        const dupOrder = await dupOrderQuery;
        return {
          order: dupOrder,
          webhookLog: dupLog,
          reversedLog: null,
          idempotentReplay: true
        };
      }
      throw err;
    }

    const prevOrderStatus = order.orderStatus;
    const prevPaymentStatus = order.paymentStatus;
    const prevPayoutStatus = order.payoutStatus;
    const prevRefundAmount = order.refundAmount || 0;

    order.$locals.statusActorId = actorId;
    order.$locals.statusActorRole = actorRole;
    order.$locals.statusNote =
      note || `${normalizedProvider} webhook (${eventId}) set paymentStatus=${paymentStatus}`;

    order.paymentStatus = paymentStatus;
    if (paymentReference) {
      order.paymentReference = String(paymentReference).trim();
    }

    if (autoConfirmOnPaid && paymentStatus === 'Paid' && order.orderStatus === 'Pending') {
      order.orderStatus = 'Confirmed';
    }

    const savedOrder = await order.save(session ? { session } : undefined);

    const reversedLog = await CouponModel.reconcileForOrderLifecycle({
      tenantId: normalizedTenantId,
      couponId: savedOrder.appliedCoupon?.couponId || null,
      orderId: savedOrder._id,
      orderStatus: savedOrder.orderStatus,
      paymentStatus: savedOrder.paymentStatus,
      session
    });

    if (reversedLog) {
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: savedOrder._id,
        creatorId: savedOrder.creatorId,
        customerId: savedOrder.customerId,
        currency: savedOrder.currency,
        entryType: 'COUPON_REVERSAL_NOTE',
        direction: 'MEMO',
        amountMinor: reversedLog.discountAmount || 0,
        idempotencyKey: `coupon-rev:${savedOrder._id.toString()}:${reversedLog._id.toString()}`,
        referenceId: paymentReference || savedOrder.orderNumber,
        note: `Coupon ${reversedLog.code} reversed via ${normalizedProvider} webhook (${eventId})`,
        actorId,
        actorRole,
        session
      });
    }

    await emitOrderLifecycleNotifications({
      order: savedOrder,
      prevOrderStatus,
      prevPaymentStatus,
      prevPayoutStatus,
      prevRefundAmount,
      session
    });

    return {
      order: savedOrder,
      webhookLog: createdLog,
      reversedLog,
      idempotentReplay: false
    };
  }, externalSession);
};

/**
 * Cancels an order and atomically reverses any applied coupon redemption so quotas are restored,
 * recording ledger entries and emitting idempotent ORDER_CANCELLED notification.
 */
orderSchema.statics.cancelAndReverseCoupon = async function cancelAndReverseCoupon({
  tenantId = 'default-tenant',
  orderId,
  actorId = null,
  actorRole = 'System',
  reason = 'Order cancelled',
  session: externalSession = null
}) {
  const OrderModel = this;
  const CouponModel = mongoose.model('Coupon');
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  return runInTransaction(async (session) => {
    const query = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) query.session(session);
    const order = await query;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }

    const prevOrderStatus = order.orderStatus;
    const prevPaymentStatus = order.paymentStatus;
    const prevPayoutStatus = order.payoutStatus;
    const prevRefundAmount = order.refundAmount || 0;

    order.$locals.statusActorId = actorId;
    order.$locals.statusActorRole = actorRole;
    order.$locals.statusNote = reason;

    if (order.orderStatus !== 'Cancelled') {
      order.orderStatus = 'Cancelled';
      order.cancelledBy = actorRole;
      order.cancellationReason = reason;
      await order.save(session ? { session } : undefined);
    }

    let reversedLog = null;
    if (order.appliedCoupon?.couponId) {
      reversedLog = await CouponModel.reverseRedemption({
        tenantId: normalizedTenantId,
        couponId: order.appliedCoupon.couponId,
        orderId: order._id,
        reason,
        session
      });

      if (reversedLog) {
        await LedgerModel.appendEntry({
          tenantId: normalizedTenantId,
          orderId: order._id,
          creatorId: order.creatorId,
          customerId: order.customerId,
          currency: order.currency,
          entryType: 'COUPON_REVERSAL_NOTE',
          direction: 'MEMO',
          amountMinor: reversedLog.discountAmount || 0,
          idempotencyKey: `coupon-rev:${order._id.toString()}:${reversedLog._id.toString()}`,
          referenceId: order.orderNumber,
          note: `Coupon ${reversedLog.code} reversed: ${reason}`,
          actorId,
          actorRole,
          session
        });
      }
    }

    await emitOrderLifecycleNotifications({
      order,
      prevOrderStatus,
      prevPaymentStatus,
      prevPayoutStatus,
      prevRefundAmount,
      session
    });

    return { order, reversedLog };
  }, externalSession);
};

/**
 * Emits an idempotent REFUND_REQUESTED notification before refund approval/settlement.
 */
orderSchema.statics.requestRefundNotification = async function requestRefundNotification({
  tenantId = 'default-tenant',
  orderId,
  reason = '',
  session: externalSession = null
}) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  return runInTransaction(async (session) => {
    const q = this.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) q.session(session);
    const order = await q;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }
    await emitOrderLifecycleNotifications({
      order,
      prevOrderStatus: order.orderStatus,
      prevPaymentStatus: order.paymentStatus,
      prevPayoutStatus: order.payoutStatus,
      prevRefundAmount: order.refundAmount || 0,
      refundRequested: true,
      session
    });
    return { order, reason };
  }, externalSession);
};

/**
 * End-to-end item return, refund, post-refund settlement recalculation, coupon reconciliation,
 * clawback ledger recording, and idempotent refund/hold notifications.
 */
orderSchema.statics.recordRefundAndClawback = async function recordRefundAndClawback({
  tenantId = 'default-tenant',
  orderId,
  additionalRefundAmount,
  itemReturns = [],
  paymentStatus = null,
  refundReference = '',
  actorId = null,
  actorRole = 'Admin',
  note = 'Refund processed',
  session: externalSession = null
}) {
  const OrderModel = this;
  const CouponModel = mongoose.model('Coupon');
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  if (!isSafeMinorInteger(additionalRefundAmount) || additionalRefundAmount <= 0) {
    throw new DomainInvariantError('additionalRefundAmount must be a positive safe integer in minor units.');
  }
  if (!refundReference || String(refundReference).trim().length < 3) {
    throw new DomainInvariantError('refundReference is required for audit & duplicate-refund protection.', 'MISSING_REFUND_REFERENCE', 422);
  }

  return runInTransaction(async (session) => {
    const query = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) query.session(session);
    const order = await query;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }

    const trimmedRef = String(refundReference).trim();
    const existingRefundRefs = Array.isArray(order.refundReferences) ? order.refundReferences : [];
    if (
      (order.lastRefundReference && order.lastRefundReference === trimmedRef) ||
      existingRefundRefs.includes(trimmedRef)
    ) {
      return { order, ledgerEntries: [], idempotentReplay: true };
    }
    const existingLedgerRefundQ = LedgerModel.findOne({
      tenantId: normalizedTenantId,
      orderId: order._id,
      idempotencyKey: `refund:${order._id.toString()}:${trimmedRef}:customer-refund`
    });
    if (session) existingLedgerRefundQ.session(session);
    const existingLedgerRefund = await existingLedgerRefundQ;
    if (existingLedgerRefund) {
      return { order, ledgerEntries: [existingLedgerRefund], idempotentReplay: true };
    }

    const prevOrderStatus = order.orderStatus;
    const prevPaymentStatus = order.paymentStatus;
    const prevPayoutStatus = order.payoutStatus;
    const prevRefundAmount = order.refundAmount || 0;
    const prevClawback = order.clawbackAmount || 0;
    const prevNetCommission = order.netPlatformCommission ?? order.platformCommission;
    const prevNetEarnings = order.netCreatorEarnings ?? order.creatorEarnings;

    for (const ret of itemReturns) {
      const idx = Number(ret.itemIndex);
      if (!Number.isInteger(idx) || idx < 0 || idx >= order.cartItems.length) {
        throw new DomainInvariantError(`Invalid cart item index ${ret.itemIndex} for refund.`);
      }
      const targetItem = order.cartItems[idx];
      if (typeof ret.addReturnedQuantity === 'number') {
        targetItem.returnedQuantity += ret.addReturnedQuantity;
      } else if (typeof ret.returnedQuantity === 'number') {
        targetItem.returnedQuantity = ret.returnedQuantity;
      }

      if (typeof ret.addRefundedAmount === 'number') {
        targetItem.refundedAmount += ret.addRefundedAmount;
      } else if (typeof ret.refundedAmount === 'number') {
        targetItem.refundedAmount = ret.refundedAmount;
      }
    }

    const nextRefundTotal = prevRefundAmount + additionalRefundAmount;
    if (nextRefundTotal > order.totalAmount) {
      throw new DomainInvariantError('Cumulative refundAmount cannot exceed order totalAmount.');
    }

    order.refundAmount = nextRefundTotal;
    order.refundCount = (order.refundCount || 0) + 1;
    order.lastRefundReference = trimmedRef;
    if (!Array.isArray(order.refundReferences)) {
      order.refundReferences = [];
    }
    if (!order.refundReferences.includes(trimmedRef)) {
      order.refundReferences.push(trimmedRef);
    }

    if (paymentStatus) {
      order.paymentStatus = paymentStatus;
    } else if (nextRefundTotal === order.totalAmount) {
      order.paymentStatus = 'Refunded';
    } else if (order.paymentStatus === 'Paid' || order.paymentStatus === 'Authorized' || order.paymentStatus === 'PartiallyRefunded') {
      order.paymentStatus = 'PartiallyRefunded';
    }

    order.$locals.statusActorId = actorId;
    order.$locals.statusActorRole = actorRole;
    order.$locals.statusNote = note;

    const savedOrder = await order.save(session ? { session } : undefined);

    const refundSeqKey = `refund:${savedOrder._id.toString()}:${trimmedRef}`;
    const ledgerEntries = [];

    ledgerEntries.push(
      await LedgerModel.appendEntry({
        tenantId: normalizedTenantId,
        orderId: savedOrder._id,
        creatorId: savedOrder.creatorId,
        customerId: savedOrder.customerId,
        currency: savedOrder.currency,
        entryType: 'REFUND_ISSUED',
        direction: 'DEBIT',
        amountMinor: additionalRefundAmount,
        idempotencyKey: `${refundSeqKey}:customer-refund`,
        referenceId: trimmedRef,
        note,
        actorId,
        actorRole,
        session
      })
    );

    const commissionDelta = Math.max(0, prevNetCommission - (savedOrder.netPlatformCommission ?? savedOrder.platformCommission));
    if (commissionDelta > 0) {
      ledgerEntries.push(
        await LedgerModel.appendEntry({
          tenantId: normalizedTenantId,
          orderId: savedOrder._id,
          creatorId: savedOrder.creatorId,
          customerId: savedOrder.customerId,
          currency: savedOrder.currency,
          entryType: 'COMMISSION_ADJUSTMENT',
          direction: 'DEBIT',
          amountMinor: commissionDelta,
          idempotencyKey: `${refundSeqKey}:commission-adj`,
          referenceId: trimmedRef,
          note: `Platform commission adjustment on refund (${note})`,
          actorId,
          actorRole,
          session
        })
      );
    }

    const earningDelta = Math.max(0, prevNetEarnings - (savedOrder.netCreatorEarnings ?? savedOrder.creatorEarnings));
    if (earningDelta > 0) {
      ledgerEntries.push(
        await LedgerModel.appendEntry({
          tenantId: normalizedTenantId,
          orderId: savedOrder._id,
          creatorId: savedOrder.creatorId,
          customerId: savedOrder.customerId,
          currency: savedOrder.currency,
          entryType: 'EARNING_ADJUSTMENT',
          direction: 'DEBIT',
          amountMinor: earningDelta,
          idempotencyKey: `${refundSeqKey}:earning-adj`,
          referenceId: trimmedRef,
          note: `Creator net earning reduction on refund (${note})`,
          actorId,
          actorRole,
          session
        })
      );
    }

    const newClawbackIncremental = Math.max(0, (savedOrder.clawbackAmount || 0) - prevClawback);
    if (newClawbackIncremental > 0) {
      ledgerEntries.push(
        await LedgerModel.appendEntry({
          tenantId: normalizedTenantId,
          orderId: savedOrder._id,
          creatorId: savedOrder.creatorId,
          customerId: savedOrder.customerId,
          currency: savedOrder.currency,
          entryType: 'CLAWBACK_DUE',
          direction: 'DEBIT',
          amountMinor: newClawbackIncremental,
          idempotencyKey: `${refundSeqKey}:clawback-due`,
          referenceId: trimmedRef,
          note: `Post-payout clawback due from creator (${note})`,
          actorId,
          actorRole,
          session
        })
      );
    } else if (savedOrder.payoutStatus === 'OnHold' && additionalRefundAmount > 0) {
      ledgerEntries.push(
        await LedgerModel.appendEntry({
          tenantId: normalizedTenantId,
          orderId: savedOrder._id,
          creatorId: savedOrder.creatorId,
          customerId: savedOrder.customerId,
          currency: savedOrder.currency,
          entryType: 'PAYOUT_HOLD',
          direction: 'MEMO',
          amountMinor: additionalRefundAmount,
          idempotencyKey: `${refundSeqKey}:payout-hold`,
          referenceId: trimmedRef,
          note: `Payout placed OnHold due to refund (${note})`,
          actorId,
          actorRole,
          session
        })
      );
    }

    if (savedOrder.appliedCoupon?.couponId) {
      const couponReconcileLog = await CouponModel.reconcileCouponOnRefund({
        tenantId: normalizedTenantId,
        couponId: savedOrder.appliedCoupon.couponId,
        orderId: savedOrder._id,
        refundAmount: savedOrder.refundAmount,
        totalAmount: savedOrder.totalAmount,
        reason: note,
        session
      });

      if (couponReconcileLog) {
        ledgerEntries.push(
          await LedgerModel.appendEntry({
            tenantId: normalizedTenantId,
            orderId: savedOrder._id,
            creatorId: savedOrder.creatorId,
            customerId: savedOrder.customerId,
            currency: savedOrder.currency,
            entryType: 'COUPON_REVERSAL_NOTE',
            direction: 'MEMO',
            amountMinor: couponReconcileLog.refundedDiscountAmount || couponReconcileLog.discountAmount || 0,
            idempotencyKey: `${refundSeqKey}:coupon-reconcile`,
            referenceId: trimmedRef,
            note: `Coupon ${couponReconcileLog.code} reconciled with refund (${couponReconcileLog.status})`,
            actorId,
            actorRole,
            session
          })
        );
      }
    }

    await emitOrderLifecycleNotifications({
      order: savedOrder,
      prevOrderStatus,
      prevPaymentStatus,
      prevPayoutStatus,
      prevRefundAmount,
      session
    });

    return { order: savedOrder, ledgerEntries, idempotentReplay: false };
  }, externalSession);
};

/**
 * Settles an outstanding clawback amount (via wallet deduction, next payout offset, or external recovery)
 * and records a CLAWBACK_SETTLED ledger entry.
 */
orderSchema.statics.settleClawback = async function settleClawback({
  tenantId = 'default-tenant',
  orderId,
  settleAmountMinor,
  settlementReference = '',
  actorId = null,
  actorRole = 'Admin',
  note = 'Clawback recovered',
  session: externalSession = null
}) {
  const OrderModel = this;
  const LedgerModel = mongoose.model('SettlementLedger');
  const normalizedTenantId = normalizeTenantId(tenantId);

  if (!isSafeMinorInteger(settleAmountMinor) || settleAmountMinor <= 0) {
    throw new DomainInvariantError('settleAmountMinor must be a positive safe integer in minor units.');
  }

  return runInTransaction(async (session) => {
    const query = OrderModel.findOne({ _id: orderId, tenantId: normalizedTenantId });
    if (session) query.session(session);
    const order = await query;
    if (!order) {
      throw new DomainInvariantError('Order not found for this tenant.', 'ORDER_NOT_FOUND', 404);
    }

    const remainingClawback = (order.clawbackAmount || 0) - (order.clawbackSettledAmount || 0);
    if (settleAmountMinor > remainingClawback) {
      throw new DomainInvariantError(
        `settleAmountMinor (${settleAmountMinor}) exceeds remaining clawback (${remainingClawback}).`
      );
    }

    order.clawbackSettledAmount = (order.clawbackSettledAmount || 0) + settleAmountMinor;
    const savedOrder = await order.save(session ? { session } : undefined);

    const ledgerEntry = await LedgerModel.appendEntry({
      tenantId: normalizedTenantId,
      orderId: savedOrder._id,
      creatorId: savedOrder.creatorId,
      customerId: savedOrder.customerId,
      currency: savedOrder.currency,
      entryType: 'CLAWBACK_SETTLED',
      direction: 'CREDIT',
      amountMinor: settleAmountMinor,
      idempotencyKey: `clawback-settle:${savedOrder._id.toString()}:${savedOrder.clawbackSettledAmount}`,
      referenceId: settlementReference || savedOrder.orderNumber,
      note,
      actorId,
      actorRole,
      session
    });

    return {
      order: savedOrder,
      ledgerEntry,
      remainingClawback: (savedOrder.clawbackAmount || 0) - (savedOrder.clawbackSettledAmount || 0)
    };
  }, externalSession);
};

/**
 * Soft-Delete Query Middleware:
 * Automatically excludes soft-deleted documents on find/findOne/countDocuments/distinct/aggregate
 * unless caller passes `{ includeDeleted: true }` or `{ onlyDeleted: true }` in query options
 * or explicitly specifies `isDeleted` in the filter.
 */
function applySoftDeleteFilter(queryObj) {
  const opts = queryObj.getOptions ? queryObj.getOptions() : {};
  const filter = queryObj.getFilter ? queryObj.getFilter() : {};

  if (opts.onlyDeleted) {
    queryObj.where({ isDeleted: true });
    return;
  }
  if (opts.includeDeleted || Object.prototype.hasOwnProperty.call(filter, 'isDeleted')) {
    return;
  }
  queryObj.where({ isDeleted: { $ne: true } });
}

function applySoftDeleteToPipelineStages(stages, matchFilter) {
  if (!Array.isArray(stages)) return;
  const firstStage = stages[0];
  const alreadyFiltered =
    firstStage &&
    firstStage.$match &&
    Object.prototype.hasOwnProperty.call(firstStage.$match, 'isDeleted');

  if (!alreadyFiltered) {
    stages.unshift({ $match: { isDeleted: matchFilter } });
  }

  for (const stage of stages) {
    if (stage && stage.$facet && typeof stage.$facet === 'object') {
      for (const branchStages of Object.values(stage.$facet)) {
        if (Array.isArray(branchStages)) {
          applySoftDeleteToPipelineStages(branchStages, matchFilter);
        }
      }
    }
  }
}

orderSchema.pre(['find', 'findOne', 'countDocuments', 'distinct'], function onOrderReadQuery(next) {
  applySoftDeleteFilter(this);
  next();
});

orderSchema.pre('aggregate', function onOrderAggregate(next) {
  const opts = this.options || {};
  if (opts.includeDeleted) {
    return next();
  }
  const matchFilter = opts.onlyDeleted ? true : { $ne: true };
  applySoftDeleteToPipelineStages(this.pipeline(), matchFilter);
  return next();
});

// Soft-delete & validated restore instance helpers
orderSchema.methods.softDelete = async function softDelete(actorId = null, reason = '') {
  if (this.orderStatus === 'Delivered' || this.payoutStatus === 'PaidOut') {
    throw new DomainInvariantError('Cannot soft-delete an order that has already been Delivered or PaidOut.');
  }
  this.isDeleted = true;
  this.deletedAt = new Date();
  this.deletedBy = actorId;
  if (reason) {
    this.orderNotes = this.orderNotes ? `${this.orderNotes} | Archived: ${reason}` : `Archived: ${reason}`;
  }
  return this.save();
};

orderSchema.methods.restore = async function restore() {
  if (!this.isDeleted) {
    return this;
  }
  const conflict = await this.constructor.findOne({
    tenantId: this.tenantId,
    orderNumber: this.orderNumber,
    _id: { $ne: this._id },
    isDeleted: { $ne: true }
  });
  if (conflict) {
    throw new DomainInvariantError(
      `Cannot restore order ${this.orderNumber} because an active order with the same number already exists.`,
      'RESTORE_ORDER_NUMBER_CONFLICT',
      409
    );
  }
  this.isDeleted = false;
  this.deletedAt = null;
  this.deletedBy = null;
  return this.save();
};

orderSchema.pre('validate', function onOrderValidate(next) {
  this.tenantId = normalizeTenantId(this.tenantId);

  const err = evaluateOrderInvariants(
    this,
    this.isNew,
    this.$locals.previousOrderStatus,
    this.$locals.previousPayoutStatus,
    this.$locals.previousPaymentStatus,
    this.$locals.previousRefundAmount,
    (field) => this.isModified(field),
    this.$locals.previousClawbackAmount || 0
  );
  return next(err || undefined);
});

// Prevent bulk updates from bypassing financial, operator, and state machine invariants
orderSchema.pre('updateMany', function onOrderUpdateMany(next) {
  const update = this.getUpdate() || {};
  const { modifiedPaths, error } = parseAndValidateUpdateOperators(update, null, true);
  if (error) {
    return next(error);
  }
  for (const field of modifiedPaths) {
    if (PROTECTED_BULK_UPDATE_FIELDS.has(field)) {
      return next(
        new DomainInvariantError(
          `Bulk updateMany is forbidden on protected order field "${field}". Update orders individually.`
        )
      );
    }
  }
  return next();
});

orderSchema.pre(['findOneAndUpdate', 'updateOne'], async function onOrderQueryUpdate(next) {
  try {
    applySoftDeleteFilter(this);
    const update = this.getUpdate() || {};
    const query = this.getQuery();
    const existing = await this.model.findOne(query).setOptions({ includeDeleted: true }).lean();
    if (!existing) {
      if (this.options?.throwOnLockConflict) {
        return next(new OptimisticLockError());
      }
      return next();
    }

    const { setUpdates, unsetPaths, modifiedPaths, error } = parseAndValidateUpdateOperators(
      update,
      existing,
      false
    );
    if (error) {
      return next(error);
    }

    const merged = clonePreservingTypes(existing);

    for (const [pathKey, val] of Object.entries(setUpdates)) {
      setNestedPath(merged, pathKey, val);
    }
    for (const pathKey of unsetPaths) {
      deleteNestedPath(merged, pathKey);
    }

    const ctx = this.options?.context || {};
    merged.$locals = {
      statusActorId: ctx.actorId || null,
      statusActorRole: ctx.actorRole || 'System',
      statusNote: ctx.note || ''
    };

    const err = evaluateOrderInvariants(
      merged,
      false,
      existing.orderStatus,
      existing.payoutStatus,
      existing.paymentStatus,
      existing.refundAmount || 0,
      (field) => modifiedPaths.has(field),
      existing.clawbackAmount || 0
    );

    if (err) {
      return next(err);
    }

    const setTarget = update.$set && typeof update.$set === 'object' ? update.$set : (update.$set = {});
    for (const [pathKey, val] of Object.entries(setUpdates)) {
      setTarget[pathKey] = val;
    }

    for (const numOp of ['$inc', '$mul', '$min', '$max']) {
      if (update[numOp] && typeof update[numOp] === 'object') {
        for (const key of Object.keys(update[numOp])) {
          if (key !== '__v') {
            delete update[numOp][key];
          }
        }
        if (Object.keys(update[numOp]).length === 0) {
          delete update[numOp];
        }
      }
    }

    if (merged.confirmedAt && !existing.confirmedAt) setTarget.confirmedAt = merged.confirmedAt;
    if (merged.dispatchedAt && !existing.dispatchedAt) setTarget.dispatchedAt = merged.dispatchedAt;
    if (merged.shippedAt && !existing.shippedAt) setTarget.shippedAt = merged.shippedAt;
    if (merged.deliveredAt && !existing.deliveredAt) setTarget.deliveredAt = merged.deliveredAt;
    if (merged.cancelledAt && !existing.cancelledAt) setTarget.cancelledAt = merged.cancelledAt;
    if (merged.archivedAt && !existing.archivedAt) setTarget.archivedAt = merged.archivedAt;
    if (merged.deletedAt && !existing.deletedAt) setTarget.deletedAt = merged.deletedAt;

    if (merged.paymentStatus !== existing.paymentStatus) {
      setTarget.paymentStatus = merged.paymentStatus;
    }
    if (merged.paymentRetryCount !== existing.paymentRetryCount) {
      setTarget.paymentRetryCount = merged.paymentRetryCount;
    }
    if (merged.payoutStatus !== existing.payoutStatus) {
      setTarget.payoutStatus = merged.payoutStatus;
    }
    if (merged.netPlatformCommission !== existing.netPlatformCommission) {
      setTarget.netPlatformCommission = merged.netPlatformCommission;
    }
    if (merged.netCreatorEarnings !== existing.netCreatorEarnings) {
      setTarget.netCreatorEarnings = merged.netCreatorEarnings;
    }
    if (merged.clawbackAmount !== existing.clawbackAmount) {
      setTarget.clawbackAmount = merged.clawbackAmount;
    }

    const prevStatus = existing.orderStatus;
    const nextStatus = merged.orderStatus;
    if (prevStatus !== nextStatus) {
      const newEntry = {
        previousStatus: prevStatus,
        status: nextStatus,
        actorId: ctx.actorId || null,
        actorRole: ctx.actorRole || 'System',
        note: ctx.note || `Order status changed from ${prevStatus} to ${nextStatus}`,
        changedAt: new Date()
      };

      if (update.$push && typeof update.$push === 'object') {
        if (Array.isArray(update.$push.statusHistory?.$each)) {
          update.$push.statusHistory.$each.push(newEntry);
        } else if (!update.$push.statusHistory) {
          update.$push.statusHistory = newEntry;
        }
      } else {
        update.$push = { statusHistory: newEntry };
      }
    }

    if (typeof existing.__v === 'number' && query.__v === undefined) {
      this.where({ __v: existing.__v });
      if (!update.$inc) {
        update.$inc = { __v: 1 };
      } else {
        update.$inc.__v = 1;
      }
    }

    return next();
  } catch (err) {
    return next(err);
  }
});

orderSchema.post(['findOneAndUpdate', 'updateOne'], function onOrderQueryUpdatePost(doc, next) {
  if (!doc && this.options?.throwOnLockConflict) {
    return next(new OptimisticLockError());
  }
  return next();
});

orderSchema.post('init', function onOrderInit() {
  this.$locals.previousOrderStatus = this.orderStatus;
  this.$locals.previousPayoutStatus = this.payoutStatus;
  this.$locals.previousPaymentStatus = this.paymentStatus;
  this.$locals.previousRefundAmount = this.refundAmount || 0;
  this.$locals.previousClawbackAmount = this.clawbackAmount || 0;
});

orderSchema.post('save', function onOrderSave() {
  this.$locals.previousOrderStatus = this.orderStatus;
  this.$locals.previousPayoutStatus = this.payoutStatus;
  this.$locals.previousPaymentStatus = this.paymentStatus;
  this.$locals.previousRefundAmount = this.refundAmount || 0;
  this.$locals.previousClawbackAmount = this.clawbackAmount || 0;
});

attachFinancialDeleteProtection(orderSchema, 'Order');

/**
 * 7. COUPON SCHEMA (with Plan-Based Coupon Access)
 */
const couponSchema = new Schema(
  {
    tenantId: {
      type: String,
      trim: true,
      lowercase: true,
      default: 'default-tenant',
      index: true
    },
    code: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 3,
      maxlength: 40,
      match: [/^[A-Z0-9_-]{3,40}$/, 'Coupon code may only contain A-Z, 0-9, _ and -.']
    },
    description: {
      type: String,
      trim: true,
      maxlength: 200,
      default: ''
    },
    currency: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 3,
      maxlength: 3,
      default: 'PKR'
    },
    scope: {
      type: String,
      enum: ['Platform', 'Creator'],
      default: 'Platform',
      required: true
    },
    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null,
      required() {
        return this.scope === 'Creator';
      }
    },
    // Plan-Based Coupon Access:
    // - allowedCreatorPlans: restricts coupon creation/redemption to creators on specific tiers (e.g. ['STARTER', 'PRO'])
    // - allowedCustomerPlans: optional customer membership tier restriction
    // - requireActiveSubscription: requires the creator's subscription to be active (not expired/past_due)
    allowedCreatorPlans: {
      type: [
        {
          type: String,
          enum: SUBSCRIPTION_PLANS,
          uppercase: true,
          trim: true
        }
      ],
      default: []
    },
    allowedCustomerPlans: {
      type: [
        {
          type: String,
          enum: SUBSCRIPTION_PLANS,
          uppercase: true,
          trim: true
        }
      ],
      default: []
    },
    requireActiveSubscription: {
      type: Boolean,
      default: false
    },
    fundedBy: {
      type: String,
      enum: ['Platform', 'Creator', 'Shared'],
      default: 'Platform'
    },
    discountType: {
      type: String,
      enum: ['Percentage', 'Fixed'],
      required: true
    },
    discountValue: {
      type: Number,
      required: true,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'discountValue must be a safe integer (minor units or basis points).'
      }
    },
    minOrderAmount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'minOrderAmount must be a safe integer.'
      }
    },
    maxDiscount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'maxDiscount must be a safe integer.'
      }
    },
    startsAt: {
      type: Date,
      default: null
    },
    expiryDate: {
      type: Date,
      required: true
    },
    usageLimit: {
      type: Number,
      default: 100,
      min: 1,
      validate: {
        validator: isSafeMinorInteger,
        message: 'usageLimit must be a safe integer.'
      }
    },
    perUserLimit: {
      type: Number,
      default: 1,
      min: 1,
      validate: {
        validator: isSafeMinorInteger,
        message: 'perUserLimit must be a safe integer.'
      }
    },
    usedCount: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeMinorInteger,
        message: 'usedCount must be a safe integer.'
      }
    },
    applicableCategories: {
      type: [Schema.Types.ObjectId],
      ref: 'Category',
      default: []
    },
    applicableProducts: {
      type: [Schema.Types.ObjectId],
      ref: 'Product',
      default: []
    },
    isFirstOrderOnly: {
      type: Boolean,
      default: false
    },
    isStackable: {
      type: Boolean,
      default: false
    },
    isActive: {
      type: Boolean,
      default: true
    },
    createdBy: {
      type: Schema.Types.ObjectId,
      default: null
    },
    updatedBy: {
      type: Schema.Types.ObjectId,
      default: null
    }
  },
  { timestamps: true, strict: true, minimize: false }
);

couponSchema.index({ tenantId: 1, code: 1 }, { unique: true });
couponSchema.index({ tenantId: 1, scope: 1, creatorId: 1, isActive: 1, expiryDate: 1 });
couponSchema.index({ tenantId: 1, code: 1, isActive: 1, expiryDate: 1 });

/**
 * Helper to resolve a creator's active subscription plan from Creator model or latest paid SubscriptionPayment.
 */
async function resolveCreatorSubscriptionContext({ tenantId, creatorId, now = new Date(), session = null }) {
  if (!creatorId) {
    return { plan: null, isActiveSubscription: false };
  }
  const normalizedTenantId = normalizeTenantId(tenantId);

  if (mongoose.models.Creator) {
    const CreatorModel = mongoose.model('Creator');
    const creatorQ = CreatorModel.findOne({ _id: creatorId }).lean();
    if (session) creatorQ.session(session);
    const creatorDoc = await creatorQ;
    if (creatorDoc) {
      const rawPlan =
        creatorDoc.subscriptionPlan ||
        creatorDoc.plan ||
        creatorDoc.subscription?.plan ||
        'FREE';
      const normalizedPlan = normalizeUpperCode(rawPlan) || 'FREE';
      const subStatus = String(
        creatorDoc.subscriptionStatus || creatorDoc.subscription?.status || ''
      ).toLowerCase();
      const expiresAt = creatorDoc.subscriptionExpiresAt || creatorDoc.subscription?.expiresAt || null;
      const isPaidTier = normalizedPlan !== 'FREE';
      const notExpired = !expiresAt || new Date(expiresAt) > now;
      const statusOk = !subStatus || ['active', 'trialing'].includes(subStatus);
      return {
        plan: normalizedPlan,
        isActiveSubscription: isPaidTier && notExpired && statusOk
      };
    }
  }

  if (mongoose.models.SubscriptionPayment) {
    const SubPayModel = mongoose.model('SubscriptionPayment');
    const latestPaidQ = SubPayModel.findOne({
      tenantId: normalizedTenantId,
      creatorId,
      paymentStatus: { $in: ['Paid', 'PartiallyRefunded'] },
      $or: [{ periodEndsAt: null }, { periodEndsAt: { $gt: now } }]
    }).sort({ paidAt: -1, createdAt: -1 });
    if (session) latestPaidQ.session(session);
    const latestPaid = await latestPaidQ;
    if (latestPaid) {
      return {
        plan: normalizeUpperCode(latestPaid.plan),
        isActiveSubscription: normalizeUpperCode(latestPaid.plan) !== 'FREE'
      };
    }
  }

  return { plan: 'FREE', isActiveSubscription: false };
}

/**
 * Plan-Based Coupon Access Guard:
 * Validates whether a creator's subscription plan is authorized to create/manage coupons
 * (e.g. FREE plan blocked from creating Creator coupons unless explicitly permitted).
 */
couponSchema.statics.assertPlanAccessForCouponCreation = async function assertPlanAccessForCouponCreation({
  tenantId = 'default-tenant',
  creatorId,
  creatorPlan = null,
  allowedPlansForCreation = ['STARTER', 'PRO', 'ENTERPRISE'],
  session = null
}) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  let effectivePlan = creatorPlan ? normalizeUpperCode(creatorPlan) : null;

  if (!effectivePlan) {
    const ctx = await resolveCreatorSubscriptionContext({
      tenantId: normalizedTenantId,
      creatorId,
      session
    });
    effectivePlan = ctx.plan || 'FREE';
  }

  const normalizedAllowed = (allowedPlansForCreation || []).map((p) => normalizeUpperCode(p));
  if (normalizedAllowed.length > 0 && !normalizedAllowed.includes(effectivePlan)) {
    throw new DomainInvariantError(
      `Subscription plan "${effectivePlan}" does not have access to create or manage coupons. Required plans: ${normalizedAllowed.join(', ')}.`,
      'COUPON_PLAN_ACCESS_DENIED',
      403
    );
  }

  return { allowed: true, plan: effectivePlan };
};

/**
 * Normalized lookup helper by tenantId + normalized coupon code.
 */
couponSchema.statics.findByCode = function findByCode({ tenantId = 'default-tenant', code, session = null }) {
  const normalizedTenantId = normalizeTenantId(tenantId);
  const normalized = normalizeUpperCode(code);
  const query = this.findOne({ tenantId: normalizedTenantId, code: normalized });
  if (session) {
    query.session(session);
  }
  return query;
};

couponSchema.methods.calculateDiscount = function calculateDiscount(eligibleAmountMinor) {
  if (!isSafeMinorInteger(eligibleAmountMinor) || eligibleAmountMinor <= 0) {
    return 0;
  }
  if (this.minOrderAmount > 0 && eligibleAmountMinor < this.minOrderAmount) {
    return 0;
  }

  let rawDiscount = 0;
  if (this.discountType === 'Fixed') {
    rawDiscount = this.discountValue;
  } else {
    rawDiscount = Number((BigInt(eligibleAmountMinor) * BigInt(this.discountValue)) / 10000n);
    if (this.maxDiscount > 0) {
      rawDiscount = Math.min(rawDiscount, this.maxDiscount);
    }
  }

  return Math.min(rawDiscount, eligibleAmountMinor);
};

/**
 * Evaluates full coupon eligibility (active window, currency, creator scope,
 * Plan-Based Coupon Access, applicable categories/products, minOrderAmount, and first-order-only rule).
 */
couponSchema.statics.evaluateEligibilityForOrder = async function evaluateEligibilityForOrder({
  tenantId = 'default-tenant',
  couponId,
  customerId,
  creatorId = null,
  creatorPlan = null,
  customerPlan = null,
  currency = 'PKR',
  cartItems = [],
  subtotal = 0,
  now = new Date(),
  session = null
}) {
  const CouponModel = this;
  const OrderModel = mongoose.model('Order');
  const normalizedTenantId = normalizeTenantId(tenantId);

  const q = CouponModel.findOne({ _id: couponId, tenantId: normalizedTenantId });
  if (session) q.session(session);
  const coupon = await q;

  if (!coupon) {
    return { eligible: false, code: 'COUPON_NOT_FOUND', reason: 'Coupon not found for this tenant.', discountAmount: 0, coupon: null };
  }
  if (!coupon.isActive) {
    return { eligible: false, code: 'COUPON_INACTIVE', reason: 'Coupon is inactive.', discountAmount: 0, coupon };
  }
  if (coupon.startsAt && coupon.startsAt > now) {
    return { eligible: false, code: 'COUPON_NOT_STARTED', reason: 'Coupon is not active yet.', discountAmount: 0, coupon };
  }
  if (coupon.expiryDate <= now) {
    return { eligible: false, code: 'COUPON_EXPIRED', reason: 'Coupon has expired.', discountAmount: 0, coupon };
  }

  const normalizedOrderCurrency = normalizeUpperCode(currency || 'PKR');
  if (coupon.currency && normalizeUpperCode(coupon.currency) !== normalizedOrderCurrency) {
    return {
      eligible: false,
      code: 'COUPON_CURRENCY_MISMATCH',
      reason: `Coupon currency (${coupon.currency}) does not match order currency (${normalizedOrderCurrency}).`,
      discountAmount: 0,
      coupon
    };
  }

  if (coupon.scope === 'Creator') {
    if (!creatorId || !coupon.creatorId || String(coupon.creatorId) !== String(creatorId)) {
      return {
        eligible: false,
        code: 'COUPON_CREATOR_MISMATCH',
        reason: 'Creator-scoped coupon is not valid for this creator storefront.',
        discountAmount: 0,
        coupon
      };
    }
  }

  // Plan-Based Coupon Access Evaluation
  const hasCreatorPlanRestriction =
    Array.isArray(coupon.allowedCreatorPlans) && coupon.allowedCreatorPlans.length > 0;
  if (hasCreatorPlanRestriction || coupon.requireActiveSubscription) {
    const resolvedCreatorSub = creatorPlan
      ? {
          plan: normalizeUpperCode(creatorPlan),
          isActiveSubscription: normalizeUpperCode(creatorPlan) !== 'FREE'
        }
      : await resolveCreatorSubscriptionContext({
          tenantId: normalizedTenantId,
          creatorId: creatorId || coupon.creatorId,
          now,
          session
        });

    if (coupon.requireActiveSubscription && !resolvedCreatorSub.isActiveSubscription) {
      return {
        eligible: false,
        code: 'COUPON_SUBSCRIPTION_INACTIVE',
        reason: 'This coupon requires an active paid creator subscription.',
        discountAmount: 0,
        coupon
      };
    }

    if (hasCreatorPlanRestriction) {
      const allowedPlans = coupon.allowedCreatorPlans.map((p) => normalizeUpperCode(p));
      if (!resolvedCreatorSub.plan || !allowedPlans.includes(resolvedCreatorSub.plan)) {
        return {
          eligible: false,
          code: 'COUPON_CREATOR_PLAN_RESTRICTED',
          reason: `Coupon is restricted to creator plans [${allowedPlans.join(', ')}]; storefront plan is "${resolvedCreatorSub.plan || 'FREE'}".`,
          discountAmount: 0,
          coupon
        };
      }
    }
  }

  const hasCustomerPlanRestriction =
    Array.isArray(coupon.allowedCustomerPlans) && coupon.allowedCustomerPlans.length > 0;
  if (hasCustomerPlanRestriction) {
    const normalizedCustomerPlan = customerPlan ? normalizeUpperCode(customerPlan) : 'FREE';
    const allowedCustPlans = coupon.allowedCustomerPlans.map((p) => normalizeUpperCode(p));
    if (!allowedCustPlans.includes(normalizedCustomerPlan)) {
      return {
        eligible: false,
        code: 'COUPON_CUSTOMER_PLAN_RESTRICTED',
        reason: `Coupon is restricted to customer plans [${allowedCustPlans.join(', ')}].`,
        discountAmount: 0,
        coupon
      };
    }
  }

  const allowedProductSet = new Set((coupon.applicableProducts || []).map((id) => String(id)));
  const allowedCategorySet = new Set((coupon.applicableCategories || []).map((id) => String(id)));
  const hasProductRestriction = allowedProductSet.size > 0;
  const hasCategoryRestriction = allowedCategorySet.size > 0;

  let eligibleAmountMinor = 0;
  if (!hasProductRestriction && !hasCategoryRestriction) {
    eligibleAmountMinor = subtotal;
  } else {
    for (const item of cartItems || []) {
      const matchesProduct = hasProductRestriction && item.productId && allowedProductSet.has(String(item.productId));
      const matchesCategory = hasCategoryRestriction && item.categoryId && allowedCategorySet.has(String(item.categoryId));
      if (matchesProduct || matchesCategory) {
        eligibleAmountMinor += item.itemSubtotal || 0;
      }
    }
  }

  if (eligibleAmountMinor <= 0) {
    return {
      eligible: false,
      code: 'COUPON_NO_ELIGIBLE_ITEMS',
      reason: 'No items in the cart qualify for this coupon.',
      discountAmount: 0,
      coupon
    };
  }

  if (coupon.minOrderAmount > 0 && eligibleAmountMinor < coupon.minOrderAmount) {
    return {
      eligible: false,
      code: 'COUPON_MIN_ORDER_NOT_MET',
      reason: `Eligible amount (${eligibleAmountMinor}) is below coupon minOrderAmount (${coupon.minOrderAmount}).`,
      discountAmount: 0,
      coupon
    };
  }

  if (coupon.isFirstOrderOnly) {
    const priorOrderQuery = OrderModel.countDocuments({
      tenantId: normalizedTenantId,
      customerId,
      orderStatus: { $ne: 'Cancelled' },
      paymentStatus: { $nin: ['Failed', 'Cancelled'] }
    });
    if (session) priorOrderQuery.session(session);
    const priorOrderCount = await priorOrderQuery;
    if (priorOrderCount > 0) {
      return {
        eligible: false,
        code: 'COUPON_FIRST_ORDER_ONLY',
        reason: 'Coupon is valid only for a customer first order.',
        discountAmount: 0,
        coupon
      };
    }
  }

  const discountAmount = coupon.calculateDiscount(eligibleAmountMinor);
  if (discountAmount <= 0) {
    return {
      eligible: false,
      code: 'COUPON_ZERO_DISCOUNT',
      reason: 'Coupon discount evaluated to zero for this order.',
      discountAmount: 0,
      coupon
    };
  }

  return {
    eligible: true,
    code: 'ELIGIBLE',
    reason: '',
    eligibleAmountMinor,
    discountAmount,
    coupon
  };
};

/**
 * Race-Free Two-Stage Atomic Redemption:
 * 1) Atomically claims per-user quota in CouponUserUsage (with E11000 duplicate-key retry for first-time upsert).
 * 2) Atomically claims global quota on Coupon ($expr: { $lt: ['$usedCount', '$usageLimit'] }).
 * 3) Rolls back per-user quota if global quota fails, then writes immutable CouponRedemptionLog.
 */
couponSchema.statics.redeemAtomically = async function redeemAtomically({
  tenantId = 'default-tenant',
  couponId,
  customerId,
  orderId,
  discountAmount,
  platformFundedAmount = 0,
  creatorFundedAmount = 0,
  session = null
}) {
  const CouponModel = this;
  const LogModel = mongoose.model('CouponRedemptionLog');
  const UserUsageModel = mongoose.model('CouponUserUsage');
  const normalizedTenantId = normalizeTenantId(tenantId);
  const now = new Date();

  const existingLogQ = LogModel.findOne({ tenantId: normalizedTenantId, couponId, orderId });
  if (session) existingLogQ.session(session);
  const existingLog = await existingLogQ;
  if (existingLog) {
    throw new DomainInvariantError('Coupon has already been redeemed for this order.', 'DUPLICATE_COUPON_REDEMPTION', 409);
  }

  const couponQuery = CouponModel.findOne({ _id: couponId, tenantId: normalizedTenantId });
  if (session) couponQuery.session(session);
  const coupon = await couponQuery;

  if (!coupon) {
    throw new DomainInvariantError('Coupon not found for this tenant.', 'COUPON_NOT_FOUND', 404);
  }
  if (!coupon.isActive) {
    throw new DomainInvariantError('Coupon is inactive.', 'COUPON_INACTIVE', 400);
  }
  if (coupon.startsAt && coupon.startsAt > now) {
    throw new DomainInvariantError('Coupon is not active yet.', 'COUPON_NOT_STARTED', 400);
  }
  if (coupon.expiryDate <= now) {
    throw new DomainInvariantError('Coupon has expired.', 'COUPON_EXPIRED', 400);
  }

  let userClaimed = false;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const updatedUsage = await UserUsageModel.findOneAndUpdate(
        {
          tenantId: normalizedTenantId,
          couponId: coupon._id,
          customerId,
          appliedCount: { $lt: coupon.perUserLimit }
        },
        {
          $inc: { appliedCount: 1 },
          $setOnInsert: { tenantId: normalizedTenantId, couponId: coupon._id, customerId }
        },
        { upsert: true, new: true, ...(session ? { session } : {}) }
      );
      if (updatedUsage) {
        userClaimed = true;
      }
      break;
    } catch (err) {
      if (err && err.code === 11000 && attempt === 0) {
        continue;
      }
      if (err && err.code === 11000) {
        userClaimed = false;
        break;
      }
      throw err;
    }
  }

  if (!userClaimed) {
    throw new DomainInvariantError('Customer has reached perUserLimit for this coupon.', 'COUPON_USER_LIMIT', 409);
  }

  const updatedCoupon = await CouponModel.findOneAndUpdate(
    {
      _id: coupon._id,
      tenantId: normalizedTenantId,
      isActive: true,
      expiryDate: { $gt: now },
      $expr: { $lt: ['$usedCount', '$usageLimit'] }
    },
    { $inc: { usedCount: 1 } },
    { new: true, ...(session ? { session } : {}) }
  );

  if (!updatedCoupon) {
    await UserUsageModel.updateOne(
      { tenantId: normalizedTenantId, couponId: coupon._id, customerId, appliedCount: { $gt: 0 } },
      { $inc: { appliedCount: -1 } },
      session ? { session } : undefined
    );
    throw new DomainInvariantError(
      'Coupon global usageLimit reached or coupon became invalid.',
      'COUPON_USAGE_LIMIT',
      409
    );
  }

  try {
    const [logEntry] = await LogModel.create(
      [
        {
          tenantId: normalizedTenantId,
          couponId: coupon._id,
          code: coupon.code,
          customerId,
          orderId,
          discountAmount,
          platformFundedAmount,
          creatorFundedAmount,
          status: 'Applied',
          redeemedAt: now
        }
      ],
      session ? { session } : undefined
    );

    return { coupon: updatedCoupon, redemptionLog: logEntry };
  } catch (err) {
    await Promise.all([
      CouponModel.updateOne(
        { _id: coupon._id, tenantId: normalizedTenantId, usedCount: { $gt: 0 } },
        { $inc: { usedCount: -1 } },
        session ? { session } : undefined
      ),
      UserUsageModel.updateOne(
        { tenantId: normalizedTenantId, couponId: coupon._id, customerId, appliedCount: { $gt: 0 } },
        { $inc: { appliedCount: -1 } },
        session ? { session } : undefined
      )
    ]);
    throw err;
  }
};

/**
 * Reverses an 'Applied' or 'PartiallyRefunded' redemption idempotently so BOTH global usedCount and per-user quota are restored.
 */
couponSchema.statics.reverseRedemption = async function reverseRedemption({
  tenantId = 'default-tenant',
  couponId,
  orderId,
  reason = 'Order cancelled or payment failed',
  session = null
}) {
  const CouponModel = this;
  const LogModel = mongoose.model('CouponRedemptionLog');
  const UserUsageModel = mongoose.model('CouponUserUsage');
  const normalizedTenantId = normalizeTenantId(tenantId);

  const reversedLog = await LogModel.findOneAndUpdate(
    { tenantId: normalizedTenantId, couponId, orderId, status: { $in: ['Applied', 'PartiallyRefunded'] } },
    {
      $set: {
        status: 'Reversed',
        reversalReason: reason,
        reversedAt: new Date()
      }
    },
    { new: true, ...(session ? { session } : {}) }
  );

  if (!reversedLog) {
    return null;
  }

  await Promise.all([
    CouponModel.updateOne(
      { _id: couponId, tenantId: normalizedTenantId, usedCount: { $gt: 0 } },
      { $inc: { usedCount: -1 } },
      session ? { session } : undefined
    ),
    UserUsageModel.updateOne(
      {
        tenantId: normalizedTenantId,
        couponId,
        customerId: reversedLog.customerId,
        appliedCount: { $gt: 0 }
      },
      { $inc: { appliedCount: -1 } },
      session ? { session } : undefined
    )
  ]);

  return reversedLog;
};

/**
 * Reconciles coupon usage on partial or full refund:
 * - Full refund restores global & per-user quota (`Reversed`).
 * - Partial refund tracks proportional `refundedDiscountAmount` (`PartiallyRefunded`) without re-opening quota.
 */
couponSchema.statics.reconcileCouponOnRefund = async function reconcileCouponOnRefund({
  tenantId = 'default-tenant',
  couponId,
  orderId,
  refundAmount,
  totalAmount,
  reason = 'Order refunded',
  session = null
}) {
  if (!couponId || !orderId || refundAmount <= 0) {
    return null;
  }
  const normalizedTenantId = normalizeTenantId(tenantId);
  if (refundAmount >= totalAmount) {
    return this.reverseRedemption({
      tenantId: normalizedTenantId,
      couponId,
      orderId,
      reason: `Full refund: ${reason}`,
      session
    });
  }

  const LogModel = mongoose.model('CouponRedemptionLog');
  const logQ = LogModel.findOne({
    tenantId: normalizedTenantId,
    couponId,
    orderId,
    status: { $in: ['Applied', 'PartiallyRefunded'] }
  });
  if (session) logQ.session(session);
  const log = await logQ;
  if (!log) return null;

  const proportionalDiscountRefund = Number(
    (BigInt(log.discountAmount) * BigInt(refundAmount)) / BigInt(totalAmount)
  );
  log.refundedDiscountAmount = proportionalDiscountRefund;
  log.status = 'PartiallyRefunded';
  log.reversalReason = reason;
  await log.save(session ? { session } : undefined);
  return log;
};

/**
 * Reconciles coupon usage whenever an order transitions to Cancelled or payment fails before fulfillment.
 */
couponSchema.statics.reconcileForOrderLifecycle = async function reconcileForOrderLifecycle({
  tenantId = 'default-tenant',
  couponId = null,
  orderId,
  orderStatus,
  paymentStatus,
  session = null
}) {
  if (!couponId || !orderId) {
    return null;
  }
  const normalizedTenantId = normalizeTenantId(tenantId);
  const shouldReverse =
    orderStatus === 'Cancelled' ||
    (paymentStatus === 'Failed' && orderStatus !== 'Delivered');

  if (!shouldReverse) {
    return null;
  }

  const reason =
    orderStatus === 'Cancelled'
      ? 'Order cancelled'
      : `Payment ${paymentStatus}`;

  return this.reverseRedemption({
    tenantId: normalizedTenantId,
    couponId,
    orderId,
    reason,
    session
  });
};

couponSchema.pre('validate', function onCouponValidate(next) {
  this.tenantId = normalizeTenantId(this.tenantId);

  if (this.scope === 'Platform') {
    this.creatorId = null;
  }

  if (this.discountType === 'Percentage' && this.discountValue > 10000) {
    return next(new DomainInvariantError('Percentage discount in basis points cannot exceed 10000 (100%).'));
  }

  if (this.discountType === 'Fixed' && this.maxDiscount > 0) {
    return next(new DomainInvariantError('maxDiscount is only applicable to Percentage coupons.'));
  }

  if (
    this.discountType === 'Fixed' &&
    this.minOrderAmount > 0 &&
    this.discountValue > this.minOrderAmount
  ) {
    return next(new DomainInvariantError('Fixed discountValue cannot exceed minOrderAmount.'));
  }

  if (this.usedCount > this.usageLimit) {
    return next(new DomainInvariantError('Coupon usage exceeds its limit.'));
  }

  if (this.startsAt && this.expiryDate && this.expiryDate <= this.startsAt) {
    return next(new DomainInvariantError('Coupon expiryDate must be after startsAt.'));
  }

  const allowPastExpiry = Boolean(this.$locals?.allowPastExpiry);
  const expirySkewMs =
    typeof this.$locals?.expirySkewMs === 'number' && this.$locals.expirySkewMs >= 0
      ? this.$locals.expirySkewMs
      : 0;

  if (!allowPastExpiry && (this.isNew || this.isModified('expiryDate'))) {
    const threshold = new Date(Date.now() - expirySkewMs);
    if (this.expiryDate <= threshold) {
      return next(new DomainInvariantError('Coupon expiryDate must be in the future.'));
    }
  }

  return next();
});

const Order = mongoose.models.Order || mongoose.model('Order', orderSchema);
const Coupon = mongoose.models.Coupon || mongoose.model('Coupon', couponSchema);
const CouponRedemptionLog =
  mongoose.models.CouponRedemptionLog ||
  mongoose.model('CouponRedemptionLog', couponRedemptionLogSchema);
const CouponUserUsage =
  mongoose.models.CouponUserUsage ||
  mongoose.model('CouponUserUsage', couponUserUsageSchema);
const SettlementLedger =
  mongoose.models.SettlementLedger ||
  mongoose.model('SettlementLedger', settlementLedgerSchema);
const PaymentWebhookLog =
  mongoose.models.PaymentWebhookLog ||
  mongoose.model('PaymentWebhookLog', paymentWebhookLogSchema);
const NotificationOutbox =
  mongoose.models.NotificationOutbox ||
  mongoose.model('NotificationOutbox', notificationOutboxSchema);
const SubscriptionPayment =
  mongoose.models.SubscriptionPayment ||
  mongoose.model('SubscriptionPayment', subscriptionPaymentSchema);

/**
 * 8. SINGLE-FILE INTEGRATION TEST RUNNER
 * Run with: node orderAndCoupon.saas.js --test
 */
async function runIntegrationTests() {
  const assert = require('node:assert/strict');
  let mongoServer = null;

  try {
    const { MongoMemoryServer } = require('mongodb-memory-server');
    mongoServer = await MongoMemoryServer.create();
    await mongoose.connect(mongoServer.getUri());
  } catch {
    const uri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/saas_order_coupon_test';
    await mongoose.connect(uri);
  }

  await Promise.all([
    Order.init(),
    Coupon.init(),
    CouponRedemptionLog.init(),
    CouponUserUsage.init(),
    SettlementLedger.init(),
    PaymentWebhookLog.init(),
    NotificationOutbox.init(),
    SubscriptionPayment.init()
  ]);
  await Promise.all([
    Order.deleteMany({}),
    Coupon.deleteMany({}),
    CouponRedemptionLog.deleteMany({}),
    CouponUserUsage.deleteMany({}),
    SettlementLedger.deleteMany({}),
    PaymentWebhookLog.deleteMany({}),
    NotificationOutbox.deleteMany({}),
    SubscriptionPayment.deleteMany({})
  ]);

  const oid = () => new mongoose.Types.ObjectId();
  const tenantA = 'tenant-a';
  const tenantB = 'tenant-b';
  const customerId = oid();
  const creatorId = oid();
  const actorId = oid();
  const categoryLawn = oid();
  const productLawn = oid();

  // 1. End-to-end checkout with coupon, idempotency replay, ledger & initial notifications
  const checkoutCoupon = await Coupon.create({
    tenantId: tenantA,
    code: ' eid50 ',
    scope: 'Platform',
    fundedBy: 'Platform',
    discountType: 'Fixed',
    discountValue: 100000,
    usageLimit: 20,
    perUserLimit: 2,
    expiryDate: new Date(Date.now() + 86400000)
  });

  const checkoutRes = await Order.createOrderWithCouponCheckout({
    tenantId: tenantA,
    actorId: customerId,
    actorRole: 'Customer',
    orderData: {
      orderNumber: 'ord-saas-001',
      idempotencyKey: 'idem-001',
      checkoutGroupId: 'grp-saas-001',
      isPrimaryChildOrder: true,
      creatorId,
      customerId,
      currency: 'pkr',
      cartItems: [
        {
          productId: productLawn,
          categoryId: categoryLawn,
          variantId: oid(),
          creatorId,
          name: 'Embroidered Lawn Suit',
          variantInfo: 'Medium / Emerald',
          sku: 'lwn-m-emr',
          fulfillmentType: 'Physical',
          priceAtPurchase: 400000,
          quantity: 2,
          itemDiscount: 50000,
          itemTax: 20000,
          itemSubtotal: 770000,
          returnedQuantity: 0,
          refundedAmount: 0
        }
      ],
      shippingAddress: {
        fullName: 'Ayesha Khan',
        title: 'Home',
        street: 'Street 4, Satellite Town',
        city: 'Bahawalpur',
        country: 'pk',
        phone: '+92-300-1122334'
      },
      appliedCoupon: {
        couponId: checkoutCoupon._id,
        code: 'EID50',
        scope: 'Platform',
        discountType: 'Fixed',
        discountValue: 100000,
        fundedBy: 'Platform',
        platformFundedAmount: 100000,
        creatorFundedAmount: 0
      },
      subtotal: 770000,
      deliveryCharges: 25000,
      taxAmount: 20000,
      discountAmount: 100000,
      discountFundedBy: 'Platform',
      platformCommission: 71500,
      creatorEarnings: 698500,
      totalAmount: 715000,
      paymentMethod: 'JAZZCASH'
    }
  });

  assert.equal(checkoutRes.idempotentReplay, false);
  const orderA = checkoutRes.order;

  // Verify initial ORDER_CREATED and CREATOR_EARNINGS_PENDING notifications
  const initialNotifs = await NotificationOutbox.find({ tenantId: tenantA, orderId: orderA._id });
  assert.equal(initialNotifs.length, 2);

  // 1a. JazzCash webhook reconciliation with HMAC signature + idempotency replay
  const secret = 'jc-webhook-secret-2026';
  const rawWebhookPayload = JSON.stringify({ event: 'JC-EVT-1001', status: 'PAID' });
  const validSig = crypto.createHmac('sha256', secret).update(rawWebhookPayload).digest('hex');

  await assert.rejects(() =>
    Order.reconcilePaymentCallback({
      tenantId: tenantA,
      provider: 'JAZZCASH',
      gatewayEventId: 'JC-EVT-BAD-SIG',
      orderId: orderA._id,
      paymentStatus: 'Processing',
      rawPayload: rawWebhookPayload,
      signature: 'bad-signature',
      webhookSecret: secret
    })
  );

  const jcProcessing = await Order.reconcilePaymentCallback({
    tenantId: tenantA,
    provider: 'JAZZCASH',
    gatewayEventId: 'JC-EVT-1000',
    orderId: orderA._id,
    paymentStatus: 'Processing',
    paymentReference: 'JC-TXN-889900',
    amountMinor: 715000
  });
  assert.equal(jcProcessing.order.paymentStatus, 'Processing');

  const jcWebhook = await Order.reconcilePaymentCallback({
    tenantId: tenantA,
    provider: 'JAZZCASH',
    gatewayEventId: 'JC-EVT-1001',
    orderId: orderA._id,
    paymentStatus: 'Paid',
    paymentReference: 'JC-TXN-889911',
    amountMinor: 715000,
    autoConfirmOnPaid: true,
    rawPayload: rawWebhookPayload,
    signature: validSig,
    webhookSecret: secret
  });
  assert.equal(jcWebhook.idempotentReplay, false);
  assert.equal(jcWebhook.order.paymentStatus, 'Paid');
  assert.equal(jcWebhook.order.orderStatus, 'Confirmed');

  // Replay same webhook -> must not duplicate notifications
  const jcWebhookReplay = await Order.reconcilePaymentCallback({
    tenantId: tenantA,
    provider: 'JAZZCASH',
    gatewayEventId: 'JC-EVT-1001',
    orderId: orderA._id,
    paymentStatus: 'Paid',
    amountMinor: 715000
  });
  assert.equal(jcWebhookReplay.idempotentReplay, true);

  const paidNotifs = await NotificationOutbox.find({
    tenantId: tenantA,
    orderId: orderA._id,
    eventType: 'PAYMENT_SUCCESSFUL'
  });
  assert.equal(paidNotifs.length, 1);

  // 2. Ownership validation test
  await assert.rejects(() =>
    Order.assertTenantAndOwnership({
      tenantId: tenantA,
      orderId: orderA._id,
      actorId: oid(),
      actorRole: 'Customer'
    })
  );

  // 3. Order Lifecycle Transitions -> Dispatched -> Shipped -> Delivered
  await Order.transitionOrderStatus({
    tenantId: tenantA,
    orderId: orderA._id,
    nextStatus: 'Dispatched',
    actorId,
    actorRole: 'Creator'
  });
  await Order.transitionOrderStatus({
    tenantId: tenantA,
    orderId: orderA._id,
    nextStatus: 'Shipped',
    carrierName: 'TCS',
    trackingNumber: 'TCS-998877',
    actorId,
    actorRole: 'Creator'
  });
  const deliveredOrder = await Order.transitionOrderStatus({
    tenantId: tenantA,
    orderId: orderA._id,
    nextStatus: 'Delivered',
    actorId,
    actorRole: 'System'
  });
  assert.equal(deliveredOrder.orderStatus, 'Delivered');
  assert.equal(deliveredOrder.payoutStatus, 'Eligible');

  // Delivered order cannot be cancelled
  await assert.rejects(() =>
    Order.cancelAndReverseCoupon({
      tenantId: tenantA,
      orderId: orderA._id,
      actorId,
      actorRole: 'Customer',
      reason: 'Changed mind after delivery'
    })
  );

  // 4. Mark PaidOut and test post-payout partial refund, coupon reconciliation, clawback & hold notifications
  await Order.findOneAndUpdate(
    { _id: orderA._id },
    { $set: { payoutStatus: 'PaidOut' } }
  );

  await Order.requestRefundNotification({
    tenantId: tenantA,
    orderId: orderA._id,
    reason: 'Size exchange / partial return'
  });

  const refundClawbackRes = await Order.recordRefundAndClawback({
    tenantId: tenantA,
    orderId: orderA._id,
    additionalRefundAmount: 357500,
    itemReturns: [{ itemIndex: 0, addReturnedQuantity: 1, addRefundedAmount: 357500 }],
    refundReference: 'JC-REF-9001',
    actorId,
    actorRole: 'SuperAdmin',
    note: 'Partial item return after JazzCash payout'
  });

  assert.equal(refundClawbackRes.order.payoutStatus, 'OnHold');
  assert.equal(refundClawbackRes.order.netCreatorEarnings, 349250);
  assert.equal(refundClawbackRes.order.clawbackAmount, 349250);

  // Duplicate refundReference replay must be idempotent
  const duplicateRefundReplay = await Order.recordRefundAndClawback({
    tenantId: tenantA,
    orderId: orderA._id,
    additionalRefundAmount: 357500,
    refundReference: 'JC-REF-9001',
    actorId,
    actorRole: 'SuperAdmin'
  });
  assert.equal(duplicateRefundReplay.idempotentReplay, true);

  // 5. Clawback settlement & Creator Net Position reconciliation
  const settleRes = await Order.settleClawback({
    tenantId: tenantA,
    orderId: orderA._id,
    settleAmountMinor: 149250,
    settlementReference: 'CLW-OFFSET-01',
    actorId,
    actorRole: 'SuperAdmin',
    note: 'Recovered via next creator payout cycle'
  });
  assert.equal(settleRes.remainingClawback, 200000);

  // 6. Subscription Payment Ledger, Reference Validation, Duplicate Protection, Reconciliation, Refund & Failure Handling
  // 6a. Invalid Stripe reference rejected
  await assert.rejects(() =>
    SubscriptionPayment.recordSubscriptionPayment({
      tenantId: tenantA,
      creatorId,
      plan: 'PRO',
      billingCycle: 'MONTHLY',
      billingPeriodKey: '2026-12',
      idempotencyKey: 'sub-idem-bad-ref',
      invoiceNumber: 'INV-SUB-BAD',
      amountMinor: 500000,
      paymentMethod: 'STRIPE',
      paymentStatus: 'Paid',
      paymentReference: 'invalid_ref'
    })
  );

  // 6b. Initiate subscription payment & reconcile via webhook
  const subInit = await SubscriptionPayment.recordSubscriptionPayment({
    tenantId: tenantA,
    creatorId,
    plan: 'PRO',
    previousPlan: 'STARTER',
    billingCycle: 'MONTHLY',
    billingPeriodKey: '2026-12',
    idempotencyKey: 'sub-idem-001',
    invoiceNumber: 'INV-SUB-001',
    currency: 'PKR',
    amountMinor: 500000,
    paymentMethod: 'STRIPE',
    paymentStatus: 'Pending',
    gatewaySessionId: 'cs_test_sub_001',
    periodStartsAt: new Date(),
    periodEndsAt: new Date(Date.now() + 30 * 86400000),
    actorId: creatorId,
    actorRole: 'Creator'
  });
  assert.equal(subInit.idempotentReplay, false);

  // Duplicate billingPeriodKey for same creator & plan rejected
  await assert.rejects(() =>
    SubscriptionPayment.recordSubscriptionPayment({
      tenantId: tenantA,
      creatorId,
      plan: 'PRO',
      billingCycle: 'MONTHLY',
      billingPeriodKey: '2026-12',
      idempotencyKey: 'sub-idem-002-dup-period',
      invoiceNumber: 'INV-SUB-002',
      amountMinor: 500000,
      paymentMethod: 'STRIPE',
      paymentStatus: 'Pending'
    })
  );

  // Reconcile Stripe subscription webhook
  const subReconciled = await SubscriptionPayment.reconcileSubscriptionCallback({
    tenantId: tenantA,
    provider: 'STRIPE',
    gatewayEventId: 'evt_stripe_sub_001',
    subscriptionPaymentId: subInit.subscriptionPayment._id,
    paymentStatus: 'Paid',
    paymentReference: 'pi_3QSub001Stripe',
    amountMinor: 500000
  });
  assert.equal(subReconciled.idempotentReplay, false);
  assert.equal(subReconciled.subscriptionPayment.paymentStatus, 'Paid');
  assert.equal(subReconciled.subscriptionPayment.auditTrail.length, 2);

  // Webhook replay is idempotent
  const subReconciledReplay = await SubscriptionPayment.reconcileSubscriptionCallback({
    tenantId: tenantA,
    provider: 'STRIPE',
    gatewayEventId: 'evt_stripe_sub_001',
    subscriptionPaymentId: subInit.subscriptionPayment._id,
    paymentStatus: 'Paid',
    paymentReference: 'pi_3QSub001Stripe',
    amountMinor: 500000
  });
  assert.equal(subReconciledReplay.idempotentReplay, true);

  // 6c. Plan-Based Coupon Access check (FREE denied vs PRO allowed)
  await assert.rejects(() =>
    Coupon.assertPlanAccessForCouponCreation({
      tenantId: tenantA,
      creatorId,
      creatorPlan: 'FREE'
    })
  );

  const proCoupon = await Coupon.create({
    tenantId: tenantA,
    code: 'PROONLY20',
    scope: 'Creator',
    creatorId,
    allowedCreatorPlans: ['PRO', 'ENTERPRISE'],
    requireActiveSubscription: true,
    fundedBy: 'Creator',
    discountType: 'Fixed',
    discountValue: 20000,
    expiryDate: new Date(Date.now() + 86400000)
  });

  const deniedForFree = await Coupon.evaluateEligibilityForOrder({
    tenantId: tenantA,
    couponId: proCoupon._id,
    customerId,
    creatorId,
    creatorPlan: 'FREE',
    subtotal: 200000
  });
  assert.equal(deniedForFree.eligible, false);
  assert.equal(deniedForFree.code, 'COUPON_SUBSCRIPTION_INACTIVE');

  const allowedForPro = await Coupon.evaluateEligibilityForOrder({
    tenantId: tenantA,
    couponId: proCoupon._id,
    customerId,
    creatorId,
    creatorPlan: 'PRO',
    subtotal: 200000
  });
  assert.equal(allowedForPro.eligible, true);

  // 6d. Subscription Partial Refund + Ledger Reconciliation
  const subRefundRes = await SubscriptionPayment.refundSubscriptionPayment({
    tenantId: tenantA,
    subscriptionPaymentId: subInit.subscriptionPayment._id,
    refundAmountMinor: 200000,
    refundReference: 're_stripe_sub_001',
    reason: 'Prorated plan credit',
    actorId,
    actorRole: 'Admin'
  });
  assert.equal(subRefundRes.subscriptionPayment.paymentStatus, 'PartiallyRefunded');
  assert.equal(subRefundRes.subscriptionPayment.refundedAmountMinor, 200000);

  // 6e. Subscription Failure Handling
  const subFailInit = await SubscriptionPayment.recordSubscriptionPayment({
    tenantId: tenantA,
    creatorId: oid(),
    plan: 'STARTER',
    billingCycle: 'MONTHLY',
    billingPeriodKey: '2026-12',
    idempotencyKey: 'sub-idem-fail-001',
    invoiceNumber: 'INV-SUB-FAIL-001',
    amountMinor: 200000,
    paymentMethod: 'JAZZCASH',
    paymentStatus: 'Pending'
  });

  const subFailed = await SubscriptionPayment.handleSubscriptionPaymentFailure({
    tenantId: tenantA,
    subscriptionPaymentId: subFailInit.subscriptionPayment._id,
    failureCode: 'INSUFFICIENT_FUNDS',
    failureReason: 'JazzCash wallet balance insufficient',
    gatewayEventId: 'jc-sub-fail-01'
  });
  assert.equal(subFailed.subscriptionPayment.paymentStatus, 'Failed');

  const creatorPos = await SettlementLedger.getCreatorNetPosition({
    tenantId: tenantA,
    creatorId
  });
  assert.equal(creatorPos.subscriptionChargesMinor, 500000);
  assert.equal(creatorPos.subscriptionRefundsMinor, 200000);
  assert.equal(creatorPos.netSubscriptionPaidMinor, 300000);
  assert.equal(creatorPos.outstandingClawbackMinor, 200000);

  // 7. Soft-delete & Restore conflict protection
  const orderB = await Order.create({
    tenantId: tenantB,
    orderNumber: 'ord-saas-002',
    creatorId,
    customerId,
    currency: 'pkr',
    cartItems: [
      {
        productId: oid(),
        name: 'Cotton Kurta',
        priceAtPurchase: 200000,
        quantity: 1,
        itemSubtotal: 200000
      }
    ],
    shippingAddress: {
      fullName: 'Bilal Ahmed',
      title: 'Office',
      street: 'Model Town B',
      city: 'Bahawalpur',
      phone: '+92-301-9988776'
    },
    subtotal: 200000,
    deliveryCharges: 0,
    platformCommission: 20000,
    creatorEarnings: 180000,
    totalAmount: 200000
  });

  await orderB.softDelete(actorId, 'Duplicate test order');
  assert.equal(await Order.findById(orderB._id), null);
  const deletedB = await Order.findById(orderB._id).setOptions({ includeDeleted: true });
  await deletedB.restore();
  assert.ok(await Order.findById(orderB._id));

  // 8. Concurrent coupon redemption race protection
  const raceCoupon = await Coupon.create({
    tenantId: tenantA,
    code: ' race1 ',
    scope: 'Platform',
    discountType: 'Fixed',
    discountValue: 10000,
    usageLimit: 10,
    perUserLimit: 1,
    expiryDate: new Date(Date.now() + 86400000)
  });

  const raceCustomer = oid();
  const concurrentResults = await Promise.allSettled([
    Coupon.redeemAtomically({
      tenantId: tenantA,
      couponId: raceCoupon._id,
      customerId: raceCustomer,
      orderId: oid(),
      discountAmount: 10000,
      platformFundedAmount: 10000
    }),
    Coupon.redeemAtomically({
      tenantId: tenantA,
      couponId: raceCoupon._id,
      customerId: raceCustomer,
      orderId: oid(),
      discountAmount: 10000,
      platformFundedAmount: 10000
    })
  ]);

  assert.equal(concurrentResults.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(concurrentResults.filter((r) => r.status === 'rejected').length, 1);

  await mongoose.disconnect();
  if (mongoServer) {
    await mongoServer.stop();
  }

  console.log('ALL ORDER, SUBSCRIPTION, PAYMENT, LEDGER, COUPON & IDEMPOTENT NOTIFICATION TESTS PASSED.');
}

if (process.argv.includes('--test')) {
  runIntegrationTests().catch((err) => {
    console.error('INTEGRATION TEST FAILED:', err);
    process.exit(1);
  });
}

module.exports = {
  OptimisticLockError,
  DomainInvariantError,
  assertOptimisticUpdate,
  normalizeUpperCode,
  normalizeTenantId,
  verifyWebhookSignature,
  validateSubscriptionPaymentReference,
  calculateOrderFinancials,
  runInTransaction,
  Order,
  Coupon,
  CouponRedemptionLog,
  CouponUserUsage,
  SettlementLedger,
  PaymentWebhookLog,
  NotificationOutbox,
  SubscriptionPayment,
  orderItemSchema,
  addressSnapshotSchema,
  appliedCouponSchema,
  statusHistorySchema,
  couponRedemptionLogSchema,
  couponUserUsageSchema,
  settlementLedgerSchema,
  paymentWebhookLogSchema,
  notificationOutboxSchema,
  subscriptionPaymentAuditEntrySchema,
  subscriptionPaymentSchema,
  orderSchema,
  couponSchema,
  runIntegrationTests
};
