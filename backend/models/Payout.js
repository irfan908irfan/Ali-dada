'use strict';

const mongoose = require('mongoose');
const { Schema } = mongoose;

const PAYOUT_STATUSES = Object.freeze([
  'PENDING',
  'PROCESSING',
  'APPROVED',
  'PAID',
  'REJECTED',
  'FAILED',
  'CANCELLED'
]);

const PAYOUT_METHODS = Object.freeze([
  'BANK_TRANSFER',
  'JAZZCASH',
  'EASYPAISA'
]);

const ACTIVE_PAYOUT_STATUSES = Object.freeze([
  'PENDING',
  'PROCESSING',
  'APPROVED'
]);

const TERMINAL_PAYOUT_STATUSES = Object.freeze([
  'PAID',
  'REJECTED',
  'FAILED',
  'CANCELLED'
]);

// پلینز اور پے آؤٹ فیچرز
const SUBSCRIPTION_PLANS = Object.freeze(['FREE', 'STARTER', 'PRO']);

const PAYOUT_FEATURES = Object.freeze([
  'BASIC_PAYOUT',
  'INSTANT_DISBURSEMENT',
  'PRIORITY_QUEUE',
  'CUSTOM_MINIMUM_THRESHOLD',
  'AUTO_PAYOUT_SCHEDULING',
  'BULK_OR_SPLIT_PAYOUTS',
  'DETAILED_RECONCILIATION_EXPORT'
]);

const PLAN_PAYOUT_PERMISSIONS = Object.freeze({
  FREE: Object.freeze({
    plan: 'FREE',
    canRequestPayout: true,
    allowedMethods: Object.freeze(['BANK_TRANSFER', 'JAZZCASH', 'EASYPAISA']),
    minPayoutMinor: 50000, // 500 PKR
    maxSinglePayoutMinor: 5000000, // 50,000 PKR
    allowCustomMinimumThreshold: false,
    allowInstantDisbursement: false,
    allowPriorityQueue: false,
    allowAutoScheduling: false,
    allowBulkOrSplit: false,
    allowDetailedReconciliation: false,
    gracePeriodDaysAfterExpiry: 0,
    features: Object.freeze(['BASIC_PAYOUT'])
  }),
  STARTER: Object.freeze({
    plan: 'STARTER',
    canRequestPayout: true,
    allowedMethods: Object.freeze(['BANK_TRANSFER', 'JAZZCASH', 'EASYPAISA']),
    minPayoutMinor: 25000, // 250 PKR
    maxSinglePayoutMinor: 25000000, // 250,000 PKR
    allowCustomMinimumThreshold: true,
    allowInstantDisbursement: false,
    allowPriorityQueue: true,
    allowAutoScheduling: true,
    allowBulkOrSplit: false,
    allowDetailedReconciliation: true,
    gracePeriodDaysAfterExpiry: 3,
    features: Object.freeze([
      'BASIC_PAYOUT',
      'PRIORITY_QUEUE',
      'CUSTOM_MINIMUM_THRESHOLD',
      'AUTO_PAYOUT_SCHEDULING',
      'DETAILED_RECONCILIATION_EXPORT'
    ])
  }),
  PRO: Object.freeze({
    plan: 'PRO',
    canRequestPayout: true,
    allowedMethods: Object.freeze(['BANK_TRANSFER', 'JAZZCASH', 'EASYPAISA']),
    minPayoutMinor: 10000, // 100 PKR
    maxSinglePayoutMinor: 50000000000, // 500,000,000 PKR
    allowCustomMinimumThreshold: true,
    allowInstantDisbursement: true,
    allowPriorityQueue: true,
    allowAutoScheduling: true,
    allowBulkOrSplit: true,
    allowDetailedReconciliation: true,
    gracePeriodDaysAfterExpiry: 7,
    features: Object.freeze([
      'BASIC_PAYOUT',
      'INSTANT_DISBURSEMENT',
      'PRIORITY_QUEUE',
      'CUSTOM_MINIMUM_THRESHOLD',
      'AUTO_PAYOUT_SCHEDULING',
      'BULK_OR_SPLIT_PAYOUTS',
      'DETAILED_RECONCILIATION_EXPORT'
    ])
  })
});

// واحد معیاری مالیاتی یونٹ: صرف Minor Units (پیسے)
// مثال: 500 PKR = 50,000 Minor Units
const DEFAULT_MIN_PAYOUT_MINOR = 50000;
const MAX_PAYOUT_MINOR = 50000000000; // 500,000,000 PKR in minor units

const NOTIFICATION_EVENT_TYPES = Object.freeze([
  'PAYOUT_REQUESTED',
  'PAYOUT_PENDING',
  'PAYOUT_PROCESSING',
  'PAYOUT_APPROVED',
  'PAYOUT_PAID',
  'PAYOUT_REJECTED',
  'PAYOUT_FAILED',
  'PAYOUT_REFERENCE_UPDATED',
  'PAYOUT_BALANCE_RELEASED',
  'PAYOUT_BALANCE_RESTORED',
  'PAYOUT_PLAN_RESTRICTION_APPLIED'
]);

const methodSnapshotSchema = new Schema(
  {
    methodType: {
      type: String,
      enum: {
        values: PAYOUT_METHODS,
        message: 'Unsupported payout method: {VALUE}.'
      },
      required: [true, 'Payout method type is required.'],
      trim: true
    },

    accountTitle: {
      type: String,
      required: [true, 'Account title is required.'],
      trim: true,
      minlength: [2, 'Account title must be at least 2 characters.'],
      maxlength: [120, 'Account title cannot exceed 120 characters.']
    },

    accountNumber: {
      type: String,
      required: [true, 'Account number is required.'],
      trim: true,
      minlength: [6, 'Account number must be at least 6 characters.'],
      maxlength: [100, 'Account number cannot exceed 100 characters.']
    },

    bankName: {
      type: String,
      default: '',
      trim: true,
      maxlength: [120, 'Bank name cannot exceed 120 characters.']
    },

    ibanOrRoutingCode: {
      type: String,
      default: '',
      trim: true,
      uppercase: true,
      maxlength: [64, 'IBAN or routing code cannot exceed 64 characters.']
    }
  },
  {
    _id: false
  }
);

const statusHistoryEntrySchema = new Schema(
  {
    fromStatus: {
      type: String,
      enum: PAYOUT_STATUSES,
      default: null
    },
    toStatus: {
      type: String,
      enum: PAYOUT_STATUSES,
      required: true
    },
    changedBy: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },
    reason: {
      type: String,
      default: '',
      trim: true,
      maxlength: [300, 'History reason cannot exceed 300 characters.']
    },
    changedAt: {
      type: Date,
      default: Date.now,
      required: true
    }
  },
  {
    _id: false
  }
);

const payoutNotificationLogSchema = new Schema(
  {
    event: {
      type: String,
      enum: NOTIFICATION_EVENT_TYPES,
      required: true
    },
    statusSnapshot: {
      type: String,
      enum: PAYOUT_STATUSES,
      required: true
    },
    dispatched: {
      type: Boolean,
      default: false,
      required: true
    },
    dispatchedAt: {
      type: Date,
      default: null
    },
    channel: {
      type: String,
      enum: ['IN_APP', 'EMAIL', 'SMS', 'WEBHOOK', 'SYSTEM'],
      default: 'SYSTEM'
    },
    message: {
      type: String,
      default: '',
      trim: true,
      maxlength: [300, 'Notification message cannot exceed 300 characters.']
    }
  },
  {
    _id: false
  }
);

const planContextSchema = new Schema(
  {
    subscriptionPlan: {
      type: String,
      enum: {
        values: SUBSCRIPTION_PLANS,
        message: 'Unsupported subscription plan: {VALUE}.'
      },
      default: 'FREE',
      required: true,
      immutable: true
    },
    effectivePlan: {
      type: String,
      enum: SUBSCRIPTION_PLANS,
      default: 'FREE',
      required: true
    },
    subscriptionExpiresAt: {
      type: Date,
      default: null
    },
    subscriptionExpired: {
      type: Boolean,
      default: false
    },
    requestedFeatures: {
      type: [String],
      enum: PAYOUT_FEATURES,
      default: []
    },
    restrictionReason: {
      type: String,
      default: '',
      trim: true,
      maxlength: [300, 'Restriction reason cannot exceed 300 characters.']
    }
  },
  {
    _id: false
  }
);

const payoutSchema = new Schema(
  {
    // Tenant Isolation & Ownership
    tenantId: {
      type: String,
      required: [true, 'Tenant ID is required for tenant isolation.'],
      trim: true,
      minlength: [1, 'Tenant ID cannot be empty.'],
      maxlength: [64, 'Tenant ID cannot exceed 64 characters.'],
      set: normalizeTenantId,
      immutable: true
    },

    creatorId: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      required: [true, 'Creator ID is required.'],
      immutable: true
    },

    // پلان اور سبسکرپشن اسنیپ شاٹ (درخواست کے وقت کی حالت)
    planContext: {
      type: planContextSchema,
      default: () => ({
        subscriptionPlan: 'FREE',
        effectivePlan: 'FREE',
        subscriptionExpiresAt: null,
        subscriptionExpired: false,
        requestedFeatures: [],
        restrictionReason: ''
      })
    },

    // واحد اور معیاری مالیاتی یونٹ: صرف Minor Units (پیسے)
    // API اور Frontend کے ساتھ معاہدہ: تمام رقم ہمیشہ Minor Units (Safe Integer) میں ہوگی
    amountMinor: {
      type: Number,
      required: [true, 'Payout amount (in minor units) is required.'],
      immutable: true,
      min: [1, 'Payout amount must be at least 1 minor unit.'],
      max: [MAX_PAYOUT_MINOR, 'Payout amount exceeds maximum allowed limit.'],
      validate: [
        {
          validator: Number.isSafeInteger,
          message: 'Payout amount must be a valid safe integer in minor units.'
        },
        {
          validator: function (val) {
            const minRequired =
              typeof this.minimumPayoutMinor === 'number' &&
              Number.isSafeInteger(this.minimumPayoutMinor) &&
              this.minimumPayoutMinor > 0
                ? this.minimumPayoutMinor
                : DEFAULT_MIN_PAYOUT_MINOR;
            return val >= minRequired;
          },
          message: function (props) {
            const minRequired =
              typeof this.minimumPayoutMinor === 'number' &&
              Number.isSafeInteger(this.minimumPayoutMinor) &&
              this.minimumPayoutMinor > 0
                ? this.minimumPayoutMinor
                : DEFAULT_MIN_PAYOUT_MINOR;
            return `Payout amount (${props.value}) cannot be less than minimum payout (${minRequired} minor units).`;
          }
        }
      ]
    },

    currencyUnit: {
      type: String,
      enum: ['PKR_MINOR'],
      default: 'PKR_MINOR',
      required: true,
      immutable: true
    },

    minimumPayoutMinor: {
      type: Number,
      default: DEFAULT_MIN_PAYOUT_MINOR,
      required: true,
      immutable: true,
      validate: {
        validator: (v) => Number.isSafeInteger(v) && v >= 1,
        message: 'Minimum payout threshold must be a positive safe integer.'
      }
    },

    // اکاؤنٹ اسنیپ شاٹ (درخواست کے وقت کی محفوظ نقل، بعد ازاں ناقابلِ تبدیلی)
    methodSnapshot: {
      type: methodSnapshotSchema,
      required: [true, 'Payout method snapshot is required.']
    },

    accountSnapshotLocked: {
      type: Boolean,
      default: true,
      required: true
    },

    status: {
      type: String,
      enum: {
        values: PAYOUT_STATUSES,
        message: 'Invalid payout status: {VALUE}.'
      },
      default: 'PENDING',
      required: true
    },

    // Idempotency & Disbursement Tracking
    idempotencyKey: {
      type: String,
      required: [true, 'Idempotency key is required to prevent duplicate payouts.'],
      trim: true,
      minlength: [8, 'Idempotency key must be at least 8 characters.'],
      maxlength: [160, 'Idempotency key cannot exceed 160 characters.'],
      immutable: true
    },

    disbursementKey: {
      type: String,
      default: undefined,
      trim: true,
      maxlength: [160, 'Disbursement key cannot exceed 160 characters.']
    },

    payoutReference: {
      type: String,
      default: '',
      trim: true,
      maxlength: [120, 'Payout reference cannot exceed 120 characters.']
    },

    rejectionReason: {
      type: String,
      default: '',
      trim: true,
      maxlength: [300, 'Rejection reason cannot exceed 300 characters.']
    },

    failureReason: {
      type: String,
      default: '',
      trim: true,
      maxlength: [300, 'Failure reason cannot exceed 300 characters.']
    },

    // بیلنس لاک، ریکنسلیشن اور بحالی (Locked Balance, Reconciliation & Recovery)
    balanceLocked: {
      type: Boolean,
      default: true,
      required: true
    },

    lockedAmountMinor: {
      type: Number,
      default: 0,
      required: true,
      validate: {
        validator: Number.isSafeInteger,
        message: 'Locked amount must be a safe integer in minor units.'
      },
      min: [0, 'Locked amount cannot be negative.']
    },

    balanceReleased: {
      type: Boolean,
      default: false,
      required: true
    },

    balanceRestored: {
      type: Boolean,
      default: false,
      required: true
    },

    reconciliation: {
      earningsAvailableBeforeMinor: {
        type: Number,
        default: 0,
        validate: {
          validator: Number.isSafeInteger,
          message: 'Earnings available before must be a safe integer.'
        }
      },
      earningsAvailableAfterMinor: {
        type: Number,
        default: 0,
        validate: {
          validator: Number.isSafeInteger,
          message: 'Earnings available after must be a safe integer.'
        }
      },
      reconciledAt: {
        type: Date,
        default: null
      },
      isBalanced: {
        type: Boolean,
        default: false
      }
    },

    // پروسیسنگ اور منظوری کی تفصیلات
    approvedBy: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },

    approvedAt: {
      type: Date,
      default: null
    },

    processedBy: {
      type: Schema.Types.ObjectId,
      ref: 'Creator',
      default: null
    },

    processedAt: {
      type: Date,
      default: null
    },

    // پے آؤٹ ہسٹری اور نوٹیفکیشن ٹریکنگ
    statusHistory: {
      type: [statusHistoryEntrySchema],
      default: []
    },

    notifications: {
      type: [payoutNotificationLogSchema],
      default: []
    }
  },
  {
    timestamps: true,
    versionKey: '__v',
    toJSON: { virtuals: true },
    toObject: { virtuals: true }
  }
);

payoutSchema.virtual('amount').get(function () {
  return this.amountMinor;
});

// -------------------- Indexes (بغیر کسی ڈپلیکیٹ انڈیکس کے) --------------------

// Tenant + Idempotency کے لیے منفرد انڈیکس
payoutSchema.index(
  { tenantId: 1, idempotencyKey: 1 },
  { unique: true, name: 'uniq_tenant_idempotency_key' }
);

// Disbursement Idempotency کے لیے منفرد جزوی انڈیکس (صرف non-empty string پر)
payoutSchema.index(
  { tenantId: 1, disbursementKey: 1 },
  {
    unique: true,
    partialFilterExpression: {
      disbursementKey: { $type: 'string', $gt: '' }
    },
    name: 'uniq_tenant_disbursement_key'
  }
);

// ایک ہی وقت میں کسی Creator کی متعدد فعال (PENDING / PROCESSING / APPROVED) درخواستوں کی روک تھام
payoutSchema.index(
  { tenantId: 1, creatorId: 1 },
  {
    unique: true,
    partialFilterExpression: {
      status: { $in: ['PENDING', 'PROCESSING', 'APPROVED'] }
    },
    name: 'uniq_tenant_creator_active_payout'
  }
);

// ہسٹری اور اسٹیٹس فلٹرنگ کے لیے کمپوزٹ انڈیکسز
payoutSchema.index(
  { tenantId: 1, creatorId: 1, createdAt: -1 },
  { name: 'idx_tenant_creator_created_desc' }
);

payoutSchema.index(
  { tenantId: 1, status: 1, createdAt: -1 },
  { name: 'idx_tenant_status_created_desc' }
);

payoutSchema.index(
  { tenantId: 1, creatorId: 1, status: 1 },
  { name: 'idx_tenant_creator_status' }
);

// -------------------- Plan, Expiry & Restriction Helpers --------------------

function normalizeTenantId(value) {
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

function normalizePlan(plan) {
  const normalized = String(plan || 'FREE').trim().toUpperCase();
  return SUBSCRIPTION_PLANS.includes(normalized) ? normalized : 'FREE';
}

function getPlanPermissions(plan) {
  const normalized = normalizePlan(plan);
  return PLAN_PAYOUT_PERMISSIONS[normalized];
}

function evaluateSubscriptionExpiry({
  plan,
  subscriptionExpiresAt = null,
  referenceDate = new Date()
}) {
  const normalizedPlan = normalizePlan(plan);
  const basePermissions = PLAN_PAYOUT_PERMISSIONS[normalizedPlan];

  if (normalizedPlan === 'FREE' || !subscriptionExpiresAt) {
    return {
      isExpired: false,
      withinGracePeriod: false,
      effectivePlan: normalizedPlan,
      expiresAt: subscriptionExpiresAt ? new Date(subscriptionExpiresAt) : null
    };
  }

  const expiryTime = new Date(subscriptionExpiresAt).getTime();
  const nowTime = new Date(referenceDate).getTime();

  if (Number.isNaN(expiryTime) || nowTime <= expiryTime) {
    return {
      isExpired: false,
      withinGracePeriod: false,
      effectivePlan: normalizedPlan,
      expiresAt: new Date(subscriptionExpiresAt)
    };
  }

  const graceMs = (basePermissions.gracePeriodDaysAfterExpiry || 0) * 24 * 60 * 60 * 1000;
  const withinGracePeriod = nowTime <= expiryTime + graceMs;

  // بنیادی پے آؤٹ کی سہولت برقرار رکھتے ہوئے ایکسپائرڈ پیڈ پلان کو FREE ایڈوانسڈ پرمیشنز تک محدود کیا جاتا ہے
  return {
    isExpired: true,
    withinGracePeriod,
    effectivePlan: withinGracePeriod ? normalizedPlan : 'FREE',
    expiresAt: new Date(subscriptionExpiresAt)
  };
}

function validatePlanAndRestrictions(doc) {
  const ctx = doc.planContext || {};
  const configuredPlan = normalizePlan(ctx.subscriptionPlan);
  const expiryState = evaluateSubscriptionExpiry({
    plan: configuredPlan,
    subscriptionExpiresAt: ctx.subscriptionExpiresAt,
    referenceDate: doc.createdAt || new Date()
  });

  const effectivePlan = normalizePlan(ctx.effectivePlan || expiryState.effectivePlan);
  const effectivePerms = getPlanPermissions(effectivePlan);
  const configuredPerms = getPlanPermissions(configuredPlan);

  if (!effectivePerms || !effectivePerms.canRequestPayout) {
    return 'Payout requests are not permitted for the current plan.';
  }

  // اگر سبسکرپشن کی مدت ختم ہو چکی ہو تو ایڈوانسڈ پلان فیچرز استعمال نہیں ہو سکتے
  if (expiryState.isExpired && !expiryState.withinGracePeriod) {
    if (effectivePlan !== 'FREE') {
      return 'Expired subscription cannot retain paid plan payout privileges.';
    }
    if (
      typeof doc.minimumPayoutMinor === 'number' &&
      doc.minimumPayoutMinor !== PLAN_PAYOUT_PERMISSIONS.FREE.minPayoutMinor
    ) {
      return `Subscription expired: custom minimum payout threshold is restricted; minimum required is ${PLAN_PAYOUT_PERMISSIONS.FREE.minPayoutMinor} minor units.`;
    }
  }

  // Method Check against plan allowedMethods
  const methodType = doc.methodSnapshot && doc.methodSnapshot.methodType;
  if (methodType && !effectivePerms.allowedMethods.includes(methodType)) {
    return `Payout method ${methodType} is not allowed on ${effectivePlan} plan.`;
  }

  // Maximum payout per request based on effective plan
  if (
    typeof doc.amountMinor === 'number' &&
    doc.amountMinor > effectivePerms.maxSinglePayoutMinor
  ) {
    return `Payout amount (${doc.amountMinor}) exceeds maximum single payout limit (${effectivePerms.maxSinglePayoutMinor}) for ${effectivePlan} plan.`;
  }

  // Custom minimum threshold restriction
  if (
    typeof doc.minimumPayoutMinor === 'number' &&
    doc.minimumPayoutMinor !== effectivePerms.minPayoutMinor &&
    !effectivePerms.allowCustomMinimumThreshold
  ) {
    return `Custom minimum payout threshold is not allowed on ${effectivePlan} plan.`;
  }

  // Requested Advanced Features Check
  const requestedFeatures = Array.isArray(ctx.requestedFeatures) ? ctx.requestedFeatures : [];
  for (const feature of requestedFeatures) {
    if (!PAYOUT_FEATURES.includes(feature)) {
      return `Unknown payout feature requested: ${feature}.`;
    }

    if (expiryState.isExpired && !expiryState.withinGracePeriod && feature !== 'BASIC_PAYOUT') {
      return `Feature ${feature} is restricted because the subscription has expired.`;
    }

    if (!effectivePerms.features.includes(feature)) {
      const allowedOnHigherPlan = configuredPerms.features.includes(feature);
      return allowedOnHigherPlan
        ? `Feature ${feature} is unavailable because ${configuredPlan} subscription is expired.`
        : `Feature ${feature} requires a higher subscription plan than ${effectivePlan}.`;
    }
  }

  return null;
}

// -------------------- Method & Account Snapshot Validation --------------------

function validateMethodSnapshot(snapshot) {
  if (!snapshot || !snapshot.methodType) {
    return 'Payout method details are required.';
  }

  const method = snapshot.methodType;
  const accountNumber = String(snapshot.accountNumber || '').trim();
  const bankName = String(snapshot.bankName || '').trim();
  const accountTitle = String(snapshot.accountTitle || '').trim();

  if (!accountTitle || accountTitle.length < 2) {
    return 'Valid account holder title is required.';
  }

  if (method === 'BANK_TRANSFER') {
    if (!bankName || bankName.length < 2) {
      return 'Bank name is required for BANK_TRANSFER.';
    }
    const cleanAcc = accountNumber.replace(/\s+/g, '');
    if (!/^[A-Z0-9]{8,34}$/i.test(cleanAcc)) {
      return 'Invalid bank account or IBAN format for BANK_TRANSFER.';
    }
  } else if (method === 'JAZZCASH' || method === 'EASYPAISA') {
    const digitsOnly = accountNumber.replace(/[\s-]/g, '');
    const isValidPkMobile = /^(03\d{9}|923\d{9})$/.test(digitsOnly);
    if (!isValidPkMobile) {
      return `Invalid ${method} mobile account number. Expected format: 03XXXXXXXXX or 923XXXXXXXXX.`;
    }
  }

  return null;
}

function validateReferenceForStatus(status, reference) {
  const ref = String(reference || '').trim();
  if (status === 'PAID' || status === 'PROCESSING') {
    if (!ref || ref.length < 4) {
      return `A valid payoutReference (at least 4 characters) is required when status is ${status}.`;
    }
  }
  if (ref && !/^[A-Za-z0-9._-]{4,120}$/.test(ref)) {
    return 'payoutReference contains invalid characters.';
  }
  return null;
}

function isValidStatusTransition(currentStatus, nextStatus) {
  const cur = String(currentStatus || '').trim().toUpperCase();
  const nxt = String(nextStatus || '').trim().toUpperCase();
  if (cur === nxt) return true;
  if (TERMINAL_PAYOUT_STATUSES.includes(cur)) {
    return false;
  }

  const allowedTransitions = {
    PENDING: ['PROCESSING', 'APPROVED', 'REJECTED', 'FAILED', 'CANCELLED'],
    APPROVED: ['PROCESSING', 'PAID', 'REJECTED', 'FAILED', 'CANCELLED'],
    PROCESSING: ['PAID', 'FAILED']
  };

  return (allowedTransitions[cur] || []).includes(nxt);
}

// -------------------- Pre-Validate & Pre-Save Hooks --------------------

payoutSchema.pre('validate', function () {
  const normalizedTenant = normalizeTenantId(this.tenantId);
  if (!normalizedTenant) {
    this.invalidate('tenantId', 'Tenant ID is required.');
  } else {
    this.tenantId = normalizedTenant;
  }

  if (!this.creatorId) {
    this.invalidate('creatorId', 'Creator ID is required.');
  }

  // نئی دستاویز پر اگر minimumPayoutMinor صراحتاً سیٹ نہیں ہوا تو پلان کے مطابق طے کریں
  if (this.isNew) {
    const configuredPlan = normalizePlan(this.planContext && this.planContext.subscriptionPlan);
    const expiryState = evaluateSubscriptionExpiry({
      plan: configuredPlan,
      subscriptionExpiresAt: this.planContext && this.planContext.subscriptionExpiresAt,
      referenceDate: new Date()
    });
    const effectivePlan = expiryState.effectivePlan;
    const planPerms = getPlanPermissions(effectivePlan);

    if (!this.planContext) {
      this.planContext = {};
    }
    this.planContext.subscriptionPlan = configuredPlan;
    this.planContext.effectivePlan = effectivePlan;
    this.planContext.subscriptionExpired = expiryState.isExpired;

    if (
      (this.minimumPayoutMinor === undefined ||
        this.minimumPayoutMinor === null ||
        this.minimumPayoutMinor === DEFAULT_MIN_PAYOUT_MINOR) &&
      !planPerms.allowCustomMinimumThreshold
    ) {
      this.minimumPayoutMinor = planPerms.minPayoutMinor;
    } else if (
      this.isModified('minimumPayoutMinor') &&
      !planPerms.allowCustomMinimumThreshold
    ) {
      this.minimumPayoutMinor = planPerms.minPayoutMinor;
    }
  }

  // پلان، سبسکرپشن ایکسپائری اور پے آؤٹ ریسٹرکشن ویلیڈیشن
  const planErr = validatePlanAndRestrictions(this);
  if (planErr) {
    this.invalidate('planContext', planErr);
  }

  // نئی درخواست پر اگر balanceLocked فعال ہے تو lockedAmountMinor کو amountMinor کے برابر کریں
  if (this.isNew && this.balanceLocked && (!this.lockedAmountMinor || this.lockedAmountMinor === 0)) {
    this.lockedAmountMinor = this.amountMinor;
  }

  // Ownership تحفظ: Creator خود اپنا Approver یا Processor نہیں ہو سکتا
  if (this.creatorId && this.approvedBy && String(this.creatorId) === String(this.approvedBy)) {
    this.invalidate('approvedBy', 'Creator cannot self-approve their own payout.');
  }

  if (this.creatorId && this.processedBy && String(this.creatorId) === String(this.processedBy)) {
    this.invalidate('processedBy', 'Creator cannot self-process their own payout.');
  }

  // Method Snapshot Validation
  const methodErr = validateMethodSnapshot(this.methodSnapshot);
  if (methodErr) {
    this.invalidate('methodSnapshot', methodErr);
  }

  // Payout Reference Validation
  const refErr = validateReferenceForStatus(this.status, this.payoutReference);
  if (refErr) {
    this.invalidate('payoutReference', refErr);
  }

  // Rejection / Failure Reason Validation
  if (this.status === 'REJECTED' && !String(this.rejectionReason || '').trim()) {
    this.invalidate('rejectionReason', 'Rejection reason is required when payout is rejected.');
  }

  if (this.status === 'FAILED' && !String(this.failureReason || '').trim()) {
    this.invalidate('failureReason', 'Failure reason is required when payout fails.');
  }

  // Locked Balance Validation
  if (this.balanceLocked && this.lockedAmountMinor !== this.amountMinor) {
    this.invalidate(
      'lockedAmountMinor',
      'Locked balance must match payout amountMinor when balanceLocked is true.'
    );
  }

  // اگر نئی دستاویز ہے تو ابتدائی ہسٹری اور نوٹیفکیشن ایونٹس شامل کریں
  if (this.isNew) {
    if (!this.statusHistory || this.statusHistory.length === 0) {
      this.statusHistory = [
        {
          fromStatus: null,
          toStatus: this.status || 'PENDING',
          changedBy: this.creatorId,
          reason: 'Payout request created.',
          changedAt: new Date()
        }
      ];
    }

    if (!this.notifications || this.notifications.length === 0) {
      this.notifications = [
        {
          event: 'PAYOUT_REQUESTED',
          statusSnapshot: this.status || 'PENDING',
          dispatched: false,
          channel: 'SYSTEM',
          message: 'Payout request submitted.'
        },
        {
          event: 'PAYOUT_PENDING',
          statusSnapshot: 'PENDING',
          dispatched: false,
          channel: 'SYSTEM',
          message: 'Payout is awaiting review.'
        }
      ];

      if (
        this.planContext &&
        (this.planContext.subscriptionExpired ||
          (this.planContext.restrictionReason &&
            String(this.planContext.restrictionReason).trim().length > 0))
      ) {
        this.notifications.push({
          event: 'PAYOUT_PLAN_RESTRICTION_APPLIED',
          statusSnapshot: this.status || 'PENDING',
          dispatched: false,
          channel: 'SYSTEM',
          message:
            this.planContext.restrictionReason ||
            'Payout applied under plan or subscription expiry rules.'
        });
      }
    }
  }
});

payoutSchema.pre('save', function () {
  if (!this.isNew && this.isModified('tenantId')) {
    throw new Error('tenantId is immutable and cannot be modified.');
  }

  // Account Snapshot Protection: تخلیق کے بعد اکاؤنٹ اسنیپ شاٹ تبدیل نہیں ہو سکتا
  if (!this.isNew && this.accountSnapshotLocked && this.isModified('methodSnapshot')) {
    throw new Error('Account snapshot is locked and cannot be modified after creation.');
  }

  // Status Transition, Approval & Processing Protection
  if (!this.isNew && this.isModified('status')) {
    const rawPrevStatus = this.$locals.previousStatus;
    const prevStatus = rawPrevStatus
      ? String(rawPrevStatus).trim().toUpperCase()
      : null;
    if (prevStatus && !isValidStatusTransition(prevStatus, this.status)) {
      throw new Error(`Invalid payout status transition from ${prevStatus} to ${this.status}.`);
    }

    if (prevStatus === 'PROCESSING' && this.status !== 'PAID' && this.status !== 'FAILED') {
      throw new Error('Payout currently in PROCESSING can only transition to PAID or FAILED.');
    }

    if (this.status === 'APPROVED') {
      if (!this.approvedBy) {
        throw new Error('approvedBy is required to approve a payout.');
      }
      this.approvedAt = this.approvedAt || new Date();
      this.queueNotification('PAYOUT_APPROVED', 'Payout request approved.');
    }

    if (this.status === 'PROCESSING') {
      if (!this.processedBy) {
        throw new Error('processedBy is required when moving payout to PROCESSING.');
      }
      this.queueNotification('PAYOUT_PROCESSING', 'Payout disbursement is in progress.');
    }

    if (this.status === 'PAID') {
      if (!this.processedBy) {
        throw new Error('processedBy is required when marking payout as PAID.');
      }
      if (!String(this.payoutReference || '').trim()) {
        throw new Error('payoutReference is required when marking payout as PAID.');
      }
      this.processedAt = this.processedAt || new Date();
      this.balanceLocked = false;
      this.lockedAmountMinor = 0;
      this.balanceReleased = true;
      this.queueNotification('PAYOUT_PAID', 'Payout has been successfully paid.');
      this.queueNotification('PAYOUT_BALANCE_RELEASED', 'Locked payout balance released as settled.');
    }

    if (this.status === 'REJECTED') {
      if (!this.processedBy) {
        throw new Error('processedBy is required when rejecting a payout.');
      }
      this.processedAt = this.processedAt || new Date();
      this.balanceLocked = false;
      this.lockedAmountMinor = 0;
      this.balanceRestored = true;
      this.queueNotification('PAYOUT_REJECTED', this.rejectionReason || 'Payout request rejected.');
      this.queueNotification('PAYOUT_BALANCE_RESTORED', 'Payout amount restored to creator balance.');
    }

    if (this.status === 'FAILED') {
      if (!this.processedBy) {
        throw new Error('processedBy is required when marking payout as FAILED.');
      }
      this.processedAt = this.processedAt || new Date();
      this.balanceLocked = false;
      this.lockedAmountMinor = 0;
      this.balanceRestored = true;
      this.queueNotification('PAYOUT_FAILED', this.failureReason || 'Payout disbursement failed.');
      this.queueNotification('PAYOUT_BALANCE_RESTORED', 'Payout amount restored after failure.');
    }

    if (this.status === 'CANCELLED') {
      this.balanceLocked = false;
      this.lockedAmountMinor = 0;
      this.balanceRestored = true;
      this.queueNotification('PAYOUT_BALANCE_RESTORED', 'Payout cancelled and balance restored.');
    }

    this.statusHistory.push({
      fromStatus: prevStatus || null,
      toStatus: this.status,
      changedBy: this.processedBy || this.approvedBy || this.creatorId,
      reason: this.rejectionReason || this.failureReason || `Status updated to ${this.status}.`,
      changedAt: new Date()
    });
  }

  // Payout Reference اپڈیٹ ہونے پر نوٹیفکیشن
  if (!this.isNew && this.isModified('payoutReference') && String(this.payoutReference || '').trim()) {
    this.queueNotification(
      'PAYOUT_REFERENCE_UPDATED',
      `Payout reference updated to ${this.payoutReference}.`
    );
  }
});

// ڈائریکٹ query updates (findOneAndUpdate / updateOne) کو اسٹیٹس ٹرانزیشن اور tenantId رولز سے بائی پاس ہونے سے روکنے کے لیے گارڈ
payoutSchema.pre(['findOneAndUpdate', 'updateOne', 'updateMany'], function () {
  const update = this.getUpdate() || {};
  const setPayload = update.$set || update;
  const hasTenantMutation =
    Object.prototype.hasOwnProperty.call(update, 'tenantId') ||
    (update.$set && Object.prototype.hasOwnProperty.call(update.$set, 'tenantId')) ||
    (update.$unset && Object.prototype.hasOwnProperty.call(update.$unset, 'tenantId')) ||
    (update.$rename && Object.prototype.hasOwnProperty.call(update.$rename, 'tenantId'));
  if (hasTenantMutation) {
    throw new Error('tenantId is immutable and cannot be modified via query updates.');
  }
  if (setPayload && Object.prototype.hasOwnProperty.call(setPayload, 'status')) {
    throw new Error(
      'Direct status updates via query are blocked. Load the document and call .save() to enforce state machine, history, and notifications.'
    );
  }
});

// پچھلا اسٹیٹس محفوظ کرنے کے لیے post-init hook
payoutSchema.post('init', function () {
  this.$locals.previousStatus = this.status;
});

function blockPayoutPhysicalDelete() {
  throw new Error('Financial payout records are immutable and cannot be physically deleted.');
}

payoutSchema.pre('deleteOne', { document: true, query: true }, blockPayoutPhysicalDelete);
payoutSchema.pre(['deleteMany', 'findOneAndDelete', 'bulkWrite'], blockPayoutPhysicalDelete);

// -------------------- Instance Methods --------------------

payoutSchema.methods.queueNotification = function (event, message = '', channel = 'SYSTEM') {
  if (!NOTIFICATION_EVENT_TYPES.includes(event)) {
    throw new Error(`Unsupported notification event: ${event}`);
  }
  this.notifications.push({
    event,
    statusSnapshot: this.status,
    dispatched: false,
    dispatchedAt: null,
    channel,
    message
  });
};

payoutSchema.methods.markNotificationDispatched = function (event, channel = 'SYSTEM') {
  for (let i = this.notifications.length - 1; i >= 0; i -= 1) {
    const item = this.notifications[i];
    if (item.event === event && (!channel || item.channel === channel) && !item.dispatched) {
      item.dispatched = true;
      item.dispatchedAt = new Date();
      break;
    }
  }
};

payoutSchema.methods.recordReconciliation = function ({
  earningsAvailableBeforeMinor,
  earningsAvailableAfterMinor
}) {
  if (
    !Number.isSafeInteger(earningsAvailableBeforeMinor) ||
    !Number.isSafeInteger(earningsAvailableAfterMinor)
  ) {
    throw new Error('Reconciliation balances must be safe integers in minor units.');
  }

  this.reconciliation = {
    earningsAvailableBeforeMinor,
    earningsAvailableAfterMinor,
    reconciledAt: new Date(),
    isBalanced:
      earningsAvailableBeforeMinor - earningsAvailableAfterMinor === this.amountMinor
  };
};

payoutSchema.methods.hasFeatureAccess = function (featureName) {
  if (!PAYOUT_FEATURES.includes(featureName)) {
    return false;
  }
  const effectivePlan = normalizePlan(this.planContext && this.planContext.effectivePlan);
  const perms = getPlanPermissions(effectivePlan);
  return Boolean(perms && perms.features.includes(featureName));
};

// -------------------- Static Helpers (Tenant Isolated & Plan Aware) --------------------

payoutSchema.statics.getPlanPermissions = function (plan) {
  return getPlanPermissions(plan);
};

payoutSchema.statics.validatePayoutRequestEligibility = function ({
  plan = 'FREE',
  subscriptionExpiresAt = null,
  amountMinor,
  minimumPayoutMinor = null,
  methodType,
  requestedFeatures = [],
  referenceDate = new Date()
}) {
  const configuredPlan = normalizePlan(plan);
  const expiryState = evaluateSubscriptionExpiry({
    plan: configuredPlan,
    subscriptionExpiresAt,
    referenceDate
  });
  const effectivePerms = getPlanPermissions(expiryState.effectivePlan);

  const checkDoc = {
    amountMinor,
    minimumPayoutMinor:
      typeof minimumPayoutMinor === 'number'
        ? minimumPayoutMinor
        : effectivePerms.minPayoutMinor,
    methodSnapshot: methodType ? { methodType } : null,
    createdAt: referenceDate,
    planContext: {
      subscriptionPlan: configuredPlan,
      effectivePlan: expiryState.effectivePlan,
      subscriptionExpiresAt,
      subscriptionExpired: expiryState.isExpired,
      requestedFeatures
    }
  };

  const restrictionError = validatePlanAndRestrictions(checkDoc);
  return {
    allowed: !restrictionError,
    reason: restrictionError || null,
    configuredPlan,
    effectivePlan: expiryState.effectivePlan,
    subscriptionExpired: expiryState.isExpired,
    withinGracePeriod: expiryState.withinGracePeriod,
    permissions: effectivePerms
  };
};

payoutSchema.methods.assertTenantOwnership = function (tenantId, creatorId = null) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (!normalizedTenant) {
    throw new Error('Valid tenantId is required for payout ownership verification.');
  }
  if (normalizeTenantId(this.tenantId) !== normalizedTenant) {
    throw new Error('Cross-tenant payout access denied.');
  }
  if (creatorId && String(this.creatorId) !== String(creatorId)) {
    throw new Error('Payout creator ownership mismatch.');
  }
  return true;
};

payoutSchema.statics.findByIdForTenant = async function ({
  payoutId,
  tenantId,
  creatorId = null,
  session = null
}) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (!normalizedTenant || !payoutId) {
    throw new Error('Both tenantId and payoutId are required.');
  }
  const queryFilter = { _id: payoutId, tenantId: normalizedTenant };
  if (creatorId) {
    queryFilter.creatorId = creatorId;
  }
  const query = this.findOne(queryFilter);
  if (session) {
    query.session(session);
  }
  return query;
};

payoutSchema.statics.getCreatorPayoutHistory = function ({
  tenantId,
  creatorId,
  status = null,
  limit = 20,
  skip = 0
}) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (!normalizedTenant || !creatorId) {
    throw new Error('Both tenantId and creatorId are required to fetch payout history.');
  }

  const query = { tenantId: normalizedTenant, creatorId };
  if (status) {
    query.status = status;
  }

  return this.find(query)
    .sort({ createdAt: -1 })
    .skip(Math.max(0, Number(skip) || 0))
    .limit(Math.min(100, Math.max(1, Number(limit) || 20)));
};

payoutSchema.statics.hasActivePayoutForCreator = async function (tenantId, creatorId) {
  const normalizedTenant = normalizeTenantId(tenantId);
  if (!normalizedTenant || !creatorId) {
    throw new Error('Both tenantId and creatorId are required.');
  }

  const existing = await this.findOne({
    tenantId: normalizedTenant,
    creatorId,
    status: { $in: ACTIVE_PAYOUT_STATUSES }
  }).select('_id status amountMinor createdAt');

  return Boolean(existing);
};

payoutSchema.statics.CONSTANTS = Object.freeze({
  PAYOUT_STATUSES,
  PAYOUT_METHODS,
  ACTIVE_PAYOUT_STATUSES,
  TERMINAL_PAYOUT_STATUSES,
  SUBSCRIPTION_PLANS,
  PAYOUT_FEATURES,
  PLAN_PAYOUT_PERMISSIONS,
  DEFAULT_MIN_PAYOUT_MINOR,
  MAX_PAYOUT_MINOR,
  NOTIFICATION_EVENT_TYPES
});

const Payout = mongoose.models.Payout || mongoose.model('Payout', payoutSchema);

module.exports = Payout;
