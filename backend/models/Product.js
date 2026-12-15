'use strict';

const mongoose = require('mongoose');
const net = require('net');

const ALLOWED_CURRENCIES = [
  'PKR',
  'INR',
  'USD',
  'EUR',
  'GBP',
  'AED',
  'SAR'
];

const MAX_IMAGES = 10;
const MAX_TAGS = 20;
const MAX_VARIANTS = 50;
const MAX_PRICE_MINOR_UNITS = 100_000_000_000;
const MAX_WEIGHT_GRAMS = 500_000;
const MAX_LOW_STOCK_THRESHOLD = 10_000;
const MAX_SEARCH_TERM_LENGTH = 120;

const SKU_REGEX =
  /^(?!.*--)[A-Z0-9][A-Z0-9-]{0,48}[A-Z0-9]$/;

const SLUG_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

const NOTIFICATION_EVENTS = Object.freeze({
  PRODUCT_CREATED: 'PRODUCT_CREATED',
  PRODUCT_UPDATED: 'PRODUCT_UPDATED',
  PRODUCT_DELETED: 'PRODUCT_DELETED',
  LOW_STOCK: 'LOW_STOCK',
  OUT_OF_STOCK: 'OUT_OF_STOCK',
  STOCK_RESTORED: 'STOCK_RESTORED',
  PRODUCT_DEACTIVATED: 'PRODUCT_DEACTIVATED',
  PRODUCT_REACTIVATED: 'PRODUCT_REACTIVATED',
  VARIANT_LOW_STOCK: 'VARIANT_LOW_STOCK',
  VARIANT_OUT_OF_STOCK: 'VARIANT_OUT_OF_STOCK',
  VARIANT_STOCK_RESTORED: 'VARIANT_STOCK_RESTORED',
  OWNERSHIP_SECURITY_ALERT: 'OWNERSHIP_SECURITY_ALERT'
});

// --------------------------------------------------
// 1. Common & Security Helpers
// --------------------------------------------------

function isSafeInteger(value) {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value)
  );
}

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value)
  );
}

function stripControlChars(value) {
  if (typeof value !== 'string') return '';

  return value
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim();
}

function normalizeTenantId(value) {
  if (typeof value !== 'string') return 'default-tenant';

  const cleaned = stripControlChars(value)
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 64);

  return cleaned || 'default-tenant';
}

function toObjectIdString(id) {
  if (!id) return '';
  if (typeof id === 'string') return id.trim();
  if (id instanceof mongoose.Types.ObjectId) return id.toString();
  if (isPlainObject(id) && id._id) return String(id._id);
  return String(id);
}

function isValidObjectId(id) {
  const str = toObjectIdString(id);
  return Boolean(str) && mongoose.Types.ObjectId.isValid(str);
}

function slugifyTitle(value) {
  if (typeof value !== 'string') return '';

  return stripControlChars(value)
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9\s-]/g, ' ')
    .trim()
    .replace(/[\s_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 140);
}

function normalizeSlug(rawSlug, fallbackName = '') {
  const fromSlug =
    typeof rawSlug === 'string' && stripControlChars(rawSlug)
      ? slugifyTitle(rawSlug)
      : '';

  if (fromSlug) {
    return fromSlug;
  }

  return slugifyTitle(fallbackName);
}

function normalizeSku(value) {
  if (typeof value !== 'string') return '';

  return stripControlChars(value).toUpperCase();
}

function validateSkuFormat(sku, label = 'SKU') {
  if (!sku || sku.length < 2 || !SKU_REGEX.test(sku)) {
    throw new Error(`Invalid ${label} format.`);
  }
}

function sanitizeTag(value) {
  if (typeof value !== 'string') return '';

  return stripControlChars(value)
    .replace(/[^\p{L}\p{N}\s_+#%.-]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
    .slice(0, 40);
}

function normalizeTagsArray(rawTags) {
  const cleaned = Array.isArray(rawTags)
    ? rawTags
        .map(sanitizeTag)
        .filter((tag) => /[\p{L}\p{N}]/u.test(tag))
    : [];

  const unique = [...new Set(cleaned)];

  if (unique.length > MAX_TAGS) {
    throw new Error(
      `Maximum ${MAX_TAGS} tags are allowed.`
    );
  }

  return unique;
}

function normalizeImagesAndPrimary(rawImages, rawImageUrl) {
  const cleanedImages = Array.isArray(rawImages)
    ? [
        ...new Set(
          rawImages.map(stripControlChars).filter(Boolean)
        )
      ]
    : [];

  let primaryImage = stripControlChars(rawImageUrl || '');

  if (primaryImage) {
    if (!cleanedImages.includes(primaryImage)) {
      if (cleanedImages.length >= MAX_IMAGES) {
        throw new Error(
          `Maximum ${MAX_IMAGES} images are allowed.`
        );
      }
      cleanedImages.unshift(primaryImage);
    }
  } else if (cleanedImages.length > 0) {
    primaryImage = cleanedImages[0];
  }

  if (cleanedImages.length > MAX_IMAGES) {
    throw new Error(
      `Maximum ${MAX_IMAGES} images are allowed.`
    );
  }

  return {
    images: cleanedImages,
    imageUrl: primaryImage
  };
}

function buildSeo(rawSeo, fallbackName, fallbackDesc, fallbackParts) {
  const seoObj = isPlainObject(rawSeo) ? rawSeo : {};
  let title = stripControlChars(seoObj.title || '');
  let description = stripControlChars(seoObj.description || '');

  if (!title && fallbackName) {
    title = stripControlChars(fallbackName).slice(0, 70);
  }

  if (!description) {
    const baseText =
      fallbackDesc ||
      (Array.isArray(fallbackParts)
        ? fallbackParts.filter(Boolean).join(' - ')
        : '');
    description = stripControlChars(baseText).slice(0, 160);
  }

  return {
    title: title.slice(0, 70),
    description: description.slice(0, 160)
  };
}

function isPrivateIPv4(hostname) {
  const parts = hostname.split('.').map(Number);

  if (
    parts.length !== 4 ||
    parts.some(
      (part) =>
        !Number.isInteger(part) ||
        part < 0 ||
        part > 255
    )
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

  const host = stripControlChars(hostname)
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');

  if (
    !host ||
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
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

function isHttpAllowed() {
  return (
    process.env.NODE_ENV === 'development' ||
    process.env.ALLOW_HTTP_IMAGE_URLS === 'true'
  );
}

function validImageUrl(value) {
  if (value === undefined || value === null || value === '') {
    return true;
  }

  if (typeof value !== 'string') {
    return false;
  }

  const cleaned = stripControlChars(value);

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

    const allowedProtocols = isHttpAllowed()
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

function validatePriceAndCompareAt(price, compareAtPrice) {
  if (
    !isSafeInteger(price) ||
    price < 1 ||
    price > MAX_PRICE_MINOR_UNITS
  ) {
    throw new Error('Invalid product price.');
  }

  if (
    !isSafeInteger(compareAtPrice) ||
    compareAtPrice < 0 ||
    compareAtPrice > MAX_PRICE_MINOR_UNITS
  ) {
    throw new Error('Invalid compare-at price.');
  }

  if (compareAtPrice > 0 && compareAtPrice < price) {
    throw new Error(
      'Compare-at price must be greater than or equal to selling price.'
    );
  }
}

// --------------------------------------------------
// 2. Query & Update Helpers
// --------------------------------------------------

function getUpdatePaths(update) {
  if (!isPlainObject(update)) return [];

  const paths = [];

  for (const [key, value] of Object.entries(update)) {
    if (key.startsWith('$')) {
      if (isPlainObject(value)) {
        paths.push(...Object.keys(value));
      }
    } else {
      paths.push(key);
    }
  }

  return paths;
}

function updateContainsPath(update, fieldName) {
  return getUpdatePaths(update).some(
    (path) =>
      path === fieldName ||
      path.startsWith(`${fieldName}.`)
  );
}

function getUpdatedValue(update, fieldName, fallback) {
  let current = fallback;

  if (Object.prototype.hasOwnProperty.call(update, fieldName)) {
    current = update[fieldName];
  } else if (
    update.$set &&
    Object.prototype.hasOwnProperty.call(update.$set, fieldName)
  ) {
    current = update.$set[fieldName];
  }

  if (
    update.$inc &&
    Object.prototype.hasOwnProperty.call(update.$inc, fieldName) &&
    typeof update.$inc[fieldName] === 'number'
  ) {
    const baseNum = typeof current === 'number' ? current : 0;
    current = baseNum + update.$inc[fieldName];
  }

  return current;
}

function extractFullVariantsReplacement(update) {
  if (Array.isArray(update.variants)) {
    return update.variants;
  }

  if (
    update.$set &&
    Array.isArray(update.$set.variants)
  ) {
    return update.$set.variants;
  }

  return null;
}

function setUpdateValue(update, field, value) {
  if (update.$set && isPlainObject(update.$set)) {
    update.$set[field] = value;
  } else {
    update[field] = value;
  }
}

function removeImmutableUpdateFields(update) {
  delete update.createdAt;
  delete update.deletedAt;

  if (update.$set) {
    delete update.$set.createdAt;
    delete update.$set.deletedAt;
  }

  if (update.$setOnInsert) {
    delete update.$setOnInsert.createdAt;
    delete update.$setOnInsert.deletedAt;
  }
}

// --------------------------------------------------
// 3. Variant Normalization & Validation
// --------------------------------------------------

function normalizeAndValidateVariants(variants, basePrice) {
  if (!Array.isArray(variants)) {
    throw new Error('Variants must be an array.');
  }

  if (variants.length > MAX_VARIANTS) {
    throw new Error(
      `Maximum ${MAX_VARIANTS} variants are allowed.`
    );
  }

  if (
    typeof basePrice !== 'number' ||
    !Number.isSafeInteger(basePrice) ||
    basePrice < 1
  ) {
    throw new Error('Invalid base product price.');
  }

  const seenSkus = new Set();
  const seenCombinations = new Set();

  let totalStock = 0;

  const normalizedVariants = variants.map((rawVariant) => {
    if (!isPlainObject(rawVariant)) {
      throw new Error('Invalid variant data.');
    }

    const size = stripControlChars(rawVariant.size || '');
    const color = stripControlChars(rawVariant.color || '');
    const material = stripControlChars(rawVariant.material || '');
    const style = stripControlChars(rawVariant.style || '');
    const sku = normalizeSku(rawVariant.sku || '');

    const stock =
      rawVariant.stock === undefined ? 0 : rawVariant.stock;

    const additionalPrice =
      rawVariant.additionalPrice === undefined
        ? 0
        : rawVariant.additionalPrice;

    const lowStockThreshold =
      rawVariant.lowStockThreshold === undefined
        ? 3
        : rawVariant.lowStockThreshold;

    if (!size && !color && !material && !style) {
      throw new Error(
        'Each variant must have at least one attribute.'
      );
    }

    if (
      typeof additionalPrice !== 'number' ||
      !Number.isSafeInteger(additionalPrice) ||
      additionalPrice < 0 ||
      additionalPrice > MAX_PRICE_MINOR_UNITS
    ) {
      throw new Error(
        'Variant additional price must be a non-negative safe integer.'
      );
    }

    const combinedPrice = basePrice + additionalPrice;

    if (
      !Number.isSafeInteger(combinedPrice) ||
      combinedPrice > MAX_PRICE_MINOR_UNITS
    ) {
      throw new Error(
        'Variant combined price exceeds the allowed maximum.'
      );
    }

    if (!isSafeInteger(stock) || stock < 0) {
      throw new Error(
        'Variant stock must be a non-negative safe integer.'
      );
    }

    if (
      !isSafeInteger(lowStockThreshold) ||
      lowStockThreshold < 0 ||
      lowStockThreshold > MAX_LOW_STOCK_THRESHOLD
    ) {
      throw new Error('Invalid variant low-stock threshold.');
    }

    validateSkuFormat(sku, 'variant SKU');

    const combinationKey = [
      size.toLowerCase(),
      color.toLowerCase(),
      material.toLowerCase(),
      style.toLowerCase()
    ].join('::');

    if (seenCombinations.has(combinationKey)) {
      throw new Error(
        'Duplicate variant combination is not allowed.'
      );
    }

    if (seenSkus.has(sku)) {
      throw new Error(
        'Duplicate variant SKU in the same product.'
      );
    }

    seenCombinations.add(combinationKey);
    seenSkus.add(sku);

    totalStock += stock;

    if (!Number.isSafeInteger(totalStock)) {
      throw new Error(
        'Total variant stock exceeds safe integer limit.'
      );
    }

    const normalized = {
      size,
      color,
      material,
      style,
      additionalPrice,
      stock,
      lowStockThreshold,
      sku,
      lowStockAlertSent:
        stock > 0 && stock <= lowStockThreshold
          ? Boolean(rawVariant.lowStockAlertSent)
          : false,
      outOfStockAlertSent:
        stock === 0 ? Boolean(rawVariant.outOfStockAlertSent) : false
    };

    if (rawVariant._id) {
      normalized._id = rawVariant._id;
    }

    return normalized;
  });

  return {
    normalizedVariants,
    variantSkus: [...seenSkus],
    totalStock
  };
}

// --------------------------------------------------
// 4. Notification & Stock Alert Engine (Deduplicated)
// --------------------------------------------------

/**
 * Generates deduplicated notification payloads when stock changes
 * (for example during order checkout or restocking) without
 * re-firing on unrelated updates.
 */
function evaluateStockTransitionNotifications({
  productId,
  tenantId,
  creatorId,
  name,
  sku,
  prevStock,
  nextStock,
  threshold,
  prevLowAlertSent,
  prevOutAlertSent,
  source = 'SYSTEM',
  variant = null
}) {
  const events = [];
  const safeThreshold = isSafeInteger(threshold) ? threshold : 3;

  let lowStockAlertSent = Boolean(prevLowAlertSent);
  let outOfStockAlertSent = Boolean(prevOutAlertSent);

  const basePayload = {
    tenantId,
    creatorId,
    productId,
    productName: name,
    sku: variant ? variant.sku : sku,
    variantId: variant ? variant._id : null,
    variantLabel: variant
      ? [variant.size, variant.color, variant.material, variant.style]
          .filter(Boolean)
          .join(' / ')
      : null,
    previousStock: prevStock,
    currentStock: nextStock,
    lowStockThreshold: safeThreshold,
    source,
    occurredAt: new Date()
  };

  if (nextStock <= 0) {
    // Out of stock reached
    if (!outOfStockAlertSent) {
      events.push({
        type: variant
          ? NOTIFICATION_EVENTS.VARIANT_OUT_OF_STOCK
          : NOTIFICATION_EVENTS.OUT_OF_STOCK,
        dedupeKey: `${source}:${productId}:${variant ? variant._id : 'ROOT'}:OUT_OF_STOCK`,
        ...basePayload
      });
      outOfStockAlertSent = true;
    }
    // Clear low-stock flag so restocking from 0 can cleanly trigger low/restored logic
    lowStockAlertSent = false;
  } else {
    // Stock is positive (> 0)
    const wasOutOfStock = prevStock <= 0 || outOfStockAlertSent;
    outOfStockAlertSent = false;

    if (wasOutOfStock) {
      events.push({
        type: variant
          ? NOTIFICATION_EVENTS.VARIANT_STOCK_RESTORED
          : NOTIFICATION_EVENTS.STOCK_RESTORED,
        dedupeKey: `${source}:${productId}:${variant ? variant._id : 'ROOT'}:RESTORED`,
        ...basePayload
      });
    }

    if (nextStock <= safeThreshold) {
      // Fire low stock alert ONLY once while within threshold
      if (!lowStockAlertSent) {
        events.push({
          type: variant
            ? NOTIFICATION_EVENTS.VARIANT_LOW_STOCK
            : NOTIFICATION_EVENTS.LOW_STOCK,
          dedupeKey: `${source}:${productId}:${variant ? variant._id : 'ROOT'}:LOW_STOCK`,
          ...basePayload
        });
        lowStockAlertSent = true;
      }
    } else {
      // Stock recovered above threshold -> reset low stock alert flag
      lowStockAlertSent = false;
    }
  }

  return {
    events,
    lowStockAlertSent,
    outOfStockAlertSent
  };
}

function collectProductAndVariantStockEvents({
  docLike,
  prevStock,
  nextStock,
  prevVariantsMap = new Map(),
  nextVariants = [],
  source = 'SYSTEM'
}) {
  const notifications = [];
  const hasVariants = Array.isArray(nextVariants) && nextVariants.length > 0;

  if (hasVariants) {
    for (const v of nextVariants) {
      const vKey = v._id ? String(v._id) : v.sku;
      const prevV = prevVariantsMap.get(vKey);
      const prevVStock = prevV ? prevV.stock : v.stock;
      const prevVLowSent = prevV ? Boolean(prevV.lowStockAlertSent) : false;
      const prevVOutSent = prevV ? Boolean(prevV.outOfStockAlertSent) : false;

      const res = evaluateStockTransitionNotifications({
        productId: docLike._id,
        tenantId: docLike.tenantId,
        creatorId: docLike.creatorId,
        name: docLike.name,
        sku: docLike.sku,
        prevStock: prevVStock,
        nextStock: v.stock,
        threshold: v.lowStockThreshold,
        prevLowAlertSent: prevVLowSent,
        prevOutAlertSent: prevVOutSent,
        source,
        variant: v
      });

      v.lowStockAlertSent = res.lowStockAlertSent;
      v.outOfStockAlertSent = res.outOfStockAlertSent;
      notifications.push(...res.events);
    }

    // Keep root alert flags synchronized with aggregate stock without firing duplicate root alerts
    const rootEval = evaluateStockTransitionNotifications({
      productId: docLike._id,
      tenantId: docLike.tenantId,
      creatorId: docLike.creatorId,
      name: docLike.name,
      sku: docLike.sku,
      prevStock,
      nextStock,
      threshold: docLike.lowStockThreshold,
      prevLowAlertSent: Boolean(docLike.lowStockAlertSent),
      prevOutAlertSent: Boolean(docLike.outOfStockAlertSent),
      source,
      variant: null
    });

    docLike.lowStockAlertSent = rootEval.lowStockAlertSent;
    docLike.outOfStockAlertSent = rootEval.outOfStockAlertSent;
    notifications.push(...rootEval.events);
  } else {
    const rootEval = evaluateStockTransitionNotifications({
      productId: docLike._id,
      tenantId: docLike.tenantId,
      creatorId: docLike.creatorId,
      name: docLike.name,
      sku: docLike.sku,
      prevStock,
      nextStock,
      threshold: docLike.lowStockThreshold,
      prevLowAlertSent: Boolean(docLike.lowStockAlertSent),
      prevOutAlertSent: Boolean(docLike.outOfStockAlertSent),
      source,
      variant: null
    });

    docLike.lowStockAlertSent = rootEval.lowStockAlertSent;
    docLike.outOfStockAlertSent = rootEval.outOfStockAlertSent;
    notifications.push(...rootEval.events);
  }

  return notifications;
}

function queuePendingNotifications(target, notifications) {
  if (!Array.isArray(notifications) || notifications.length === 0) {
    return;
  }

  if (!Array.isArray(target._pendingNotifications)) {
    target._pendingNotifications = [];
  }

  const seenKeys = new Set(
    target._pendingNotifications.map((n) => `${n.type}:${n.dedupeKey}`)
  );

  for (const n of notifications) {
    const key = `${n.type}:${n.dedupeKey}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      target._pendingNotifications.push(n);
    }
  }
}

async function flushNotifications(notifications, dispatcher) {
  if (!Array.isArray(notifications) || notifications.length === 0) {
    return [];
  }

  const handler =
    typeof dispatcher === 'function'
      ? dispatcher
      : typeof productSchema.statics.notificationHandler === 'function'
        ? productSchema.statics.notificationHandler
        : null;

  if (!handler) {
    return notifications;
  }

  for (const event of notifications) {
    await handler(event);
  }

  return notifications;
}

// --------------------------------------------------
// 5. Variant Schema
// --------------------------------------------------

const variantSchema = new mongoose.Schema(
  {
    size: {
      type: String,
      trim: true,
      maxlength: 30,
      default: ''
    },

    color: {
      type: String,
      trim: true,
      maxlength: 30,
      default: ''
    },

    material: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },

    style: {
      type: String,
      trim: true,
      maxlength: 40,
      default: ''
    },

    additionalPrice: {
      type: Number,
      default: 0,
      min: 0,
      max: MAX_PRICE_MINOR_UNITS,
      validate: {
        validator: isSafeInteger,
        message: 'Additional price must be a safe integer.'
      }
    },

    stock: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'Variant stock must be a safe integer.'
      }
    },

    lowStockThreshold: {
      type: Number,
      default: 3,
      min: 0,
      max: MAX_LOW_STOCK_THRESHOLD,
      validate: {
        validator: isSafeInteger,
        message: 'Invalid variant low-stock threshold.'
      }
    },

    lowStockAlertSent: {
      type: Boolean,
      default: false
    },

    outOfStockAlertSent: {
      type: Boolean,
      default: false
    },

    sku: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 2,
      maxlength: 50,
      set: normalizeSku,
      match: [SKU_REGEX, 'Invalid variant SKU format.']
    }
  },
  {
    timestamps: false,
    strict: 'throw'
  }
);

// --------------------------------------------------
// 6. Main Product Schema
// --------------------------------------------------

const productSchema = new mongoose.Schema(
  {
    tenantId: {
      type: String,
      required: true,
      immutable: true,
      trim: true,
      minlength: 1,
      maxlength: 64,
      default: 'default-tenant',
      set: normalizeTenantId,
      index: true
    },

    creatorId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Creator',
      required: true,
      immutable: true,
      index: true
    },

    name: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 120
    },

    slug: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      minlength: 2,
      maxlength: 140,
      match: [SLUG_REGEX, 'Invalid product slug format.']
    },

    sku: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      minlength: 2,
      maxlength: 50,
      set: normalizeSku,
      match: [SKU_REGEX, 'Invalid product SKU format.']
    },

    skuRegistry: {
      type: [String],
      default: [],
      select: false
    },

    images: {
      type: [
        {
          type: String,
          trim: true,
          maxlength: 2048,
          set: stripControlChars,
          validate: {
            validator: validImageUrl,
            message: 'Invalid or unsafe image URL.'
          }
        }
      ],
      default: []
    },

    imageUrl: {
      type: String,
      trim: true,
      default: '',
      maxlength: 2048,
      set: stripControlChars,
      validate: {
        validator: validImageUrl,
        message: 'Invalid or unsafe primary image URL.'
      }
    },

    category: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 80,
      index: true
    },

    subcategory: {
      type: String,
      trim: true,
      maxlength: 80,
      default: ''
    },

    description: {
      type: String,
      trim: true,
      maxlength: 3000,
      default: ''
    },

    variants: {
      type: [variantSchema],
      default: []
    },

    weight: {
      type: Number,
      default: 0,
      min: 0,
      max: MAX_WEIGHT_GRAMS,
      validate: {
        validator: isSafeInteger,
        message: 'Weight must be a safe integer in grams.'
      }
    },

    brand: {
      type: String,
      trim: true,
      maxlength: 80,
      default: ''
    },

    tags: {
      type: [
        {
          type: String,
          trim: true,
          lowercase: true,
          maxlength: 40,
          set: sanitizeTag
        }
      ],
      default: []
    },

    seo: {
      title: {
        type: String,
        trim: true,
        maxlength: 70,
        default: ''
      },

      description: {
        type: String,
        trim: true,
        maxlength: 160,
        default: ''
      }
    },

    currency: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      enum: ALLOWED_CURRENCIES,
      default: 'PKR'
    },

    price: {
      type: Number,
      required: true,
      min: 1,
      max: MAX_PRICE_MINOR_UNITS,
      validate: {
        validator: isSafeInteger,
        message: 'Price must be a positive safe integer.'
      }
    },

    compareAtPrice: {
      type: Number,
      default: 0,
      min: 0,
      max: MAX_PRICE_MINOR_UNITS,
      validate: {
        validator: isSafeInteger,
        message: 'Compare-at price must be a safe integer.'
      }
    },

    stock: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'Stock must be a safe integer.'
      }
    },

    lowStockThreshold: {
      type: Number,
      default: 3,
      min: 0,
      max: MAX_LOW_STOCK_THRESHOLD,
      validate: {
        validator: isSafeInteger,
        message: 'Low-stock threshold must be a safe integer.'
      }
    },

    lowStockAlertSent: {
      type: Boolean,
      default: false
    },

    outOfStockAlertSent: {
      type: Boolean,
      default: false
    },

    ratingsAverage: {
      type: Number,
      default: 0,
      min: 0,
      max: 5,
      validate: {
        validator: (value) =>
          typeof value === 'number' &&
          Number.isFinite(value) &&
          value >= 0 &&
          value <= 5,
        message: 'Average rating must be between 0 and 5.'
      }
    },

    ratingsQuantity: {
      type: Number,
      default: 0,
      min: 0,
      validate: {
        validator: isSafeInteger,
        message: 'Ratings quantity must be a safe integer.'
      }
    },

    isActive: {
      type: Boolean,
      default: true,
      index: true
    },

    isDeleted: {
      type: Boolean,
      default: false,
      index: true
    },

    deletedAt: {
      type: Date,
      default: null
    }
  },
  {
    timestamps: true,
    strict: 'throw',

    toJSON: {
      virtuals: true,
      transform: (doc, result) => {
        delete result.__v;
        delete result.isDeleted;
        delete result.deletedAt;
        delete result.skuRegistry;
        delete result.lowStockAlertSent;
        delete result.outOfStockAlertSent;
        delete result._pendingNotifications;
        return result;
      }
    },

    toObject: {
      virtuals: true,
      transform: (doc, result) => {
        delete result.__v;
        delete result.isDeleted;
        delete result.deletedAt;
        delete result.skuRegistry;
        delete result.lowStockAlertSent;
        delete result.outOfStockAlertSent;
        delete result._pendingNotifications;
        return result;
      }
    }
  }
);

// --------------------------------------------------
// 7. Virtuals & Instance Helpers (Ownership, Stock, Checkout)
// --------------------------------------------------

productSchema.virtual('isOutOfStock').get(function () {
  return (this.stock ?? 0) <= 0;
});

productSchema.virtual('isLowStock').get(function () {
  const stock = this.stock ?? 0;
  const threshold = this.lowStockThreshold ?? 3;
  return stock > 0 && stock <= threshold;
});

productSchema.methods.assertOwnership = function (
  actorCreatorId,
  { tenantId = null, actorUserId = null } = {}
) {
  const docCreator = toObjectIdString(this.creatorId);
  const actorCreator = toObjectIdString(actorCreatorId);
  const normalizedTenant = tenantId ? normalizeTenantId(tenantId) : null;

  const tenantMismatch =
    normalizedTenant && this.tenantId !== normalizedTenant;
  const creatorMismatch =
    !docCreator || !actorCreator || docCreator !== actorCreator;

  if (tenantMismatch || creatorMismatch) {
    queuePendingNotifications(this, [
      {
        type: NOTIFICATION_EVENTS.OWNERSHIP_SECURITY_ALERT,
        dedupeKey: `OWNERSHIP:${this._id}:${actorCreator || 'UNKNOWN'}`,
        tenantId: this.tenantId,
        creatorId: this.creatorId,
        productId: this._id,
        productName: this.name,
        sku: this.sku,
        attemptedCreatorId: actorCreator || null,
        attemptedTenantId: normalizedTenant,
        actorUserId: actorUserId ? toObjectIdString(actorUserId) : null,
        occurredAt: new Date()
      }
    ]);

    throw new Error(
      'Ownership validation failed: unauthorized access to product.'
    );
  }

  return true;
};

productSchema.methods.toOrderLineItem = function ({
  variantId = null,
  quantity = 1
} = {}) {
  if (!isSafeInteger(quantity) || quantity < 1) {
    throw new Error('Quantity must be a positive safe integer.');
  }

  if (this.isDeleted) {
    throw new Error('Deleted product is not available for purchase.');
  }

  if (!this.isActive) {
    throw new Error('Inactive product is not available for purchase.');
  }

  const hasVariants = Array.isArray(this.variants) && this.variants.length > 0;

  if (hasVariants) {
    if (!variantId) {
      throw new Error('Variant selection is required for this product.');
    }

    const matchedVariant = this.variants.id
      ? this.variants.id(variantId)
      : this.variants.find(
          (v) => String(v._id) === String(variantId)
        );

    if (!matchedVariant) {
      throw new Error('Selected variant does not exist on this product.');
    }

    if (matchedVariant.stock <= 0 || matchedVariant.stock < quantity) {
      throw new Error('Insufficient stock for selected variant.');
    }

    const unitPrice = this.price + (matchedVariant.additionalPrice || 0);
    if (
      !isSafeInteger(unitPrice) ||
      unitPrice < 1 ||
      unitPrice > MAX_PRICE_MINOR_UNITS
    ) {
      throw new Error('Invalid variant unit price.');
    }

    return {
      tenantId: this.tenantId,
      creatorId: this.creatorId,
      productId: this._id,
      productSlug: this.slug,
      variantId: matchedVariant._id,
      sku: matchedVariant.sku,
      name: this.name,
      imageUrl: this.imageUrl,
      currency: this.currency,
      priceAtPurchase: unitPrice,
      compareAtPriceAtPurchase: this.compareAtPrice || 0,
      quantity
    };
  }

  if (variantId) {
    throw new Error('This product does not have variants.');
  }

  if (this.stock <= 0 || this.stock < quantity) {
    throw new Error('Insufficient product stock.');
  }

  return {
    tenantId: this.tenantId,
    creatorId: this.creatorId,
    productId: this._id,
    productSlug: this.slug,
    variantId: null,
    sku: this.sku,
    name: this.name,
    imageUrl: this.imageUrl,
    currency: this.currency,
    priceAtPurchase: this.price,
    compareAtPriceAtPurchase: this.compareAtPrice || 0,
    quantity
  };
};

// --------------------------------------------------
// 8. Static Service Helpers (Ownership, Restore, Search, Atomic Order Stock)
// --------------------------------------------------

productSchema.statics.setNotificationHandler = function (handler) {
  if (typeof handler !== 'function') {
    throw new Error('Notification handler must be a function.');
  }
  this.notificationHandler = handler;
};

productSchema.statics.verifyOwnershipOrAlert = async function ({
  productId,
  tenantId,
  actorCreatorId,
  actorUserId = null,
  session = null
}) {
  if (!isValidObjectId(productId)) {
    throw new Error('Invalid product ID.');
  }

  const normalizedTenant = normalizeTenantId(tenantId);
  const query = this.findOne({
    _id: productId,
    tenantId: normalizedTenant
  })
    .setOptions({ includeDeleted: true })
    .select('tenantId creatorId name sku isDeleted isActive');

  if (session) {
    query.session(session);
  }

  const doc = await query;

  if (!doc) {
    throw new Error('Product not found in tenant.');
  }

  try {
    doc.assertOwnership(actorCreatorId, {
      tenantId: normalizedTenant,
      actorUserId
    });
    return doc;
  } catch (err) {
    if (Array.isArray(doc._pendingNotifications) && doc._pendingNotifications.length > 0) {
      await flushNotifications(doc._pendingNotifications);
      doc._pendingNotifications = [];
    }
    throw err;
  }
};

productSchema.statics.restoreProduct = async function ({
  productId,
  tenantId,
  actorCreatorId,
  reactivate = false,
  session = null
}) {
  if (!isValidObjectId(productId)) {
    throw new Error('Invalid product ID.');
  }

  const normalizedTenant = normalizeTenantId(tenantId);
  const query = this.findOne({
    _id: productId,
    tenantId: normalizedTenant
  }).setOptions({ includeDeleted: true });

  if (session) {
    query.session(session);
  }

  const doc = await query;

  if (!doc) {
    throw new Error('Product not found.');
  }

  doc.assertOwnership(actorCreatorId, { tenantId: normalizedTenant });

  if (!doc.isDeleted) {
    throw new Error('Product is not deleted.');
  }

  // Prevent restoring a deleted product whose slug or SKUs now collide with an active product
  const conflictQuery = this.findOne({
    tenantId: normalizedTenant,
    _id: { $ne: doc._id },
    $or: [
      { slug: doc.slug },
      {
        creatorId: doc.creatorId,
        skuRegistry: { $in: doc.skuRegistry || [doc.sku] }
      }
    ]
  }).select('_id');

  if (session) {
    conflictQuery.session(session);
  }

  const conflict = await conflictQuery.lean();
  if (conflict) {
    throw new Error(
      'Cannot restore product: slug or SKU conflicts with an existing product.'
    );
  }

  doc.isDeleted = false;
  doc.deletedAt = null;
  if (reactivate) {
    doc.isActive = true;
  }

  await doc.save({ session });
  return doc;
};

productSchema.statics.buildSearchFilter = function ({
  tenantId,
  creatorId = null,
  category = null,
  subcategory = null,
  brand = null,
  tag = null,
  currency = null,
  minPrice = null,
  maxPrice = null,
  inStockOnly = false,
  searchText = ''
} = {}) {
  const filter = {
    tenantId: normalizeTenantId(tenantId),
    isActive: true,
    isDeleted: false
  };

  if (creatorId) {
    if (!isValidObjectId(creatorId)) {
      throw new Error('Invalid creatorId filter.');
    }
    filter.creatorId = new mongoose.Types.ObjectId(toObjectIdString(creatorId));
  }

  if (category !== null && category !== undefined) {
    const cleanCat = stripControlChars(String(category));
    if (!cleanCat || cleanCat.length > 80) {
      throw new Error('Invalid category filter.');
    }
    filter.category = cleanCat;
  }

  if (subcategory !== null && subcategory !== undefined && String(subcategory).trim() !== '') {
    const cleanSub = stripControlChars(String(subcategory));
    if (cleanSub.length > 80) {
      throw new Error('Invalid subcategory filter.');
    }
    filter.subcategory = cleanSub;
  }

  if (brand !== null && brand !== undefined && String(brand).trim() !== '') {
    const cleanBrand = stripControlChars(String(brand));
    if (cleanBrand.length > 80) {
      throw new Error('Invalid brand filter.');
    }
    filter.brand = cleanBrand;
  }

  if (tag !== null && tag !== undefined && String(tag).trim() !== '') {
    const cleanTag = sanitizeTag(String(tag));
    if (!cleanTag) {
      throw new Error('Invalid tag filter.');
    }
    filter.tags = cleanTag;
  }

  if (currency !== null && currency !== undefined && String(currency).trim() !== '') {
    const cleanCur = stripControlChars(String(currency)).toUpperCase();
    if (!ALLOWED_CURRENCIES.includes(cleanCur)) {
      throw new Error('Unsupported currency filter.');
    }
    filter.currency = cleanCur;
  }

  if (minPrice !== null || maxPrice !== null) {
    const priceCond = {};
    if (minPrice !== null) {
      if (!isSafeInteger(minPrice) || minPrice < 0 || minPrice > MAX_PRICE_MINOR_UNITS) {
        throw new Error('Invalid minPrice filter.');
      }
      priceCond.$gte = minPrice;
    }
    if (maxPrice !== null) {
      if (!isSafeInteger(maxPrice) || maxPrice < 0 || maxPrice > MAX_PRICE_MINOR_UNITS) {
        throw new Error('Invalid maxPrice filter.');
      }
      priceCond.$lte = maxPrice;
    }
    if (
      priceCond.$gte !== undefined &&
      priceCond.$lte !== undefined &&
      priceCond.$gte > priceCond.$lte
    ) {
      throw new Error('minPrice cannot be greater than maxPrice.');
    }
    filter.price = priceCond;
  }

  if (inStockOnly) {
    filter.stock = { $gt: 0 };
  }

  if (typeof searchText === 'string' && stripControlChars(searchText)) {
    const cleanedSearch = stripControlChars(searchText).slice(
      0,
      MAX_SEARCH_TERM_LENGTH
    );
    filter.$text = { $search: cleanedSearch };
  }

  return filter;
};

/**
 * Concurrency-safe atomic stock deduction for order placement.
 * Fires Low Stock / Out of Stock alerts ONLY on stock transition
 * so repeated unrelated updates never trigger duplicate alerts.
 */
productSchema.statics.deductStockForOrder = async function ({
  productId,
  tenantId,
  variantId = null,
  quantity = 1,
  orderId = null,
  session = null,
  notificationHandler = null
} = {}) {
  if (!isValidObjectId(productId)) {
    throw new Error('Invalid product ID.');
  }
  if (!isSafeInteger(quantity) || quantity < 1) {
    throw new Error('Quantity must be a positive safe integer.');
  }

  const normalizedTenant = normalizeTenantId(tenantId);
  const source = orderId ? `ORDER:${orderId}` : 'ORDER';

  const currentDoc = await this.findOne({
    _id: productId,
    tenantId: normalizedTenant,
    isActive: true,
    isDeleted: false
  })
    .session(session || null);

  if (!currentDoc) {
    throw new Error('Product is not available or does not exist.');
  }

  const hasVariants = Array.isArray(currentDoc.variants) && currentDoc.variants.length > 0;

  if (hasVariants) {
    if (!variantId || !isValidObjectId(variantId)) {
      throw new Error('Valid variantId is required for variant product.');
    }

    const variant = currentDoc.variants.id(variantId);
    if (!variant) {
      throw new Error('Variant not found on product.');
    }

    if (variant.stock < quantity || currentDoc.stock < quantity) {
      throw new Error('Insufficient variant stock for order.');
    }

    const prevVariantStock = variant.stock;
    const prevRootStock = currentDoc.stock;
    const nextVariantStock = prevVariantStock - quantity;
    const nextRootStock = Math.max(0, prevRootStock - quantity);

    const variantEval = evaluateStockTransitionNotifications({
      productId: currentDoc._id,
      tenantId: currentDoc.tenantId,
      creatorId: currentDoc.creatorId,
      name: currentDoc.name,
      sku: currentDoc.sku,
      prevStock: prevVariantStock,
      nextStock: nextVariantStock,
      threshold: variant.lowStockThreshold,
      prevLowAlertSent: Boolean(variant.lowStockAlertSent),
      prevOutAlertSent: Boolean(variant.outOfStockAlertSent),
      source,
      variant
    });

    const rootEval = evaluateStockTransitionNotifications({
      productId: currentDoc._id,
      tenantId: currentDoc.tenantId,
      creatorId: currentDoc.creatorId,
      name: currentDoc.name,
      sku: currentDoc.sku,
      prevStock: prevRootStock,
      nextStock: nextRootStock,
      threshold: currentDoc.lowStockThreshold,
      prevLowAlertSent: Boolean(currentDoc.lowStockAlertSent),
      prevOutAlertSent: Boolean(currentDoc.outOfStockAlertSent),
      source,
      variant: null
    });

    const updated = await this.findOneAndUpdate(
      {
        _id: currentDoc._id,
        tenantId: normalizedTenant,
        isActive: true,
        isDeleted: false,
        stock: { $gte: quantity },
        variants: {
          $elemMatch: {
            _id: variant._id,
            stock: { $gte: quantity }
          }
        }
      },
      {
        $inc: {
          stock: -quantity,
          'variants.$.stock': -quantity,
          __v: 1
        },
        $set: {
          'variants.$.lowStockAlertSent': variantEval.lowStockAlertSent,
          'variants.$.outOfStockAlertSent': variantEval.outOfStockAlertSent,
          lowStockAlertSent: rootEval.lowStockAlertSent,
          outOfStockAlertSent: rootEval.outOfStockAlertSent
        }
      },
      {
        new: true,
        session: session || null
      }
    );

    if (!updated) {
      throw new Error(
        'Concurrent stock modification conflict or insufficient stock.'
      );
    }

    const events = [...variantEval.events, ...rootEval.events];
    await flushNotifications(events, notificationHandler);
    return { product: updated, notifications: events };
  }

  if (variantId) {
    throw new Error('This product does not have variants.');
  }

  if (currentDoc.stock < quantity) {
    throw new Error('Insufficient product stock for order.');
  }

  const prevStock = currentDoc.stock;
  const nextStock = prevStock - quantity;

  const rootEval = evaluateStockTransitionNotifications({
    productId: currentDoc._id,
    tenantId: currentDoc.tenantId,
    creatorId: currentDoc.creatorId,
    name: currentDoc.name,
    sku: currentDoc.sku,
    prevStock,
    nextStock,
    threshold: currentDoc.lowStockThreshold,
    prevLowAlertSent: Boolean(currentDoc.lowStockAlertSent),
    prevOutAlertSent: Boolean(currentDoc.outOfStockAlertSent),
    source,
    variant: null
  });

  const updated = await this.findOneAndUpdate(
    {
      _id: currentDoc._id,
      tenantId: normalizedTenant,
      isActive: true,
      isDeleted: false,
      stock: { $gte: quantity }
    },
    {
      $inc: {
        stock: -quantity,
        __v: 1
      },
      $set: {
        lowStockAlertSent: rootEval.lowStockAlertSent,
        outOfStockAlertSent: rootEval.outOfStockAlertSent
      }
    },
    {
      new: true,
      session: session || null
    }
  );

  if (!updated) {
    throw new Error(
      'Concurrent stock modification conflict or insufficient stock.'
    );
  }

  await flushNotifications(rootEval.events, notificationHandler);
  return { product: updated, notifications: rootEval.events };
};

/**
 * Concurrency-safe stock restoration (e.g., cancelled or refunded order).
 * Resets alert flags appropriately and emits stock restored notification if coming back from 0.
 */
productSchema.statics.restoreStockForOrder = async function ({
  productId,
  tenantId,
  variantId = null,
  quantity = 1,
  orderId = null,
  session = null,
  notificationHandler = null
} = {}) {
  if (!isValidObjectId(productId)) {
    throw new Error('Invalid product ID.');
  }
  if (!isSafeInteger(quantity) || quantity < 1) {
    throw new Error('Quantity must be a positive safe integer.');
  }

  const normalizedTenant = normalizeTenantId(tenantId);
  const source = orderId ? `ORDER_CANCEL:${orderId}` : 'ORDER_CANCEL';

  const currentDoc = await this.findOne({
    _id: productId,
    tenantId: normalizedTenant
  })
    .setOptions({ includeDeleted: true })
    .session(session || null);

  if (!currentDoc) {
    throw new Error('Product not found.');
  }

  const hasVariants = Array.isArray(currentDoc.variants) && currentDoc.variants.length > 0;

  if (hasVariants) {
    if (!variantId || !isValidObjectId(variantId)) {
      throw new Error('Valid variantId is required for variant product.');
    }

    const variant = currentDoc.variants.id(variantId);
    if (!variant) {
      throw new Error('Variant not found on product.');
    }

    const prevVariantStock = variant.stock;
    const prevRootStock = currentDoc.stock;
    const nextVariantStock = prevVariantStock + quantity;
    const nextRootStock = prevRootStock + quantity;

    const variantEval = evaluateStockTransitionNotifications({
      productId: currentDoc._id,
      tenantId: currentDoc.tenantId,
      creatorId: currentDoc.creatorId,
      name: currentDoc.name,
      sku: currentDoc.sku,
      prevStock: prevVariantStock,
      nextStock: nextVariantStock,
      threshold: variant.lowStockThreshold,
      prevLowAlertSent: Boolean(variant.lowStockAlertSent),
      prevOutAlertSent: Boolean(variant.outOfStockAlertSent),
      source,
      variant
    });

    const rootEval = evaluateStockTransitionNotifications({
      productId: currentDoc._id,
      tenantId: currentDoc.tenantId,
      creatorId: currentDoc.creatorId,
      name: currentDoc.name,
      sku: currentDoc.sku,
      prevStock: prevRootStock,
      nextStock: nextRootStock,
      threshold: currentDoc.lowStockThreshold,
      prevLowAlertSent: Boolean(currentDoc.lowStockAlertSent),
      prevOutAlertSent: Boolean(currentDoc.outOfStockAlertSent),
      source,
      variant: null
    });

    const updated = await this.findOneAndUpdate(
      {
        _id: currentDoc._id,
        tenantId: normalizedTenant,
        'variants._id': variant._id
      },
      {
        $inc: {
          stock: quantity,
          'variants.$.stock': quantity,
          __v: 1
        },
        $set: {
          'variants.$.lowStockAlertSent': variantEval.lowStockAlertSent,
          'variants.$.outOfStockAlertSent': variantEval.outOfStockAlertSent,
          lowStockAlertSent: rootEval.lowStockAlertSent,
          outOfStockAlertSent: rootEval.outOfStockAlertSent
        }
      },
      {
        new: true,
        session: session || null
      }
    );

    const events = [...variantEval.events, ...rootEval.events];
    await flushNotifications(events, notificationHandler);
    return { product: updated, notifications: events };
  }

  const prevStock = currentDoc.stock;
  const nextStock = prevStock + quantity;

  const rootEval = evaluateStockTransitionNotifications({
    productId: currentDoc._id,
    tenantId: currentDoc.tenantId,
    creatorId: currentDoc.creatorId,
    name: currentDoc.name,
    sku: currentDoc.sku,
    prevStock,
    nextStock,
    threshold: currentDoc.lowStockThreshold,
    prevLowAlertSent: Boolean(currentDoc.lowStockAlertSent),
    prevOutAlertSent: Boolean(currentDoc.outOfStockAlertSent),
    source,
    variant: null
  });

  const updated = await this.findOneAndUpdate(
    {
      _id: currentDoc._id,
      tenantId: normalizedTenant
    },
    {
      $inc: {
        stock: quantity,
        __v: 1
      },
      $set: {
        lowStockAlertSent: rootEval.lowStockAlertSent,
        outOfStockAlertSent: rootEval.outOfStockAlertSent
      }
    },
    {
      new: true,
      session: session || null
    }
  );

  await flushNotifications(rootEval.events, notificationHandler);
  return { product: updated, notifications: rootEval.events };
};

// --------------------------------------------------
// 9. Document Validation, Lifecycle & Notification Hooks
// --------------------------------------------------

productSchema.pre('validate', async function () {
  this.tenantId = normalizeTenantId(this.tenantId);
  if (!this.tenantId) {
    throw new Error('Invalid tenantId.');
  }

  if (!this.creatorId || !isValidObjectId(this.creatorId)) {
    throw new Error('Valid creatorId is required.');
  }

  this.name = stripControlChars(this.name || '');
  this.slug = normalizeSlug(this.slug, this.name);
  this.category = stripControlChars(this.category || '');
  this.subcategory = stripControlChars(this.subcategory || '');
  this.description = stripControlChars(this.description || '');
  this.brand = stripControlChars(this.brand || '');
  this.sku = normalizeSku(this.sku || '');

  if (this.sku) {
    validateSkuFormat(this.sku, 'product SKU');
  }

  validatePriceAndCompareAt(this.price, this.compareAtPrice ?? 0);

  if (!isSafeInteger(this.stock) || this.stock < 0) {
    throw new Error('Stock must be a non-negative safe integer.');
  }

  if (
    !isSafeInteger(this.lowStockThreshold) ||
    this.lowStockThreshold < 0 ||
    this.lowStockThreshold > MAX_LOW_STOCK_THRESHOLD
  ) {
    throw new Error('Invalid low-stock threshold.');
  }

  this.seo = buildSeo(
    this.seo,
    this.name,
    this.description,
    [this.name, this.brand, this.category]
  );

  this.tags = normalizeTagsArray(this.tags);

  const normalizedMedia = normalizeImagesAndPrimary(
    this.images,
    this.imageUrl
  );
  this.images = normalizedMedia.images;
  this.imageUrl = normalizedMedia.imageUrl;

  if (this.isDeleted) {
    this.isActive = false;
    if (!this.deletedAt) {
      this.deletedAt = new Date();
    }
  } else {
    this.deletedAt = null;
  }

  const prevVariantsMap = new Map();
  if (!this.isNew && Array.isArray(this._originalVariants)) {
    for (const v of this._originalVariants) {
      prevVariantsMap.set(v._id ? String(v._id) : v.sku, v);
    }
  }

  const prevRootStock = !this.isNew && typeof this._originalStock === 'number'
    ? this._originalStock
    : this.stock;

  const {
    normalizedVariants,
    variantSkus,
    totalStock
  } = normalizeAndValidateVariants(
    this.variants || [],
    this.price
  );

  this.variants = normalizedVariants;

  if (variantSkus.includes(this.sku)) {
    throw new Error(
      'Product SKU cannot match one of its variant SKUs.'
    );
  }

  if (this.variants.length > 0) {
    this.stock = totalStock;
  }

  const allSkus = [this.sku, ...variantSkus];
  this.skuRegistry = [...new Set(allSkus)];

  // Evaluate stock alerts ONLY when stock itself changed on an existing document
  // (or on creation if initial stock is already 0 or <= threshold)
  if (this.isNew) {
    const initEvents = collectProductAndVariantStockEvents({
      docLike: this,
      prevStock: this.stock,
      nextStock: this.stock,
      prevVariantsMap: new Map(),
      nextVariants: this.variants,
      source: 'CREATE'
    });
    queuePendingNotifications(this, initEvents);
  } else if (prevRootStock !== this.stock || this.isModified('variants')) {
    const stockEvents = collectProductAndVariantStockEvents({
      docLike: this,
      prevStock: prevRootStock,
      nextStock: this.stock,
      prevVariantsMap,
      nextVariants: this.variants,
      source: 'PRODUCT_SAVE'
    });
    queuePendingNotifications(this, stockEvents);
  }

  if (this.creatorId && this.skuRegistry.length > 0) {
    const conflictFilter = {
      tenantId: this.tenantId,
      creatorId: this.creatorId,
      skuRegistry: { $in: this.skuRegistry },
      ...(this._id ? { _id: { $ne: this._id } } : {})
    };

    const conflictQuery = this.constructor
      .findOne(conflictFilter)
      .setOptions({ includeDeleted: true })
      .select('_id')
      .lean();

    if (this.$session && this.$session()) {
      conflictQuery.session(this.$session());
    }

    const conflict = await conflictQuery;

    if (conflict) {
      throw new Error(
        'A product or variant SKU already exists in this creator store.'
      );
    }
  }
});

productSchema.post('init', function (doc) {
  doc._originalStock = doc.stock;
  doc._originalIsActive = doc.isActive;
  doc._originalIsDeleted = doc.isDeleted;
  doc._originalVariants = Array.isArray(doc.variants)
    ? doc.variants.map((v) => ({
        _id: v._id,
        sku: v.sku,
        stock: v.stock,
        lowStockAlertSent: Boolean(v.lowStockAlertSent),
        outOfStockAlertSent: Boolean(v.outOfStockAlertSent)
      }))
    : [];
  doc._wasNew = false;
});

productSchema.pre('save', function () {
  this._wasNew = this.isNew;

  if (this.isNew) {
    queuePendingNotifications(this, [
      {
        type: NOTIFICATION_EVENTS.PRODUCT_CREATED,
        dedupeKey: `CREATED:${this._id || this.sku}`,
        tenantId: this.tenantId,
        creatorId: this.creatorId,
        productId: this._id,
        productName: this.name,
        sku: this.sku,
        occurredAt: new Date()
      }
    ]);
    return;
  }

  const modifiedPaths = this.modifiedPaths();
  const ignorePaths = new Set([
    'updatedAt',
    'lowStockAlertSent',
    'outOfStockAlertSent',
    'skuRegistry'
  ]);
  const meaningfulChanges = modifiedPaths.filter(
    (p) => !ignorePaths.has(p) && !p.includes('AlertSent')
  );

  if (meaningfulChanges.length > 0) {
    queuePendingNotifications(this, [
      {
        type: NOTIFICATION_EVENTS.PRODUCT_UPDATED,
        dedupeKey: `UPDATED:${this._id}:${Date.now()}`,
        tenantId: this.tenantId,
        creatorId: this.creatorId,
        productId: this._id,
        productName: this.name,
        sku: this.sku,
        changedFields: meaningfulChanges,
        occurredAt: new Date()
      }
    ]);
  }

  if (this._originalIsDeleted === false && this.isDeleted === true) {
    queuePendingNotifications(this, [
      {
        type: NOTIFICATION_EVENTS.PRODUCT_DELETED,
        dedupeKey: `DELETED:${this._id}`,
        tenantId: this.tenantId,
        creatorId: this.creatorId,
        productId: this._id,
        productName: this.name,
        sku: this.sku,
        deletedAt: this.deletedAt || new Date(),
        occurredAt: new Date()
      }
    ]);
  }

  if (!this.isDeleted && this._originalIsActive !== this.isActive) {
    queuePendingNotifications(this, [
      {
        type: this.isActive
          ? NOTIFICATION_EVENTS.PRODUCT_REACTIVATED
          : NOTIFICATION_EVENTS.PRODUCT_DEACTIVATED,
        dedupeKey: `${this.isActive ? 'REACTIVATED' : 'DEACTIVATED'}:${this._id}`,
        tenantId: this.tenantId,
        creatorId: this.creatorId,
        productId: this._id,
        productName: this.name,
        sku: this.sku,
        occurredAt: new Date()
      }
    ]);
  }
});

productSchema.post('save', async function (doc) {
  if (Array.isArray(doc._pendingNotifications) && doc._pendingNotifications.length > 0) {
    const events = [...doc._pendingNotifications];
    doc._pendingNotifications = [];
    await flushNotifications(events);
  }
  doc._originalStock = doc.stock;
  doc._originalIsActive = doc.isActive;
  doc._originalIsDeleted = doc.isDeleted;
  doc._originalVariants = Array.isArray(doc.variants)
    ? doc.variants.map((v) => ({
        _id: v._id,
        sku: v.sku,
        stock: v.stock,
        lowStockAlertSent: Boolean(v.lowStockAlertSent),
        outOfStockAlertSent: Boolean(v.outOfStockAlertSent)
      }))
    : [];
  doc._wasNew = false;
});

// --------------------------------------------------
// 10. Query Update Validation, Normalization & Notifications
// --------------------------------------------------

async function prepareProductQueryUpdate() {
  const options = this.getOptions() || {};

  this.setOptions({
    ...options,
    runValidators: true
  });

  const update = this.getUpdate();

  if (!isPlainObject(update)) {
    throw new Error('Invalid product update.');
  }

  removeImmutableUpdateFields(update);

  if (updateContainsPath(update, 'creatorId')) {
    throw new Error(
      'creatorId is immutable and cannot be changed.'
    );
  }

  if (updateContainsPath(update, 'tenantId')) {
    throw new Error(
      'tenantId is immutable and cannot be changed.'
    );
  }

  const originalFilter = this.getFilter() || {};

  if (
    !options.includeDeleted &&
    originalFilter.isDeleted === undefined
  ) {
    this.where({ isDeleted: false });
  }

  const lookupFilter = {
    ...originalFilter
  };

  if (
    !options.includeDeleted &&
    lookupFilter.isDeleted === undefined
  ) {
    lookupFilter.isDeleted = false;
  }

  const existingQuery = this.model
    .findOne(lookupFilter)
    .setOptions({
      includeDeleted: Boolean(options.includeDeleted)
    })
    .select(
      'tenantId creatorId name slug category subcategory description brand tags images imageUrl seo price compareAtPrice stock lowStockThreshold lowStockAlertSent outOfStockAlertSent variants sku isDeleted deletedAt isActive'
    )
    .lean();

  if (options.session) {
    existingQuery.session(options.session);
  }

  const existing = await existingQuery;

  if (!existing) {
    return;
  }

  const queryNotifications = [];
  const updatedFields = [];

  if (updateContainsPath(update, 'name')) {
    const cleanedName = stripControlChars(
      getUpdatedValue(update, 'name', existing.name || '')
    );
    setUpdateValue(update, 'name', cleanedName);
    updatedFields.push('name');

    if (!updateContainsPath(update, 'slug')) {
      setUpdateValue(
        update,
        'slug',
        normalizeSlug(existing.slug, cleanedName)
      );
      updatedFields.push('slug');
    }
  }

  if (updateContainsPath(update, 'slug')) {
    const nextName = getUpdatedValue(update, 'name', existing.name || '');
    const rawSlug = getUpdatedValue(update, 'slug', existing.slug || '');
    setUpdateValue(update, 'slug', normalizeSlug(rawSlug, nextName));
    updatedFields.push('slug');
  }

  for (const textField of ['category', 'subcategory', 'description', 'brand']) {
    if (updateContainsPath(update, textField)) {
      setUpdateValue(
        update,
        textField,
        stripControlChars(getUpdatedValue(update, textField, existing[textField] || ''))
      );
      updatedFields.push(textField);
    }
  }

  if (updateContainsPath(update, 'tags')) {
    const rawTags = getUpdatedValue(update, 'tags', existing.tags || []);
    setUpdateValue(update, 'tags', normalizeTagsArray(rawTags));
    updatedFields.push('tags');
  }

  if (
    updateContainsPath(update, 'images') ||
    updateContainsPath(update, 'imageUrl')
  ) {
    const nextImages = getUpdatedValue(
      update,
      'images',
      existing.images || []
    );
    const nextImageUrl = getUpdatedValue(
      update,
      'imageUrl',
      existing.imageUrl || ''
    );
    const normalizedMedia = normalizeImagesAndPrimary(
      nextImages,
      nextImageUrl
    );
    setUpdateValue(update, 'images', normalizedMedia.images);
    setUpdateValue(update, 'imageUrl', normalizedMedia.imageUrl);
    updatedFields.push('images', 'imageUrl');
  }

  if (
    updateContainsPath(update, 'seo') ||
    updateContainsPath(update, 'name') ||
    updateContainsPath(update, 'description') ||
    updateContainsPath(update, 'brand') ||
    updateContainsPath(update, 'category')
  ) {
    const nextName = getUpdatedValue(update, 'name', existing.name || '');
    const nextCategory = getUpdatedValue(update, 'category', existing.category || '');
    const nextDescription = getUpdatedValue(
      update,
      'description',
      existing.description || ''
    );
    const nextBrand = getUpdatedValue(update, 'brand', existing.brand || '');

    const mergedSeo = {
      ...(existing.seo || {}),
      ...(isPlainObject(update.seo) ? update.seo : {}),
      ...(update.$set && isPlainObject(update.$set.seo) ? update.$set.seo : {})
    };

    const dotTitle =
      (update.$set && update.$set['seo.title']) ?? update['seo.title'];
    const dotDesc =
      (update.$set && update.$set['seo.description']) ?? update['seo.description'];

    if (dotTitle !== undefined) mergedSeo.title = dotTitle;
    if (dotDesc !== undefined) mergedSeo.description = dotDesc;

    if (update.$set) {
      delete update.$set['seo.title'];
      delete update.$set['seo.description'];
    }
    delete update['seo.title'];
    delete update['seo.description'];

    setUpdateValue(
      update,
      'seo',
      buildSeo(mergedSeo, nextName, nextDescription, [
        nextName,
        nextBrand,
        nextCategory
      ])
    );
    updatedFields.push('seo');
  }

  const nextDeleted = updateContainsPath(update, 'isDeleted')
    ? Boolean(getUpdatedValue(update, 'isDeleted', existing.isDeleted))
    : Boolean(existing.isDeleted);

  if (updateContainsPath(update, 'isDeleted')) {
    setUpdateValue(update, 'isDeleted', nextDeleted);
    if (nextDeleted) {
      setUpdateValue(update, 'isActive', false);
      setUpdateValue(update, 'deletedAt', existing.deletedAt || new Date());
      if (!existing.isDeleted) {
        queryNotifications.push({
          type: NOTIFICATION_EVENTS.PRODUCT_DELETED,
          dedupeKey: `DELETED:${existing._id}`,
          tenantId: existing.tenantId,
          creatorId: existing.creatorId,
          productId: existing._id,
          productName: existing.name,
          sku: existing.sku,
          deletedAt: existing.deletedAt || new Date(),
          occurredAt: new Date()
        });
      }
    } else {
      setUpdateValue(update, 'deletedAt', null);
    }
  }

  const nextActive = nextDeleted
    ? false
    : updateContainsPath(update, 'isActive')
      ? Boolean(getUpdatedValue(update, 'isActive', existing.isActive))
      : Boolean(existing.isActive);

  if (!nextDeleted && existing.isActive !== nextActive) {
    queryNotifications.push({
      type: nextActive
        ? NOTIFICATION_EVENTS.PRODUCT_REACTIVATED
        : NOTIFICATION_EVENTS.PRODUCT_DEACTIVATED,
      dedupeKey: `${nextActive ? 'REACTIVATED' : 'DEACTIVATED'}:${existing._id}`,
      tenantId: existing.tenantId,
      creatorId: existing.creatorId,
      productId: existing._id,
      productName: existing.name,
      sku: existing.sku,
      occurredAt: new Date()
    });
  }

  const variantPaths = getUpdatePaths(update).filter(
    (path) => path === 'variants' || path.startsWith('variants.')
  );

  const incomingVariants = extractFullVariantsReplacement(update);

  if (variantPaths.length > 0 && incomingVariants === null) {
    throw new Error(
      'Variant updates must replace the complete variants array. Nested atomic variant updates are not supported.'
    );
  }

  const hasExistingVariants =
    Array.isArray(existing.variants) && existing.variants.length > 0;

  if (
    updateContainsPath(update, 'stock') &&
    incomingVariants === null &&
    hasExistingVariants
  ) {
    throw new Error(
      'Root stock cannot be changed directly when variants exist.'
    );
  }

  const newPrice = getUpdatedValue(update, 'price', existing.price);
  const newCompareAtPrice = getUpdatedValue(
    update,
    'compareAtPrice',
    existing.compareAtPrice || 0
  );

  validatePriceAndCompareAt(newPrice, newCompareAtPrice);

  const newSku = normalizeSku(getUpdatedValue(update, 'sku', existing.sku));
  validateSkuFormat(newSku, 'product SKU');

  let finalVariantSkus = (existing.variants || []).map((variant) =>
    normalizeSku(variant.sku)
  );
  let normalizedVariantsForStock = null;
  let nextStock = existing.stock ?? 0;

  if (incomingVariants !== null) {
    const normalized = normalizeAndValidateVariants(
      incomingVariants,
      newPrice
    );

    normalizedVariantsForStock = normalized.normalizedVariants;
    finalVariantSkus = normalized.variantSkus;
    nextStock = normalized.totalStock;

    if (finalVariantSkus.includes(newSku)) {
      throw new Error(
        'Product SKU cannot match one of its variant SKUs.'
      );
    }

    setUpdateValue(update, 'variants', normalizedVariantsForStock);
    setUpdateValue(update, 'stock', nextStock);
    updatedFields.push('variants', 'stock');
  } else if (updateContainsPath(update, 'stock')) {
    const candidateStock = getUpdatedValue(update, 'stock', existing.stock ?? 0);
    if (!isSafeInteger(candidateStock) || candidateStock < 0) {
      throw new Error('Stock must be a non-negative safe integer.');
    }
    nextStock = candidateStock;
    updatedFields.push('stock');
  }

  if (finalVariantSkus.includes(newSku)) {
    throw new Error(
      'Product SKU cannot match one of its variant SKUs.'
    );
  }

  // Evaluate stock notifications ONLY when stock or variants actually changed
  const prevVariantsMap = new Map(
    (existing.variants || []).map((v) => [
      v._id ? String(v._id) : v.sku,
      v
    ])
  );

  const stockOrVariantChanged =
    nextStock !== (existing.stock ?? 0) || incomingVariants !== null;

  if (stockOrVariantChanged) {
    const stockTarget = {
      _id: existing._id,
      tenantId: existing.tenantId,
      creatorId: existing.creatorId,
      name: getUpdatedValue(update, 'name', existing.name),
      sku: newSku,
      lowStockThreshold: getUpdatedValue(
        update,
        'lowStockThreshold',
        existing.lowStockThreshold ?? 3
      ),
      lowStockAlertSent: Boolean(existing.lowStockAlertSent),
      outOfStockAlertSent: Boolean(existing.outOfStockAlertSent)
    };

    const stockEvents = collectProductAndVariantStockEvents({
      docLike: stockTarget,
      prevStock: existing.stock ?? 0,
      nextStock,
      prevVariantsMap,
      nextVariants: normalizedVariantsForStock || [],
      source: 'QUERY_UPDATE'
    });

    queryNotifications.push(...stockEvents);
    setUpdateValue(update, 'lowStockAlertSent', stockTarget.lowStockAlertSent);
    setUpdateValue(update, 'outOfStockAlertSent', stockTarget.outOfStockAlertSent);

    if (normalizedVariantsForStock) {
      setUpdateValue(update, 'variants', normalizedVariantsForStock);
    }
  }

  if (updatedFields.length > 0 && !updateContainsPath(update, 'isDeleted')) {
    queryNotifications.push({
      type: NOTIFICATION_EVENTS.PRODUCT_UPDATED,
      dedupeKey: `UPDATED:${existing._id}:${Date.now()}`,
      tenantId: existing.tenantId,
      creatorId: existing.creatorId,
      productId: existing._id,
      productName: getUpdatedValue(update, 'name', existing.name),
      sku: newSku,
      changedFields: [...new Set(updatedFields)],
      occurredAt: new Date()
    });
  }

  const skuRegistry = [...new Set([newSku, ...finalVariantSkus])];

  setUpdateValue(update, 'sku', newSku);
  setUpdateValue(update, 'skuRegistry', skuRegistry);

  const conflictQuery = this.model
    .findOne({
      tenantId: existing.tenantId,
      creatorId: existing.creatorId,
      _id: { $ne: existing._id },
      skuRegistry: { $in: skuRegistry }
    })
    .setOptions({ includeDeleted: true })
    .select('_id')
    .lean();

  if (options.session) {
    conflictQuery.session(options.session);
  }

  const conflict = await conflictQuery;

  if (conflict) {
    throw new Error(
      'A product or variant SKU already exists in this creator store.'
    );
  }

  this._pendingQueryNotifications = queryNotifications;
}

async function flushQueryUpdateNotifications() {
  if (
    Array.isArray(this._pendingQueryNotifications) &&
    this._pendingQueryNotifications.length > 0
  ) {
    const events = [...this._pendingQueryNotifications];
    this._pendingQueryNotifications = [];
    await flushNotifications(events);
  }
}

productSchema.pre(
  ['findOneAndUpdate', 'updateOne'],
  prepareProductQueryUpdate
);

productSchema.post(
  ['findOneAndUpdate', 'updateOne'],
  flushQueryUpdateNotifications
);

// --------------------------------------------------
// 11. Disable Unsafe Bulk Update & Delete Paths
// --------------------------------------------------

productSchema.pre('updateMany', function () {
  throw new Error(
    'Bulk product updates are disabled. Use a dedicated product service.'
  );
});

productSchema.pre('replaceOne', function () {
  throw new Error(
    'replaceOne is disabled for products. Use validated document updates.'
  );
});

// --------------------------------------------------
// 12. Soft Delete Query Protection
// --------------------------------------------------

function applySoftDeleteFilter() {
  const options = this.getOptions
    ? this.getOptions() || {}
    : {};

  const filter = this.getFilter
    ? this.getFilter() || {}
    : {};

  if (
    !options.includeDeleted &&
    filter.isDeleted === undefined
  ) {
    this.where({ isDeleted: false });
  }
}

productSchema.pre(
  [
    'find',
    'findOne',
    'countDocuments',
    'distinct',
    'findOneAndDelete'
  ],
  applySoftDeleteFilter
);

productSchema.pre(
  ['deleteOne', 'deleteMany'],
  function () {
    throw new Error(
      'Physical product deletion is disabled. Use soft deletion.'
    );
  }
);

// --------------------------------------------------
// 13. Indexes
// --------------------------------------------------

productSchema.index(
  { tenantId: 1, creatorId: 1, skuRegistry: 1 },
  { unique: true }
);

productSchema.index(
  { tenantId: 1, slug: 1 },
  { unique: true }
);

productSchema.index({
  tenantId: 1,
  creatorId: 1,
  isDeleted: 1,
  isActive: 1,
  createdAt: -1
});

productSchema.index({
  tenantId: 1,
  category: 1,
  isActive: 1,
  isDeleted: 1
});

productSchema.index({
  tenantId: 1,
  isActive: 1,
  isDeleted: 1,
  stock: 1,
  price: 1
});

productSchema.index(
  {
    name: 'text',
    description: 'text',
    tags: 'text',
    brand: 'text',
    category: 'text'
  },
  {
    weights: {
      name: 10,
      tags: 6,
      brand: 4,
      category: 3,
      description: 1
    }
  }
);

// --------------------------------------------------
// 14. Model Export
// --------------------------------------------------

const Product =
  mongoose.models.Product ||
  mongoose.model('Product', productSchema);

Product.NOTIFICATION_EVENTS = NOTIFICATION_EVENTS;

module.exports = Product;
