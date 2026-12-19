const API_BASE = '/api';

const memorySessionStore = new Map();
const CART_STORAGE_KEY = 'adb_cart_v1';

export function formatMinorToPkr(amountMinor) {
  const num = Number(amountMinor);
  if (!Number.isFinite(num)) return 'Rs 0';
  const major = num / 100;
  return `Rs ${major.toLocaleString('en-PK', {
    minimumFractionDigits: major % 1 === 0 ? 0 : 2,
    maximumFractionDigits: 2
  })}`;
}

export function pkrInputToMinor(rawValue) {
  const num = Number(rawValue);
  if (!Number.isFinite(num) || num <= 0) return NaN;
  return Math.round(num * 100);
}

export function minorToPkrInput(amountMinor) {
  const num = Number(amountMinor);
  if (!Number.isFinite(num) || num <= 0) return '';
  return String(num / 100);
}

export function decodeJwtPayload(token) {
  if (!token || typeof token !== 'string') return null;
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const json = atob(padded);
    return JSON.parse(json);
  } catch {
    return null;
  }
}

function getSessionKey(type) {
  if (type === 'seller') return 'seller';
  if (type === 'admin') return 'admin';
  return 'customer';
}

export function loadStoredSession(type) {
  const key = getSessionKey(type);
  const parsed = memorySessionStore.get(key);
  if (!parsed || typeof parsed.token !== 'string' || !parsed.token.trim()) {
    return null;
  }
  return parsed;
}

export function saveStoredSession(type, session) {
  const key = getSessionKey(type);
  if (!session) {
    memorySessionStore.delete(key);
  } else {
    memorySessionStore.set(key, session);
  }
}

export function loadStoredCart() {
  try {
    const raw = localStorage.getItem(CART_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveStoredCart(items) {
  try {
    localStorage.setItem(CART_STORAGE_KEY, JSON.stringify(items || []));
  } catch {
    // Ignore storage quota errors
  }
}

async function apiRequest(path, { method = 'GET', token = '', body } = {}) {
  const headers = {};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
  } catch (networkErr) {
    throw new Error(
      `Network error connecting to backend (${networkErr?.message || 'request failed'}).`
    );
  }

  let data = null;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const errorObj = data?.error && typeof data.error === 'object' ? data.error : null;
    const message =
      (typeof data?.error === 'string' && data.error) ||
      errorObj?.message ||
      data?.message ||
      `Request failed with status ${res.status}.`;
    const err = new Error(message);
    err.status = res.status;
    err.code = errorObj?.code || data?.code || null;
    err.details = errorObj?.details || data?.details || null;
    err.payload = data;
    throw err;
  }

  return data || {};
}

// ---------- Marketplace & Storefront ----------

export async function getProducts({
  page = 1,
  limit = 40,
  tenantId = '',
  creatorId = '',
  category = ''
} = {}) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  if (tenantId && tenantId.trim()) params.set('tenantId', tenantId.trim());
  if (creatorId && creatorId.trim()) params.set('creatorId', creatorId.trim());
  if (category && category.trim()) params.set('category', category.trim());
  return apiRequest(`/products?${params.toString()}`);
}

export async function getStoreBySlug(slug, { page = 1, limit = 40, category = '' } = {}) {
  const cleanSlug = encodeURIComponent(String(slug || '').trim().toLowerCase());
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  if (category && category.trim()) params.set('category', category.trim());
  return apiRequest(`/store/${cleanSlug}?${params.toString()}`);
}

export async function getProductReviews(productId, { page = 1, limit = 10 } = {}) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  return apiRequest(`/products/${encodeURIComponent(productId)}/reviews?${params.toString()}`);
}

// ---------- Customer Auth, Profile, Addresses, Orders & Reviews ----------

export async function customerSignup({ fullName, email, password, phone, tenantId }) {
  return apiRequest('/customer/signup', {
    method: 'POST',
    body: {
      fullName: fullName.trim(),
      email: email.trim().toLowerCase(),
      password,
      phone: phone.trim(),
      ...(tenantId && tenantId.trim() ? { tenantId: tenantId.trim() } : {})
    }
  });
}

export async function customerLogin({ email, password }) {
  return apiRequest('/customer/login', {
    method: 'POST',
    body: {
      email: email.trim().toLowerCase(),
      password
    }
  });
}

export async function customerLogout(token) {
  return apiRequest('/customer/logout', {
    method: 'POST',
    token
  });
}

export async function getCustomerAddresses(token) {
  return apiRequest('/customer/addresses', { token });
}

export async function createCustomerAddress(
  token,
  { title, street, city, phone, isDefault = true }
) {
  return apiRequest('/customer/addresses', {
    method: 'POST',
    token,
    body: {
      title: title.trim(),
      street: street.trim(),
      city: city.trim(),
      phone: phone.trim(),
      isDefault: Boolean(isDefault)
    }
  });
}

export async function deleteCustomerAddress(token, addressId) {
  return apiRequest(`/customer/addresses/${encodeURIComponent(addressId)}`, {
    method: 'DELETE',
    token
  });
}

export async function verifyCoupon(token, { code, items, creatorId }) {
  return apiRequest('/coupons/verify', {
    method: 'POST',
    token,
    body: {
      code: code.trim(),
      items,
      ...(creatorId ? { creatorId } : {})
    }
  });
}

export async function createOrder(
  token,
  { addressId, items, paymentMethod = 'COD', paymentDetails, couponCode }
) {
  return apiRequest('/orders', {
    method: 'POST',
    token,
    body: {
      addressId,
      items,
      paymentMethod,
      ...(paymentDetails ? { paymentDetails } : {}),
      ...(couponCode && couponCode.trim() ? { couponCode: couponCode.trim() } : {})
    }
  });
}

export async function getOrders(token, { page = 1, limit = 30, orderStatus = '', paymentStatus = '' } = {}) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  if (orderStatus) params.set('orderStatus', orderStatus);
  if (paymentStatus) params.set('paymentStatus', paymentStatus);
  return apiRequest(`/orders?${params.toString()}`, { token });
}

export async function trackOrder(token, orderId) {
  return apiRequest(`/orders/${encodeURIComponent(orderId)}/track`, { token });
}

export async function cancelOrder(token, orderId, reason) {
  return apiRequest(`/orders/${encodeURIComponent(orderId)}/cancel`, {
    method: 'POST',
    token,
    body: { reason: reason || 'Cancelled by customer' }
  });
}

export async function submitProductReview(token, productId, { rating, comment }) {
  return apiRequest(`/products/${encodeURIComponent(productId)}/reviews`, {
    method: 'POST',
    token,
    body: { rating: Number(rating), comment: comment || '' }
  });
}

// ---------- Seller (Creator) Auth, Products, Subscription, Payouts & Orders ----------

export async function creatorSignup({
  storeName,
  storeSlug,
  ownerName,
  email,
  password,
  phone,
  tenantId
}) {
  return apiRequest('/creator/signup', {
    method: 'POST',
    body: {
      storeName: storeName.trim(),
      storeSlug: storeSlug.trim().toLowerCase(),
      ownerName: ownerName.trim(),
      email: email.trim().toLowerCase(),
      password,
      phone: phone.trim(),
      ...(tenantId && tenantId.trim() ? { tenantId: tenantId.trim() } : {})
    }
  });
}

export async function creatorLogin({ email, password }) {
  return apiRequest('/creator/login', {
    method: 'POST',
    body: {
      email: email.trim().toLowerCase(),
      password
    }
  });
}

export async function creatorLogout(token) {
  return apiRequest('/auth/logout', {
    method: 'POST',
    token
  });
}

export async function getCreatorSubscription(token) {
  return apiRequest('/creator/subscription', { token });
}

export async function getCreatorPayouts(token, { page = 1, limit = 10 } = {}) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  return apiRequest(`/creator/payouts?${params.toString()}`, { token });
}

export async function createProduct(token, payload) {
  return apiRequest('/products', {
    method: 'POST',
    token,
    body: payload
  });
}

export async function updateProduct(token, productId, updates) {
  return apiRequest(`/products/${encodeURIComponent(productId)}`, {
    method: 'PATCH',
    token,
    body: updates
  });
}

export async function deleteProduct(token, productId) {
  return apiRequest(`/products/${encodeURIComponent(productId)}`, {
    method: 'DELETE',
    token
  });
}

export async function updateOrderStatus(
  token,
  orderId,
  { status, trackingNumber, codCollected, cancellationReason }
) {
  return apiRequest(`/orders/${encodeURIComponent(orderId)}/status`, {
    method: 'PATCH',
    token,
    body: {
      status,
      ...(trackingNumber !== undefined ? { trackingNumber } : {}),
      ...(codCollected !== undefined ? { codCollected: Boolean(codCollected) } : {}),
      ...(cancellationReason ? { cancellationReason } : {})
    }
  });
}

// ---------- SuperAdmin Governance, Seller Verification, Payouts, Refunds & Audit ----------

export async function adminLogin({ email, password }) {
  return apiRequest('/admin/login', {
    method: 'POST',
    body: {
      email: email.trim().toLowerCase(),
      password
    }
  });
}

export async function getNotifications(
  token,
  { category = '', unreadOnly = false, allTenant = false, page = 1, limit = 50 } = {}
) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  if (category) params.set('category', category);
  if (unreadOnly) params.set('unreadOnly', 'true');
  if (allTenant) params.set('allTenant', 'true');
  return apiRequest(`/notifications?${params.toString()}`, { token });
}

export async function markNotificationRead(token, notificationId) {
  return apiRequest(`/notifications/${encodeURIComponent(notificationId)}/read`, {
    method: 'PATCH',
    token
  });
}

export async function verifyCreator(token, creatorId) {
  return apiRequest(`/admin/creators/${encodeURIComponent(creatorId)}/verify`, {
    method: 'PATCH',
    token
  });
}

export async function setUserBlockStatus(
  token,
  userId,
  { blocked, userType = 'CREATOR', reason = '' }
) {
  return apiRequest(`/superadmin/users/${encodeURIComponent(userId)}/block-status`, {
    method: 'PATCH',
    token,
    body: {
      blocked: Boolean(blocked),
      userType,
      ...(reason ? { reason } : {})
    }
  });
}

export async function getAdminPayouts(
  token,
  { status = '', creatorId = '', page = 1, limit = 40 } = {}
) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  if (status) params.set('status', status);
  if (creatorId) params.set('creatorId', creatorId);
  return apiRequest(`/admin/payouts?${params.toString()}`, { token });
}

export async function decideAdminPayout(
  token,
  payoutId,
  { status, payoutReference = '', rejectionReason = '' }
) {
  return apiRequest(`/admin/payouts/${encodeURIComponent(payoutId)}`, {
    method: 'PATCH',
    token,
    body: {
      status,
      ...(payoutReference.trim() ? { payoutReference: payoutReference.trim() } : {}),
      ...(rejectionReason.trim() ? { rejectionReason: rejectionReason.trim() } : {})
    }
  });
}

export async function refundOrder(token, orderId, { reason = '', refundAmount } = {}) {
  return apiRequest(`/orders/${encodeURIComponent(orderId)}/refund`, {
    method: 'POST',
    token,
    body: {
      ...(reason ? { reason } : {}),
      ...(refundAmount !== undefined && refundAmount !== null
        ? { refundAmount: Number(refundAmount) }
        : {})
    }
  });
}

export async function recoverOrder(
  token,
  orderId,
  { action, reason = '', paymentReference = '' }
) {
  return apiRequest(`/superadmin/orders/${encodeURIComponent(orderId)}/recover`, {
    method: 'POST',
    token,
    body: {
      action,
      ...(reason ? { reason } : {}),
      ...(paymentReference ? { paymentReference } : {})
    }
  });
}

export async function getAuditLogs(token, { page = 1, limit = 30 } = {}) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('limit', String(limit));
  return apiRequest(`/audit-logs?${params.toString()}`, { token });
}

// ---------- Read-Only AI Advisory Routes (Authenticated, Server-Side Keys Only) ----------

export async function getAiStatus(token) {
  return apiRequest('/ai/status', { token });
}

export async function getAiUsage(token) {
  return apiRequest('/ai/usage', { token });
}

export async function askCustomerAiQuestion(token, { prompt, productId = '', orderId = '' }) {
  const body = { prompt: String(prompt || '').trim() };
  if (productId && productId.trim()) body.productId = productId.trim();
  if (orderId && orderId.trim()) body.orderId = orderId.trim();
  return apiRequest('/ai/customer-questions', {
    method: 'POST',
    token,
    body
  });
}

export async function getCustomerProductRecommendations(
  token,
  { prompt, productId = '', limit = 5 }
) {
  const body = {
    prompt: String(prompt || '').trim(),
    limit: Math.max(1, Math.min(10, Number(limit) || 5))
  };
  if (productId && productId.trim()) body.productId = productId.trim();
  return apiRequest('/ai/product-recommendations', {
    method: 'POST',
    token,
    body
  });
}

export async function runSellerSalesAnalysis(token, { period = '30d', prompt = '' }) {
  const body = { period };
  if (prompt && prompt.trim()) body.prompt = prompt.trim();
  return apiRequest('/ai/sales-analysis', {
    method: 'POST',
    token,
    body
  });
}

export async function runSellerProductAnalysis(token, { productId, prompt = '' }) {
  const body = {};
  if (productId && productId.trim()) body.productId = productId.trim();
  if (prompt && prompt.trim()) body.prompt = prompt.trim();
  return apiRequest('/ai/product-analysis', {
    method: 'POST',
    token,
    body
  });
}

export async function getSuperAdminAiOverview(token) {
  return apiRequest('/ai/superadmin/overview', { token });
}

export async function runSuperAdminPlatformAnalysis(
  token,
  { scope = 'platform-wide', costWindow = 'current-billing-cycle', prompt = '' }
) {
  const body = { scope, costWindow };
  if (prompt && prompt.trim()) body.prompt = prompt.trim();
  return apiRequest('/ai/superadmin/platform-analysis', {
    method: 'POST',
    token,
    body
  });
}

export async function runSuperAdminSystemAnalysis(
  token,
  { scope = 'platform-wide', costWindow = 'current-billing-cycle', prompt = '' }
) {
  const body = { scope, costWindow };
  if (prompt && prompt.trim()) body.prompt = prompt.trim();
  return apiRequest('/ai/superadmin/system-analysis', {
    method: 'POST',
    token,
    body
  });
}

