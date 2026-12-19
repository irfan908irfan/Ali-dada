# Security Summary

**Reviewed Files**: 12 (`backend/server.js`, `backend/AI/AIRoutes.js`, `backend/models/Order.js`, `backend/models/Payout.js`, `backend/models/UserModels.js`, `api/index.js`, `frontend/package.json`, `frontend/src/App.jsx`, `frontend/src/services.js`, `frontend/src/CustomerViews.jsx`, `frontend/src/SuperAdminDashboard.jsx`, `frontend/src/AIPanel.jsx`)
**Issues Resolved**: 21

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Order & Notification Session Checks | `backend/server.js` | 5110 | Order tracking, order listing, and notification routes decoded bearer tokens manually without checking `tokenVersion`, account deletion, active status, or verification state, and bypassed tenant isolation on Admin views. | High | Fixed | Replaced manual token decoding with `resolveAuthenticatedActorFromBearer(req)` enforcing `!isDeleted`, `accountStatus === 'Active'`, verification state, and `tokenVersion`, and scoped non-SuperAdmin queries to their own `tenantId` (plus personal `recipientId` on Admin notifications). |
| Staff Alert Tenant Leak | `backend/server.js` | 790 | `notifyStaffByRoles` included default-tenant staff records regardless of the target tenant, exposing order and alert metadata across tenants. | High | Fixed | Removed the default-tenant fallback for non-SuperAdmin staff so staff alerts are dispatched only to staff inside the exact target tenant (plus platform SuperAdmins). |
| Product & Review Cross-Tenant Access | `backend/server.js` | 8454 | Admin product create/update/delete routes and customer product review submission did not enforce same-tenant boundaries, and inactive-creator product queries fell back to returning unfiltered catalog items. | High | Fixed | Scoped admin product mutations to matching `tenantId`, verified customer/product tenant equality on review submission, and returned an empty list when filtering `GET /api/products?creatorId=...` for an unavailable creator. |
| Checkout & Coupon Consistency | `backend/server.js` | 3702 | Checkout and coupon verification allowed cross-tenant seller/coupon mixes, lacked `platformSubsidy` assignment on Platform/Shared coupons, and double-redeemed single-use database coupons across multi-vendor child orders. | Critical | Fixed | Validated that all cart sellers, coupons, and customer belong to the same tenant; wired platform/shared coupon subsidy calculation into child order totals; and ensured database coupons redeem at most once per checkout group. |
| Multi-Vendor Payment Reconciliation | `backend/server.js` | 4130 | Group payment settlement passed the combined cart total rather than each child order's amount, reused the same webhook idempotency key across multiple child orders, and credited `pendingBalance` even on idempotent replays. | Critical | Fixed | Validated the gateway total once at the group level, passed each child order's individual `totalAmount` with a unique per-order `gatewayEventId`, and gated `pendingBalance` credits on `!isIdempotentReplay`. |
| Wallet Balance & Token Protection Failures | `backend/server.js` | 4010 | Seven `Creator.updateOne` / `Customer.updateOne` calls modifying `pendingBalance`, `earningsBalance`, or `tokenVersion` omitted `{ allowSensitiveUpdate: true }`, causing runtime rejections from `UserModels.js` protection hooks during checkout, fulfillment, refunds, and logout. | Critical | Fixed | Added `{ allowSensitiveUpdate: true }` and explicit `tenantId` filters to all legitimate wallet and logout `tokenVersion` updates, including a compensation rollback guard if `order.save()` fails outside a replica-set transaction. |
| Refund Concurrency & Duplicate Prevention | `backend/server.js` | 9752 | `POST /api/orders/:id/refund` had no pre-gateway concurrency lock (allowing simultaneous refund requests to trigger duplicate gateway refunds), called `clawbackCreatorEarningsForRefund` before idempotency checks, and reused identical gateway hashes for JazzCash/EasyPaisa steps. | Critical | Fixed | Added an atomic pre-gateway `refundInProgress` lock (`409` on contention, stale timeout at 5 minutes, always released in `finally`), switched local gateway refund references to unique per-step hashes, and moved `Order.recordRefundAndClawback` ahead of wallet clawback and stock restoration so replays exit safely. |
| Partial Refund History & Webhook Tracking | `backend/models/Order.js` | 4552 | `recordRefundAndClawback` checked only `lastRefundReference`, and the Stripe webhook compared single refund amounts against cumulative `order.refundAmount`, allowing duplicate replays of earlier partial refunds and blocking smaller subsequent partial refunds. | High | Fixed | Added `refundReferences: [String]` (protected from bulk overrides), checked both `lastRefundReference` and `refundReferences` plus existing `SettlementLedger` entries, and updated Stripe refund webhooks to deduplicate by unique refund ID and accumulate incremental refund amounts cleanly. |
| Financial Record Physical Deletion | `backend/models/Order.js` | 1104 | Delivered orders (`DELETE_DELIVERED`) could still be removed via recovery routes, `CANCEL_AND_RESTORE` allowed cancelling partially refunded orders, and `Order`, `Payout`, `SettlementLedger`, `SubscriptionPayment`, `CouponRedemptionLog`, and `PaymentWebhookLog` lacked physical deletion guards. | Critical | Fixed | Blocked `deleteOne` (document and query), `deleteMany`, `findOneAndDelete`, and `bulkWrite` across all financial schemas (`403` / `FINANCIAL_DELETE_FORBIDDEN`), returned `403` for `DELETE_DELIVERED`, and blocked cancellation of refunded/partially refunded orders. |
| Order Lifecycle Mutation Tenant Scope | `backend/server.js` | 9692 | Non-SuperAdmin order status updates and customer cancellations did not filter orders by the caller's `tenantId`. | High | Fixed | Enforced `tenantId` matching on `PATCH /api/orders/:id/status`, `POST /api/orders/:id/cancel`, and checkout payment update filters. |
| Same-Origin CORS Blocking & CSP Image Policy | `backend/server.js` | 5182 | CORS rejected same-origin browser mutations whenever `ALLOWED_ORIGINS` did not repeat the deployment URL, and Helmet CSP blocked external HTTPS product photos (`img-src 'self' data:`). | Critical | Fixed | Permitted same-origin host/protocol requests alongside `ALLOWED_ORIGINS` while blocking cross-origin callers (`403`), and allowed `https:` image URLs in `img-src`. |
| Legacy Wildcard CORS Root API Stub | `api/index.js` | 6 | Unused root `/api/index.js` exposed `cors({ origin: '*' })` and an unfiltered `products` collection read without tenant/active checks. | High | Fixed | Replaced the legacy stub with direct delegation to the hardened `backend/server.js` Express app and `connectDB`. |
| Browser Session Token Persistence | `frontend/src/services.js` | 43 | Customer, Seller, and SuperAdmin JWT tokens were stored in `localStorage`, increasing exposure if browser storage is inspected by scripts. | Medium | Fixed | Moved auth sessions strictly to an in-memory `Map` while retaining non-sensitive cart items in `localStorage`. |
| Image URL Scheme Validation | `frontend/src/App.jsx` | 17 | Product card image rendering accepted raw `imageUrl` strings without verifying safe `http:` / `https:` URL schemes on the client. | Low | Fixed | Added `isSafeHttpUrl` check in `ProductMedia` before passing URLs to `<img src>`. |
| Unmounted AI Advisory Routes | `backend/server.js` | 5751 | `backend/AI/AIRoutes.js` was never mounted on the Express app, leaving all 51 primary AI routes (153 with `v1`/`v2` aliases) unreachable, while its internal catch-all 404 handler would swallow marketplace routes if mounted globally. | Medium | Fixed | Mounted `aiRouter` strictly under `/^\/api\/(?:v[12]\/)?ai(?:\/|$)/i` after `globalLimiter` and `express.json({ limit: '10kb' })` so marketplace endpoints remain completely unaffected. |
| AI Connector Schema & Role Mismatch | `backend/AI/AIRoutes.js` | 1759 | AI sales and product connectors queried non-existent `totalAmountMinor`, `priceMinor`, and `compareAtPriceMinor` fields and matched only uppercase `role: "CREATOR"`, returning empty or incorrect context on live MongoDB records. | Medium | Fixed | Updated connectors to read `totalAmount`/`subtotal`/`orderStatus` on `Order`, `price`/`compareAtPrice` on `Product` (respecting `PRICE_IS_IN_PKR`), and `{ $in: ["CREATOR", "Creator"] }` on `Creator` lookups. |
| AI Provider Simulation Flag Exposure | `backend/AI/AIRoutes.js` | 2076 | Untrusted callers could pass `_simulateTimeout`, `_simulateRateLimit`, or `_simulateInvalidOutput` in AI request payloads to manipulate provider execution behavior. | Medium | Fixed | Gated all `_simulate*` flags behind explicit `config.allowTestSimulation === true && process.env.NODE_ENV !== "production"`, and added boolean-only `providersConfigured` status flags to `GET /api/ai/status`. |
| Vulnerable Vite & esbuild Build Dependencies | `frontend/package.json` | 17 | `vite@5.4.21` and transitive `esbuild@0.21.5` carried 10 known advisories (1 critical, 1 high, 7 moderate, 1 low). | High | Fixed | Upgraded `vite` to `^6.4.6` (compatible with `@vitejs/plugin-react@4.x`), resolving 10 of 13 advisories; the remaining 3 `mongodb@6.20.0` advisories are pinned by `mongoose@8.x` and documented for a planned major `mongoose@9` migration. |
| Same-Tenant Cross-Seller AI Context Exposure | `backend/AI/AIRoutes.js` | 1757 | When multiple sellers shared `default-tenant`, `getSalesContext` and `getProductContext` filtered only by `tenantId` without `creatorId`, allowing one seller's AI analysis to aggregate another seller's orders or read another seller's product. | High | Fixed | Passed `req.user` to sales, business, product, and marketing AI connectors and scoped `Order`/`Product` lookups by `creatorId: user.id` whenever `user.role === "creator"`. |
| Structured AI Error Parsing in Client | `frontend/src/services.js` | 117 | `apiRequest` assumed `data.error` was a string, causing structured AI error responses (`{ error: { code, message } }`) to render as `[object Object]` in the UI. | Low | Fixed | Extracted `data.error.message` and `data.error.code` cleanly while preserving string error compatibility across all marketplace routes. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Payout Cross-Tenant Isolation | `backend/server.js` | Creator and Admin payout endpoints enforce tenant ownership checks and reject cross-tenant queries and mutations with `403` or `404` while keeping `SuperAdmin` oversight scoped cleanly. |
| Wallet Protected Field Guards | `backend/models/UserModels.js` | Query middleware blocks direct `updateOne` / `findOneAndUpdate` changes to `pendingBalance`, `earningsBalance`, `refundHoldBalance`, and `tokenVersion` unless explicitly authorized with `{ allowSensitiveUpdate: true }`. |
| Stripe Webhook Signature Check | `backend/server.js` | Verifies Stripe HMAC signatures (`t=...,v1=...`) within the configured timestamp tolerance before dispatching payment or refund settlement handlers. |
| Product & AuditLog Deletion Guards | `backend/models/Product.js` | Pre-existing middleware prevents physical deletion on products and audit logs so audit history and order references remain intact. |

---

## PoC Verification

### 1. Cross-Tenant Notification & Order Isolation Bypass via Forged or Stale Token

#### Summary
| Field | Value |
|---|---|
| Issue Type | Broken Tenant Isolation & Session Revocation Bypass |
| Impact | High |
| Affected File | `backend/server.js:5110`, `backend/server.js:9324` |
| Test Scenario | Tenant A Admin calls `PATCH /api/notifications/<tenantB_notification_id>/read` and `GET /api/orders`, and a logged-out Customer (`tokenVersion: 1` after `POST /api/customer/logout`) replays their old JWT on `GET /api/orders`. |

#### How It Was Fixed
`resolveAuthenticatedActorFromBearer(req)` loads the live `Creator` or `Customer` document from the database, verifies `!isDeleted`, `accountStatus === 'Active'`, verification status, and exact `tokenVersion` match, and supplies the canonical `tenantId`. All non-SuperAdmin order and notification queries filter by that verified `tenantId`, and Admin notification views additionally restrict `ADMIN` recipients to their own `recipientId`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Tenant A Admin requests `PATCH /api/notifications/<tenantB_id>/read` or logged-out Customer requests `GET /api/orders` | Request enters route handler |
| 2 | `resolveAuthenticatedActorFromBearer(req)` at `backend/server.js:5110` validates signature, active account state, and `tokenVersion` | Logged-out token fails `tokenVersion` check -> **401**; Tenant A Admin resolves with `tenantId: tenant-alpha` |
| 3 | Notification filter includes `{ _id, tenantId: actor.tenantId, recipientId: actor.actorId }` | Tenant B notification does not match filter -> **404 Not Found** |

#### Conclusion
**Fix Verified** - Cross-tenant notification/order reads and replayed pre-logout session tokens are rejected immediately.

---

### 2. Concurrent Duplicate Refund Execution & Older Partial Refund Replay

#### Summary
| Field | Value |
|---|---|
| Issue Type | Race Condition & Broken Idempotency on Financial Refunds |
| Impact | Critical |
| Affected File | `backend/server.js:9752`, `backend/models/Order.js:4552` |
| Test Scenario | Sending `POST /api/orders/<id>/refund` while `refundInProgress: true` is active, replaying an older partial refund ID (`re_1` when `lastRefundReference` is `re_2`), and processing two sequential Stripe partial refund webhooks (`30000` followed by `15000` + duplicate `re_part_A`). |

#### How It Was Fixed
Before calling any external payment gateway, `POST /api/orders/:id/refund` acquires an atomic database lock (`refundInProgress: true`, `refundLockToken`, `refundLockedAt`) and always releases it in a `finally` block. `applyRefundAndClawbackViaSaaSModel` runs `Order.recordRefundAndClawback` first and checks `lastRefundReference`, the `refundReferences` array, and `SettlementLedger` entries before debiting `Creator.pendingBalance` or restoring product stock.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Concurrent refund request reaches `POST /api/orders/:id/refund` while another request holds an active lock | Atomic `Order.findOneAndUpdate` lock acquisition fails (`null`) -> **409 Conflict** |
| 2 | Older partial refund replay (`re_1`) reaches `Order.recordRefundAndClawback` at `backend/models/Order.js:4552` | `refundReferences.includes('re_1')` triggers `idempotentReplay: true` before ledger writes or balance clawbacks |
| 3 | Sequential Stripe partial refunds (`re_part_A: 30000`, `re_part_B: 15000`, replay `re_part_A: 30000`) hit webhook handler | Increments to cumulative `refundAmount: 45000` and drops the duplicate `re_part_A` replay |

#### Conclusion
**Fix Verified** - Concurrent refunds, older partial refund replays, and out-of-order smaller partial refunds cannot double-debit creator wallets or over-refund orders.

---

### 3. Multi-Vendor Checkout Payment Mismatch & Platform Coupon Accounting Violation

#### Summary
| Field | Value |
|---|---|
| Issue Type | Payment Reconciliation Mismatch & Single-Use Coupon Double-Redemption |
| Impact | Critical |
| Affected File | `backend/server.js:3702`, `backend/server.js:4037`, `backend/server.js:4130` |
| Test Scenario | Customer places a multi-vendor cart across two Tenant A sellers using a Platform-funded coupon (`PLAT_A_10`) on COD, and places a multi-vendor `CARD` checkout settled by a single `payment_intent.succeeded` webhook carrying the combined gateway total. |

#### How It Was Fixed
Checkout computes the coupon funding split, sets `platformSubsidyMinor` so platform-funded discounts satisfy order accounting invariants, and passes `redeemCouponOnThisOrder` on only the first discounted child order. On gateway webhook settlement, `settleCheckoutGroupPayment` validates the combined group total once and reconciles each child order using its individual `order.totalAmount` and unique per-order `gatewayEventId`, updating `Creator.pendingBalance` with `{ allowSensitiveUpdate: true }` only when `!isIdempotentReplay`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Multi-vendor checkout requests `POST /api/orders` with Platform coupon `PLAT_A_10` | `createMultiVendorChildOrders` (`backend/server.js:4037`) verifies all sellers match customer `tenantId`, computes `platformSubsidy`, and redeems coupon once -> **201 Created** |
| 2 | `payment_intent.succeeded` webhook delivers combined `amount_received` to `settleCheckoutGroupPayment` (`backend/server.js:4352`) | Validates group sum once, then calls `reconcileOrderPaymentViaModel` per child order with individual `order.totalAmount` |
| 3 | Each child order updates to `Paid` and credits its seller's `pendingBalance` via `{ allowSensitiveUpdate: true }` | Both child orders `Paid` and both vendors' `pendingBalance` incremented once |

#### Conclusion
**Fix Verified** - Multi-vendor checkouts with platform coupons and aggregated payment webhooks reconcile accurately without tenant leakage, double coupon redemption, or blocked wallet updates.

---

### 4. Physical Deletion & Unsafe Recovery on Financial Records

#### Summary
| Field | Value |
|---|---|
| Issue Type | Financial Audit Trail Destruction |
| Impact | Critical |
| Affected File | `backend/models/Order.js:1104`, `backend/models/Payout.js:1072`, `backend/server.js:6516` |
| Test Scenario | Calling `doc.deleteOne()`, `Model.deleteOne()`, `Model.deleteMany()`, `Model.findOneAndDelete()`, and `Model.bulkWrite([{ deleteOne }])` across financial models, and invoking `POST /api/superadmin/orders/:id/recover` with `DELETE_DELIVERED` or `CANCEL_AND_RESTORE` on a partially refunded order. |

#### How It Was Fixed
`attachFinancialDeleteProtection` on `Order`, `SettlementLedger`, `SubscriptionPayment`, `CouponRedemptionLog`, and `PaymentWebhookLog`, plus `blockPayoutPhysicalDelete` on `Payout`, reject every physical delete operation before execution. In addition, `/api/superadmin/orders/:id/recover` explicitly refuses `DELETE_DELIVERED` with `403` and rejects cancellation of refunded or partially refunded orders with `400`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Delete operation invoked on any of the 6 financial Mongoose schemas | Mongoose `pre` hook executes immediately -> **Rejected with `FINANCIAL_DELETE_FORBIDDEN` (`403`)** |
| 2 | SuperAdmin sends `action: 'DELETE_DELIVERED'` to recovery endpoint | Guard at `backend/server.js:6516` intercepts -> **403 Forbidden** |
| 3 | SuperAdmin sends `action: 'CANCEL_AND_RESTORE'` on `PartiallyRefunded` order | Guard blocks cancellation of refunded order -> **400 Bad Request** |

#### Conclusion
**Fix Verified** - Financial orders, payouts, ledgers, webhook logs, and subscription/coupon records cannot be physically erased or destructively cancelled.

---

### 5. Legacy Wildcard Root Handler, Same-Origin CORS Enforcement & In-Memory Auth Sessions

#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-Origin Exposure, Same-Origin Rejection & Client Token Storage |
| Impact | High |
| Affected File | `backend/server.js:5182`, `api/index.js:1`, `frontend/src/services.js:43`, `frontend/src/App.jsx:17` |
| Test Scenario | Sending a browser request with `Origin: http://attacker.example` vs same-origin `Origin: http://127.0.0.1:3000`, checking `/api/index.js` delegation, verifying JWT tokens are absent from `localStorage`, and passing a `javascript:alert(1)` product image URL. |

#### How It Was Fixed
`backend/server.js` evaluates each request's `Origin` against explicit `ALLOWED_ORIGINS` or matching `Host` and scheme so same-origin browser calls succeed while third-party origins fail with `403`. `api/index.js` delegates directly to the hardened `backend/server.js` app, `frontend/src/services.js` retains auth tokens strictly in memory, and `frontend/src/App.jsx` restricts product images to `http://` or `https://` URLs.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Same-origin browser request arrives with matching `Host` and scheme; untrusted `Origin: https://attacker.example` arrives | `cors` callback at `backend/server.js:5214` compares host/scheme -> Same-origin allowed, cross-origin rejected (**403**) |
| 2 | Customer/Seller/SuperAdmin logs in via `services.js` | `saveStoredSession` stores `{ token, role }` in `memorySessionStore` -> `localStorage` remains free of JWTs |
| 3 | Product item renders with non-HTTP `imageUrl` (`javascript:...`) | `isSafeHttpUrl` returns `false` -> Fallback SVG card renders with no executable URL |

#### Conclusion
**Fix Verified** - Cross-origin requests remain blocked, same-origin frontend mutations work without wildcard CORS, and browser storage no longer holds auth tokens.

---

### 6. AI Advisory Engine Isolation, Honest 503 Handling & Simulation Guard

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unmounted Subsystem, Untrusted Input Flags & Schema Field Drift |
| Impact | Medium |
| Affected File | `backend/server.js:5751`, `backend/AI/AIRoutes.js:1759`, `backend/AI/AIRoutes.js:2076` |
| Test Scenario | Calling `/api/ai/status` and `/api/ai/analyze` without auth, with a valid JWT and missing AI keys, with a mismatched `tenantId`, from an unauthorized role on `/api/ai/superadmin/overview`, with `_simulateTimeout: true`, and confirming `/api/products` is unaffected by the AI router's 404 handler. |

#### How It Was Fixed
`aiRouter` is mounted behind a strict `/api/(v1|v2/)?ai` prefix check so non-AI routes pass straight through. `AIRoutes.js` enforces JWT Bearer + `tokenVersion` + active status + RBAC + tenant isolation, reads `Order.totalAmount`/`Product.price` accurately, returns HTTP `503` (`PROVIDER_KEY_MISSING`) with no fake output when `OPENAI_API_KEY` and `GEMINI_API_KEY` are absent, and ignores `_simulate*` flags outside explicit non-production test harness config.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Unauthenticated client calls `GET /api/ai/status` or `POST /api/ai/analyze` | Auth middleware rejects request -> **401 Unauthorized** |
| 2 | Authenticated user calls `POST /api/ai/analyze` without provider keys (even with `_simulateTimeout: true`) | Simulation flag ignored; missing key check triggers -> **503 `PROVIDER_KEY_MISSING`** (no fake response) |
| 3 | Caller passes mismatched `tenantId` or accesses `/api/ai/superadmin/overview` as a creator/customer | Tenant/RBAC middleware blocks request -> **403 Forbidden** |
| 4 | Non-AI request arrives at `GET /api/products` or `GET /health` | `AI_ROUTE_PREFIX_REGEX` does not match -> Passes directly to marketplace routes (**200 OK**) |

#### Conclusion
**Fix Verified** - The AI Engine is mounted safely, strictly isolated from marketplace routes, accurate against MongoDB schemas, and fails honestly when credentials are unconfigured.

---

## Production Configuration Checklist

Configure the following environment variables in your staging/production host (never commit `.env` files or secrets):

- **Core Server & Auth**: `NODE_ENV=production`, `PORT=3000`, `MONGO_URI` (or `MONGODB_URI`), `JWT_SECRET` (minimum 32 random bytes), `ALLOWED_ORIGINS` (comma-separated exact frontend origins), `DEFAULT_TENANT_ID`, `TRUST_PROXY_HOPS`.
- **Payment Gateways**:
  - **Stripe**: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_CURRENCY`, `STRIPE_AMOUNT_MULTIPLIER`, `STRIPE_WEBHOOK_TOLERANCE_SEC`.
  - **JazzCash**: `JAZZCASH_MERCHANT_ID`, `JAZZCASH_PASSWORD`, `JAZZCASH_INTEGRITY_SALT`, `JAZZCASH_RETURN_URL`, `JAZZCASH_MWALLET_URL`, `JAZZCASH_REFUND_URL`.
  - **EasyPaisa**: `EASYPAISA_STORE_ID`, `EASYPAISA_USERNAME`, `EASYPAISA_PASSWORD`, `EASYPAISA_HASH_KEY`, `EASYPAISA_MA_PAYMENT_URL`, `EASYPAISA_REFUND_URL`.
- **AI Providers (Server-Side Only)**: `OPENAI_API_KEY`, `OPENAI_MODEL` (default `gpt-4o-mini`), `GEMINI_API_KEY`, `GEMINI_MODEL` (default `gemini-2.5-flash`), `AI_PROVIDER_TIMEOUT_MS`, `AI_ROUTE_TIMEOUT_MS`, `AI_MAX_REQUEST_BYTES`.
- **Initial `SUPER_ADMIN` Account**: No default admin credentials are hardcoded or auto-seeded. Provision the first `SUPER_ADMIN` directly in MongoDB (using a strong bcrypt password hash with cost >= 12) with `role: "SUPER_ADMIN"`, `accountStatus: "Active"`, `isVerified: true`, and `tokenVersion: 0`, then sign in through the SuperAdmin tab.

---

## Remaining MongoDB Driver Advisories & `mongoose@9` Migration Plan

- **Current Installed Versions**: `mongoose@8.24.15` pinning `mongodb@~6.20.0`.
- **Remaining Advisories (3)**:
  - `GHSA-qmhq-mh7j-xr7c` (critical, `<7.8.0`): SRV validation redirect risk.
  - `GHSA-77w5-j825-v4qm` (high, `>=6.11.0 <6.22.0`): driver timeout reply exposure.
  - `GHSA-c5cf-gf4q-92vj` (moderate, `<7.9.0`): OIDC `ENVIRONMENT` confusion token leak.
- **Why Deferred**: All 3 require `mongodb@7.9+` (`mongoose@9`). Static compatibility checks confirmed **9 incompatible `pre()` hooks using the removed `next()` callback parameter** in `backend/models/Order.js` (`lines 1259, 1491, 1901, 4920, 4925, 4972, 4989, 5007, 5962`). All other models (`Payout.js`, `Product.js`, `UserModels.js`, `AuditLog.js`) already omit `next()`, all `mongoose.Types.ObjectId(...)` calls already use `new`, and the only `findByIdAndRemove` reference (`backend/AI/AIController.js:115`) is a blocked-method name string.
- **Exact Migration Steps (Dedicated Test Branch / Staging DB)**:
  1. Refactor all 9 `pre()` hooks in `backend/models/Order.js` to return Promises / use `async` and `throw` errors instead of calling `next(err)`.
  2. Review the 20 `{ new: true }` options across `backend/models/*` and `backend/server.js` against Mongoose 9 `returnDocument: 'after'` semantics.
  3. Upgrade `backend/package.json` to `mongoose@^9` (pulling `mongodb@^7.9`) in an isolated branch and run `bun audit` to confirm 0 advisories.
  4. Run full staging regression tests covering checkout, multi-vendor child orders, Stripe/JazzCash/EasyPaisa webhooks, partial refunds, wallet updates, payout approvals, coupon validation, and physical deletion guards before deploying.
- **Current Mitigations**: Keep `MONGO_URI` strictly server-controlled pointing to the trusted MongoDB Atlas hostname (never accept user-supplied URIs), and do not enable MongoDB OIDC human-callback authentication.


