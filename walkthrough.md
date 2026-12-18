# Security Summary

**Reviewed Files**: 9 (`backend/server.js`, `backend/models/Order.js`, `backend/models/Payout.js`, `backend/models/UserModels.js`, `api/index.js`, `frontend/src/App.jsx`, `frontend/src/services.js`, `frontend/src/CustomerViews.jsx`, `frontend/src/SuperAdminDashboard.jsx`)
**Issues Resolved**: 15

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
