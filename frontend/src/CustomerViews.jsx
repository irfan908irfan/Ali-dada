import { useEffect, useState } from 'react';
import {
  cancelOrder,
  createCustomerAddress,
  createOrder,
  customerLogin,
  customerLogout,
  customerSignup,
  decodeJwtPayload,
  deleteCustomerAddress,
  formatMinorToPkr,
  getCustomerAddresses,
  getOrders,
  trackOrder,
  verifyCoupon
} from './services';

export function CustomerAuthPanel({ session, onAuthSuccess, onLogout }) {
  const [mode, setMode] = useState('login');
  const [fullName, setFullName] = useState('');
  const [phone, setPhone] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [tenantId, setTenantId] = useState('default-tenant');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  if (session?.token) {
    return (
      <div className="surface-card">
        <div className="section-header" style={{ marginTop: 0 }}>
          <h3 className="section-title">Customer Account</h3>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={onLogout}
          >
            Sign Out
          </button>
        </div>
        <p className="meta-line">
          <span>Signed in as {session.email || 'Customer'}</span>
          <span aria-hidden="true">·</span>
          <span>ID {session.customerId || 'Authenticated'}</span>
        </p>
      </div>
    );
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setLoading(true);
    try {
      if (mode === 'signup') {
        const res = await customerSignup({
          fullName,
          email,
          password,
          phone,
          tenantId
        });
        setNotice(res.message || 'Account registered. Sign in to continue.');
        setMode('login');
      } else {
        const res = await customerLogin({ email, password });
        const decoded = decodeJwtPayload(res.token);
        onAuthSuccess({
          token: res.token,
          email: email.trim().toLowerCase(),
          customerId: decoded?.customerId || '',
          tenantId: tenantId.trim() || 'default-tenant'
        });
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="surface-card">
      <div className="modal-header">
        <h3>{mode === 'login' ? 'Customer Sign In' : 'Create Customer Account'}</h3>
        <div className="segmented-control">
          <button
            type="button"
            className={`segmented-btn ${mode === 'login' ? 'active' : ''}`}
            onClick={() => {
              setMode('login');
              setError('');
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`segmented-btn ${mode === 'signup' ? 'active' : ''}`}
            onClick={() => {
              setMode('signup');
              setError('');
            }}
          >
            Register
          </button>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-success">{notice}</div>}

      <form onSubmit={handleSubmit} className="form-grid">
        {mode === 'signup' && (
          <>
            <div className="form-field">
              <label className="form-label" htmlFor="cust-fullname">
                Full Name
              </label>
              <input
                id="cust-fullname"
                className="input"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
                minLength={2}
                maxLength={100}
                placeholder="Ayesha Khan"
              />
            </div>
            <div className="form-field">
              <label className="form-label" htmlFor="cust-phone">
                Mobile Phone
              </label>
              <input
                id="cust-phone"
                className="input"
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
                required
                placeholder="03001234567"
              />
            </div>
          </>
        )}

        <div className="form-field">
          <label className="form-label" htmlFor="cust-email">
            Email Address
          </label>
          <input
            id="cust-email"
            type="email"
            className="input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
            placeholder="you@example.com"
          />
        </div>

        <div className="form-field">
          <label className="form-label" htmlFor="cust-password">
            Password (min 8 characters)
          </label>
          <input
            id="cust-password"
            type="password"
            className="input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            minLength={8}
            maxLength={72}
          />
        </div>

        {mode === 'signup' && (
          <div className="form-field full">
            <label className="form-label" htmlFor="cust-tenant">
              Tenant ID (default-tenant unless assigned)
            </label>
            <input
              id="cust-tenant"
              className="input"
              value={tenantId}
              onChange={(e) => setTenantId(e.target.value)}
              placeholder="default-tenant"
            />
          </div>
        )}

        <div className="form-field full">
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading
              ? 'Processing...'
              : mode === 'login'
                ? 'Sign In'
                : 'Create Account'}
          </button>
        </div>
      </form>
    </div>
  );
}

export function CheckoutModal({
  open,
  onClose,
  cart,
  session,
  onAuthSuccess,
  onLogout,
  onOrderConfirmed
}) {
  const [addresses, setAddresses] = useState([]);
  const [addressesLoading, setAddressesLoading] = useState(false);
  const [selectedAddressId, setSelectedAddressId] = useState('');
  const [showAddressForm, setShowAddressForm] = useState(false);

  const [addrTitle, setAddrTitle] = useState('Home');
  const [addrStreet, setAddrStreet] = useState('');
  const [addrCity, setAddrCity] = useState('');
  const [addrPhone, setAddrPhone] = useState('');
  const [addrSaving, setAddrSaving] = useState(false);

  const [couponInput, setCouponInput] = useState('');
  const [couponResult, setCouponResult] = useState(null);
  const [couponLoading, setCouponLoading] = useState(false);
  const [couponError, setCouponError] = useState('');

  const [paymentMethod, setPaymentMethod] = useState('COD');
  const [jcMobile, setJcMobile] = useState('');
  const [jcCnicLast6, setJcCnicLast6] = useState('');
  const [epMobile, setEpMobile] = useState('');
  const [epEmail, setEpEmail] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [orderReceipt, setOrderReceipt] = useState(null);

  const cartItemsPayload = cart.map((item) => ({
    productId: item.productId,
    creatorId: item.creatorId,
    ...(item.variantId ? { variantId: item.variantId } : {}),
    quantity: item.quantity
  }));

  const cartSubtotalMinor = cart.reduce(
    (sum, item) => sum + Number(item.price || 0) * Number(item.quantity || 1),
    0
  );

  const distinctVendorsCount = new Set(cart.map((item) => item.creatorId)).size;

  const loadAddresses = async (token) => {
    setAddressesLoading(true);
    setError('');
    try {
      const data = await getCustomerAddresses(token);
      const list = Array.isArray(data.addresses) ? data.addresses : [];
      setAddresses(list);
      const def = list.find((a) => a.isDefault) || list[0];
      setSelectedAddressId(def?._id || '');
      if (list.length === 0) {
        setShowAddressForm(true);
      }
    } catch (err) {
      if (err.status === 401) {
        onLogout();
      }
      setError(err.message || 'Failed to load saved shipping addresses.');
    } finally {
      setAddressesLoading(false);
    }
  };

  useEffect(() => {
    if (open && session?.token && !orderReceipt) {
      loadAddresses(session.token);
    }
  }, [open, session?.token]);

  if (!open) return null;

  const handleSaveAddress = async (e) => {
    e.preventDefault();
    if (!session?.token) return;
    setAddrSaving(true);
    setError('');
    try {
      const res = await createCustomerAddress(session.token, {
        title: addrTitle,
        street: addrStreet,
        city: addrCity,
        phone: addrPhone,
        isDefault: true
      });
      const created = res.address;
      const nextList = [...addresses, created];
      setAddresses(nextList);
      setSelectedAddressId(created._id);
      setShowAddressForm(false);
      setAddrStreet('');
      setAddrCity('');
      setAddrPhone('');
    } catch (err) {
      setError(err.message || 'Could not save address.');
    } finally {
      setAddrSaving(false);
    }
  };

  const handleDeleteAddress = async (addressId) => {
    if (!session?.token) return;
    setError('');
    try {
      const res = await deleteCustomerAddress(session.token, addressId);
      const nextList = Array.isArray(res.addresses) ? res.addresses : [];
      setAddresses(nextList);
      if (selectedAddressId === addressId) {
        setSelectedAddressId(nextList[0]?._id || '');
      }
    } catch (err) {
      setError(err.message || 'Could not remove address.');
    }
  };

  const handleApplyCoupon = async () => {
    if (!session?.token || !couponInput.trim()) return;
    setCouponLoading(true);
    setCouponError('');
    setCouponResult(null);
    try {
      const res = await verifyCoupon(session.token, {
        code: couponInput.trim(),
        items: cartItemsPayload
      });
      setCouponResult(res);
    } catch (err) {
      setCouponError(err.message || 'Coupon could not be applied.');
    } finally {
      setCouponLoading(false);
    }
  };

  const handlePlaceOrder = async (e) => {
    e.preventDefault();
    if (!session?.token) {
      setError('Customer authentication is required to place an order.');
      return;
    }
    if (!selectedAddressId) {
      setError('Select or save a shipping address first.');
      return;
    }
    if (cartItemsPayload.length === 0) {
      setError('Your cart is empty.');
      return;
    }

    let paymentDetails;
    if (paymentMethod === 'JAZZCASH') {
      paymentDetails = {
        mobileNumber: jcMobile.trim(),
        cnicLast6: jcCnicLast6.trim()
      };
    } else if (paymentMethod === 'EASYPAISA') {
      paymentDetails = {
        mobileNumber: epMobile.trim(),
        ...(epEmail.trim() ? { email: epEmail.trim() } : {})
      };
    }

    setSubmitting(true);
    setError('');
    try {
      const res = await createOrder(session.token, {
        addressId: selectedAddressId,
        items: cartItemsPayload,
        paymentMethod,
        paymentDetails,
        couponCode: couponResult?.coupon?.code || couponInput.trim() || undefined
      });

      const returnedOrders = Array.isArray(res.orders)
        ? res.orders
        : res.order
          ? [res.order]
          : [];
      if (returnedOrders.length === 0) {
        throw new Error(
          'Backend did not return a confirmed order record. Please check My Orders.'
        );
      }

      setOrderReceipt(res);
      onOrderConfirmed(res);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
      }
      setError(err.message || 'Order placement failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const resetAndClose = () => {
    setOrderReceipt(null);
    setError('');
    setCouponResult(null);
    setCouponError('');
    onClose();
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Checkout">
      <div className="modal-panel">
        <div className="modal-header">
          <h3>{orderReceipt ? 'Order Confirmation' : 'Checkout'}</h3>
          <button type="button" className="btn btn-outline btn-sm" onClick={resetAndClose}>
            Close
          </button>
        </div>

        {orderReceipt ? (
          <div>
            <div className="alert alert-success">
              <strong>{orderReceipt.message}</strong>
            </div>

            {orderReceipt.checkoutGroupId && (
              <p className="meta-line" style={{ marginBottom: 12 }}>
                <span>Checkout Group</span>
                <span className="font-mono">{orderReceipt.checkoutGroupId}</span>
              </p>
            )}

            {orderReceipt.payment?.provider === 'STRIPE' && (
              <div className="alert alert-warning">
                Stripe Payment Intent{' '}
                <span className="font-mono">{orderReceipt.payment.paymentIntentId}</span>{' '}
                created with status <strong>{orderReceipt.payment.status}</strong>. Card
                orders remain Pending until Stripe payment confirmation completes.
              </div>
            )}

            {(() => {
              const receiptOrders = orderReceipt.orders || (orderReceipt.order ? [orderReceipt.order] : []);
              const grandTotal = receiptOrders.reduce((s, o) => s + Number(o.totalAmount || 0), 0);
              const firstAddr = receiptOrders[0]?.shippingAddress;
              return (
                <>
                  {firstAddr && (
                    <div className="meta-line" style={{ marginBottom: 12 }}>
                      <span>Ship to:</span>
                      <strong>
                        {firstAddr.fullName ? `${firstAddr.fullName}, ` : ''}
                        {firstAddr.street}, {firstAddr.city}
                        {firstAddr.phone ? ` (${firstAddr.phone})` : ''}
                      </strong>
                    </div>
                  )}
                  <div className="data-table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Order #</th>
                          <th>Order Status</th>
                          <th>Payment</th>
                          <th>Amount Breakdown</th>
                        </tr>
                      </thead>
                      <tbody>
                        {receiptOrders.map((ord) => (
                          <tr key={ord._id || ord.orderNumber}>
                            <td className="font-mono">{ord.orderNumber}</td>
                            <td>{ord.orderStatus}</td>
                            <td>
                              {ord.paymentMethod} · {ord.paymentStatus}
                            </td>
                            <td className="tabular-nums">
                              <strong>{formatMinorToPkr(ord.totalAmount)}</strong>
                              <div className="meta-line">
                                <span>Subtotal {formatMinorToPkr(ord.subtotal)}</span>
                                <span aria-hidden="true">·</span>
                                <span>Delivery {formatMinorToPkr(ord.deliveryCharges)}</span>
                                {Number(ord.discountAmount || 0) > 0 && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span>Discount -{formatMinorToPkr(ord.discountAmount)}</span>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {receiptOrders.length > 1 && (
                    <div
                      style={{
                        marginTop: 12,
                        display: 'flex',
                        justifyContent: 'space-between',
                        fontSize: 15
                      }}
                    >
                      <span>Grand Total ({receiptOrders.length} orders)</span>
                      <strong className="tabular-nums">{formatMinorToPkr(grandTotal)}</strong>
                    </div>
                  )}
                </>
              );
            })()}

            <div style={{ marginTop: 18, display: 'flex', justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-primary" onClick={resetAndClose}>
                Done
              </button>
            </div>
          </div>
        ) : !session?.token ? (
          <div>
            <div className="alert alert-info">
              Sign in or create a customer account to submit an authenticated order.
            </div>
            <CustomerAuthPanel
              session={session}
              onAuthSuccess={onAuthSuccess}
              onLogout={onLogout}
            />
          </div>
        ) : (
          <div>
            {error && <div className="alert alert-error">{error}</div>}

            <div className="surface-card" style={{ marginBottom: 16 }}>
              <div className="meta-line" style={{ justifyContent: 'space-between' }}>
                <span>
                  {cart.reduce((s, i) => s + i.quantity, 0)} items ·{' '}
                  {distinctVendorsCount} {distinctVendorsCount === 1 ? 'store' : 'stores'}
                </span>
                <strong className="tabular-nums">
                  Items Subtotal: {formatMinorToPkr(cartSubtotalMinor)}
                </strong>
              </div>
              <div className="meta-line" style={{ marginTop: 6 }}>
                <span>
                  Shipping charges and taxes/discounts are calculated authoritatively by
                  the backend upon order creation.
                </span>
              </div>
            </div>

            <div style={{ marginBottom: 18 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8
                }}
              >
                <span className="form-label">1. Shipping Address</span>
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  onClick={() => setShowAddressForm((v) => !v)}
                >
                  {showAddressForm ? 'Hide Address Form' : 'Add New Address'}
                </button>
              </div>

              {addressesLoading ? (
                <p className="meta-line">Loading saved addresses...</p>
              ) : addresses.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {addresses.map((addr) => (
                    <div
                      key={addr._id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 10,
                        padding: '10px 12px',
                        borderRadius: 8,
                        border:
                          selectedAddressId === addr._id
                            ? '2px solid var(--accent)'
                            : '1px solid var(--border-hairline)'
                      }}
                    >
                      <label style={{ display: 'flex', gap: 10, alignItems: 'center', flex: 1 }}>
                        <input
                          type="radio"
                          name="shippingAddress"
                          checked={selectedAddressId === addr._id}
                          onChange={() => setSelectedAddressId(addr._id)}
                        />
                        <span>
                          <strong>{addr.label || 'Home'}</strong> — {addr.line1},{' '}
                          {addr.city} ({addr.phone})
                        </span>
                      </label>
                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        onClick={() => handleDeleteAddress(addr._id)}
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="meta-line">No saved addresses yet. Add one below.</p>
              )}

              {showAddressForm && (
                <form
                  onSubmit={handleSaveAddress}
                  className="form-grid"
                  style={{
                    marginTop: 12,
                    padding: 14,
                    background: 'var(--bg-subtle)',
                    borderRadius: 8
                  }}
                >
                  <div className="form-field">
                    <label className="form-label" htmlFor="addr-title">
                      Label
                    </label>
                    <input
                      id="addr-title"
                      className="input"
                      value={addrTitle}
                      onChange={(e) => setAddrTitle(e.target.value)}
                      required
                      maxLength={50}
                      placeholder="Home"
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="addr-phone">
                      Delivery Phone
                    </label>
                    <input
                      id="addr-phone"
                      className="input"
                      value={addrPhone}
                      onChange={(e) => setAddrPhone(e.target.value)}
                      required
                      placeholder="03001234567"
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="addr-street">
                      Street Address
                    </label>
                    <input
                      id="addr-street"
                      className="input"
                      value={addrStreet}
                      onChange={(e) => setAddrStreet(e.target.value)}
                      required
                      minLength={4}
                      maxLength={150}
                      placeholder="House 14, Model Town A"
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="addr-city">
                      City
                    </label>
                    <input
                      id="addr-city"
                      className="input"
                      value={addrCity}
                      onChange={(e) => setAddrCity(e.target.value)}
                      required
                      minLength={2}
                      maxLength={50}
                      placeholder="Bahawalpur"
                    />
                  </div>
                  <div className="form-field full">
                    <button type="submit" className="btn btn-dark btn-sm" disabled={addrSaving}>
                      {addrSaving ? 'Saving Address...' : 'Save Address'}
                    </button>
                  </div>
                </form>
              )}
            </div>

            <div style={{ marginBottom: 18 }}>
              <label className="form-label" htmlFor="coupon-input" style={{ display: 'block', marginBottom: 6 }}>
                2. Promo Coupon (Optional)
              </label>
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  id="coupon-input"
                  className="input"
                  value={couponInput}
                  onChange={(e) => setCouponInput(e.target.value)}
                  placeholder="Enter coupon code"
                />
                <button
                  type="button"
                  className="btn btn-outline"
                  onClick={handleApplyCoupon}
                  disabled={couponLoading || !couponInput.trim()}
                >
                  {couponLoading ? 'Checking...' : 'Verify'}
                </button>
              </div>
              {couponError && (
                <div className="alert alert-error" style={{ marginTop: 8 }}>
                  {couponError}
                </div>
              )}
              {couponResult?.valid && (
                <div className="alert alert-success" style={{ marginTop: 8 }}>
                  Coupon <strong>{couponResult.coupon.code}</strong> verified — Discount:{' '}
                  <strong className="tabular-nums">
                    {formatMinorToPkr(couponResult.pricing?.discountAmountMinor ?? 0)}
                  </strong>
                </div>
              )}
            </div>

            <form onSubmit={handlePlaceOrder}>
              <div style={{ marginBottom: 14 }}>
                <span className="form-label" style={{ display: 'block', marginBottom: 8 }}>
                  3. Payment Method
                </span>
                <div className="form-grid">
                  {[
                    { code: 'COD', label: 'Cash on Delivery (COD)' },
                    { code: 'JAZZCASH', label: 'JazzCash Mobile Wallet' },
                    { code: 'EASYPAISA', label: 'EasyPaisa Mobile Account' },
                    { code: 'CARD', label: 'Card (Stripe Intent)' }
                  ].map((m) => (
                    <label
                      key={m.code}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        padding: '10px 12px',
                        borderRadius: 8,
                        border:
                          paymentMethod === m.code
                            ? '2px solid var(--accent)'
                            : '1px solid var(--border-hairline)',
                        cursor: 'pointer'
                      }}
                    >
                      <input
                        type="radio"
                        name="paymentMethod"
                        checked={paymentMethod === m.code}
                        onChange={() => setPaymentMethod(m.code)}
                      />
                      <span>{m.label}</span>
                    </label>
                  ))}
                </div>
              </div>

              {paymentMethod === 'JAZZCASH' && (
                <div className="form-grid" style={{ marginBottom: 14 }}>
                  <div className="form-field">
                    <label className="form-label" htmlFor="jc-mobile">
                      JazzCash Mobile (03XXXXXXXXX)
                    </label>
                    <input
                      id="jc-mobile"
                      className="input"
                      value={jcMobile}
                      onChange={(e) => setJcMobile(e.target.value)}
                      required
                      placeholder="03001234567"
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="jc-cnic">
                      CNIC Last 6 Digits
                    </label>
                    <input
                      id="jc-cnic"
                      className="input"
                      value={jcCnicLast6}
                      onChange={(e) => setJcCnicLast6(e.target.value)}
                      required
                      minLength={6}
                      maxLength={6}
                      placeholder="123456"
                    />
                  </div>
                </div>
              )}

              {paymentMethod === 'EASYPAISA' && (
                <div className="form-grid" style={{ marginBottom: 14 }}>
                  <div className="form-field">
                    <label className="form-label" htmlFor="ep-mobile">
                      EasyPaisa Mobile (03XXXXXXXXX)
                    </label>
                    <input
                      id="ep-mobile"
                      className="input"
                      value={epMobile}
                      onChange={(e) => setEpMobile(e.target.value)}
                      required
                      placeholder="03001234567"
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="ep-email">
                      Receipt Email (Optional)
                    </label>
                    <input
                      id="ep-email"
                      type="email"
                      className="input"
                      value={epEmail}
                      onChange={(e) => setEpEmail(e.target.value)}
                      placeholder={session.email || 'you@example.com'}
                    />
                  </div>
                </div>
              )}

              {paymentMethod === 'CARD' && (
                <div className="alert alert-info">
                  Creates a backend Stripe Payment Intent. No card details are collected
                  directly by this form.
                </div>
              )}

              <button
                type="submit"
                className="btn btn-primary"
                style={{ width: '100%' }}
                disabled={submitting || !selectedAddressId}
              >
                {submitting ? 'Submitting Order to Backend...' : 'Confirm & Place Order'}
              </button>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}

export function CustomerOrdersView({ session, onAuthSuccess, onLogout }) {
  const [orders, setOrders] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [trackingInfo, setTrackingInfo] = useState(null);
  const [actionBusyId, setActionBusyId] = useState('');

  const loadOrders = async () => {
    if (!session?.token) return;
    setLoading(true);
    setError('');
    try {
      const data = await getOrders(session.token, { limit: 30 });
      setOrders(Array.isArray(data.orders) ? data.orders : []);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
      }
      setError(err.message || 'Could not load orders.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token) {
      loadOrders();
    }
  }, [session?.token]);

  const handleTrack = async (orderId) => {
    setError('');
    try {
      const data = await trackOrder(session.token, orderId);
      setTrackingInfo(data);
    } catch (err) {
      setError(err.message || 'Could not fetch order tracking details.');
    }
  };

  const handleCancel = async (orderId) => {
    setActionBusyId(orderId);
    setError('');
    try {
      await cancelOrder(session.token, orderId, 'Customer requested cancellation');
      await loadOrders();
      if (trackingInfo?.orderId === orderId) {
        await handleTrack(orderId);
      }
    } catch (err) {
      setError(err.message || 'Order cancellation failed.');
    } finally {
      setActionBusyId('');
    }
  };

  const handleCustomerSignOut = async () => {
    try {
      if (session?.token) {
        await customerLogout(session.token);
      }
    } catch {
      // Clear local session regardless of network/revoked token
    } finally {
      onLogout();
    }
  };

  return (
    <div>
      <div className="section-header" style={{ marginTop: 0 }}>
        <h2 className="section-title">My Orders & Tracking</h2>
        {session?.token && (
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-outline btn-sm" onClick={loadOrders}>
              Refresh
            </button>
            <button
              type="button"
              className="btn btn-outline btn-sm"
              onClick={handleCustomerSignOut}
            >
              Sign Out
            </button>
          </div>
        )}
      </div>

      {!session?.token ? (
        <CustomerAuthPanel
          session={session}
          onAuthSuccess={onAuthSuccess}
          onLogout={onLogout}
        />
      ) : (
        <>
          {error && <div className="alert alert-error">{error}</div>}

          {trackingInfo && (
            <div className="surface-card" style={{ marginBottom: 18 }}>
              <div className="modal-header">
                <h3>Tracking: {trackingInfo.orderNumber}</h3>
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  onClick={() => setTrackingInfo(null)}
                >
                  Close Tracking
                </button>
              </div>
              <p className="meta-line" style={{ marginBottom: 10 }}>
                <span>Status: {trackingInfo.orderStatus}</span>
                <span aria-hidden="true">·</span>
                <span>
                  Payment: {trackingInfo.paymentMethod} ({trackingInfo.paymentStatus})
                </span>
                {trackingInfo.totalAmount !== undefined && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">
                      Total: <strong>{formatMinorToPkr(trackingInfo.totalAmount)}</strong>
                    </span>
                  </>
                )}
                {trackingInfo.trackingNumber && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">Waybill: {trackingInfo.trackingNumber}</span>
                  </>
                )}
              </p>
              {trackingInfo.cancellationReason && (
                <div className="alert alert-warning" style={{ marginBottom: 10 }}>
                  Cancellation Reason: {trackingInfo.cancellationReason}
                </div>
              )}
              {Array.isArray(trackingInfo.statusHistory) &&
                trackingInfo.statusHistory.length > 0 && (
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                    {trackingInfo.statusHistory.map((step, idx) => (
                      <li key={idx}>
                        <strong>{step.status}</strong> —{' '}
                        {step.note || 'Updated'} (
                        {step.changedAt
                          ? new Date(step.changedAt).toLocaleString()
                          : ''}
                        )
                      </li>
                    ))}
                  </ul>
                )}
            </div>
          )}

          {loading ? (
            <div className="surface-card">Loading your orders from MongoDB...</div>
          ) : orders.length === 0 ? (
            <div className="empty-state">
              No orders found for this customer account yet.
            </div>
          ) : (
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Order #</th>
                    <th>Items</th>
                    <th>Order Status</th>
                    <th>Payment</th>
                    <th>Total</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {orders.map((order) => (
                    <tr key={order._id}>
                      <td>
                        <div className="font-mono">{order.orderNumber}</div>
                        <div className="meta-line">
                          {order.createdAt
                            ? new Date(order.createdAt).toLocaleDateString()
                            : ''}
                        </div>
                      </td>
                      <td>
                        {(order.cartItems || []).map((it, idx) => (
                          <div key={idx}>
                            {it.name || 'Item'} × {it.quantity}
                          </div>
                        ))}
                      </td>
                      <td>{order.orderStatus}</td>
                      <td>
                        {order.paymentMethod} · {order.paymentStatus}
                      </td>
                      <td className="tabular-nums">
                        <strong>{formatMinorToPkr(order.totalAmount)}</strong>
                        <div className="meta-line">
                          <span>Sub {formatMinorToPkr(order.subtotal)}</span>
                          <span aria-hidden="true">·</span>
                          <span>Del {formatMinorToPkr(order.deliveryCharges)}</span>
                          {Number(order.discountAmount || 0) > 0 && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>Disc -{formatMinorToPkr(order.discountAmount)}</span>
                            </>
                          )}
                        </div>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            onClick={() => handleTrack(order._id)}
                          >
                            Track
                          </button>
                          {['Pending', 'Confirmed'].includes(order.orderStatus) && (
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-sm"
                              disabled={actionBusyId === order._id}
                              onClick={() => handleCancel(order._id)}
                            >
                              {actionBusyId === order._id ? 'Cancelling...' : 'Cancel'}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
