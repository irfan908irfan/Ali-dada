import { useEffect, useState } from 'react';
import { SellerAiAdvisorPanel } from './AIPanel';
import {
  createProduct,
  creatorLogin,
  creatorLogout,
  creatorSignup,
  decodeJwtPayload,
  deleteProduct,
  formatMinorToPkr,
  getCreatorPayouts,
  getCreatorSubscription,
  getOrders,
  getProducts,
  minorToPkrInput,
  pkrInputToMinor,
  updateOrderStatus,
  updateProduct
} from './services';

const SKU_REGEX = /^(?!.*--)[A-Z0-9][A-Z0-9-]{0,48}[A-Z0-9]$/;
const ORDER_STATUS_OPTIONS = [
  'Pending',
  'Confirmed',
  'Dispatched',
  'Shipped',
  'Delivered',
  'Cancelled'
];

export function SellerDashboard({
  session,
  onAuthSuccess,
  onLogout,
  onCatalogChanged
}) {
  const [authMode, setAuthMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [storeName, setStoreName] = useState('');
  const [storeSlug, setStoreSlug] = useState('');
  const [ownerName, setOwnerName] = useState('');
  const [phone, setPhone] = useState('');
  const [tenantId, setTenantId] = useState('default-tenant');
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState('');
  const [authNotice, setAuthNotice] = useState('');

  const [tab, setTab] = useState('products');
  const [subscriptionInfo, setSubscriptionInfo] = useState(null);
  const [walletInfo, setWalletInfo] = useState(null);
  const [products, setProducts] = useState([]);
  const [orders, setOrders] = useState([]);
  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState('');
  const [actionMessage, setActionMessage] = useState('');

  // Product Form state (Create / Edit)
  const [editingId, setEditingId] = useState('');
  const [prodName, setProdName] = useState('');
  const [prodSku, setProdSku] = useState('');
  const [prodCategory, setProdCategory] = useState('');
  const [prodPricePkr, setProdPricePkr] = useState('');
  const [prodStock, setProdStock] = useState('10');
  const [prodLowThreshold, setProdLowThreshold] = useState('3');
  const [prodBrand, setProdBrand] = useState('');
  const [prodImageUrl, setProdImageUrl] = useState('');
  const [prodDescription, setProdDescription] = useState('');
  const [prodCreatorId, setProdCreatorId] = useState('');
  const [prodSaving, setProdSaving] = useState(false);
  const [prodError, setProdError] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState('');

  // Order status inline update state
  const [orderEdits, setOrderEdits] = useState({});
  const [orderSavingId, setOrderSavingId] = useState('');

  const isCreatorRole =
    String(session?.role || '').toUpperCase() === 'CREATOR';

  const loadDashboardData = async (activeSession) => {
    if (!activeSession?.token) return;
    setDataLoading(true);
    setDataError('');

    try {
      const requests = [
        getProducts({
          creatorId:
            String(activeSession.role || '').toUpperCase() === 'CREATOR'
              ? activeSession.creatorId
              : '',
          limit: 100
        }),
        getOrders(activeSession.token, { limit: 50 })
      ];

      if (String(activeSession.role || '').toUpperCase() === 'CREATOR') {
        requests.push(getCreatorSubscription(activeSession.token));
        requests.push(getCreatorPayouts(activeSession.token, { limit: 10 }));
      }

      const [prodRes, ordersRes, subRes, payoutRes] = await Promise.allSettled(
        requests
      );

      if (prodRes.status === 'fulfilled') {
        setProducts(Array.isArray(prodRes.value.products) ? prodRes.value.products : []);
      }
      if (ordersRes.status === 'fulfilled') {
        const list = Array.isArray(ordersRes.value.orders)
          ? ordersRes.value.orders
          : [];
        setOrders(list);
        const initialEdits = {};
        for (const o of list) {
          initialEdits[o._id] = {
            status: o.orderStatus,
            trackingNumber: o.trackingNumber || '',
            codCollected: false
          };
        }
        setOrderEdits(initialEdits);
      } else if (ordersRes.reason?.status === 401) {
        onLogout();
        return;
      }

      if (subRes && subRes.status === 'fulfilled') {
        setSubscriptionInfo(subRes.value);
      }
      if (payoutRes && payoutRes.status === 'fulfilled') {
        setWalletInfo(payoutRes.value.wallet || null);
      }

      const firstFailure = [prodRes, ordersRes, subRes, payoutRes].find(
        (r) => r && r.status === 'rejected'
      );
      if (firstFailure) {
        setDataError(
          firstFailure.reason?.message || 'Some seller dashboard data failed to load.'
        );
      }
    } finally {
      setDataLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token) {
      loadDashboardData(session);
    }
  }, [session?.token]);

  const handleSellerAuth = async (e) => {
    e.preventDefault();
    setAuthError('');
    setAuthNotice('');
    setAuthLoading(true);
    try {
      if (authMode === 'signup') {
        const res = await creatorSignup({
          storeName,
          storeSlug,
          ownerName,
          email,
          password,
          phone,
          tenantId
        });
        setAuthNotice(
          res.message ||
            'Registration submitted. SuperAdmin verification is required before seller sign-in.'
        );
        setAuthMode('login');
      } else {
        const res = await creatorLogin({ email, password });
        const decoded = decodeJwtPayload(res.token);
        onAuthSuccess({
          token: res.token,
          role: res.role || 'CREATOR',
          creatorId: decoded?.creatorId || '',
          email: email.trim().toLowerCase()
        });
      }
    } catch (err) {
      setAuthError(err.message || 'Seller authentication failed.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSellerSignOut = async () => {
    try {
      if (session?.token) {
        await creatorLogout(session.token);
      }
    } catch {
      // Clear local session regardless
    } finally {
      onLogout();
    }
  };

  const resetProductForm = () => {
    setEditingId('');
    setProdName('');
    setProdSku('');
    setProdCategory('');
    setProdPricePkr('');
    setProdStock('10');
    setProdLowThreshold('3');
    setProdBrand('');
    setProdImageUrl('');
    setProdDescription('');
    setProdCreatorId('');
    setProdError('');
  };

  const startEditingProduct = (product) => {
    setEditingId(product._id);
    setProdName(product.name || '');
    setProdSku(product.sku || '');
    setProdCategory(product.category || '');
    setProdPricePkr(minorToPkrInput(product.price));
    setProdStock(String(product.stock ?? 0));
    setProdLowThreshold(String(product.lowStockThreshold ?? 3));
    setProdBrand(product.brand || '');
    setProdImageUrl(product.imageUrl || '');
    setProdDescription(product.description || '');
    setProdError('');
    setActionMessage('');
  };

  const handleProductSubmit = async (e) => {
    e.preventDefault();
    setProdError('');
    setActionMessage('');

    const cleanSku = prodSku.trim().toUpperCase();
    if (!SKU_REGEX.test(cleanSku)) {
      setProdError(
        'SKU must be 2-50 uppercase letters/numbers/single hyphens (e.g. CHAI-001).'
      );
      return;
    }
    const priceMinor = pkrInputToMinor(prodPricePkr);
    if (!Number.isSafeInteger(priceMinor) || priceMinor < 1) {
      setProdError('Enter a valid selling price in PKR (greater than 0).');
      return;
    }
    const stockInt = Number.parseInt(prodStock, 10);
    const lowStockInt = Number.parseInt(prodLowThreshold || '3', 10);
    if (!Number.isSafeInteger(stockInt) || stockInt < 0) {
      setProdError('Stock must be a non-negative whole number.');
      return;
    }
    if (!Number.isSafeInteger(lowStockInt) || lowStockInt < 0) {
      setProdError('Low stock threshold must be a non-negative whole number.');
      return;
    }

    const payload = {
      name: prodName.trim(),
      sku: cleanSku,
      category: prodCategory.trim(),
      price: priceMinor,
      stock: stockInt,
      lowStockThreshold: lowStockInt,
      brand: prodBrand.trim(),
      imageUrl: prodImageUrl.trim(),
      description: prodDescription.trim()
    };

    if (!editingId && !isCreatorRole && prodCreatorId.trim()) {
      payload.creatorId = prodCreatorId.trim();
    }

    setProdSaving(true);
    try {
      if (editingId) {
        const res = await updateProduct(session.token, editingId, payload);
        setActionMessage(res.message || 'Product updated successfully.');
      } else {
        const res = await createProduct(session.token, payload);
        setActionMessage(res.message || 'Product created successfully.');
      }
      resetProductForm();
      await loadDashboardData(session);
      if (onCatalogChanged) onCatalogChanged();
    } catch (err) {
      setProdError(err.message || 'Failed to save product.');
    } finally {
      setProdSaving(false);
    }
  };

  const handleDeleteProduct = async (productId) => {
    setProdError('');
    setActionMessage('');
    try {
      const res = await deleteProduct(session.token, productId);
      setActionMessage(res.message || 'Product deleted.');
      setConfirmDeleteId('');
      if (editingId === productId) {
        resetProductForm();
      }
      await loadDashboardData(session);
      if (onCatalogChanged) onCatalogChanged();
    } catch (err) {
      setProdError(err.message || 'Failed to delete product.');
    }
  };

  const handleSaveOrderStatus = async (orderId) => {
    const edit = orderEdits[orderId];
    if (!edit) return;
    setOrderSavingId(orderId);
    setDataError('');
    setActionMessage('');
    try {
      const res = await updateOrderStatus(session.token, orderId, {
        status: edit.status,
        trackingNumber: edit.trackingNumber,
        codCollected: edit.codCollected
      });
      setActionMessage(res.message || 'Order status updated.');
      await loadDashboardData(session);
    } catch (err) {
      setDataError(err.message || 'Could not update order status.');
    } finally {
      setOrderSavingId('');
    }
  };

  if (!session?.token) {
    return (
      <div>
        <div className="section-header" style={{ marginTop: 0 }}>
          <h2 className="section-title">Seller Studio</h2>
          <span className="section-meta">Creator Authentication & Inventory Portal</span>
        </div>

        <div className="surface-card" style={{ maxWidth: 640 }}>
          <div className="modal-header">
            <h3>{authMode === 'login' ? 'Seller Sign In' : 'Register a Store'}</h3>
            <div className="segmented-control">
              <button
                type="button"
                className={`segmented-btn ${authMode === 'login' ? 'active' : ''}`}
                onClick={() => {
                  setAuthMode('login');
                  setAuthError('');
                }}
              >
                Sign In
              </button>
              <button
                type="button"
                className={`segmented-btn ${authMode === 'signup' ? 'active' : ''}`}
                onClick={() => {
                  setAuthMode('signup');
                  setAuthError('');
                }}
              >
                Register Store
              </button>
            </div>
          </div>

          {authError && <div className="alert alert-error">{authError}</div>}
          {authNotice && <div className="alert alert-info">{authNotice}</div>}

          <form onSubmit={handleSellerAuth} className="form-grid">
            {authMode === 'signup' && (
              <>
                <div className="form-field">
                  <label className="form-label" htmlFor="seller-store-name">
                    Store Name
                  </label>
                  <input
                    id="seller-store-name"
                    className="input"
                    value={storeName}
                    onChange={(e) => setStoreName(e.target.value)}
                    required
                    minLength={2}
                    maxLength={100}
                    placeholder="Ali Dada Kirana"
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="seller-store-slug">
                    Store Slug (lowercase URL slug)
                  </label>
                  <input
                    id="seller-store-slug"
                    className="input"
                    value={storeSlug}
                    onChange={(e) => setStoreSlug(e.target.value)}
                    required
                    placeholder="ali-dada-kirana"
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="seller-owner-name">
                    Owner Name
                  </label>
                  <input
                    id="seller-owner-name"
                    className="input"
                    value={ownerName}
                    onChange={(e) => setOwnerName(e.target.value)}
                    required
                    minLength={2}
                    maxLength={100}
                    placeholder="M. Irfan"
                  />
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="seller-phone">
                    Phone
                  </label>
                  <input
                    id="seller-phone"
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
              <label className="form-label" htmlFor="seller-email">
                Email Address
              </label>
              <input
                id="seller-email"
                type="email"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="seller@example.com"
              />
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="seller-password">
                Password (8+ characters)
              </label>
              <input
                id="seller-password"
                type="password"
                className="input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={8}
                maxLength={72}
              />
            </div>

            {authMode === 'signup' && (
              <div className="form-field full">
                <label className="form-label" htmlFor="seller-tenant">
                  Tenant ID
                </label>
                <input
                  id="seller-tenant"
                  className="input"
                  value={tenantId}
                  onChange={(e) => setTenantId(e.target.value)}
                  placeholder="default-tenant"
                />
              </div>
            )}

            <div className="form-field full">
              <button type="submit" className="btn btn-primary" disabled={authLoading}>
                {authLoading
                  ? 'Authenticating...'
                  : authMode === 'login'
                    ? 'Sign In to Seller Studio'
                    : 'Register Store'}
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="section-header" style={{ marginTop: 0 }}>
        <div>
          <h2 className="section-title">Seller Studio</h2>
          <div className="meta-line">
            <span>{session.email || 'Authenticated Seller'}</span>
            <span aria-hidden="true">·</span>
            <span>Role: {session.role || 'CREATOR'}</span>
            {session.creatorId && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono">ID {session.creatorId}</span>
              </>
            )}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={() => loadDashboardData(session)}
            disabled={dataLoading}
          >
            {dataLoading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={handleSellerSignOut}
          >
            Sign Out
          </button>
        </div>
      </div>

      {dataError && <div className="alert alert-error">{dataError}</div>}
      {actionMessage && <div className="alert alert-success">{actionMessage}</div>}

      {isCreatorRole && (
        <div className="kpi-strip">
          <div className="kpi-cell">
            <div className="kpi-label">Available Earnings</div>
            <div className="kpi-value tabular-nums">
              {walletInfo ? formatMinorToPkr(walletInfo.earningsBalance) : '—'}
            </div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Pending Balance</div>
            <div className="kpi-value tabular-nums">
              {walletInfo ? formatMinorToPkr(walletInfo.pendingBalance) : '—'}
            </div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Active Products / Quota</div>
            <div className="kpi-value tabular-nums">
              {subscriptionInfo?.quota
                ? `${subscriptionInfo.quota.usedProducts} / ${subscriptionInfo.quota.maxProducts}`
                : String(products.length)}
            </div>
          </div>
          <div className="kpi-cell">
            <div className="kpi-label">Subscription Plan</div>
            <div className="kpi-value">
              {subscriptionInfo?.subscription?.effectivePlanCode || '—'}
            </div>
          </div>
        </div>
      )}

      <div className="segmented-control" style={{ marginBottom: 20 }}>
        <button
          type="button"
          className={`segmented-btn ${tab === 'products' ? 'active' : ''}`}
          onClick={() => setTab('products')}
        >
          Products ({products.length})
        </button>
        <button
          type="button"
          className={`segmented-btn ${tab === 'orders' ? 'active' : ''}`}
          onClick={() => setTab('orders')}
        >
          Orders ({orders.length})
        </button>
        <button
          type="button"
          className={`segmented-btn ${tab === 'ai' ? 'active' : ''}`}
          onClick={() => setTab('ai')}
        >
          AI Advisor
        </button>
      </div>

      {tab === 'products' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
          <div className="surface-card">
            <div className="modal-header">
              <h3>{editingId ? 'Edit Product' : 'Add New Product'}</h3>
              {editingId && (
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  onClick={resetProductForm}
                >
                  Cancel Edit
                </button>
              )}
            </div>

            {prodError && <div className="alert alert-error">{prodError}</div>}

            <form onSubmit={handleProductSubmit} className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="prod-name">
                  Product Name
                </label>
                <input
                  id="prod-name"
                  className="input"
                  value={prodName}
                  onChange={(e) => setProdName(e.target.value)}
                  required
                  minLength={2}
                  maxLength={100}
                  placeholder="Ali Dada Special Chai"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-sku">
                  SKU (Uppercase letters, numbers, single hyphens)
                </label>
                <input
                  id="prod-sku"
                  className="input font-mono"
                  value={prodSku}
                  onChange={(e) => setProdSku(e.target.value)}
                  required
                  placeholder="CHAI-SPECIAL-01"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-category">
                  Category
                </label>
                <input
                  id="prod-category"
                  className="input"
                  value={prodCategory}
                  onChange={(e) => setProdCategory(e.target.value)}
                  required
                  maxLength={80}
                  placeholder="Kirana & Tea"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-price">
                  Selling Price (PKR)
                </label>
                <input
                  id="prod-price"
                  type="number"
                  step="0.01"
                  min="1"
                  className="input tabular-nums"
                  value={prodPricePkr}
                  onChange={(e) => setProdPricePkr(e.target.value)}
                  required
                  placeholder="350"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-stock">
                  Stock Quantity
                </label>
                <input
                  id="prod-stock"
                  type="number"
                  min="0"
                  step="1"
                  className="input tabular-nums"
                  value={prodStock}
                  onChange={(e) => setProdStock(e.target.value)}
                  required
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-threshold">
                  Low Stock Alert Threshold
                </label>
                <input
                  id="prod-threshold"
                  type="number"
                  min="0"
                  step="1"
                  className="input tabular-nums"
                  value={prodLowThreshold}
                  onChange={(e) => setProdLowThreshold(e.target.value)}
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-brand">
                  Brand (Optional)
                </label>
                <input
                  id="prod-brand"
                  className="input"
                  value={prodBrand}
                  onChange={(e) => setProdBrand(e.target.value)}
                  maxLength={80}
                  placeholder="Ali Dada"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="prod-image">
                  HTTPS Image URL (Optional)
                </label>
                <input
                  id="prod-image"
                  type="url"
                  className="input"
                  value={prodImageUrl}
                  onChange={(e) => setProdImageUrl(e.target.value)}
                  placeholder="https://example.com/product.jpg"
                />
              </div>

              {!editingId && !isCreatorRole && (
                <div className="form-field full">
                  <label className="form-label" htmlFor="prod-creator-id">
                    Target Creator ID (Required for Admin/SuperAdmin)
                  </label>
                  <input
                    id="prod-creator-id"
                    className="input font-mono"
                    value={prodCreatorId}
                    onChange={(e) => setProdCreatorId(e.target.value)}
                    required
                    placeholder="24-char ObjectId"
                  />
                </div>
              )}

              <div className="form-field full">
                <label className="form-label" htmlFor="prod-desc">
                  Description (Optional)
                </label>
                <textarea
                  id="prod-desc"
                  className="textarea"
                  value={prodDescription}
                  onChange={(e) => setProdDescription(e.target.value)}
                  maxLength={2000}
                  placeholder="Describe weight, material, or origin..."
                />
              </div>

              <div className="form-field full">
                <button type="submit" className="btn btn-primary" disabled={prodSaving}>
                  {prodSaving
                    ? 'Saving Product...'
                    : editingId
                      ? 'Save Product Changes'
                      : 'Create Product'}
                </button>
              </div>
            </form>
          </div>

          {dataLoading ? (
            <div className="surface-card">Loading seller inventory...</div>
          ) : products.length === 0 ? (
            <div className="empty-state">
              No active products in your store yet. Use the form above to add your first
              product.
            </div>
          ) : (
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Product</th>
                    <th>SKU</th>
                    <th>Category</th>
                    <th>Price</th>
                    <th>Stock</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {products.map((p) => (
                    <tr key={p._id}>
                      <td>
                        <strong>{p.name}</strong>
                        {p.brand && <div className="meta-line">{p.brand}</div>}
                      </td>
                      <td className="font-mono">{p.sku}</td>
                      <td>{p.category}</td>
                      <td className="tabular-nums">{formatMinorToPkr(p.price)}</td>
                      <td className="tabular-nums">{p.stock}</td>
                      <td>
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            onClick={() => startEditingProduct(p)}
                          >
                            Edit
                          </button>
                          {confirmDeleteId === p._id ? (
                            <>
                              <button
                                type="button"
                                className="btn btn-danger-outline btn-sm"
                                onClick={() => handleDeleteProduct(p._id)}
                              >
                                Confirm Delete
                              </button>
                              <button
                                type="button"
                                className="btn btn-outline btn-sm"
                                onClick={() => setConfirmDeleteId('')}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-sm"
                              onClick={() => setConfirmDeleteId(p._id)}
                            >
                              Delete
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
        </div>
      )}

      {tab === 'orders' && (
        <div>
          {dataLoading ? (
            <div className="surface-card">Loading seller orders...</div>
          ) : orders.length === 0 ? (
            <div className="empty-state">No orders received for your store yet.</div>
          ) : (
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Order #</th>
                    <th>Items</th>
                    <th>Total</th>
                    <th>Payment</th>
                    <th>Fulfillment Status</th>
                    <th>Update</th>
                  </tr>
                </thead>
                <tbody>
                  {orders.map((ord) => {
                    const edit = orderEdits[ord._id] || {
                      status: ord.orderStatus,
                      trackingNumber: ord.trackingNumber || '',
                      codCollected: false
                    };
                    return (
                      <tr key={ord._id}>
                        <td>
                          <div className="font-mono">{ord.orderNumber}</div>
                          <div className="meta-line">
                            {ord.shippingAddress?.city || ''}
                          </div>
                        </td>
                        <td>
                          {(ord.cartItems || []).map((it, idx) => (
                            <div key={idx}>
                              {it.name || 'Item'} × {it.quantity}
                            </div>
                          ))}
                        </td>
                        <td className="tabular-nums">
                          <strong>{formatMinorToPkr(ord.totalAmount)}</strong>
                          <div className="meta-line">
                            <span>Sub {formatMinorToPkr(ord.subtotal)}</span>
                            <span aria-hidden="true">·</span>
                            <span>Del {formatMinorToPkr(ord.deliveryCharges)}</span>
                            {Number(ord.discountAmount || 0) > 0 && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span>Disc -{formatMinorToPkr(ord.discountAmount)}</span>
                              </>
                            )}
                          </div>
                        </td>
                        <td>
                          {ord.paymentMethod} · {ord.paymentStatus}
                        </td>
                        <td>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                            <select
                              aria-label={`Order status for ${ord.orderNumber}`}
                              className="select"
                              value={edit.status}
                              onChange={(e) =>
                                setOrderEdits((prev) => ({
                                  ...prev,
                                  [ord._id]: { ...edit, status: e.target.value }
                                }))
                              }
                            >
                              {ORDER_STATUS_OPTIONS.map((st) => (
                                <option key={st} value={st}>
                                  {st}
                                </option>
                              ))}
                            </select>
                            <input
                              className="input"
                              placeholder="Tracking # (optional)"
                              value={edit.trackingNumber}
                              onChange={(e) =>
                                setOrderEdits((prev) => ({
                                  ...prev,
                                  [ord._id]: { ...edit, trackingNumber: e.target.value }
                                }))
                              }
                            />
                            {ord.paymentMethod === 'COD' && edit.status === 'Delivered' && (
                              <label style={{ fontSize: 12, display: 'flex', gap: 6 }}>
                                <input
                                  type="checkbox"
                                  checked={Boolean(edit.codCollected)}
                                  onChange={(e) =>
                                    setOrderEdits((prev) => ({
                                      ...prev,
                                      [ord._id]: {
                                        ...edit,
                                        codCollected: e.target.checked
                                      }
                                    }))
                                  }
                                />
                                <span>COD cash collected</span>
                              </label>
                            )}
                          </div>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-dark btn-sm"
                            disabled={orderSavingId === ord._id}
                            onClick={() => handleSaveOrderStatus(ord._id)}
                          >
                            {orderSavingId === ord._id ? 'Saving...' : 'Save'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'ai' && (
        <SellerAiAdvisorPanel
          session={session}
          products={products}
          onLogout={onLogout}
        />
      )}
    </div>
  );
}
