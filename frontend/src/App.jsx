import { useEffect, useMemo, useState } from 'react';
import { CustomerAiAssistant } from './AIPanel';
import { CheckoutModal, CustomerAuthPanel, CustomerOrdersView } from './CustomerViews';
import { SellerDashboard } from './SellerDashboard';
import { SuperAdminDashboard } from './SuperAdminDashboard';
import {
  formatMinorToPkr,
  getProductReviews,
  getProducts,
  getStoreBySlug,
  loadStoredCart,
  loadStoredSession,
  saveStoredCart,
  saveStoredSession,
  submitProductReview
} from './services';

function isSafeHttpUrl(url) {
  return typeof url === 'string' && /^https?:\/\//i.test(url.trim());
}

function ProductMedia({ product }) {
  const [imgFailed, setImgFailed] = useState(false);
  const rawSrc = product.imageUrl || (Array.isArray(product.images) ? product.images[0] : '');
  const src = isSafeHttpUrl(rawSrc) ? rawSrc.trim() : '';

  if (src && !imgFailed) {
    return (
      <div className="product-media">
        <img
          src={src}
          alt={product.name}
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
        />
      </div>
    );
  }

  return (
    <div className="product-media">
      <div className="product-media-fallback">
        <svg
          width="36"
          height="36"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          aria-hidden="true"
        >
          <path d="M6 7h12l1 13H5L6 7Z" />
          <path d="M9 7a3 3 0 0 1 6 0" />
        </svg>
        <div style={{ fontSize: 13, fontWeight: 600, marginTop: 8 }}>
          {product.category || 'Product'}
        </div>
        <div className="font-mono" style={{ fontSize: 11, opacity: 0.75, marginTop: 2 }}>
          {product.sku}
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [view, setView] = useState('marketplace');
  const [customerSession, setCustomerSession] = useState(() =>
    loadStoredSession('customer')
  );
  const [sellerSession, setSellerSession] = useState(() =>
    loadStoredSession('seller')
  );
  const [adminSession, setAdminSession] = useState(() =>
    loadStoredSession('admin')
  );

  // Marketplace products state
  const [products, setProducts] = useState([]);
  const [productsLoading, setProductsLoading] = useState(true);
  const [productsError, setProductsError] = useState('');
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');

  // Storefront lookup state (GET /api/store/:slug)
  const [storeSlugInput, setStoreSlugInput] = useState('');
  const [activeStore, setActiveStore] = useState(null);
  const [storeProducts, setStoreProducts] = useState([]);
  const [storeLoading, setStoreLoading] = useState(false);
  const [storeError, setStoreError] = useState('');

  // Product detail & reviews modal state
  const [detailProduct, setDetailProduct] = useState(null);
  const [selectedVariantId, setSelectedVariantId] = useState('');
  const [reviewsData, setReviewsData] = useState(null);
  const [reviewsLoading, setReviewsLoading] = useState(false);
  const [reviewsError, setReviewsError] = useState('');
  const [reviewRating, setReviewRating] = useState(5);
  const [reviewComment, setReviewComment] = useState('');
  const [reviewSubmitting, setReviewSubmitting] = useState(false);
  const [reviewFeedback, setReviewFeedback] = useState('');

  // Cart & Checkout
  const [cart, setCart] = useState(() => loadStoredCart());
  const [showCart, setShowCart] = useState(false);
  const [showCheckout, setShowCheckout] = useState(false);

  const loadMarketplaceProducts = async () => {
    setProductsLoading(true);
    setProductsError('');
    try {
      const data = await getProducts({ limit: 60 });
      setProducts(Array.isArray(data.products) ? data.products : []);
    } catch (err) {
      setProductsError(err.message || 'Unable to load products from backend.');
    } finally {
      setProductsLoading(false);
    }
  };

  useEffect(() => {
    loadMarketplaceProducts();
  }, []);

  useEffect(() => {
    saveStoredCart(cart);
  }, [cart]);

  const handleCustomerAuthSuccess = (nextSession) => {
    setCustomerSession(nextSession);
    saveStoredSession('customer', nextSession);
  };

  const handleCustomerLogout = () => {
    setCustomerSession(null);
    saveStoredSession('customer', null);
  };

  const handleSellerAuthSuccess = (nextSession) => {
    setSellerSession(nextSession);
    saveStoredSession('seller', nextSession);
  };

  const handleSellerLogout = () => {
    setSellerSession(null);
    saveStoredSession('seller', null);
  };

  const handleAdminAuthSuccess = (nextSession) => {
    setAdminSession(nextSession);
    saveStoredSession('admin', nextSession);
  };

  const handleAdminLogout = () => {
    setAdminSession(null);
    saveStoredSession('admin', null);
  };

  const categories = useMemo(() => {
    const set = new Set();
    for (const p of products) {
      if (p.category) set.add(p.category);
    }
    return ['ALL', ...Array.from(set)];
  }, [products]);

  const filteredProducts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return products.filter((p) => {
      if (selectedCategory !== 'ALL' && p.category !== selectedCategory) {
        return false;
      }
      if (!q) return true;
      return (
        String(p.name || '').toLowerCase().includes(q) ||
        String(p.category || '').toLowerCase().includes(q) ||
        String(p.brand || '').toLowerCase().includes(q) ||
        String(p.sku || '').toLowerCase().includes(q)
      );
    });
  }, [products, selectedCategory, search]);

  const addToCart = (product, variant = null) => {
    const availableStock = variant ? Number(variant.stock || 0) : Number(product.stock || 0);
    if (availableStock <= 0) return;

    const unitPriceMinor =
      Number(product.price || 0) + Number(variant?.additionalPrice || 0);
    const variantId = variant?._id || '';
    const variantLabel = variant
      ? [variant.size, variant.color, variant.material, variant.style]
          .filter(Boolean)
          .join(' / ')
      : '';

    setCart((prev) => {
      const idx = prev.findIndex(
        (item) =>
          item.productId === product._id &&
          String(item.variantId || '') === String(variantId)
      );
      if (idx >= 0) {
        const next = [...prev];
        const nextQty = Math.min(availableStock, next[idx].quantity + 1);
        next[idx] = { ...next[idx], quantity: nextQty };
        return next;
      }
      return [
        ...prev,
        {
          productId: product._id,
          creatorId: product.creatorId,
          tenantId: product.tenantId || 'default-tenant',
          variantId,
          variantLabel,
          name: product.name,
          sku: variant?.sku || product.sku,
          price: unitPriceMinor,
          stock: availableStock,
          imageUrl: product.imageUrl || '',
          quantity: 1
        }
      ];
    });
  };

  const updateCartQty = (productId, variantId, delta) => {
    setCart((prev) =>
      prev
        .map((item) => {
          if (
            item.productId === productId &&
            String(item.variantId || '') === String(variantId || '')
          ) {
            const nextQty = Math.min(item.stock || 999, item.quantity + delta);
            return { ...item, quantity: nextQty };
          }
          return item;
        })
        .filter((item) => item.quantity > 0)
    );
  };

  const cartItemCount = cart.reduce((sum, item) => sum + item.quantity, 0);
  const cartSubtotalMinor = cart.reduce(
    (sum, item) => sum + Number(item.price || 0) * Number(item.quantity || 1),
    0
  );

  const openProductDetail = async (product) => {
    setDetailProduct(product);
    setSelectedVariantId(
      Array.isArray(product.variants) && product.variants.length > 0
        ? product.variants[0]._id
        : ''
    );
    setReviewsData(null);
    setReviewsError('');
    setReviewFeedback('');
    setReviewsLoading(true);
    try {
      const data = await getProductReviews(product._id);
      setReviewsData(data);
    } catch (err) {
      setReviewsError(err.message || 'Unable to load product reviews.');
    } finally {
      setReviewsLoading(false);
    }
  };

  const handleSubmitReview = async (e) => {
    e.preventDefault();
    if (!customerSession?.token || !detailProduct) return;
    setReviewSubmitting(true);
    setReviewFeedback('');
    setReviewsError('');
    try {
      const res = await submitProductReview(customerSession.token, detailProduct._id, {
        rating: reviewRating,
        comment: reviewComment
      });
      setReviewFeedback(res.message || 'Review saved.');
      setReviewComment('');
      const refreshed = await getProductReviews(detailProduct._id);
      setReviewsData(refreshed);
    } catch (err) {
      setReviewsError(err.message || 'Unable to submit review.');
    } finally {
      setReviewSubmitting(false);
    }
  };

  const handleLookupStore = async (e) => {
    e.preventDefault();
    if (!storeSlugInput.trim()) return;
    setStoreLoading(true);
    setStoreError('');
    try {
      const res = await getStoreBySlug(storeSlugInput.trim());
      setActiveStore(res.store || null);
      setStoreProducts(Array.isArray(res.products) ? res.products : []);
    } catch (err) {
      setActiveStore(null);
      setStoreProducts([]);
      setStoreError(err.message || 'Store not found.');
    } finally {
      setStoreLoading(false);
    }
  };

  const activeVariant =
    detailProduct?.variants?.find((v) => String(v._id) === String(selectedVariantId)) ||
    null;

  return (
    <div>
      {/* Top Bar Contract: strictly 3 zones */}
      <header className="site-header">
        <div className="header-inner">
          <button
            type="button"
            className="brand-wordmark"
            onClick={() => setView('marketplace')}
          >
            <span>ALI DADA</span> BAZAAR
          </button>

          <nav className="header-nav" aria-label="Primary">
            <button
              type="button"
              className={`nav-link ${view === 'marketplace' ? 'active' : ''}`}
              onClick={() => setView('marketplace')}
            >
              Marketplace
            </button>
            <button
              type="button"
              className={`nav-link ${view === 'store' ? 'active' : ''}`}
              onClick={() => setView('store')}
            >
              Store Lookup
            </button>
            <button
              type="button"
              className={`nav-link ${view === 'orders' ? 'active' : ''}`}
              onClick={() => setView('orders')}
            >
              {customerSession?.token ? 'My Orders' : 'Customer Account'}
            </button>
            <button
              type="button"
              className={`nav-link ${view === 'assistant' ? 'active' : ''}`}
              onClick={() => setView('assistant')}
            >
              AI Assistant
            </button>
            <button
              type="button"
              className={`nav-link ${view === 'seller' ? 'active' : ''}`}
              onClick={() => setView('seller')}
            >
              Seller Studio
            </button>
            <button
              type="button"
              className={`nav-link ${view === 'admin' ? 'active' : ''}`}
              onClick={() => setView('admin')}
            >
              SuperAdmin
            </button>
          </nav>

          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setShowCart(true)}
          >
            Cart ({cartItemCount})
          </button>
        </div>
      </header>

      <main className="main-content">
        {view === 'marketplace' && (
          <div>
            <section className="hero-banner">
              <div>
                <div className="hero-kicker">Multi-Vendor Creator Marketplace</div>
                <h1 className="hero-title">Verified Creators, Live Inventory, Real Orders.</h1>
                <p className="hero-subtitle">
                  Browse live storefront listings from verified sellers with cash on
                  delivery, JazzCash, EasyPaisa, and Stripe intent checkout.
                </p>
                <div className="hero-meta-line">
                  <span>COD Supported</span>
                  <span aria-hidden="true">·</span>
                  <span>JazzCash & EasyPaisa</span>
                  <span aria-hidden="true">·</span>
                  <span>Order Tracking</span>
                </div>
              </div>

              <div className="hero-search-panel">
                <label className="form-label" htmlFor="bazaar-search" style={{ color: '#fff' }}>
                  Search Marketplace Products
                </label>
                <input
                  id="bazaar-search"
                  className="input"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search by name, category, brand, or SKU..."
                />
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    className="btn btn-outline btn-sm"
                    onClick={loadMarketplaceProducts}
                    disabled={productsLoading}
                  >
                    {productsLoading ? 'Loading...' : 'Refresh Catalog'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => setView('seller')}
                  >
                    Open Seller Studio
                  </button>
                </div>
              </div>
            </section>

            <div className="toolbar-row">
              <div className="segmented-control" role="tablist" aria-label="Product categories">
                {categories.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    role="tab"
                    aria-selected={selectedCategory === cat}
                    className={`segmented-btn ${selectedCategory === cat ? 'active' : ''}`}
                    onClick={() => setSelectedCategory(cat)}
                  >
                    {cat === 'ALL' ? 'All Categories' : cat}
                  </button>
                ))}
              </div>

              <span className="section-meta tabular-nums">
                Showing {filteredProducts.length} of {products.length} products
              </span>
            </div>

            <div className="section-header">
              <h2 className="section-title">Marketplace Catalog</h2>
              <span className="section-meta">Live MongoDB inventory</span>
            </div>

            {productsError && (
              <div className="alert alert-error">
                {productsError}{' '}
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  style={{ marginLeft: 10 }}
                  onClick={loadMarketplaceProducts}
                >
                  Retry
                </button>
              </div>
            )}

            {productsLoading ? (
              <div className="surface-card">Loading live catalog from backend...</div>
            ) : filteredProducts.length === 0 ? (
              <div className="empty-state">
                <p style={{ marginTop: 0 }}>
                  {products.length === 0
                    ? 'No active products are listed in the database yet.'
                    : 'No products matched your current search or category filter.'}
                </p>
                {products.length === 0 && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => setView('seller')}
                  >
                    Sign In as Seller to Add Products
                  </button>
                )}
              </div>
            ) : (
              <div className="product-grid">
                {filteredProducts.map((product) => {
                  const hasVariants =
                    Array.isArray(product.variants) && product.variants.length > 0;
                  const outOfStock = !hasVariants && Number(product.stock || 0) <= 0;

                  return (
                    <article key={product._id} className="product-card">
                      <ProductMedia product={product} />
                      <div className="product-body">
                        <div className="meta-line">
                          <span>{product.category}</span>
                          {product.brand && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>{product.brand}</span>
                            </>
                          )}
                          <span aria-hidden="true">·</span>
                          <span>
                            {hasVariants
                              ? `${product.variants.length} variants`
                              : outOfStock
                                ? 'Out of stock'
                                : `In stock (${product.stock})`}
                          </span>
                        </div>

                        <button
                          type="button"
                          className="product-title-btn"
                          onClick={() => openProductDetail(product)}
                        >
                          {product.name}
                        </button>

                        <div className="product-price-row">
                          <div>
                            <span className="price-primary tabular-nums">
                              {formatMinorToPkr(product.price)}
                            </span>
                            {Number(product.compareAtPrice || 0) > Number(product.price || 0) && (
                              <span className="price-compare tabular-nums">
                                {formatMinorToPkr(product.compareAtPrice)}
                              </span>
                            )}
                          </div>

                          {hasVariants ? (
                            <button
                              type="button"
                              className="btn btn-dark btn-sm"
                              onClick={() => openProductDetail(product)}
                            >
                              Select Option
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-dark btn-sm"
                              disabled={outOfStock}
                              onClick={() => addToCart(product, null)}
                            >
                              {outOfStock ? 'Sold Out' : 'Add to Cart'}
                            </button>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {view === 'store' && (
          <div>
            <div className="section-header" style={{ marginTop: 0 }}>
              <h2 className="section-title">Verified Storefront Lookup</h2>
              <span className="section-meta">Load any store by slug</span>
            </div>

            <form
              onSubmit={handleLookupStore}
              className="surface-card"
              style={{ display: 'flex', gap: 10, marginBottom: 20, flexWrap: 'wrap' }}
            >
              <input
                className="input"
                style={{ flex: 1, minWidth: 240 }}
                value={storeSlugInput}
                onChange={(e) => setStoreSlugInput(e.target.value)}
                placeholder="Enter creator store slug (e.g. ali-dada-kirana)"
                required
              />
              <button type="submit" className="btn btn-primary" disabled={storeLoading}>
                {storeLoading ? 'Loading Store...' : 'Visit Store'}
              </button>
            </form>

            {storeError && <div className="alert alert-error">{storeError}</div>}

            {activeStore ? (
              <div>
                <div className="surface-card" style={{ marginBottom: 20 }}>
                  <h3 style={{ marginBottom: 6 }}>{activeStore.storeName}</h3>
                  <div className="meta-line">
                    <span>Owner: {activeStore.ownerName}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">/{activeStore.storeSlug}</span>
                    <span aria-hidden="true">·</span>
                    <span>Plan: {activeStore.subscriptionPlan}</span>
                    <span aria-hidden="true">·</span>
                    <span>{activeStore.isVerified ? 'Verified Store' : 'Unverified'}</span>
                  </div>
                </div>

                {storeProducts.length === 0 ? (
                  <div className="empty-state">
                    This store has no active products listed yet.
                  </div>
                ) : (
                  <div className="product-grid">
                    {storeProducts.map((product) => (
                      <article key={product._id} className="product-card">
                        <ProductMedia product={product} />
                        <div className="product-body">
                          <div className="meta-line">
                            <span>{product.category}</span>
                            <span aria-hidden="true">·</span>
                            <span>Stock: {product.stock}</span>
                          </div>
                          <button
                            type="button"
                            className="product-title-btn"
                            onClick={() => openProductDetail(product)}
                          >
                            {product.name}
                          </button>
                          <div className="product-price-row">
                            <span className="price-primary tabular-nums">
                              {formatMinorToPkr(product.price)}
                            </span>
                            <button
                              type="button"
                              className="btn btn-dark btn-sm"
                              disabled={Number(product.stock || 0) <= 0}
                              onClick={() => addToCart(product, null)}
                            >
                              Add to Cart
                            </button>
                          </div>
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              !storeLoading &&
              !storeError && (
                <div className="empty-state">
                  Enter a verified seller store slug above to browse their dedicated
                  storefront catalog.
                </div>
              )
            )}
          </div>
        )}

        {view === 'orders' && (
          <CustomerOrdersView
            session={customerSession}
            onAuthSuccess={handleCustomerAuthSuccess}
            onLogout={handleCustomerLogout}
          />
        )}

        {view === 'assistant' && (
          <CustomerAiAssistant
            session={customerSession}
            products={products}
            onLogout={handleCustomerLogout}
            authPrompt={
              <CustomerAuthPanel
                session={customerSession}
                onAuthSuccess={handleCustomerAuthSuccess}
                onLogout={handleCustomerLogout}
              />
            }
          />
        )}

        {view === 'seller' && (
          <SellerDashboard
            session={sellerSession}
            onAuthSuccess={handleSellerAuthSuccess}
            onLogout={handleSellerLogout}
            onCatalogChanged={loadMarketplaceProducts}
          />
        )}

        {view === 'admin' && (
          <SuperAdminDashboard
            session={adminSession}
            onAuthSuccess={handleAdminAuthSuccess}
            onLogout={handleAdminLogout}
            onCatalogChanged={loadMarketplaceProducts}
          />
        )}
      </main>

      {/* Product Detail & Reviews Modal */}
      {detailProduct && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={detailProduct.name}
        >
          <div className="modal-panel">
            <div className="modal-header">
              <h3>{detailProduct.name}</h3>
              <button
                type="button"
                className="btn btn-outline btn-sm"
                onClick={() => setDetailProduct(null)}
              >
                Close
              </button>
            </div>

            <div className="meta-line" style={{ marginBottom: 12 }}>
              <span>{detailProduct.category}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{detailProduct.sku}</span>
              {detailProduct.brand && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{detailProduct.brand}</span>
                </>
              )}
            </div>

            {detailProduct.description && (
              <p style={{ marginTop: 0, color: 'var(--ink-secondary)' }}>
                {detailProduct.description}
              </p>
            )}

            {Array.isArray(detailProduct.variants) && detailProduct.variants.length > 0 && (
              <div className="form-field" style={{ marginBottom: 14 }}>
                <label className="form-label" htmlFor="variant-select">
                  Select Variant
                </label>
                <select
                  id="variant-select"
                  className="select"
                  value={selectedVariantId}
                  onChange={(e) => setSelectedVariantId(e.target.value)}
                >
                  {detailProduct.variants.map((v) => (
                    <option key={v._id} value={v._id}>
                      {[v.size, v.color, v.material, v.style].filter(Boolean).join(' / ') ||
                        v.sku}{' '}
                      ({formatMinorToPkr(
                        Number(detailProduct.price || 0) + Number(v.additionalPrice || 0)
                      )}{' '}
                      · Stock {v.stock})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                padding: '12px 0',
                borderTop: '1px solid var(--border-hairline)',
                borderBottom: '1px solid var(--border-hairline)',
                marginBottom: 16
              }}
            >
              <strong className="price-primary tabular-nums" style={{ fontSize: 18 }}>
                {formatMinorToPkr(
                  Number(detailProduct.price || 0) +
                    Number(activeVariant?.additionalPrice || 0)
                )}
              </strong>
              <button
                type="button"
                className="btn btn-primary"
                disabled={
                  activeVariant
                    ? Number(activeVariant.stock || 0) <= 0
                    : Number(detailProduct.stock || 0) <= 0
                }
                onClick={() => {
                  addToCart(detailProduct, activeVariant);
                  setDetailProduct(null);
                  setShowCart(true);
                }}
              >
                Add to Cart
              </button>
            </div>

            <h4 style={{ marginBottom: 8 }}>Customer Reviews</h4>
            {reviewsLoading ? (
              <p className="meta-line">Loading reviews...</p>
            ) : reviewsError ? (
              <div className="alert alert-error">{reviewsError}</div>
            ) : (
              <div>
                <p className="meta-line" style={{ marginBottom: 10 }}>
                  Average {reviewsData?.averageRating ?? 0} / 5 ({reviewsData?.reviewCount ?? 0}{' '}
                  reviews)
                </p>
                {Array.isArray(reviewsData?.reviews) && reviewsData.reviews.length > 0 ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 14 }}>
                    {reviewsData.reviews.map((rev, idx) => (
                      <div key={idx} className="surface-card" style={{ padding: 12 }}>
                        <div className="meta-line">
                          <strong>{rev.customerName || 'Customer'}</strong>
                          <span aria-hidden="true">·</span>
                          <span>Rating {rev.rating}/5</span>
                        </div>
                        {rev.comment && <p style={{ margin: '6px 0 0', fontSize: 14 }}>{rev.comment}</p>}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="meta-line" style={{ marginBottom: 14 }}>
                    No customer reviews yet.
                  </p>
                )}
              </div>
            )}

            {customerSession?.token && (
              <form onSubmit={handleSubmitReview} className="form-grid" style={{ marginTop: 12 }}>
                {reviewFeedback && (
                  <div className="alert alert-success form-field full">{reviewFeedback}</div>
                )}
                <div className="form-field">
                  <label className="form-label" htmlFor="rev-rating">
                    Your Rating (Delivered orders only)
                  </label>
                  <select
                    id="rev-rating"
                    className="select"
                    value={reviewRating}
                    onChange={(e) => setReviewRating(Number(e.target.value))}
                  >
                    {[5, 4, 3, 2, 1].map((r) => (
                      <option key={r} value={r}>
                        {r} Stars
                      </option>
                    ))}
                  </select>
                </div>
                <div className="form-field">
                  <label className="form-label" htmlFor="rev-comment">
                    Review Comment
                  </label>
                  <input
                    id="rev-comment"
                    className="input"
                    value={reviewComment}
                    onChange={(e) => setReviewComment(e.target.value)}
                    placeholder="Share your experience..."
                  />
                </div>
                <div className="form-field full">
                  <button type="submit" className="btn btn-dark btn-sm" disabled={reviewSubmitting}>
                    {reviewSubmitting ? 'Submitting...' : 'Submit Review'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Cart Drawer */}
      {showCart && (
        <div className="drawer-backdrop" role="dialog" aria-modal="true" aria-label="Shopping Cart">
          <div className="drawer-panel">
            <div className="modal-header" style={{ marginBottom: 0 }}>
              <h3>Shopping Cart ({cartItemCount})</h3>
              <button
                type="button"
                className="btn btn-outline btn-sm"
                onClick={() => setShowCart(false)}
              >
                Close
              </button>
            </div>

            {cart.length === 0 ? (
              <div className="empty-state">
                Your cart is empty. Add live products from the marketplace catalog.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12, flex: 1 }}>
                {cart.map((item) => (
                  <div
                    key={`${item.productId}:${item.variantId || ''}`}
                    className="surface-card"
                    style={{ padding: 12 }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 10,
                        marginBottom: 8
                      }}
                    >
                      <div>
                        <strong>{item.name}</strong>
                        <div className="meta-line">
                          <span className="font-mono">{item.sku}</span>
                          {item.variantLabel && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>{item.variantLabel}</span>
                            </>
                          )}
                        </div>
                      </div>
                      <strong className="tabular-nums">
                        {formatMinorToPkr(item.price * item.quantity)}
                      </strong>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => updateCartQty(item.productId, item.variantId, -1)}
                      >
                        -
                      </button>
                      <span className="tabular-nums" style={{ minWidth: 24, textAlign: 'center' }}>
                        {item.quantity}
                      </span>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        disabled={item.quantity >= item.stock}
                        onClick={() => updateCartQty(item.productId, item.variantId, 1)}
                      >
                        +
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        style={{ marginLeft: 'auto' }}
                        onClick={() =>
                          updateCartQty(item.productId, item.variantId, -item.quantity)
                        }
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ))}

                <div style={{ marginTop: 'auto', paddingTop: 12, borderTop: '1px solid var(--border-hairline)' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      marginBottom: 12
                    }}
                  >
                    <span>Items Subtotal</span>
                    <strong className="tabular-nums" style={{ fontSize: 18 }}>
                      {formatMinorToPkr(cartSubtotalMinor)}
                    </strong>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    style={{ width: '100%' }}
                    onClick={() => {
                      setShowCart(false);
                      setShowCheckout(true);
                    }}
                  >
                    Proceed to Checkout
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Authenticated Real Checkout Modal */}
      <CheckoutModal
        open={showCheckout}
        onClose={() => setShowCheckout(false)}
        cart={cart}
        session={customerSession}
        onAuthSuccess={handleCustomerAuthSuccess}
        onLogout={handleCustomerLogout}
        onOrderConfirmed={() => {
          setCart([]);
          loadMarketplaceProducts();
        }}
      />

      <footer className="site-footer">
        ALI DADA BAZAAR · Multi-Tenant Creator Marketplace · COD · JazzCash · EasyPaisa · Stripe
      </footer>
    </div>
  );
}
