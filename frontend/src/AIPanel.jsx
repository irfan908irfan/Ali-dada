import { useEffect, useState } from 'react';
import {
  askCustomerAiQuestion,
  formatMinorToPkr,
  getAiStatus,
  getAiUsage,
  getCustomerProductRecommendations,
  getSuperAdminAiOverview,
  runSellerProductAnalysis,
  runSellerSalesAnalysis,
  runSuperAdminPlatformAnalysis,
  runSuperAdminSystemAnalysis
} from './services';

function extractAdvisoryBlocks(payloadData) {
  if (!payloadData || typeof payloadData !== 'object') return [];
  const candidateKeys = [
    ['Answer', 'questions'],
    ['Recommendations', 'recommendations'],
    ['Revenue Analysis', 'revenueAnalysis'],
    ['Order Analysis', 'orderAnalysis'],
    ['Product Analysis', 'analysis'],
    ['Pricing Analysis', 'pricingAnalysis'],
    ['Image Analysis', 'imageAnalysis'],
    ['Platform / System Report', 'report']
  ];
  const blocks = [];
  for (const [label, key] of candidateKeys) {
    const entry = payloadData[key];
    if (!entry || typeof entry !== 'object') continue;
    const text = entry.result?.advisoryText || entry.advisoryText || '';
    if (text) {
      blocks.push({
        label,
        text,
        provider: entry.providerUsed || entry.result?.provider || '',
        model: entry.result?.model || '',
        failoverUsed: Boolean(entry.failoverUsed)
      });
    }
  }
  return blocks;
}

function formatAiErrorMessage(err) {
  if (!err) return 'Unable to reach AI advisory service.';
  if (err.code === 'PROVIDER_KEY_MISSING' || err.status === 503) {
    return 'Live AI providers are not configured on the server yet (missing OPENAI_API_KEY / GEMINI_API_KEY). No simulated response is generated.';
  }
  if (err.code === 'SUBSCRIPTION_INACTIVE' || err.code === 'PLAN_UPGRADE_REQUIRED') {
    return `AI advisory access requires an active paid plan (${err.message}).`;
  }
  if (err.code === 'AI_QUOTA_EXCEEDED') {
    return `AI usage quota reached (${err.message}).`;
  }
  return err.message || 'AI request failed.';
}

function ProviderStatusBanner({ statusData, loading, error, usageData }) {
  if (loading) {
    return <div className="alert alert-info">Checking live AI provider status...</div>;
  }
  if (error) {
    return <div className="alert alert-error">{error}</div>;
  }
  const providers = statusData?.providersConfigured || {};
  const anyConfigured = Boolean(providers.openai || providers.gemini);

  return (
    <div
      className={`alert ${anyConfigured ? 'alert-success' : 'alert-warning'}`}
      style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 10 }}
    >
      <div>
        <strong>AI Provider Status:</strong>{' '}
        OpenAI {providers.openai ? 'Configured' : 'Not configured'} · Gemini{' '}
        {providers.gemini ? 'Configured' : 'Not configured'}
        {!anyConfigured && (
          <div style={{ fontSize: 13, marginTop: 4 }}>
            Server returns HTTP 503 until <span className="font-mono">OPENAI_API_KEY</span> or{' '}
            <span className="font-mono">GEMINI_API_KEY</span> is set server-side. No fake
            answers are shown.
          </div>
        )}
      </div>
      {usageData && (
        <div className="meta-line tabular-nums">
          <span>Plan: {String(usageData.plan || 'free').toUpperCase()}</span>
          <span aria-hidden="true">·</span>
          <span>
            Quota: {usageData.quotaRemaining ?? 0} / {usageData.quotaLimit ?? 0}
          </span>
        </div>
      )}
    </div>
  );
}

function AiResultView({ response }) {
  if (!response) return null;
  const blocks = extractAdvisoryBlocks(response.data);
  const data = response.data || {};
  const salesCtx = data.salesContext || null;
  const productCtx = data.productContext || null;
  const sysMetrics = data.systemMetrics || null;

  return (
    <div className="surface-card" style={{ marginTop: 16 }}>
      <div className="modal-header" style={{ marginBottom: 12 }}>
        <h4>Live AI Advisory Result</h4>
        <span className="meta-line">Read-only · No state changes</span>
      </div>

      {salesCtx && (
        <div className="meta-line" style={{ marginBottom: 12 }}>
          <span>Source: {salesCtx.dataSource}</span>
          <span aria-hidden="true">·</span>
          <span>Period: {salesCtx.period}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">Orders: {salesCtx.orderCount}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">
            Revenue: Rs {Number(salesCtx.grossRevenue || 0).toLocaleString('en-PK')}
          </span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">
            AOV: Rs {Number(salesCtx.averageOrderValue || 0).toLocaleString('en-PK')}
          </span>
        </div>
      )}

      {productCtx && productCtx.productName && (
        <div className="meta-line" style={{ marginBottom: 12 }}>
          <span>Source: {productCtx.dataSource}</span>
          <span aria-hidden="true">·</span>
          <span>Product: {productCtx.productName}</span>
          {typeof productCtx.price === 'number' && (
            <>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                Price: Rs {productCtx.price.toLocaleString('en-PK')}
              </span>
            </>
          )}
        </div>
      )}

      {sysMetrics?.runtime && (
        <div className="meta-line" style={{ marginBottom: 12 }}>
          <span>Node {sysMetrics.runtime.nodeVersion}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">
            Uptime {Math.round(Number(sysMetrics.runtime.uptimeSec || 0))}s
          </span>
        </div>
      )}

      {blocks.length === 0 ? (
        <p className="meta-line">Backend returned no advisory text blocks.</p>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {blocks.map((block, idx) => (
            <div
              key={`${block.label}-${idx}`}
              style={{
                padding: 14,
                borderRadius: 8,
                background: 'var(--bg-subtle)',
                border: '1px solid var(--border-hairline)'
              }}
            >
              <div className="meta-line" style={{ marginBottom: 6 }}>
                <strong style={{ color: 'var(--ink-primary)' }}>{block.label}</strong>
                {block.provider && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>
                      {block.provider}
                      {block.model ? ` (${block.model})` : ''}
                      {block.failoverUsed ? ' · failover' : ''}
                    </span>
                  </>
                )}
              </div>
              <div style={{ whiteSpace: 'pre-wrap', fontSize: 14 }}>{block.text}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function CustomerAiAssistant({ session, products = [], onLogout, authPrompt }) {
  const [mode, setMode] = useState('questions');
  const [selectedProductId, setSelectedProductId] = useState('');
  const [prompt, setPrompt] = useState('');
  const [statusData, setStatusData] = useState(null);
  const [usageData, setUsageData] = useState(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [response, setResponse] = useState(null);

  const loadMeta = async () => {
    if (!session?.token) return;
    setStatusLoading(true);
    setStatusError('');
    try {
      const [stRes, usRes] = await Promise.allSettled([
        getAiStatus(session.token),
        getAiUsage(session.token)
      ]);
      if (stRes.status === 'fulfilled') {
        setStatusData(stRes.value.data || null);
      } else if (stRes.reason?.status === 401) {
        onLogout();
        return;
      } else {
        setStatusError(formatAiErrorMessage(stRes.reason));
      }
      if (usRes.status === 'fulfilled') {
        setUsageData(usRes.value.data || null);
      }
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token) {
      loadMeta();
    }
  }, [session?.token]);

  if (!session?.token) {
    return (
      <div>
        <div className="section-header" style={{ marginTop: 0 }}>
          <h2 className="section-title">Customer AI Shopping Assistant</h2>
          <span className="section-meta">Authenticated · Read-only guidance</span>
        </div>
        <div className="alert alert-info">
          Sign in with your customer account to ask product discovery and marketplace
          questions. Prices, stock availability, and order statuses always come directly
          from live MongoDB records.
        </div>
        {authPrompt}
      </div>
    );
  }

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    setBusy(true);
    setError('');
    setResponse(null);
    try {
      const res =
        mode === 'recommendations'
          ? await getCustomerProductRecommendations(session.token, {
              prompt,
              productId: selectedProductId,
              limit: 5
            })
          : await askCustomerAiQuestion(session.token, {
              prompt,
              productId: selectedProductId
            });
      setResponse(res);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
        return;
      }
      setError(formatAiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const selectedProduct = products.find((p) => String(p._id) === String(selectedProductId));

  return (
    <div>
      <div className="section-header" style={{ marginTop: 0 }}>
        <div>
          <h2 className="section-title">Customer AI Shopping Assistant</h2>
          <div className="meta-line">
            <span>Scoped to your verified customer account & tenant</span>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-outline btn-sm"
          onClick={loadMeta}
          disabled={statusLoading}
        >
          Refresh Status
        </button>
      </div>

      <ProviderStatusBanner
        statusData={statusData}
        loading={statusLoading}
        error={statusError}
        usageData={usageData}
      />

      <div className="surface-card">
        <div className="segmented-control" style={{ marginBottom: 16 }}>
          <button
            type="button"
            className={`segmented-btn ${mode === 'questions' ? 'active' : ''}`}
            onClick={() => {
              setMode('questions');
              setResponse(null);
              setError('');
            }}
          >
            Product & Store Q&A
          </button>
          <button
            type="button"
            className={`segmented-btn ${mode === 'recommendations' ? 'active' : ''}`}
            onClick={() => {
              setMode('recommendations');
              setResponse(null);
              setError('');
            }}
          >
            Product Recommendations
          </button>
        </div>

        <p className="meta-line" style={{ marginBottom: 14 }}>
          Live product availability, prices, and order statuses are authoritative from
          MongoDB only. AI responses are advisory and never place orders or change prices.
        </p>

        {error && <div className="alert alert-error">{error}</div>}

        <form onSubmit={handleSubmit} className="form-grid">
          <div className="form-field full">
            <label className="form-label" htmlFor="cust-ai-product">
              Reference Live Catalog Product (Optional)
            </label>
            <select
              id="cust-ai-product"
              className="select"
              value={selectedProductId}
              onChange={(e) => setSelectedProductId(e.target.value)}
            >
              <option value="">General marketplace question (no specific product)</option>
              {products.map((p) => (
                <option key={p._id} value={p._id}>
                  {p.name} — {formatMinorToPkr(p.price)} (Stock: {p.stock ?? 0})
                </option>
              ))}
            </select>
            {selectedProduct && (
              <div className="meta-line" style={{ marginTop: 4 }}>
                <span>Live DB Price: {formatMinorToPkr(selectedProduct.price)}</span>
                <span aria-hidden="true">·</span>
                <span>Live Stock: {selectedProduct.stock ?? 0}</span>
              </div>
            )}
          </div>

          <div className="form-field full">
            <label className="form-label" htmlFor="cust-ai-prompt">
              {mode === 'recommendations'
                ? 'What are you looking for?'
                : 'Ask a marketplace or product question'}
            </label>
            <textarea
              id="cust-ai-prompt"
              className="textarea"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              required
              maxLength={2000}
              placeholder={
                mode === 'recommendations'
                  ? 'e.g. Suggest everyday gift ideas under Rs 3,000 from verified stores.'
                  : 'e.g. How should I compare materials and care instructions for this item?'
              }
            />
          </div>

          <div className="form-field full">
            <button type="submit" className="btn btn-primary" disabled={busy || !prompt.trim()}>
              {busy
                ? 'Consulting AI Assistant...'
                : mode === 'recommendations'
                  ? 'Get Recommendations'
                  : 'Ask Assistant'}
            </button>
          </div>
        </form>
      </div>

      <AiResultView response={response} />
    </div>
  );
}

export function SellerAiAdvisorPanel({ session, products = [], onLogout }) {
  const [mode, setMode] = useState('sales');
  const [period, setPeriod] = useState('30d');
  const [selectedProductId, setSelectedProductId] = useState('');
  const [prompt, setPrompt] = useState('');
  const [statusData, setStatusData] = useState(null);
  const [usageData, setUsageData] = useState(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [response, setResponse] = useState(null);

  const loadMeta = async () => {
    if (!session?.token) return;
    setStatusLoading(true);
    setStatusError('');
    try {
      const [stRes, usRes] = await Promise.allSettled([
        getAiStatus(session.token),
        getAiUsage(session.token)
      ]);
      if (stRes.status === 'fulfilled') {
        setStatusData(stRes.value.data || null);
      } else if (stRes.reason?.status === 401) {
        onLogout();
        return;
      } else {
        setStatusError(formatAiErrorMessage(stRes.reason));
      }
      if (usRes.status === 'fulfilled') {
        setUsageData(usRes.value.data || null);
      }
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token) {
      loadMeta();
    }
  }, [session?.token]);

  useEffect(() => {
    if (!selectedProductId && products.length > 0) {
      setSelectedProductId(products[0]._id);
    }
  }, [products, selectedProductId]);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setResponse(null);
    try {
      const res =
        mode === 'product'
          ? await runSellerProductAnalysis(session.token, {
              productId: selectedProductId,
              prompt
            })
          : await runSellerSalesAnalysis(session.token, {
              period,
              prompt
            });
      setResponse(res);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
        return;
      }
      setError(formatAiErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <ProviderStatusBanner
        statusData={statusData}
        loading={statusLoading}
        error={statusError}
        usageData={usageData}
      />

      <div className="surface-card">
        <div className="modal-header">
          <div>
            <h3>Seller AI Business Advisor</h3>
            <div className="meta-line">
              Insights are scoped strictly to your own store orders and catalog products.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={loadMeta}
            disabled={statusLoading}
          >
            Refresh Status
          </button>
        </div>

        <div className="segmented-control" style={{ marginBottom: 16 }}>
          <button
            type="button"
            className={`segmented-btn ${mode === 'sales' ? 'active' : ''}`}
            onClick={() => {
              setMode('sales');
              setResponse(null);
              setError('');
            }}
          >
            Sales Analysis
          </button>
          <button
            type="button"
            className={`segmented-btn ${mode === 'product' ? 'active' : ''}`}
            onClick={() => {
              setMode('product');
              setResponse(null);
              setError('');
            }}
          >
            Product Analysis
          </button>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        <form onSubmit={handleAnalyze} className="form-grid">
          {mode === 'sales' ? (
            <div className="form-field">
              <label className="form-label" htmlFor="seller-ai-period">
                Analysis Period
              </label>
              <select
                id="seller-ai-period"
                className="select"
                value={period}
                onChange={(e) => setPeriod(e.target.value)}
              >
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
                <option value="90d">Last 90 Days</option>
                <option value="1y">Last 1 Year</option>
              </select>
            </div>
          ) : (
            <div className="form-field full">
              <label className="form-label" htmlFor="seller-ai-product">
                Your Store Product
              </label>
              <select
                id="seller-ai-product"
                className="select"
                value={selectedProductId}
                onChange={(e) => setSelectedProductId(e.target.value)}
                required
              >
                {products.length === 0 ? (
                  <option value="">No products in your store yet</option>
                ) : (
                  products.map((p) => (
                    <option key={p._id} value={p._id}>
                      {p.name} ({p.sku}) — {formatMinorToPkr(p.price)}
                    </option>
                  ))
                )}
              </select>
            </div>
          )}

          <div className="form-field full">
            <label className="form-label" htmlFor="seller-ai-prompt">
              Focus Question (Optional)
            </label>
            <textarea
              id="seller-ai-prompt"
              className="textarea"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              maxLength={2000}
              placeholder={
                mode === 'sales'
                  ? 'e.g. Identify ways to improve average order value and repeat purchases.'
                  : 'e.g. Review pricing positioning and description clarity for this product.'
              }
            />
          </div>

          <div className="form-field full">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={busy || (mode === 'product' && !selectedProductId)}
            >
              {busy
                ? 'Running Analysis...'
                : mode === 'sales'
                  ? 'Analyze My Sales'
                  : 'Analyze Selected Product'}
            </button>
          </div>
        </form>
      </div>

      <AiResultView response={response} />
    </div>
  );
}

export function SuperAdminAiOverviewPanel({ session, onLogout }) {
  const [scope, setScope] = useState('platform-wide');
  const [costWindow, setCostWindow] = useState('current-billing-cycle');
  const [prompt, setPrompt] = useState('');
  const [statusData, setStatusData] = useState(null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState('');
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [response, setResponse] = useState(null);

  const loadMeta = async () => {
    if (!session?.token) return;
    setStatusLoading(true);
    setStatusError('');
    try {
      const res = await getAiStatus(session.token);
      setStatusData(res.data || null);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
        return;
      }
      setStatusError(formatAiErrorMessage(err));
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token) {
      loadMeta();
    }
  }, [session?.token]);

  const runAction = async (actionKey) => {
    setBusyAction(actionKey);
    setError('');
    setResponse(null);
    try {
      let res;
      if (actionKey === 'overview') {
        res = await getSuperAdminAiOverview(session.token);
      } else if (actionKey === 'platform') {
        res = await runSuperAdminPlatformAnalysis(session.token, {
          scope,
          costWindow,
          prompt
        });
      } else {
        res = await runSuperAdminSystemAnalysis(session.token, {
          scope,
          costWindow,
          prompt
        });
      }
      setResponse(res);
    } catch (err) {
      if (err.status === 401) {
        onLogout();
        return;
      }
      setError(formatAiErrorMessage(err));
    } finally {
      setBusyAction('');
    }
  };

  return (
    <div>
      <ProviderStatusBanner
        statusData={statusData}
        loading={statusLoading}
        error={statusError}
        usageData={null}
      />

      <div className="surface-card">
        <div className="modal-header">
          <div>
            <h3>SuperAdmin AI Platform Overview</h3>
            <div className="meta-line">
              Restricted to <span className="font-mono">SUPER_ADMIN</span>. Uses aggregate
              platform & runtime metadata only (no raw customer PII or payment secrets).
            </div>
          </div>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={loadMeta}
            disabled={statusLoading}
          >
            Refresh Status
          </button>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        <div className="form-grid">
          <div className="form-field">
            <label className="form-label" htmlFor="sa-ai-scope">
              Analysis Scope
            </label>
            <input
              id="sa-ai-scope"
              className="input"
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              maxLength={100}
            />
          </div>

          <div className="form-field">
            <label className="form-label" htmlFor="sa-ai-window">
              Cost / Activity Window
            </label>
            <input
              id="sa-ai-window"
              className="input"
              value={costWindow}
              onChange={(e) => setCostWindow(e.target.value)}
              maxLength={50}
            />
          </div>

          <div className="form-field full">
            <label className="form-label" htmlFor="sa-ai-prompt">
              Focus Prompt (Optional for Platform / System Analysis)
            </label>
            <textarea
              id="sa-ai-prompt"
              className="textarea"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              maxLength={2000}
              placeholder="e.g. Summarize operational bottlenecks, quota health, and reliability priorities."
            />
          </div>

          <div
            className="form-field full"
            style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 10 }}
          >
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={Boolean(busyAction)}
              onClick={() => runAction('overview')}
            >
              {busyAction === 'overview' ? 'Loading Overview...' : 'Load AI Overview'}
            </button>
            <button
              type="button"
              className="btn btn-dark btn-sm"
              disabled={Boolean(busyAction)}
              onClick={() => runAction('platform')}
            >
              {busyAction === 'platform' ? 'Analyzing...' : 'Run Platform Analysis'}
            </button>
            <button
              type="button"
              className="btn btn-outline btn-sm"
              disabled={Boolean(busyAction)}
              onClick={() => runAction('system')}
            >
              {busyAction === 'system' ? 'Analyzing...' : 'Run System Analysis'}
            </button>
          </div>
        </div>
      </div>

      <AiResultView response={response} />
    </div>
  );
}
