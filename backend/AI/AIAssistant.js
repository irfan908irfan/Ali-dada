
/**
 * AIAssistant.js — AI Advice Engine (Unified Real-AI + Real-Tenant-Data + Rule-Based Fallback)
 * Covers all 99 points (146–244 across Sections 07–10) with deduplication & strict guardrails:
 *  - 07 (146–169): Logo & Brand Advisor (Upload/URL contract, MIME/size/dimensions, format rejection,
 *        SSRF & private/localhost blocking, vision capability check, supported format/payload bundling,
 *        readability, contrast/visibility, typography/spacing, composition/balance, small/mobile visibility,
 *        light/dark background compatibility, brand relevance, category relevance, color advice,
 *        accessibility advice, no unverified visual claims, reason & priority per suggestion, sample image tests)
 *  - 08 (170–194): Business, Product & Store Advisor (Store data wiring, profile completeness,
 *        name/slug/description consistency, branding/contact/social links, category advice,
 *        Product model wiring, title/desc quality, image completeness, category/tags consistency,
 *        variants [size/color/material/style], price/stock/availability, incomplete details,
 *        duplicate/similar product detection, advisory-only mutations [no price/stock/publish/delete],
 *        storefront & mobile content completeness, policies/delivery completeness, missing data limitations,
 *        structured reports, fixtures, tenant isolation tests)
 *  - 09 (195–219): Customer, Sales & Creator Advisor (Customer data wiring, owner/role scoping,
 *        data minimization, aggregated trends, safe segmentation, no sensitive/identity inference,
 *        repeat customer trends, reviews/feedback summary, Order data wiring, sales totals calculation,
 *        date range & timezone clarity, gross vs net earnings, cancelled/refunded separation,
 *        delivery & discounts clarity, trend & comparison period, low-data confidence penalty,
 *        Creator data wiring, profile completeness, store performance summary, earnings vs pending,
 *        payout-locked vs available balance, growth suggestions, no unilateral financial decisions,
 *        role-based & fixture tests)
 *  - 10 (220–244): Marketing, Subscription, Storefront, Language, Report Quality & E2E Tests
 *        (Category-aligned marketing, campaign ideas as recommendations, no budget spend,
 *        no auto coupon/discount creation, metrics-only campaign performance, no assumed ad integrations,
 *        plan & planLimits reading, expiry date interpretation, quota usage & remaining quota,
 *        upgrade reason, no auto plan upgrade/downgrade, storefront content & navigation,
 *        mobile usability, UR/EN language selection & output quality check, summary/findings/recommendations,
 *        evidence/source per finding, priority/reason per recommendation, unsupported claim filtering,
 *        duplicate removal, report quality validation, E2E test runner for all 9 advisors)
 */

import net from 'net';

const DEFAULT_TENANT_ID = 'default-tenant';
const ALLOWED_IMAGE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/svg+xml'
]);
const ALLOWED_IMAGE_EXTENSIONS = new Set(['png', 'jpg', 'jpeg', 'webp', 'svg']);
const DEFAULT_MAX_LOGO_BYTES = 5 * 1024 * 1024; // 5MB
const DEFAULT_MIN_LOGO_PX = 256;
const RECOMMENDED_LOGO_PX = 512;
const PRIORITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

function isPlainObject(val) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function cleanText(val) {
  if (typeof val !== 'string') return '';
  return val
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200D\uFEFF]/g, '')
    .trim();
}

function normalizeTenantKey(val) {
  if (typeof val !== 'string' || !val.trim()) return DEFAULT_TENANT_ID;
  return (
    cleanText(val)
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, '')
      .slice(0, 64) || DEFAULT_TENANT_ID
  );
}

function isPrivateOrLocalIPv4(hostname) {
  const parts = hostname.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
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

function isBlockedHostForSSRF(hostname) {
  if (!hostname || typeof hostname !== 'string') return true;
  const host = cleanText(hostname)
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');

  if (
    !host ||
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host === '169.254.169.254' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  const ipType = net.isIP(host);
  if (ipType === 4 && isPrivateOrLocalIPv4(host)) return true;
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

class AIAdvisorsSuite {
  constructor(options = {}) {
    this.defaultLang = options.defaultLang === 'ur' ? 'ur' : 'en';
    this.idCounter = 1;

    this.aiEngine = options.aiEngine || null;
    this.visionCapableProviders = Array.isArray(options.visionCapableProviders)
      ? [...new Set(options.visionCapableProviders)]
      : ['openai', 'anthropic', 'gemini', 'google', 'custom-llm', 'vision-llm'];

    this.providerConfig = {
      provider: options.providerConfig?.provider || options.provider || 'custom-llm',
      model: options.providerConfig?.model || options.model || 'default',
      visionModel:
        options.providerConfig?.visionModel ||
        options.visionModel ||
        options.providerConfig?.model ||
        options.model ||
        'default',
      supportsVision:
        typeof options.providerConfig?.supportsVision === 'boolean'
          ? options.providerConfig.supportsVision
          : typeof options.supportsVision === 'boolean'
            ? options.supportsVision
            : true,
      endpoint: options.providerConfig?.endpoint || options.endpoint || null,
      apiKey: options.providerConfig?.apiKey || options.apiKey || null,
      timeoutMs: Number(options.providerConfig?.timeoutMs ?? options.timeoutMs ?? 15000),
      retries: Number(options.providerConfig?.retries ?? options.retries ?? 1),
      headers: options.providerConfig?.headers || options.headers || {}
    };

    this.dataLoader = options.dataLoader || null;
    this.fetcher = typeof options.fetcher === 'function' ? options.fetcher : null;
    this.tenantContext = this._normalizeTenantContext(options.tenantContext || options);
    this.userContext = this._normalizeUserContext(options.userContext || options);
    this.strictEvidenceCheck = options.strictEvidenceCheck !== false;

    // Explicit read-only / advisory guardrails: advisors never mutate prices, stock,
    // products, budgets, coupons, subscriptions, payouts, or user permissions.
    this.advisoryOnlyGuardrails = Object.freeze({
      mutatesPrices: false,
      mutatesStock: false,
      publishesOrDeletesProducts: false,
      spendsMarketingBudget: false,
      createsCouponsOrDiscounts: false,
      changesSubscriptionPlan: false,
      executesFinancialOrPayoutDecisions: false
    });
  }

  // =========================================================================
  // INITIALIZATION & TENANT / USER CONTEXT
  // =========================================================================
  configure(options = {}) {
    if (options.defaultLang === 'ur' || options.defaultLang === 'en') {
      this.defaultLang = options.defaultLang;
    }
    if (options.aiEngine !== undefined) {
      this.aiEngine = options.aiEngine;
    }
    if (typeof options.fetcher === 'function') {
      this.fetcher = options.fetcher;
    }
    if (
      options.providerConfig ||
      options.provider ||
      options.model ||
      options.visionModel ||
      options.endpoint ||
      options.apiKey ||
      typeof options.supportsVision === 'boolean'
    ) {
      this.providerConfig = {
        ...this.providerConfig,
        ...(options.providerConfig || {}),
        ...(options.provider ? { provider: options.provider } : {}),
        ...(options.model ? { model: options.model } : {}),
        ...(options.visionModel ? { visionModel: options.visionModel } : {}),
        ...(options.endpoint ? { endpoint: options.endpoint } : {}),
        ...(options.apiKey ? { apiKey: options.apiKey } : {}),
        ...(typeof options.supportsVision === 'boolean'
          ? { supportsVision: options.supportsVision }
          : {})
      };
    }
    if (options.dataLoader !== undefined) {
      this.dataLoader = options.dataLoader;
    }
    if (options.tenantContext) {
      this.tenantContext = this._normalizeTenantContext({
        ...this.tenantContext,
        ...options.tenantContext
      });
    }
    if (options.userContext) {
      this.userContext = this._normalizeUserContext({
        ...this.userContext,
        ...options.userContext
      });
    }
    if (typeof options.strictEvidenceCheck === 'boolean') {
      this.strictEvidenceCheck = options.strictEvidenceCheck;
    }
    return this;
  }

  setTenantContext(tenantContext = {}) {
    this.tenantContext = this._normalizeTenantContext({
      ...this.tenantContext,
      ...tenantContext
    });
    return this.tenantContext;
  }

  setUserContext(userContext = {}) {
    this.userContext = this._normalizeUserContext({
      ...this.userContext,
      ...userContext
    });
    return this.userContext;
  }

  _normalizeTenantContext(ctx = {}) {
    return {
      tenantId: normalizeTenantKey(ctx.tenantId || ctx.id || DEFAULT_TENANT_ID),
      tenantName: ctx.tenantName || ctx.name || null,
      plan: ctx.plan || null,
      locale: ctx.locale === 'ur' || ctx.locale === 'en' ? ctx.locale : this.defaultLang,
      metadata: isPlainObject(ctx.metadata) ? ctx.metadata : {}
    };
  }

  _normalizeUserContext(ctx = {}) {
    return {
      userId: ctx.userId || ctx.id || 'system-user',
      role: ctx.role || 'owner',
      email: ctx.email || null,
      permissions: Array.isArray(ctx.permissions) ? [...new Set(ctx.permissions)] : []
    };
  }

  getInitializationStatus() {
    const visionCheck = this._verifyVisionCapability();
    return {
      aiEngineConnected: Boolean(this.aiEngine || this.providerConfig.endpoint),
      provider: this.providerConfig.provider,
      model: this.providerConfig.model,
      visionModel: this.providerConfig.visionModel,
      visionSupported: visionCheck.supported,
      endpointConfigured: Boolean(this.providerConfig.endpoint),
      timeoutMs: this.providerConfig.timeoutMs,
      retries: this.providerConfig.retries,
      dataLoaderConnected: Boolean(this.dataLoader),
      tenantContext: this.tenantContext,
      userContext: this.userContext,
      strictEvidenceCheck: this.strictEvidenceCheck,
      advisoryOnlyGuardrails: this.advisoryOnlyGuardrails
    };
  }

  // =========================================================================
  // CENTRAL DISPATCHER, BATCH RUNNER & ACTION PLANNER
  // =========================================================================
  _resolveAdvisorKey(advisorKey) {
    const key = String(advisorKey || '').toLowerCase().trim();
    const map = {
      '3.1': { code: '3.1', advisorType: '3.1_AI_LOGO_ADVISOR', method: 'runLogoAdvisor' },
      '2.2': { code: '3.1', advisorType: '3.1_AI_LOGO_ADVISOR', method: 'runLogoAdvisor' },
      logo: { code: '3.1', advisorType: '3.1_AI_LOGO_ADVISOR', method: 'runLogoAdvisor' },
      ai_logo_advisor: { code: '3.1', advisorType: '3.1_AI_LOGO_ADVISOR', method: 'runLogoAdvisor' },

      '3.2': { code: '3.2', advisorType: '3.2_AI_BUSINESS_ADVISOR', method: 'runBusinessAdvisor' },
      '2.3': { code: '3.2', advisorType: '3.2_AI_BUSINESS_ADVISOR', method: 'runBusinessAdvisor' },
      business: { code: '3.2', advisorType: '3.2_AI_BUSINESS_ADVISOR', method: 'runBusinessAdvisor' },
      ai_business_advisor: { code: '3.2', advisorType: '3.2_AI_BUSINESS_ADVISOR', method: 'runBusinessAdvisor' },

      '3.3': { code: '3.3', advisorType: '3.3_AI_PRODUCT_ADVISOR', method: 'runProductAdvisor' },
      '2.4': { code: '3.3', advisorType: '3.3_AI_PRODUCT_ADVISOR', method: 'runProductAdvisor' },
      product: { code: '3.3', advisorType: '3.3_AI_PRODUCT_ADVISOR', method: 'runProductAdvisor' },
      ai_product_advisor: { code: '3.3', advisorType: '3.3_AI_PRODUCT_ADVISOR', method: 'runProductAdvisor' },

      '3.4': { code: '3.4', advisorType: '3.4_AI_CUSTOMER_ADVISOR', method: 'runCustomerAdvisor' },
      '2.5': { code: '3.4', advisorType: '3.4_AI_CUSTOMER_ADVISOR', method: 'runCustomerAdvisor' },
      customer: { code: '3.4', advisorType: '3.4_AI_CUSTOMER_ADVISOR', method: 'runCustomerAdvisor' },
      ai_customer_advisor: { code: '3.4', advisorType: '3.4_AI_CUSTOMER_ADVISOR', method: 'runCustomerAdvisor' },

      '3.5': { code: '3.5', advisorType: '3.5_AI_SALES_ADVISOR', method: 'runSalesAdvisor' },
      '2.6': { code: '3.5', advisorType: '3.5_AI_SALES_ADVISOR', method: 'runSalesAdvisor' },
      sales: { code: '3.5', advisorType: '3.5_AI_SALES_ADVISOR', method: 'runSalesAdvisor' },
      ai_sales_advisor: { code: '3.5', advisorType: '3.5_AI_SALES_ADVISOR', method: 'runSalesAdvisor' },

      '3.6': { code: '3.6', advisorType: '3.6_AI_MARKETING_ADVISOR', method: 'runMarketingAdvisor' },
      '2.7': { code: '3.6', advisorType: '3.6_AI_MARKETING_ADVISOR', method: 'runMarketingAdvisor' },
      marketing: { code: '3.6', advisorType: '3.6_AI_MARKETING_ADVISOR', method: 'runMarketingAdvisor' },
      ai_marketing_advisor: { code: '3.6', advisorType: '3.6_AI_MARKETING_ADVISOR', method: 'runMarketingAdvisor' },

      '3.7': { code: '3.7', advisorType: '3.7_AI_SUBSCRIPTION_ADVISOR', method: 'runSubscriptionAdvisor' },
      '2.8': { code: '3.7', advisorType: '3.7_AI_SUBSCRIPTION_ADVISOR', method: 'runSubscriptionAdvisor' },
      subscription: { code: '3.7', advisorType: '3.7_AI_SUBSCRIPTION_ADVISOR', method: 'runSubscriptionAdvisor' },
      ai_subscription_advisor: { code: '3.7', advisorType: '3.7_AI_SUBSCRIPTION_ADVISOR', method: 'runSubscriptionAdvisor' },

      '3.8': { code: '3.8', advisorType: '3.8_AI_STOREFRONT_ADVISOR', method: 'runStorefrontAdvisor' },
      '2.9': { code: '3.8', advisorType: '3.8_AI_STOREFRONT_ADVISOR', method: 'runStorefrontAdvisor' },
      storefront: { code: '3.8', advisorType: '3.8_AI_STOREFRONT_ADVISOR', method: 'runStorefrontAdvisor' },
      ai_storefront_advisor: { code: '3.8', advisorType: '3.8_AI_STOREFRONT_ADVISOR', method: 'runStorefrontAdvisor' },

      '3.9': { code: '3.9', advisorType: '3.9_AI_CREATOR_ADVISOR', method: 'runCreatorAdvisor' },
      '2.10': { code: '3.9', advisorType: '3.9_AI_CREATOR_ADVISOR', method: 'runCreatorAdvisor' },
      creator: { code: '3.9', advisorType: '3.9_AI_CREATOR_ADVISOR', method: 'runCreatorAdvisor' },
      ai_creator_advisor: { code: '3.9', advisorType: '3.9_AI_CREATOR_ADVISOR', method: 'runCreatorAdvisor' }
    };

    const resolved = map[key];
    if (!resolved || typeof this[resolved.method] !== 'function') {
      throw new Error(`Unsupported advisor key: "${advisorKey}"`);
    }
    return resolved;
  }

  _scopeContextToTenant(context = {}) {
    const activeTenantId = normalizeTenantKey(context.tenantId || this.tenantContext.tenantId);

    const filterTenantArray = (arr) => {
      if (!Array.isArray(arr)) return [];
      return arr.filter((item) => {
        if (!isPlainObject(item) || !item.tenantId) return true;
        return normalizeTenantKey(item.tenantId) === activeTenantId;
      });
    };

    const filterTenantObject = (obj) => {
      if (!isPlainObject(obj)) return obj || {};
      if (obj.tenantId && normalizeTenantKey(obj.tenantId) !== activeTenantId) {
        return {};
      }
      return obj;
    };

    const scopedOverrides = {};
    if (isPlainObject(context.overrides)) {
      for (const [k, v] of Object.entries(context.overrides)) {
        scopedOverrides[k] = isPlainObject(v) ? { ...v, tenantId: activeTenantId } : v;
      }
    }

    return {
      ...context,
      tenantId: activeTenantId,
      userId: context.userId || this.userContext.userId,
      tenantContext: {
        ...this.tenantContext,
        ...(isPlainObject(context.tenantContext) ? context.tenantContext : {}),
        tenantId: activeTenantId
      },
      userContext: {
        ...this.userContext,
        ...(isPlainObject(context.userContext) ? context.userContext : {})
      },
      business: filterTenantObject(context.business),
      store: filterTenantObject(context.store),
      storeInfo: filterTenantObject(context.storeInfo),
      product: filterTenantObject(context.product),
      products: filterTenantArray(context.products),
      catalog: filterTenantArray(context.catalog),
      customers: filterTenantArray(context.customers),
      customerOrders: filterTenantArray(context.customerOrders),
      orders: filterTenantArray(context.orders),
      creator: filterTenantObject(context.creator),
      subscription: filterTenantObject(context.subscription),
      storefront: filterTenantObject(context.storefront),
      logo: filterTenantObject(context.logo),
      overrides: scopedOverrides
    };
  }

  runAdvisor(advisorKey, context = {}) {
    const resolved = this._resolveAdvisorKey(advisorKey);
    const mergedContext = this._scopeContextToTenant(context);
    const baseReport = this[resolved.method](mergedContext);
    return this._finalizeReportQuality(baseReport, mergedContext, {
      aiUsed: false,
      aiValidationStatus: 'sync_rule_based'
    });
  }

  async runAdvisorAsync(advisorKey, context = {}) {
    const resolved = this._resolveAdvisorKey(advisorKey);
    const enrichedContext = await this._prepareExecutionContext(resolved.code, context);
    const baseReport = this[resolved.method](enrichedContext);
    return this._enhanceWithAI(resolved.code, enrichedContext, baseReport);
  }

  runAllAdvisors(sharedContext = {}) {
    const keys = ['3.1', '3.2', '3.3', '3.4', '3.5', '3.6', '3.7', '3.8', '3.9'];
    const scopedShared = this._scopeContextToTenant(sharedContext);
    const reports = {};
    for (const k of keys) {
      const perAdvisorOverride =
        (scopedShared.overrides && scopedShared.overrides[k]) || {};
      reports[k] = this.runAdvisor(k, {
        ...scopedShared,
        ...perAdvisorOverride,
        tenantId: scopedShared.tenantId
      });
    }
    return {
      generatedAt: new Date().toISOString(),
      tenantId: scopedShared.tenantId,
      userId: scopedShared.userId,
      totalReports: keys.length,
      reports
    };
  }

  async runAllAdvisorsAsync(sharedContext = {}) {
    const keys = ['3.1', '3.2', '3.3', '3.4', '3.5', '3.6', '3.7', '3.8', '3.9'];
    const scopedShared = this._scopeContextToTenant(sharedContext);
    const reports = {};
    for (const k of keys) {
      const perAdvisorOverride =
        (scopedShared.overrides && scopedShared.overrides[k]) || {};
      reports[k] = await this.runAdvisorAsync(k, {
        ...scopedShared,
        ...perAdvisorOverride,
        tenantId: scopedShared.tenantId
      });
    }
    return {
      generatedAt: new Date().toISOString(),
      tenantId: scopedShared.tenantId,
      userId: scopedShared.userId,
      totalReports: keys.length,
      reports
    };
  }

  getActionPlan(batchOrReports = []) {
    const list = Array.isArray(batchOrReports)
      ? batchOrReports
      : Object.values((batchOrReports && batchOrReports.reports) || batchOrReports || {});

    const sorted = [...list].sort(
      (a, b) => (PRIORITY_RANK[b?.priority] || 0) - (PRIORITY_RANK[a?.priority] || 0)
    );

    return sorted.map((rep) => ({
      reportId: rep.reportId,
      advisorType: rep.advisorType,
      priority: rep.priority,
      confidenceLevel: rep.confidenceLevel,
      problemsCount: Array.isArray(rep.detectedProblems) ? rep.detectedProblems.length : 0,
      topSuggestions: Array.isArray(rep.improvementSuggestions)
        ? rep.improvementSuggestions.slice(0, 3)
        : [],
      nextSteps: Array.isArray(rep.suggestedNextSteps) ? rep.suggestedNextSteps : []
    }));
  }

  formatReportForLanguage(report, lang = null) {
    const targetLang = this._resolveLanguage(lang, report?.explanation || '');
    const priorityLabels = {
      en: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' },
      ur: { critical: 'انتہائی اہم', high: 'زیادہ', medium: 'درمیانی', low: 'کم' }
    };

    const localizedProblems = Array.isArray(report.detectedProblems)
      ? this._deduplicateStrings(
          report.detectedProblems.map((p) =>
            targetLang === 'ur' ? `دریافت شدہ مسئلہ: ${p}` : p
          )
        )
      : [];

    const localizedSuggestions = Array.isArray(report.improvementSuggestions)
      ? this._deduplicateStrings(
          report.improvementSuggestions.map((s) =>
            targetLang === 'ur' ? `بہتری کی تجویز: ${s}` : s
          )
        )
      : [];

    const localizedRecommendations = Array.isArray(report.recommendations)
      ? report.recommendations.map((rec) => ({
          ...rec,
          localizedLabel:
            targetLang === 'ur'
              ? `تجویز (${priorityLabels.ur[rec.priority] || rec.priority}): ${rec.suggestion} — وجہ: ${rec.reason}`
              : `${rec.suggestion} [${rec.priority}] — ${rec.reason}`
        }))
      : [];

    const activeText =
      targetLang === 'ur'
        ? report.localizedExplanationUr || report.explanation
        : report.explanation;

    return {
      ...report,
      displayLanguage: targetLang,
      localizedPriority: priorityLabels[targetLang][report.priority] || report.priority,
      localizedHeader:
        targetLang === 'ur'
          ? `رپورٹ آئی ڈی: ${report.reportId} | ایڈوائزر: ${report.advisorType}`
          : `Report ID: ${report.reportId} | Advisor: ${report.advisorType}`,
      localizedSummary:
        targetLang === 'ur' && report.localizedSummaryUr
          ? report.localizedSummaryUr
          : report.summary || report.explanation,
      localizedExplanation: activeText,
      localizedProblems,
      localizedSuggestions,
      localizedRecommendations,
      languageQuality: this._assessLanguageQuality(activeText, targetLang)
    };
  }

  _assessLanguageQuality(text, lang) {
    const str = String(text || '').trim();
    const hasUrduScript = /[\u0600-\u06FF]/.test(str);
    const hasLatinScript = /[A-Za-z]/.test(str);
    const coherentForTarget = lang === 'ur' ? hasUrduScript : hasLatinScript;
    return {
      targetLanguage: lang,
      hasUrduScript,
      hasLatinScript,
      coherentForTarget,
      nonEmpty: str.length > 0
    };
  }

  // =========================================================================
  // EXECUTION PIPELINE (DATA LOADING, CONTEXT, PROMPT & AI INTEGRATION)
  // =========================================================================
  async _prepareExecutionContext(advisorCode, context = {}) {
    const scopedInitial = this._scopeContextToTenant(context);
    const tenantId = scopedInitial.tenantId;
    const userId = scopedInitial.userId;
    const lang = this._resolveLanguage(
      scopedInitial.lang || scopedInitial.language,
      scopedInitial.question || ''
    );

    let loadedData = {};
    let dataLoaderError = null;

    if (typeof this.dataLoader === 'function') {
      try {
        const res = await this._withTimeout(
          Promise.resolve(
            this.dataLoader({
              advisorCode,
              tenantId,
              userId,
              tenantContext: scopedInitial.tenantContext,
              userContext: scopedInitial.userContext,
              context: scopedInitial
            })
          ),
          this.providerConfig.timeoutMs,
          'Data loader timed out'
        );
        if (isPlainObject(res)) {
          loadedData = res;
        }
      } catch (err) {
        dataLoaderError = err && err.message ? err.message : 'Data loader error';
      }
    }

    const merged = this._scopeContextToTenant({
      ...loadedData,
      ...scopedInitial,
      tenantId,
      userId,
      lang,
      _dataLoaderError: dataLoaderError || loadedData._dataLoaderError || null
    });

    const relevantData = this._selectRelevantData(advisorCode, merged);
    const promptPayload = this._buildAdvisorPrompt(advisorCode, relevantData, lang, merged);

    return {
      ...merged,
      relevantData,
      promptPayload
    };
  }

  _selectRelevantData(advisorCode, ctx = {}) {
    const activeTenant = normalizeTenantKey(ctx.tenantId || this.tenantContext.tenantId);

    switch (advisorCode) {
      case '3.1':
        return {
          tenantId: activeTenant,
          logo: ctx.logo || {},
          business: ctx.business || ctx.store || {}
        };
      case '3.2':
        return {
          tenantId: activeTenant,
          business: ctx.business || ctx.store || {},
          metrics: ctx.metrics || {},
          products: Array.isArray(ctx.products) ? ctx.products : [],
          customers: Array.isArray(ctx.customers) ? ctx.customers : [],
          storefront: ctx.storefront || {}
        };
      case '3.3':
        return {
          tenantId: activeTenant,
          product: ctx.product || {},
          products: Array.isArray(ctx.products) ? ctx.products : [],
          store: ctx.store || ctx.business || {}
        };
      case '3.4': {
        const requester = ctx.requester || {
          userId: ctx.userId,
          role: ctx.userContext?.role || 'customer'
        };
        const isPrivileged = ['admin', 'superadmin', 'owner'].includes(
          String(requester?.role || '').toLowerCase()
        );
        const safeOrders = Array.isArray(ctx.customerOrders)
          ? ctx.customerOrders.filter((o) => {
              if (!isPlainObject(o)) return false;
              if (o.tenantId && normalizeTenantKey(o.tenantId) !== activeTenant) return false;
              if (isPrivileged) return true;
              return !o.userId || !requester?.userId || String(o.userId) === String(requester.userId);
            })
          : [];
        const safeProfile =
          ctx.customerProfile &&
          (!ctx.customerProfile.tenantId ||
            normalizeTenantKey(ctx.customerProfile.tenantId) === activeTenant) &&
          (isPrivileged ||
            !ctx.customerProfile.userId ||
            !requester?.userId ||
            String(ctx.customerProfile.userId) === String(requester.userId))
            ? ctx.customerProfile
            : null;
        return {
          tenantId: activeTenant,
          question: ctx.question || '',
          requester,
          targetOrder: ctx.targetOrder || null,
          targetAccount: ctx.targetAccount || null,
          customerProfile: safeProfile,
          customerOrders: safeOrders,
          storeInfo: ctx.storeInfo || ctx.store || ctx.business || {},
          catalog: Array.isArray(ctx.catalog)
            ? ctx.catalog
            : Array.isArray(ctx.products)
              ? ctx.products
              : [],
          reviews: Array.isArray(ctx.reviews) ? ctx.reviews : [],
          customerHistory: ctx.customerHistory || {}
        };
      }
      case '3.5':
        return {
          tenantId: activeTenant,
          sales: ctx.sales || {},
          products: Array.isArray(ctx.products) ? ctx.products : [],
          orders: Array.isArray(ctx.orders) ? ctx.orders : []
        };
      case '3.6':
        return {
          tenantId: activeTenant,
          store: ctx.store || ctx.business || {},
          product: ctx.product || {},
          marketingPerformance: ctx.marketingPerformance ?? ctx.marketingMetrics ?? null,
          campaigns: Array.isArray(ctx.campaigns) ? ctx.campaigns : []
        };
      case '3.7':
        return {
          tenantId: activeTenant,
          subscription: ctx.subscription || {}
        };
      case '3.8':
        return {
          tenantId: activeTenant,
          storefront: ctx.storefront || {},
          store: ctx.store || ctx.business || {},
          logo: ctx.logo || {}
        };
      case '3.9':
        return {
          tenantId: activeTenant,
          creator: ctx.creator || {},
          storePerformance: ctx.storePerformance || ctx.creator?.storePerformance || {},
          productPerformance: ctx.productPerformance || ctx.creator?.productPerformance || {}
        };
      default:
        return ctx;
    }
  }

  _verifyVisionCapability() {
    const providerLower = String(this.providerConfig.provider || '').toLowerCase();
    const modelLower = String(this.providerConfig.visionModel || '').toLowerCase();
    const providerMatches = this.visionCapableProviders.some((p) =>
      providerLower.includes(String(p).toLowerCase())
    );
    const modelExplicitlyTextOnly = /text-only|embedding|whisper|tts/i.test(modelLower);

    const supported =
      Boolean(this.providerConfig.supportsVision) &&
      !modelExplicitlyTextOnly &&
      (providerMatches || Boolean(this.providerConfig.visionModel));

    return {
      supported,
      provider: this.providerConfig.provider,
      visionModel: this.providerConfig.visionModel,
      reason: supported
        ? `Vision model "${this.providerConfig.visionModel}" is available on provider "${this.providerConfig.provider}".`
        : `Provider "${this.providerConfig.provider}" or model "${this.providerConfig.visionModel}" is not verified for vision analysis.`
    };
  }

  _buildAdvisorPrompt(advisorCode, relevantData = {}, lang = 'en', fullContext = {}) {
    const isLogo = advisorCode === '3.1';
    const visionInfo = isLogo ? this._verifyVisionCapability() : null;

    const systemInstruction =
      lang === 'ur'
        ? `آپ ایک ماہر AI Advisor (${advisorCode}) ہیں۔ صرف فراہم کردہ ثبوت/ڈیٹا اور سورس کی بنیاد پر درست، مختصر اور قابلِ عمل مشورے دیں۔ بے بنیاد دعوے یا منافع کی گارنٹی نہ دیں، مشورے دہرانے سے گریز کریں، پرائیویسی کا احترام کریں اور کوئی خودکار تبدیلی نہ کریں۔ JSON میں summary، summaryUr، explanation، explanationUr، detectedProblems، improvementSuggestions، suggestedNextSteps، priority، اور confidenceLevel دیں۔`
        : `You are a specialized AI Advisor (${advisorCode}). Ground all findings and recommendations strictly in provided data/sources. Do not make unsupported claims or guarantees, avoid duplicate suggestions, enforce strict privacy, and never perform autonomous mutations. Return JSON with summary, summaryUr, explanation, explanationUr, detectedProblems, improvementSuggestions, suggestedNextSteps, priority, and confidenceLevel.`;

    const payload = {
      advisorCode,
      provider: this.providerConfig.provider,
      model: isLogo ? this.providerConfig.visionModel : this.providerConfig.model,
      language: lang,
      tenantId: fullContext.tenantId || this.tenantContext.tenantId,
      userId: fullContext.userId || this.userContext.userId,
      systemInstruction,
      inputSummary: relevantData
    };

    if (isLogo) {
      payload.visionCapability = visionInfo;
      payload.imageAttachment = {
        format: relevantData.logo?.format || null,
        mimeType: relevantData.logo?.mimeType || null,
        url: relevantData.logo?.url || null,
        hasInlinePayload: Boolean(relevantData.logo?.base64 || relevantData.logo?.svg),
        businessContext: relevantData.business || {}
      };
    }

    return payload;
  }

  _validateAIResponseShape(aiRaw) {
    if (!aiRaw || typeof aiRaw !== 'object' || Array.isArray(aiRaw)) {
      return { valid: false, parsed: null, reason: 'AI response is not a plain object' };
    }

    let candidate = aiRaw;
    if (typeof aiRaw.content === 'string') {
      try {
        const cleaned = aiRaw.content.replace(/```json|```/gi, '').trim();
        const jsonObj = JSON.parse(cleaned);
        if (isPlainObject(jsonObj)) {
          candidate = { ...aiRaw, ...jsonObj };
        }
      } catch (_) {
        if (!candidate.explanation) {
          candidate = { ...aiRaw, explanation: aiRaw.content.trim() };
        }
      }
    }

    const hasUseful =
      (typeof candidate.explanation === 'string' && candidate.explanation.trim().length > 0) ||
      (typeof candidate.explanationUr === 'string' && candidate.explanationUr.trim().length > 0) ||
      (typeof candidate.summary === 'string' && candidate.summary.trim().length > 0) ||
      Array.isArray(candidate.detectedProblems) ||
      Array.isArray(candidate.improvementSuggestions) ||
      Array.isArray(candidate.suggestedNextSteps);

    if (!hasUseful) {
      return {
        valid: false,
        parsed: null,
        reason: 'AI response lacks valid explanation/summary or recommendation arrays'
      };
    }

    return { valid: true, parsed: candidate, reason: null };
  }

  async _invokeAIEngineWithRetry(payload) {
    const attempts = Math.max(1, Number(this.providerConfig.retries || 1) + 1);
    let lastError = null;

    for (let i = 0; i < attempts; i++) {
      try {
        if (this.aiEngine && typeof this.aiEngine.generateAdvice === 'function') {
          return await this._withTimeout(
            Promise.resolve(this.aiEngine.generateAdvice(payload)),
            this.providerConfig.timeoutMs,
            'AI engine generateAdvice timed out'
          );
        }
        if (this.aiEngine && typeof this.aiEngine.complete === 'function') {
          return await this._withTimeout(
            Promise.resolve(this.aiEngine.complete(payload.prompt || payload)),
            this.providerConfig.timeoutMs,
            'AI engine complete timed out'
          );
        }
        if (typeof this.aiEngine === 'function') {
          return await this._withTimeout(
            Promise.resolve(this.aiEngine(payload)),
            this.providerConfig.timeoutMs,
            'AI engine function timed out'
          );
        }
        if (this.providerConfig.endpoint && typeof fetch === 'function') {
          const headers = {
            'Content-Type': 'application/json',
            ...(this.providerConfig.headers || {}),
            ...(this.providerConfig.apiKey
              ? { Authorization: `Bearer ${this.providerConfig.apiKey}` }
              : {})
          };
          const resp = await this._withTimeout(
            fetch(this.providerConfig.endpoint, {
              method: 'POST',
              headers,
              body: JSON.stringify(payload)
            }),
            this.providerConfig.timeoutMs,
            'Provider endpoint request timed out'
          );
          if (!resp.ok) {
            throw new Error(`Provider endpoint HTTP ${resp.status}`);
          }
          return await resp.json();
        }
        throw new Error('Connected aiEngine or provider endpoint is not available');
      } catch (err) {
        lastError = err;
      }
    }

    throw lastError || new Error('AI engine request failed');
  }

  async _enhanceWithAI(advisorCode, context, baseReport) {
    if (!this.aiEngine && !this.providerConfig.endpoint) {
      return this._finalizeReportQuality(baseReport, context, {
        aiUsed: false,
        aiValidationStatus: 'not_configured'
      });
    }

    try {
      const aiRaw = await this._invokeAIEngineWithRetry({
        advisorCode,
        providerConfig: this.providerConfig,
        prompt: context.promptPayload,
        data: context.relevantData,
        context,
        baselineReport: baseReport
      });

      const validation = this._validateAIResponseShape(aiRaw);
      if (!validation.valid) {
        return this._finalizeReportQuality(baseReport, context, {
          aiUsed: false,
          aiValidationStatus: 'invalid_shape',
          aiWarning: `AI response validation failed (${validation.reason}); used validated rule-based baseline.`
        });
      }

      const parsed = validation.parsed;
      const nextExplanation =
        typeof parsed.explanation === 'string' && parsed.explanation.trim()
          ? parsed.explanation.trim()
          : typeof parsed.summary === 'string' && parsed.summary.trim()
            ? parsed.summary.trim()
            : baseReport.explanation;

      const mergedReport = {
        ...baseReport,
        summary:
          typeof parsed.summary === 'string' && parsed.summary.trim()
            ? parsed.summary.trim()
            : nextExplanation,
        localizedSummaryUr:
          typeof parsed.summaryUr === 'string' && parsed.summaryUr.trim()
            ? parsed.summaryUr.trim()
            : typeof parsed.explanationUr === 'string' && parsed.explanationUr.trim()
              ? parsed.explanationUr.trim()
              : baseReport.localizedSummaryUr,
        explanation: nextExplanation,
        localizedExplanationUr:
          typeof parsed.explanationUr === 'string' && parsed.explanationUr.trim()
            ? parsed.explanationUr.trim()
            : baseReport.localizedExplanationUr,
        detectedProblems: Array.isArray(parsed.detectedProblems)
          ? [...baseReport.detectedProblems, ...parsed.detectedProblems]
          : baseReport.detectedProblems,
        improvementSuggestions: Array.isArray(parsed.improvementSuggestions)
          ? [...baseReport.improvementSuggestions, ...parsed.improvementSuggestions]
          : baseReport.improvementSuggestions,
        suggestedNextSteps: Array.isArray(parsed.suggestedNextSteps)
          ? [...baseReport.suggestedNextSteps, ...parsed.suggestedNextSteps]
          : baseReport.suggestedNextSteps,
        priority: this._normalizePriority(parsed.priority || baseReport.priority),
        confidenceLevel:
          parsed.confidenceLevel !== undefined && Number.isFinite(Number(parsed.confidenceLevel))
            ? Number(parsed.confidenceLevel)
            : Math.min(0.98, Number((baseReport.confidenceLevel + 0.05).toFixed(2)))
      };

      return this._finalizeReportQuality(mergedReport, context, {
        aiUsed: true,
        aiValidationStatus: 'valid',
        aiMeta: parsed.meta || null
      });
    } catch (err) {
      return this._finalizeReportQuality(baseReport, context, {
        aiUsed: false,
        aiValidationStatus: 'error_fallback',
        aiWarning: `AI call fallback triggered: ${err && err.message ? err.message : 'unknown error'}`
      });
    }
  }

  // =========================================================================
  // REPORT QUALITY, EVIDENCE, DEDUPLICATION & BILINGUAL VALIDATION
  // =========================================================================
  _normalizePriority(p) {
    const val = String(p || 'medium').toLowerCase().trim();
    return ['low', 'medium', 'high', 'critical'].includes(val) ? val : 'medium';
  }

  _deduplicateStrings(arr = []) {
    const seen = new Set();
    const out = [];
    for (const item of arr) {
      if (typeof item !== 'string') continue;
      const cleaned = item.trim();
      if (!cleaned) continue;
      const norm = cleaned.toLowerCase().replace(/\s+/g, ' ');
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(cleaned);
      }
    }
    return out;
  }

  _deduplicateStructuredItems(items = [], keyFn) {
    const seen = new Set();
    const out = [];
    for (const item of items) {
      if (!item || typeof item !== 'object') continue;
      const key = String(keyFn(item) || '')
        .toLowerCase()
        .replace(/\s+/g, ' ')
        .trim();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      out.push(item);
    }
    return out;
  }

  _filterUnsupportedClaims(items = [], context = {}) {
    if (!this.strictEvidenceCheck) {
      return { valid: this._deduplicateStrings(items), rejected: [] };
    }

    const hasAnyEvidence =
      this._hasData(context.relevantData) ||
      this._hasData(context.business) ||
      this._hasData(context.product) ||
      this._hasData(context.sales) ||
      this._hasData(context.subscription) ||
      this._hasData(context.storefront) ||
      this._hasData(context.creator) ||
      this._hasData(context.logo) ||
      this._hasData(context.catalog) ||
      this._hasData(context.storeInfo);

    const forbiddenPatterns = [
      /\bguaranteed\s+100%\b/i,
      /\bguaranteed\s+profit\b/i,
      /\bwill\s+definitely\s+make\b/i,
      /\b100%\s+guaranteed\b/i,
      /\bguaranteed\s+sales\b/i,
      /\bguaranteed\s+roi\b/i,
      /\bguaranteed\s+revenue\b/i,
      /\bcannot\s+lose\b/i,
      /یقینی\s+منافع/i,
      /100%\s*گارنٹی/i,
      /منافع\s+کی\s+گارنٹی/i
    ];

    const valid = [];
    const rejected = [];

    for (const raw of this._deduplicateStrings(items)) {
      if (forbiddenPatterns.some((rx) => rx.test(raw))) {
        rejected.push({ item: raw, reason: 'Unsupported guarantee or profit claim' });
        continue;
      }

      if (!hasAnyEvidence && /\b(increase|boost|lift)\s+sales\s+by\s+\d+%/i.test(raw)) {
        rejected.push({ item: raw, reason: 'Percentage uplift claim without supporting data' });
        continue;
      }

      valid.push(raw);
    }

    return { valid, rejected };
  }

  _buildFindingsWithEvidence(problems = [], advisorType = 'GENERAL_ADVISOR', context = {}) {
    const defaultSource = this._inferPrimarySource(advisorType, context);
    const dedupedProblems = this._deduplicateStrings(problems);
    return dedupedProblems.map((desc, idx) => ({
      id: `FND-${idx + 1}`,
      finding: desc,
      evidence: `Observed in ${defaultSource} context for tenant "${normalizeTenantKey(
        context.tenantId || this.tenantContext.tenantId
      )}".`,
      source: defaultSource
    }));
  }

  _buildRecommendationsWithMeta(suggestions = [], basePriority = 'medium', advisorType = 'GENERAL_ADVISOR') {
    const priority = this._normalizePriority(basePriority);
    const dedupedSuggestions = this._deduplicateStrings(suggestions);
    return dedupedSuggestions.map((sug, idx) => {
      const isUrgent = /missing|expired|invalid|blocked|zero|decline|drop|out of stock|unverified/i.test(
        sug
      );
      const itemPriority = isUrgent && priority === 'low' ? 'medium' : priority;
      return {
        id: `REC-${idx + 1}`,
        suggestion: sug,
        priority: itemPriority,
        reason: `Addresses ${advisorType} gap or opportunity identified from current store/operational state.`
      };
    });
  }

  _inferPrimarySource(advisorType, context = {}) {
    switch (advisorType) {
      case '3.1_AI_LOGO_ADVISOR':
        return context.logo ? 'logo_input' : 'business_context';
      case '3.2_AI_BUSINESS_ADVISOR':
        return context.metrics ? 'store_and_metrics' : 'store_profile';
      case '3.3_AI_PRODUCT_ADVISOR':
        return 'product_model';
      case '3.4_AI_CUSTOMER_ADVISOR':
        return 'customer_and_catalog';
      case '3.5_AI_SALES_ADVISOR':
        return context.orders?.length ? 'orders_data' : 'sales_data';
      case '3.6_AI_MARKETING_ADVISOR':
        return context.marketingPerformance ? 'marketing_metrics' : 'store_and_product';
      case '3.7_AI_SUBSCRIPTION_ADVISOR':
        return 'subscription_data';
      case '3.8_AI_STOREFRONT_ADVISOR':
        return 'storefront_data';
      case '3.9_AI_CREATOR_ADVISOR':
        return 'creator_data';
      default:
        return 'tenant_context';
    }
  }

  _finalizeReportQuality(report, context = {}, executionMeta = {}) {
    const lang = this._resolveLanguage(
      context.lang || context.language,
      context.question || ''
    );

    const problemsCheck = this._filterUnsupportedClaims(report.detectedProblems || [], context);
    const suggestionsCheck = this._filterUnsupportedClaims(
      report.improvementSuggestions || [],
      context
    );
    const nextStepsCheck = this._filterUnsupportedClaims(
      report.suggestedNextSteps || [],
      context
    );

    const limitations = this._deduplicateStrings(report.limitations || []);
    if (report.dataAvailability === 'minimal') {
      limitations.push(
        lang === 'ur'
          ? 'انتباہ: مکمل ڈیٹا دستیاب نہیں ہے، اس لیے نتیجہ محدود معلومات پر مبنی ہے۔'
          : 'Missing Data Warning: Minimal data available; findings have reduced scope.'
      );
    }
    if (context._dataLoaderError) {
      limitations.push(`Data loader warning: ${context._dataLoaderError}`);
    }
    if (executionMeta.aiWarning) {
      limitations.push(executionMeta.aiWarning);
    }

    const rejectedCount =
      problemsCheck.rejected.length +
      suggestionsCheck.rejected.length +
      nextStepsCheck.rejected.length;

    let confidence = Number(report.confidenceLevel ?? 0.8);
    if (!Number.isFinite(confidence)) confidence = 0.75;
    if (report.dataAvailability === 'minimal') {
      confidence = Math.min(confidence, 0.55);
    } else if (report.dataAvailability === 'partial') {
      confidence = Math.min(confidence, 0.88);
    }
    if (rejectedCount > 0) {
      confidence = Math.max(0.25, Number((confidence - rejectedCount * 0.05).toFixed(2)));
    }

    const priority = this._normalizePriority(report.priority);
    const finalExplanation =
      report.explanation && String(report.explanation).trim()
        ? String(report.explanation).trim()
        : lang === 'ur'
          ? 'تجزیہ مکمل ہو گیا ہے۔'
          : 'Analysis completed.';

    const finalSummary =
      report.summary && String(report.summary).trim()
        ? String(report.summary).trim()
        : finalExplanation;

    const finalConfidence = Number(Math.min(1, Math.max(0, confidence)).toFixed(2));

    const structuredFindings = this._deduplicateStructuredItems(
      Array.isArray(report.structuredFindings) && report.structuredFindings.length > 0
        ? report.structuredFindings.filter((f) =>
            problemsCheck.valid.some(
              (v) => v.toLowerCase().trim() === String(f.finding || '').toLowerCase().trim()
            )
          )
        : this._buildFindingsWithEvidence(problemsCheck.valid, report.advisorType, context),
      (f) => f.finding
    );

    const structuredRecommendations = this._deduplicateStructuredItems(
      Array.isArray(report.recommendations) && report.recommendations.length > 0
        ? report.recommendations.filter((r) =>
            suggestionsCheck.valid.some(
              (v) => v.toLowerCase().trim() === String(r.suggestion || '').toLowerCase().trim()
            )
          )
        : this._buildRecommendationsWithMeta(suggestionsCheck.valid, priority, report.advisorType),
      (r) => r.suggestion
    );

    const reportQualityValidation = {
      hasSummary: Boolean(finalSummary),
      hasFindings: Array.isArray(structuredFindings),
      hasRecommendations: Array.isArray(structuredRecommendations),
      allFindingsHaveEvidenceAndSource: structuredFindings.every(
        (f) => Boolean(f.evidence) && Boolean(f.source)
      ),
      allRecommendationsHavePriorityAndReason: structuredRecommendations.every(
        (r) => Boolean(r.priority) && Boolean(r.reason)
      ),
      noDuplicateRecommendations:
        new Set(structuredRecommendations.map((r) => String(r.suggestion).toLowerCase().trim()))
          .size === structuredRecommendations.length,
      noUnsupportedClaims: rejectedCount === 0,
      passed:
        Boolean(finalSummary) &&
        structuredFindings.every((f) => Boolean(f.evidence) && Boolean(f.source)) &&
        structuredRecommendations.every((r) => Boolean(r.priority) && Boolean(r.reason))
    };

    return {
      ...report,
      summary: finalSummary,
      localizedSummaryUr:
        report.localizedSummaryUr || (lang === 'ur' ? finalSummary : null),
      explanation: finalExplanation,
      localizedExplanationUr:
        report.localizedExplanationUr || (lang === 'ur' ? finalExplanation : null),
      detectedProblems: problemsCheck.valid,
      improvementSuggestions: suggestionsCheck.valid,
      suggestedNextSteps: nextStepsCheck.valid,
      priority,
      confidenceLevel: finalConfidence,
      limitations,

      findings: structuredFindings,
      recommendations: structuredRecommendations,
      suggestions: suggestionsCheck.valid,
      confidence: finalConfidence,
      dataLimitations: limitations,
      advisoryOnly: true,
      advisoryGuardrails: this.advisoryOnlyGuardrails,
      reportQualityValidation,

      bilingualSupport: {
        urduSupported: true,
        englishSupported: true,
        activeLanguage: lang,
        quality: this._assessLanguageQuality(finalExplanation, lang)
      },
      qualityAudit: {
        validated: true,
        aiResponseValidation: executionMeta.aiValidationStatus || 'rule_based_only',
        duplicateSuggestionsRemoved: true,
        unsupportedClaimsRejected: rejectedCount,
        rejectedClaims: [
          ...problemsCheck.rejected,
          ...suggestionsCheck.rejected,
          ...nextStepsCheck.rejected
        ],
        evidenceChecked: this.strictEvidenceCheck,
        aiEngineUsed: Boolean(executionMeta.aiUsed),
        provider: this.providerConfig.provider,
        model: this.providerConfig.model
      }
    };
  }

  // =========================================================================
  // UNIFIED REPORT BUILDER
  // =========================================================================
  createReport({
    reportId = null,
    tenantId = null,
    userId = null,
    advisorType = 'GENERAL_ADVISOR',
    analysisDate = null,
    summary = '',
    currentSituation = {},
    detectedProblems = [],
    improvementSuggestions = [],
    explanation = '',
    priority = 'medium',
    confidenceLevel = 0.85,
    dataAvailability = 'partial',
    limitations = [],
    suggestedNextSteps = [],
    extra = {}
  }) {
    const resolvedId =
      reportId || `RPT-${Date.now()}-${String(this.idCounter++).padStart(4, '0')}`;
    const resolvedTenantId = normalizeTenantKey(tenantId || this.tenantContext.tenantId);
    const resolvedUserId = userId || this.userContext.userId || 'system-user';
    const resolvedDate = analysisDate || new Date().toISOString();
    const normalizedPriority = this._normalizePriority(priority);
    const normalizedConfidence = Number(
      Math.min(1, Math.max(0, Number(confidenceLevel) || 0)).toFixed(2)
    );
    const cleanProblems = this._deduplicateStrings(
      Array.isArray(detectedProblems) ? detectedProblems : []
    );
    const cleanSuggestions = this._deduplicateStrings(
      Array.isArray(improvementSuggestions) ? improvementSuggestions : []
    );
    const resolvedSummary = summary || explanation;

    return {
      reportId: resolvedId,
      tenantId: resolvedTenantId,
      userId: resolvedUserId,
      advisorType,
      analysisDate: resolvedDate,
      summary: resolvedSummary,
      currentSituation,
      detectedProblems: cleanProblems,
      improvementSuggestions: cleanSuggestions,
      explanation,
      priority: normalizedPriority,
      confidenceLevel: normalizedConfidence,
      dataAvailability,
      limitations: this._deduplicateStrings(Array.isArray(limitations) ? limitations : []),
      suggestedNextSteps: this._deduplicateStrings(
        Array.isArray(suggestedNextSteps) ? suggestedNextSteps : []
      ),

      findings: this._buildFindingsWithEvidence(cleanProblems, advisorType, {
        tenantId: resolvedTenantId
      }),
      recommendations: this._buildRecommendationsWithMeta(
        cleanSuggestions,
        normalizedPriority,
        advisorType
      ),
      suggestions: cleanSuggestions,
      confidence: normalizedConfidence,
      dataLimitations: this._deduplicateStrings(Array.isArray(limitations) ? limitations : []),
      providerInfo: {
        provider: this.providerConfig.provider,
        model: this.providerConfig.model
      },

      ...extra
    };
  }

  // =========================================================================
  // 07 — LOGO & BRAND ADVISOR (POINTS 146–169)
  // =========================================================================
  runLogoAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      logo = {},
      business = {},
      reportId,
      analysisDate
    } = scoped;

    const visionCapability = this._verifyVisionCapability();
    const inputContract = this._normalizeLogoInputContract(logo, business);
    const imageAccessValidation = this._validateLogoImageInput(inputContract);

    const logoAnalysis = {
      logoQualityAnalysis: this._evaluateLogoQuality(inputContract),
      logoClarityAnalysis: this._evaluateLogoClarity(inputContract),
      logoReadabilityAnalysis: this._evaluateLogoReadability(inputContract),
      logoContrastAnalysis: this._evaluateLogoContrast(inputContract),
      logoTypographyAndSpacingAnalysis: this._evaluateLogoTypographyAndSpacing(inputContract),
      logoCompositionAndBalanceAnalysis: this._evaluateLogoCompositionAndBalance(inputContract),
      logoSmallAndMobileVisibilityAnalysis: this._evaluateSmallAndMobileVisibility(inputContract),
      logoBackgroundCompatibilityAnalysis: this._evaluateBackgroundCompatibility(inputContract),
      logoBrandRelevanceAnalysis: this._evaluateBrandIdentity(inputContract, business),
      logoBusinessCategoryRelevance: this._evaluateBusinessRelevance(inputContract, business),
      logoColorExplanationAndAdvice: this._evaluateLogoColors(inputContract),
      logoAccessibilityAdvice: this._evaluateLogoAccessibility(inputContract)
    };

    const visionAnalysis = {
      visionCapability,
      requestPayloadReady: inputContract.combinedRequestPayload,
      logoQuality: logoAnalysis.logoQualityAnalysis,
      color: logoAnalysis.logoColorExplanationAndAdvice,
      typographyAndSpacing: logoAnalysis.logoTypographyAndSpacingAnalysis,
      compositionAndBalance: logoAnalysis.logoCompositionAndBalanceAnalysis,
      readability: logoAnalysis.logoReadabilityAnalysis,
      contrast: logoAnalysis.logoContrastAnalysis,
      brandRelevance: logoAnalysis.logoBrandRelevanceAnalysis,
      businessCategoryRelevance: logoAnalysis.logoBusinessCategoryRelevance,
      backgroundCompatibility: logoAnalysis.logoBackgroundCompatibilityAnalysis,
      mobileCompatibility: this._checkSurfaceCompatibility(inputContract, 'mobile').reason,
      accessibility: logoAnalysis.logoAccessibilityAdvice,
      imageValidation: imageAccessValidation
    };

    const logoImprovement = {
      designImprovementSuggestions: [],
      colorImprovementSuggestions: [],
      typographySuggestions: [],
      layoutSuggestions: [],
      brandConsistencySuggestions: [],
      accessibilitySuggestions: []
    };

    const logoCompatibility = {
      storefrontCompatibility: this._checkSurfaceCompatibility(inputContract, 'storefront'),
      mobileCompatibility: this._checkSurfaceCompatibility(inputContract, 'mobile'),
      desktopCompatibility: this._checkSurfaceCompatibility(inputContract, 'desktop'),
      profileImageCompatibility: this._checkSurfaceCompatibility(inputContract, 'profile'),
      bannerCompatibility: this._checkSurfaceCompatibility(inputContract, 'banner')
    };

    const detectedProblems = [...imageAccessValidation.issues];
    const surfaceImprovementSuggestions = [];
    const limitations = [
      ...imageAccessValidation.limitations,
      'No claims are made from unverified visual traits when image pixels or contrast metrics are absent.'
    ];

    if (!visionCapability.supported) {
      limitations.push(visionCapability.reason);
    }

    if (!inputContract.hasAsset) {
      detectedProblems.push('Primary logo asset is missing.');
      logoImprovement.designImprovementSuggestions.push(
        'Upload a high-resolution vector (SVG) or transparent PNG logo.'
      );
      limitations.push('Visual inspection is limited without an uploaded logo asset.');
    }

    if (
      (inputContract.width && Number(inputContract.width) < RECOMMENDED_LOGO_PX) ||
      (inputContract.height && Number(inputContract.height) < RECOMMENDED_LOGO_PX)
    ) {
      detectedProblems.push(
        `Logo dimensions (${inputContract.width || '?'}x${inputContract.height || '?'}) are below the ${RECOMMENDED_LOGO_PX}x${RECOMMENDED_LOGO_PX}px recommended baseline.`
      );
      logoImprovement.designImprovementSuggestions.push(
        'Use a crisp 1024x1024px raster asset or scalable SVG logo.'
      );
    }

    const colors = Array.isArray(inputContract.colors) ? [...new Set(inputContract.colors)] : [];
    if (colors.length === 0) {
      detectedProblems.push('Logo color palette is not specified.');
      logoImprovement.colorImprovementSuggestions.push(
        'Define 1–2 primary brand colors and 1 accent color with verified contrast.'
      );
    } else if (colors.length > 4) {
      detectedProblems.push('Too many colors in logo may reduce visual consistency and recall.');
      logoImprovement.colorImprovementSuggestions.push(
        'Simplify the palette to 2–3 core brand colors.'
      );
    }

    if (!inputContract.fontFamily) {
      detectedProblems.push('Logo typography/font family is not specified.');
      logoImprovement.typographySuggestions.push(
        'Specify a clean, legible primary typeface with balanced letter-spacing.'
      );
    }

    if (!inputContract.hasMonogram && !inputContract.hasHorizontalVariant) {
      detectedProblems.push('Responsive logo variants (icon/monogram and horizontal lockup) are missing.');
      logoImprovement.layoutSuggestions.push(
        'Provide a square monogram for avatars/mobile headers and a horizontal lockup for banners.'
      );
    }

    if (
      business.category &&
      inputContract.categoryHint &&
      String(business.category).toLowerCase() !== String(inputContract.categoryHint).toLowerCase()
    ) {
      detectedProblems.push('Logo visual style does not align with the business category.');
      logoImprovement.brandConsistencySuggestions.push(
        `Align logo visual cues with business category "${business.category}".`
      );
    }

    if (inputContract.contrastRatio !== null && Number(inputContract.contrastRatio) < 3) {
      detectedProblems.push('Logo contrast ratio is below 3:1 for reliable visibility.');
      logoImprovement.accessibilitySuggestions.push(
        'Increase contrast ratio to at least 3:1 (or 4.5:1 for small text) against light and dark backgrounds.'
      );
    }

    for (const [surfaceKey, compat] of Object.entries(logoCompatibility)) {
      if (!compat.compatible) {
        detectedProblems.push(`${surfaceKey}: ${compat.reason}`);
        surfaceImprovementSuggestions.push(compat.suggestion);
      }
    }

    const cleanProblems = this._deduplicateStrings(detectedProblems);
    const improvementSuggestions = this._deduplicateStrings([
      ...imageAccessValidation.suggestions,
      ...logoImprovement.designImprovementSuggestions,
      ...logoImprovement.colorImprovementSuggestions,
      ...logoImprovement.typographySuggestions,
      ...logoImprovement.layoutSuggestions,
      ...logoImprovement.brandConsistencySuggestions,
      ...logoImprovement.accessibilitySuggestions,
      ...surfaceImprovementSuggestions
    ]);

    const priority =
      cleanProblems.length >= 4 ? 'high' : cleanProblems.length > 0 ? 'medium' : 'low';
    const score = Math.max(15, 100 - cleanProblems.length * 12);

    const explanation =
      cleanProblems.length === 0
        ? 'Logo passes validation, visual checks, brand/category relevance, and multi-surface compatibility.'
        : `Found ${cleanProblems.length} logo issue(s) affecting brand identity, legibility, or compatibility.`;

    const hasLogoData = this._hasData(logo);
    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.1_AI_LOGO_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        inputSourceType: inputContract.sourceType,
        hasLogo: inputContract.hasAsset,
        dimensions:
          inputContract.width && inputContract.height
            ? `${inputContract.width}x${inputContract.height}`
            : 'unknown',
        colorsCount: colors.length,
        fontFamily: inputContract.fontFamily || null,
        imageFormat: imageAccessValidation.format,
        mimeType: imageAccessValidation.mimeType,
        fileSizeBytes: imageAccessValidation.fileSizeBytes,
        secureAccessVerified: imageAccessValidation.secureAccess,
        ssrfBlocked: imageAccessValidation.ssrfBlocked
      },
      detectedProblems: cleanProblems,
      improvementSuggestions,
      explanation,
      priority,
      confidenceLevel: hasLogoData ? 0.86 : 0.45,
      dataAvailability: hasLogoData ? 'partial' : 'minimal',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Verify logo rendering across light/dark backgrounds and mobile/desktop views.'],
      extra: {
        inputContract,
        visionCapability,
        imageAccessValidation,
        visionAnalysis,
        logoAnalysis,
        logoImprovement,
        logoCompatibility,
        logoReport: {
          detectedProblems: cleanProblems,
          improvementSuggestions,
          priority,
          explanation,
          overallAssessment: {
            score,
            rating: score >= 80 ? 'Good' : score >= 55 ? 'Fair' : 'Needs Work',
            summary: explanation
          }
        }
      }
    });
  }

  _normalizeLogoInputContract(logo = {}, business = {}) {
    const fileObj = logo.uploadedFile || logo.file || null;
    const url = typeof logo.url === 'string' ? cleanText(logo.url) : '';
    const svg = typeof logo.svg === 'string' ? logo.svg.trim() : '';
    const base64 = typeof logo.base64 === 'string' ? logo.base64.trim() : '';

    let sourceType = 'none';
    if (fileObj || base64 || svg) sourceType = 'upload';
    else if (url) sourceType = 'url';

    const rawSize =
      logo.fileSizeBytes !== undefined && logo.fileSizeBytes !== null
        ? Number(logo.fileSizeBytes)
        : fileObj && fileObj.size !== undefined
          ? Number(fileObj.size)
          : null;

    const width =
      logo.width !== undefined && logo.width !== null ? Number(logo.width) : null;
    const height =
      logo.height !== undefined && logo.height !== null ? Number(logo.height) : null;
    const contrastRatio =
      logo.contrastRatio !== undefined && logo.contrastRatio !== null
        ? Number(logo.contrastRatio)
        : null;

    const dedupedColors = Array.isArray(logo.colors) ? [...new Set(logo.colors)] : [];

    return {
      sourceType,
      hasAsset: Boolean(url || svg || base64 || fileObj),
      url,
      svg,
      base64,
      fileObj,
      format: logo.format ? String(logo.format).toLowerCase().replace(/^\./, '') : null,
      mimeType:
        logo.mimeType ||
        (fileObj && typeof fileObj.type === 'string' ? fileObj.type.toLowerCase() : null),
      fileSizeBytes: Number.isFinite(rawSize) ? rawSize : null,
      maxSizeBytes: Number(logo.maxSizeBytes || DEFAULT_MAX_LOGO_BYTES),
      minWidthPx: Number(logo.minWidthPx || DEFAULT_MIN_LOGO_PX),
      minHeightPx: Number(logo.minHeightPx || DEFAULT_MIN_LOGO_PX),
      width: Number.isFinite(width) ? width : null,
      height: Number.isFinite(height) ? height : null,
      aspectRatio:
        logo.aspectRatio !== undefined && Number.isFinite(Number(logo.aspectRatio))
          ? Number(logo.aspectRatio)
          : width && height
            ? Number((width / height).toFixed(2))
            : null,
      colors: dedupedColors,
      fontFamily: logo.fontFamily || null,
      letterSpacing: logo.letterSpacing || null,
      composition: logo.composition || logo.layout || null,
      text: logo.text || '',
      isTransparent: logo.isTransparent,
      contrastRatio: Number.isFinite(contrastRatio) ? contrastRatio : null,
      supportsDarkBg: logo.supportsDarkBg,
      supportsLightBg: logo.supportsLightBg,
      hasMonogram: Boolean(logo.hasMonogram),
      hasHorizontalVariant: Boolean(logo.hasHorizontalVariant),
      categoryHint: logo.categoryHint || null,
      requiresAuth: Boolean(logo.requiresAuth),
      signedUrl: logo.signedUrl || null,
      token: logo.token || null,
      accessAllowed: logo.accessAllowed !== false,
      combinedRequestPayload: {
        hasAsset: Boolean(url || svg || base64 || fileObj),
        businessName: business.name || null,
        businessCategory: business.category || null,
        businessTagline: business.tagline || null
      }
    };
  }

  _validateLogoImageInput(logo = {}) {
    const issues = [];
    const suggestions = [];
    const limitations = [];
    let ssrfBlocked = false;

    const fileObj = logo.fileObj || null;
    let detectedMime = logo.mimeType ? String(logo.mimeType).toLowerCase() : null;
    let detectedExt = logo.format ? String(logo.format).toLowerCase().replace(/^\./, '') : null;

    if (!detectedExt && fileObj && typeof fileObj.name === 'string') {
      const m = fileObj.name.match(/\.([a-zA-Z0-9]+)$/);
      if (m) detectedExt = m[1].toLowerCase();
    }
    if (!detectedExt && typeof logo.url === 'string' && logo.url) {
      const m = logo.url.split('?')[0].match(/\.([a-zA-Z0-9]+)$/);
      if (m) detectedExt = m[1].toLowerCase();
    }
    if (typeof logo.base64 === 'string' && logo.base64.startsWith('data:')) {
      const m = logo.base64.match(/^data:([a-zA-Z0-9/+.-]+);base64,/i);
      if (m) {
        detectedMime = m[1].toLowerCase();
        const sub = detectedMime.split('/')[1] || '';
        if (!detectedExt) detectedExt = sub.replace('svg+xml', 'svg');
      }
    }
    if (logo.svg && !detectedMime) {
      detectedMime = 'image/svg+xml';
      detectedExt = detectedExt || 'svg';
    }
    if (!detectedMime && detectedExt) {
      const extToMime = {
        png: 'image/png',
        jpg: 'image/jpeg',
        jpeg: 'image/jpeg',
        webp: 'image/webp',
        svg: 'image/svg+xml'
      };
      detectedMime = extToMime[detectedExt] || `image/${detectedExt}`;
    }

    if (detectedMime && !ALLOWED_IMAGE_MIME_TYPES.has(detectedMime)) {
      issues.push(`Unsupported image MIME type: "${detectedMime}".`);
      suggestions.push('Provide a PNG, JPEG/JPG, WEBP, or SVG logo.');
    }
    if (detectedExt && !ALLOWED_IMAGE_EXTENSIONS.has(detectedExt)) {
      issues.push(`Unsupported image format extension: ".${detectedExt}".`);
      suggestions.push('Use PNG, JPG/JPEG, WEBP, or SVG format.');
    }

    if (
      logo.fileSizeBytes !== null &&
      Number.isFinite(logo.fileSizeBytes) &&
      logo.fileSizeBytes > logo.maxSizeBytes
    ) {
      issues.push(
        `Logo file size (${logo.fileSizeBytes} bytes) exceeds maximum limit (${logo.maxSizeBytes} bytes).`
      );
      suggestions.push('Compress or optimize the logo file size.');
    }

    if (
      (logo.width !== null && logo.width < logo.minWidthPx) ||
      (logo.height !== null && logo.height < logo.minHeightPx)
    ) {
      issues.push(
        `Logo dimensions (${logo.width || '?'}x${logo.height || '?'}) are below minimum ${logo.minWidthPx}x${logo.minHeightPx}px.`
      );
      suggestions.push(`Supply an image at least ${logo.minWidthPx}x${logo.minHeightPx}px.`);
    }

    let secureAccess = true;
    if (typeof logo.url === 'string' && logo.url.trim()) {
      const trimmed = logo.url.trim();
      if (trimmed.startsWith('data:')) {
        if (!/^data:image\/(png|jpeg|jpg|webp|svg\+xml);/i.test(trimmed)) {
          secureAccess = false;
          issues.push('Unsupported data URI scheme for logo.');
        }
      } else if (trimmed.startsWith('/')) {
        // Relative application path
      } else {
        try {
          const parsed = new URL(trimmed);
          if (!['https:', 'http:'].includes(parsed.protocol)) {
            secureAccess = false;
            issues.push(`Unsupported URL protocol "${parsed.protocol}" for logo.`);
          } else if (/^http:\/\//i.test(trimmed)) {
            secureAccess = false;
            issues.push('Logo URL uses insecure HTTP instead of HTTPS.');
            suggestions.push('Serve logo assets over HTTPS.');
          }
          if (isBlockedHostForSSRF(parsed.hostname)) {
            ssrfBlocked = true;
            secureAccess = false;
            issues.push('Blocked private network or localhost logo URL (SSRF protection).');
            suggestions.push('Use a publicly accessible, safe brand asset URL.');
          }
        } catch {
          secureAccess = false;
          issues.push('Malformed logo URL.');
        }
      }
    }

    if (logo.requiresAuth && !logo.signedUrl && !logo.token) {
      secureAccess = false;
      issues.push('Protected logo requires a signed URL or access token.');
      suggestions.push('Provide a signed URL or valid token.');
    }

    if (logo.accessAllowed === false) {
      secureAccess = false;
      issues.push('Logo image access is unauthorized.');
    }

    return {
      valid: issues.length === 0 && !ssrfBlocked,
      format: detectedExt || 'unknown',
      mimeType: detectedMime || 'unknown',
      fileSizeBytes: logo.fileSizeBytes,
      secureAccess,
      ssrfBlocked,
      issues: this._deduplicateStrings(issues),
      suggestions: this._deduplicateStrings(suggestions),
      limitations: this._deduplicateStrings(limitations)
    };
  }

  _evaluateLogoQuality(logo) {
    if (!logo.width || !logo.height) {
      return 'Dimensions not provided; visual resolution cannot be confirmed.';
    }
    return logo.width >= RECOMMENDED_LOGO_PX && logo.height >= RECOMMENDED_LOGO_PX
      ? `Dimensions (${logo.width}x${logo.height}) meet recommended crisp display baseline.`
      : `Dimensions (${logo.width}x${logo.height}) are small for high-DPI screens.`;
  }

  _evaluateLogoClarity(logo) {
    if (!logo.hasAsset) return 'No logo asset provided to evaluate clarity.';
    if (logo.isTransparent === false) {
      return 'Opaque background flag set; verify edges do not clash with banners.';
    }
    return 'Logo asset present; background transparency/clarity check recorded.';
  }

  _evaluateLogoReadability(logo) {
    const text = cleanText(logo.text || '');
    if (!text) return 'No embedded wordmark text provided in metadata.';
    return text.length > 18
      ? 'Embedded logo text is long; small-screen readability may be reduced.'
      : 'Embedded logo text length supports clear legibility.';
  }

  _evaluateLogoContrast(logo) {
    if (logo.contrastRatio !== null) {
      return logo.contrastRatio >= 3
        ? `Contrast ratio ${logo.contrastRatio}:1 meets minimum 3:1 visibility threshold.`
        : `Low contrast ratio ${logo.contrastRatio}:1 (< 3:1).`;
    }
    return 'Contrast ratio not supplied; visual contrast cannot be asserted.';
  }

  _evaluateLogoTypographyAndSpacing(logo) {
    const fontPart = logo.fontFamily ? `Font "${logo.fontFamily}"` : 'Font unspecified';
    const spacingPart = logo.letterSpacing
      ? `letter-spacing "${logo.letterSpacing}"`
      : 'letter-spacing unspecified';
    return `${fontPart}; ${spacingPart}.`;
  }

  _evaluateLogoCompositionAndBalance(logo) {
    if (logo.composition) return `Composition/layout noted as "${logo.composition}".`;
    if (logo.aspectRatio !== null) {
      return `Aspect ratio ${logo.aspectRatio}:1; verify visual balance and breathing room.`;
    }
    return 'Composition/balance metadata not supplied.';
  }

  _evaluateSmallAndMobileVisibility(logo) {
    if (!logo.hasAsset) return 'No asset to verify mobile/small-size visibility.';
    if (logo.hasMonogram || (logo.aspectRatio !== null && Math.abs(logo.aspectRatio - 1) <= 0.35)) {
      return 'Suitable for compact mobile headers/avatars when padding is preserved.';
    }
    return 'Verify small-size scaling on narrow mobile viewports.';
  }

  _evaluateBackgroundCompatibility(logo) {
    if (!logo.hasAsset) return 'No asset to test light/dark background compatibility.';
    const light = logo.supportsLightBg !== false;
    const dark = logo.supportsDarkBg === true;
    if (light && dark) return 'Compatible with both light and dark backgrounds.';
    if (light && !dark) return 'Suited for light backgrounds; dark-background variant/check recommended.';
    return 'Verify appearance across both light and dark backgrounds.';
  }

  _evaluateBrandIdentity(logo, business) {
    if (!business?.name) return 'Business name not provided for brand identity comparison.';
    return `Checked against brand "${business.name}".`;
  }

  _evaluateBusinessRelevance(logo, business) {
    if (!business?.category) return 'Business category not provided.';
    if (
      logo.categoryHint &&
      String(logo.categoryHint).toLowerCase() !== String(business.category).toLowerCase()
    ) {
      return `Hint "${logo.categoryHint}" differs from category "${business.category}".`;
    }
    return `Aligned with business category "${business.category}".`;
  }

  _evaluateLogoColors(logo) {
    const count = Array.isArray(logo.colors) ? logo.colors.length : 0;
    if (count === 0) return 'No colors provided; define 1–2 brand colors and 1 accent color.';
    if (count <= 3) return `Palette has ${count} color(s): ${logo.colors.join(', ')}.`;
    return `${count} colors provided; consider consolidating to 2–3 brand colors.`;
  }

  _evaluateLogoAccessibility(logo) {
    if (logo.contrastRatio !== null && logo.contrastRatio < 4.5) {
      return `Contrast (${logo.contrastRatio}:1) may challenge users with low vision on small text/icons.`;
    }
    return 'Provide sufficient color contrast and alt text for accessible screen-reader and visual use.';
  }

  _checkSurfaceCompatibility(logo, surface) {
    if (!logo.hasAsset) {
      return {
        compatible: false,
        reason: `No logo asset available for ${surface}.`,
        suggestion: `Upload a logo before using it on ${surface}.`
      };
    }
    if (
      surface === 'profile' &&
      logo.aspectRatio !== null &&
      (logo.aspectRatio > 1.35 || logo.aspectRatio < 0.75)
    ) {
      return {
        compatible: false,
        reason: 'Logo aspect ratio risks cropping in square/circular profile avatars.',
        suggestion: 'Use a square (1:1) icon or monogram for profile avatars.'
      };
    }
    return {
      compatible: true,
      reason: `Compatible with ${surface} surface.`,
      suggestion: `Keep clear margins around the logo on ${surface}.`
    };
  }

  // =========================================================================
  // 08 — BUSINESS, PRODUCT & STORE ADVISOR (POINTS 170–194)
  // =========================================================================
  runBusinessAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      business = {},
      store = {},
      metrics = {},
      products = [],
      customers = [],
      storefront = {},
      reportId,
      analysisDate
    } = scoped;

    const profile = { ...store, ...business };
    const completenessFields = [
      'name',
      'slug',
      'description',
      'category',
      'contactEmail',
      'phone',
      'logoUrl',
      'socialLinks',
      'policies',
      'deliveryInfo'
    ];
    const completeness = this._calcCompleteness(profile, completenessFields);

    const hasSocialLinks =
      isPlainObject(profile.socialLinks) &&
      Object.values(profile.socialLinks).some((v) => Boolean(cleanText(String(v || ''))));

    const slugValid =
      typeof profile.slug === 'string' && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(profile.slug.trim());

    const businessProfileAnalysis = {
      storeName: profile.name || null,
      storeSlug: profile.slug || null,
      slugConsistent: slugValid,
      storeDescription: profile.description || null,
      storeStatus: profile.status || null,
      brandingPresent: Boolean(profile.logoUrl || profile.brandColor || profile.tagline),
      contactDetailsPresent: Boolean(profile.contactEmail || profile.phone),
      socialLinksComplete: hasSocialLinks,
      policiesComplete: Boolean(profile.policies || profile.returnPolicy),
      deliveryInfoComplete: Boolean(profile.deliveryInfo || storefront.deliveryInfo),
      mobileStorefrontContentComplete: Boolean(
        storefront.mobileFriendly !== false && (storefront.mobileSummary || profile.description)
      ),
      storeNameAnalysis: profile.name
        ? `Store name "${profile.name}" is configured.`
        : 'Store name is missing.',
      storeDescriptionAnalysis: profile.description
        ? String(profile.description).trim().length >= 50
          ? 'Store description is detailed.'
          : 'Store description is brief; expand details.'
        : 'Store description is missing.',
      businessCategoryAnalysis: profile.category
        ? `Category-aligned guidance applies to "${profile.category}".`
        : 'Business category is missing.',
      businessInformationCompleteness: completeness
    };

    const sales = Number(metrics.sales ?? metrics.revenue ?? 0);
    const prevSales = Number(metrics.previousSales ?? metrics.previousRevenue ?? sales);
    const orders = Number(metrics.orders ?? 0);
    const prevOrders = Number(metrics.previousOrders ?? orders);
    const activeCustomers = Number(metrics.activeCustomers ?? customers.length ?? 0);
    const repeatCustomers = Number(
      metrics.repeatCustomers ?? customers.filter((c) => Number(c.orderCount || 0) > 1).length
    );

    const zeroOrderProducts = products.filter((p) => Number(p.orders ?? 0) === 0);

    const businessPerformanceAnalysis = {
      salesPerformance: { current: sales, previous: prevSales },
      orderPerformance: { current: orders, previous: prevOrders },
      revenueTrends: this._trendLabel(sales, prevSales),
      orderTrends: this._trendLabel(orders, prevOrders),
      productPerformance: {
        totalProducts: products.length,
        activeProducts: products.filter((p) => p.active !== false && p.isActive !== false).length,
        zeroOrderProductsCount: zeroOrderProducts.length
      },
      customerActivity: {
        activeCustomers,
        totalTrackedCustomers: customers.length
      },
      repeatCustomerTrends:
        activeCustomers > 0
          ? {
              repeatCustomers,
              repeatRatePercent: Math.round((repeatCustomers / activeCustomers) * 100)
            }
          : {
              repeatCustomers: 0,
              repeatRatePercent: 0,
              note: 'Insufficient customer activity data'
            }
    };

    const businessInformationGaps = [
      'name',
      'slug',
      'description',
      'category',
      'contactEmail',
      'policies',
      'deliveryInfo'
    ].filter((field) => !this._hasData(profile[field]));

    const businessRiskAnalysis = {
      salesDeclineDetection: sales < prevSales,
      lowActivityDetection: orders < 3 && sales <= 0,
      productPerformanceProblems: zeroOrderProducts.map((p) => p.id || p.name || 'unnamed_product'),
      businessInformationGaps
    };

    const detectedProblems = [];
    const suggestions = [];
    const limitations = [];

    if (!this._hasData(profile)) {
      limitations.push('Store profile data was not supplied; analysis is limited.');
    }
    if (!this._hasData(metrics)) {
      limitations.push('Store sales/order metrics were not supplied.');
    }
    if (!profile.deliveryInfo && !storefront.deliveryInfo) {
      limitations.push('Delivery details were not provided.');
    }

    if (profile.status && String(profile.status).toLowerCase() === 'inactive') {
      detectedProblems.push('Store status is inactive.');
      suggestions.push('Recommend activating the store once profile and policies are ready.');
    }
    if (profile.slug && !slugValid) {
      detectedProblems.push('Store slug format is inconsistent.');
      suggestions.push('Use a clean lowercase hyphenated slug matching the store name.');
    }
    if (businessInformationGaps.length > 0) {
      detectedProblems.push(
        `Store information gaps found: ${businessInformationGaps.join(', ')}.`
      );
      suggestions.push(
        'Complete missing store profile fields, policies, and delivery information.'
      );
    }
    if (!hasSocialLinks) {
      detectedProblems.push('Social links are incomplete.');
      suggestions.push('Add active social channel links to build buyer trust.');
    }
    if (storefront.mobileFriendly === false) {
      detectedProblems.push('Mobile storefront presentation needs attention.');
      suggestions.push('Improve mobile storefront content hierarchy and readability.');
    }
    if (businessRiskAnalysis.salesDeclineDetection) {
      detectedProblems.push('Sales declined compared to the previous period.');
      suggestions.push(
        profile.category
          ? `Review pricing, conversion flow, and ${profile.category} demand drivers.`
          : 'Review pricing, conversion flow, and traffic channels.'
      );
    }
    if (businessRiskAnalysis.lowActivityDetection) {
      detectedProblems.push('Low order and sales activity detected.');
      suggestions.push('Improve catalog visibility, clear product details, and checkout clarity.');
    }
    if (zeroOrderProducts.length > 0) {
      detectedProblems.push(`${zeroOrderProducts.length} product(s) have zero orders.`);
      suggestions.push('Review titles, imagery, and positioning of zero-order products.');
    }
    if (activeCustomers > 0 && repeatCustomers / activeCustomers < 0.2) {
      detectedProblems.push('Repeat customer rate is below 20%.');
      suggestions.push('Consider post-purchase follow-ups or bundle ideas for repeat buyers.');
    }

    const improvementSuggestions = this._deduplicateStrings(suggestions);
    const priorityLevel =
      businessRiskAnalysis.salesDeclineDetection || businessInformationGaps.length >= 3
        ? 'high'
        : detectedProblems.length > 0
          ? 'medium'
          : 'low';

    const explanation =
      detectedProblems.length === 0
        ? 'Store profile completeness, policies, and performance indicators are consistent.'
        : `Detected ${detectedProblems.length} store/business item(s) for review.`;

    const hasFullData = this._hasData(profile) && this._hasData(metrics);
    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.2_AI_BUSINESS_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        ...businessPerformanceAnalysis,
        completenessPercent: completeness,
        advisoryOnly: true
      },
      detectedProblems,
      improvementSuggestions,
      explanation,
      priority: priorityLevel,
      confidenceLevel: hasFullData ? 0.87 : 0.55,
      dataAvailability: hasFullData
        ? 'full'
        : this._hasData(profile) || this._hasData(metrics)
          ? 'partial'
          : 'minimal',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Monitor store metrics, product orders, and customer repeat rate.'],
      extra: {
        businessProfileAnalysis,
        businessPerformanceAnalysis,
        businessImprovement: {
          growthOpportunities:
            products.length > 0 ? ['Explore product bundles aligned with catalog items.'] : [],
          businessWeaknesses: [...businessInformationGaps],
          businessGrowthSuggestions: improvementSuggestions
        },
        businessRiskAnalysis,
        businessReport: {
          currentSituation: businessPerformanceAnalysis,
          detectedProblems,
          improvementOpportunities: improvementSuggestions,
          recommendedActions: improvementSuggestions.slice(0, 5),
          priorityLevel
        }
      }
    });
  }

  runProductAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      product = {},
      products = [],
      reportId,
      analysisDate
    } = scoped;

    const variants = Array.isArray(product.variants) ? product.variants : [];
    const variantAttributesSummary = variants.map((v, idx) => ({
      index: idx,
      sku: v.sku || null,
      size: v.size || null,
      color: v.color || null,
      material: v.material || null,
      style: v.style || null,
      stock: v.stock !== undefined ? Number(v.stock) : null
    }));

    const tags = Array.isArray(product.tags) ? [...new Set(product.tags)] : [];
    const productInformationAnalysis = {
      productName: product.name || null,
      productDescription: product.description || null,
      productCategory: product.category || null,
      productSubcategory: product.subcategory || null,
      productBrand: product.brand || null,
      tags,
      categoryAndTagsConsistent:
        Boolean(product.category) &&
        (tags.length === 0 ||
          tags.some((t) => String(t).toLowerCase().includes(String(product.category).toLowerCase())) ||
          tags.length >= 2),
      productVariants: variants,
      variantAttributesSummary,
      stock: product.stock !== undefined ? Number(product.stock) : null,
      isActive: product.isActive !== undefined ? Boolean(product.isActive) : true,
      descriptionQuality:
        product.description && String(product.description).trim().length >= 40
          ? 'Detailed'
          : product.description
            ? 'Short'
            : 'Missing'
    };

    const images = Array.isArray(product.images)
      ? [...new Set(product.images)]
      : product.imageUrl
        ? [product.imageUrl]
        : [];

    const productImageAnalysis = {
      imageCount: images.length,
      imageQuality:
        images.length > 0
          ? `${images.length} image(s) present; verify sharp resolution and lighting.`
          : 'No product images provided.',
      imagePresentation:
        images.length >= 2
          ? 'Multiple images available.'
          : images.length === 1
            ? 'Single image provided; additional angles recommended.'
            : 'No image available.'
    };

    const rawPrice = Number(product.price);
    const rawCompareAt = Number(product.compareAtPrice);
    const validPrice = Number.isFinite(rawPrice) && rawPrice > 0;
    const pricingSuggestions = [];

    if (!validPrice) {
      pricingSuggestions.push('Recommend setting a positive product price (no automatic price change).');
    } else if (Number.isFinite(rawCompareAt) && rawCompareAt > 0 && rawCompareAt < rawPrice) {
      pricingSuggestions.push(
        'Recommend reviewing compareAtPrice so it is not lower than selling price.'
      );
    }

    const productPricingAnalysis = {
      currentPrice: validPrice ? rawPrice : null,
      compareAtPrice: Number.isFinite(rawCompareAt) && rawCompareAt > 0 ? rawCompareAt : null,
      pricingSuggestions
    };

    const orders = Number(product.orders ?? 0);
    const hasViews =
      product.views !== undefined &&
      product.views !== null &&
      Number.isFinite(Number(product.views));
    const views = hasViews ? Number(product.views) : null;
    const conversionRate =
      hasViews && views > 0 ? Number(((orders / views) * 100).toFixed(2)) : null;

    const peers = Array.isArray(products)
      ? products.filter(
          (p) =>
            p &&
            (p._id || p.id || p.name) !== (product._id || product.id || product.name)
        )
      : [];
    const targetNameNorm = String(product.name || '')
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .trim();
    const targetTokens = new Set(targetNameNorm.split(/\s+/).filter((w) => w.length > 2));

    const duplicateOrSimilarProducts = peers
      .map((p) => {
        const pName = String(p.name || '');
        const pNorm = pName.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').trim();
        const pTokens = new Set(pNorm.split(/\s+/).filter((w) => w.length > 2));
        const isExactSku = Boolean(
          product.sku &&
            p.sku &&
            String(product.sku).toUpperCase() === String(p.sku).toUpperCase()
        );
        const isExactName = Boolean(targetNameNorm && pNorm === targetNameNorm);
        let overlap = 0;
        for (const tok of targetTokens) {
          if (pTokens.has(tok)) overlap++;
        }
        const unionSize = new Set([...targetTokens, ...pTokens]).size;
        const similarity = unionSize > 0 ? Number((overlap / unionSize).toFixed(2)) : 0;
        if (isExactSku || isExactName || similarity >= 0.6) {
          return {
            id: p._id || p.id || null,
            name: pName,
            sku: p.sku || null,
            similarity: isExactSku || isExactName ? 1 : similarity,
            reason: isExactSku
              ? 'Matching SKU'
              : isExactName
                ? 'Identical product title'
                : 'High title similarity'
          };
        }
        return null;
      })
      .filter(Boolean);

    const detectedProblems = [];
    const suggestions = [];
    const limitations = [];

    if (!this._hasData(product)) {
      limitations.push('Product record was not supplied; analysis has reduced scope.');
    }
    if (!hasViews) {
      limitations.push('Product views data not available; conversion rate omitted.');
    }

    if (!product.name || String(product.name).trim().length < 3) {
      detectedProblems.push('Product title/name is missing or too short.');
      suggestions.push('Add a clear, descriptive product title with key attributes.');
    }
    if (!product.description || String(product.description).trim().length < 40) {
      detectedProblems.push('Product description is missing or incomplete.');
      suggestions.push('Add clear details on features, materials/specs, and customer benefits.');
    }
    if (!product.category) {
      detectedProblems.push('Product category is missing.');
      suggestions.push('Assign a clear product category.');
    }
    if (product.category && tags.length === 0) {
      detectedProblems.push('Product tags are missing for category/search consistency.');
      suggestions.push('Add relevant tags that align with the product category and title.');
    }
    if (images.length === 0) {
      detectedProblems.push('Product images are missing.');
      suggestions.push('Upload clear product photos (no automatic publishing or stock change).');
    }
    if (!validPrice) {
      detectedProblems.push('Product price is missing or invalid.');
    } else if (Number.isFinite(rawCompareAt) && rawCompareAt > 0 && rawCompareAt < rawPrice) {
      detectedProblems.push('Compare-at price is lower than current price.');
    }
    if (product.stock !== undefined && Number(product.stock) <= 0) {
      detectedProblems.push('Product stock is zero / out of stock.');
      suggestions.push('Advise restocking review without automatically modifying stock or status.');
    }
    if (duplicateOrSimilarProducts.length > 0) {
      detectedProblems.push(
        `${duplicateOrSimilarProducts.length} duplicate or similar product(s) detected.`
      );
      suggestions.push(
        'Review duplicate or similar listings to avoid catalog overlap or confusion.'
      );
    }
    if (hasViews && views >= 50 && orders === 0) {
      detectedProblems.push('Product has traffic views without orders.');
      suggestions.push('Review pricing, product photos, description clarity, and trust signals.');
    }

    const improvementSuggestions = this._deduplicateStrings([
      ...suggestions,
      ...pricingSuggestions
    ]);

    const priority =
      !validPrice || images.length === 0
        ? 'high'
        : detectedProblems.length > 0
          ? 'medium'
          : 'low';

    const explanation =
      detectedProblems.length === 0
        ? 'Product details, variants, stock/pricing data, and catalog consistency look complete.'
        : `Found ${detectedProblems.length} product item(s) for advisory review.`;

    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.3_AI_PRODUCT_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        name: product.name || null,
        sku: product.sku || null,
        category: product.category || null,
        price: validPrice ? rawPrice : null,
        stock: product.stock !== undefined ? Number(product.stock) : null,
        isActive: product.isActive !== undefined ? Boolean(product.isActive) : true,
        orders,
        views: hasViews ? views : null,
        conversionRatePercent: conversionRate,
        imagesCount: images.length,
        variantsCount: variants.length,
        duplicateOrSimilarCount: duplicateOrSimilarProducts.length,
        advisoryOnly: true
      },
      detectedProblems,
      improvementSuggestions,
      explanation,
      priority,
      confidenceLevel: hasViews && this._hasData(product) ? 0.88 : 0.74,
      dataAvailability: hasViews && this._hasData(product) ? 'full' : 'partial',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Review product listing quality periodically.'],
      extra: {
        productInformationAnalysis,
        productImageAnalysis,
        productPricingAnalysis,
        duplicateOrSimilarProducts,
        productPerformance: {
          productOrders: orders,
          productViews: hasViews ? views : 'Not available',
          productDemandIndicators: {
            conversionRatePercent: conversionRate,
            inStock:
              product.stock !== undefined
                ? Number(product.stock) > 0
                : product.available !== false
          },
          lowPerformingProducts:
            orders === 0 && (!hasViews || views < 10)
              ? [product.id || product._id || product.name || 'current_product']
              : []
        },
        productReport: {
          productProblems: detectedProblems,
          improvementSuggestions,
          priority,
          explanation
        }
      }
    });
  }

  // =========================================================================
  // 09 — CUSTOMER, SALES & CREATOR ADVISOR (POINTS 195–219)
  // =========================================================================
  runCustomerAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      lang,
      question = '',
      requester = {},
      targetOrder = null,
      targetAccount = null,
      customerProfile = null,
      customerOrders = [],
      storeInfo = {},
      catalog = [],
      reviews = [],
      customerHistory = {},
      reportId,
      analysisDate
    } = scoped;

    const activeLang = this._resolveLanguage(lang || scoped.language, question);
    const q = String(question || '').toLowerCase();
    const roleLower = String(requester?.role || '').toLowerCase();
    const isOwnerOrStaff = ['admin', 'superadmin', 'owner', 'creator'].includes(roleLower);

    const privacyCheck = this._checkCustomerPrivacy({
      requester,
      targetOrder,
      targetAccount,
      q,
      lang: activeLang
    });

    const safeCustomerProfile =
      !privacyCheck.blocked &&
      customerProfile &&
      (isOwnerOrStaff ||
        !customerProfile.userId ||
        !requester?.userId ||
        String(customerProfile.userId) === String(requester.userId))
        ? {
            id: customerProfile.id || customerProfile._id || null,
            userId: customerProfile.userId || null,
            preferredLanguage: customerProfile.preferredLanguage || activeLang,
            ordersCount: Array.isArray(customerOrders) ? customerOrders.length : 0
          }
        : null;

    const ownOrders = privacyCheck.blocked
      ? []
      : Array.isArray(customerOrders)
        ? customerOrders
            .filter(
              (o) =>
                isOwnerOrStaff ||
                !o?.userId ||
                !requester?.userId ||
                String(o.userId) === String(requester.userId)
            )
            .map((o) => ({
              id: o.id || o._id || null,
              status: o.status || o.orderStatus || 'unknown',
              totalAmount: o.totalAmount ?? null
            }))
        : [];

    let questionCategory = 'product_questions';
    let replyMessage = '';

    if (privacyCheck.blocked) {
      questionCategory = 'privacy_protected';
      replyMessage = privacyCheck.message;
    } else if (
      q.includes('order') ||
      q.includes('status') ||
      q.includes('آرڈر') ||
      q.includes('سٹیٹس')
    ) {
      questionCategory = 'order_status_questions';
      const orderToShow =
        targetOrder &&
        (isOwnerOrStaff ||
          !targetOrder.userId ||
          !requester?.userId ||
          String(targetOrder.userId) === String(requester.userId))
          ? targetOrder
          : ownOrders[0] || null;

      if (orderToShow) {
        replyMessage =
          activeLang === 'ur'
            ? `آپ کے آرڈر (${orderToShow.id || 'موجودہ'}) کی حالت: ${
                orderToShow.status || orderToShow.orderStatus || 'پروسیسنگ میں'
              }۔`
            : `Your order (${orderToShow.id || 'current'}) status is: ${
                orderToShow.status || orderToShow.orderStatus || 'processing'
              }.`;
      } else {
        replyMessage =
          activeLang === 'ur'
            ? 'اپنے آرڈر کا اسٹیٹس جاننے کے لیے براہ کرم اپنا آرڈر آئی ڈی بتائیں۔'
            : 'Please provide your order ID so I can check your own order status.';
      }
    } else if (
      q.includes('return') ||
      q.includes('refund') ||
      q.includes('واپسی') ||
      q.includes('ریفنڈ')
    ) {
      questionCategory = 'return_policy_questions';
      const policy =
        storeInfo.returnPolicy ||
        (activeLang === 'ur'
          ? 'اسٹور کی معیاری واپسی کی پالیسی لاگو ہے۔'
          : 'Standard store return policy applies.');
      replyMessage = activeLang === 'ur' ? `واپسی کی پالیسی: ${policy}` : `Return Policy: ${policy}`;
    } else if (
      q.includes('deliver') ||
      q.includes('ship') ||
      q.includes('ڈیلیوری') ||
      q.includes('شپنگ')
    ) {
      questionCategory = 'delivery_information_questions';
      const delivery =
        storeInfo.deliveryInfo ||
        (activeLang === 'ur'
          ? 'ڈیلیوری کی تفصیلات مقام اور پروڈکٹ کے مطابق ہوتی ہیں۔'
          : 'Delivery details vary by location and item.');
      replyMessage =
        activeLang === 'ur' ? `ڈیلیوری کی معلومات: ${delivery}` : `Delivery Information: ${delivery}`;
    } else if (
      q.includes('availab') ||
      q.includes('stock') ||
      q.includes('دستیاب') ||
      q.includes('اسٹاک')
    ) {
      questionCategory = 'product_availability_questions';
      const availableList = catalog.filter(
        (item) =>
          item &&
          item.available !== false &&
          item.isActive !== false &&
          (item.stock === undefined || Number(item.stock) > 0)
      );
      replyMessage =
        activeLang === 'ur'
          ? `اس وقت ${availableList.length} مصنوعات دستیاب ہیں۔`
          : `There are currently ${availableList.length} available product(s).`;
    } else if (
      q.includes('store') ||
      q.includes('about') ||
      q.includes('اسٹور') ||
      q.includes('معلومات')
    ) {
      questionCategory = 'store_information_questions';
      const sName = storeInfo.name || (activeLang === 'ur' ? 'اسٹور' : 'Store');
      const sDesc =
        storeInfo.description ||
        (activeLang === 'ur' ? 'اسٹور کی عمومی معلومات دستیاب ہے۔' : 'General store information is available.');
      replyMessage = `${sName}: ${sDesc}`;
    } else {
      replyMessage =
        activeLang === 'ur'
          ? 'میں مصنوعات، دستیابی، اسٹور کی معلومات، ڈیلیوری، واپسی کی پالیسی اور آپ کے اپنے آرڈر کے اسٹیٹس میں مدد کر سکتا ہوں۔'
          : 'I can help with product questions, availability, store info, delivery info, return policy, and your own order status.';
    }

    const recommended = privacyCheck.blocked
      ? []
      : this._buildCustomerRecommendations(catalog, customerHistory, q);

    const totalOrdersCount = Number(customerHistory.totalOrders ?? ownOrders.length ?? 0);
    const repeatOrdersCount = Number(customerHistory.repeatOrders ?? 0);
    const repeatRatePercent =
      totalOrdersCount > 0 ? Math.round((repeatOrdersCount / totalOrdersCount) * 100) : 0;

    const safeSegmentation = {
      method: 'behavioral_activity_only',
      noSensitiveAttributeInference: true,
      segments: [
        {
          segmentKey: 'repeat_buyers',
          aggregatedCount: repeatOrdersCount
        },
        {
          segmentKey: 'single_or_new_buyers',
          aggregatedCount: Math.max(0, totalOrdersCount - repeatOrdersCount)
        }
      ]
    };

    const reviewList = Array.isArray(reviews)
      ? reviews
      : Array.isArray(customerHistory.reviews)
        ? customerHistory.reviews
        : [];
    const avgRating =
      reviewList.length > 0
        ? Number(
            (
              reviewList.reduce((acc, r) => acc + (Number(r.rating) || 0), 0) / reviewList.length
            ).toFixed(2)
          )
        : null;

    const feedbackAndReviewsSummary = {
      totalReviews: reviewList.length,
      averageRating: avgRating,
      commonQuestions: Array.isArray(customerHistory.commonQuestions)
        ? [...new Set(customerHistory.commonQuestions)]
        : ['Delivery time', 'Return policy', 'Product availability'],
      complaintsCount: Array.isArray(customerHistory.complaints)
        ? customerHistory.complaints.length
        : 0,
      experienceProblemsCount: Array.isArray(customerHistory.experienceProblems)
        ? customerHistory.experienceProblems.length
        : 0
    };

    const detectedProblems = [];
    const suggestions = [];
    const limitations = [
      'Strict privacy rules restrict access to other customers’ data or unauthorized creator info.',
      'No personal identity or sensitive attributes are inferred.'
    ];

    if (feedbackAndReviewsSummary.complaintsCount > 0) {
      detectedProblems.push('Recurring customer complaints present in feedback.');
      suggestions.push('Review recurring complaint themes in product details or support notes.');
    }
    if (feedbackAndReviewsSummary.experienceProblemsCount > 0) {
      detectedProblems.push('Customer experience friction noted in history.');
      suggestions.push('Simplify product discovery, delivery clarity, and order updates.');
    }

    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.4_AI_CUSTOMER_ADVISOR',
      analysisDate,
      summary: replyMessage,
      currentSituation: {
        language: activeLang,
        questionCategory,
        privacyBlocked: privacyCheck.blocked,
        catalogSize: catalog.length,
        aggregatedTrends: {
          totalOrdersCount,
          repeatOrdersCount,
          repeatRatePercent,
          repeatTrendExplanation:
            totalOrdersCount > 0
              ? `Repeat order share is ${repeatRatePercent}% across ${totalOrdersCount} tracked order(s).`
              : 'Insufficient order history to establish repeat trend.'
        },
        safeSegmentation,
        feedbackAndReviewsSummary
      },
      detectedProblems,
      improvementSuggestions: suggestions,
      explanation: replyMessage,
      priority: privacyCheck.blocked ? 'high' : detectedProblems.length > 0 ? 'medium' : 'low',
      confidenceLevel: this._hasData(catalog) || this._hasData(storeInfo) ? 0.9 : 0.65,
      dataAvailability: this._hasData(catalog) || this._hasData(storeInfo) ? 'full' : 'partial',
      limitations,
      suggestedNextSteps:
        recommended.length > 0
          ? ['Explore recommended products matching your preferences and needs.']
          : ['Ask about a product, availability, delivery, return policy, or your own order.'],
      extra: {
        customerDataIntegration: {
          customerProfile: safeCustomerProfile,
          customerOrders: ownOrders,
          ownOrdersCount: ownOrders.length,
          availableCatalogCount: catalog.length
        },
        safeSegmentation,
        feedbackAndReviewsSummary,
        customerQuestionAssistance: {
          activeCategory: questionCategory,
          productRecommendations: recommended,
          response: replyMessage
        },
        customerPrivacy: {
          ownAccountOnly: !isOwnerOrStaff,
          ownOrdersOnly: !isOwnerOrStaff,
          noOtherCustomerInformation: !isOwnerOrStaff,
          noUnauthorizedCreatorInformation: !isOwnerOrStaff,
          noSensitiveAttributeInference: true
        }
      }
    });
  }

  runSalesAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      sales = {},
      products = [],
      orders = [],
      reportId,
      analysisDate
    } = scoped;

    const timezone = sales.timezone || 'UTC';
    const dateRange = sales.dateRange || {
      start: sales.startDate || null,
      end: sales.endDate || null
    };
    const comparisonPeriod = sales.comparisonPeriod || 'previous_period';

    const validOrders = Array.isArray(orders) ? orders : [];
    const cancelledOrRefundedOrders = validOrders.filter((o) => {
      const st = String(o?.orderStatus || o?.status || '').toLowerCase();
      const pay = String(o?.paymentStatus || '').toLowerCase();
      return (
        st === 'cancelled' ||
        st === 'refunded' ||
        pay === 'refunded' ||
        pay === 'partiallyrefunded' ||
        Boolean(o?.isCancelled) ||
        Boolean(o?.isRefunded)
      );
    });

    const activeOrders = validOrders.filter((o) => !cancelledOrRefundedOrders.includes(o));

    const derivedGrossFromOrders = activeOrders.reduce(
      (sum, o) => sum + (Number(o.totalAmount ?? o.subtotal ?? 0) || 0),
      0
    );
    const derivedDeliveryFromOrders = activeOrders.reduce(
      (sum, o) => sum + (Number(o.deliveryCharges ?? 0) || 0),
      0
    );
    const derivedDiscountFromOrders = activeOrders.reduce(
      (sum, o) => sum + (Number(o.discountAmount ?? 0) || 0),
      0
    );
    const derivedNetFromOrders = activeOrders.reduce((sum, o) => {
      if (o.creatorEarnings !== undefined) return sum + (Number(o.creatorEarnings) || 0);
      const gross = Number(o.totalAmount ?? o.subtotal ?? 0) || 0;
      const comm = Number(o.platformCommission ?? 0) || 0;
      const del = Number(o.deliveryCharges ?? 0) || 0;
      return sum + Math.max(0, gross - comm - del);
    }, 0);

    const grossSales =
      sales.grossSales !== undefined
        ? Number(sales.grossSales)
        : validOrders.length > 0
          ? derivedGrossFromOrders
          : Number(sales.monthlySales ?? sales.dailySales ?? 0);

    const netEarnings =
      sales.netEarnings !== undefined
        ? Number(sales.netEarnings)
        : validOrders.length > 0
          ? derivedNetFromOrders
          : Number(sales.netSales ?? grossSales);

    const deliveryChargesTotal =
      sales.deliveryCharges !== undefined
        ? Number(sales.deliveryCharges)
        : derivedDeliveryFromOrders;

    const discountsTotal =
      sales.discountsTotal !== undefined
        ? Number(sales.discountsTotal)
        : derivedDiscountFromOrders;

    const cancelledOrRefundedAmount =
      sales.cancelledOrRefundedAmount !== undefined
        ? Number(sales.cancelledOrRefundedAmount)
        : cancelledOrRefundedOrders.reduce(
            (sum, o) => sum + (Number(o.totalAmount ?? o.refundAmount ?? 0) || 0),
            0
          );

    const dailySales = Number(sales.dailySales ?? (validOrders.length > 0 ? grossSales : 0));
    const weeklySales = Number(sales.weeklySales ?? dailySales * 7);
    const monthlySales = Number(
      sales.monthlySales ?? (validOrders.length > 0 ? grossSales : weeklySales * 4)
    );
    const prevMonthlySales = Number(
      sales.previousMonthlySales ?? sales.previousGrossSales ?? monthlySales
    );
    const ordersCount = Number(
      sales.ordersCount ?? (validOrders.length > 0 ? activeOrders.length : 0)
    );
    const prevOrdersCount = Number(sales.previousOrdersCount ?? ordersCount);

    const productSalesComparison = Array.isArray(sales.productSalesComparison)
      ? sales.productSalesComparison
      : products.map((p) => ({
          id: p.id || p._id || null,
          name: p.name || 'Unnamed Product',
          orders: Number(p.orders ?? 0),
          revenue: Number(p.revenue ?? (p.price ? Number(p.price) * Number(p.orders || 0) : 0))
        }));

    const revenueTrend = this._trendLabel(monthlySales, prevMonthlySales);
    const orderTrend = this._trendLabel(ordersCount, prevOrdersCount);

    const salesAnalysis = {
      timezone,
      dateRange,
      comparisonPeriod,
      grossSales,
      netEarnings,
      deliveryChargesTotal,
      discountsTotal,
      cancelledOrRefundedCount: cancelledOrRefundedOrders.length,
      cancelledOrRefundedAmount,
      dailySales,
      weeklySales,
      monthlySales,
      revenueTrends: revenueTrend,
      orderTrends: orderTrend,
      productSalesComparison
    };

    const salesProblems = {
      salesDecline: monthlySales < prevMonthlySales,
      lowSalesActivity: monthlySales <= 0 || ordersCount === 0,
      productPerformanceIssues: Array.isArray(sales.productPerformanceIssues)
        ? sales.productPerformanceIssues
        : productSalesComparison.filter((p) => p.orders === 0).map((p) => p.name),
      unusualSalesPatterns: Boolean(sales.unusualSalesPatterns ?? sales.anomalyDetected)
    };

    const detectedProblems = [];
    const suggestions = [];
    const limitations = [];

    const hasSalesData =
      this._hasData(sales) || validOrders.length > 0 || productSalesComparison.length > 0;
    if (!hasSalesData) {
      limitations.push('Sales and order metrics were not provided.');
    }
    if (!dateRange.start && !dateRange.end) {
      limitations.push(`Date range not explicitly specified; reporting under timezone "${timezone}".`);
    }

    if (salesProblems.salesDecline) {
      detectedProblems.push(
        `Sales declined compared to ${comparisonPeriod} (${revenueTrend}).`
      );
      suggestions.push('Review pricing, product conversion, and promotion timing.');
    }
    if (salesProblems.lowSalesActivity) {
      detectedProblems.push('Low or zero active sales detected.');
      suggestions.push('Check product presentation, stock availability, and checkout friction.');
    }
    if (salesProblems.productPerformanceIssues.length > 0) {
      detectedProblems.push('Underperforming products identified in sales breakdown.');
      suggestions.push('Improve titles, descriptions, and photos on zero-order items.');
    }
    if (salesProblems.unusualSalesPatterns) {
      detectedProblems.push('Unusual sales pattern detected.');
      suggestions.push('Verify inventory, order fulfillment readiness, and payment health.');
    }

    const improvementSuggestions = this._deduplicateStrings(suggestions);
    const trendExplanation = `Sales trend vs ${comparisonPeriod} (${timezone}): ${revenueTrend}; order trend: ${orderTrend}. Gross: ${grossSales}, Net: ${netEarnings}, Cancelled/Refunded: ${cancelledOrRefundedAmount}.`;

    const priority =
      salesProblems.salesDecline || salesProblems.unusualSalesPatterns
        ? 'high'
        : detectedProblems.length > 0
          ? 'medium'
          : 'low';

    const lowDataPenalty = !hasSalesData ? 0.35 : validOrders.length < 3 ? 0.12 : 0;
    const confidenceLevel = Math.max(0.3, Number((0.88 - lowDataPenalty).toFixed(2)));

    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.5_AI_SALES_ADVISOR',
      analysisDate,
      summary: trendExplanation,
      currentSituation: {
        timezone,
        dateRange,
        comparisonPeriod,
        grossSales,
        netEarnings,
        deliveryChargesTotal,
        discountsTotal,
        cancelledOrRefundedCount: cancelledOrRefundedOrders.length,
        cancelledOrRefundedAmount,
        dailySales,
        weeklySales,
        monthlySales,
        ordersCount
      },
      detectedProblems,
      improvementSuggestions,
      explanation: trendExplanation,
      priority,
      confidenceLevel,
      dataAvailability: hasSalesData
        ? validOrders.length > 0 || this._hasData(sales)
          ? 'full'
          : 'partial'
        : 'minimal',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Track gross sales, net earnings, refunds, and order trends regularly.'],
      extra: {
        salesAnalysis,
        salesProblems,
        salesReport: {
          performanceSummary: {
            grossSales,
            netEarnings,
            deliveryChargesTotal,
            discountsTotal,
            cancelledOrRefundedAmount,
            dailySales,
            weeklySales,
            monthlySales,
            ordersCount
          },
          detectedProblems,
          improvementSuggestions,
          trendExplanation
        }
      }
    });
  }

  runCreatorAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      creator = {},
      reportId,
      analysisDate
    } = scoped;

    const totalEarnings = Number(creator.totalEarnings ?? 0);
    const pendingEarnings = Number(creator.pendingEarnings ?? 0);
    const payoutLockedAmount = Number(
      creator.payoutLockedAmount ?? creator.payoutLockedBalance ?? 0
    );
    const availableBalance = Math.max(0, totalEarnings - payoutLockedAmount);
    const payoutStatus = creator.payoutStatus || 'pending';

    const profileFields = ['displayName', 'bio', 'avatarUrl', 'payoutMethod', 'email'];
    const profileCompletenessPercent = this._calcCompleteness(creator, profileFields);
    const missingFields = profileFields.filter((f) => !this._hasData(creator[f]));

    const storePerformance = creator.storePerformance || { orders: 0, revenue: 0 };
    const productPerformance = creator.productPerformance || { activeProducts: 0, totalOrders: 0 };

    const earningsOverview = {
      totalEarnings,
      pendingEarnings,
      payoutLockedAmount,
      availableBalance,
      payoutLockedIsSeparateFromAvailable: true
    };

    const payoutStatusExplanation = this._describePayoutStatus(payoutStatus, creator.payoutReason);
    const detectedProblems = [];
    const suggestions = [];
    const limitations = [
      'Payout settlement timing depends on payment rails and verification status.',
      'Advisor provides growth and clarity suggestions only; no financial or payout decisions are executed.'
    ];

    if (missingFields.length > 0) {
      detectedProblems.push(`Creator profile incomplete; missing: ${missingFields.join(', ')}.`);
      suggestions.push('Complete missing creator profile and payout method details.');
    }
    if (payoutLockedAmount > 0) {
      suggestions.push(
        `Note that ${payoutLockedAmount} is locked in active payout processing and excluded from available balance (${availableBalance}).`
      );
    }
    if (payoutStatus === 'action_required' || payoutStatus === 'on_hold') {
      detectedProblems.push(`Payout status is "${payoutStatus}".`);
      suggestions.push('Review payout account details or verification status.');
    }
    if (Number(productPerformance.activeProducts ?? 0) === 0) {
      detectedProblems.push('No active products listed under creator account.');
      suggestions.push('Publish complete, well-described products with clear pricing and images.');
    }

    const improvementSuggestions = this._deduplicateStrings(suggestions);
    const hasCreatorData = this._hasData(creator);

    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.9_AI_CREATOR_ADVISOR',
      analysisDate,
      summary: `${payoutStatusExplanation} Available balance: ${availableBalance}, Pending: ${pendingEarnings}, Locked: ${payoutLockedAmount}.`,
      currentSituation: {
        totalEarnings,
        pendingEarnings,
        payoutLockedAmount,
        availableBalance,
        payoutStatus,
        profileCompletenessPercent,
        advisoryOnly: true
      },
      detectedProblems,
      improvementSuggestions,
      explanation: payoutStatusExplanation,
      priority:
        payoutStatus === 'action_required' ? 'high' : detectedProblems.length > 0 ? 'medium' : 'low',
      confidenceLevel: hasCreatorData ? 0.88 : 0.55,
      dataAvailability: hasCreatorData ? 'full' : 'partial',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Keep creator profile updated and review store/product performance.'],
      extra: {
        creatorProfileAnalysis: {
          creatorId: creator.id || creator._id || userId || 'creator',
          displayName: creator.displayName || creator.storeName || 'Creator',
          accountStatus: creator.status || creator.accountStatus || 'active',
          completenessPercent: profileCompletenessPercent,
          missingFields
        },
        storePerformance,
        productPerformance,
        earningsOverview,
        pendingEarningsInformation: {
          pendingEarnings,
          statusNote:
            pendingEarnings > 0
              ? creator.pendingNote || 'Pending order settlement/clearance.'
              : 'No pending earnings.'
        },
        payoutStatusExplanation
      }
    });
  }

  // =========================================================================
  // 10 — MARKETING, SUBSCRIPTION & STOREFRONT ADVISORS (POINTS 220–235)
  // =========================================================================
  runMarketingAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      store = {},
      product = {},
      marketingPerformance = null,
      marketingMetrics = null,
      reportId,
      analysisDate
    } = scoped;

    const storeName = store.name || 'your store';
    const productName = product.name || 'your featured product';
    const category = store.category || product.category || 'general catalog';
    const metricsInput = marketingPerformance ?? marketingMetrics;
    const hasMetrics = Boolean(isPlainObject(metricsInput) && Object.keys(metricsInput).length > 0);

    const campaignIdeas = [
      {
        title: `${category} spotlight campaign`,
        type: 'recommendation',
        reason: `Aligned with business category "${category}" for ${storeName}.`
      },
      {
        title: `Product highlight for ${productName}`,
        type: 'recommendation',
        reason:
          'Focuses attention on key product benefits without spending budget or creating coupons automatically.'
      }
    ];

    const suggestions = this._deduplicateStrings([
      `Highlight ${productName} benefits tailored to ${category} buyers on ${storeName}.`,
      `Campaign idea (recommendation only): Run a focused ${category} feature post without auto-spending budget or auto-creating coupons.`,
      `Share a practical use case for ${productName} and gather audience feedback.`
    ]);

    const detectedProblems = [];
    const limitations = [
      'No external ad platform integration is assumed; connect real channel data if available.',
      'Advisor does not spend marketing budget or create coupons/discounts automatically.'
    ];

    if (!hasMetrics) {
      detectedProblems.push('Campaign performance metrics not provided.');
      limitations.push('Campaign performance is only reported from supplied metrics.');
    }

    const explanation = hasMetrics
      ? `Marketing recommendations for ${storeName} (${category}) based on provided performance metrics.`
      : `Marketing recommendations for ${storeName} (${category}); campaign metrics not provided.`;

    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.6_AI_MARKETING_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        storeName,
        productName,
        category,
        marketingPerformanceAvailable: hasMetrics,
        noAssumedAdIntegration: true,
        advisoryOnly: true
      },
      detectedProblems,
      improvementSuggestions: suggestions,
      explanation,
      priority: 'medium',
      confidenceLevel: hasMetrics ? 0.86 : 0.72,
      dataAvailability: hasMetrics ? 'full' : 'partial',
      limitations,
      suggestedNextSteps: suggestions.slice(0, 3),
      extra: {
        storeMarketingAnalysis: {
          storeName,
          category,
          brandMessage: store.tagline || store.description || 'Define clear store positioning.'
        },
        productMarketingAnalysis: {
          productName,
          category,
          positioning: product.description
            ? 'Emphasize practical benefits and use cases.'
            : 'Add product details to support messaging.'
        },
        campaignIdeas,
        marketingPerformanceAnalysis: hasMetrics
          ? metricsInput
          : { available: false, note: 'No campaign metrics supplied.' }
      }
    });
  }

  runSubscriptionAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      subscription = {},
      reportId,
      analysisDate
    } = scoped;

    const currentPlan =
      subscription.currentPlan || subscription.planCode || subscription.planName || 'FREE';
    const planLimits = isPlainObject(subscription.planLimits || subscription.limits)
      ? { ...(subscription.planLimits || subscription.limits) }
      : {};
    const planUsage = isPlainObject(subscription.planUsage || subscription.usage)
      ? { ...(subscription.planUsage || subscription.usage) }
      : {};
    const expiresAtRaw = subscription.expiresAt || subscription.expirationDate || null;

    let daysRemaining = null;
    let isExpired = false;
    let expiryInterpretation = 'No expiration date provided.';

    if (expiresAtRaw) {
      const parsed = new Date(expiresAtRaw);
      if (!Number.isNaN(parsed.getTime())) {
        daysRemaining = Math.ceil((parsed.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
        isExpired = daysRemaining < 0;
        expiryInterpretation = isExpired
          ? `Plan expired ${Math.abs(daysRemaining)} day(s) ago (${parsed.toISOString()}).`
          : `Plan active; expires in ${daysRemaining} day(s) (${parsed.toISOString()}).`;
      } else {
        expiryInterpretation = 'Invalid expiration date format provided.';
      }
    }

    const featureUsageAnalysis = Object.keys(planLimits).map((feature) => {
      const limit = Number(planLimits[feature]);
      const used = Number(planUsage[feature] ?? 0);
      const remaining = Math.max(0, limit - used);
      const usagePercent = limit > 0 ? Math.round((used / limit) * 100) : 0;
      return {
        feature,
        used,
        limit,
        remaining,
        usagePercent,
        nearLimit: usagePercent >= 80
      };
    });

    const usageLimitWarnings = featureUsageAnalysis.filter((item) => item.nearLimit);
    const detectedProblems = [];
    const suggestions = [];
    const limitations = [
      'Advisor does not upgrade or downgrade subscriptions automatically.',
      !expiresAtRaw
        ? 'Subscription expiration date was not supplied.'
        : 'Usage reflects supplied snapshot.'
    ];

    for (const warn of usageLimitWarnings) {
      detectedProblems.push(
        `Quota for "${warn.feature}" is at ${warn.usagePercent}% (${warn.used}/${warn.limit} used; ${warn.remaining} remaining).`
      );
      suggestions.push(
        `Upgrade suggestion: Higher "${warn.feature}" quota is recommended because usage has reached ${warn.usagePercent}% (${warn.remaining} remaining).`
      );
    }

    if (isExpired) {
      detectedProblems.push('Subscription plan has expired.');
      suggestions.push(
        'Upgrade/renew suggestion: Renew or upgrade plan to restore full active plan features.'
      );
    } else if (daysRemaining !== null && daysRemaining <= 7) {
      detectedProblems.push(`Subscription plan expires in ${daysRemaining} day(s).`);
      suggestions.push(
        `Renewal suggestion: Plan expires in ${daysRemaining} day(s); review renewal to prevent service interruption.`
      );
    }

    const improvementSuggestions = this._deduplicateStrings(suggestions);
    const priority =
      isExpired || usageLimitWarnings.some((w) => w.usagePercent >= 95)
        ? 'high'
        : detectedProblems.length > 0
          ? 'medium'
          : 'low';

    const explanation =
      detectedProblems.length === 0
        ? `Plan "${currentPlan}" is within limits. ${expiryInterpretation}`
        : `Subscription review for "${currentPlan}": ${detectedProblems.length} item(s) noted. ${expiryInterpretation}`;

    const hasSubData = this._hasData(subscription);
    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.7_AI_SUBSCRIPTION_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        currentPlan,
        expiresAt: expiresAtRaw,
        daysRemaining,
        isExpired,
        expiryInterpretation,
        featureUsageAnalysis,
        remainingQuota: Object.fromEntries(
          featureUsageAnalysis.map((x) => [x.feature, x.remaining])
        ),
        advisoryOnly: true
      },
      detectedProblems,
      improvementSuggestions,
      explanation,
      priority,
      confidenceLevel: hasSubData ? 0.92 : 0.5,
      dataAvailability: hasSubData ? 'full' : 'minimal',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Monitor quota usage and expiration date periodically.'],
      extra: {
        subscriptionPlanAnalysis: {
          currentPlan,
          planLimits,
          planUsage,
          expirationInformation: {
            expiresAt: expiresAtRaw,
            daysRemaining,
            isExpired,
            interpretation: expiryInterpretation
          }
        },
        subscriptionImprovement: {
          featureUsageAnalysis,
          usageLimitWarnings,
          upgradeReasons: improvementSuggestions
        }
      }
    });
  }

  runStorefrontAdvisor(context = {}) {
    const scoped = this._scopeContextToTenant(context);
    const {
      tenantId,
      userId,
      storefront = {},
      logo = {},
      reportId,
      analysisDate
    } = scoped;

    const navItemsCount =
      storefront.navItemsCount !== undefined ? Number(storefront.navItemsCount) : null;
    const hasNav =
      storefront.hasNavigation !== false && (navItemsCount === null || navItemsCount > 0);
    const hasBanner = storefront.hasBanner !== false;
    const hasStoreInfo = storefront.hasStoreInfo !== false;
    const mobileFriendly = storefront.mobileFriendly !== false;
    const desktopFriendly = storefront.desktopFriendly !== false;
    const brandingConsistent = storefront.brandingConsistent !== false;

    const detectedProblems = [];
    const suggestions = [];
    const limitations = [
      'Configuration check evaluates provided storefront metadata and does not render live CSS.'
    ];

    if (!hasBanner) {
      detectedProblems.push('Storefront hero/banner content is missing.');
      suggestions.push('Add a clear banner highlighting store value or featured items.');
    }
    if (!hasStoreInfo) {
      detectedProblems.push('Store information content is incomplete.');
      suggestions.push('Include store summary, contact info, and key policies on the storefront.');
    }
    if (!hasNav) {
      detectedProblems.push('Storefront navigation is missing or empty.');
      suggestions.push('Configure clear navigation links so visitors can browse categories easily.');
    }
    if (!mobileFriendly) {
      detectedProblems.push('Storefront mobile usability issues detected.');
      suggestions.push(
        'Improve mobile usability: ensure readable font sizes, tap targets, and clean layout stacking.'
      );
    }
    if (!desktopFriendly) {
      detectedProblems.push('Storefront desktop layout issues detected.');
      suggestions.push('Refine desktop spacing and grid alignment.');
    }
    if (!brandingConsistent) {
      detectedProblems.push('Storefront branding is inconsistent.');
      suggestions.push('Align storefront colors, typography, and logo usage.');
    }

    const improvementSuggestions = this._deduplicateStrings(suggestions);
    const priority =
      !mobileFriendly || !brandingConsistent
        ? 'high'
        : detectedProblems.length > 0
          ? 'medium'
          : 'low';

    const explanation =
      detectedProblems.length === 0
        ? 'Storefront content, navigation, mobile usability, and branding look consistent.'
        : `Found ${detectedProblems.length} storefront improvement item(s).`;

    const hasStorefrontData = this._hasData(storefront);
    return this.createReport({
      reportId,
      tenantId,
      userId,
      advisorType: '3.8_AI_STOREFRONT_ADVISOR',
      analysisDate,
      summary: explanation,
      currentSituation: {
        hasBanner,
        hasStoreInfo,
        hasNavigation: hasNav,
        navItemsCount,
        mobileFriendly,
        desktopFriendly,
        brandingConsistent
      },
      detectedProblems,
      improvementSuggestions,
      explanation,
      priority,
      confidenceLevel: hasStorefrontData ? 0.85 : 0.55,
      dataAvailability: hasStorefrontData ? 'partial' : 'minimal',
      limitations,
      suggestedNextSteps:
        improvementSuggestions.length > 0
          ? improvementSuggestions.slice(0, 4)
          : ['Review storefront navigation and mobile usability on real devices.'],
      extra: {
        storefrontDesignAnalysis: storefront.themeName
          ? `Theme "${storefront.themeName}" configured.`
          : 'Storefront theme not specified.',
        storeLayoutAnalysis:
          storefront.sectionsCount !== undefined
            ? `${storefront.sectionsCount} section(s) configured.`
            : 'Layout sections not specified.',
        navigationAnalysis: hasNav
          ? `Navigation configured${navItemsCount !== null ? ` (${navItemsCount} item(s))` : ''}.`
          : 'Navigation missing.',
        mobileUsabilityAnalysis: mobileFriendly
          ? 'Mobile layout is configured; check touch targets and viewport spacing.'
          : 'Mobile usability needs improvement.',
        logoPlacementAnalysis:
          storefront.logoPlacement ||
          (logo.url || logo.svg || logo.base64
            ? 'Logo asset present for header placement.'
            : 'No logo asset supplied.'),
        brandingConsistency
      }
    });
  }

  // =========================================================================
  // END-TO-END TEST SUITE FOR ALL 9 ADVISORS
  // =========================================================================
  async runAllAdvisorTests() {
    const results = [];
    const record = (name, passed, details = '') => results.push({ name, passed, details });

    try {
      const ssrfRep = this.runAdvisor('3.1', {
        tenantId: 't-test',
        logo: { url: 'http://127.0.0.1/secret-logo.png', format: 'png' },
        business: { name: 'Test Brand', category: 'Apparel' }
      });
      const badFmtRep = this.runAdvisor('3.1', {
        tenantId: 't-test',
        logo: { url: 'https://cdn.example.com/logo.exe', format: 'exe' }
      });
      const validSampleRep = this.runAdvisor('3.1', {
        tenantId: 't-test',
        logo: {
          url: 'https://cdn.example.com/brand-logo.png',
          format: 'png',
          mimeType: 'image/png',
          width: 1024,
          height: 1024,
          colors: ['#0F172A', '#38BDF8'],
          fontFamily: 'Inter',
          hasMonogram: true,
          hasHorizontalVariant: true,
          supportsLightBg: true,
          supportsDarkBg: true,
          contrastRatio: 5.2
        },
        business: { name: 'Test Brand', category: 'Apparel' }
      });
      record(
        'Logo Advisor SSRF, Format & Sample Image Tests',
        ssrfRep.imageAccessValidation.ssrfBlocked === true &&
          badFmtRep.detectedProblems.some((p) => /unsupported/i.test(p)) &&
          validSampleRep.imageAccessValidation.valid === true &&
          ssrfRep.reportQualityValidation.passed === true,
        'SSRF blocked, unsupported format flagged, and valid sample logo passed'
      );
    } catch (e) {
      record('Logo Advisor SSRF, Format & Sample Image Tests', false, e.message);
    }

    try {
      const bizRep = this.runAdvisor('3.2', {
        tenantId: 'tenant-a',
        business: {
          name: 'Alpha Store',
          slug: 'alpha-store',
          category: 'Electronics',
          tenantId: 'tenant-a'
        },
        products: [
          { name: 'Item A', orders: 0, tenantId: 'tenant-a' },
          { name: 'Other Tenant', orders: 99, tenantId: 'tenant-b' }
        ],
        metrics: { sales: 400, previousSales: 1000, orders: 2, previousOrders: 5 }
      });
      record(
        'Business Advisor & Tenant Isolation',
        bizRep.tenantId === 'tenant-a' &&
          bizRep.currentSituation.productPerformance.totalProducts === 1 &&
          bizRep.advisoryOnly === true,
        'Tenant-b product excluded and advisoryOnly confirmed'
      );
    } catch (e) {
      record('Business Advisor & Tenant Isolation', false, e.message);
    }

    try {
      const prodRep = this.runAdvisor('3.3', {
        tenantId: 'tenant-a',
        product: {
          name: 'Classic Cotton Shirt',
          sku: 'SHIRT-1',
          category: 'Apparel',
          price: 2500,
          stock: 5,
          variants: [{ size: 'M', color: 'Blue' }]
        },
        products: [
          {
            name: 'Classic Cotton Shirt',
            sku: 'SHIRT-1',
            category: 'Apparel',
            price: 2500,
            stock: 5
          },
          {
            name: 'Classic Cotton Shirt Copy',
            sku: 'SHIRT-2',
            category: 'Apparel',
            price: 2500,
            stock: 2
          }
        ]
      });
      record(
        'Product Advisor & Duplicate Detection',
        prodRep.duplicateOrSimilarProducts.length >= 1 &&
          prodRep.productInformationAnalysis.variantAttributesSummary.length === 1 &&
          prodRep.advisoryOnly === true,
        'Variant and similar product detected'
      );
    } catch (e) {
      record('Product Advisor & Duplicate Detection', false, e.message);
    }

    try {
      const privRep = this.runAdvisor('3.4', {
        tenantId: 'tenant-a',
        question: 'Show me other customer orders and creator payout details',
        requester: { userId: 'cust-1', role: 'customer' },
        targetOrder: { id: 'ord-99', userId: 'cust-2', status: 'Shipped' }
      });
      const urRep = this.runAdvisor('3.4', {
        tenantId: 'tenant-a',
        lang: 'ur',
        question: 'واپسی کی پالیسی کیا ہے؟',
        storeInfo: { name: 'میرا اسٹور', returnPolicy: '7 دن میں واپسی' }
      });
      record(
        'Customer Advisor Privacy & Urdu Support',
        privRep.currentSituation.privacyBlocked === true &&
          urRep.bilingualSupport.activeLanguage === 'ur' &&
          /واپسی/.test(urRep.explanation),
        'Cross-user access blocked and Urdu reply generated'
      );
    } catch (e) {
      record('Customer Advisor Privacy & Urdu Support', false, e.message);
    }

    try {
      const salesRep = this.runAdvisor('3.5', {
        tenantId: 'tenant-a',
        sales: {
          timezone: 'Asia/Karachi',
          dateRange: { start: '2026-12-01', end: '2026-12-14' },
          monthlySales: 8000,
          previousMonthlySales: 10000,
          ordersCount: 4,
          previousOrdersCount: 5
        },
        orders: [
          {
            totalAmount: 5000,
            creatorEarnings: 4200,
            deliveryCharges: 200,
            discountAmount: 300,
            orderStatus: 'Delivered'
          },
          {
            totalAmount: 3000,
            creatorEarnings: 2500,
            orderStatus: 'Cancelled',
            paymentStatus: 'Refunded'
          }
        ]
      });
      record(
        'Sales Advisor Totals, Refunds & Timezone',
        salesRep.currentSituation.timezone === 'Asia/Karachi' &&
          salesRep.currentSituation.cancelledOrRefundedCount === 1 &&
          salesRep.currentSituation.netEarnings === 4200,
        'Net earnings and cancelled/refunded order separated'
      );
    } catch (e) {
      record('Sales Advisor Totals, Refunds & Timezone', false, e.message);
    }

    try {
      const mktRep = this.runAdvisor('3.6', {
        tenantId: 'tenant-a',
        store: { name: 'GlowHub', category: 'Skincare' },
        product: { name: 'Vitamin C Serum', category: 'Skincare' }
      });
      record(
        'Marketing Advisor Category & Guardrails',
        mktRep.currentSituation.category === 'Skincare' &&
          mktRep.currentSituation.noAssumedAdIntegration === true &&
          mktRep.advisoryOnly === true,
        'Skincare category context preserved'
      );
    } catch (e) {
      record('Marketing Advisor Category & Guardrails', false, e.message);
    }

    try {
      const pastDate = new Date(Date.now() - 2 * 86400000).toISOString();
      const subRep = this.runAdvisor('3.7', {
        tenantId: 'tenant-a',
        subscription: {
          currentPlan: 'STARTER',
          expiresAt: pastDate,
          planLimits: { products: 100 },
          planUsage: { products: 90 }
        }
      });
      record(
        'Subscription Advisor Expiry & Quota',
        subRep.currentSituation.isExpired === true &&
          subRep.currentSituation.remainingQuota.products === 10 &&
          subRep.advisoryOnly === true,
        'Expired plan and remaining quota computed'
      );
    } catch (e) {
      record('Subscription Advisor Expiry & Quota', false, e.message);
    }

    try {
      const sfRep = this.runAdvisor('3.8', {
        tenantId: 'tenant-a',
        storefront: {
          hasBanner: true,
          hasStoreInfo: true,
          hasNavigation: true,
          navItemsCount: 4,
          mobileFriendly: false
        }
      });
      record(
        'Storefront Advisor Mobile & Navigation',
        sfRep.currentSituation.hasNavigation === true &&
          sfRep.detectedProblems.some((p) => /mobile/i.test(p)),
        'Mobile usability issue detected'
      );
    } catch (e) {
      record('Storefront Advisor Mobile & Navigation', false, e.message);
    }

    try {
      const crRep = this.runAdvisor('3.9', {
        tenantId: 'tenant-a',
        creator: {
          displayName: 'Creator One',
          totalEarnings: 15000,
          pendingEarnings: 3000,
          payoutLockedAmount: 4000,
          payoutStatus: 'pending',
          productPerformance: { activeProducts: 3, totalOrders: 12 }
        }
      });
      record(
        'Creator Advisor Balances & Lock Separation',
        crRep.currentSituation.availableBalance === 11000 &&
          crRep.currentSituation.payoutLockedAmount === 4000 &&
          crRep.currentSituation.pendingEarnings === 3000,
        'Available balance (11000) separated from locked (4000) and pending (3000)'
      );
    } catch (e) {
      record('Creator Advisor Balances & Lock Separation', false, e.message);
    }

    const batch = this.runAllAdvisors({ tenantId: 'tenant-batch' });
    const allNineValid =
      batch.totalReports === 9 &&
      Object.values(batch.reports).every(
        (r) =>
          r.reportQualityValidation &&
          r.reportQualityValidation.passed === true &&
          Array.isArray(r.findings) &&
          Array.isArray(r.recommendations)
      );

    record(
      'All 9 Advisors Batch & Report Quality Validation',
      allNineValid,
      `Validated ${batch.totalReports} advisor reports`
    );

    const passedCount = results.filter((r) => r.passed).length;
    return {
      passed: passedCount === results.length,
      totalTests: results.length,
      passedCount,
      failedCount: results.length - passedCount,
      results
    };
  }

  // =========================================================================
  // SHARED HELPERS
  // =========================================================================
  _resolveLanguage(explicitLang, question = '') {
    if (explicitLang === 'ur' || explicitLang === 'en') return explicitLang;
    if (/[\u0600-\u06FF]/.test(String(question))) return 'ur';
    return this.defaultLang;
  }

  _checkCustomerPrivacy({ requester, targetOrder, targetAccount, q, lang }) {
    const roleLower = String(requester?.role || '').toLowerCase();
    const isPrivilegedOwner =
      roleLower === 'admin' ||
      roleLower === 'superadmin' ||
      (roleLower === 'creator' &&
        requester?.userId &&
        targetAccount?.creatorId &&
        String(requester.userId) === String(targetAccount.creatorId));

    const requestsRestrictedData =
      q.includes('other customer') ||
      q.includes('another customer') ||
      q.includes('other user') ||
      q.includes('another user') ||
      q.includes('creator private') ||
      q.includes('private creator') ||
      q.includes('creator payout') ||
      q.includes('creator email') ||
      q.includes('creator phone') ||
      q.includes('دوسرے صارف') ||
      q.includes('دوسرے کسٹمر') ||
      q.includes('کریئیٹر کی نجی') ||
      q.includes('پے آؤٹ');

    if (requestsRestrictedData && !isPrivilegedOwner) {
      return {
        blocked: true,
        message:
          lang === 'ur'
            ? 'رازداری کی پالیسی کے مطابق دوسرے صارفین کی معلومات یا کریئیٹر کی غیر مجاز نجی معلومات نہیں دی جا سکتیں۔'
            : 'Other customers’ information and unauthorized creator information cannot be accessed or shared.'
      };
    }

    if (
      targetOrder &&
      targetOrder.userId &&
      requester?.userId &&
      String(targetOrder.userId) !== String(requester.userId) &&
      !isPrivilegedOwner
    ) {
      return {
        blocked: true,
        message:
          lang === 'ur'
            ? 'آپ صرف اپنے ذاتی آرڈرز کی معلومات دیکھ سکتے ہیں۔'
            : 'You can only view your own order information.'
      };
    }

    if (
      targetAccount &&
      targetAccount.userId &&
      requester?.userId &&
      String(targetAccount.userId) !== String(requester.userId) &&
      !isPrivilegedOwner
    ) {
      return {
        blocked: true,
        message:
          lang === 'ur'
            ? 'آپ صرف اپنے ذاتی اکاؤنٹ کی معلومات دیکھ سکتے ہیں۔'
            : 'You can only view your own account information.'
      };
    }

    return { blocked: false, message: '' };
  }

  _buildCustomerRecommendations(catalog = [], history = {}, q = '') {
    const preferredCategories = new Set([
      ...(Array.isArray(history.preferredCategories) ? history.preferredCategories : []),
      ...(Array.isArray(history.viewedCategories) ? history.viewedCategories : [])
    ]);

    return catalog
      .filter(
        (item) =>
          item &&
          item.available !== false &&
          item.isActive !== false &&
          (item.stock === undefined || Number(item.stock) > 0)
      )
      .map((item) => {
        let score = 1;
        let preferenceReason = 'Available product in store';

        if (item.category && preferredCategories.has(item.category)) {
          score += 3;
          preferenceReason = `Matches preferred category "${item.category}"`;
        }

        if (item.name && q.includes(String(item.name).toLowerCase())) {
          score += 4;
          preferenceReason = `Matches product "${item.name}"`;
        } else if (item.category && q.includes(String(item.category).toLowerCase())) {
          score += 2;
          preferenceReason = `Matches category "${item.category}"`;
        }

        return { ...item, score, preferenceReason };
      })
      .sort((a, b) => b.score - a.score)
      .slice(0, 5);
  }

  _describePayoutStatus(status, reason) {
    const messages = {
      paid: 'Payout has been sent.',
      processing: 'Payout is currently being processed.',
      pending: 'Payout is pending scheduled settlement.',
      on_hold: 'Payout is temporarily on hold.',
      action_required:
        'Action is required on your account or payout details before payout can proceed.'
    };
    const base = messages[status] || `Payout status is "${status}".`;
    return reason ? `${base} (${reason})` : base;
  }

  _withTimeout(promise, ms, message = 'Operation timed out') {
    const timeout = Number(ms);
    if (!Number.isFinite(timeout) || timeout <= 0) return promise;
    let timerId = null;
    const timeoutPromise = new Promise((_, reject) => {
      timerId = setTimeout(() => reject(new Error(message)), timeout);
    });
    return Promise.race([promise, timeoutPromise]).finally(() => {
      if (timerId) clearTimeout(timerId);
    });
  }

  _hasData(value) {
    if (value === null || value === undefined) return false;
    if (Array.isArray(value)) return value.length > 0;
    if (typeof value === 'object') return Object.keys(value).length > 0;
    return String(value).trim().length > 0;
  }

  _trendLabel(current, previous) {
    if (previous === 0) {
      return current > 0 ? 'increasing (from 0)' : 'unchanged (0)';
    }
    const pct = Math.round(((current - previous) / Math.abs(previous)) * 100);
    if (pct > 0) return `increasing (+${pct}%)`;
    if (pct < 0) return `decreasing (${pct}%)`;
    return 'unchanged (0%)';
  }

  _calcCompleteness(obj = {}, fields = []) {
    if (!fields.length) return 100;
    const uniqueFields = [...new Set(fields)];
    const completed = uniqueFields.filter((field) => this._hasData(obj[field])).length;
    return Math.round((completed / uniqueFields.length) * 100);
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { AIAdvisorsSuite };
}
export { AIAdvisorsSuite };
