import { useEffect, useState } from 'react';
import { SuperAdminAiOverviewPanel } from './AIPanel';
import {
  adminLogin,
  creatorLogout,
  decideAdminPayout,
  decodeJwtPayload,
  formatMinorToPkr,
  getAdminPayouts,
  getAuditLogs,
  getNotifications,
  getOrders,
  markNotificationRead,
  recoverOrder,
  refundOrder,
  setUserBlockStatus,
  verifyCreator
} from './services';

const PAYOUT_FILTERS = ['ALL', 'PENDING', 'PROCESSING', 'PAID', 'REJECTED', 'FAILED'];

export function SuperAdminDashboard({
  session,
  onAuthSuccess,
  onLogout,
  onCatalogChanged
}) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState('');

  const [tab, setTab] = useState('verification');
  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState('');
  const [actionMessage, setActionMessage] = useState('');

  // Seller Verification & User Access state
  const [notifications, setNotifications] = useState([]);
  const [manualUserId, setManualUserId] = useState('');
  const [manualUserType, setManualUserType] = useState('CREATOR');
  const [actionReason, setActionReason] = useState('');
  const [verifyingId, setVerifyingId] = useState('');
  const [handledCreatorMap, setHandledCreatorMap] = useState({});

  // Payouts state
  const [payouts, setPayouts] = useState([]);
  const [payoutStatusFilter, setPayoutStatusFilter] = useState('ALL');
  const [payoutRefs, setPayoutRefs] = useState({});
  const [payoutReasons, setPayoutReasons] = useState({});
  const [payoutSavingId, setPayoutSavingId] = useState('');

  // Orders / Refunds / Recovery state
  const [orders, setOrders] = useState([]);
  const [orderActionReasons, setOrderActionReasons] = useState({});
  const [orderBusyId, setOrderBusyId] = useState('');

  // Audit Logs state
  const [auditLogs, setAuditLogs] = useState([]);

  const normalizedRole = String(session?.role || '').toUpperCase();
  const isSuperAdmin = normalizedRole === 'SUPER_ADMIN';

  const loadConsoleData = async (activeSession, statusFilter = payoutStatusFilter) => {
    if (!activeSession?.token || String(activeSession?.role || '').toUpperCase() !== 'SUPER_ADMIN') {
      return;
    }

    setDataLoading(true);
    setDataError('');
    try {
      const [notifRes, payoutRes, orderRes, auditRes] = await Promise.allSettled([
        getNotifications(activeSession.token, {
          category: 'ACCOUNT_VERIFICATION_ALERT',
          allTenant: true,
          limit: 50
        }),
        getAdminPayouts(activeSession.token, {
          status: statusFilter === 'ALL' ? '' : statusFilter,
          limit: 40
        }),
        getOrders(activeSession.token, { limit: 40 }),
        getAuditLogs(activeSession.token, { page: 1, limit: 30 })
      ]);

      const rejected = [notifRes, payoutRes, orderRes, auditRes].find(
        (r) => r.status === 'rejected'
      );
      if (rejected?.reason?.status === 401) {
        onLogout();
        return;
      }

      if (notifRes.status === 'fulfilled') {
        setNotifications(
          Array.isArray(notifRes.value.notifications)
            ? notifRes.value.notifications
            : []
        );
      }
      if (payoutRes.status === 'fulfilled') {
        setPayouts(Array.isArray(payoutRes.value.payouts) ? payoutRes.value.payouts : []);
      }
      if (orderRes.status === 'fulfilled') {
        setOrders(Array.isArray(orderRes.value.orders) ? orderRes.value.orders : []);
      }
      if (auditRes.status === 'fulfilled') {
        setAuditLogs(Array.isArray(auditRes.value.logs) ? auditRes.value.logs : []);
      }

      if (rejected) {
        setDataError(
          rejected.reason?.message || 'Some SuperAdmin records failed to load.'
        );
      }
    } finally {
      setDataLoading(false);
    }
  };

  useEffect(() => {
    if (session?.token && isSuperAdmin) {
      loadConsoleData(session, payoutStatusFilter);
    }
  }, [session?.token, isSuperAdmin, payoutStatusFilter]);

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');
    setAuthLoading(true);
    try {
      const res = await adminLogin({ email, password });
      const returnedRole = String(res.role || '').toUpperCase();
      if (returnedRole !== 'SUPER_ADMIN') {
        try {
          await creatorLogout(res.token);
        } catch {
          // Best-effort token revocation when non-SuperAdmin tries SuperAdmin console
        }
        setAuthError(
          `Access denied: your account role is ${returnedRole || 'ADMIN'}. SuperAdmin authorization is required.`
        );
        return;
      }
      const decoded = decodeJwtPayload(res.token);
      onAuthSuccess({
        token: res.token,
        role: returnedRole,
        creatorId: decoded?.creatorId || '',
        email: email.trim().toLowerCase()
      });
      setPassword('');
    } catch (err) {
      setAuthError(err.message || 'SuperAdmin login failed.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignOut = async () => {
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

  const handleApproveSeller = async (creatorId, notifId = '') => {
    const targetId = String(creatorId || '').trim();
    if (!targetId) {
      setDataError('A valid Creator ID is required.');
      return;
    }
    setVerifyingId(targetId);
    setDataError('');
    setActionMessage('');
    try {
      const res = await verifyCreator(session.token, targetId);
      if (notifId) {
        await markNotificationRead(session.token, notifId).catch(() => {});
      }
      setHandledCreatorMap((prev) => ({ ...prev, [targetId]: 'VERIFIED' }));
      setActionMessage(
        res.message || `Seller ${targetId} verified and activated.`
      );
      await loadConsoleData(session, payoutStatusFilter);
      if (onCatalogChanged) onCatalogChanged();
    } catch (err) {
      setDataError(err.message || 'Failed to verify seller.');
    } finally {
      setVerifyingId('');
    }
  };

  const handleBlockToggle = async (userId, { blocked, userType = 'CREATOR', notifId = '' }) => {
    const targetId = String(userId || '').trim();
    if (!targetId) {
      setDataError('A valid User ID is required.');
      return;
    }
    setVerifyingId(targetId);
    setDataError('');
    setActionMessage('');
    try {
      const cleanReason =
        actionReason.trim() ||
        (blocked ? 'Suspended by SuperAdmin review' : 'Reactivated by SuperAdmin');
      const res = await setUserBlockStatus(session.token, targetId, {
        blocked,
        userType,
        reason: cleanReason
      });
      if (notifId) {
        await markNotificationRead(session.token, notifId).catch(() => {});
      }
      setHandledCreatorMap((prev) => ({
        ...prev,
        [targetId]: blocked ? 'SUSPENDED' : 'ACTIVE'
      }));
      setActionMessage(res.message || (blocked ? 'Account suspended.' : 'Account activated.'));
      await loadConsoleData(session, payoutStatusFilter);
    } catch (err) {
      setDataError(err.message || 'Failed to update account block status.');
    } finally {
      setVerifyingId('');
    }
  };

  const handlePayoutDecision = async (payoutId, decision) => {
    setPayoutSavingId(payoutId);
    setDataError('');
    setActionMessage('');
    try {
      const res = await decideAdminPayout(session.token, payoutId, {
        status: decision,
        payoutReference: payoutRefs[payoutId] || '',
        rejectionReason: payoutReasons[payoutId] || ''
      });
      setActionMessage(res.message || `Payout updated to ${decision}.`);
      await loadConsoleData(session, payoutStatusFilter);
    } catch (err) {
      setDataError(err.message || 'Could not process payout decision.');
    } finally {
      setPayoutSavingId('');
    }
  };

  const handleOrderRefund = async (orderId) => {
    setOrderBusyId(orderId);
    setDataError('');
    setActionMessage('');
    try {
      const res = await refundOrder(session.token, orderId, {
        reason: orderActionReasons[orderId] || 'Approved by SuperAdmin'
      });
      setActionMessage(res.message || 'Order refund processed.');
      await loadConsoleData(session, payoutStatusFilter);
    } catch (err) {
      setDataError(err.message || 'Failed to process refund.');
    } finally {
      setOrderBusyId('');
    }
  };

  const handleOrderRecover = async (orderId, action) => {
    setOrderBusyId(orderId);
    setDataError('');
    setActionMessage('');
    try {
      const res = await recoverOrder(session.token, orderId, {
        action,
        reason: orderActionReasons[orderId] || 'Recovered via SuperAdmin Console'
      });
      setActionMessage(res.message || 'Order recovery action completed.');
      await loadConsoleData(session, payoutStatusFilter);
    } catch (err) {
      setDataError(err.message || 'Failed to recover order.');
    } finally {
      setOrderBusyId('');
    }
  };

  if (!session?.token) {
    return (
      <div>
        <div className="section-header" style={{ marginTop: 0 }}>
          <h2 className="section-title">SuperAdmin Governance Console</h2>
          <span className="section-meta">Restricted Platform Operations</span>
        </div>

        <div className="surface-card" style={{ maxWidth: 520 }}>
          <div className="modal-header">
            <h3>SuperAdmin Sign In</h3>
            <span className="meta-line font-mono">POST /api/admin/login</span>
          </div>

          <div className="alert alert-info">
            Only authorized <strong className="font-mono">SUPER_ADMIN</strong> accounts can
            sign in here. Ordinary sellers and customers cannot access governance routes.
          </div>

          {authError && <div className="alert alert-error">{authError}</div>}

          <form onSubmit={handleLoginSubmit} className="form-grid">
            <div className="form-field full">
              <label className="form-label" htmlFor="superadmin-email">
                SuperAdmin Email
              </label>
              <input
                id="superadmin-email"
                type="email"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="superadmin@alidadabazaar.com"
              />
            </div>

            <div className="form-field full">
              <label className="form-label" htmlFor="superadmin-password">
                Password
              </label>
              <input
                id="superadmin-password"
                type="password"
                className="input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                placeholder="Enter SuperAdmin password"
              />
            </div>

            <div className="form-field full">
              <button type="submit" className="btn btn-dark" disabled={authLoading}>
                {authLoading ? 'Authenticating...' : 'Sign In to SuperAdmin Console'}
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  if (!isSuperAdmin) {
    return (
      <div>
        <div className="section-header" style={{ marginTop: 0 }}>
          <h2 className="section-title">SuperAdmin Governance Console</h2>
          <button type="button" className="btn btn-outline btn-sm" onClick={handleSignOut}>
            Sign Out
          </button>
        </div>
        <div className="alert alert-error">
          Access denied. Signed-in role is <strong>{normalizedRole || 'UNKNOWN'}</strong>, but{' '}
          <strong className="font-mono">SUPER_ADMIN</strong> authorization is required.
        </div>
      </div>
    );
  }

  const pendingNotifications = notifications.filter(
    (n) => n.category === 'ACCOUNT_VERIFICATION_ALERT'
  );

  return (
    <div>
      <div className="section-header" style={{ marginTop: 0 }}>
        <div>
          <h2 className="section-title">SuperAdmin Governance Console</h2>
          <div className="meta-line">
            <span>{session.email || 'SuperAdmin'}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">{normalizedRole}</span>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={() => loadConsoleData(session, payoutStatusFilter)}
            disabled={dataLoading}
          >
            {dataLoading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button type="button" className="btn btn-outline btn-sm" onClick={handleSignOut}>
            Sign Out
          </button>
        </div>
      </div>

      <div className="kpi-strip">
        <div className="kpi-cell">
          <div className="kpi-label">Verification Alerts</div>
          <div className="kpi-value tabular-nums">{pendingNotifications.length}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Loaded Payouts</div>
          <div className="kpi-value tabular-nums">{payouts.length}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Platform Orders</div>
          <div className="kpi-value tabular-nums">{orders.length}</div>
        </div>
        <div className="kpi-cell">
          <div className="kpi-label">Recent Audit Entries</div>
          <div className="kpi-value tabular-nums">{auditLogs.length}</div>
        </div>
      </div>

      <div className="toolbar-row" style={{ marginBottom: 20 }}>
        <div className="segmented-control" role="tablist" aria-label="SuperAdmin sections">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'verification'}
            className={`segmented-btn ${tab === 'verification' ? 'active' : ''}`}
            onClick={() => setTab('verification')}
          >
            Seller Verification ({pendingNotifications.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'payouts'}
            className={`segmented-btn ${tab === 'payouts' ? 'active' : ''}`}
            onClick={() => setTab('payouts')}
          >
            Payouts ({payouts.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'orders'}
            className={`segmented-btn ${tab === 'orders' ? 'active' : ''}`}
            onClick={() => setTab('orders')}
          >
            Orders & Refunds ({orders.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'audit'}
            className={`segmented-btn ${tab === 'audit' ? 'active' : ''}`}
            onClick={() => setTab('audit')}
          >
            Audit Logs ({auditLogs.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'ai'}
            className={`segmented-btn ${tab === 'ai' ? 'active' : ''}`}
            onClick={() => setTab('ai')}
          >
            AI Overview
          </button>
        </div>
      </div>

      {dataError && <div className="alert alert-error">{dataError}</div>}
      {actionMessage && <div className="alert alert-success">{actionMessage}</div>}

      {tab === 'verification' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div className="surface-card">
            <h3 style={{ marginBottom: 8 }}>Direct Seller Verification & Account Access</h3>
            <p className="meta-line" style={{ marginBottom: 14 }}>
              Approve pending sellers (<span className="font-mono">PATCH /api/admin/creators/:id/verify</span>)
              or reject/suspend accounts (<span className="font-mono">PATCH /api/superadmin/users/:id/block-status</span>).
              Backend exposes signup alerts via <span className="font-mono">GET /api/notifications</span> (no creator directory list route exists).
            </p>

            <div className="form-grid">
              <div className="form-field">
                <label className="form-label" htmlFor="sa-user-id">
                  Target Creator or Customer ID
                </label>
                <input
                  id="sa-user-id"
                  className="input font-mono"
                  value={manualUserId}
                  onChange={(e) => setManualUserId(e.target.value)}
                  placeholder="24-char MongoDB ObjectId"
                />
              </div>

              <div className="form-field">
                <label className="form-label" htmlFor="sa-user-type">
                  Account Type (for Suspend / Reactivate)
                </label>
                <select
                  id="sa-user-type"
                  className="select"
                  value={manualUserType}
                  onChange={(e) => setManualUserType(e.target.value)}
                >
                  <option value="CREATOR">CREATOR</option>
                  <option value="CUSTOMER">CUSTOMER</option>
                </select>
              </div>

              <div className="form-field full">
                <label className="form-label" htmlFor="sa-action-reason">
                  Reason (optional for Suspend / Reactivate audit log)
                </label>
                <input
                  id="sa-action-reason"
                  className="input"
                  value={actionReason}
                  onChange={(e) => setActionReason(e.target.value)}
                  placeholder="e.g. KYC documents verified / Store registration rejected"
                />
              </div>

              <div className="form-field full" style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 10 }}>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!manualUserId.trim() || verifyingId === manualUserId.trim()}
                  onClick={() => handleApproveSeller(manualUserId.trim())}
                >
                  {verifyingId === manualUserId.trim()
                    ? 'Processing...'
                    : 'Approve & Verify Seller'}
                </button>
                <button
                  type="button"
                  className="btn btn-danger-outline btn-sm"
                  disabled={!manualUserId.trim() || verifyingId === manualUserId.trim()}
                  onClick={() =>
                    handleBlockToggle(manualUserId.trim(), {
                      blocked: true,
                      userType: manualUserType
                    })
                  }
                >
                  Reject / Suspend Account
                </button>
                <button
                  type="button"
                  className="btn btn-outline btn-sm"
                  disabled={!manualUserId.trim() || verifyingId === manualUserId.trim()}
                  onClick={() =>
                    handleBlockToggle(manualUserId.trim(), {
                      blocked: false,
                      userType: manualUserType
                    })
                  }
                >
                  Reactivate Account
                </button>
              </div>
            </div>
          </div>

          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Verification Alert</th>
                  <th>Creator ID & Tenant</th>
                  <th>Store Slug</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {pendingNotifications.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--ink-muted)' }}>
                      No seller verification alerts found in SuperAdmin notifications.
                    </td>
                  </tr>
                ) : (
                  pendingNotifications.map((notif) => {
                    const targetCreatorId = String(
                      notif.creatorId || notif.metadata?.creatorId || ''
                    );
                    const storeSlug = notif.metadata?.storeSlug || '-';
                    const localStatus = handledCreatorMap[targetCreatorId] || '';
                    const isBusy = verifyingId === targetCreatorId;

                    return (
                      <tr key={notif._id}>
                        <td>
                          <strong>{notif.title}</strong>
                          <div className="meta-line">{notif.message}</div>
                          {localStatus && (
                            <div className="meta-line" style={{ color: 'var(--success)', marginTop: 4 }}>
                              Action recorded: {localStatus}
                            </div>
                          )}
                        </td>
                        <td className="font-mono">
                          <div>{targetCreatorId || '-'}</div>
                          <div className="meta-line">{notif.tenantId}</div>
                        </td>
                        <td className="font-mono">/{storeSlug}</td>
                        <td className="meta-line">
                          {notif.createdAt
                            ? new Date(notif.createdAt).toLocaleString()
                            : '-'}
                        </td>
                        <td>
                          {targetCreatorId ? (
                            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                disabled={isBusy}
                                onClick={() => handleApproveSeller(targetCreatorId, notif._id)}
                              >
                                Approve Seller
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger-outline btn-sm"
                                disabled={isBusy}
                                onClick={() =>
                                  handleBlockToggle(targetCreatorId, {
                                    blocked: true,
                                    userType: 'CREATOR',
                                    notifId: notif._id
                                  })
                                }
                              >
                                Reject / Suspend
                              </button>
                            </div>
                          ) : (
                            <span className="meta-line">No Creator ID attached</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'payouts' && (
        <div>
          <div className="toolbar-row" style={{ marginTop: 0, marginBottom: 14 }}>
            <div className="segmented-control">
              {PAYOUT_FILTERS.map((st) => (
                <button
                  key={st}
                  type="button"
                  className={`segmented-btn ${payoutStatusFilter === st ? 'active' : ''}`}
                  onClick={() => setPayoutStatusFilter(st)}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Payout ID</th>
                  <th>Tenant / Creator</th>
                  <th>Amount</th>
                  <th>Status</th>
                  <th>Decision</th>
                </tr>
              </thead>
              <tbody>
                {payouts.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--ink-muted)' }}>
                      No payout requests matched the current filter.
                    </td>
                  </tr>
                ) : (
                  payouts.map((p) => {
                    const pid = p._id || p.id;
                    const normalized = String(p.status || '').toUpperCase();
                    const actionable = ['PENDING', 'PROCESSING', 'APPROVED'].includes(normalized);
                    return (
                      <tr key={pid}>
                        <td className="font-mono">{pid}</td>
                        <td className="font-mono">
                          <div>{p.tenantId}</div>
                          <div className="meta-line">{p.creatorId}</div>
                        </td>
                        <td className="tabular-nums">
                          {formatMinorToPkr(p.amountMinor ?? p.amount)}
                        </td>
                        <td>
                          <strong>{p.status}</strong>
                          {p.payoutReference && (
                            <div className="meta-line font-mono">{p.payoutReference}</div>
                          )}
                        </td>
                        <td>
                          {actionable ? (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 220 }}>
                              <input
                                className="input font-mono"
                                placeholder="payoutReference (e.g. TXN-1001)"
                                value={payoutRefs[pid] || ''}
                                onChange={(e) =>
                                  setPayoutRefs((prev) => ({
                                    ...prev,
                                    [pid]: e.target.value
                                  }))
                                }
                              />
                              <input
                                className="input"
                                placeholder="rejectionReason (if rejecting)"
                                value={payoutReasons[pid] || ''}
                                onChange={(e) =>
                                  setPayoutReasons((prev) => ({
                                    ...prev,
                                    [pid]: e.target.value
                                  }))
                                }
                              />
                              <div style={{ display: 'flex', gap: 8 }}>
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm"
                                  disabled={payoutSavingId === pid}
                                  onClick={() => handlePayoutDecision(pid, 'Paid')}
                                >
                                  Mark Paid
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-danger-outline btn-sm"
                                  disabled={payoutSavingId === pid}
                                  onClick={() => handlePayoutDecision(pid, 'Rejected')}
                                >
                                  Reject
                                </button>
                              </div>
                            </div>
                          ) : (
                            <span className="meta-line">Finalized</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'orders' && (
        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Order</th>
                <th>Tenant</th>
                <th>Total</th>
                <th>Payment / Status</th>
                <th>SuperAdmin Actions</th>
              </tr>
            </thead>
            <tbody>
              {orders.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', color: 'var(--ink-muted)' }}>
                    No orders found.
                  </td>
                </tr>
              ) : (
                orders.map((o) => {
                  const canRefund =
                    ['Paid', 'PartiallyRefunded'].includes(o.paymentStatus) &&
                    ['CARD', 'JAZZCASH', 'EASYPAISA'].includes(o.paymentMethod);
                  const canCancelRecover =
                    o.orderStatus !== 'Cancelled' &&
                    !['Paid', 'PartiallyRefunded', 'Refunded'].includes(o.paymentStatus);

                  return (
                    <tr key={o._id}>
                      <td>
                        <strong className="font-mono">{o.orderNumber}</strong>
                        <div className="meta-line font-mono">{o._id}</div>
                      </td>
                      <td className="font-mono">{o.tenantId}</td>
                      <td className="tabular-nums">
                        <strong>{formatMinorToPkr(o.totalAmount)}</strong>
                        <div className="meta-line">
                          <span>Sub {formatMinorToPkr(o.subtotal)}</span>
                          <span aria-hidden="true">·</span>
                          <span>Del {formatMinorToPkr(o.deliveryCharges)}</span>
                          {Number(o.discountAmount || 0) > 0 && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>Disc -{formatMinorToPkr(o.discountAmount)}</span>
                            </>
                          )}
                        </div>
                      </td>
                      <td>
                        <div>
                          {o.paymentMethod} · <strong>{o.paymentStatus}</strong>
                        </div>
                        <div className="meta-line">Fulfillment: {o.orderStatus}</div>
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 220 }}>
                          <input
                            className="input"
                            placeholder="Reason for refund / recovery"
                            value={orderActionReasons[o._id] || ''}
                            onChange={(e) =>
                              setOrderActionReasons((prev) => ({
                                ...prev,
                                [o._id]: e.target.value
                              }))
                            }
                          />
                          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                            {canRefund && (
                              <button
                                type="button"
                                className="btn btn-danger-outline btn-sm"
                                disabled={orderBusyId === o._id}
                                onClick={() => handleOrderRefund(o._id)}
                              >
                                Refund Order
                              </button>
                            )}
                            {canCancelRecover && (
                              <button
                                type="button"
                                className="btn btn-outline btn-sm"
                                disabled={orderBusyId === o._id}
                                onClick={() =>
                                  handleOrderRecover(o._id, 'CANCEL_AND_RESTORE')
                                }
                              >
                                Recover & Cancel
                              </button>
                            )}
                          </div>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'audit' && (
        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Action</th>
                <th>Actor Role</th>
                <th>Resource</th>
                <th>Tenant</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', color: 'var(--ink-muted)' }}>
                    No audit log entries found.
                  </td>
                </tr>
              ) : (
                auditLogs.map((log) => (
                  <tr key={log._id}>
                    <td className="font-mono">
                      <strong>{log.action}</strong>
                    </td>
                    <td>{log.actorRole || '-'}</td>
                    <td className="font-mono">
                      {log.entityType || '-'} · {log.entityId || '-'}
                    </td>
                    <td className="font-mono">{log.tenantId || '-'}</td>
                    <td className="meta-line">
                      {log.createdAt ? new Date(log.createdAt).toLocaleString() : '-'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'ai' && (
        <SuperAdminAiOverviewPanel session={session} onLogout={onLogout} />
      )}
    </div>
  );
}
