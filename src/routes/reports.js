/**
 * ============================================================
 *  G-CARS 2 — Reports Routes
 * ============================================================
 *  Provides analytics, dashboard summary data, and full request
 *  export for the reporting module.
 *
 *  Routes:
 *    GET /api/reports/dashboard-summary   – Aggregated KPIs for the dashboard
 *    GET /api/reports/all-requests        – Full tabular export with filters
 *    GET /api/reports/notifications       – User notification feed
 *    PUT /api/reports/notifications/read-all – Mark all notifications as read
 *
 *  Access: All routes require a valid JWT (authMiddleware).
 *          Admin vs. non-admin users receive different data scopes.
 * ============================================================
 */

const express = require('express');
const db      = require('../db');
const { authMiddleware } = require('../middleware/auth');
const router  = express.Router();

// Apply JWT authentication to every route in this file
router.use(authMiddleware);

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/dashboard-summary
// ─────────────────────────────────────────────────────────────
/**
 * Returns aggregated KPI statistics for the main dashboard.
 *
 * Data returned:
 *  - Request counts (total, approved, pending, rejected, by type)
 *  - Total and approved monetary amounts
 *  - Monthly trend (count + amount per month for the given year)
 *  - Budget utilisation by entity (admin only — top 10)
 *  - Request volume by SBU         (admin only — top 10)
 *
 * Non-admin users see only their own requests. Admins get
 * the full system-wide view.
 *
 * @route  GET /api/reports/dashboard-summary
 * @access Private
 * @query  { year?: number }
 * @returns { success, data: { stats, monthly, budgetUtil, bySbu, isAdmin } }
 */
router.get('/dashboard-summary', async (req, res) => {
  try {
    let activeYear = new Date().getFullYear();
    try {
      const [setRows] = await db.query("SELECT setting_value FROM system_settings WHERE setting_key = 'active_calendar_year' LIMIT 1");
      if (setRows.length > 0 && Number(setRows[0].setting_value)) {
        activeYear = Number(setRows[0].setting_value);
      }
    } catch { /* ignore if table not ready */ }

    const year = req.query.year ? Number(req.query.year) : activeYear;

    // Determine if the caller has organization-wide report access (Admin / Finance / CFO / CMD / Report Viewer)
    const ORG_REPORT_ROLES = ['admin', 'superadmin', 'super_admin', 'finance', 'finance_admin', 'cfo', 'cmd', 'accountant', 'report_view'];
    const isAdmin = ORG_REPORT_ROLES.includes(req.user?.user_type) ||
                    req.user?.roles?.some(r => ORG_REPORT_ROLES.includes(r));
    const empNo   = req.user?.emp_no || '';

    // Non-privileged users are scoped to their own requests, pending approvals, or previously acted-on requests
    const userFilter = isAdmin
      ? ''
      : ' AND (cr.emp_no = ? OR cr.active_approver_emp_no = ? OR EXISTS (SELECT 1 FROM capex_request_track crt WHERE crt.capex_request_id = cr.id AND crt.emp_no = ?))';
    const userParams = isAdmin ? [year] : [year, empNo, empNo, empNo];

    // ── Core KPI aggregation ──────────────────────────────────
    const [sRows] = await db.query(
      `SELECT
        COUNT(*) as total,
        SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED') THEN 1 ELSE 0 END) as approved,
        SUM(CASE WHEN cr.status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK') THEN 1 ELSE 0 END) as pending,
        SUM(CASE WHEN cr.status IN ('Rejected', 'REJECT', 'FAIL') THEN 1 ELSE 0 END) as rejected,
        SUM(CASE WHEN cr.budget_type IN (1, 2) OR cr.request_type = 'CAPEX' THEN 1 ELSE 0 END) as capex_count,
        SUM(CASE WHEN cr.budget_type = 3 OR cr.request_type = 'OPEX' THEN 1 ELSE 0 END) as opex_count,
        COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as total_amount,
        COALESCE(SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED')
                          THEN COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) ELSE 0 END), 0) as approved_amount
       FROM capex_request cr WHERE YEAR(cr.created_at) = ?${userFilter}`,
      userParams
    );
    const capexStats = sRows[0];

    // ── Monthly trend (for charting) ──────────────────────────
    const [monthly] = await db.query(
      `SELECT MONTH(cr.created_at) as month, MONTHNAME(cr.created_at) as month_name,
              COUNT(*) as count, COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as amount
       FROM capex_request cr WHERE YEAR(cr.created_at) = ?${userFilter}
       GROUP BY MONTH(cr.created_at) ORDER BY MONTH(cr.created_at)`,
      userParams
    );

    // ── Budget utilisation (admin-only) ───────────────────────
    let budgetUtil = [];
    if (isAdmin) {
      const [buRows] = await db.query(
        `SELECT be.entity_name, ca.budgeted_amount, ca.budget_amount_consumed,
                ca.committed_amount, ca.year,
                ROUND((ca.budget_amount_consumed / NULLIF(ca.budgeted_amount, 0)) * 100, 2) as utilization_pct
         FROM capex_allocation ca
         LEFT JOIN capex_budget_entity be ON be.id = ca.budget_entity
         WHERE ca.year = ? AND ca.status = 'Active'
         ORDER BY utilization_pct DESC LIMIT 10`,
        [year]
      );
      budgetUtil = buRows;
    }

    // ── Requests by SBU (admin-only) ──────────────────────────
    let bySbu = [];
    if (isAdmin) {
      const [sbuRows] = await db.query(
        `SELECT me.sbu, COUNT(*) as count, COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as amount
         FROM capex_request cr
         LEFT JOIN (SELECT emp_no, MAX(sbu) as sbu FROM capex_master_employee GROUP BY emp_no) me ON me.emp_no = cr.emp_no
         WHERE YEAR(cr.created_at) = ?
         GROUP BY me.sbu ORDER BY count DESC LIMIT 10`,
        [year]
      );
      bySbu = sbuRows;
    }

    res.json({ success: true, data: { stats: capexStats, monthly, budgetUtil, bySbu, isAdmin, year, activeYear } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/all-requests
// ─────────────────────────────────────────────────────────────
/**
 * Returns a filtered, denormalised list of all requests suitable
 * for tabular display and CSV export.
 *
 * Non-admin users see only requests they raised, are the current
 * active approver for, or have previously acted on in the track.
 *
 * @route  GET /api/reports/all-requests
 * @access Private
 * @query  { status?, year?, sbu?, request_type?, search? }
 * @returns { success, data: Request[], total: number }
 */
router.get('/all-requests', async (req, res) => {
  try {
    const { status, year, sbu, request_type, search = '', from_date, to_date, asset_group, asset_type } = req.query;

    const ORG_REPORT_ROLES = ['admin', 'superadmin', 'super_admin', 'finance', 'finance_admin', 'cfo', 'cmd', 'report_view'];
    const canViewAll = ORG_REPORT_ROLES.includes(req.user?.user_type) ||
                       req.user?.roles?.some(r => ORG_REPORT_ROLES.includes(r));

    let where  = 'WHERE 1=1';
    const params = [];

    // Non-privileged scope: requester, active approver (strict emp_no match; workflow-role match only if unassigned), or prior track participant
    if (!canViewAll) {
      const empNo = req.user?.emp_no && String(req.user.emp_no).trim() !== '' ? String(req.user.emp_no).trim() : '__NONE__';
      const WORKFLOW_APPROVER_ROLES = ['supervisor', 'it_reviewer', 'it_admin', 'it_head', 'budget_owner', 'accountant', 'business_head', 'cfo', 'ceo', 'cmd', 'finance', 'finance_admin', 'bulk_approver', 'ps_user'];
      const userRoles = [req.user?.user_type, ...(req.user?.roles || [])]
        .filter(Boolean)
        .map(r => String(r).toLowerCase())
        .filter(r => WORKFLOW_APPROVER_ROLES.includes(r));
      where += ` AND (
        cr.emp_no = ?
        OR cr.active_approver_emp_no = ?
        ${userRoles.length ? "OR ((cr.active_approver_emp_no IS NULL OR cr.active_approver_emp_no = '') AND LOWER(cr.active_approver) IN (?))" : ''}
        OR EXISTS (SELECT 1 FROM capex_request_track crt WHERE crt.capex_request_id = cr.id AND crt.emp_no = ?)
      )`;
      if (userRoles.length) {
        params.push(empNo, empNo, userRoles, empNo);
      } else {
        params.push(empNo, empNo, empNo);
      }
    }

    // Optional filters (normalizing V2 + legacy statuses)
    if (status) {
      if (status === 'Approved') {
        where += " AND cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED')";
      } else if (status === 'Pending') {
        where += " AND cr.status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK')";
      } else if (status === 'Rejected') {
        where += " AND cr.status IN ('Rejected', 'REJECT', 'FAIL')";
      } else {
        where += ' AND cr.status = ?';
        params.push(status);
      }
    }
    if (year && String(year).toLowerCase() !== 'all') {
      where += ' AND YEAR(cr.created_at) = ?';
      params.push(year);
    }
    if (request_type) {
      if (request_type === 'CAPEX') {
        where += " AND (cr.request_type = 'CAPEX' OR (cr.request_type IS NULL AND cr.budget_type IN (1, 2)))";
      } else if (request_type === 'OPEX') {
        where += " AND (cr.request_type = 'OPEX' OR cr.budget_type = 3)";
      } else {
        where += ' AND cr.request_type = ?';
        params.push(request_type);
      }
    }
    if (sbu)          { where += ' AND me.sbu LIKE ?';            params.push(`%${sbu}%`); }
    if (from_date)    { where += ' AND DATE(cr.created_at) >= ?'; params.push(from_date); }
    if (to_date)      { where += ' AND DATE(cr.created_at) <= ?'; params.push(to_date); }
    if (asset_group)  { where += ' AND at2.asset_group = ?';      params.push(asset_group); }
    if (asset_type)   { where += ' AND cr.asset_type = ?';        params.push(asset_type); }
    if (search)       {
      where += ' AND (cr.capex_no LIKE ? OR cr.asset_name LIKE ? OR me.name LIKE ?)';
      params.push(`%${search}%`, `%${search}%`, `%${search}%`);
    }

    const [rows] = await db.query(
      `SELECT cr.id, cr.capex_no, me.name as requester_name, me.b_func, me.sbu, me.location, me.grade,
              cr.created_at as requested_date, cr.expected_date, ag.name as asset_group, at2.asset_name as asset_type,
              bt.budget_type, cr.sanction_no, cr.asset_name, cr.asset_description, cr.asset_justification,
              cr.asset_quantity, cr.manufacturer, cr.costcentre,
              COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) as amount_ext_gst,
              cr.approve_amount, cr.actual_cost,
              cr.status, cr.active_approver as pending_with, cr.active_approver_emp_no as pending_with_employee,
              ap_emp.name as pending_with_approver_name,
              COALESCE(cr.request_type, CASE WHEN cr.budget_type = 3 THEN 'OPEX' ELSE 'CAPEX' END) as request_type,
              cr.target_sbu, cr.target_location,
              DATEDIFF(COALESCE(cr.finance_approve_date, cr.cmd_approve_date, cr.cfo_approve_date, NOW()), cr.created_at) as aging_days,
              cr.asset_generate_status, cr.asset_no, cr.sap_status,
              cr.supervisor_approve, cr.owner_approve, cr.accountant_approve,
              cr.cfo_approve, cr.cmd_approve, cr.finance_approve,
              cr.supervisor_approve_date, cr.owner_approve_date, cr.accountant_approve_date,
              cr.cfo_approve_date, cr.cmd_approve_date, cr.finance_approve_date,
              cr.supervisor_comment, cr.budget_owner_comment, cr.accountant_comment,
              cr.cfo_comment, cr.cmd_comment, cr.finance_comment, cr.it_reviewer_comment,
              cr.non_budgeted_user_comment, cr.non_budgeted_supervisor_comment,
              cr.non_budgeted_budgetowner_comment, cr.non_budgeted_accountant_comment, cr.non_budgeted_cfo_comment,
              cr.failed_txt, rej_emp.name as rejecter_name
       FROM capex_request cr
       LEFT JOIN (
         SELECT emp_no, MAX(name) as name, MAX(b_func) as b_func, MAX(sbu) as sbu, MAX(location) as location, MAX(grade) as grade
         FROM capex_master_employee
         GROUP BY emp_no
       ) me ON me.emp_no = cr.emp_no
       LEFT JOIN (SELECT emp_no, MAX(name) as name FROM capex_master_employee GROUP BY emp_no) ap_emp ON ap_emp.emp_no = cr.active_approver_emp_no
       LEFT JOIN (SELECT emp_no, MAX(name) as name FROM capex_master_employee GROUP BY emp_no) rej_emp ON rej_emp.emp_no = cr.rejecter_emp_no
       LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
       LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
       LEFT JOIN capex_budget_type bt ON bt.id = cr.budget_type
       ${where}
       ORDER BY cr.created_at DESC`,
      params
    );

    res.json({ success: true, data: rows, total: rows.length });
  } catch (err) {
    console.error('Reports all-requests error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/budget-actual (Legacy Budget Vs Actual Report)
// ─────────────────────────────────────────────────────────────
router.get('/budget-actual', async (req, res) => {
  try {
    const { year = new Date().getFullYear(), asset_group, budget_type, sbu, search = '' } = req.query;

    let where = "WHERE ca.status = 'Active'";
    const params = [];
    if (year && String(year).toLowerCase() !== 'all') {
      where += ' AND ca.year = ?';
      params.push(year);
    }
    if (asset_group) { where += ' AND ca.asset_group = ?'; params.push(asset_group); }
    if (budget_type) { where += ' AND ca.budget_type = ?'; params.push(budget_type); }
    if (sbu)         { where += ' AND s.sbu_name LIKE ?';  params.push(`%${sbu}%`); }
    if (search) {
      where += ' AND (be.entity_name LIKE ? OR at2.asset_name LIKE ? OR s.sbu_name LIKE ? OR bf.b_func LIKE ? OR l.location LIKE ? OR ca.description LIKE ?)';
      const q = `%${search}%`;
      params.push(q, q, q, q, q, q);
    }

    const [rows] = await db.query(
      `SELECT ca.id, ca.year, ca.budget_type as budget_type_id,
              ag.name as asset_group,
              COALESCE(at2.asset_name, 'All Types') as asset_type,
              bt.budget_type as budget_type,
              COALESCE(be.entity_name, 'Global') as entity_name,
              COALESCE(s.sbu_name, 'ALL') as sbu,
              COALESCE(bf.b_func, 'ALL') as broad_function,
              COALESCE(l.location, 'ALL') as location,
              ca.description,
              COALESCE(ca.budgeted_amount, 0) as budgeted_amount,
              COALESCE(ca.committed_amount, 0) as committed_amount,
              COALESCE(ca.budget_amount_consumed, 0) as consumed_amount,
              COALESCE(ca.sap_actual_amount, 0) as sap_actual_amount,
              (COALESCE(ca.budgeted_amount, 0) - COALESCE(ca.committed_amount, 0) - COALESCE(ca.budget_amount_consumed, 0)) as available_amount,
              ROUND(((COALESCE(ca.committed_amount, 0) + COALESCE(ca.budget_amount_consumed, 0)) / NULLIF(ca.budgeted_amount, 0)) * 100, 2) as utilization_pct
       FROM capex_allocation ca
       LEFT JOIN capex_budget_entity be ON be.id = ca.budget_entity
       LEFT JOIN capex_master_asset_group ag ON ag.id = ca.asset_group
       LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
       LEFT JOIN capex_budget_type bt ON bt.id = ca.budget_type
       LEFT JOIN capex_master_sbu_master s ON s.id = be.sbu_id
       LEFT JOIN capex_master_broad_function bf ON bf.id = be.b_fun_id
       LEFT JOIN capex_master_location l ON l.id = be.loc_id
       ${where}
       ORDER BY ca.asset_group ASC, ca.asset_type ASC, s.sbu_name ASC`,
      params
    );

    res.json({ success: true, data: rows, total: rows.length });
  } catch (err) {
    console.error('Reports budget-actual error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/ytd (Legacy YTD SBU-Wise Summary Report)
// ─────────────────────────────────────────────────────────────
router.get('/ytd', async (req, res) => {
  try {
    const { year = new Date().getFullYear() } = req.query;

    const [reqRows] = await db.query(
      `SELECT COALESCE(me.sbu, 'Unassigned') as sbu,
              COUNT(*) as total_requests,
              SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED') THEN 1 ELSE 0 END) as approved_count,
              SUM(CASE WHEN cr.status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK') THEN 1 ELSE 0 END) as pending_count,
              SUM(CASE WHEN cr.status IN ('Rejected', 'REJECT', 'FAIL') THEN 1 ELSE 0 END) as rejected_count,
              COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as requested_amount,
              COALESCE(SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED')
                                THEN COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) ELSE 0 END), 0) as approved_amount
       FROM capex_request cr
       LEFT JOIN (SELECT emp_no, MAX(sbu) as sbu FROM capex_master_employee GROUP BY emp_no) me ON me.emp_no = cr.emp_no
       WHERE YEAR(cr.created_at) = ?
       GROUP BY COALESCE(me.sbu, 'Unassigned')
       ORDER BY requested_amount DESC`,
      [year]
    );

    const [budRows] = await db.query(
      `SELECT COALESCE(s.sbu_name, 'ALL') as sbu,
              COALESCE(SUM(ca.budgeted_amount), 0) as budgeted_amount,
              COALESCE(SUM(ca.committed_amount), 0) as committed_amount,
              COALESCE(SUM(ca.budget_amount_consumed), 0) as consumed_amount
       FROM capex_allocation ca
       LEFT JOIN capex_budget_entity be ON be.id = ca.budget_entity
       LEFT JOIN capex_master_sbu_master s ON s.id = be.sbu_id
       WHERE ca.status = 'Active' AND ca.year = ?
       GROUP BY COALESCE(s.sbu_name, 'ALL')`,
      [year]
    );

    const budMap = {};
    budRows.forEach(b => { budMap[String(b.sbu).toLowerCase()] = b; });

    const merged = reqRows.map(r => {
      const b = budMap[String(r.sbu).toLowerCase()] || {};
      const budgeted = Number(b.budgeted_amount || 0);
      const committed = Number(b.committed_amount || 0);
      const consumed = Number(b.consumed_amount || 0);
      return {
        ...r,
        budgeted_amount: budgeted,
        committed_amount: committed,
        consumed_amount: consumed,
        available_amount: budgeted - committed - consumed,
        utilization_pct: budgeted > 0 ? Number((((committed + consumed) / budgeted) * 100).toFixed(2)) : 0
      };
    });

    res.json({ success: true, data: merged, total: merged.length });
  } catch (err) {
    console.error('Reports ytd error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/yoy (Legacy YoY Year-over-Year Report)
// ─────────────────────────────────────────────────────────────
router.get('/yoy', async (req, res) => {
  try {
    const [reqRows] = await db.query(
      `SELECT YEAR(cr.created_at) as year,
              COUNT(*) as total_requests,
              SUM(CASE WHEN cr.budget_type = 3 OR cr.request_type = 'OPEX' THEN 1 ELSE 0 END) as opex_count,
              SUM(CASE WHEN cr.budget_type != 3 AND COALESCE(cr.request_type, 'CAPEX') != 'OPEX' THEN 1 ELSE 0 END) as capex_count,
              SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED') THEN 1 ELSE 0 END) as approved_count,
              SUM(CASE WHEN cr.status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK') THEN 1 ELSE 0 END) as pending_count,
              SUM(CASE WHEN cr.status IN ('Rejected', 'REJECT', 'FAIL') THEN 1 ELSE 0 END) as rejected_count,
              COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as requested_amount,
              COALESCE(SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED')
                                THEN COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) ELSE 0 END), 0) as approved_amount
       FROM capex_request cr
       WHERE cr.created_at IS NOT NULL
       GROUP BY YEAR(cr.created_at)
       ORDER BY year DESC`
    );

    const [budRows] = await db.query(
      `SELECT year,
              COALESCE(SUM(budgeted_amount), 0) as budgeted_amount,
              COALESCE(SUM(committed_amount), 0) as committed_amount,
              COALESCE(SUM(budget_amount_consumed), 0) as consumed_amount
       FROM capex_allocation
       WHERE status = 'Active' AND year IS NOT NULL
       GROUP BY year`
    );

    const budMap = {};
    budRows.forEach(b => { budMap[b.year] = b; });

    const yearsSet = new Set([...reqRows.map(r => r.year), ...budRows.map(b => b.year)]);
    const reqMap = {};
    reqRows.forEach(r => { reqMap[r.year] = r; });

    const data = [...yearsSet].filter(Boolean).sort((a, b) => b - a).map(yr => {
      const r = reqMap[yr] || {};
      const b = budMap[yr] || {};
      const budgeted = Number(b.budgeted_amount || 0);
      const consumed = Number(b.consumed_amount || 0);
      const committed = Number(b.committed_amount || 0);
      return {
        year: yr,
        total_requests: Number(r.total_requests || 0),
        capex_count: Number(r.capex_count || 0),
        opex_count: Number(r.opex_count || 0),
        approved_count: Number(r.approved_count || 0),
        pending_count: Number(r.pending_count || 0),
        rejected_count: Number(r.rejected_count || 0),
        requested_amount: Number(r.requested_amount || 0),
        approved_amount: Number(r.approved_amount || 0),
        budgeted_amount: budgeted,
        committed_amount: committed,
        consumed_amount: consumed,
        utilization_pct: budgeted > 0 ? Number((((committed + consumed) / budgeted) * 100).toFixed(2)) : 0
      };
    });

    res.json({ success: true, data, total: data.length });
  } catch (err) {
    console.error('Reports yoy error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/asset-wise (Legacy Asset-Wise Summary Report)
// ─────────────────────────────────────────────────────────────
router.get('/asset-wise', async (req, res) => {
  try {
    const { year = new Date().getFullYear(), asset_group } = req.query;

    let reqWhere = 'WHERE 1=1';
    const reqParams = [];
    if (year && String(year).toLowerCase() !== 'all') {
      reqWhere += ' AND YEAR(cr.created_at) = ?';
      reqParams.push(year);
    }
    if (asset_group) {
      reqWhere += ' AND at2.asset_group = ?';
      reqParams.push(asset_group);
    }

    const [rows] = await db.query(
      `SELECT COALESCE(ag.name, 'Unassigned') as asset_group,
              COALESCE(at2.asset_name, 'Other') as asset_type,
              cr.asset_type as asset_type_id,
              COUNT(*) as total_requests,
              SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED') THEN 1 ELSE 0 END) as approved_count,
              SUM(CASE WHEN cr.status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK') THEN 1 ELSE 0 END) as pending_count,
              SUM(CASE WHEN cr.status IN ('Rejected', 'REJECT', 'FAIL') THEN 1 ELSE 0 END) as rejected_count,
              COALESCE(SUM(COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0)), 0) as requested_amount,
              COALESCE(SUM(CASE WHEN cr.status IN ('Approved', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'PO CREATED', 'ASSET CREATED')
                                THEN COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) ELSE 0 END), 0) as approved_amount
       FROM capex_request cr
       LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
       LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
       ${reqWhere}
       GROUP BY COALESCE(ag.name, 'Unassigned'), COALESCE(at2.asset_name, 'Other'), cr.asset_type
       ORDER BY requested_amount DESC`,
      reqParams
    );

    const [budRows] = await db.query(
      `SELECT asset_type,
              COALESCE(SUM(budgeted_amount), 0) as budgeted_amount,
              COALESCE(SUM(budget_amount_consumed), 0) as consumed_amount
       FROM capex_allocation
       WHERE status = 'Active' ${year && String(year).toLowerCase() !== 'all' ? 'AND year = ?' : ''}
       GROUP BY asset_type`,
      year && String(year).toLowerCase() !== 'all' ? [year] : []
    );

    const budMap = {};
    budRows.forEach(b => { budMap[b.asset_type] = b; });

    const data = rows.map(r => {
      const b = budMap[r.asset_type_id] || {};
      return {
        ...r,
        budgeted_amount: Number(b.budgeted_amount || 0),
        consumed_amount: Number(b.consumed_amount || 0)
      };
    });

    res.json({ success: true, data, total: data.length });
  } catch (err) {
    console.error('Reports asset-wise error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────────────
//  GET /api/reports/notifications
// ─────────────────────────────────────────────────────────────
/**
 * Returns the notification feed for the authenticated user,
 * including an unread count for badge display.
 *
 * @route  GET /api/reports/notifications
 * @access Private
 * @returns { success, data: Notification[], unread: number }
 */
router.get('/notifications', async (req, res) => {
  try {
    const emp_no = req.user.emp_no;

    // If the user has no employee number, return an empty feed silently
    if (!emp_no) return res.json({ success: true, data: [], unread: 0 });

    const [rows] = await db.query(
      "SELECT * FROM capex_notification WHERE emp_no = ? ORDER BY created_at DESC LIMIT 50",
      [emp_no]
    );

    const [uRows] = await db.query(
      "SELECT COUNT(*) as unread FROM capex_notification WHERE emp_no = ? AND status = 'new'",
      [emp_no]
    );
    const unread = uRows[0]?.unread || 0;

    res.json({ success: true, data: rows, unread: Number(unread) });
  } catch (err) {
    // Notification failures should not break the UI — return empty silently
    res.json({ success: true, data: [], unread: 0 });
  }
});

// ─────────────────────────────────────────────────────────────
//  PUT /api/reports/notifications/read-all
// ─────────────────────────────────────────────────────────────
/**
 * Marks all of the authenticated user's 'new' notifications
 * as 'read', clearing the unread badge in the UI.
 *
 * @route  PUT /api/reports/notifications/read-all
 * @access Private
 * @returns { success, message? }
 */
router.put('/notifications/read-all', async (req, res) => {
  try {
    const emp_no = req.user.emp_no;
    if (!emp_no) return res.json({ success: true });

    await db.query(
      "UPDATE capex_notification SET status = 'read', updated_at = NOW() WHERE emp_no = ?",
      [emp_no]
    );

    res.json({ success: true, message: 'All notifications marked read' });
  } catch (err) {
    // Fail silently to avoid disrupting the user's session
    res.json({ success: true });
  }
});

module.exports = router;
