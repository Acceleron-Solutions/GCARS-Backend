/**
 * ============================================================
 *  G-CARS 2 — Super-Admin Routes
 * ============================================================
 *  All system-administration endpoints. Most routes require the
 *  `superAdminOnly` or `cfoOrAdmin` middleware guard.
 *
 *  ── Users (superAdminOnly)
 *    GET    /users              – List all users (paginated, searchable)
 *    POST   /users              – Create a new user account
 *    PUT    /users/:id          – Update a user account
 *    DELETE /users/:id          – Soft-delete a user account
 *
 *  ── Dashboard & Allocations (cfoOrAdmin)
 *    GET    /dashboard          – Admin dashboard KPIs
 *    GET    /allocations        – List budget allocations (paginated)
 *    POST   /allocations        – Create a new allocation
 *    PUT    /allocations/:id    – Update an allocation
 *    DELETE /allocations/:id    – Soft-delete an allocation
 *
 *  ── Workflow Matrix (superAdminOnly)
 *    GET    /workflow-matrix      – List all approval matrix configs
 *    GET    /workflow-matrix/:id  – Get a single matrix config
 *    POST   /workflow-matrix      – Create / assign a matrix config
 *    DELETE /workflow-matrix/:id  – Remove a matrix config
 *
 *  ── Approval Workflow (CRUD)
 *    GET    /workflows               – List named workflow templates
 *    POST   /workflows               – Create a workflow template
 *    PUT    /workflows/:id           – Update a workflow template
 *    DELETE /workflows/:id           – Delete a workflow template
 *    GET    /workflow                – List all workflow steps
 *    POST   /workflow                – Create a workflow step
 *    PUT    /workflow/bulk-toggle    – Enable / disable all steps
 *    PUT    /workflow/:id            – Update a single step
 *    PUT    /workflow/:id/toggle     – Toggle a single step active/inactive
 *    DELETE /workflow/:id            – Delete a step
 *    PUT    /workflow-reorder        – Bulk reorder steps by position
 *    POST   /workflow-seed-defaults  – Seed default workflow configuration
 *
 *  ── Roles & Permissions
 *    GET    /roles                    – List all roles
 *    GET    /permissions              – List all permissions
 *    GET    /roles/:id/permissions    – Get permissions for a role
 *    POST   /roles/:id/permissions    – Assign permissions to a role
 *    POST   /roles                    – Create a role
 *    DELETE /roles/:id                – Delete a role
 *
 *  ── Master Data (write) — Locations, SBUs, Employees,
 *                            Broad Functions, Asset Groups,
 *                            Budget Owners, Accountants
 *    GET / POST / PUT / DELETE per entity (see banners below)
 *
 *  ── Lookup / Single-record GET endpoints (all at bottom)
 *    GET /employees/:emp_no, /locations/:id, /sbus/:id, etc.
 * ============================================================
 */

const express = require('express');
const bcrypt  = require('bcryptjs');
const db      = require('../db');
const { authMiddleware, superAdminOnly, cfoOrAdmin, financeHeadOnly } = require('../middleware/auth');
const router  = express.Router();

// Apply JWT authentication to every route in this file
router.use(authMiddleware);

// ═══════════════════════════════════════════════════════════════
//  SECTION: USERS
//  Manage login accounts in the `users` table.
//  All routes in this section require superAdminOnly.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/users - list all users with roles
router.get('/users', superAdminOnly, async (req, res) => {
  try {
    const { search = '', status = '', page = 1, limit = 20 } = req.query;
    const offset = (page - 1) * limit;
    let where = 'WHERE 1=1';
    const params = [];
    if (search) { where += ' AND (u.username LIKE ? OR u.email LIKE ? OR u.emp_no LIKE ?)'; params.push(`%${search}%`, `%${search}%`, `%${search}%`); }
    if (status) { where += ' AND u.status = ?'; params.push(status); }

    const [rows] = await db.query(
      `SELECT u.id, u.username, u.email, u.emp_no, u.user_type, u.status, u.created_at,
              GROUP_CONCAT(DISTINCT r.display_name SEPARATOR ', ') as roles,
              GROUP_CONCAT(DISTINCT r.id) as role_ids,
              (SELECT GROUP_CONCAT(DISTINCT p.name) FROM permissions p 
               JOIN permission_role pr ON pr.permission_id = p.id 
               JOIN role_user ru2 ON ru2.role_id = pr.role_id 
               WHERE ru2.user_id = u.id) as permissions_list,
              me.name as full_name, me.sbu, me.location, me.desg, me.rpt_code, me.b_func, me.b_func_id,
              u.default_flow_id
       FROM users u
       LEFT JOIN role_user ru ON ru.user_id = u.id
       LEFT JOIN roles r ON r.id = ru.role_id
       LEFT JOIN capex_master_employee me ON me.emp_no = u.emp_no
       ${where}
       GROUP BY u.id
       ORDER BY u.created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, Number(limit), Number(offset)]
    );

    const [[{ total }]] = await db.query(
      `SELECT COUNT(DISTINCT u.id) as total FROM users u ${where}`,
      params
    );

    res.json({ success: true, data: rows, total, page: Number(page), limit: Number(limit) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/users - create user
router.post('/users', superAdminOnly, async (req, res) => {
  try {
    const { 
      username, email, emp_no, password, user_type, 
      role_ids = [], status = 'Active',
      b_func, b_func_id
    } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ success: false, message: 'username, email, password required' });
    }

    const [existing] = await db.query('SELECT id FROM users WHERE email = ? OR username = ?', [email, username]);
    if (existing.length) return res.status(409).json({ success: false, message: 'User already exists' });

    const hashed = await bcrypt.hash(password, 10);
    const [result] = await db.query(
      'INSERT INTO users (username, email, emp_no, password, user_type, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW(), NOW())',
      [username, email, emp_no || null, hashed, user_type || 'user', status]
    );
    const userId = result.insertId;

    if (emp_no) {
      await db.query(`
        INSERT INTO capex_master_employee (emp_no, name, email, sbu, location, rpt_code, b_func, b_func_id, status, created_at, sbu_id, location_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?)
        ON DUPLICATE KEY UPDATE name=VALUES(name), email=VALUES(email), sbu=VALUES(sbu), location=VALUES(location), rpt_code=VALUES(rpt_code), b_func=VALUES(b_func), b_func_id=VALUES(b_func_id), status=VALUES(status), sbu_id=VALUES(sbu_id), location_id=VALUES(location_id)
      `, [emp_no, req.body.full_name || username, email, req.body.sbu || '', req.body.location || '', req.body.rpt_code || '', b_func || '', b_func_id || null, status, req.body.sbu_id || 1, req.body.location_id || 1]);
    }

    if (role_ids.length) {
      const roleInserts = role_ids.map(rid => [userId, rid]);
      await db.query('INSERT INTO role_user (user_id, role_id) VALUES ?', [roleInserts]);
    }

    res.status(201).json({ success: true, message: 'User created', id: userId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/users/:id - update user
router.put('/users/:id', superAdminOnly, async (req, res) => {
  try {
    const { 
      username, email, emp_no, user_type, status, 
      role_ids, password,
      b_func, b_func_id
    } = req.body;
    const updates = [];
    const params = [];

    if (username) { updates.push('username = ?'); params.push(username); }
    if (email) { updates.push('email = ?'); params.push(email); }
    if (emp_no !== undefined) { updates.push('emp_no = ?'); params.push(emp_no); }
    if (user_type) { updates.push('user_type = ?'); params.push(user_type); }
    if (status) { updates.push('status = ?'); params.push(status); }
    if (password) { const h = await bcrypt.hash(password, 10); updates.push('password = ?'); params.push(h); }
    updates.push('updated_at = NOW()');
    params.push(req.params.id);

    await db.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);

    const [u] = await db.query('SELECT username, email, emp_no FROM users WHERE id = ?', [req.params.id]);
    if (u.length && u[0].emp_no) {
      await db.query(`
        INSERT INTO capex_master_employee (emp_no, name, email, sbu, location, rpt_code, b_func, b_func_id, status, created_at, sbu_id, location_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?)
        ON DUPLICATE KEY UPDATE name=VALUES(name), email=VALUES(email), sbu=VALUES(sbu), location=VALUES(location), rpt_code=VALUES(rpt_code), b_func=VALUES(b_func), b_func_id=VALUES(b_func_id), status=VALUES(status), sbu_id=VALUES(sbu_id), location_id=VALUES(location_id)
      `, [u[0].emp_no, req.body.full_name || u[0].username, u[0].email, req.body.sbu || '', req.body.location || '', req.body.rpt_code || '', b_func || '', b_func_id || null, status || 'Active', req.body.sbu_id || 1, req.body.location_id || 1]);
    }

    if (role_ids !== undefined) {
      await db.query('DELETE FROM role_user WHERE user_id = ?', [req.params.id]);
      if (role_ids.length) {
        const roleInserts = role_ids.map(rid => [req.params.id, rid]);
        await db.query('INSERT INTO role_user (user_id, role_id) VALUES ?', [roleInserts]);
      }
    }

    res.json({ success: true, message: 'User updated' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/users/:id - deactivate
router.delete('/users/:id', superAdminOnly, async (req, res) => {
  try {
    await db.query("UPDATE users SET status = 'Inactive', updated_at = NOW() WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'User deactivated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────
// CFO & ADMIN SHARED ROUTES (Lower Restriction)
// ─────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════
//  SECTION: DASHBOARD & ADMIN KPIs
//  High-level statistics for the admin overview page.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/dashboard - system metrics
router.get('/dashboard', cfoOrAdmin, async (req, res) => {
  try {
    const [resUsers] = await db.query('SELECT COUNT(*) as totalUsers FROM users WHERE status = "Active"');
    const [resRequests] = await db.query('SELECT COUNT(*) as totalRequests FROM capex_request');
    let activeYear = new Date().getFullYear();
    try {
      const [setRows] = await db.query("SELECT setting_value FROM system_settings WHERE setting_key = 'active_calendar_year' LIMIT 1");
      if (setRows.length > 0 && Number(setRows[0].setting_value)) activeYear = Number(setRows[0].setting_value);
    } catch { /* ignore */ }
    const yr = req.query.year ? Number(req.query.year) : activeYear;

    const [resRequestsYr] = await db.query('SELECT COUNT(*) as totalRequests FROM capex_request WHERE YEAR(created_at) = ?', [yr]);
    const [resPending] = await db.query("SELECT COUNT(*) as pendingRequests FROM capex_request WHERE YEAR(created_at) = ? AND status IN ('Pending', 'Initiated', 'IN PROGRESS', 'IN STOCK')", [yr]);
    const [resApproved] = await db.query("SELECT COUNT(*) as approvedRequests FROM capex_request WHERE YEAR(created_at) = ? AND status IN ('Approved', 'COMPLETE', 'PO CREATED', 'SANCTION NUMBER GENERATED', 'ASSET CREATED')", [yr]);
    const [resRejected] = await db.query("SELECT COUNT(*) as rejectedRequests FROM capex_request WHERE YEAR(created_at) = ? AND status IN ('Rejected', 'REJECT', 'FAIL')", [yr]);
    const [resEmployees] = await db.query('SELECT COUNT(*) as totalEmployees FROM capex_master_employee WHERE status = "Active"');
    const [resBudget] = await db.query('SELECT COALESCE(SUM(budgeted_amount),0) as totalBudget FROM capex_allocation WHERE status = "Active" AND year = ?', [yr]);
    const [resConsumed] = await db.query('SELECT COALESCE(SUM(budget_amount_consumed),0) as consumedBudget FROM capex_allocation WHERE status = "Active" AND year = ?', [yr]);
    const [resCommitted] = await db.query('SELECT COALESCE(SUM(committed_amount),0) as committedBudget FROM capex_allocation WHERE status = "Active" AND year = ?', [yr]);

    // Recent requests for active calendar year
    const [recentRequests] = await db.query(
      `SELECT cr.capex_no, cr.status, cr.created_at, cr.asset_name,
              me.name as requester_name
       FROM capex_request cr
       LEFT JOIN capex_master_employee me ON me.emp_no = cr.emp_no
       WHERE YEAR(cr.created_at) = ?
       ORDER BY cr.created_at DESC LIMIT 10`,
      [yr]
    );

    res.json({
      success: true,
      activeYear: yr,
      stats: { 
        totalUsers: resUsers[0]?.totalUsers || 0, 
        totalRequests: resRequestsYr[0]?.totalRequests || 0, 
        pendingRequests: resPending[0]?.pendingRequests || 0, 
        approvedRequests: resApproved[0]?.approvedRequests || 0, 
        rejectedRequests: resRejected[0]?.rejectedRequests || 0, 
        totalEmployees: resEmployees[0]?.totalEmployees || 0, 
        totalBudget: resBudget[0]?.totalBudget || 0, 
        consumedBudget: resConsumed[0]?.consumedBudget || 0,
        committedBudget: resCommitted[0]?.committedBudget || 0
      },
      recentRequests,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: BUDGET ALLOCATIONS
//  CRUD for budget allocations and related budget entities.
//  Requires cfoOrAdmin access.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/allocations - list allocations with pagination/filters
router.get('/allocations', financeHeadOnly, async (req, res) => {
  try {
    const { year, page = 1, limit = 50, search = '', asset_group, budget_type, budget_entity } = req.query;
    const offset = (Number(page) - 1) * Number(limit);
    
    let baseQ = `FROM capex_allocation ca
                LEFT JOIN capex_budget_entity be ON be.id = ca.budget_entity
                LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
                LEFT JOIN capex_master_asset_group ag ON ag.id = ca.asset_group
                LEFT JOIN capex_budget_type bt ON bt.id = ca.budget_type
                WHERE ca.status != 'Delete'`;
    const params = [];
    
    if (year && String(year).toLowerCase() !== 'all') { baseQ += ' AND ca.year = ?'; params.push(year); }
    if (budget_entity) { baseQ += ' AND ca.budget_entity = ?'; params.push(budget_entity); }
    if (asset_group) { baseQ += ' AND ca.asset_group = ?'; params.push(asset_group); }
    if (budget_type) { baseQ += ' AND ca.budget_type = ?'; params.push(budget_type); }
    if (search) {
      baseQ += ' AND (be.entity_name LIKE ? OR at2.asset_name LIKE ? OR ag.name LIKE ? OR ca.description LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s, s);
    }

    // Count total
    const [countRows] = await db.query(`SELECT COUNT(*) as cnt ${baseQ}`, params);
    const total = countRows[0].cnt;

    const dataQ = `SELECT ca.*, be.entity_name, ag.name as asset_group_name,
                          at2.asset_name as asset_type_name, at2.procurement_indicator,
                          bt.budget_type as budget_type_name
                  ${baseQ}
                  ORDER BY ca.year DESC, ca.created_at DESC LIMIT ? OFFSET ?`;
    
    const dataParams = [...params, Number(limit), offset];
    const [rows] = await db.query(dataQ, dataParams);
    
    res.json({ success: true, data: rows, total });
  } catch (err) {
    console.error('Allocation list error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/allocations - create allocation (matches legacy BudgetController::capexAllocationSave)
router.post('/allocations', financeHeadOnly, async (req, res) => {
  try {
    let { sbu_id, bfun_id, loc_id, asset_group, asset_type, budget_type, budgeted_amount, year, description, procurement } = req.body;
    
    let budget_entity = req.body.budget_entity;

    // Apply defaults for OPEX budget if specific fields are not provided
    if (budget_type == 3) {
      if (!sbu_id) sbu_id = 11;
      if (!bfun_id) bfun_id = 999;
    }

    const finalLocId = loc_id ? loc_id : null;

    if (!budget_entity && sbu_id && bfun_id) {
      // Find or create entity (Location is optional; NULL = All Locations)
      const [existing] = await db.query(
        "SELECT id FROM capex_budget_entity WHERE sbu_id = ? AND b_fun_id = ? AND COALESCE(loc_id, 0) = COALESCE(?, 0) AND status != 'Delete'",
        [sbu_id, bfun_id, finalLocId]
      );

      if (existing.length > 0) {
        budget_entity = existing[0].id;
      } else {
        const [[sbu]] = await db.query("SELECT sbu_name FROM capex_master_sbu_master WHERE id = ?", [sbu_id]);
        const [[fun]] = await db.query("SELECT b_func FROM capex_master_broad_function WHERE id = ?", [bfun_id]);
        let loc = null;
        if (finalLocId) {
          const [[locRow]] = await db.query("SELECT location FROM capex_master_location WHERE id = ?", [finalLocId]);
          loc = locRow;
        }
        
        const entityName = [sbu?.sbu_name, fun?.b_func, loc?.location].filter(Boolean).join('-') || 'ALL';
        
        const [entResult] = await db.query(
          "INSERT INTO capex_budget_entity (entity_name, sbu_id, b_fun_id, loc_id, created_by, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'Active', NOW(), NOW())",
          [entityName, sbu_id, bfun_id, finalLocId, req.user?.id || null]
        );
        budget_entity = entResult.insertId;
      }
    }

    if (!budget_entity) {
      return res.status(400).json({ success: false, message: 'Budget Entity or SBU & Broad Function combination required' });
    }

    const finalYear = Number(year) || new Date().getFullYear();
    const finalAssetType = asset_type ? Number(asset_type) : null;

    // Legacy duplicate guard: same entity + asset_type + budget_type + year
    const [dupRows] = await db.query(
      `SELECT id FROM capex_allocation
       WHERE budget_entity = ? AND COALESCE(asset_type, 0) = COALESCE(?, 0)
         AND budget_type = ? AND year = ? AND status != 'Delete'
       LIMIT 1`,
      [budget_entity, finalAssetType, budget_type, finalYear]
    );
    if (dupRows.length > 0) {
      return res.status(409).json({ success: false, message: 'Budget allocation already exists for this Entity, Asset Type, Budget Type & Year!' });
    }

    // Auto-resolve procurement indicator from asset type if not explicitly provided
    let finalProcurement = procurement || null;
    if (!finalProcurement && finalAssetType) {
      const [atRow] = await db.query('SELECT procurement_indicator FROM capex_master_asset_type WHERE id = ? LIMIT 1', [finalAssetType]);
      if (atRow.length > 0) finalProcurement = atRow[0].procurement_indicator || null;
    }

    const [result] = await db.query(
      `INSERT INTO capex_allocation (budget_entity, asset_group, asset_type, budget_type, budgeted_amount, procurement, year, description, created_by, status, created_at, updated_at) 
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', NOW(), NOW())`,
      [budget_entity, asset_group, finalAssetType, budget_type, budgeted_amount, finalProcurement, finalYear, description || '', req.user?.id || null]
    );
    res.status(201).json({ success: true, id: result.insertId, message: 'Budget added successfully!' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/allocations/bulk-upload - Bulk CSV/Excel upload of budgets (CFO / Finance / Admin)
router.post('/allocations/bulk-upload', financeHeadOnly, async (req, res) => {
  try {
    const { allocations = [], defaultYear } = req.body;
    if (!Array.isArray(allocations) || allocations.length === 0) {
      return res.status(400).json({ success: false, message: 'No budget rows provided for upload.' });
    }

    const [sbuRows]  = await db.query("SELECT id, sbu_name FROM capex_master_sbu_master WHERE status != 'Delete'").catch(() => db.query("SELECT id, sbu_name FROM capex_master_sbu_master"));
    const [funRows]  = await db.query("SELECT id, b_func FROM capex_master_broad_function");
    const [locRows]  = await db.query("SELECT id, loc_code, location FROM capex_master_location");
    const [agRows]   = await db.query("SELECT id, name FROM capex_master_asset_group");
    const [atRows]   = await db.query("SELECT id, asset_name, asset_group FROM capex_master_asset_type");
    const [btRows]   = await db.query("SELECT id, budget_type FROM capex_budget_type");

    const norm = (v) => String(v ?? '').trim().toLowerCase();

    const findMaster = (list, rawVal, keys) => {
      if (rawVal === undefined || rawVal === null || String(rawVal).trim() === '') return null;
      const v = norm(rawVal);
      if (/^\d+$/.test(v)) {
        const byId = list.find(x => String(x.id) === v);
        if (byId) return byId;
      }
      return list.find(x => keys.some(k => norm(x[k]) === v)) ||
             list.find(x => keys.some(k => norm(x[k]).includes(v) || v.includes(norm(x[k])))) ||
             null;
    };

    let created = 0;
    let updated = 0;
    const errors = [];
    const currentYear = Number(defaultYear) || new Date().getFullYear();

    for (let i = 0; i < allocations.length; i++) {
      const row = allocations[i] || {};
      const rowNum = i + 2; // 1-indexed + header row

      const rawAmount = String(row.budgeted_amount ?? row.amount ?? '').replace(/[₹,\s]/g, '');
      const amount = Number(rawAmount);
      if (rawAmount === '' || isNaN(amount) || amount < 0) {
        errors.push(`Row ${rowNum}: Invalid amount "${row.budgeted_amount ?? row.amount ?? ''}"`);
        continue;
      }

      // Resolve Budget Type (default 1 = CAPEX Budgeted)
      const rawBt = norm(row.budget_type || 'CAPEX Budgeted');
      let budgetTypeId = 1;
      if (rawBt === '3' || rawBt.includes('opex')) budgetTypeId = 3;
      else if (rawBt === '2' || rawBt.includes('non')) budgetTypeId = 2;
      else if (rawBt === '4' || rawBt.includes('bulk')) budgetTypeId = 4;
      else {
        const btMatch = findMaster(btRows, row.budget_type, ['budget_type']);
        if (btMatch) budgetTypeId = btMatch.id;
      }

      // Resolve Asset Type & Asset Group (treat "ALL" or blank asset_type as wildcard NULL)
      const isAllVal = (v) => {
        const n = norm(v);
        return !n || n === 'all' || n === '*' || n === 'all types' || n === 'all sbu' || n === 'all locations' || n === 'all functions';
      };

      let atMatch = isAllVal(row.asset_type) ? null : findMaster(atRows, row.asset_type, ['asset_name']);
      let agMatch = findMaster(agRows, row.asset_group, ['name']);
      if (!agMatch && atMatch) {
        agMatch = agRows.find(g => String(g.id) === String(atMatch.asset_group)) || null;
      }
      if (!agMatch) {
        const gNorm = norm(row.asset_group);
        if (gNorm === 'non it' || gNorm === 'non-it' || gNorm === 'non_it') {
          agMatch = agRows.find(g => norm(g.name).includes('non')) || agRows[1] || agRows[0];
        } else if (gNorm === 'it') {
          agMatch = agRows.find(g => norm(g.name) === 'it') || agRows[0];
        }
      }
      if (!agMatch) {
        errors.push(`Row ${rowNum}: Unknown Asset Group "${row.asset_group || ''}" (use IT or Non IT)`);
        continue;
      }

      const assetGroupId = agMatch.id;
      const assetTypeId  = atMatch ? atMatch.id : null;

      // Resolve SBU, Broad Function, Location -> Budget Entity ("ALL" or blank = global wildcard NULL)
      let budgetEntityId = row.budget_entity && /^\d+$/.test(String(row.budget_entity).trim())
        ? Number(row.budget_entity)
        : null;

      if (!budgetEntityId) {
        const rawSbu = row.sbu ?? row.sbu_id ?? '';
        const rawFun = row.broad_function ?? row.b_func ?? row.bfun_id ?? '';
        const rawLoc = row.location ?? row.loc_id ?? row.loc_code ?? '';

        const sbuIsAll = isAllVal(rawSbu);
        const funIsAll = isAllVal(rawFun);
        const locIsAll = isAllVal(rawLoc);

        const sbuMatch = sbuIsAll ? null : findMaster(sbuRows, rawSbu, ['sbu_name']);
        const funMatch = funIsAll ? null : findMaster(funRows, rawFun, ['b_func']);
        const locMatch = locIsAll ? null : findMaster(locRows, rawLoc, ['location', 'loc_code']);

        if (!sbuIsAll && !sbuMatch) {
          errors.push(`Row ${rowNum}: Unknown SBU "${rawSbu}" (use exact SBU name or "ALL")`);
          continue;
        }
        if (!funIsAll && !funMatch) {
          errors.push(`Row ${rowNum}: Unknown Broad Function "${rawFun}" (use exact name or "ALL")`);
          continue;
        }
        if (!locIsAll && !locMatch) {
          errors.push(`Row ${rowNum}: Unknown Location "${rawLoc}" (use exact location/code or "ALL")`);
          continue;
        }

        const sbuId = sbuMatch ? sbuMatch.id : null;
        const funId = funMatch ? funMatch.id : null;
        const locId = locMatch ? locMatch.id : null;

        const [existingEnt] = await db.query(
          `SELECT id FROM capex_budget_entity
           WHERE COALESCE(sbu_id, 0) = COALESCE(?, 0)
             AND COALESCE(b_fun_id, 0) = COALESCE(?, 0)
             AND COALESCE(loc_id, 0) = COALESCE(?, 0)
             AND status != 'Delete'
           LIMIT 1`,
          [sbuId, funId, locId]
        );

        if (existingEnt.length > 0) {
          budgetEntityId = existingEnt[0].id;
        } else {
          const entityName = `${sbuMatch?.sbu_name || 'ALL'} - ${funMatch?.b_func || 'ALL'} - ${locMatch?.location || 'ALL'}`;
          const [entRes] = await db.query(
            "INSERT INTO capex_budget_entity (entity_name, sbu_id, b_fun_id, loc_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'Active', NOW(), NOW())",
            [entityName, sbuId, funId, locId]
          );
          budgetEntityId = entRes.insertId;
        }
      }

      const rowYear = req.body.overrideYear ? currentYear : (Number(row.year) || currentYear);
      const desc    = row.description || row.remarks || '';

      // Upsert check: match active allocation for same entity + group + asset_type + budget_type + year
      const [existingAlloc] = await db.query(
        `SELECT id FROM capex_allocation
         WHERE budget_entity = ?
           AND asset_group = ?
           AND COALESCE(asset_type, 0) = COALESCE(?, 0)
           AND budget_type = ?
           AND year = ?
           AND status != 'Delete'
         LIMIT 1`,
        [budgetEntityId, assetGroupId, assetTypeId, budgetTypeId, rowYear]
      );

      if (existingAlloc.length > 0) {
        await db.query(
          "UPDATE capex_allocation SET budgeted_amount = ?, description = ?, status = 'Active', updated_at = NOW() WHERE id = ?",
          [amount, desc, existingAlloc[0].id]
        );
        updated++;
      } else {
        await db.query(
          `INSERT INTO capex_allocation (budget_entity, asset_group, asset_type, budget_type, budgeted_amount, year, description, created_by, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active', NOW(), NOW())`,
          [budgetEntityId, assetGroupId, assetTypeId, budgetTypeId, amount, rowYear, desc, req.user?.id || null]
        );
        created++;
      }
    }

    res.json({
      success: true,
      created,
      updated,
      failed: errors.length,
      errors,
      message: `Processed ${created + updated} budget row(s) (${created} created, ${updated} updated${errors.length ? `, ${errors.length} skipped` : ''}).`
    });
  } catch (err) {
    console.error('Bulk allocation upload error:', err);
    res.status(500).json({ success: false, message: 'Failed to process bulk budget upload.' });
  }
});

// POST /api/superadmin/allocations/copy-year - Initialize a new Calendar Year's budgets with ₹0 allocated/committed/consumed
router.post('/allocations/copy-year', financeHeadOnly, async (req, res) => {
  try {
    const sourceYear = Number(req.body.sourceYear);
    const targetYear = Number(req.body.targetYear);

    if (!sourceYear || !targetYear || sourceYear === targetYear) {
      return res.status(400).json({ success: false, message: 'Please provide distinct valid Source Calendar Year and Target Calendar Year' });
    }

    const [srcRows] = await db.query(
      "SELECT * FROM capex_allocation WHERE year = ? AND status = 'Active'",
      [sourceYear]
    );
    if (!srcRows.length) {
      return res.status(404).json({ success: false, message: `No active budget allocations found for Calendar Year ${sourceYear}` });
    }

    let created = 0;
    let reset = 0;

    // Reset all existing active allocations in targetYear to ₹0
    const [resetRes] = await db.query(
      `UPDATE capex_allocation
       SET budgeted_amount = 0, committed_amount = 0, budget_amount_consumed = 0, updated_at = NOW()
       WHERE year = ? AND status != 'Delete'`,
      [targetYear]
    );
    reset = resetRes.affectedRows || 0;

    for (const src of srcRows) {
      const [exists] = await db.query(
        `SELECT id FROM capex_allocation
         WHERE budget_entity = ? AND asset_group = ? AND COALESCE(asset_type, 0) = COALESCE(?, 0)
           AND budget_type = ? AND year = ? AND status != 'Delete'
         LIMIT 1`,
        [src.budget_entity, src.asset_group, src.asset_type, src.budget_type, targetYear]
      );
      if (exists.length > 0) {
        continue;
      }

      await db.query(
        `INSERT INTO capex_allocation
         (budget_entity, asset_group, asset_type, budget_type, budgeted_amount, committed_amount, budget_amount_consumed, procurement, year, description, created_by, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, 'Active', NOW(), NOW())`,
        [
          src.budget_entity,
          src.asset_group,
          src.asset_type,
          src.budget_type,
          src.procurement || null,
          targetYear,
          `Initialized for Calendar Year ${targetYear}`,
          req.user?.id || null
        ]
      );
      created++;
    }

    // Persist active_calendar_year so Admin Dashboard and Reports switch to the newly initialized Calendar Year
    await db.query(
      `INSERT INTO system_settings (setting_key, setting_value)
       VALUES ('active_calendar_year', ?)
       ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_at = NOW()`,
      [String(targetYear)]
    );

    res.json({
      success: true,
      created,
      reset,
      activeYear: targetYear,
      message: `Calendar Year ${targetYear} initialized with ₹0 allocated (${created} created, ${reset} existing reset to ₹0). Dashboard switched to ${targetYear}.`
    });
  } catch (err) {
    console.error('Copy year budget error:', err);
    res.status(500).json({ success: false, message: 'Failed to initialize new calendar year' });
  }
});

// PUT /api/superadmin/allocations/:id
router.put('/allocations/:id', financeHeadOnly, async (req, res) => {
  try {
    const { budgeted_amount, description, status } = req.body;
    const [existing] = await db.query('SELECT committed_amount, budget_amount_consumed FROM capex_allocation WHERE id = ? LIMIT 1', [req.params.id]);
    if (!existing.length) return res.status(404).json({ success: false, message: 'Allocation not found' });

    const utilized = Number(existing[0].committed_amount || 0) + Number(existing[0].budget_amount_consumed || 0);
    if (Number(budgeted_amount) < utilized) {
      return res.status(400).json({
        success: false,
        message: `Budget amount cannot be less than already committed + consumed (₹${utilized.toLocaleString('en-IN')}).`
      });
    }

    await db.query(
      `UPDATE capex_allocation SET budgeted_amount = ?, description = ?, status = ?, created_by = ?, updated_at = NOW() WHERE id = ?`,
      [budgeted_amount, description, status || 'Active', req.user?.id || null, req.params.id]
    );
    res.json({ success: true, message: 'Budget updated successfully!' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/allocations/:id/toggle - Active/Inactive switch (legacy capexAllocationStatusSave)
router.put('/allocations/:id/toggle', financeHeadOnly, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT status FROM capex_allocation WHERE id = ? LIMIT 1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Allocation not found' });
    const nextStatus = rows[0].status === 'Active' ? 'Inactive' : 'Active';
    await db.query('UPDATE capex_allocation SET status = ?, created_by = ?, updated_at = NOW() WHERE id = ?', [nextStatus, req.user?.id || null, req.params.id]);
    res.json({ success: true, status: nextStatus, message: `Budget status changed to ${nextStatus}` });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/allocations/:id (legacy capexAllocationDelete: block delete if linked requests exist)
router.delete('/allocations/:id', financeHeadOnly, async (req, res) => {
  try {
    const [linked] = await db.query('SELECT id FROM capex_request WHERE budget_allocation_id = ? LIMIT 1', [req.params.id]);
    if (linked.length > 0) {
      return res.status(400).json({ success: false, message: 'Budget delete failed: Requests already exist against this budget allocation!' });
    }
    await db.query("UPDATE capex_allocation SET status = 'Delete', created_by = ?, updated_at = NOW() WHERE id = ?", [req.user?.id || null, req.params.id]);
    res.json({ success: true, message: 'Budget deleted successfully!' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ── BUDGET ENTITIES (Budget Allotment Units — matches legacy BudgetController::budgetEntity*) ──

// GET /api/superadmin/budget-entities
router.get('/budget-entities', cfoOrAdmin, async (req, res) => {
  try {
    const { include_all, search = '' } = req.query;
    let where = include_all ? "WHERE be.status != 'Delete'" : "WHERE be.status = 'Active'";
    const params = [];
    if (search) {
      where += ' AND (be.entity_name LIKE ? OR s.sbu_name LIKE ? OR bf.b_func LIKE ? OR l.location LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s, s);
    }
    const [rows] = await db.query(
      `SELECT be.id, be.entity_name, be.sbu_id, be.b_fun_id, be.loc_id, be.status, be.created_at,
              s.sbu_name, bf.b_func as b_fun_name, l.location as loc_name,
              (SELECT COUNT(*) FROM capex_allocation ca WHERE ca.budget_entity = be.id AND ca.status != 'Delete') as allocation_count,
              (SELECT COALESCE(SUM(ca.budgeted_amount), 0) FROM capex_allocation ca WHERE ca.budget_entity = be.id AND ca.status = 'Active') as total_budgeted
       FROM capex_budget_entity be
       LEFT JOIN capex_master_sbu_master s ON s.id = be.sbu_id
       LEFT JOIN capex_master_broad_function bf ON bf.id = be.b_fun_id
       LEFT JOIN capex_master_location l ON l.id = be.loc_id
       ${where}
       ORDER BY be.id DESC`,
      params
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error('Budget entities fetch error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/budget-entities - create or update matching Budget Entity (Finance Head only)
router.post('/budget-entities', financeHeadOnly, async (req, res) => {
  try {
    const sbu_id = req.body.sbu_id ? Number(req.body.sbu_id) : null;
    const b_fun_id = req.body.b_fun_id ? Number(req.body.b_fun_id) : null;
    const loc_id = req.body.loc_id ? Number(req.body.loc_id) : null;
    let entity_name = (req.body.entity_name || '').trim();

    if (!entity_name) {
      const parts = [];
      if (sbu_id) { const [[r]] = await db.query('SELECT sbu_name FROM capex_master_sbu_master WHERE id = ?', [sbu_id]); if (r?.sbu_name) parts.push(r.sbu_name); }
      if (b_fun_id) { const [[r]] = await db.query('SELECT b_func FROM capex_master_broad_function WHERE id = ?', [b_fun_id]); if (r?.b_func) parts.push(r.b_func); }
      if (loc_id) { const [[r]] = await db.query('SELECT location FROM capex_master_location WHERE id = ?', [loc_id]); if (r?.location) parts.push(r.location); }
      entity_name = parts.length ? parts.join('-') : 'ALL-ALL-ALL';
    }

    const [dup] = await db.query(
      `SELECT id, entity_name FROM capex_budget_entity
       WHERE COALESCE(sbu_id, 0) = COALESCE(?, 0)
         AND COALESCE(b_fun_id, 0) = COALESCE(?, 0)
         AND COALESCE(loc_id, 0) = COALESCE(?, 0)
         AND status != 'Delete'
       LIMIT 1`,
      [sbu_id, b_fun_id, loc_id]
    );
    if (dup.length > 0) {
      await db.query(
        `UPDATE capex_budget_entity
         SET entity_name = ?, sbu_id = ?, b_fun_id = ?, loc_id = ?, status = 'Active', created_by = ?, updated_at = NOW()
         WHERE id = ?`,
        [entity_name, sbu_id, b_fun_id, loc_id, req.user?.id || null, dup[0].id]
      );
      return res.json({
        success: true,
        updated: true,
        id: dup[0].id,
        entity_name,
        message: 'Similar budget entity already exists — updated existing entity!',
      });
    }

    // Check if a broader entity already exists covering All SBUs / All Locations / All Broad Functions
    const [broader] = await db.query(
      `SELECT id, entity_name, sbu_id, b_fun_id, loc_id FROM capex_budget_entity
       WHERE status != 'Delete'
         AND (COALESCE(sbu_id, 0) = 0 OR COALESCE(sbu_id, 0) = COALESCE(?, 0))
         AND (COALESCE(b_fun_id, 0) = 0 OR COALESCE(b_fun_id, 0) = COALESCE(?, 0))
         AND (COALESCE(loc_id, 0) = 0 OR COALESCE(loc_id, 0) = COALESCE(?, 0))
       ORDER BY (COALESCE(sbu_id, 0) = COALESCE(?, 0)) DESC,
                (COALESCE(b_fun_id, 0) = COALESCE(?, 0)) DESC,
                (COALESCE(loc_id, 0) = COALESCE(?, 0)) DESC,
                id DESC
       LIMIT 1`,
      [sbu_id, b_fun_id, loc_id, sbu_id, b_fun_id, loc_id]
    );
    if (broader.length > 0) {
      await db.query(
        `UPDATE capex_budget_entity
         SET status = 'Active', created_by = ?, updated_at = NOW()
         WHERE id = ?`,
        [req.user?.id || null, broader[0].id]
      );
      return res.json({
        success: true,
        updated: true,
        id: broader[0].id,
        entity_name: broader[0].entity_name,
        message: `Similar budget entity (${broader[0].entity_name}) already exists for All SBUs/Locations — updated existing entity!`,
      });
    }

    const [resIns] = await db.query(
      `INSERT INTO capex_budget_entity (entity_name, sbu_id, b_fun_id, loc_id, created_by, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'Active', NOW(), NOW())`,
      [entity_name, sbu_id, b_fun_id, loc_id, req.user?.id || null]
    );
    res.status(201).json({ success: true, id: resIns.insertId, entity_name, message: 'Budget entity added successfully!' });
  } catch (err) {
    console.error('Create budget entity error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/budget-entities/:id - edit Budget Entity (Finance Head only)
router.put('/budget-entities/:id', financeHeadOnly, async (req, res) => {
  try {
    const sbu_id = req.body.sbu_id ? Number(req.body.sbu_id) : null;
    const b_fun_id = req.body.b_fun_id ? Number(req.body.b_fun_id) : null;
    const loc_id = req.body.loc_id ? Number(req.body.loc_id) : null;
    const entity_name = (req.body.entity_name || '').trim();

    const [dup] = await db.query(
      `SELECT id FROM capex_budget_entity
       WHERE COALESCE(sbu_id, 0) = COALESCE(?, 0)
         AND COALESCE(b_fun_id, 0) = COALESCE(?, 0)
         AND COALESCE(loc_id, 0) = COALESCE(?, 0)
         AND id != ? AND status != 'Delete'
       LIMIT 1`,
      [sbu_id, b_fun_id, loc_id, req.params.id]
    );
    if (dup.length > 0) {
      return res.status(409).json({ success: false, message: 'Another Budget Entity already exists for this combination!' });
    }

    await db.query(
      `UPDATE capex_budget_entity SET entity_name = ?, sbu_id = ?, b_fun_id = ?, loc_id = ?, created_by = ?, updated_at = NOW() WHERE id = ?`,
      [entity_name || 'ALL', sbu_id, b_fun_id, loc_id, req.user?.id || null, req.params.id]
    );
    res.json({ success: true, message: 'Budget entity updated successfully!' });
  } catch (err) {
    console.error('Update budget entity error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/budget-entities/:id/toggle - toggle Active/Inactive (Finance Head only)
router.put('/budget-entities/:id/toggle', financeHeadOnly, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT status FROM capex_budget_entity WHERE id = ? LIMIT 1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Budget entity not found' });
    const nextStatus = rows[0].status === 'Active' ? 'Inactive' : 'Active';
    await db.query('UPDATE capex_budget_entity SET status = ?, created_by = ?, updated_at = NOW() WHERE id = ?', [nextStatus, req.user?.id || null, req.params.id]);
    res.json({ success: true, status: nextStatus, message: `Budget entity status changed to ${nextStatus}` });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/employees/search
router.get('/employees/search', cfoOrAdmin, async (req, res) => {
    try {
      const { q } = req.query;
      if (!q || q.length < 2) return res.json({ success: true, data: [] });
      const [rows] = await db.query(`
        SELECT emp_no, name, desg, sbu, location 
        FROM capex_master_employee 
        WHERE (name LIKE ? OR emp_no LIKE ?) AND status = 'Active'
        LIMIT 20
      `, [`%${q}%`, `%${q}%`]);
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Server error' });
    }
});

// GET /api/superadmin/masters - combined masters for dropdowns
router.get('/masters', cfoOrAdmin, async (req, res) => {
    try {
        const [assetGroups] = await db.query("SELECT id, name FROM capex_master_asset_group WHERE status = 'Active'");
        const [sbus] = await db.query("SELECT id, sbu_name as name FROM capex_master_sbu_master WHERE status = 'Active'");
        const [functions] = await db.query("SELECT id, b_func as name FROM capex_master_broad_function WHERE status = 'Active'");
        res.json({ success: true, assetGroups, sbus, functions });
    } catch (err) {
        console.error(err);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: SYSTEM SETTINGS
//  Global key/value application settings (e.g. fiscal year,
//  request limits, feature flags).
// ═══════════════════════════════════════════════════════════════

async function ensureSettingsTable() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS system_settings (
      setting_key VARCHAR(100) PRIMARY KEY,
      setting_value TEXT,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
  `);
}

// GET /api/superadmin/settings - fetch system settings (Shared)
router.get('/settings', cfoOrAdmin, async (req, res) => {
  try {
    await ensureSettingsTable();
    const [rows] = await db.query('SELECT * FROM system_settings');
    const settings = rows.reduce((acc, row) => {
      acc[row.setting_key] = row.setting_value === 'true' ? true : row.setting_value === 'false' ? false : row.setting_value;
      return acc;
    }, {});
    res.json({ success: true, settings });
  } catch (err) {
    console.error('Settings fetch error:', err);
    res.status(500).json({ success: false });
  }
});

// POST /api/superadmin/settings - update a system setting (Shared)
router.post('/settings', cfoOrAdmin, async (req, res) => {
  try {
    await ensureSettingsTable();
    const { key, value } = req.body;
    const strValue = String(value);
    await db.query(
      'INSERT INTO system_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = ?',
      [key, strValue, strValue]
    );
    res.json({ success: true });
  } catch (err) {
    console.error('Settings save error:', err);
    res.status(500).json({ success: false });
  }
});

// ═══════════════════════════════════════════════════════════════
//  SECTION: WORKFLOW MATRIX & ASSET MASTERS (CFO / Finance / Admin / SuperAdmin)
//  Maps workflow templates to specific SBU/function/asset combinations
//  and manages Asset Types & Asset Groups.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/workflow-matrix - List all mappings grouped by matrix_id + owner
router.get('/workflow-matrix', cfoOrAdmin, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT m.id, CONCAT(m.id, '_', COALESCE(c.broad_function_head, '0')) as unique_id, 
              m.asset_group, m.asset_type, m.status,
              ag.name as asset_group_name, at2.asset_name as asset_type_name,
              GROUP_CONCAT(DISTINCT c.sbu) as sbu, 
              GROUP_CONCAT(DISTINCT c.b_fun) as b_fun,
              c.broad_function_head as owner_id,
              bfh.head as owner_name, me.name as emp_name
       FROM capex_budget_determination_matrix m
       LEFT JOIN capex_master_asset_group ag ON ag.id = m.asset_group
       LEFT JOIN capex_master_asset_type at2 ON at2.id = m.asset_type
       LEFT JOIN capex_budget_determination_matrix_combination c ON c.budget_matrix_id = m.id
       LEFT JOIN capex_master_broad_function_head bfh ON bfh.id = c.broad_function_head
       LEFT JOIN capex_master_employee me ON me.emp_no = bfh.emp_no
       GROUP BY m.id, c.broad_function_head
       ORDER BY ag.name, at2.asset_name`
    );

    // Resolve comma-separated SBU IDs and Broad Function IDs to names in JS
    const [sbuMaster] = await db.query("SELECT id, sbu_name FROM capex_master_sbu_master");
    const [funcMaster] = await db.query("SELECT id, b_func FROM capex_master_broad_function");
    const sbuMap = (sbuMaster || []).reduce((acc, s) => ({ ...acc, [String(s.id)]: s.sbu_name }), {});
    const funcMap = (funcMaster || []).reduce((acc, f) => ({ ...acc, [String(f.id)]: f.b_func }), {});

    const resolved = rows.map(r => {
      // Resolve SBU
      const sbus = (r.sbu || '').split(',').map(s => {
        const trimmed = s.trim();
        return sbuMap[trimmed] || trimmed;
      });
      const uniqueSbus = [...new Set(sbus)].filter(Boolean).join(', ');

      // Resolve Broad Function
      const funs = (r.b_fun || '').split(',').map(f => {
        const trimmed = f.trim();
        return funcMap[trimmed] || trimmed;
      });
      const uniqueFuns = [...new Set(funs)].filter(Boolean).join(', ');

      return {
        ...r,
        sbu: uniqueSbus || 'All',
        b_fun_names: uniqueFuns || 'All',
        b_fun: r.b_fun // Keep raw b_fun IDs just in case
      };
    });

    res.json({ success: true, data: resolved });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/workflow-matrix/:id - single matrix with raw combinations
router.get('/workflow-matrix/:id', cfoOrAdmin, async (req, res) => {
  try {
    const [[matrix]] = await db.query(
      `SELECT m.id, m.asset_group, m.asset_type, m.status,
              ag.name as asset_group_name, at2.asset_name as asset_type_name
       FROM capex_budget_determination_matrix m
       LEFT JOIN capex_master_asset_group ag ON ag.id = m.asset_group
       LEFT JOIN capex_master_asset_type at2 ON at2.id = m.asset_type
       WHERE m.id = ?`, [req.params.id]
    );
    if (!matrix) return res.status(404).json({ success: false, message: 'Not found' });

    const [combos] = await db.query(
      `SELECT c.sbu, c.b_fun, c.broad_function_head as owner_id,
              bfh.head as owner_name, me.name as emp_name
       FROM capex_budget_determination_matrix_combination c
       LEFT JOIN capex_master_broad_function_head bfh ON bfh.id = c.broad_function_head
       LEFT JOIN capex_master_employee me ON me.emp_no = bfh.emp_no
       WHERE c.budget_matrix_id = ?`, [req.params.id]
    );

    // Fetch SBU and Broad Function masters for resolution
    const [sbuMaster] = await db.query("SELECT id, sbu_name FROM capex_master_sbu_master");
    const sbuMap = (sbuMaster || []).reduce((acc, s) => ({ ...acc, [String(s.id)]: s.sbu_name }), {});

    // Group combinations by owner_id to reconstruct rows
    const rowMap = {};
    for (const c of combos) {
      const key = c.owner_id || 'none';
      if (!rowMap[key]) rowMap[key] = { owner_id: c.owner_id, owner_name: c.owner_name, sbus: new Set(), b_funs: new Set() };
      
      // Split and resolve SBU (should be SBU name on frontend)
      const sbus = (c.sbu || 'All').split(',').map(s => s.trim());
      for (const s of sbus) {
        const resolvedSbu = sbuMap[s] || s;
        rowMap[key].sbus.add(resolvedSbu);
      }

      // Split and resolve Broad Function (should be Broad Function ID on frontend)
      const funs = (c.b_fun || 'All').split(',').map(f => f.trim());
      for (const f of funs) {
        rowMap[key].b_funs.add(f);
      }
    }
    const rows = Object.values(rowMap).map(r => ({
      sbu: [...r.sbus],
      b_fun: [...r.b_funs],
      owner_id: r.owner_id,
      owner_name: r.owner_name
    }));

    res.json({ success: true, data: { ...matrix, rows } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/workflow-matrix - Save mapping (supports multi-row)
router.post('/workflow-matrix', cfoOrAdmin, async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const { id, asset_group, asset_type, rows, sbu, b_fun, owner_id } = req.body;
    if (!asset_group || !asset_type) {
      await connection.rollback();
      return res.status(400).json({ success: false, message: 'Asset Group and Asset Type are required' });
    }

    // Build SBU Name -> ID lookup so we store canonical SBU IDs (or 'All') in DB
    const [sbuMaster] = await connection.query("SELECT id, sbu_name FROM capex_master_sbu_master");
    const sbuNameToId = (sbuMaster || []).reduce((acc, s) => {
      acc[String(s.sbu_name).trim().toLowerCase()] = String(s.id);
      acc[String(s.id)] = String(s.id);
      return acc;
    }, {});
    const [funcMaster] = await connection.query("SELECT id, b_func FROM capex_master_broad_function");
    const funcNameToId = (funcMaster || []).reduce((acc, f) => {
      acc[String(f.b_func).trim().toLowerCase()] = String(f.id);
      acc[String(f.id)] = String(f.id);
      return acc;
    }, {});

    const normalizeSbu = (val) => {
      const v = String(val || 'All').trim();
      if (!v || v.toLowerCase() === 'all') return 'All';
      return sbuNameToId[v.toLowerCase()] || v;
    };
    const normalizeFun = (val) => {
      const v = String(val || 'All').trim();
      if (!v || v.toLowerCase() === 'all') return 'All';
      return funcNameToId[v.toLowerCase()] || v;
    };

    let matrixId = id ? Number(id) : null;
    if (!matrixId) {
      // Reuse existing matrix row for this asset_type if one already exists
      const [existingMatrix] = await connection.query(
        "SELECT id FROM capex_budget_determination_matrix WHERE asset_type = ? ORDER BY id ASC LIMIT 1",
        [asset_type]
      );
      if (existingMatrix.length > 0) {
        matrixId = existingMatrix[0].id;
      }
    }

    if (matrixId) {
      await connection.query(
        "UPDATE capex_budget_determination_matrix SET asset_group=?, asset_type=?, status='Active', updated_at=NOW() WHERE id=?",
        [asset_group, asset_type, matrixId]
      );
    } else {
      const [mResult] = await connection.query(
        "INSERT INTO capex_budget_determination_matrix (asset_group, asset_type, status, created_at, updated_at) VALUES (?, ?, 'Active', NOW(), NOW())",
        [asset_group, asset_type]
      );
      matrixId = mResult.insertId;
    }

    // Clear existing combinations for this matrix before writing fresh set
    await connection.query("DELETE FROM capex_budget_determination_matrix_combination WHERE budget_matrix_id = ?", [matrixId]);
    
    // Multi-row format: rows = [{ sbu: [...], b_fun: [...], owner_id }, ...]
    if (Array.isArray(rows) && rows.length > 0) {
      for (const row of rows) {
        if (!row.owner_id) continue;
        const sbuArr = (Array.isArray(row.sbu) ? row.sbu : [row.sbu || 'All']).map(normalizeSbu);
        const funArr = (Array.isArray(row.b_fun) ? row.b_fun : [row.b_fun || 'All']).map(normalizeFun);
        for (const s of sbuArr) {
          for (const f of funArr) {
            await connection.query(
              "INSERT INTO capex_budget_determination_matrix_combination (budget_matrix_id, sbu, b_fun, broad_function_head, created_at, updated_at) VALUES (?, ?, ?, ?, NOW(), NOW())",
              [matrixId, s, f, row.owner_id]
            );
          }
        }
      }
    } else if (owner_id) {
      // Legacy single-row format
      const sbuArr = (Array.isArray(sbu) ? sbu : [sbu || 'All']).map(normalizeSbu);
      const funArr = (Array.isArray(b_fun) ? b_fun : [b_fun || 'All']).map(normalizeFun);
      for (const singleSbu of sbuArr) {
        for (const singleFun of funArr) {
          await connection.query(
            "INSERT INTO capex_budget_determination_matrix_combination (budget_matrix_id, sbu, b_fun, broad_function_head, created_at, updated_at) VALUES (?, ?, ?, ?, NOW(), NOW())",
            [matrixId, singleSbu, singleFun, owner_id]
          );
        }
      }
    }

    await connection.commit();
    res.json({ success: true, id: matrixId, message: 'Mapping saved' });
  } catch (err) {
    console.error('Workflow matrix save error:', err);
    await connection.rollback();
    res.status(500).json({ success: false, message: 'Server error while saving budget mapping' });
  } finally {
    connection.release();
  }
});

// PUT /api/superadmin/workflow-matrix/:id/owner - Safely reassign owner for a specific rule row without wiping sibling rules
router.put('/workflow-matrix/:id/owner', cfoOrAdmin, async (req, res) => {
  try {
    const { old_owner_id, new_owner_id } = req.body;
    if (!new_owner_id) {
      return res.status(400).json({ success: false, message: 'New Budget Owner is required' });
    }
    const matrixId = req.params.id;
    const [existingCombos] = await db.query(
      "SELECT COUNT(*) as cnt FROM capex_budget_determination_matrix_combination WHERE budget_matrix_id = ?",
      [matrixId]
    );
    if (existingCombos[0].cnt === 0) {
      await db.query(
        "INSERT INTO capex_budget_determination_matrix_combination (budget_matrix_id, sbu, b_fun, broad_function_head, created_at, updated_at) VALUES (?, 'All', 'All', ?, NOW(), NOW())",
        [matrixId, new_owner_id]
      );
    } else if (old_owner_id !== undefined && old_owner_id !== null && old_owner_id !== '') {
      await db.query(
        "UPDATE capex_budget_determination_matrix_combination SET broad_function_head = ?, updated_at = NOW() WHERE budget_matrix_id = ? AND broad_function_head = ?",
        [String(new_owner_id), matrixId, String(old_owner_id)]
      );
    } else {
      await db.query(
        "UPDATE capex_budget_determination_matrix_combination SET broad_function_head = ?, updated_at = NOW() WHERE budget_matrix_id = ? AND (broad_function_head IS NULL OR broad_function_head = '' OR broad_function_head = '0')",
        [String(new_owner_id), matrixId]
      );
    }
    res.json({ success: true, message: 'Budget owner updated' });
  } catch (err) {
    console.error('Update matrix owner error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/workflow-matrix/:id
router.delete('/workflow-matrix/:id', cfoOrAdmin, async (req, res) => {
  try {
    await db.query("DELETE FROM capex_budget_determination_matrix_combination WHERE budget_matrix_id = ?", [req.params.id]);
    await db.query("DELETE FROM capex_budget_determination_matrix WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Mapping deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: BROAD FUNCTIONS (read)
//  Lookup endpoint for department / broad-function names.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/broad-functions - list all broad functions
router.get('/broad-functions', cfoOrAdmin, async (req, res) => {
  try {
    const { search = '', page = 1, limit = 50, all = false } = req.query;
    let query = "SELECT id, b_func as name, status FROM capex_master_broad_function WHERE 1=1";
    const params = [];

    // Legacy logic: Only show Active by default for dropdowns, but show all for Admin list
    if (!all && search === '') {
       // dropdown mode
    }

    if (search) {
      query += " AND b_func LIKE ?";
      params.push(`%${search}%`);
    }

    query += " ORDER BY b_func";

    if (!all) {
      const offset = (page - 1) * limit;
      const countSql = "SELECT COUNT(*) as total FROM capex_master_broad_function WHERE 1=1" + (search ? " AND b_func LIKE ?" : "");
      const [countResult] = await db.query(countSql, search ? [`%${search}%`] : []);
      
      query += " LIMIT ? OFFSET ?";
      params.push(parseInt(limit), offset);
      
      const [rows] = await db.query(query, params);
      res.json({ success: true, data: rows, total: countResult[0].total });
    } else {
      const [rows] = await db.query(query, params);
      res.json({ success: true, data: rows });
    }
  } catch (err) {
     console.error(err);
     res.status(500).json({ success: false, message: 'Server error' });
  }
});

// Clean mojibake / stray control characters from text fields
const cleanAssetText = (val) => {
  if (val === null || val === undefined) return val;
  return String(val)
    .replace(/\u00e2\u0080\u0093|\u00e2\u0080\u0094|[\u2013\u2014]/g, '-')
    .replace(/\u00c2\u00a0|\u00a0/g, ' ')
    .replace(/[\x00-\x1F\x7F\uFFFD]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
};

const hasGibberish = (val) => {
  const s = String(val || '').trim();
  if (!s) return false;
  // Reject control chars, replacement char, HTML/SSTI/path-traversal injection tokens (< > { } $ \ `)
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFD<>{}$\\`]/.test(s)) return true;
  if (/WEB-INF|etc\/passwd|\.\.\//i.test(s)) return true;
  return false;
};

// GET /api/superadmin/asset-types - list all asset types with details (supports optional search & pagination)
router.get('/asset-types', cfoOrAdmin, async (req, res) => {
  try {
    const { search = '', page, limit } = req.query;
    let where = 'WHERE 1=1';
    const params = [];
    if (search) {
      where += ' AND (at.asset_name LIKE ? OR ag.name LIKE ? OR at.asset_owner LIKE ? OR at.block_key LIKE ? OR CAST(at.sap_asset_class AS CHAR) LIKE ?)';
      params.push(`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`);
    }

    const baseSql = `
      FROM capex_master_asset_type at
      LEFT JOIN capex_master_asset_group ag ON ag.id = at.asset_group
      ${where}
    `;
    const [[{ total }]] = await db.query(`SELECT COUNT(*) as total ${baseSql}`, params);

    let dataSql = `
      SELECT at.id, at.asset_owner, at.asset_name as name, at.asset_name, at.asset_group as group_id, at.asset_group,
             ag.name as group_name, at.sap_asset_class, at.block_key, at.procurement_indicator, at.status
      ${baseSql}
      ORDER BY ag.name, at.asset_name
    `;
    const dataParams = [...params];
    if (page && limit) {
      const offset = (Number(page) - 1) * Number(limit);
      dataSql += ' LIMIT ? OFFSET ?';
      dataParams.push(Number(limit), offset);
    }

    const [rows] = await db.query(dataSql, dataParams);
    const cleaned = rows.map(r => ({
      ...r,
      asset_owner: cleanAssetText(r.asset_owner) || 'GCPL',
      name: cleanAssetText(r.name),
      asset_name: cleanAssetText(r.asset_name),
      block_key: r.block_key != null ? String(r.block_key).trim() : '',
      procurement_indicator: r.procurement_indicator != null ? String(r.procurement_indicator).trim() : '',
    }));
    res.json({ success: true, data: cleaned, total });
  } catch (err) {
    console.error('Asset types fetch error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/asset-types/:id
router.get('/asset-types/:id', cfoOrAdmin, async (req, res) => {
  try {
    const [rows] = await db.query(
      'SELECT *, asset_name as name, asset_group as group_id FROM capex_master_asset_type WHERE id = ?',
      [req.params.id]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    const row = rows[0];
    row.asset_owner = cleanAssetText(row.asset_owner) || 'GCPL';
    row.name = cleanAssetText(row.name);
    row.asset_name = cleanAssetText(row.asset_name);
    res.json({ success: true, data: row });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// POST /api/superadmin/asset-types/bulk-upload
router.post('/asset-types/bulk-upload', cfoOrAdmin, async (req, res) => {
  try {
    const assets = Array.isArray(req.body.assets) ? req.body.assets : [];
    if (!assets.length) {
      return res.status(400).json({ success: false, message: 'No asset rows provided' });
    }

    const [agRows] = await db.query("SELECT id, name FROM capex_master_asset_group WHERE status = 'Active'");
    const [existingRows] = await db.query('SELECT id, asset_name FROM capex_master_asset_type');
    const norm = (s) => cleanAssetText(s || '').toLowerCase();
    const existingNames = new Set(existingRows.map(r => norm(r.asset_name)));
    const seenInFile = new Set();

    const resolveGroup = (val) => {
      const n = norm(val);
      if (!n) return null;
      const byId = agRows.find(g => String(g.id) === n);
      if (byId) return byId.id;
      const exact = agRows.find(g => norm(g.name) === n);
      if (exact) return exact.id;
      if (n === 'non it' || n === 'non-it' || n === 'non_it') {
        const nonIt = agRows.find(g => norm(g.name).includes('non'));
        if (nonIt) return nonIt.id;
      }
      if (n === 'it') {
        const it = agRows.find(g => norm(g.name) === 'it' || (norm(g.name).includes('it') && !norm(g.name).includes('non')));
        if (it) return it.id;
      }
      return null;
    };

    let created = 0;
    let duplicates = 0;
    const errors = [];

    for (let i = 0; i < assets.length; i++) {
      const row = assets[i] || {};
      const rowNum = i + 2;
      const rawName = row.asset_name || row.name || row.asset_type || '';
      if (hasGibberish(rawName)) {
        errors.push(`Row ${rowNum}: Asset Type Name contains invalid/corrupted characters`);
        continue;
      }
      const assetOwner = cleanAssetText(row.asset_owner || row.company || 'GCPL') || 'GCPL';
      const assetName = cleanAssetText(rawName);
      const groupId = resolveGroup(row.asset_group || row.group || row.group_id);
      const sapClass = String(row.sap_asset_class || row.asset_class || '').trim();
      const blockKey = String(row.block_key || '').trim();
      const procInd = String(row.procurement_indicator || row.pro_ind || '').trim().toUpperCase();
      const rawStatus = norm(row.status);
      const status = rawStatus === 'inactive' ? 'Inactive' : 'Active';

      if (!assetName) {
        errors.push(`Row ${rowNum}: Missing Asset Type Name`);
        continue;
      }
      if (!groupId) {
        errors.push(`Row ${rowNum}: Unknown Asset Group "${row.asset_group || row.group || ''}" (use IT or Non IT)`);
        continue;
      }
      if (!sapClass || !/^\d+$/.test(sapClass)) {
        errors.push(`Row ${rowNum}: SAP Asset Class "${sapClass}" is required and must be numerical (e.g. 4500, 8000)`);
        continue;
      }
      if (!blockKey || !/^\d+$/.test(blockKey)) {
        errors.push(`Row ${rowNum}: Block Key "${blockKey}" is required and must be numerical (e.g. 05, 07, 03)`);
        continue;
      }
      if (!procInd || !['Y', 'N'].includes(procInd)) {
        errors.push(`Row ${rowNum}: Procurement Indicator "${procInd}" is required and must be Y or N`);
        continue;
      }

      const nameKey = assetName.toLowerCase();
      if (seenInFile.has(nameKey)) {
        duplicates++;
        errors.push(`Row ${rowNum}: Duplicate Asset Type "${assetName}" in uploaded file (skipped)`);
        continue;
      }
      if (existingNames.has(nameKey)) {
        duplicates++;
        errors.push(`Row ${rowNum}: Asset Type "${assetName}" already exists (skipped)`);
        continue;
      }

      seenInFile.add(nameKey);
      existingNames.add(nameKey);

      await db.query(
        `INSERT INTO capex_master_asset_type (asset_owner, asset_group, asset_name, sap_asset_class, block_key, procurement_indicator, status, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
        [assetOwner, groupId, assetName, Number(sapClass), blockKey, procInd, status, req.user?.id || null]
      );
      created++;
    }

    res.json({
      success: true,
      created,
      updated: 0,
      duplicates,
      failed: errors.length,
      errors,
      message: `Created ${created} new asset(s)${duplicates ? `, ${duplicates} duplicate(s) skipped` : ''}${errors.length - duplicates > 0 ? `, ${errors.length - duplicates} invalid row(s) skipped` : ''}.`
    });
  } catch (err) {
    console.error('[Asset Bulk Upload Error]:', err);
    res.status(500).json({ success: false, message: 'Failed to process asset Excel upload' });
  }
});

router.post('/asset-types', cfoOrAdmin, async (req, res) => {
  try {
    const rawName   = req.body.asset_name || req.body.name || '';
    if (hasGibberish(rawName)) {
      return res.status(400).json({ success: false, message: 'Asset Type Name contains invalid characters' });
    }
    const assetOwner = cleanAssetText(req.body.asset_owner || 'GCPL') || 'GCPL';
    const assetName  = cleanAssetText(rawName);
    const groupId    = req.body.asset_group || req.body.group_id;
    const status     = req.body.status || 'Active';
    const sapClass   = String(req.body.sap_asset_class ?? '').trim();
    const blockKey   = String(req.body.block_key ?? '').trim();
    const procInd    = String(req.body.procurement_indicator ?? '').trim().toUpperCase();

    if (!assetName || !groupId) {
      return res.status(400).json({ success: false, message: 'Asset Group and Asset Type Name are required' });
    }
    if (!sapClass || !/^\d+$/.test(sapClass)) {
      return res.status(400).json({ success: false, message: 'SAP Asset Class is required and must be numerical (e.g. 4500, 8000)' });
    }
    if (!blockKey || !/^\d+$/.test(blockKey)) {
      return res.status(400).json({ success: false, message: 'Block Key is required and must be numerical (e.g. 05, 07, 03)' });
    }
    if (!procInd || !['Y', 'N'].includes(procInd)) {
      return res.status(400).json({ success: false, message: 'Procurement Indicator is required (Y or N)' });
    }

    const [dup] = await db.query(
      'SELECT id, asset_name FROM capex_master_asset_type WHERE LOWER(TRIM(asset_name)) = LOWER(?) LIMIT 1',
      [assetName]
    );
    if (dup.length > 0) {
      return res.status(409).json({ success: false, message: `Duplicate Asset Type: "${assetName}" already exists.` });
    }

    const [result] = await db.query(
      "INSERT INTO capex_master_asset_type (asset_owner, asset_name, asset_group, sap_asset_class, block_key, procurement_indicator, status, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())",
      [assetOwner, assetName, groupId, Number(sapClass), blockKey, procInd, status, req.user?.id || null]
    );
    res.status(201).json({ success: true, id: result.insertId, message: 'Asset type created' });
  } catch (err) {
    console.error('Create asset type error:', err);
    res.status(500).json({ success: false, message: 'Server error while creating asset type' });
  }
});

// PUT /api/superadmin/asset-types/:id
router.put('/asset-types/:id', cfoOrAdmin, async (req, res) => {
  try {
    const rawName = req.body.asset_name || req.body.name || '';
    if (hasGibberish(rawName)) {
      return res.status(400).json({ success: false, message: 'Asset Type Name contains invalid characters' });
    }
    const assetOwner = req.body.asset_owner !== undefined ? (cleanAssetText(req.body.asset_owner) || 'GCPL') : undefined;
    const assetName  = cleanAssetText(rawName);
    const groupId    = req.body.asset_group || req.body.group_id;
    const status     = req.body.status || 'Active';
    const sapClass   = req.body.sap_asset_class !== undefined ? String(req.body.sap_asset_class ?? '').trim() : undefined;
    const blockKey   = req.body.block_key !== undefined ? String(req.body.block_key ?? '').trim() : undefined;
    const procInd    = req.body.procurement_indicator !== undefined ? String(req.body.procurement_indicator ?? '').trim().toUpperCase() : undefined;

    if (!assetName || !groupId) {
      return res.status(400).json({ success: false, message: 'Asset Group and Asset Type Name are required' });
    }
    if (sapClass !== undefined && (!sapClass || !/^\d+$/.test(sapClass))) {
      return res.status(400).json({ success: false, message: 'SAP Asset Class must be numerical (e.g. 4500, 8000)' });
    }
    if (blockKey !== undefined && (!blockKey || !/^\d+$/.test(blockKey))) {
      return res.status(400).json({ success: false, message: 'Block Key must be numerical (e.g. 05, 07, 03)' });
    }
    if (procInd !== undefined && (!procInd || !['Y', 'N'].includes(procInd))) {
      return res.status(400).json({ success: false, message: 'Procurement Indicator must be Y or N' });
    }

    const [dup] = await db.query(
      'SELECT id FROM capex_master_asset_type WHERE LOWER(TRIM(asset_name)) = LOWER(?) AND id != ? LIMIT 1',
      [assetName, req.params.id]
    );
    if (dup.length > 0) {
      return res.status(409).json({ success: false, message: `Duplicate Asset Type: "${assetName}" already exists.` });
    }

    const updates = ['asset_name=?', 'asset_group=?', 'status=?'];
    const params = [assetName, groupId, status];
    if (assetOwner !== undefined) { updates.push('asset_owner=?'); params.push(assetOwner); }
    if (sapClass !== undefined) { updates.push('sap_asset_class=?'); params.push(Number(sapClass)); }
    if (blockKey !== undefined) { updates.push('block_key=?'); params.push(blockKey); }
    if (procInd !== undefined) { updates.push('procurement_indicator=?'); params.push(procInd); }
    updates.push('updated_at=NOW()');
    params.push(req.params.id);

    await db.query(`UPDATE capex_master_asset_type SET ${updates.join(', ')} WHERE id=?`, params);
    res.json({ success: true, message: 'Asset type updated' });
  } catch (err) {
    console.error('Update asset type error:', err);
    res.status(500).json({ success: false, message: 'Server error while updating asset type' });
  }
});

// DELETE /api/superadmin/asset-types/:id
router.delete('/asset-types/:id', cfoOrAdmin, async (req, res) => {
  try {
    // Check if used in matrix
    const [usage] = await db.query("SELECT id FROM capex_budget_determination_matrix WHERE asset_type = ?", [req.params.id]);
    if (usage.length > 0) return res.status(400).json({ success: false, message: 'Cannot delete: Used in active budget mappings' });

    await db.query("DELETE FROM capex_master_asset_type WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Asset type deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: ASSET GROUPS (read & write)
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/asset-groups
router.get('/asset-groups', cfoOrAdmin, async (req, res) => {
  try {
    const { search = '' } = req.query;
    let sql = "SELECT id, name, status FROM capex_master_asset_group";
    const params = [];
    if (search) {
      sql += " WHERE name LIKE ?";
      params.push(`%${search}%`);
    }
    sql += " ORDER BY name";
    const [rows] = await db.query(sql, params);
    res.json({ success: true, data: rows, total: rows.length });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/asset-groups/:id
router.get('/asset-groups/:id', cfoOrAdmin, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_master_asset_group WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// POST /api/superadmin/asset-groups
router.post('/asset-groups', cfoOrAdmin, async (req, res) => {
  try {
    const name = cleanAssetText(req.body.name || '');
    const status = req.body.status || 'Active';
    if (!name) return res.status(400).json({ success: false, message: 'Asset Group Name is required' });
    if (hasGibberish(name)) return res.status(400).json({ success: false, message: 'Asset Group Name contains invalid characters' });
    const [dup] = await db.query(
      'SELECT id FROM capex_master_asset_group WHERE LOWER(TRIM(name)) = LOWER(?) LIMIT 1',
      [name]
    );
    if (dup.length > 0) {
      return res.status(409).json({ success: false, message: `Duplicate Asset Group: "${name}" already exists.` });
    }
    const [result] = await db.query(
      "INSERT INTO capex_master_asset_group (name, status, created_by, created_at, updated_at) VALUES (?, ?, ?, NOW(), NOW())",
      [name, status, req.user?.id || null]
    );
    res.status(201).json({ success: true, id: result.insertId, message: 'Asset group created' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/asset-groups/:id
router.put('/asset-groups/:id', cfoOrAdmin, async (req, res) => {
  try {
    const name = cleanAssetText(req.body.name || '');
    const status = req.body.status || 'Active';
    if (!name) return res.status(400).json({ success: false, message: 'Asset Group Name is required' });
    if (hasGibberish(name)) return res.status(400).json({ success: false, message: 'Asset Group Name contains invalid characters' });
    const [dup] = await db.query(
      'SELECT id FROM capex_master_asset_group WHERE LOWER(TRIM(name)) = LOWER(?) AND id != ? LIMIT 1',
      [name, req.params.id]
    );
    if (dup.length > 0) {
      return res.status(409).json({ success: false, message: `Duplicate Asset Group: "${name}" already exists.` });
    }
    await db.query(
      "UPDATE capex_master_asset_group SET name=?, status=?, updated_at=NOW() WHERE id=?",
      [name, status, req.params.id]
    );
    res.json({ success: true, message: 'Asset group updated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/asset-groups/:id
router.delete('/asset-groups/:id', cfoOrAdmin, async (req, res) => {
  try {
    await db.query("DELETE FROM capex_master_asset_group WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Asset group deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/broad-function-heads - management & lookup of dynamic budget owners (readable by cfoOrAdmin for Budget Mapping)
router.get('/broad-function-heads', cfoOrAdmin, async (req, res) => {
  try {
    const { filter = '' } = req.query;
    let where = 'WHERE 1=1';
    const params = [];

    if (filter === 'IT_USER') {
      where += " AND bfh.head LIKE '%IT%' AND bfh.head NOT LIKE '%Reviewer%'";
    } else if (filter === 'LOC_USER') {
      where += " AND bfh.head LIKE '%Location%'";
    } else if (filter === 'PS_USER') {
      where += " AND bfh.head LIKE '%PS_ADMIN%'";
    } else if (filter === 'IT_REVIEW') {
      where += " AND bfh.head LIKE '%Reviewer%'";
    } else if (filter === 'BH') {
      where += " AND bfh.head != 'budget_owner'";
    } else if (filter === 'ADMIN') {
      where += " AND (bfh.head LIKE '%Admin%' OR bfh.head LIKE '%Accountant%' OR bfh.head LIKE '%Finance%') AND bfh.head NOT LIKE '%PS_ADMIN%'";
    }

    const [rows] = await db.query(
      `SELECT bfh.id, bfh.head, bfh.sbu_id, bfh.bfun_id, bfh.emp_no, bfh.budget_owner, bfh.created_by,
              DATE_FORMAT(bfh.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
              DATE_FORMAT(bfh.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
              me.name as emp_name
       FROM capex_master_broad_function_head bfh
       LEFT JOIN (SELECT emp_no, MAX(name) as name FROM capex_master_employee GROUP BY emp_no) me ON me.emp_no = bfh.emp_no
       ${where}
       ORDER BY bfh.id ASC`,
      params
    );

    const [allSbus]  = await db.query("SELECT id, sbu_name FROM capex_master_sbu_master");
    const [allFuncs] = await db.query("SELECT id, b_func FROM capex_master_broad_function");
    const sbuMap  = (allSbus || []).reduce((acc, s) => ({ ...acc, [String(s.id)]: s.sbu_name }), {});
    const funcMap = (allFuncs || []).reduce((acc, f) => ({ ...acc, [String(f.id)]: f.b_func }), {});

    const resolvedRows = rows.map(row => {
      const sbu_id  = row.sbu_id === null || row.sbu_id === undefined ? '' : String(row.sbu_id);
      const bfun_id = row.bfun_id === null || row.bfun_id === undefined ? '' : String(row.bfun_id);
      return {
        ...row,
        sbu_id: sbu_id || 'NULL',
        bfun_id: bfun_id || 'NULL',
        sbu_name: sbu_id ? (sbu_id === 'All' ? 'All' : sbu_id.split(',').map(id => sbuMap[id.trim()] || id).join(', ')) : '—',
        b_func: bfun_id ? (bfun_id === 'All' ? 'All' : bfun_id.split(',').map(id => funcMap[id.trim()] || id).join(', ')) : '—'
      };
    });

    res.json({ success: true, data: resolvedRows, total: resolvedRows.length });
  } catch (err) {
    console.error('BroadFunctionHead Error:', err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────
// SUPERADMIN ONLY ROUTES BELOW THIS LINE
// ─────────────────────────────────────────────────────
router.use(superAdminOnly);

// GET /api/superadmin/budget-owners-legacy - list legacy budget owners
router.get('/budget-owners-legacy', async (req, res) => {
  try {
    const { status = '' } = req.query;
    let where = 'WHERE 1=1';
    const params = [];
    if (status) { where += ' AND boh.status = ?'; params.push(status); }

    const [rows] = await db.query(
      `SELECT boh.id, boh.Designation, boh.employee_code, boh.status,
              me.name as emp_name, me.sbu, me.desg, me.location, boh.created_at, boh.updated_at
       FROM capex_budget_owner_history boh
       LEFT JOIN capex_master_employee me ON me.emp_no = boh.employee_code
       ${where}
       ORDER BY boh.status ASC, boh.created_at DESC`,
      params
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────
// ROLE-BASED USER MANAGEMENT (MATCHES LEGACY LARAVEL)
// ─────────────────────────────────────────────────────

const LEGACY_ROLES = {
  IT_USER: 7,
  FINANCE_USER: 14,
  ACCOUNTANT: 26,
  LOC_USER: 27,
  PS_USER: 29,
  IT_REVIEWER: 30,
  BUSINESS_HEAD: 32,
  ADMIN_USER: 1
};

router.get('/manage-users', async (req, res) => {
  try {
    const { type } = req.query;
    const roleId = LEGACY_ROLES[type];
    if (!roleId) return res.status(400).json({ success: false, message: 'Invalid type' });
    const [rows] = await db.query(`
      SELECT ru.user_id as id, u.emp_no, me.name as emp_name
      FROM role_user ru
      JOIN users u ON u.id = ru.user_id
      LEFT JOIN capex_master_employee me ON me.emp_no = u.emp_no
      WHERE ru.role_id = ?
      ORDER BY me.name ASC
    `, [roleId]);
    res.json({ success: true, data: rows });
  } catch (err) { res.status(500).json({ success: false }); }
});

router.post('/manage-users', async (req, res) => {
  try {
    const { emp_no, type } = req.body;
    const roleId = LEGACY_ROLES[type];
    const [users] = await db.query("SELECT id FROM users WHERE emp_no = ?", [emp_no]);
    if (!users.length) return res.status(404).json({ success: false });
    await db.query("INSERT IGNORE INTO role_user (user_id, role_id) VALUES (?, ?)", [users[0].id, roleId]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ success: false }); }
});

router.delete('/manage-users/:userId', async (req, res) => {
  try {
    const { type } = req.query;
    await db.query("DELETE FROM role_user WHERE user_id = ? AND role_id = ?", [req.params.userId, LEGACY_ROLES[type]]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ success: false }); }
});


// POST /api/superadmin/broad-function-heads - create new mapping
router.post('/broad-function-heads', async (req, res) => {
  try {
    const { head, sbu_id, bfun_id, emp_no, budget_owner = 'Active' } = req.body;
    await db.query(
      'INSERT INTO capex_master_broad_function_head (head, sbu_id, bfun_id, emp_no, budget_owner, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NOW(), NOW())',
      [head, sbu_id, bfun_id, emp_no, budget_owner]
    );
    res.status(201).json({ success: true, message: 'Mapping created' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/broad-function-heads/:id - update mapping with history
router.put('/broad-function-heads/:id', async (req, res) => {
  try {
    const { head, sbu_id, bfun_id, emp_no, budget_owner } = req.body;
    
    // ARCHIVE CURRENT STATE
    await db.query(`
      INSERT INTO capex_history_master_broad_functionmatrix 
      (master_id, head, sbu_id, bfun_id, emp_no, budget_owner, archived_at)
      SELECT id, head, sbu_id, bfun_id, emp_no, budget_owner, NOW()
      FROM capex_master_broad_function_head WHERE id = ?
    `, [req.params.id]).catch(e => console.log('History table missing, skipping archive.'));

    await db.query(
      'UPDATE capex_master_broad_function_head SET head=?, sbu_id=?, bfun_id=?, emp_no=?, budget_owner=?, updated_at=NOW() WHERE id=?',
      [head, sbu_id, bfun_id, emp_no, budget_owner, req.params.id]
    );
    res.json({ success: true, message: 'Mapping updated and archived' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/broad-function-heads/:id
router.delete('/broad-function-heads/:id', async (req, res) => {
  try {
    await db.query('DELETE FROM capex_master_broad_function_head WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Mapping deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/broad-function-heads/history - view archive
router.get('/broad-function-heads/history', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_history_master_broad_functionmatrix ORDER BY archived_at DESC LIMIT 100');
    res.json({ success: true, data: rows });
  } catch (err) {
     res.json({ success: true, data: [] });
  }
});

// GET /api/superadmin/employees-search - for budget owner picker
router.get('/employees-search', async (req, res) => {
  try {
    const { q = '' } = req.query;
    const [rows] = await db.query(
      `SELECT emp_no, name, desg, sbu, location FROM capex_master_employee
       WHERE status = 'Active' AND (name LIKE ? OR emp_no LIKE ?)
       LIMIT 20`,
      [`%${q}%`, `%${q}%`]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});



// ─────────────────────────────────────────────────────
// WORKFLOW EDITOR — gcars_workflow_config table (auto-created)
// ─────────────────────────────────────────────────────

// Ensure both workflow tables and necessary columns exist
async function ensureWorkflowTable() {
  // 1. gcars_workflows (named workflow templates)
  await db.query(`
    CREATE TABLE IF NOT EXISTS gcars_workflows (
      id           INT AUTO_INCREMENT PRIMARY KEY,
      name         VARCHAR(100) NOT NULL,
      description  TEXT,
      request_type VARCHAR(20) DEFAULT 'BOTH',
      min_amount   DECIMAL(14,2) DEFAULT 0,
      max_amount   DECIMAL(14,2) DEFAULT 999999999,
      is_default   TINYINT(1) DEFAULT 0,
      is_active    TINYINT(1) DEFAULT 1,
      created_at   DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at   DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
  `);

  // Seed default workflow template if empty
  const [wRows] = await db.query('SELECT COUNT(*) as cnt FROM gcars_workflows');
  if (wRows[0].cnt === 0) {
    await db.query(`
      INSERT INTO gcars_workflows (id, name, description, request_type, min_amount, max_amount, is_default, is_active)
      VALUES
        (1, 'Standard Flow', 'Default flow for all requests', 'BOTH', 0, 999999999, 1, 1),
        (2, 'High Value CAPEX', 'Flow for large capital expenditures', 'CAPEX', 1000000, 999999999, 0, 1),
        (3, 'Express Bulk Flow', 'Simplified flow for low value items', 'BOTH', 0, 50000, 0, 1)
      ON DUPLICATE KEY UPDATE name=name
    `);
  }

  // 2. gcars_workflow_config (individual approval steps)
  await db.query(`
    CREATE TABLE IF NOT EXISTS gcars_workflow_config (
      id          INT AUTO_INCREMENT PRIMARY KEY,
      flow_id     INT NOT NULL DEFAULT 1,
      step_order  INT NOT NULL DEFAULT 0,
      step_name   VARCHAR(100) NOT NULL,
      department  VARCHAR(100) NOT NULL DEFAULT 'All',
      role_key    VARCHAR(50)  NOT NULL,
      label       VARCHAR(150) NOT NULL,
      amount_min  DECIMAL(14,2) NOT NULL DEFAULT 0,
      amount_max  DECIMAL(14,2) NOT NULL DEFAULT 9999999999,
      applies_to  VARCHAR(20)  NOT NULL DEFAULT 'BOTH',
      is_active   TINYINT(1)   NOT NULL DEFAULT 1,
      description TEXT,
      created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
  `);

  try {
    const [cols] = await db.query("SHOW COLUMNS FROM gcars_workflow_config LIKE 'flow_id'");
    if (cols.length === 0) {
      await db.query("ALTER TABLE gcars_workflow_config ADD COLUMN flow_id INT NOT NULL DEFAULT 1 AFTER id");
    }
  } catch (e) {}

  try {
    const [uCols] = await db.query("SHOW COLUMNS FROM users LIKE 'default_flow_id'");
    if (uCols.length === 0) {
      await db.query("ALTER TABLE users ADD COLUMN default_flow_id INT DEFAULT 1");
    }
  } catch (e) {}

  // Seed default workflow steps if empty
  const [cRows] = await db.query('SELECT COUNT(*) as cnt FROM gcars_workflow_config');
  if (cRows[0].cnt === 0) {
    await db.query(`
      INSERT INTO gcars_workflow_config
        (flow_id, step_order, step_name, department, role_key, label, amount_min, amount_max, applies_to, is_active, description)
      VALUES
        (1, 1, 'Supervisor Approval',    'All', 'supervisor',   'Supervisor',         0,         9999999999, 'BOTH',  1, 'Direct manager of the requester'),
        (1, 2, 'IT Admin Review',        'All', 'it_admin',     'IT / PS Admin',      0,         9999999999, 'CAPEX', 0, 'IT asset review (optional)'),
        (1, 3, 'Budget Owner Approval',  'All', 'budget_owner', 'Budget Owner',       0,         9999999999, 'BOTH',  1, 'Validates budget availability'),
        (1, 4, 'Accountant Approval',    'All', 'accountant',   'Accountant',         0,         9999999999, 'BOTH',  1, 'Finance desk verification'),
        (1, 5, 'CFO Approval',           'All', 'cfo',          'CFO',                500000,    9999999999, 'BOTH',  1, 'Required for amounts > ₹5L'),
        (1, 6, 'CMD Approval',           'All', 'cmd',          'CMD / MD',           2500000,   9999999999, 'BOTH',  1, 'Required for amounts > ₹25L'),
        (1, 7, 'Finance / SAP Closure',  'All', 'finance',      'Finance (SAP)',       0,         9999999999, 'BOTH',  1, 'Generates SAP asset number')
    `);
  }
}

// GET /api/superadmin/workflows - list all flows
router.get('/workflows', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const [rows] = await db.query('SELECT * FROM gcars_workflows ORDER BY id');
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error('[Workflows Error]:', err);
    res.status(500).json({ success: false, message: 'Server error: ' + err.message });
  }
});

// POST /api/superadmin/workflows - create a flow
router.post('/workflows', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { name, description, request_type, min_amount, max_amount, is_default } = req.body;
    
    const finalRequestType = is_default ? 'BOTH' : (request_type || 'BOTH');

    const [result] = await db.query(
      "INSERT INTO gcars_workflows (name, description, request_type, min_amount, max_amount, is_default) VALUES (?, ?, ?, ?, ?, ?)",
      [name, description, finalRequestType, min_amount || 0, max_amount || 999999999, is_default ? 1 : 0]
    );

    if (is_default) {
      await db.query("UPDATE users SET default_flow_id = ?", [result.insertId]);
    }

    res.status(201).json({ success: true, message: 'Workflow created', id: result.insertId });
  } catch (err) {
    console.error('[Workflows Create Error]:', err);
    res.status(500).json({ success: false, message: 'Server error: ' + err.message });
  }
});

// PUT /api/superadmin/workflows/:id - update a flow
router.put('/workflows/:id', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { name, description, request_type, min_amount, max_amount, is_active, is_default } = req.body;
    
    // If making it default, force request_type to BOTH to cover CAPEX, OPEX, and BULK
    const finalRequestType = is_default ? 'BOTH' : request_type;
    
    await db.query(
      "UPDATE gcars_workflows SET name=?, description=?, request_type=?, min_amount=?, max_amount=?, is_active=?, is_default=? WHERE id=?",
      [name, description, finalRequestType, min_amount, max_amount, is_active ? 1 : 0, is_default ? 1 : 0, req.params.id]
    );

    if (is_default) {
      // Force all users to use this flow
      await db.query("UPDATE users SET default_flow_id = ?", [req.params.id]);
      // Ensure all steps in this flow apply to BOTH
      await db.query("UPDATE gcars_workflow_config SET applies_to = 'BOTH' WHERE flow_id = ?", [req.params.id]);
    }

    res.json({ success: true, message: 'Workflow updated' });
  } catch (err) {
    console.error('[Workflows Update Error]:', err);
    res.status(500).json({ success: false, message: 'Server error: ' + err.message });
  }
});

// DELETE /api/superadmin/workflows/:id - delete a flow
router.delete('/workflows/:id', async (req, res) => {
  try {
    await ensureWorkflowTable();
    await db.query('DELETE FROM gcars_workflows WHERE id = ?', [req.params.id]);
    await db.query('DELETE FROM gcars_workflow_config WHERE flow_id = ?', [req.params.id]);
    res.json({ success: true, message: 'Workflow and its steps deleted' });
  } catch (err) {
    console.error('[Workflows Delete Error]:', err);
    res.status(500).json({ success: false, message: 'Server error: ' + err.message });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: APPROVAL WORKFLOW (CRUD)
//  Named workflow templates and their individual step definitions.
//  Steps define which role/employee approves at each stage.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/workflow - fetch all workflow steps
router.get('/workflow', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { department = 'All', flow_id = 1 } = req.query;
    const [rows] = await db.query(
      'SELECT * FROM gcars_workflow_config WHERE department = ? AND flow_id = ? ORDER BY step_order ASC',
      [department, flow_id]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/workflow - add a new step
router.post('/workflow', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { flow_id, step_order, step_name, department, role_key, label, amount_min, amount_max, applies_to, is_active, description } = req.body;
    if (!step_name || !role_key || !label) {
      return res.status(400).json({ success: false, message: 'step_name, role_key, label are required' });
    }
    const dept = department || 'All';
    const [result] = await db.query(
      `INSERT INTO gcars_workflow_config (flow_id, step_order, step_name, department, role_key, label, amount_min, amount_max, applies_to, is_active, description)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        flow_id || 1, step_order || 99, step_name, dept, role_key, label,
        amount_min || 0, amount_max || 9999999999,
        applies_to || 'BOTH', is_active ? 1 : 0, description || '',
      ]
    );
    res.status(201).json({ success: true, message: 'Workflow step added', id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/workflow/bulk-toggle - toggle entire flow
router.put('/workflow/bulk-toggle', async (req, res) => {
  try {
    const { type, department, target_state } = req.body;
    await ensureWorkflowTable();
    const isDedicatedFlow = type === 'IT_ASSETS' || type === 'BULK';
    await db.query(
      isDedicatedFlow
        ? `UPDATE gcars_workflow_config SET is_active = ?, updated_at=NOW() WHERE department=? AND applies_to=? AND flow_id=?`
        : `UPDATE gcars_workflow_config SET is_active = ?, updated_at=NOW() WHERE department=? AND (applies_to=? OR applies_to='BOTH') AND flow_id=?`,
      [target_state ? 1 : 0, department, type, req.body.flow_id || 1]
    );
    res.json({ success: true, message: 'Flow toggled' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/workflow/:id - update a step
router.put('/workflow/:id', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { step_order, step_name, department, role_key, label, amount_min, amount_max, applies_to, is_active, description } = req.body;
    
    // ARCHIVE CURRENT STATE
    await db.query(`
        INSERT INTO capex_history_a (original_id, step_name, role_key, label, amount_min, amount_max, archived_at)
        SELECT id, step_name, role_key, label, amount_min, amount_max, NOW()
        FROM gcars_workflow_config WHERE id = ?
    `, [req.params.id]).catch(() => {});

    const dept = department || 'All';
    await db.query(
      `UPDATE gcars_workflow_config
       SET flow_id=?, step_order=?, step_name=?, department=?, role_key=?, label=?, amount_min=?, amount_max=?,
           applies_to=?, is_active=?, description=?, updated_at=NOW()
       WHERE id=?`,
      [
        req.body.flow_id || 1, step_order, step_name, dept, role_key, label,
        amount_min, amount_max, applies_to || 'BOTH',
        is_active ? 1 : 0, description || '', req.params.id,
      ]
    );
    res.json({ success: true, message: 'Workflow step updated' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/workflow/:id/toggle - toggle active/inactive
router.put('/workflow/:id/toggle', async (req, res) => {
  try {
    await ensureWorkflowTable();
    await db.query(
      'UPDATE gcars_workflow_config SET is_active = NOT is_active, updated_at=NOW() WHERE id=?',
      [req.params.id]
    );
    res.json({ success: true, message: 'Step toggled' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/workflow/:id - remove a step
router.delete('/workflow/:id', async (req, res) => {
  try {
    await ensureWorkflowTable();
    await db.query('DELETE FROM gcars_workflow_config WHERE id=?', [req.params.id]);
    res.json({ success: true, message: 'Workflow step deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/workflow/reorder - bulk reorder
router.put('/workflow-reorder', async (req, res) => {
  try {
    await ensureWorkflowTable();
    const { order } = req.body; // array of { id, step_order }
    if (!Array.isArray(order)) return res.status(400).json({ success: false, message: 'order[] required' });
    for (const item of order) {
      await db.query('UPDATE gcars_workflow_config SET step_order=?, updated_at=NOW() WHERE id=?', [item.step_order, item.id]);
    }
    res.json({ success: true, message: 'Order saved' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/workflow-seed-defaults — seed canonical CAPEX & OPEX flows
router.post('/workflow-seed-defaults', async (req, res) => {
  try {
    await ensureWorkflowTable();
    // Delete only 'All' flows if creating global defaults, or just delete all workflows. For now we delete by department 'All'.
    const { department = 'All' } = req.body;
    await db.query('DELETE FROM gcars_workflow_config WHERE department = ?', [department]);

    const defaults = [
      // ── CAPEX FLOW ──────────────────────────────────────────────────────────
      // Requester → Supervisor → IT Reviewer → Budget Owner → Accountant → CFO → CMD → Finance
      { label: 'Supervisor Approval',  role_key: 'supervisor',    step_order: 1, applies_to: 'CAPEX', amount_min: 0,           amount_max: 99999999, is_active: 1 },
      { label: 'IT Reviewer',          role_key: 'it_reviewer',   step_order: 2, applies_to: 'CAPEX', amount_min: 0,           amount_max: 99999999, is_active: 1 },
      { label: 'Budget Owner',         role_key: 'budget_owner',  step_order: 3, applies_to: 'CAPEX', amount_min: 0,           amount_max: 99999999, is_active: 1 },
      { label: 'Accountant',           role_key: 'accountant',    step_order: 4, applies_to: 'CAPEX', amount_min: 0,           amount_max: 99999999, is_active: 1 },
      { label: 'CFO Approval',         role_key: 'cfo',           step_order: 5, applies_to: 'CAPEX', amount_min: 500000,      amount_max: 99999999, is_active: 1 },
      { label: 'CMD / MD Approval',    role_key: 'cmd',           step_order: 6, applies_to: 'CAPEX', amount_min: 2500000,     amount_max: 99999999, is_active: 1 },
      { label: 'Finance / SAP Entry',  role_key: 'finance',       step_order: 7, applies_to: 'CAPEX', amount_min: 0,           amount_max: 99999999, is_active: 1 },

      // ── OPEX FLOW (Legacy GCARS: ends at Budget Owner with Sanction No.) ────
      // Non-IT OPEX: Requester → Supervisor → Budget Owner (End)
      // IT OPEX:     Requester → Supervisor → IT Reviewer (Roopsi Kaila) → Budget Owner (End)
      { label: 'Supervisor Approval',  role_key: 'supervisor',    step_order: 1, applies_to: 'OPEX',      amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'IT Reviewer',          role_key: 'it_reviewer',   step_order: 2, applies_to: 'OPEX',      amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'Budget Owner',         role_key: 'budget_owner',  step_order: 3, applies_to: 'OPEX',      amount_min: 0,           amount_max: 9999999999, is_active: 1 },

      // ── IT ASSETS FLOW (Dynamic IT Hardware & Software CAPEX Flow) ──────────
      // IT CAPEX: Requester → Supervisor → IT Reviewer → Budget Owner → Accountant → CFO → CMD → Finance
      // (IT OPEX automatically terminates at Budget Owner)
      { label: 'Supervisor Approval',  role_key: 'supervisor',    step_order: 1, applies_to: 'IT_ASSETS', amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'IT Reviewer',          role_key: 'it_reviewer',   step_order: 2, applies_to: 'IT_ASSETS', amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'Budget Owner',         role_key: 'budget_owner',  step_order: 3, applies_to: 'IT_ASSETS', amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'Accountant',           role_key: 'accountant',    step_order: 4, applies_to: 'IT_ASSETS', amount_min: 0,           amount_max: 9999999999, is_active: 1 },
      { label: 'CFO Approval',         role_key: 'cfo',           step_order: 5, applies_to: 'IT_ASSETS', amount_min: 500000,      amount_max: 9999999999, is_active: 1 },
      { label: 'CMD / MD Approval',    role_key: 'cmd',           step_order: 6, applies_to: 'IT_ASSETS', amount_min: 2500000,     amount_max: 9999999999, is_active: 1 },
      { label: 'Finance / SAP Entry',  role_key: 'finance',       step_order: 7, applies_to: 'IT_ASSETS', amount_min: 0,           amount_max: 9999999999, is_active: 1 },
    ];

    for (const s of defaults) {
      await db.query(
        `INSERT INTO gcars_workflow_config
          (flow_id, department, step_name, label, role_key, step_order, applies_to, amount_min, amount_max, is_active, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
        [department, s.label, s.label, s.role_key, s.step_order, s.applies_to, s.amount_min, s.amount_max, s.is_active]
      );
    }

    res.json({ success: true, message: `Seeded ${defaults.length} default workflow steps for ${department} (CAPEX: 7, OPEX: 3, IT Assets: 7)` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Seed failed: ' + err.message });
  }
});

// GET /api/superadmin/masters - helper for dropdowns
router.get('/masters', async (req, res) => {
  try {
    const [sbus] = await db.query("SELECT id, sbu_name as name FROM capex_master_sbu_master ORDER BY sbu_name ASC");
    const [functions] = await db.query("SELECT id, b_func as name FROM capex_master_broad_function ORDER BY b_func ASC");
    res.json({ success: true, sbus, functions });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/employees/search - searchable employee list
router.get('/employees/search', async (req, res) => {
  try {
    const { q = '' } = req.query;
    if (q.length < 2) return res.json({ success: true, data: [] });
    const [rows] = await db.query(
      "SELECT emp_no, name, desg, sbu FROM capex_master_employee WHERE name LIKE ? OR emp_no LIKE ? LIMIT 15",
      [`%${q}%`, `%${q}%`]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// ─────────────────────────────────────────────────────
// BUDGET OWNERS / BROAD FUNCTION HEADS
// ─────────────────────────────────────────────────────

// GET /api/superadmin/budget-owners - list all budget owners with pagination and filters
router.get('/budget-owners', async (req, res) => {
  try {
    const { search = '', sbu_id = '', bfun_id = '', head = '', page = 1, limit = 50 } = req.query;
    const offset = (Number(page) - 1) * Number(limit);
    
    let where = 'WHERE 1=1';
    const params = [];
    
    if (search) {
      where += ' AND (bfh.head LIKE ? OR me.name LIKE ? OR bfh.emp_no LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s);
    }
    if (sbu_id) { where += ' AND bfh.sbu_id = ?'; params.push(sbu_id); }
    if (bfun_id) { where += ' AND bfh.bfun_id = ?'; params.push(bfun_id); }
    if (head) { where += ' AND bfh.head = ?'; params.push(head); }

    const [rows] = await db.query(`
      SELECT bfh.*, me.name as employee_name, me.sbu as employee_sbu, me.desg
      FROM capex_master_broad_function_head bfh
      LEFT JOIN capex_master_employee me ON me.emp_no = bfh.emp_no
      ${where}
      ORDER BY bfh.head ASC
      LIMIT ? OFFSET ?
    `, [...params, Number(limit), offset]);

    const [[{ total }]] = await db.query(`
      SELECT COUNT(*) as total 
      FROM capex_master_broad_function_head bfh
      LEFT JOIN capex_master_employee me ON me.emp_no = bfh.emp_no
      ${where}
    `, params);

    res.json({ success: true, data: rows, total, page: Number(page), limit: Number(limit) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/budget-owners - create a budget owner mapping
router.post('/budget-owners', async (req, res) => {
  try {
    const { head, emp_no, sbu_id, bfun_id } = req.body;
    const [result] = await db.query(
      "INSERT INTO capex_master_broad_function_head (head, emp_no, sbu_id, bfun_id) VALUES (?, ?, ?, ?)",
      [head, emp_no, sbu_id || null, bfun_id || null]
    );
    res.status(201).json({ success: true, message: 'Budget owner created', id: result.insertId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/budget-owners/:id - update
router.put('/budget-owners/:id', async (req, res) => {
  try {
    const { head, emp_no, sbu_id, bfun_id } = req.body;
    await db.query(
      "UPDATE capex_master_broad_function_head SET head=?, emp_no=?, sbu_id=?, bfun_id=?, updated_at=NOW() WHERE id=?",
      [head, emp_no, sbu_id || null, bfun_id || null, req.params.id]
    );
    res.json({ success: true, message: 'Budget owner updated' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/budget-owners/:id
router.delete('/budget-owners/:id', async (req, res) => {
  try {
    await db.query('DELETE FROM capex_master_broad_function_head WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Budget owner deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ─────────────────────────────────────────────────────
// ROLES & PERMISSIONS
// ─────────────────────────────────────────────────────


// ═══════════════════════════════════════════════════════════════
//  SECTION: ROLES & PERMISSIONS
//  Manage system roles and their permission assignments.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/roles - list all roles with permission counts
router.get('/roles', async (req, res) => {
  try {
    const [rows] = await db.query(`
      SELECT r.*, COUNT(pr.permission_id) as permission_count
      FROM roles r
      LEFT JOIN permission_role pr ON pr.role_id = r.id
      GROUP BY r.id
      ORDER BY r.display_name ASC
    `);
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/permissions - list all available permissions
router.get('/permissions', async (req, res) => {
  try {
    const [rows] = await db.query("SELECT * FROM permissions ORDER BY display_name ASC");
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// GET /api/superadmin/roles/:id/permissions - context for editing a role
router.get('/roles/:id/permissions', async (req, res) => {
  try {
    const [rows] = await db.query("SELECT permission_id FROM permission_role WHERE role_id = ?", [req.params.id]);
    res.json({ success: true, data: rows.map(r => r.permission_id) });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/roles/:id/permissions - sync permissions
router.post('/roles/:id/permissions', async (req, res) => {
  try {
    const { permission_ids } = req.body;
    await db.query("DELETE FROM permission_role WHERE role_id = ?", [req.params.id]);
    if (permission_ids && permission_ids.length > 0) {
      const inserts = permission_ids.map(pid => [pid, req.params.id]);
      await db.query("INSERT INTO permission_role (permission_id, role_id) VALUES ?", [inserts]);
    }
    res.json({ success: true, message: 'Permissions updated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/roles - create role
router.post('/roles', async (req, res) => {
  try {
    const { name, display_name, description } = req.body;
    const [result] = await db.query(
      "INSERT INTO roles (name, display_name, description, created_at, updated_at) VALUES (?, ?, ?, NOW(), NOW())",
      [name, display_name, description]
    );
    res.status(201).json({ success: true, id: result.insertId });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/roles/:id
router.delete('/roles/:id', async (req, res) => {
  try {
    await db.query("DELETE FROM roles WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Role deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});




// ═══════════════════════════════════════════════════════════════
//  SECTION: LOCATIONS
//  CRUD for plant / office location master records.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/locations
router.get('/locations', async (req, res) => {
  try {
    const [rows] = await db.query("SELECT * FROM capex_master_location ORDER BY location");
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/locations
router.post('/locations', async (req, res) => {
  try {
    const { loc_code, location, plant, plant_name, status = 'Active' } = req.body;
    await db.query(
      "INSERT INTO capex_master_location (loc_code, location, plant, plant_name, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NOW(), NOW())",
      [loc_code, location, plant, plant_name, status]
    );
    res.status(201).json({ success: true, message: 'Location created' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/locations/:id
router.put('/locations/:id', async (req, res) => {
  try {
    const { loc_code, location, plant, plant_name, status } = req.body;
    await db.query(
      "UPDATE capex_master_location SET loc_code=?, location=?, plant=?, plant_name=?, status=?, updated_at=NOW() WHERE id=?",
      [loc_code, location, plant, plant_name, status, req.params.id]
    );
    res.json({ success: true, message: 'Location updated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/locations/:id
router.delete('/locations/:id', async (req, res) => {
  try {
    await db.query("DELETE FROM capex_master_location WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Location deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: STRATEGIC BUSINESS UNITS (SBUs)
//  CRUD for SBU master records.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/sbus
router.get('/sbus', async (req, res) => {
  try {
    const [rows] = await db.query("SELECT id, sbu_name as name, status FROM capex_master_sbu_master ORDER BY sbu_name");
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/sbus
router.post('/sbus', async (req, res) => {
  try {
    const { name, status = 'Active' } = req.body;
    await db.query(
      "INSERT INTO capex_master_sbu_master (sbu_name, status, created_at, updated_at) VALUES (?, ?, NOW(), NOW())",
      [name, status]
    );
    res.status(201).json({ success: true, message: 'SBU created' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/sbus/:id
router.put('/sbus/:id', async (req, res) => {
  try {
    const { name, status } = req.body;
    await db.query(
      "UPDATE capex_master_sbu_master SET sbu_name=?, status=?, updated_at=NOW() WHERE id=?",
      [name, status, req.params.id]
    );
    res.json({ success: true, message: 'SBU updated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/sbus/:id
router.delete('/sbus/:id', async (req, res) => {
  try {
    await db.query("DELETE FROM capex_master_sbu_master WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'SBU deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: EMPLOYEES
//  CRUD for the capex_master_employee table.
//  PUT also updates the linked users.password when a new
//  password is provided (admin-initiated password reset).
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/employees - paginated employee list with search
router.get('/employees', async (req, res) => {
  try {
    const { search = '', sbu = '', location = '', b_func = '', page = 1, limit = 50 } = req.query;
    const offset = (page - 1) * limit;
    let where = 'WHERE 1=1';
    const params = [];
    if (search) {
      where += ' AND (name LIKE ? OR emp_no LIKE ? OR email LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s);
    }
    if (sbu) {
      where += ' AND sbu = ?';
      params.push(sbu);
    }
    if (location) {
      where += ' AND location = ?';
      params.push(location);
    }
    if (b_func) {
      where += ' AND b_func = ?';
      params.push(b_func);
    }
    const [rows] = await db.query(
      `SELECT * FROM capex_master_employee ${where} ORDER BY name LIMIT ? OFFSET ?`,
      [...params, Number(limit), Number(offset)]
    );
    const [[{ total }]] = await db.query(`SELECT COUNT(*) as total FROM capex_master_employee ${where}`, params);
    res.json({ success: true, data: rows, total });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/employees
router.post('/employees', async (req, res) => {
  try {
    const { 
      emp_no, name, email, sbu, location, desg, rpt_code, rpt_to, 
      b_func, b_func_id, grade, compcode, plant, territory, costcentre, 
      status = 'Active' 
    } = req.body;

    const [existing] = await db.query('SELECT id FROM capex_master_employee WHERE emp_no = ?', [emp_no]);

    if (existing.length > 0) {
      await db.query(
        `UPDATE capex_master_employee SET 
          name = ?, email = ?, sbu = ?, location = ?, desg = ?, rpt_code = ?, rpt_to = ?, 
          b_func = ?, b_func_id = ?, grade = ?, compcode = ?, plant = ?, territory = ?, costcentre = ?, 
          status = ?, updated_at = NOW()
         WHERE emp_no = ?`,
        [
          name, email, sbu, location, desg, rpt_code, rpt_to, 
          b_func, b_func_id, grade, compcode, plant, territory, costcentre, 
          status, emp_no
        ]
      );
      res.status(200).json({ success: true, message: 'Employee updated successfully' });
    } else {
      await db.query(
        `INSERT INTO capex_master_employee (
          emp_no, name, email, sbu, location, desg, rpt_code, rpt_to, 
          b_func, b_func_id, grade, compcode, plant, territory, costcentre, 
          status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
        [
          emp_no, name, email, sbu, location, desg, rpt_code, rpt_to, 
          b_func, b_func_id, grade, compcode, plant, territory, costcentre, 
          status
        ]
      );
      res.status(201).json({ success: true, message: 'Employee created successfully' });
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/employees/:emp_no
router.put('/employees/:emp_no', async (req, res) => {
  try {
    const { 
      name, email, sbu, location, desg, rpt_code, rpt_to, 
      b_func, grade, compcode, plant, territory, costcentre, 
      status 
    } = req.body;

    let sbu_id = null;
    if (sbu) {
      const [sRows] = await db.query('SELECT id FROM capex_master_sbu_master WHERE sbu_name = ?', [sbu]);
      if (sRows.length) sbu_id = sRows[0].id;
    }

    let location_id = null;
    if (location) {
      const [lRows] = await db.query('SELECT id FROM capex_master_location WHERE location = ?', [location]);
      if (lRows.length) location_id = lRows[0].id;
    }

    let b_func_id = req.body.b_func_id || null;
    if (b_func) {
      const [bRows] = await db.query('SELECT id FROM capex_master_broad_function WHERE b_func = ?', [b_func]);
      if (bRows.length) b_func_id = bRows[0].id;
    }

    await db.query(
      `UPDATE capex_master_employee SET 
        name=?, email=?, sbu=?, sbu_id=?, location=?, location_id=?, desg=?, rpt_code=?, rpt_to=?, 
        b_func=?, b_func_id=?, grade=?, compcode=?, plant=?, territory=?, costcentre=?, 
        status=?, updated_at=NOW() 
       WHERE emp_no=? OR id=?`,
      [
        name, email, sbu, sbu_id, location, location_id, desg, rpt_code, rpt_to, 
        b_func, b_func_id, grade, compcode, plant, territory, costcentre, 
        status, req.params.emp_no, req.params.emp_no
      ]
    );

    // If password provided, update the linked user account
    const { password } = req.body;
    if (password) {
      const [userRows] = await db.query('SELECT id FROM users WHERE emp_no = ?', [req.params.emp_no]);
      if (userRows.length) {
        const hashed = await bcrypt.hash(password, 10);
        await db.query(
          'UPDATE users SET password = ?, old_password = NULL, updated_at = NOW() WHERE emp_no = ?', 
          [hashed, req.params.emp_no]
        );
      }
    }

    res.json({ success: true, message: 'Employee updated' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: err.message || 'Server error' });
  }
});

// DELETE /api/superadmin/employees/:emp_no
router.delete('/employees/:emp_no', async (req, res) => {
  try {
    await db.query("UPDATE capex_master_employee SET status = 'Inactive' WHERE emp_no = ? OR id = ?", [req.params.emp_no, req.params.emp_no]);
    res.json({ success: true, message: 'Employee deactivated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: BROAD FUNCTIONS (write)
//  CRUD for broad-function / department master records.
// ═══════════════════════════════════════════════════════════════

// POST /api/superadmin/broad-functions
router.post('/broad-functions', async (req, res) => {
  try {
    const { name, status = 'Active' } = req.body;
    await db.query(
      "INSERT INTO capex_master_broad_function (b_func, status, created_at, updated_at) VALUES (?, ?, NOW(), NOW())",
      [name, status]
    );
    res.status(201).json({ success: true, message: 'Broad function created' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PUT /api/superadmin/broad-functions/:id
router.put('/broad-functions/:id', async (req, res) => {
  try {
    const { name, status } = req.body;
    await db.query(
      "UPDATE capex_master_broad_function SET b_func=?, status=?, updated_at=NOW() WHERE id=?",
      [name, status, req.params.id]
    );
    res.json({ success: true, message: 'Broad function updated' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/superadmin/broad-functions/:id
router.delete('/broad-functions/:id', async (req, res) => {
  try {
    await db.query("DELETE FROM capex_master_broad_function WHERE id = ?", [req.params.id]);
    res.json({ success: true, message: 'Broad function deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});


// GET /api/superadmin/accountants - dedicated management for capex_accountant table
router.get('/accountants', async (req, res) => {
  try {
    const { search = '', page = 1, limit = 100 } = req.query;
    const offset = (page - 1) * limit;
    
    let where = 'WHERE 1=1';
    const params = [];
    if (search) {
      where += " AND (ca.employee_no LIKE ? OR me.name LIKE ?)";
      params.push(`%${search}%`, `%${search}%`);
    }

    const [rows] = await db.query(
      `SELECT ca.id, ca.sbu, ca.location_id, ca.employee_no, ca.created_by, ca.status, 
              DATE_FORMAT(ca.created_at, '%Y-%m-%d %H:%i:%s') as created_at,
              DATE_FORMAT(ca.updated_at, '%Y-%m-%d %H:%i:%s') as updated_at,
              me.name as employee_name
       FROM capex_accountant ca
       LEFT JOIN capex_master_employee me ON me.emp_no = ca.employee_no
       ${where}
       ORDER BY ca.id ASC
       LIMIT ? OFFSET ?`,
      [...params, Number(limit), Number(offset)]
    );

    // RESOLVE NAMES FOR SBU AND LOCATION
    const [allSbus] = await db.query("SELECT id, sbu_name FROM capex_master_sbu_master");
    const [allLocs] = await db.query("SELECT id, location FROM capex_master_location");
    
    const sbuMap = allSbus.reduce((acc, s) => ({ ...acc, [s.id]: s.sbu_name }), {});
    const locMap = allLocs.reduce((acc, l) => ({ ...acc, [l.id]: l.location }), {});

    const resolvedRows = rows.map(row => {
      const sbuNames = row.sbu === 'All' ? 'All' : (row.sbu || '').split(',').map(id => sbuMap[id] || id).join(', ');
      const locNames = row.location_id === 'All' ? 'All' : (row.location_id || '').split(',').map(id => locMap[id] || id).join(', ');
      
      return {
        ...row,
        sbu_display: sbuNames,
        location_display: locNames
      };
    });
    
    const [[{ total }]] = await db.query(`SELECT COUNT(*) as total FROM capex_accountant ca LEFT JOIN capex_master_employee me ON me.emp_no = ca.employee_no ${where}`, params);
    
    res.json({ success: true, data: resolvedRows, total });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/superadmin/accountants
router.post('/accountants', async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const { sbu_id, loc_id, emp_no, status = 'Active' } = req.body;
    
    // Save to capex_accountant
    const [result] = await connection.query(
      'INSERT INTO capex_accountant (sbu, location_id, employee_no, status, created_at, updated_at) VALUES (?, ?, ?, ?, NOW(), NOW())',
      [sbu_id, loc_id, emp_no, status]
    );

    // Auto-assign Role 26 (Accountant) in role_user
    const [users] = await connection.query("SELECT id FROM users WHERE emp_no = ?", [emp_no]);
    if (users.length > 0) {
      await connection.query(
        "INSERT IGNORE INTO role_user (user_id, role_id) VALUES (?, 26)",
        [users[0].id]
      );
    }

    await connection.commit();
    res.status(201).json({ success: true, message: 'Accountant created and role assigned', id: result.insertId });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ success: false, message: 'Server error' });
  } finally { connection.release(); }
});

// PUT /api/superadmin/accountants/:id
router.put('/accountants/:id', async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const { sbu_id, loc_id, emp_no, status } = req.body;
    
    // ARCHIVE TO HISTORY
    await connection.query(`
      INSERT INTO capex_accountant_history (accountant_id, sbu, location_id, employee_no, status, archived_at)
      SELECT id, sbu, location_id, employee_no, status, NOW()
      FROM capex_accountant WHERE id = ?
    `, [req.params.id]).catch(e => console.log('History table capex_accountant_history missing.'));

    await connection.query(
      'UPDATE capex_accountant SET sbu=?, location_id=?, employee_no=?, status=?, updated_at=NOW() WHERE id=?',
      [sbu_id, loc_id, emp_no, status, req.params.id]
    );

    await connection.commit();
    res.json({ success: true, message: 'Accountant updated and archived' });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ success: false, message: 'Server error' });
  } finally { connection.release(); }
});


// ═══════════════════════════════════════════════════════════════
//  SECTION: SINGLE-RECORD LOOKUPS
//  GET endpoints that return one record by primary key.
//  Used by form pre-population when editing master data.
// ═══════════════════════════════════════════════════════════════

// GET /api/superadmin/employees/:emp_no
router.get('/employees/:emp_no', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_master_employee WHERE emp_no = ? OR id = ?', [req.params.emp_no, req.params.emp_no]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/locations/:id
router.get('/locations/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_master_location WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/sbus/:id
router.get('/sbus/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT *, sbu_name as name FROM capex_master_sbu_master WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/broad-functions/:id
router.get('/broad-functions/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT *, b_func as name FROM capex_master_broad_function WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/accountants/:id
router.get('/accountants/:id', async (req, res) => {
  try {
    const [rows] = await db.query(
      'SELECT *, employee_no as emp_no, sbu as sbu_id, location_id as loc_id, status as budget_owner FROM capex_accountant WHERE id = ?',
      [req.params.id]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/broad-function-heads/:id
router.get('/broad-function-heads/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_master_broad_function_head WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

// GET /api/superadmin/budget-owners/:id
router.get('/budget-owners/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_master_broad_function_head WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Not found' });
    res.json({ success: true, data: rows[0] });
  } catch (err) { res.status(500).json({ success: false, message: 'Server error' }); }
});

module.exports = router;
