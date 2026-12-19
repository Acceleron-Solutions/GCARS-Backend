const express = require('express');
const db = require('../db');
const { authMiddleware } = require('../middleware/auth');
const { generateSAPAssetPacket } = require('../services/sapService');
const mailService = require('../services/mailService');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const router = express.Router();

router.use(authMiddleware);
  
async function checkQuarterlyBudget(allocation_id, requestedAmount) {
  const [allocRows] = await db.query(
    `SELECT ca.*, at2.asset_group, at2.asset_name
     FROM capex_allocation ca
     LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
     WHERE ca.id = ?`,
    [allocation_id]
  );

  if (!allocRows.length) return { allowed: false, message: 'Allocation not found' };

  const allocation = allocRows[0];
  const { budgeted_amount, committed_amount, budget_amount_consumed } = allocation;
  let available = Number(budgeted_amount) - Number(committed_amount) - Number(budget_amount_consumed);

  const currentYear = new Date().getFullYear();
  const qMonth = new Date().getMonth();
  const currentQ = `Q${Math.floor(qMonth / 3) + 1}`;
  
  const isIT = allocation.asset_group === 1 && !(allocation.asset_name || '').toLowerCase().includes('tool');
  const category = isIT ? 'IT' : 'Tools';
  const assetCondition = category === 'IT' ? 'at2.asset_group = 1 AND LOWER(at2.asset_name) NOT LIKE "%tool%"' : 'LOWER(at2.asset_name) LIKE "%tool%"';

  const [qbRows] = await db.query('SELECT allow_overflow FROM capex_quarterly_budget WHERE year = ? AND quarter = ? AND category = ?', [currentYear, currentQ, category]);
  const allowOverflow = qbRows.length > 0 ? (qbRows[0].allow_overflow === 1) : true;

  if (!allowOverflow) {
    const [sumQbRows] = await db.query('SELECT SUM(amount) as total_q FROM capex_quarterly_budget WHERE year = ? AND category = ? AND quarter <= ?', [currentYear, category, currentQ]);
    const cumulativeGlobalAmount = sumQbRows[0]?.total_q || 0;

    if (category === 'IT') {
      const [itConsRows] = await db.query(`
        SELECT SUM(ca.committed_amount + ca.budget_amount_consumed) as total_consumed
        FROM capex_allocation ca
        JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
        WHERE ca.year = ? AND ca.status = 'Active' AND (${assetCondition})
      `, [currentYear]);
      const totalITConsumed = itConsRows[0]?.total_consumed || 0;
      
      const qAvailable = cumulativeGlobalAmount - totalITConsumed;
      if (qAvailable < available) {
        available = qAvailable;
      }
    } else {
      const [totalRows] = await db.query(`
        SELECT SUM(ca.budgeted_amount) as total_allocated
        FROM capex_allocation ca
        JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
        WHERE ca.year = ? AND ca.status = 'Active' AND (${assetCondition})
      `, [currentYear]);
      
      const totalAllocated = totalRows[0]?.total_allocated || 0;
      if (totalAllocated > 0) {
        const ratio = Number(budgeted_amount) / Number(totalAllocated);
        const cumulativeLimit = ratio * cumulativeGlobalAmount;
        const qAvailable = cumulativeLimit - Number(committed_amount) - Number(budget_amount_consumed);
        
        if (qAvailable < available) {
          available = qAvailable;
        }
      }
    }
  }

  if (Number(requestedAmount) > available) {
    return { allowed: false, message: 'Request amount exceeds available Quarterly Budget constraint.' };
  }
  return { allowed: true };
}

/**
 * Checks whether an asset group ID / name represents an IT asset.
 */
function isITAssetGroup(groupId, groupName) {
  const upper = (groupName || '').toUpperCase();
  return Number(groupId) === 1 || (upper.includes('IT') && !upper.includes('NON IT') && !upper.includes('NON-IT'));
}

/**
 * Resolves the active IT Reviewer employee number (legacy GCARS role_id = 29, e.g. Roopsi Kaila).
 */
async function resolveITReviewerEmpNo() {
  const [role29] = await db.query(
    `SELECT u.emp_no FROM users u
     JOIN role_user ru ON ru.user_id = u.id
     WHERE ru.role_id = 29 AND u.status = 'Active' AND u.emp_no IS NOT NULL AND u.emp_no != ''
     ORDER BY u.id ASC
     LIMIT 1`
  );
  if (role29.length > 0 && role29[0].emp_no) {
    return role29[0].emp_no;
  }

  const [roleByName] = await db.query(
    `SELECT u.emp_no FROM users u
     JOIN role_user ru ON ru.user_id = u.id
     JOIN roles r ON r.id = ru.role_id
     WHERE u.status = 'Active' AND u.emp_no IS NOT NULL AND u.emp_no != ''
       AND LOWER(r.name) IN ('it_reviewer', 'it reviewer')
     ORDER BY u.id ASC
     LIMIT 1`
  );
  if (roleByName.length > 0 && roleByName[0].emp_no) {
    return roleByName[0].emp_no;
  }

  const [bfhRows] = await db.query(
    `SELECT emp_no FROM capex_master_broad_function_head
     WHERE budget_owner = 'Active'
       AND emp_no IS NOT NULL AND emp_no != ''
       AND LOWER(head) LIKE '%it reviewer%'
     ORDER BY id ASC
     LIMIT 1`
  );
  return bfhRows[0]?.emp_no || null;
}

/**
 * Resolves the active IT Head / IT Admin employee number (legacy GCARS role_id = 7 or broad_function_head 'IT Head').
 */
async function resolveITHeadEmpNo() {
  const [bfhRows] = await db.query(
    `SELECT emp_no FROM capex_master_broad_function_head
     WHERE budget_owner = 'Active'
       AND emp_no IS NOT NULL AND emp_no != ''
       AND (LOWER(head) LIKE '%it head%' OR LOWER(head) = 'it_admin' OR LOWER(head) = 'it admin')
     ORDER BY (LOWER(head) LIKE '%it head%') DESC, (LOWER(head) = 'it head') DESC, id ASC
     LIMIT 1`
  );
  if (bfhRows.length > 0 && bfhRows[0].emp_no) {
    return bfhRows[0].emp_no;
  }

  const [roleRows] = await db.query(
    `SELECT u.emp_no FROM users u
     JOIN role_user ru ON ru.user_id = u.id
     JOIN roles r ON r.id = ru.role_id
     WHERE u.status = 'Active' AND u.emp_no IS NOT NULL AND u.emp_no != ''
       AND (ru.role_id = 7 OR LOWER(r.name) IN ('it_head', 'it_admin'))
     ORDER BY (LOWER(r.name) = 'it_head') DESC, (ru.role_id = 7) DESC, u.id ASC
     LIMIT 1`
  );
  return roleRows[0]?.emp_no || null;
}

async function getWorkflowChain(sbu, requestType, amount, userId, isITAsset = true, requestRecord = null) {
  let flowId = null;

  // 1. Check if user has a set default flow strategy
  if (userId) {
    const [uRows] = await db.query("SELECT default_flow_id FROM users WHERE id = ?", [userId]);
    const user = uRows[0];
    if (user && user.default_flow_id) {
       flowId = user.default_flow_id;
    }
  }

  // 2. Fallback to attribute-based selection if no user default is set
  if (!flowId) {
    const [flows] = await db.query(
      `SELECT id FROM gcars_workflows 
       WHERE (request_type = ? OR request_type = 'BOTH') 
         AND ? >= min_amount AND ? <= max_amount 
         AND is_active = 1 
       ORDER BY is_default ASC, min_amount DESC LIMIT 1`,
      [requestType, amount, amount]
    );
    flowId = flows.length > 0 ? flows[0].id : 1;
  }

  // 3. Fetch steps for the selected flow
  // For IT assets, prioritize a dynamically configured 'IT_ASSETS' workflow if present
  let steps = [];
  let usedDynamicITFlow = false;
  if (isITAsset) {
    let [itSteps] = await db.query(
      "SELECT * FROM gcars_workflow_config WHERE flow_id = ? AND department = ? AND applies_to = 'IT_ASSETS' AND is_active = 1 ORDER BY step_order ASC",
      [flowId || 1, sbu || 'All']
    );
    if (!itSteps.length) {
      [itSteps] = await db.query(
        "SELECT * FROM gcars_workflow_config WHERE flow_id = ? AND department = 'All' AND applies_to = 'IT_ASSETS' AND is_active = 1 ORDER BY step_order ASC",
        [flowId || 1]
      );
    }
    if (itSteps.length > 0) {
      steps = itSteps;
      usedDynamicITFlow = true;
    }
  }

  if (!steps.length) {
    let [stdSteps] = await db.query(
      "SELECT * FROM gcars_workflow_config WHERE flow_id = ? AND department = ? AND applies_to IN ('BOTH', ?) AND is_active = 1 ORDER BY step_order ASC",
      [flowId || 1, sbu || 'All', requestType || 'CAPEX']
    );
    if (!stdSteps.length) {
      [stdSteps] = await db.query(
        "SELECT * FROM gcars_workflow_config WHERE flow_id = ? AND department = 'All' AND applies_to IN ('BOTH', ?) AND is_active = 1 ORDER BY step_order ASC",
        [flowId || 1, requestType || 'CAPEX']
      );
    }
    steps = stdSteps;
  }

  const isOpex = String(requestType || '').toUpperCase() === 'OPEX' || Number(requestRecord?.budget_type) === 3;

  // Fallback chain if no active DB workflow steps exist (matches legacy GCARS OPEX/CAPEX chain)
  if (!steps.length) {
    steps = [
      { id: 0, flow_id: flowId || 1, step_order: 1, step_name: 'Supervisor Approval', role_key: 'supervisor', label: 'Direct Supervisor', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 },
      ...(isITAsset ? [
        { id: 0, flow_id: flowId || 1, step_order: 2, step_name: 'IT Reviewer', role_key: 'it_reviewer', label: 'IT Reviewer', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 }
      ] : []),
      { id: 0, flow_id: flowId || 1, step_order: 3, step_name: 'Budget Owner Approval', role_key: 'budget_owner', label: 'Budget Owner', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 },
      ...(!isOpex ? [
        { id: 0, flow_id: flowId || 1, step_order: 4, step_name: 'Accountant Review', role_key: 'accountant', label: 'Divisional Accountant', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 },
        { id: 0, flow_id: flowId || 1, step_order: 5, step_name: 'CFO Approval', role_key: 'cfo', label: 'Chief Financial Officer', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 },
        { id: 0, flow_id: flowId || 1, step_order: 6, step_name: 'CMD Approval', role_key: 'cmd', label: 'Managing Director', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 },
        { id: 0, flow_id: flowId || 1, step_order: 7, step_name: 'Finance Sanction', role_key: 'finance', label: 'Finance Head', amount_min: 0, amount_max: 9999999999, applies_to: 'BOTH', is_active: 1 }
      ] : [])
    ];
  }

  const filtered = steps.filter(s => {
    if (s.role_key === 'it_reviewer' && !isITAsset) {
      if (requestRecord && (requestRecord.it_reviewer_approve || requestRecord.active_approver === 'it_reviewer')) {
        return true;
      }
      return false;
    }
    // IT Head (it_admin) is not required — keep only if an existing in-flight request is already at/past it_admin
    if (s.role_key === 'it_admin') {
      if (requestRecord && (requestRecord.it_approve || requestRecord.active_approver === 'it_admin')) {
        return true;
      }
      return false;
    }
    // Legacy GCARS OPEX rule (CapexRequestController.php L1833-1911):
    // Both IT OPEX and Non-IT OPEX end at Budget Owner (Sanction No. generated by Budget Owner; skips Accountant/CFO/CEO/CMD/Finance)
    if (isOpex && ['accountant', 'business_head', 'cfo', 'ceo', 'leadership_review', 'cmd', 'finance'].includes(s.role_key)) {
      return false;
    }
    return Number(amount) >= Number(s.amount_min) && Number(amount) <= Number(s.amount_max);
  });

  // Guarantee IT Reviewer (e.g. Roopsi Kaila, role_id=29) right after Supervisor and before Budget Owner for all IT requests
  if (isITAsset && !filtered.some(s => s.role_key === 'it_reviewer')) {
    const itRevStep = {
      id: 0,
      flow_id: flowId || 1,
      step_order: 2,
      step_name: 'IT Reviewer',
      department: 'All',
      role_key: 'it_reviewer',
      label: 'IT Reviewer',
      amount_min: 0,
      amount_max: 9999999999,
      applies_to: 'BOTH',
      is_active: 1
    };
    const supIdx = filtered.findIndex(s => s.role_key === 'supervisor');
    filtered.splice(supIdx >= 0 ? supIdx + 1 : 0, 0, itRevStep);
  }

  // Guarantee Budget Owner step exists as the final approver for OPEX (including IT OPEX)
  if (isOpex && !filtered.some(s => s.role_key === 'budget_owner')) {
    filtered.push({
      id: 0,
      flow_id: flowId || 1,
      step_order: filtered.length + 1,
      step_name: 'Budget Owner Approval',
      department: 'All',
      role_key: 'budget_owner',
      label: 'Budget Owner',
      amount_min: 0,
      amount_max: 9999999999,
      applies_to: 'OPEX',
      is_active: 1
    });
  }

  return filtered;
}

/**
 * Implements the CARS Workflow routing logic:
 * Level 1: Supervisor
 * Level 2: Budget Owner (Logic-based)
 * Level 3: CFO/CMD
 */
async function determineSpecificApprover(requestId, roleKey) {
  const [reqs] = await db.query(`
    SELECT cr.*, 
           COALESCE(lsbu.sbu_name, cr.target_sbu, me.sbu, 'All') as requester_sbu, 
           COALESCE(lbf.b_func, me.b_func, 'All') as requester_bfun, 
           COALESCE(cr.lcc_bfn, me.b_func_id) as requester_bfun_id, 
           COALESCE(cr.loc_sbu, me.sbu_id) as sbu_id,
           me.location_id as location_id,
           COALESCE(me.rpt_code, NULL) as supervisor, 
           at.asset_group as group_id, ag.name as group_name
    FROM capex_request cr
    LEFT JOIN capex_master_employee me ON me.emp_no = cr.emp_no
    LEFT JOIN capex_master_sbu_master lsbu ON lsbu.id = cr.loc_sbu AND cr.is_loc_request = 'Y'
    LEFT JOIN capex_master_broad_function lbf ON lbf.id = cr.lcc_bfn AND cr.is_loc_request = 'Y'
    LEFT JOIN capex_master_asset_type at ON at.id = cr.asset_type
    LEFT JOIN capex_master_asset_group ag ON ag.id = at.asset_group
    WHERE cr.id = ?
    ORDER BY me.id DESC
    LIMIT 1
  `, [requestId]);

  if (!reqs.length) return null;
  const request = reqs[0];

  if (request.is_loc_request === 'Y' && request.loc_location) {
    const [locLookup] = await db.query(
      'SELECT id FROM capex_master_location WHERE BINARY loc_code = BINARY ? OR id = ? ORDER BY (BINARY loc_code = BINARY ?) DESC LIMIT 1',
      [String(request.loc_location), Number(request.loc_location) || 0, String(request.loc_location)]
    );
    if (locLookup.length > 0) request.location_id = locLookup[0].id;
  }

  if (roleKey === 'supervisor') {
    return request.supervisor;
  }

  if (roleKey === 'leadership_review') {
     const requesterSbu = request.sbu || request.requester_sbu || '';
     if (requesterSbu.toUpperCase().includes('MINING')) {
        const [mRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) LIKE '%business head%' OR LOWER(head) LIKE '%mining head%' LIMIT 1");
        return mRows[0]?.emp_no;
     } else {
        const [cRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) = 'ceo' LIMIT 1");
        return cRows[0]?.emp_no;
     }
  }

  if (roleKey === 'budget_owner') {
    const assetName = (request.asset_name || '').toLowerCase();

    // All IT requests route to the IT Head
    if (isITAssetGroup(request.group_id, request.group_name)) {
      const itHead = await resolveITHeadEmpNo();
      if (itHead) return itHead;
    }
    
    // a. Check Workflow Matrix for explicit overrides based on Asset, SBU, and Broad Function
    const sbuIdStr  = request.sbu_id ? String(request.sbu_id) : '';
    const sbuName   = request.requester_sbu || '';
    const bfunIdStr = request.requester_bfun_id ? String(request.requester_bfun_id) : '';
    const bfunName  = request.requester_bfun || '';

    const [matrixMatch] = await db.query(`
      SELECT bfh.emp_no
      FROM capex_budget_determination_matrix m
      JOIN capex_budget_determination_matrix_combination c ON c.budget_matrix_id = m.id
      JOIN capex_master_broad_function_head bfh ON bfh.id = c.broad_function_head
      WHERE m.status = 'Active'
        AND bfh.budget_owner = 'Active'
        AND (
          m.asset_type = ?
          OR ((m.asset_type IS NULL OR m.asset_type = 0) AND m.asset_group = ?)
        )
        AND (
          c.sbu = 'All'
          OR c.sbu IS NULL
          OR c.sbu = ''
          OR (? != '' AND FIND_IN_SET(?, REPLACE(c.sbu, ', ', ',')) > 0)
          OR (? != '' AND LOWER(c.sbu) = LOWER(?))
        )
        AND (
          c.b_fun = 'All'
          OR c.b_fun IS NULL
          OR c.b_fun = ''
          OR (? != '' AND FIND_IN_SET(?, REPLACE(c.b_fun, ', ', ',')) > 0)
          OR (? != '' AND LOWER(c.b_fun) = LOWER(?))
        )
      ORDER BY
        (m.asset_type = ?) DESC,
        (c.sbu != 'All' AND c.sbu IS NOT NULL AND c.sbu != '') DESC,
        (c.b_fun != 'All' AND c.b_fun IS NOT NULL AND c.b_fun != '') DESC,
        m.id DESC
      LIMIT 1
    `, [
      request.asset_type || 0,
      request.group_id || 0,
      sbuIdStr, sbuIdStr,
      sbuName, sbuName,
      bfunIdStr, bfunIdStr,
      bfunName, bfunName,
      request.asset_type || 0
    ]);

    if (matrixMatch && matrixMatch.length > 0) {
      return matrixMatch[0].emp_no;
    }

    // b. Predefined Logic Overrides (Prompts rules)
    if (assetName.includes('goodwill') || assetName.includes('brand')) {
       const [cRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) = 'cfo' LIMIT 1");
       return cRows[0]?.emp_no;
    }
    if (assetName.includes('land') || assetName.includes('building')) {
       const [sbuRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE (LOWER(head) LIKE '%sbu head%' OR LOWER(head) = 'budget_owner') AND (sbu_id = ? OR FIND_IN_SET(?, sbu_id)) LIMIT 1", [request.sbu_id, request.sbu_id]);
       if (sbuRows.length > 0) return sbuRows[0].emp_no;
    }

    // c. Default rules (IT, Mining, or BF Head)
    const groupId = request.asset_group_id || request.group_id;
    if (isITAssetGroup(groupId, request.asset_group_name || request.group_name)) {
       return await resolveITHeadEmpNo();
    }
    const requesterSbu = request.sbu || request.requester_sbu;
    if (requesterSbu && requesterSbu.toUpperCase().includes('MINING')) {
       const [mRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) LIKE '%mining head%' LIMIT 1");
       return mRows[0]?.emp_no;
    }

    const bfunId = request.requester_bfun_id || request.bfun_id;
    const sbuId = request.sbu_id || request.requester_sbu_id;
    if (bfunId) {
      // Find budget owner matching BOTH BF and SBU (prefer more specific matches)
      const [bRows] = await db.query(`
        SELECT emp_no FROM capex_master_broad_function_head 
        WHERE (FIND_IN_SET(?, bfun_id) OR (bfun_id IS NULL AND LOWER(head) LIKE '%budget%owner%')) 
          AND (FIND_IN_SET(?, sbu_id) OR sbu_id IS NULL)
        ORDER BY (bfun_id IS NOT NULL) DESC, (sbu_id IS NOT NULL) DESC
        LIMIT 1
      `, [bfunId, sbuId]);
      if (bRows.length > 0) return bRows[0].emp_no;
    }
  }

  if (roleKey === 'it_reviewer') {
     return await resolveITReviewerEmpNo();
  }

  if (roleKey === 'it_admin') {
     return await resolveITHeadEmpNo();
  }

  if (roleKey === 'cfo') {
    const [cRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) = 'cfo' LIMIT 1");
    return cRows[0]?.emp_no;
  }
  if (roleKey === 'cmd') {
    const [cRows] = await db.query("SELECT emp_no FROM capex_master_broad_function_head WHERE LOWER(head) = 'cmd' LIMIT 1");
    return cRows[0]?.emp_no;
  }

  if (roleKey === 'bulk_approver') {
    // Find users who have the 'approve_bulk_request' permission
    const [bRows] = await db.query(`
      SELECT u.emp_no FROM users u
      JOIN role_user ru ON ru.user_id = u.id
      JOIN permission_role pr ON pr.role_id = ru.role_id
      JOIN permissions p ON p.id = pr.permission_id
      WHERE p.name = 'approve_bulk_request' AND u.status = 'Active'
      LIMIT 1
    `);
    return bRows[0]?.emp_no || null;
  }

  if (roleKey === 'accountant') {
    const sbuId = request.sbu_id || request.requester_sbu_id;
    const locId = request.location_id || request.target_location || '';
    
    if (sbuId) {
      const [accRows] = await db.query(`
        SELECT employee_no FROM capex_accountant 
        WHERE (sbu = 'All' OR FIND_IN_SET(?, sbu))
          AND (location_id = 'All' OR FIND_IN_SET(?, location_id))
          AND status = 'Active'
        ORDER BY (location_id != 'All') DESC, (sbu != 'All') DESC
        LIMIT 1
      `, [sbuId, locId]);
      
      if (accRows.length > 0) return accRows[0].employee_no;
    }

    // Fallback if not found in matrix
    const [aRows] = await db.query("SELECT emp_no FROM users WHERE user_type = 'accountant' AND status = 'Active' LIMIT 1");
    return aRows[0]?.emp_no || null;
  }
  if (roleKey === 'finance') {
    // Finance Head is strictly finance_admin (role or user_type)
    const [fRows] = await db.query(
      `SELECT u.emp_no
       FROM users u
       LEFT JOIN role_user ru ON ru.user_id = u.id
       LEFT JOIN roles r ON r.id = ru.role_id
       WHERE u.status = 'Active'
         AND u.emp_no IS NOT NULL AND u.emp_no != ''
         AND (LOWER(u.user_type) = 'finance_admin' OR LOWER(r.name) = 'finance_admin')
       ORDER BY (LOWER(r.name) = 'finance_admin') DESC, u.id ASC
       LIMIT 1`
    );
    return fRows[0]?.emp_no || null;
  }

  return null;
}

// GET /api/requests - list requests for current user or all (admin)
router.get('/', async (req, res) => {
  try {
    const { status, type, page = 1, limit = 20, search = '', view } = req.query;
    const offset = (page - 1) * limit;
    const ORG_VIEW_ROLES = ['admin', 'superadmin', 'super_admin', 'finance_admin', 'finance', 'cfo', 'cmd'];
    const canViewAll = ORG_VIEW_ROLES.includes(String(req.user.user_type || '').toLowerCase())
      || req.user.roles?.some(r => ORG_VIEW_ROLES.includes(String(r).toLowerCase()));
    const empNo = req.user.emp_no && String(req.user.emp_no).trim() !== '' ? String(req.user.emp_no).trim() : '__NO_EMP__';

    let where = 'WHERE 1=1';
    const params = [];

    // Apply view filters (strict scoping: general users without approver roles ONLY see their own requests & their approvals)
    const WORKFLOW_APPROVER_ROLES = ['supervisor', 'it_reviewer', 'it_admin', 'it_head', 'budget_owner', 'accountant', 'business_head', 'cfo', 'ceo', 'cmd', 'finance', 'finance_admin', 'bulk_approver', 'ps_user'];
    // Only org-wide singleton approver roles may match unassigned (active_approver_emp_no IS NULL) rows;
    // scoped roles (supervisor, budget_owner, accountant, business_head) must match strictly by active_approver_emp_no
    const GLOBAL_APPROVER_ROLES = ['it_reviewer', 'it_admin', 'it_head', 'cfo', 'ceo', 'cmd', 'finance', 'finance_admin', 'bulk_approver', 'ps_user'];
    const userRolesLower = [req.user.user_type, ...(req.user.roles || [])]
      .filter(Boolean)
      .map(r => String(r).toLowerCase());
    if (userRolesLower.includes('it_head') && !userRolesLower.includes('it_admin')) {
      userRolesLower.push('it_admin');
    }
    if (userRolesLower.includes('finance_admin') && !userRolesLower.includes('finance')) {
      userRolesLower.push('finance');
    }
    const approverRoles = userRolesLower.filter(r => GLOBAL_APPROVER_ROLES.includes(r));

    if (view === 'my_requests') {
      where += ` AND cr.emp_no = ?`;
      params.push(empNo);
    } else if (view === 'to_approve') {
      if (approverRoles.length > 0) {
        where += ` AND (
          cr.active_approver_emp_no = ?
          OR ((cr.active_approver_emp_no IS NULL OR cr.active_approver_emp_no = '') AND LOWER(cr.active_approver) IN (?))
        ) AND cr.status IN ('Pending', 'Initiated', 'IN PROGRESS')`;
        params.push(empNo, approverRoles);
      } else {
        where += ` AND cr.active_approver_emp_no = ? AND cr.status IN ('Pending', 'Initiated', 'IN PROGRESS')`;
        params.push(empNo);
      }
    } else if (view === 'history') {
      if (!canViewAll) {
        where += ` AND (
          cr.emp_no = ?
          OR EXISTS (SELECT 1 FROM capex_request_track crt WHERE crt.capex_request_id = cr.id AND crt.emp_no = ?)
        )`;
        params.push(empNo, empNo);
      }
    } else if (!canViewAll) {
      // Uniform default for general/non-privileged users: ONLY requests raised by them, pending their approval, or previously acted on by them
      if (approverRoles.length > 0) {
        where += ` AND (
          cr.emp_no = ? 
          OR cr.active_approver_emp_no = ? 
          OR ((cr.active_approver_emp_no IS NULL OR cr.active_approver_emp_no = '') AND LOWER(cr.active_approver) IN (?))
          OR EXISTS (SELECT 1 FROM capex_request_track crt WHERE crt.capex_request_id = cr.id AND crt.emp_no = ?)
        )`;
        params.push(empNo, empNo, approverRoles, empNo);
      } else {
        where += ` AND (
          cr.emp_no = ? 
          OR cr.active_approver_emp_no = ? 
          OR EXISTS (SELECT 1 FROM capex_request_track crt WHERE crt.capex_request_id = cr.id AND crt.emp_no = ?)
        )`;
        params.push(empNo, empNo, empNo);
      }
    }

    if (status) { where += ' AND cr.status = ?'; params.push(status); }
    if (type) { where += ' AND cr.request_type = ?'; params.push(type); }
    if (search) {
      where += ' AND (cr.capex_no LIKE ? OR cr.asset_name LIKE ? OR cr.emp_no IN (SELECT emp_no FROM capex_master_employee WHERE name LIKE ?))';
      params.push(`%${search}%`, `%${search}%`, `%${search}%`);
    }

    const [rows] = await db.query(
      `SELECT cr.*, 
              COALESCE(cr.amount_ext_gst, cr.approve_amount, cr.actual_cost, 0) as amount_ext_gst,
              ag.name as asset_group_name, at2.asset_name as asset_type_display,
              bt.budget_type as budget_type_name
       FROM capex_request cr
       LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
       LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
       LEFT JOIN capex_budget_type bt ON bt.id = cr.budget_type
       ${where}
       ORDER BY cr.created_at DESC
       LIMIT ? OFFSET ?`,
      [...params, Number(limit), Number(offset)]
    );

    const [tRows] = await db.query(
      `SELECT COUNT(*) as total FROM capex_request cr ${where}`,
      params
    );
    const total = tRows[0]?.total || 0;

    // Fast batch hydration of employee names for just the returned page (e.g. 25 rows)
    const empNos = [...new Set(rows.flatMap(r => [r.emp_no, r.active_approver_emp_no]).filter(Boolean))];
    const empMap = {};
    if (empNos.length > 0) {
      const [emps] = await db.query(
        `SELECT emp_no, name, sbu, location FROM capex_master_employee WHERE emp_no IN (?) ORDER BY id DESC`,
        [empNos]
      );
      emps.forEach(e => {
        if (!empMap[e.emp_no]) empMap[e.emp_no] = e;
      });
    }

    const ROLE_NAMES = {
      'supervisor': 'Direct Supervisor',
      'budget_owner': 'Budget Owner',
      'accountant': 'Divisional Accountant',
      'it_reviewer': 'IT Reviewer',
      'it_admin': 'IT Head',
      'cfo': 'Chief Financial Officer',
      'cmd': 'Managing Director',
      'finance': 'Finance Head',
      'hod': 'Head of Department',
      'sbu_head': 'SBU Head',
      'leadership_review': 'Leadership Review'
    };

    // Batch hydrate multi-asset items so asset names always show in list views
    const rowIds = rows.map(r => r.id).filter(Boolean);
    const itemsMap = {};
    if (rowIds.length > 0) {
      const [itemRows] = await db.query(
        `SELECT cri.capex_request_id, cri.asset_name, at2.asset_name as asset_type_name
         FROM capex_request_items cri
         LEFT JOIN capex_master_asset_type at2 ON at2.id = cri.asset_type
         WHERE cri.capex_request_id IN (?)
         ORDER BY cri.id ASC`,
        [rowIds]
      );
      itemRows.forEach(it => {
        if (!itemsMap[it.capex_request_id]) itemsMap[it.capex_request_id] = [];
        itemsMap[it.capex_request_id].push(it);
      });
    }

    const augmentedRows = rows.map(r => {
      const reqItems = itemsMap[r.id] || [];
      const itemNames = reqItems.map(i => i.asset_name || i.asset_type_name).filter(Boolean);
      const resolvedAssetName = (r.asset_name && String(r.asset_name).trim())
        ? r.asset_name
        : (itemNames.length > 0 ? itemNames.join(', ') : (r.asset_type_display || 'Unnamed Asset'));
      return {
        ...r,
        asset_name: resolvedAssetName,
        items_count: reqItems.length,
        items_summary: itemNames,
        requester_name: empMap[r.emp_no]?.name || r.emp_no || '',
        sbu: empMap[r.emp_no]?.sbu || '',
        location: empMap[r.emp_no]?.location || '',
        active_approver_name: empMap[r.active_approver_emp_no]?.name || r.active_approver_emp_no || '',
        active_approver_friendly: ROLE_NAMES[r.active_approver] || r.active_approver
      };
    });

    res.json({ success: true, data: augmentedRows, total, page: Number(page), limit: Number(limit) });
  } catch (err) {
    console.error('[Request Create Error]:', err);
    res.status(500).json({ success: false, message: 'An internal error occurred while creating the request.' });
  }
});



// Configure multer for uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(__dirname, '../uploads');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1e9);
    cb(null, 'DOC-' + uniqueSuffix + '-' + file.originalname.replace(/\s+/g, '_'));
  }
});
const ALLOWED_EXTS = ['.pdf', '.png', '.jpg', '.jpeg', '.doc', '.docx', '.xls', '.xlsx'];
const upload = multer({ 
  storage: storage, 
  limits: { fileSize: 10 * 1024 * 1024 }, // 10MB limit
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTS.includes(ext)) {
      return cb(new Error('Invalid file type uploaded. Allowed extensions: .pdf, .png, .jpg, .jpeg, .doc, .docx, .xls, .xlsx'));
    }
    cb(null, true);
  }
});

// ...

/**
 * Resolves the matching active budget allocation and remaining balance when
 * Finance changes Asset Type (or Budget Type) at the final step.
 */
async function resolveAssetBudgetCheck(conn, request, assetTypeId, budgetTypeVal) {
  const effectiveBt = Number(budgetTypeVal || request.budget_type || 1);
  const isOpex = effectiveBt === 3 || String(request.request_type || '').toUpperCase() === 'OPEX';
  const required = Number(request.amount_ext_gst || 0);

  let activeYear = new Date(request.created_at || Date.now()).getFullYear();
  try {
    const [ys] = await conn.query("SELECT setting_value FROM system_settings WHERE setting_key = 'active_calendar_year' LIMIT 1");
    if (ys.length && Number(ys[0].setting_value)) activeYear = Number(ys[0].setting_value);
  } catch {}

  let effSbuId = request.is_loc_request === 'Y' ? request.loc_sbu : null;
  let effBfunId = request.is_loc_request === 'Y' ? request.lcc_bfn : null;
  let effLocId = null;

  if (request.is_loc_request === 'Y' && request.loc_location) {
    const [locLookup] = await conn.query(
      'SELECT id FROM capex_master_location WHERE BINARY loc_code = BINARY ? OR id = ? ORDER BY (BINARY loc_code = BINARY ?) DESC LIMIT 1',
      [String(request.loc_location), Number(request.loc_location) || 0, String(request.loc_location)]
    );
    if (locLookup.length) effLocId = locLookup[0].id;
  }

  if (!effSbuId || !effBfunId || !effLocId) {
    const [empRows] = await conn.query(
      'SELECT sbu_id, b_func_id, location_id FROM capex_master_employee WHERE emp_no = ? ORDER BY id DESC LIMIT 1',
      [request.emp_no]
    );
    if (empRows.length) {
      if (!effSbuId) effSbuId = empRows[0].sbu_id;
      if (!effBfunId) effBfunId = empRows[0].b_func_id;
      if (!effLocId) effLocId = empRows[0].location_id;
    }
  }

  const [allocRows] = await conn.query(
    `SELECT ca.id, ca.budgeted_amount, ca.committed_amount, ca.budget_amount_consumed, ca.year,
            ca.asset_type, be.entity_name, at2.asset_name as alloc_asset_type_name
     FROM capex_allocation ca
     JOIN capex_budget_entity be ON be.id = ca.budget_entity
     LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
     WHERE ca.status = 'Active'
       AND ca.year = ?
       AND (ca.budget_type = ? OR ? = 2)
       AND (be.sbu_id IS NULL OR be.sbu_id = '' OR be.sbu_id = '0' OR FIND_IN_SET(?, REPLACE(be.sbu_id, ' ', '')) > 0)
       AND (be.b_fun_id IS NULL OR be.b_fun_id = '' OR be.b_fun_id = '0' OR FIND_IN_SET(?, REPLACE(be.b_fun_id, ' ', '')) > 0)
       AND (be.loc_id IS NULL OR be.loc_id = '' OR be.loc_id = '0' OR FIND_IN_SET(?, REPLACE(be.loc_id, ' ', '')) > 0)
       AND ca.asset_type = ?
     ORDER BY (be.loc_id IS NOT NULL AND be.loc_id != '' AND be.loc_id != '0') DESC,
              (be.b_fun_id IS NOT NULL AND be.b_fun_id != '' AND be.b_fun_id != '0') DESC,
              (be.sbu_id IS NOT NULL AND be.sbu_id != '' AND be.sbu_id != '0') DESC,
              ca.id DESC
     LIMIT 1`,
    [activeYear, effectiveBt, effectiveBt, String(effSbuId || ''), String(effBfunId || ''), String(effLocId || ''), assetTypeId]
  );

  if (!allocRows.length) {
    return {
      found: false,
      isOpex,
      isNonBudgeted: effectiveBt === 2,
      allocation: null,
      available: 0,
      required,
      isOver: !isOpex && effectiveBt !== 2 && required > 0,
    };
  }

  const a = allocRows[0];
  const budgeted = Number(a.budgeted_amount || 0);
  const committed = Number(a.committed_amount || 0);
  const consumed = Number(a.budget_amount_consumed || 0);
  const sameAlloc = request.budget_allocation_id && String(a.id) === String(request.budget_allocation_id);
  const effectiveCommitted = sameAlloc ? Math.max(committed - required, 0) : committed;
  const available = budgeted - effectiveCommitted - consumed;

  return {
    found: true,
    isOpex,
    isNonBudgeted: effectiveBt === 2,
    allocation: {
      id: a.id,
      entity_name: a.entity_name || 'Department Budget Pool',
      asset_type_name: a.alloc_asset_type_name || 'All Assets',
      year: a.year,
      budgeted_amount: budgeted,
      committed_amount: effectiveCommitted,
      consumed_amount: consumed,
      available_amount: available,
    },
    available,
    required,
    isOver: !isOpex && effectiveBt !== 2 && required > 0 && available < required,
  };
}

// GET /api/requests/:id/check-asset-budget - live remaining budget check when Finance changes asset_type
router.get('/:id/check-asset-budget', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_request WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Request not found' });
    const request = rows[0];
    const assetTypeId = parseInt(req.query.asset_type || request.asset_type, 10);
    if (!assetTypeId) return res.status(400).json({ success: false, message: 'asset_type is required' });

    const result = await resolveAssetBudgetCheck(db, request, assetTypeId, req.query.budget_type);
    res.json({ success: true, ...result });
  } catch (err) {
    console.error('[Check Asset Budget Error]:', err);
    res.status(500).json({ success: false, message: 'Failed to check asset budget' });
  }
});

// GET /api/requests/:id - single request detail
router.get('/:id', async (req, res) => {
  try {
     const [rows] = await db.query(
        `SELECT cr.*, u.id as requester_id, me.name as requester_name, me.grade, me.sbu, me.b_func, me.sbu_id,
               me.b_func_id as requester_bfun_id, me.location_id as requester_location_id,
               me.location, me.desg, me.email as requester_email,
               ag.name as asset_group_name, at2.asset_name as asset_type_display, at2.asset_name as asset_type_name,
               at2.asset_group as asset_group_id,
               bt.budget_type as budget_type_name,
               al.budgeted_amount, al.budget_amount_consumed, al.committed_amount, al.year as allocation_year,
               al.asset_type as alloc_asset_type, al_at.asset_name as alloc_asset_type_name,
               be.entity_name as budget_entity_name,
               lsbu.sbu_name as loc_sbu_name,
               lbf.b_func as loc_bfun_name,
               ame.name as active_approver_name
        FROM capex_request cr
        LEFT JOIN users u ON u.emp_no = cr.emp_no
        LEFT JOIN capex_master_employee me ON me.emp_no = cr.emp_no
        LEFT JOIN (SELECT emp_no, MAX(name) as name FROM capex_master_employee GROUP BY emp_no) ame ON ame.emp_no = cr.active_approver_emp_no
        LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
        LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
        LEFT JOIN capex_budget_type bt ON bt.id = cr.budget_type
        LEFT JOIN capex_allocation al ON al.id = cr.budget_allocation_id
        LEFT JOIN capex_master_asset_type al_at ON al_at.id = al.asset_type
        LEFT JOIN capex_budget_entity be ON be.id = al.budget_entity
        LEFT JOIN capex_master_sbu_master lsbu ON lsbu.id = cr.loc_sbu AND cr.is_loc_request = 'Y'
        LEFT JOIN capex_master_broad_function lbf ON lbf.id = cr.lcc_bfn AND cr.is_loc_request = 'Y'
        WHERE cr.id = ?
        ORDER BY me.id DESC
        LIMIT 1`,
       [req.params.id]
    );
    if (!rows.length) return res.status(404).json({ success: false, message: 'Request not found' });
    const request = rows[0];

    if (request.is_loc_request === 'Y' && request.loc_location) {
      const [locLookup] = await db.query(
        'SELECT id, location FROM capex_master_location WHERE BINARY loc_code = BINARY ? OR id = ? ORDER BY (BINARY loc_code = BINARY ?) DESC LIMIT 1',
        [String(request.loc_location), Number(request.loc_location) || 0, String(request.loc_location)]
      );
      if (locLookup.length > 0) {
        request.loc_location_id = locLookup[0].id;
        request.loc_location_name = locLookup[0].location;
      }
    }

    const ORG_VIEW_ROLES = ['admin', 'superadmin', 'super_admin', 'finance_admin', 'finance', 'cfo', 'cmd'];
    const canViewAll = ORG_VIEW_ROLES.includes(String(req.user.user_type || '').toLowerCase())
      || req.user.roles?.some(r => ORG_VIEW_ROLES.includes(String(r).toLowerCase()));
    const empNo = req.user.emp_no && String(req.user.emp_no).trim() !== '' ? String(req.user.emp_no).trim() : '__NO_EMP__';
    const isOwner = String(request.emp_no) === empNo;
    const GLOBAL_APPROVER_ROLES = ['it_reviewer', 'it_admin', 'it_head', 'cfo', 'ceo', 'cmd', 'finance', 'finance_admin', 'bulk_approver', 'ps_user'];
    const userRolesLower = [req.user.user_type, ...(req.user.roles || [])].filter(Boolean).map(r => String(r).toLowerCase());
    if (userRolesLower.includes('it_head') && !userRolesLower.includes('it_admin')) userRolesLower.push('it_admin');
    if (userRolesLower.includes('finance_admin') && !userRolesLower.includes('finance')) userRolesLower.push('finance');
    const approverRoles = userRolesLower.filter(r => GLOBAL_APPROVER_ROLES.includes(r));
    const hasAssignedApprover = request.active_approver_emp_no && String(request.active_approver_emp_no).trim() !== '';
    const isFinanceAdminAtFinanceStep = userRolesLower.includes('finance_admin') && ['finance', 'finance_admin'].includes(String(request.active_approver || '').toLowerCase());
    const isApprover = isFinanceAdminAtFinanceStep
      || (hasAssignedApprover && String(request.active_approver_emp_no) === empNo)
      || (!hasAssignedApprover && approverRoles.includes(String(request.active_approver || '').toLowerCase()));
    const [trackRows] = await db.query('SELECT id FROM capex_request_track WHERE capex_request_id = ? AND emp_no = ? LIMIT 1', [request.id, empNo]);
    const inTrack = trackRows.length > 0;
    
    if (!canViewAll && !isOwner && !isApprover && !inTrack) {
       return res.status(403).json({ success: false, message: 'Forbidden: You do not have access to this request' });
    }

    const [rawTrack] = await db.query(
      'SELECT * FROM capex_request_track WHERE capex_request_id = ? ORDER BY created_at ASC',
      [req.params.id]
    );

    const track = await Promise.all(rawTrack.map(async (t) => {
      let actor_name = 'System';
      if (t.emp_no) {
        const [actorRows] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [t.emp_no]);
        if (actorRows.length > 0) actor_name = actorRows[0].name;
      }
      
      let processedComment = t.comment;
      if (t.comment) {
        const match = t.comment.match(/(?:by|Rejected by) (\d+) (?:at|at level|level)/);
        if (match) {
           const empNo = match[1];
           const [nms] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [empNo]);
           if (nms.length > 0) {
              processedComment = t.comment.replace(empNo, nms[0].name);
           }
        }
      }
      return { ...t, actor_name, comment: processedComment };
    }));

    const reqSbu = (request.request_type === 'BULK' && request.target_sbu) ? request.target_sbu : request.sbu;
      const assetGroupName = (request.asset_group_name || '').toUpperCase();
      const isITAsset = request.asset_group_id === 1 || (assetGroupName.includes('IT') && !assetGroupName.includes('NON IT'));
    const chain = await getWorkflowChain(reqSbu, request.request_type, request.amount_ext_gst || 0, request.requester_id, isITAsset, request);

    const ROLE_NAMES = {
      'supervisor': 'Direct Supervisor',
      'budget_owner': 'Budget Owner',
      'accountant': 'Divisional Accountant',
      'it_reviewer': 'IT Reviewer',
      'it_admin': 'IT Head',
      'cfo': 'Chief Financial Officer',
      'cmd': 'Managing Director',
      'finance': 'Finance Head',
      'hod': 'Head of Department',
      'sbu_head': 'SBU Head',
      'leadership_review': 'Leadership Review'
    };

    const fieldMap = {
      'supervisor':   { status: 'supervisor_approve', date: 'supervisor_approve_date', comment: 'supervisor_comment' },
      'budget_owner': { status: 'owner_approve',      date: 'owner_approve_date',      comment: 'budget_owner_comment' },
      'accountant':   { status: 'accountant_approve', date: 'accountant_approve_date', comment: 'accountant_comment' },
      'it_reviewer':  { status: 'it_reviewer_approve', date: 'it_reviewer_approve_date', comment: 'it_reviewer_comment' },
      'it_admin':     { status: 'it_approve',          date: 'it_approve_date',          comment: 'it_reviewer_comment' },
      'cfo':          { status: 'cfo_approve',        date: 'cfo_approve_date',        comment: 'cfo_comment' },
      'cmd':          { status: 'cmd_approve',        date: 'cmd_approve_date',        comment: 'cmd_comment' },
      'finance':      { status: 'finance_approve',    date: 'finance_approve_date',    comment: 'finance_comment' },
      'leadership_review': { status: 'cmd_approve',        date: 'cmd_approve_date',        comment: 'cmd_comment' },
    };

    // Augment chain with actual statuses and names
    const augmentedChain = await Promise.all(chain.map(async (step) => {
       const role = step.role_key;
       let status = 'Pending';
       let actorName = null;
       let trackCreatedAt = null;
       const fields = fieldMap[role];

       if (fields) {
         if (request[fields.status] === 'Approved') status = 'Approved';
         else if (request[fields.status] === 'Rejected') status = 'Rejected';
         else if (request.active_approver === role) status = 'Current';
       }

       // Find the actor name
       if (status === 'Current') {
          const empNo = request.active_approver_emp_no || await determineSpecificApprover(request.id, role);
          if (empNo) {
             const [emps] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [empNo]);
             actorName = emps[0]?.name;
          }
       } else if (status === 'Approved' || status === 'Rejected') {
          const [tracks] = await db.query(
            "SELECT comment, created_at FROM capex_request_track WHERE capex_request_id = ? AND (comment LIKE ? OR comment LIKE ?) ORDER BY created_at DESC LIMIT 1",
            [request.id, `%by % level ${role}%`, `%by % at level ${role}%`]
          );
          if (tracks.length > 0) {
             trackCreatedAt = tracks[0].created_at || null;
             const match = (tracks[0].comment || '').match(/(?:by|Rejected by) (.*?) (?:at|at level|level)/);
             if (match) {
                actorName = match[1];
                // If the extracted name looks like an employee number, try to resolve the actual name
                if (/^\d+$/.test(actorName)) {
                   const [nms] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [actorName]);
                   if (nms.length > 0) actorName = nms[0].name;
                }
             }
          }
       } else {
          // Future status: Pending
          // Predict who it will go to
          const predictedEmpNo = await determineSpecificApprover(request.id, role);
          if (predictedEmpNo) {
             const [emps] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [predictedEmpNo]);
             actorName = emps[0]?.name;
          } else if (role === 'supervisor') {
             // For supervisor, we can lookup from masters if it exists
             const [emps] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = (SELECT supervisor_emp_no FROM capex_master_employee WHERE emp_no = ?)", [request.emp_no]);
             actorName = emps[0]?.name;
          }
       }

       const actionDate = (fields ? request[fields.date] : null)
         || trackCreatedAt
         || (status === 'Current' ? (request.updated_at || request.created_at || null) : null);

       return { 
         ...step, 
         actual_status: status, 
         actor_name: actorName, 
         friendly_label: ROLE_NAMES[role] || step.label,
         action_date: actionDate,
         comment: fields ? request[fields.comment] : null
       };
    }));

    const [notifications] = await db.query(
      'SELECT * FROM capex_notification WHERE capex_no = ? ORDER BY created_at DESC LIMIT 20',
      [request.capex_no]
    );

    // Calculate specifically who it is pending with if at a step
    let currentApproverDetails = null;
    if (request.status === 'Pending' || request.status === 'Initiated') {
       if (request.active_approver_emp_no) {
          const [eRows] = await db.query("SELECT name, email, desg FROM capex_master_employee WHERE emp_no = ?", [request.active_approver_emp_no]);
          currentApproverDetails = eRows[0];
       }
    }

    // Get Items for Multi-Asset (with resolved asset type & group names)
    const [items] = await db.query(
      `SELECT cri.*, at2.asset_name as asset_type_name, ag.name as asset_group_name
       FROM capex_request_items cri
       LEFT JOIN capex_master_asset_type at2 ON at2.id = cri.asset_type
       LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
       WHERE cri.capex_request_id = ?
       ORDER BY cri.id ASC`,
      [req.params.id]
    );

    // Ensure asset_name is always populated for multi-asset requests
    if ((!request.asset_name || !String(request.asset_name).trim()) && items.length > 0) {
      request.asset_name = items.map(i => i.asset_name || i.asset_type_name).filter(Boolean).join(', ');
    }

    // Compute Available Budget strictly for this request's Asset Type
    let availableBudgetInfo = null;
    const hasExactLinkedAlloc = (
      request.budgeted_amount !== null
      && request.budgeted_amount !== undefined
      && request.asset_type
      && Number(request.alloc_asset_type) === Number(request.asset_type)
    );
    if (hasExactLinkedAlloc) {
      const budgeted = Number(request.budgeted_amount || 0);
      const committed = Number(request.committed_amount || 0);
      const consumed = Number(request.budget_amount_consumed || 0);
      availableBudgetInfo = {
        allocation_id: request.budget_allocation_id,
        entity_name: request.budget_entity_name || 'Assigned Budget Allocation',
        asset_type_name: request.alloc_asset_type_name || request.asset_type_name || request.asset_type_display || null,
        year: request.allocation_year || new Date(request.created_at || Date.now()).getFullYear(),
        budgeted_amount: budgeted,
        committed_amount: committed,
        consumed_amount: consumed,
        available_amount: budgeted - committed - consumed,
        is_fallback: false
      };
    } else if (request.asset_type) {
      const effSbuId = request.is_loc_request === 'Y' ? (request.loc_sbu || request.sbu_id) : request.sbu_id;
      const effBfunId = request.is_loc_request === 'Y' ? (request.lcc_bfn || request.requester_bfun_id) : request.requester_bfun_id;
      const effLocId = request.is_loc_request === 'Y' ? (request.loc_location_id || request.requester_location_id) : request.requester_location_id;
      const reqYear = new Date(request.created_at || Date.now()).getFullYear();

      const [fallbackAllocs] = await db.query(
        `SELECT ca.id, ca.budgeted_amount, ca.committed_amount, ca.budget_amount_consumed, ca.year,
                be.entity_name, at2.asset_name as alloc_asset_type_name
         FROM capex_allocation ca
         JOIN capex_budget_entity be ON be.id = ca.budget_entity
         LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
         WHERE ca.status = 'Active'
           AND ca.year = ?
           AND (be.sbu_id IS NULL OR be.sbu_id = '' OR be.sbu_id = '0' OR FIND_IN_SET(?, REPLACE(be.sbu_id, ' ', '')) > 0)
           AND (be.b_fun_id IS NULL OR be.b_fun_id = '' OR be.b_fun_id = '0' OR FIND_IN_SET(?, REPLACE(be.b_fun_id, ' ', '')) > 0)
           AND (be.loc_id IS NULL OR be.loc_id = '' OR be.loc_id = '0' OR FIND_IN_SET(?, REPLACE(be.loc_id, ' ', '')) > 0)
           AND ca.asset_type = ?
         ORDER BY (ca.budget_type = ?) DESC,
                  (be.loc_id IS NOT NULL AND be.loc_id != '' AND be.loc_id != '0') DESC,
                  (be.b_fun_id IS NOT NULL AND be.b_fun_id != '' AND be.b_fun_id != '0') DESC,
                  (be.sbu_id IS NOT NULL AND be.sbu_id != '' AND be.sbu_id != '0') DESC,
                  ca.id DESC
         LIMIT 1`,
        [reqYear, String(effSbuId || ''), String(effBfunId || ''), String(effLocId || ''), request.asset_type, Number(request.budget_type || 1)]
      );
      if (fallbackAllocs.length > 0) {
        const fa = fallbackAllocs[0];
        const budgeted = Number(fa.budgeted_amount || 0);
        const committed = Number(fa.committed_amount || 0);
        const consumed = Number(fa.budget_amount_consumed || 0);
        availableBudgetInfo = {
          allocation_id: fa.id,
          entity_name: fa.entity_name || 'Department Budget',
          asset_type_name: fa.alloc_asset_type_name || request.asset_type_name || request.asset_type_display || 'Asset',
          year: fa.year,
          budgeted_amount: budgeted,
          committed_amount: committed,
          consumed_amount: consumed,
          available_amount: budgeted - committed - consumed,
          is_fallback: true
        };
      }
    }

    // Attach individual asset budget info to each multi-asset item
    if (items.length > 0 && request.request_type !== 'OPEX' && Number(request.budget_type) !== 3) {
      const effSbuId = request.is_loc_request === 'Y' ? (request.loc_sbu || request.sbu_id) : request.sbu_id;
      const effBfunId = request.is_loc_request === 'Y' ? (request.lcc_bfn || request.requester_bfun_id) : request.requester_bfun_id;
      const effLocId = request.is_loc_request === 'Y' ? (request.loc_location_id || request.requester_location_id) : request.requester_location_id;
      const reqYear = new Date(request.created_at || Date.now()).getFullYear();

      for (const item of items) {
        if (!item.asset_type) {
          item.available_budget_info = null;
          continue;
        }
        const [itemAllocs] = await db.query(
          `SELECT ca.id, ca.budgeted_amount, ca.committed_amount, ca.budget_amount_consumed, ca.year,
                  be.entity_name, at2.asset_name as alloc_asset_type_name
           FROM capex_allocation ca
           JOIN capex_budget_entity be ON be.id = ca.budget_entity
           LEFT JOIN capex_master_asset_type at2 ON at2.id = ca.asset_type
           WHERE ca.status = 'Active'
             AND ca.year = ?
             AND (be.sbu_id IS NULL OR be.sbu_id = '' OR be.sbu_id = '0' OR FIND_IN_SET(?, REPLACE(be.sbu_id, ' ', '')) > 0)
             AND (be.b_fun_id IS NULL OR be.b_fun_id = '' OR be.b_fun_id = '0' OR FIND_IN_SET(?, REPLACE(be.b_fun_id, ' ', '')) > 0)
             AND (be.loc_id IS NULL OR be.loc_id = '' OR be.loc_id = '0' OR FIND_IN_SET(?, REPLACE(be.loc_id, ' ', '')) > 0)
             AND ca.asset_type = ?
           ORDER BY (be.loc_id IS NOT NULL AND be.loc_id != '' AND be.loc_id != '0') DESC,
                    (be.b_fun_id IS NOT NULL AND be.b_fun_id != '' AND be.b_fun_id != '0') DESC,
                    (be.sbu_id IS NOT NULL AND be.sbu_id != '' AND be.sbu_id != '0') DESC,
                    ca.id DESC
           LIMIT 1`,
          [reqYear, String(effSbuId || ''), String(effBfunId || ''), String(effLocId || ''), item.asset_type]
        );
        if (itemAllocs.length > 0) {
          const ia = itemAllocs[0];
          const budgeted = Number(ia.budgeted_amount || 0);
          const committed = Number(ia.committed_amount || 0);
          const consumed = Number(ia.budget_amount_consumed || 0);
          item.available_budget_info = {
            allocation_id: ia.id,
            entity_name: ia.entity_name || 'Department Budget',
            asset_type_name: ia.alloc_asset_type_name || item.asset_type_name || 'Asset',
            year: ia.year,
            budgeted_amount: budgeted,
            committed_amount: committed,
            consumed_amount: consumed,
            available_amount: budgeted - committed - consumed,
          };
        } else {
          item.available_budget_info = null;
        }
      }
    }

    res.json({ success: true, data: { 
      ...request, 
      items, 
      track, 
      notifications, 
      workflow_chain: augmentedChain, 
      currentApproverDetails,
      available_budget_info: availableBudgetInfo,
      active_approver_friendly: ROLE_NAMES[request.active_approver] || request.active_approver
    } });
  } catch (err) {
    console.error('Request Detail Error:', err);
    res.status(500).json({ success: false, message: 'An internal error occurred while loading request details.' });
  }
});

// POST /api/requests - create new request (supports up to 25 attachments)
router.post('/', (req, res, next) => {
  upload.array('attachments', 25)(req, res, (err) => {
    if (err) {
      return res.status(400).json({ success: false, message: err.message || 'Attachment upload failed' });
    }
    next();
  });
}, async (req, res) => {
  try {
    let {
      asset_type, budget_allocation_id, expected_date, procurement,
      asset_name, asset_description, asset_justification, asset_quantity,
      amount_ext_gst, budget_type, request_type, costcentre,
      vender_name1, sap_vender_code1, vender_name2, sap_vender_code2,
      vender_name3, sap_vender_code3, vender_name4, sap_vender_code4,
      manufacturer, items = [], sbu, location, allow_non_budgeted,
      is_loc_request, loc_sbu, lcc_bfn, loc_location, loc_plant, loc_id
    } = req.body;

    // Parse multi-asset items upfront so summary fields can be derived if omitted
    let parsedItems = [];
    if (items) {
      if (typeof items === 'string') {
        try { parsedItems = JSON.parse(items); } catch (e) { parsedItems = []; }
      } else if (Array.isArray(items)) {
        parsedItems = items;
      }
    }

    if (Array.isArray(parsedItems) && parsedItems.length > 0) {
      if (!asset_type) asset_type = parsedItems[0].asset_type;
      if (!asset_name) asset_name = parsedItems.map(i => i.asset_name).filter(Boolean).join(', ');
      if (!asset_description) asset_description = parsedItems.map(i => i.asset_description).filter(Boolean).join('; ');
      if (!manufacturer) manufacturer = parsedItems[0].manufacturer || '';
      if (!amount_ext_gst || Number(amount_ext_gst) === 0) {
        amount_ext_gst = parsedItems.reduce((sum, i) => sum + Number(i.amount_ext_gst || 0), 0);
      }
      if (!asset_quantity) {
        asset_quantity = parsedItems.reduce((sum, i) => sum + Number(i.asset_quantity || 1), 0);
      }
    }

    if (!procurement) procurement = 'new';

    let final_budget_allocation_id = budget_allocation_id || null;

    // Auto-determine request_type from budget_type if needed
    if (Number(budget_type) === 3 && (!request_type || request_type === 'CAPEX')) {
      request_type = 'OPEX';
    }
    const isOpexSubmission = Number(budget_type) === 3 || String(request_type || '').toUpperCase() === 'OPEX';

    if (!asset_name || !asset_type || !expected_date || (!isOpexSubmission && (amount_ext_gst === undefined || amount_ext_gst === ''))) {
      return res.status(400).json({ success: false, message: 'Required fields are missing (Asset Name, Asset Type, Expected Date, and Amount)' });
    }

    const amountVal = isOpexSubmission ? null : Number(amount_ext_gst);
    if (!isOpexSubmission && (isNaN(amountVal) || amountVal <= 0)) {
      return res.status(400).json({ success: false, message: 'Amount must be greater than 0' });
    }
    const expDate = new Date(expected_date);
    const maxDate = new Date();
    maxDate.setFullYear(maxDate.getFullYear() + 5);
    if (isNaN(expDate.getTime()) || expDate > maxDate) {
      return res.status(400).json({ success: false, message: 'Invalid expected date' });
    }

    // Auto-determine request_type from budget_type if needed
    if (Number(budget_type) === 3 && (!request_type || request_type === 'CAPEX')) {
      request_type = 'OPEX';
    }

    const isPrivileged = ['admin', 'superadmin', 'super_admin', 'cfo', 'finance'].includes(req.user.user_type) ||
                         req.user.roles?.some(r => ['admin', 'superadmin', 'super_admin', 'cfo', 'finance', 'finance_admin'].includes(r));

    const isLocReq = String(is_loc_request || '').toUpperCase() === 'Y' || is_loc_request === true || String(is_loc_request) === '1';

    // Strict guard: ONLY authorized Location Users (managed via Manage Location User) may create Location Requests — NOT Admin or SuperAdmin
    if (isLocReq) {
      const rolesLower = (req.user.roles || []).map(r => String(r).toLowerCase());
      let isLocUser = Boolean(req.user.is_location_user)
        || rolesLower.some(r => ['request_location', 'loc_user', 'location_user'].includes(r));
      if (!isLocUser && req.user.id) {
        const [ruRows] = await db.query(
          `SELECT ru.role_id FROM role_user ru JOIN roles r ON r.id = ru.role_id
           WHERE ru.user_id = ? AND (ru.role_id = 27 OR LOWER(r.name) IN ('request_location', 'loc_user', 'location_user'))
           LIMIT 1`,
          [req.user.id]
        );
        if (ruRows.length > 0) isLocUser = true;
      }
      if (!isLocUser && req.user.emp_no) {
        const [bfhLoc] = await db.query(
          `SELECT id FROM capex_master_broad_function_head WHERE emp_no = ? AND budget_owner = 'Active' AND LOWER(head) LIKE '%location%' LIMIT 1`,
          [req.user.emp_no]
        );
        if (bfhLoc.length > 0) isLocUser = true;
      }
      if (!isLocUser) {
        return res.status(403).json({
          success: false,
          message: 'Forbidden: Only authorized Location Users (configured in Manage Location User) can create Location Requests.'
        });
      }
    }
    let resolvedLocCode = loc_location || null;
    let resolvedLocPlant = loc_plant || null;
    let resolvedLocId = loc_id ? Number(loc_id) : null;

    if (isLocReq && (resolvedLocId || resolvedLocCode)) {
      const [locRows] = resolvedLocId
        ? await db.query('SELECT id, loc_code, plant, location FROM capex_master_location WHERE id = ? LIMIT 1', [resolvedLocId])
        : await db.query('SELECT id, loc_code, plant, location FROM capex_master_location WHERE BINARY loc_code = BINARY ? LIMIT 1', [String(resolvedLocCode)]);
      if (locRows.length > 0) {
        resolvedLocId = locRows[0].id;
        resolvedLocCode = locRows[0].loc_code || String(locRows[0].id);
        if (!resolvedLocPlant) resolvedLocPlant = locRows[0].plant || null;
      }
    }

    const [empRows] = await db.query('SELECT sbu_id, b_func_id, location_id FROM capex_master_employee WHERE emp_no = ?', [req.user.emp_no]);
    const effSbuId = isLocReq && loc_sbu ? Number(loc_sbu) : empRows[0]?.sbu_id;
    const effBfunId = isLocReq && lcc_bfn ? Number(lcc_bfn) : empRows[0]?.b_func_id;
    const effLocId = isLocReq && resolvedLocId ? resolvedLocId : empRows[0]?.location_id;

    // Resolve current active year (requests may ONLY use budgets from this year)
    let activeYear = new Date().getFullYear();
    try {
      const [ys] = await db.query("SELECT setting_value FROM system_settings WHERE setting_key = 'active_calendar_year' LIMIT 1");
      if (ys.length && Number(ys[0].setting_value)) activeYear = Number(ys[0].setting_value);
    } catch {}

    if (effSbuId || effBfunId || effLocId) {
      if (!final_budget_allocation_id && Number(budget_type) !== 2) {
        const [allocRows] = await db.query(
          `SELECT ca.id FROM capex_allocation ca 
           JOIN capex_budget_entity be ON be.id = ca.budget_entity 
           WHERE ca.year = ?
             AND (be.sbu_id IS NULL OR be.sbu_id = '' OR be.sbu_id = '0' OR FIND_IN_SET(?, REPLACE(be.sbu_id, ' ', '')) > 0) 
             AND (be.b_fun_id IS NULL OR be.b_fun_id = '' OR be.b_fun_id = '0' OR FIND_IN_SET(?, REPLACE(be.b_fun_id, ' ', '')) > 0) 
             AND (be.loc_id IS NULL OR be.loc_id = '' OR be.loc_id = '0' OR FIND_IN_SET(?, REPLACE(be.loc_id, ' ', '')) > 0)
             AND (? IS NULL OR ca.budget_type = ?)
             AND ca.asset_type = ?
             AND ca.status = 'Active'
           ORDER BY (be.loc_id IS NOT NULL AND be.loc_id != '' AND be.loc_id != '0') DESC,
                    (be.b_fun_id IS NOT NULL AND be.b_fun_id != '' AND be.b_fun_id != '0') DESC,
                    (be.sbu_id IS NOT NULL AND be.sbu_id != '' AND be.sbu_id != '0') DESC,
                    ca.id DESC LIMIT 1`,
          [activeYear, String(effSbuId || ''), String(effBfunId || ''), String(effLocId || ''), budget_type || null, budget_type || null, asset_type]
        );
        if (allocRows.length > 0) {
          final_budget_allocation_id = allocRows[0].id;
        }
      }

      // Strictly enforce that any explicitly selected budget allocation belongs to the current active year
      if (final_budget_allocation_id) {
        const [yrRows] = await db.query(
          'SELECT id, year FROM capex_allocation WHERE id = ? AND status = \'Active\' LIMIT 1',
          [final_budget_allocation_id]
        );
        if (!yrRows.length) {
          return res.status(400).json({ success: false, message: 'Selected budget allocation was not found or is inactive.' });
        }
        if (Number(yrRows[0].year) !== activeYear) {
          return res.status(400).json({
            success: false,
            message: `Requests can only use budgets for the current year (${activeYear}). Selected budget belongs to ${yrRows[0].year}.`
          });
        }
      }

      if (final_budget_allocation_id && !isPrivileged && !isLocReq) {
        const [allocRows] = await db.query(
          `SELECT ca.id FROM capex_allocation ca 
           JOIN capex_budget_entity be ON be.id = ca.budget_entity 
           WHERE ca.id = ? AND (be.sbu_id = ? OR be.sbu_id IS NULL) AND (be.b_fun_id = ? OR be.b_fun_id IS NULL) AND (be.loc_id = ? OR be.loc_id IS NULL)`,
          [final_budget_allocation_id, effSbuId || null, effBfunId || null, effLocId || null]
        );
        if (allocRows.length === 0) {
          return res.status(403).json({ success: false, message: 'Invalid budget allocation selected for your department.' });
        }
      }
    }

    const isOpexRequest = Number(budget_type) === 3 || String(request_type || '').toUpperCase() === 'OPEX';

    // Run quarterly budget check only for Budgeted CAPEX (legacy GCARS: OPEX and Non-Budgeted are never blocked for budget overflow)
    if (final_budget_allocation_id && Number(budget_type) !== 2 && !isOpexRequest) {
      const qCheck = await checkQuarterlyBudget(final_budget_allocation_id, amountVal);
      if (!qCheck.allowed) {
        if (String(allow_non_budgeted) === '1') {
          // User explicitly confirmed switching over-budget CAPEX request to Non-Budgeted
          if (Number(budget_type) === 1 || !budget_type) budget_type = 2;
          final_budget_allocation_id = null;
        } else {
          return res.status(400).json({ success: false, message: qCheck.message });
        }
      }
    }

    const files = req.files ? req.files.map(f => f.filename).join(';') : '';

    // Generate capex_no (Legacy Format: CYYYYMMDDNNN)
    const now = new Date();
    const dateStr = now.getFullYear().toString() + 
                    (now.getMonth() + 1).toString().padStart(2, '0') + 
                    now.getDate().toString().padStart(2, '0');
    const [cRows] = await db.query(
      'SELECT COUNT(*) as cnt FROM capex_request WHERE DATE(created_at) = CURDATE()'
    );
    const cnt = cRows[0].cnt;
    const capex_no = `C${dateStr}${String(cnt + 1).padStart(3, '0')}`;

    // Get Requester Info
    const requesterEmpNo = req.user.emp_no || 'SA001';
    const [eRows] = await db.query(
      'SELECT * FROM capex_master_employee WHERE emp_no = ? LIMIT 1',
      [requesterEmpNo]
    );
    const employee = eRows[0] || { sbu: 'All', name: req.user.username || 'System User' };

    // Workflow logic
    const reqSbu = (request_type === 'BULK' && sbu) ? sbu : employee.sbu;
    const [atRows] = await db.query('SELECT asset_group FROM capex_master_asset_type WHERE id = ?', [asset_type]);
    const [agRows] = await db.query('SELECT name FROM capex_master_asset_group WHERE id = ?', [atRows[0]?.asset_group]);
    const isITAsset = isITAssetGroup(atRows[0]?.asset_group, agRows[0]?.name);
    const chain = await getWorkflowChain(reqSbu, request_type || 'CAPEX', amount_ext_gst || 0, req.user.id, isITAsset);
    const firstRole = chain.length > 0 ? chain[0].role_key : 'Approved';

    const safeInt = (v) => (v !== undefined && v !== null && String(v).trim() !== '' && Number.isFinite(Number(v)) ? Number(v) : null);
    const safeLocCode = isLocReq && resolvedLocCode ? String(resolvedLocCode).slice(0, 10) : null;
    const safeLocPlant = isLocReq ? safeInt(resolvedLocPlant) : null;

    const [result] = await db.query(
      `INSERT INTO capex_request
       (capex_no, emp_no, budget_allocation_id, expected_date, asset_type,
        procurement, asset_name, asset_description, asset_justification,
        asset_quantity, amount_ext_gst, budget_type, request_type, costcentre,
        vender_name1, sap_vender_code1, vender_name2, sap_vender_code2,
        vender_name3, sap_vender_code3, vender_name4, sap_vender_code4,
        manufacturer, status, active_approver, quotation, target_sbu, target_location,
        is_loc_request, loc_sbu, lcc_bfn, loc_location, loc_plant,
        created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
      [
        capex_no, requesterEmpNo, safeInt(final_budget_allocation_id), expected_date, safeInt(asset_type),
        procurement, asset_name, asset_description || null, asset_justification || null,
        safeInt(asset_quantity) || 1, amountVal, safeInt(budget_type) || 1, request_type || 'CAPEX', costcentre || null,
        vender_name1 || null, sap_vender_code1 || null, vender_name2 || null, sap_vender_code2 || null,
        vender_name3 || null, sap_vender_code3 || null, vender_name4 || null, sap_vender_code4 || null,
        manufacturer || null, firstRole === 'Approved' ? 'Approved' : 'Initiated', firstRole, files || null,
        (request_type === 'BULK' ? (sbu || null) : null), (request_type === 'BULK' ? (location || null) : null),
        isLocReq ? 'Y' : null, isLocReq ? safeInt(loc_sbu) : null, isLocReq ? safeInt(lcc_bfn) : null,
        safeLocCode, safeLocPlant
      ]
    );

    const requestId = result.insertId;

    // Handle Multi-Asset Items
    if (Array.isArray(parsedItems) && parsedItems.length > 0) {
      try {
        const values = parsedItems.map(it => [
          requestId,
          it.asset_type || asset_type || null,
          it.asset_name || asset_name,
          it.asset_description || asset_description || null,
          it.asset_quantity || 1,
          it.amount_ext_gst || amount_ext_gst,
          it.procurement || procurement
        ]);
        await db.query(
          `INSERT INTO capex_request_items 
           (capex_request_id, asset_type, asset_name, asset_description, asset_quantity, amount_ext_gst, procurement)
           VALUES ?`,
          [values]
        );
        await db.query("UPDATE capex_request SET is_multi_asset = 1 WHERE id = ?", [requestId]);
      } catch (e) {
        console.error('Failed to insert multi-asset items:', e);
      }
    }

    // Determine the specific person for the first role
    let firstRoleEmpNo = null;
    if (firstRole !== 'Approved') {
      firstRoleEmpNo = await determineSpecificApprover(requestId, firstRole);
      if (firstRoleEmpNo) {
        await db.query("UPDATE capex_request SET active_approver_emp_no = ? WHERE id = ?", [firstRoleEmpNo, requestId]);
      }
    }

    if (final_budget_allocation_id && !isOpexRequest) {
       await db.query('UPDATE capex_allocation SET committed_amount = COALESCE(committed_amount, 0) + ? WHERE id = ?', [amountVal, final_budget_allocation_id]);
    }

    // Log track
    await db.query(
      "INSERT INTO capex_request_track (capex_request_id, emp_no, status, comment, created_at, updated_at) VALUES (?, ?, 'Initiated', 'Request created', NOW(), NOW())",
      [requestId, requesterEmpNo]
    );

    // Notification
    if (firstRoleEmpNo) {
      await db.query(
        "INSERT INTO capex_notification (emp_no, capex_no, approve_level, heading, message, status, created_at, updated_at) VALUES (?, ?, ?, 'New CAPEX Request', ?, 'new', NOW(), NOW())",
        [firstRoleEmpNo, capex_no, firstRole, `New request ${capex_no} is awaiting your approval.`]
      );

      // EMAIL: Notify first approver
      try {
        const [appRows] = await db.query("SELECT name, email FROM capex_master_employee WHERE emp_no = ?", [firstRoleEmpNo]);
        if (appRows[0]?.email) {
          mailService.sendApprovalRequest(appRows[0].email, appRows[0].name, employee.name, capex_no, asset_name, amount_ext_gst).catch(err => console.error('Email Trigger Error:', err));
        }
      } catch (err) { console.error('Email Setup Error:', err); }
    }

    res.status(201).json({ success: true, message: 'Request created', capex_no, id: requestId });
  } catch (err) {
    console.error('[Request Create Error]:', err);
    res.status(500).json({ success: false, message: 'An internal error occurred while creating the request.' });
  }
});

// POST /api/requests/:id/approve - approve a request
router.post('/:id/approve', async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const { comment = '' } = req.body;
    const [rows] = await connection.query('SELECT * FROM capex_request WHERE id = ? FOR UPDATE', [req.params.id]);
    if (!rows.length) {
       await connection.rollback();
       connection.release();
       return res.status(404).json({ success: false, message: 'Not found' });
    }

    const request = rows[0];

    // BUG-03: Terminal state guard (prevent re-approving already finalized/sanctioned requests)
    if (['Approved', 'Rejected', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'REJECT'].includes(request.status)) {
       await connection.rollback();
       connection.release();
       return res.status(400).json({ success: false, message: 'Request is already finalized' });
    }

    // SEC-01 & BUG-03: Turn order guard & strict authorization check
    const isAdmin = ['admin', 'superadmin', 'super_admin'].includes(req.user.user_type) || req.user.roles?.some(r => ['admin', 'superadmin', 'super_admin'].includes(r));
    const userRolesLower = [req.user.user_type, ...(req.user.roles || [])].filter(Boolean).map(r => String(r).toLowerCase());
    if (userRolesLower.includes('it_head') && !userRolesLower.includes('it_admin')) userRolesLower.push('it_admin');
    if (userRolesLower.includes('finance_admin') && !userRolesLower.includes('finance')) userRolesLower.push('finance');
    const hasAssignedApprover = request.active_approver_emp_no && String(request.active_approver_emp_no).trim() !== '';
    const isDesignatedEmp = hasAssignedApprover && String(request.active_approver_emp_no) === String(req.user.emp_no);
    const isRoleMatch = userRolesLower.includes(String(request.active_approver || '').toLowerCase());
    const isFinanceAdminAtFinanceStep = userRolesLower.includes('finance_admin') && ['finance', 'finance_admin'].includes(String(request.active_approver || '').toLowerCase());
    const isAuthorized = isAdmin || isFinanceAdminAtFinanceStep || (hasAssignedApprover ? isDesignatedEmp : isRoleMatch);

    if (!isAuthorized) {
       await connection.rollback();
       connection.release();
       return res.status(403).json({ success: false, message: 'Forbidden: You are not authorized to approve this workflow step' });
    }

    const approveLevel = request.active_approver;
    const now = new Date();

    const [atRows] = await db.query('SELECT asset_group, asset_name FROM capex_master_asset_type WHERE id = ?', [request.asset_type]);
    const assetTypeRow = atRows[0] || {};
    const [agRows] = await db.query('SELECT name FROM capex_master_asset_group WHERE id = ?', [assetTypeRow.asset_group]);
    let isITAsset = isITAssetGroup(assetTypeRow.asset_group, agRows[0]?.name);

    const [uRows] = await db.query('SELECT id FROM users WHERE emp_no = ?', [request.emp_no]);
    const [empSbuRows] = await db.query('SELECT sbu FROM capex_master_employee WHERE emp_no = ? LIMIT 1', [request.emp_no]);
    const requester = uRows[0];
    const reqSbu = request.target_sbu || empSbuRows[0]?.sbu || 'All';
    const chain = await getWorkflowChain(reqSbu, request.request_type, request.amount_ext_gst || 0, requester?.id, isITAsset, request);
    const currentIndex = chain.findIndex(c => c.role_key === approveLevel);
    let nextStep = currentIndex >= 0 && currentIndex < chain.length - 1 ? chain[currentIndex + 1] : null;
    let nextLevel = nextStep ? nextStep.role_key : 'Approved';

    const isOpexReq = Number(request.budget_type) === 3 || String(request.request_type || '').toUpperCase() === 'OPEX';

    // Legacy GCARS OPEX rule: Both IT OPEX and Non-IT OPEX end at Budget Owner (Sanction No. generated immediately).
    if (isOpexReq && approveLevel === 'budget_owner') {
       nextLevel = 'Approved';
    } else if (req.body.forwardToLeadership && approveLevel !== 'leadership_review' && nextLevel !== 'leadership_review') {
       nextLevel = 'leadership_review';
    } else if (approveLevel === 'leadership_review' && currentIndex === -1) {
       // If leadership_review was dynamically triggered ad-hoc (not a configured step), resume at finance
       const finStep = chain.find(c => c.role_key === 'finance');
       nextLevel = finStep ? 'finance' : 'Approved';
    }

    // Map level to field
    const levelMap = {
      'supervisor': { approve: 'supervisor_approve', date: 'supervisor_approve_date', comment: 'supervisor_comment' },
      'budget_owner': { approve: 'owner_approve', date: 'owner_approve_date', comment: 'budget_owner_comment' },
      'accountant': { approve: 'accountant_approve', date: 'accountant_approve_date', comment: 'accountant_comment' },
      'cfo': { approve: 'cfo_approve', date: 'cfo_approve_date', comment: 'cfo_comment' },
      'cmd': { approve: 'cmd_approve', date: 'cmd_approve_date', comment: 'cmd_comment' },
      'finance': { approve: 'finance_approve', date: 'finance_approve_date', comment: 'finance_comment' },
      'it_reviewer': { approve: 'it_reviewer_approve', date: 'it_reviewer_approve_date', comment: 'it_reviewer_comment' },
      'it_admin': { approve: 'it_approve', date: 'it_approve_date', comment: 'it_reviewer_comment' },
      'leadership_review': { approve: 'cmd_approve', date: 'cmd_approve_date', comment: 'cmd_comment' },
    };

    let updateFields = [`updated_at = NOW()`];
    let updateParams = [];

    if (levelMap[approveLevel]) {
      const f = levelMap[approveLevel];
      updateFields.push(`${f.approve} = 'Approved'`, `${f.date} = ?`, `${f.comment} = ?`);
      updateParams.push(now, comment);
    }

    let effectiveAllocationId = request.budget_allocation_id || null;

    if (['finance', 'finance_admin'].includes(String(approveLevel || '').toLowerCase())) {
       const newBudgetType = req.body.budget_type ?? req.body.budget_type_id;
       if (newBudgetType) {
         updateFields.push(`budget_type = ?`);
         updateParams.push(newBudgetType);
       }

       if (req.body.costcentre !== undefined && String(req.body.costcentre).trim() !== '') {
         updateFields.push(`costcentre = ?`);
         updateParams.push(String(req.body.costcentre).trim());
       }

       if (req.body.asset_counter !== undefined) {
         const ac = String(req.body.asset_counter).trim().toUpperCase();
         if (['I', 'B'].includes(ac)) {
           updateFields.push(`asset_counter = ?`);
           updateParams.push(ac);
         }
       }

       if (req.body.asset_type) {
         const newAssetTypeId = parseInt(req.body.asset_type, 10);
         if (!isNaN(newAssetTypeId) && newAssetTypeId > 0) {
           const assetChanged = Number(newAssetTypeId) !== Number(request.asset_type);
           if (assetChanged) {
             const budgetCheck = await resolveAssetBudgetCheck(connection, request, newAssetTypeId, newBudgetType || request.budget_type);
             if (budgetCheck.isOver && !req.body.allow_non_budgeted) {
               await connection.rollback();
               connection.release();
               return res.status(400).json({
                 success: false,
                 code: 'INSUFFICIENT_BUDGET',
                 available: budgetCheck.available,
                 required: budgetCheck.required,
                 message: budgetCheck.found
                   ? `Insufficient remaining budget for selected Asset Type (Available: ₹${budgetCheck.available.toLocaleString('en-IN')}, Required: ₹${budgetCheck.required.toLocaleString('en-IN')}).`
                   : `No active budget allocation found for the selected Asset Type in this department/year.`
               });
             }
             if (budgetCheck.found && budgetCheck.allocation) {
               effectiveAllocationId = budgetCheck.allocation.id;
               updateFields.push(`budget_allocation_id = ?`);
               updateParams.push(effectiveAllocationId);
             }
           }

           updateFields.push(`asset_type = ?`);
           updateParams.push(newAssetTypeId);

           const [atRows] = await connection.query(`
             SELECT at.sap_asset_class, at.asset_group, ag.name as group_name
             FROM capex_master_asset_type at
             LEFT JOIN capex_master_asset_group ag ON ag.id = at.asset_group
             WHERE at.id = ?
           `, [newAssetTypeId]);
           if (atRows.length) {
             if (atRows[0].sap_asset_class) {
               updateFields.push(`asset_class = ?`);
               updateParams.push(atRows[0].sap_asset_class);
             }
             const updatedGroupName = (atRows[0].group_name || '').toUpperCase();
             isITAsset = atRows[0].asset_group === 1 || (updatedGroupName.includes('IT') && !updatedGroupName.includes('NON IT'));
           }
         }
       }
       
       // Generate Sanction Number if not yet assigned (legacy format: CYYYYMMNNN)
       if (!request.sanction_no) {
         const ym = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, '0')}`;
         const [sSeqRows] = await connection.query(
           "SELECT MAX(CAST(SUBSTRING(sanction_no, 8) AS UNSIGNED)) as max_seq FROM capex_request WHERE sanction_no LIKE ?",
           [`C${ym}%`]
         );
         const nextSeq = (Number(sSeqRows[0]?.max_seq) || 0) + 1;
         const sanctionNo = `C${ym}${String(nextSeq).padStart(3, '0')}`;
         updateFields.push(`sanction_no = ?`);
         updateParams.push(sanctionNo);
       }

       const finalIsOpex = isOpexReq || Number(newBudgetType) === 3;
       let assetNo = req.body.asset_no;
       if (!finalIsOpex) {
         if (!assetNo) {
            // Auto-generate a mock SAP asset code for the test environment
            const prefix = isITAsset ? '10' : '20';
            const randomPart = Math.floor(10000000 + Math.random() * 90000000); // 8 digits
            assetNo = `${prefix}${randomPart}`;
         }
         updateFields.push(`asset_no = ?`, `asset_generate_status = ?`);
         updateParams.push(assetNo, 'Generated');
       } else if (assetNo) {
         updateFields.push(`asset_no = ?`, `asset_generate_status = ?`);
         updateParams.push(assetNo, 'Generated');
       } else {
         updateFields.push(`asset_generate_status = ?`);
         updateParams.push('N/A (OPEX)');
       }
    }

    const isFinal = nextLevel === 'Approved';
    let nextEmpNo = null;

    if (!isFinal) {
      nextEmpNo = await determineSpecificApprover(request.id, nextLevel);
    } else {
      // Generate Sanction Number (legacy format CYYYYMMNNN) on final approval (CAPEX at Finance, OPEX at Budget Owner)
      const alreadyHasSanction = updateFields.some(f => f.startsWith('sanction_no'));
      if (!alreadyHasSanction && !request.sanction_no) {
        const ym = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, '0')}`;
        const [sSeqRows] = await connection.query(
          "SELECT MAX(CAST(SUBSTRING(sanction_no, 8) AS UNSIGNED)) as max_seq FROM capex_request WHERE sanction_no LIKE ?",
          [`C${ym}%`]
        );
        const nextSeq = (Number(sSeqRows[0]?.max_seq) || 0) + 1;
        const sancNo = `C${ym}${String(nextSeq).padStart(3, '0')}`;
        updateFields.push(`sanction_no = ?`);
        updateParams.push(sancNo);
      }
      if (isOpexReq && !updateFields.some(f => f.startsWith('asset_generate_status'))) {
        updateFields.push(`asset_generate_status = ?`);
        updateParams.push('N/A (OPEX)');
      }
    }

    updateFields.push(`status = ?`, `active_approver = ?`, `active_approver_emp_no = ?`);
    updateParams.push(isFinal ? 'Sanction number generated' : 'Pending', isFinal ? 'Final' : nextLevel, nextEmpNo);
    updateParams.push(req.params.id);

    await connection.query(`UPDATE capex_request SET ${updateFields.join(', ')} WHERE id = ?`, updateParams);

    // BUG-05: Budget consumption (supports asset/allocation switch at Finance step)
    if (['finance', 'finance_admin'].includes(String(approveLevel || '').toLowerCase())) {
       const amt = Number(request.amount_ext_gst || 0);
       if (amt > 0) {
         const oldAllocId = request.budget_allocation_id || null;
         if (oldAllocId && effectiveAllocationId && String(oldAllocId) !== String(effectiveAllocationId)) {
           await connection.query(
             'UPDATE capex_allocation SET committed_amount = GREATEST(COALESCE(committed_amount, 0) - ?, 0) WHERE id = ?',
             [amt, oldAllocId]
           );
           await connection.query(
             'UPDATE capex_allocation SET budget_amount_consumed = COALESCE(budget_amount_consumed, 0) + ? WHERE id = ?',
             [amt, effectiveAllocationId]
           );
         } else if (effectiveAllocationId) {
           await connection.query(
             'UPDATE capex_allocation SET committed_amount = GREATEST(COALESCE(committed_amount, 0) - ?, 0), budget_amount_consumed = COALESCE(budget_amount_consumed, 0) + ? WHERE id = ?',
             [amt, amt, effectiveAllocationId]
           );
         }
       }
    }

    // Log track
    await connection.query(
      `INSERT INTO capex_request_track (capex_request_id, emp_no, status, comment, created_at, updated_at) VALUES (?, ?, 'Approved', ?, NOW(), NOW())`,
      [req.params.id, req.user.emp_no, `Approved by ${req.user.username} at level ${approveLevel}. ${comment}`]
    );

    // Notification for next approver
    if (nextEmpNo) {
      await db.query(
        "INSERT INTO capex_notification (emp_no, capex_no, approve_level, heading, message, status, created_at, updated_at) VALUES (?, ?, ?, 'Request Awaiting Approval', ?, 'new', NOW(), NOW())",
        [nextEmpNo, request.capex_no, nextLevel, `Request ${request.capex_no} has been advanced to you.`]
      );

      // EMAIL: Notify next approver
      try {
        const [appRows] = await db.query("SELECT name, email FROM capex_master_employee WHERE emp_no = ?", [nextEmpNo]);
        const [reqRows] = await db.query("SELECT name FROM capex_master_employee WHERE emp_no = ?", [request.emp_no]);
        if (appRows[0]?.email) {
           mailService.sendApprovalRequest(appRows[0].email, appRows[0].name, reqRows[0]?.name || request.emp_no, request.capex_no, request.asset_name, request.amount_ext_gst).catch(err => console.error('Email Trigger Error:', err));
        }
      } catch (err) { console.error('Email Setup Error:', err); }
    } else if (isFinal) {
       // Notify requester
       await db.query(
         "INSERT INTO capex_notification (emp_no, capex_no, approve_level, heading, message, status, created_at, updated_at) VALUES (?, ?, 'Final', 'Request Fully Approved', ?, 'new', NOW(), NOW())",
         [request.emp_no, request.capex_no, 'Requester', `Congratulations! Your request ${request.capex_no} has been fully approved.`]
       );

       // EMAIL: Notify Requester of Final Approval
       try {
         const [reqRows] = await db.query("SELECT name, email FROM capex_master_employee WHERE emp_no = ?", [request.emp_no]);
         if (reqRows[0]?.email) {
            mailService.sendStatusUpdate(reqRows[0].email, reqRows[0].name, request.capex_no, 'Approved', comment).catch(err => console.error('Email Trigger Error:', err));
         }
       } catch (err) { console.error('Email Setup Error:', err); }
    }

    await connection.commit();
    connection.release();

    if (isFinal && !isOpexReq) {
       // TRIGGER SAP INTEGRATION PACKET GENERATION (CAPEX only)
       try {
         await generateSAPAssetPacket(request.id);
       } catch (sapErr) {
         console.error('SAP integration failed but request was approved:', sapErr);
       }
    }

    res.json({
      success: true,
      next_level: isFinal ? 'Final' : nextLevel,
      message: isFinal
        ? 'Request approved — Sanction number generated'
        : `Approved at ${approveLevel} level — moved to ${nextLevel}`
    });
  } catch (err) {
    console.error(err);
    if (connection) {
       await connection.rollback();
       connection.release();
    }
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// PATCH /api/requests/:id - update request details (e.g. Asset Type by Finance/Admin)
router.patch('/:id', async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM capex_request WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ success: false, message: 'Request not found' });
    const request = rows[0];

    const isAdmin = ['admin', 'superadmin', 'super_admin'].includes(req.user.user_type) || req.user.roles?.some(r => ['admin', 'superadmin', 'super_admin'].includes(r));
    const userRoles = [req.user.user_type, ...(req.user.roles || [])].filter(Boolean).map(r => String(r).toLowerCase());
    const isFinance = userRoles.includes('finance_admin');
    const isFinanceStep = ['finance', 'finance_admin'].includes(String(request.active_approver || '').toLowerCase());

    if (!isAdmin && !(isFinance && isFinanceStep)) {
      return res.status(403).json({ success: false, message: 'Forbidden: You do not have permission to update this request' });
    }

    const { asset_type, budget_type_id, asset_no, asset_name } = req.body;
    const updateFields = ['updated_at = NOW()'];
    const updateParams = [];
    const logNote = [];

    if (asset_type !== undefined) {
      const atId = parseInt(asset_type, 10);
      if (!isNaN(atId) && atId > 0) {
        if (Number(atId) !== Number(request.asset_type)) {
          const budgetCheck = await resolveAssetBudgetCheck(db, request, atId, req.body.budget_type ?? budget_type_id ?? request.budget_type);
          if (budgetCheck.isOver && !req.body.allow_non_budgeted) {
            return res.status(400).json({
              success: false,
              code: 'INSUFFICIENT_BUDGET',
              available: budgetCheck.available,
              required: budgetCheck.required,
              message: budgetCheck.found
                ? `Insufficient remaining budget for selected Asset Type (Available: ₹${budgetCheck.available.toLocaleString('en-IN')}, Required: ₹${budgetCheck.required.toLocaleString('en-IN')}).`
                : `No active budget allocation found for the selected Asset Type in this department/year.`
            });
          }
          if (budgetCheck.found && budgetCheck.allocation && String(budgetCheck.allocation.id) !== String(request.budget_allocation_id || '')) {
            const amt = Number(request.amount_ext_gst || 0);
            if (amt > 0 && Number(request.budget_type) !== 3) {
              if (request.budget_allocation_id) {
                await db.query('UPDATE capex_allocation SET committed_amount = GREATEST(COALESCE(committed_amount, 0) - ?, 0) WHERE id = ?', [amt, request.budget_allocation_id]);
              }
              await db.query('UPDATE capex_allocation SET committed_amount = COALESCE(committed_amount, 0) + ? WHERE id = ?', [amt, budgetCheck.allocation.id]);
            }
            updateFields.push('budget_allocation_id = ?');
            updateParams.push(budgetCheck.allocation.id);
          }
        }

        updateFields.push('asset_type = ?');
        updateParams.push(atId);

        const [atRows] = await db.query(`
          SELECT at.asset_name, at.sap_asset_class 
          FROM capex_master_asset_type at WHERE at.id = ?
        `, [atId]);
        if (atRows.length) {
          if (atRows[0].sap_asset_class) {
            updateFields.push('asset_class = ?');
            updateParams.push(atRows[0].sap_asset_class);
          }
          logNote.push(`Asset type adjusted to "${atRows[0].asset_name}"`);
        }
      }
    }

    const incomingBudgetType = req.body.budget_type ?? budget_type_id;
    if (incomingBudgetType !== undefined && incomingBudgetType !== '') {
      updateFields.push('budget_type = ?');
      updateParams.push(incomingBudgetType);
      logNote.push(`Budget type ID updated to ${incomingBudgetType}`);
    }

    if (asset_no !== undefined) {
      updateFields.push('asset_no = ?');
      updateParams.push(asset_no);
      logNote.push(`SAP Asset number updated to ${asset_no}`);
    }

    if (req.body.costcentre !== undefined && String(req.body.costcentre).trim() !== '') {
      updateFields.push('costcentre = ?');
      updateParams.push(String(req.body.costcentre).trim());
      logNote.push(`Cost center updated to ${String(req.body.costcentre).trim()}`);
    }

    if (req.body.asset_counter !== undefined) {
      const ac = String(req.body.asset_counter).trim().toUpperCase();
      if (['I', 'B'].includes(ac)) {
        updateFields.push('asset_counter = ?');
        updateParams.push(ac);
        logNote.push(`Asset creation mode updated to ${ac === 'B' ? 'Bulk (B)' : 'Individual (I)'}`);
      }
    }

    if (asset_name !== undefined) {
      updateFields.push('asset_name = ?');
      updateParams.push(asset_name);
    }

    if (updateFields.length === 1) {
      return res.status(400).json({ success: false, message: 'No valid fields provided for update' });
    }

    updateParams.push(req.params.id);
    await db.query(`UPDATE capex_request SET ${updateFields.join(', ')} WHERE id = ?`, updateParams);

    if (logNote.length > 0) {
      await db.query(
        "INSERT INTO capex_request_track (capex_request_id, emp_no, status, comment, created_at, updated_at) VALUES (?, ?, ?, ?, NOW(), NOW())",
        [req.params.id, req.user.emp_no, request.status, `${logNote.join(', ')} by ${req.user.username || req.user.emp_no}.`]
      );
    }

    const [updated] = await db.query(`
      SELECT cr.*, at2.asset_name as asset_type_display, ag.name as asset_group_name
      FROM capex_request cr
      LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
      LEFT JOIN capex_master_asset_group ag ON ag.id = at2.asset_group
      WHERE cr.id = ?
    `, [req.params.id]);

    res.json({ success: true, message: 'Request updated successfully', data: updated[0] });
  } catch (err) {
    console.error('Request Update Error:', err);
    res.status(500).json({ success: false, message: 'Server error: ' + err.message });
  }
});

// POST /api/requests/:id/reject - reject a request
router.post('/:id/reject', async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const { comment = '' } = req.body;
    if (!comment) {
       await connection.rollback();
       connection.release();
       return res.status(400).json({ success: false, message: 'Rejection comment required' });
    }

    const [rows] = await connection.query('SELECT capex_no, emp_no, status, active_approver_emp_no, budget_allocation_id, amount_ext_gst FROM capex_request WHERE id = ? FOR UPDATE', [req.params.id]);
    if (!rows.length) {
       await connection.rollback();
       connection.release();
       return res.status(404).json({ success: false, message: 'Not found' });
    }
    const request = rows[0];

    // BUG-03: Terminal state guard (prevent re-approving already finalized/sanctioned requests)
    if (['Approved', 'Rejected', 'Sanction number generated', 'SANCTION NUMBER GENERATED', 'COMPLETE', 'REJECT'].includes(request.status)) {
       await connection.rollback();
       connection.release();
       return res.status(400).json({ success: false, message: 'Request is already finalized' });
    }

    // SEC-01 & BUG-03: Turn order guard & strict authorization check
    const isAdmin = ['admin', 'superadmin', 'super_admin'].includes(req.user.user_type) || req.user.roles?.some(r => ['admin', 'superadmin', 'super_admin'].includes(r));
    const userRolesLower = [req.user.user_type, ...(req.user.roles || [])].filter(Boolean).map(r => String(r).toLowerCase());
    if (userRolesLower.includes('it_head') && !userRolesLower.includes('it_admin')) userRolesLower.push('it_admin');
    if (userRolesLower.includes('finance_admin') && !userRolesLower.includes('finance')) userRolesLower.push('finance');
    const hasAssignedApprover = request.active_approver_emp_no && String(request.active_approver_emp_no).trim() !== '';
    const isDesignatedEmp = hasAssignedApprover && String(request.active_approver_emp_no) === String(req.user.emp_no);
    const isRoleMatch = userRolesLower.includes(String(request.active_approver || '').toLowerCase());
    const isFinanceAdminAtFinanceStep = userRolesLower.includes('finance_admin') && ['finance', 'finance_admin'].includes(String(request.active_approver || '').toLowerCase());
    const isAuthorized = isAdmin || isFinanceAdminAtFinanceStep || (hasAssignedApprover ? isDesignatedEmp : isRoleMatch);

    if (!isAuthorized) {
       await connection.rollback();
       connection.release();
       return res.status(403).json({ success: false, message: 'Forbidden: You are not authorized to approve this workflow step' });
    }

    await connection.query(
      `UPDATE capex_request SET status = 'Rejected', failed_txt = ?, rejecter_emp_no = ?, updated_at = NOW() WHERE id = ?`,
      [comment, req.user.emp_no, req.params.id]
    );

    // BUG-05: Budget reversal
    if (request.budget_allocation_id) {
       await connection.query('UPDATE capex_allocation SET committed_amount = GREATEST(COALESCE(committed_amount, 0) - ?, 0) WHERE id = ?', [request.amount_ext_gst, request.budget_allocation_id]);
    }

    await connection.query(
      `INSERT INTO capex_request_track (capex_request_id, emp_no, status, comment, created_at, updated_at) VALUES (?, ?, 'Rejected', ?, NOW(), NOW())`,
      [req.params.id, req.user.emp_no, `Rejected by ${req.user.username}: ${comment}`]
    );

    // EMAIL: Notify Requester of Rejection
    if (request) {
      try {
        const [reqRows] = await db.query("SELECT name, email FROM capex_master_employee WHERE emp_no = ?", [request.emp_no]);
        if (reqRows[0]?.email) {
           await mailService.sendStatusUpdate(reqRows[0].email, reqRows[0].name, request.capex_no, 'Rejected', comment);
        }
      } catch (err) { console.error('Email Trigger Error:', err); }
    }

    await connection.commit();
    connection.release();
    res.json({ success: true, message: 'Request rejected' });
  } catch (err) {
    console.error(err);
    if (connection) {
       await connection.rollback();
       connection.release();
    }
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// POST /api/requests/bulk-approve - bulk approve
router.post('/bulk-approve', async (req, res) => {
  try {
    const { ids = [], comment = '' } = req.body;
    if (!ids.length) return res.status(400).json({ success: false, message: 'No request IDs provided' });

    // Validate Total Bulk Amount (Safety Limit: e.g. 50,00,000)
    const [stats] = await db.query('SELECT SUM(amount_ext_gst) as total FROM capex_request WHERE id IN (?)', [ids]);
    const totalAmount = stats[0].total || 0;
    const BULK_LIMIT = 5000000; // 50 Lakhs limit for single bulk action

    if (totalAmount > BULK_LIMIT) {
      return res.status(400).json({ 
        success: false, 
        message: `Bulk approval total (₹${totalAmount.toLocaleString()}) exceeds the safety limit of ₹${BULK_LIMIT.toLocaleString()}. Please approve high-value requests individually.` 
      });
    }

    for (const id of ids) {
      // ... existing approval logic
      const [rows] = await db.query('SELECT * FROM capex_request WHERE id = ?', [id]);
      if (!rows.length) continue;
      
      const request = rows[0];
      // Check if current user is the active approver for this request
      const userRoles = [req.user.user_type, ...(req.user.roles || [])];
      if (String(request.active_approver_emp_no) !== String(req.user.emp_no) && !userRoles.includes(request.active_approver)) {
         continue; // Skip if not authorized for this specific request
      }

      const approveLevel = request.active_approver;
      const now = new Date();

      const [atRows] = await db.query('SELECT asset_group, asset_name FROM capex_master_asset_type WHERE id = ?', [request.asset_type]);
      const assetTypeRow = atRows[0] || {};
      const [agRows] = await db.query('SELECT name FROM capex_master_asset_group WHERE id = ?', [assetTypeRow.asset_group]);
      const isITAsset = isITAssetGroup(assetTypeRow.asset_group, agRows[0]?.name);

      const [eRows] = await db.query('SELECT id FROM users WHERE emp_no = ?', [request.emp_no]);
      const [empSbuRows] = await db.query('SELECT sbu FROM capex_master_employee WHERE emp_no = ? LIMIT 1', [request.emp_no]);
      const employee = eRows[0];
      const reqSbu = request.target_sbu || empSbuRows[0]?.sbu || 'All';
      const chain = await getWorkflowChain(reqSbu, request.request_type, request.amount_ext_gst || 0, employee?.id, isITAsset, request);
      const currentIndex = chain.findIndex(c => c.role_key === approveLevel);
      const isOpexBulk = Number(request.budget_type) === 3 || String(request.request_type || '').toUpperCase() === 'OPEX';
      const nextStep = currentIndex >= 0 && currentIndex < chain.length - 1 ? chain[currentIndex + 1] : null;
      let nextLevel = nextStep ? nextStep.role_key : 'Approved';
      if (isOpexBulk && approveLevel === 'budget_owner') {
        nextLevel = 'Approved';
      }

      let updateFields = `updated_at = NOW()`;
      const updateParams = [];

      const levelMap = {
        'supervisor': { approve: 'supervisor_approve', date: 'supervisor_approve_date', comment: 'supervisor_comment' },
        'budget_owner': { approve: 'owner_approve', date: 'owner_approve_date', comment: 'budget_owner_comment' },
        'accountant': { approve: 'accountant_approve', date: 'accountant_approve_date', comment: 'accountant_comment' },
        'cfo': { approve: 'cfo_approve', date: 'cfo_approve_date', comment: 'cfo_comment' },
        'cmd': { approve: 'cmd_approve', date: 'cmd_approve_date', comment: 'cmd_comment' },
        'finance': { approve: 'finance_approve', date: 'finance_approve_date', comment: 'finance_comment' },
        'it_reviewer': { approve: 'it_reviewer_approve', date: 'it_reviewer_approve_date', comment: 'it_reviewer_comment' },
        'it_admin': { approve: 'it_approve', date: 'it_approve_date', comment: 'it_reviewer_comment' },
      };

      if (levelMap[approveLevel]) {
        const fields = levelMap[approveLevel];
        updateFields += `, ${fields.approve} = 'Approved', ${fields.date} = ?, ${fields.comment} = ?`;
        updateParams.push(now, comment);
      }

      const isFinal = nextLevel === 'Approved';
      let nextEmpNo = null;
      if (!isFinal) {
        nextEmpNo = await determineSpecificApprover(id, nextLevel);
      } else {
        if (!request.sanction_no) {
          const ym = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, '0')}`;
          const [sSeqRows] = await db.query(
            "SELECT MAX(CAST(SUBSTRING(sanction_no, 8) AS UNSIGNED)) as max_seq FROM capex_request WHERE sanction_no LIKE ?",
            [`C${ym}%`]
          );
          const nextSeq = (Number(sSeqRows[0]?.max_seq) || 0) + 1;
          const sancNo = `C${ym}${String(nextSeq).padStart(3, '0')}`;
          updateFields += `, sanction_no = ?`;
          updateParams.push(sancNo);
        }
        if (isOpexBulk) {
          updateFields += `, asset_generate_status = ?`;
          updateParams.push('N/A (OPEX)');
        }
      }

      updateFields += `, status = ?, active_approver = ?, active_approver_emp_no = ?`;
      updateParams.push(isFinal ? 'Sanction number generated' : 'Pending', isFinal ? 'Final' : nextLevel, nextEmpNo);
      updateParams.push(id);

      await db.query(`UPDATE capex_request SET ${updateFields} WHERE id = ?`, updateParams);

      await db.query(
        `INSERT INTO capex_request_track (capex_request_id, emp_no, status, comment, created_at, updated_at) VALUES (?, ?, 'Approved', ?, NOW(), NOW())`,
        [id, req.user.emp_no, `Bulk approved by ${req.user.username} at level ${approveLevel}. ${comment}`]
      );

      if (isFinal && !isOpexBulk) {
         try { await generateSAPAssetPacket(id); } catch (e) { console.error('SAP Error:', e); }
      }
    }

    res.json({ success: true, message: `${ids.length} requests bulk approved (Total: ₹${totalAmount.toLocaleString()})` });
  } catch (err) {
    console.error('[Request Create Error]:', err);
    res.status(500).json({ success: false, message: 'An internal error occurred while creating the request.' });
  }
});

// GET /api/requests/pending-with-me - requests pending with current user
router.get('/pending/me', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT cr.*, me.name as requester_name, me.sbu, me.location,
              at2.asset_name as asset_type_display, bt.budget_type as budget_type_name
       FROM capex_request cr
       LEFT JOIN capex_master_employee me ON me.emp_no = cr.emp_no
       LEFT JOIN capex_master_asset_type at2 ON at2.id = cr.asset_type
       LEFT JOIN capex_budget_type bt ON bt.id = cr.budget_type
       WHERE cr.active_approver_emp_no = ? AND cr.status IN ('Pending','Initiated')
       ORDER BY cr.created_at DESC`,
      [req.user.emp_no]
    );
    res.json({ success: true, data: rows });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

// DELETE /api/requests/:id - delete a request
router.delete('/:id', async (req, res) => {
  const connection = await db.getConnection();
  await connection.beginTransaction();
  try {
    const [rows] = await connection.query('SELECT * FROM capex_request WHERE id = ? FOR UPDATE', [req.params.id]);
    if (!rows.length) {
       await connection.rollback();
       connection.release();
       return res.status(404).json({ success: false, message: 'Request not found' });
    }
    const request = rows[0];

    const isAdmin = ['admin', 'superadmin', 'super_admin'].includes(req.user.user_type) || req.user.roles?.some(r => ['admin', 'superadmin', 'super_admin'].includes(r));
    if (request.emp_no !== req.user.emp_no && !isAdmin) {
       await connection.rollback();
       connection.release();
       return res.status(403).json({ success: false, message: 'Forbidden: You can only delete your own requests' });
    }

    if (request.status === 'Approved') {
       await connection.rollback();
       connection.release();
       return res.status(400).json({ success: false, message: 'Cannot delete an approved request' });
    }

    // Add budget back if it hasn't been added back already (i.e. if it was rejected, it was already added back)
    if (request.status !== 'Rejected' && request.budget_allocation_id) {
       await connection.query('UPDATE capex_allocation SET committed_amount = GREATEST(COALESCE(committed_amount, 0) - ?, 0) WHERE id = ?', [request.amount_ext_gst, request.budget_allocation_id]);
    }

    await connection.query('DELETE FROM capex_request WHERE id = ?', [req.params.id]);
    await connection.query('DELETE FROM capex_request_track WHERE capex_request_id = ?', [req.params.id]);
    await connection.query('DELETE FROM capex_request_items WHERE capex_request_id = ?', [req.params.id]);

    await connection.commit();
    connection.release();
    res.json({ success: true, message: 'Request deleted successfully' });
  } catch (err) {
    console.error(err);
    if (connection) {
       await connection.rollback();
       connection.release();
    }
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

module.exports = router;
