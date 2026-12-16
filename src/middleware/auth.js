/**
 * ============================================================
 *  G-CARS 2 — Authentication Middleware
 * ============================================================
 *  Exports Express middleware functions used to guard routes
 *  by verifying JWT tokens and checking user roles/types.
 *
 *  Exported functions:
 *    authMiddleware   – Verifies the Bearer token on every request
 *    superAdminOnly   – Allows superadmin role only
 *    adminOrSuperAdmin – Allows admin OR superadmin roles
 *    cfoOrAdmin       – Allows CFO, admin, superadmin, or budget_owner
 * ============================================================
 */

const jwt = require('jsonwebtoken');

/**
 * authMiddleware
 * ──────────────────────────────────────────────────────────────
 * Validates the JWT Bearer token from the Authorization header.
 * On success, attaches the decoded payload to `req.user` and
 * calls next(). On failure, responds with 401.
 *
 * @param {import('express').Request}  req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
const authMiddleware = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  let token = null;

  if (authHeader) {
    token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : authHeader;
  } else if (req.query && req.query.token) {
    token = req.query.token;
  }

  if (!token) {
    return res.status(401).json({ success: false, message: 'No token provided' });
  }

  if (!process.env.JWT_SECRET) {
    console.error('[Security Alert] JWT_SECRET is not configured.');
    return res.status(500).json({ success: false, message: 'Server configuration error' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded; // payload: { id, emp_no, email, username, user_type, roles, permissions }
    next();
  } catch (err) {
    return res.status(401).json({ success: false, message: 'Invalid or expired token' });
  }
};

/**
 * superAdminOnly
 * ──────────────────────────────────────────────────────────────
 * Restricts the route to users whose `user_type` is 'superadmin'
 * OR who have the 'superadmin' role assigned.
 *
 * @param {import('express').Request}  req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
const superAdminOnly = (req, res, next) => {
  const SA_ROLES = ['superadmin', 'super_admin'];
  const isSA =
    SA_ROLES.includes(req.user?.user_type) ||
    req.user?.roles?.some(r => SA_ROLES.includes(r));

  if (!isSA) {
    return res.status(403).json({ success: false, message: 'Super admin access required' });
  }
  next();
};

/**
 * adminOrSuperAdmin
 * ──────────────────────────────────────────────────────────────
 * Restricts the route to users with 'admin' or 'superadmin'
 * in either `user_type` or `roles`.
 *
 * @param {import('express').Request}  req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
const adminOrSuperAdmin = (req, res, next) => {
  const ADMIN_TYPES = ['admin', 'superadmin', 'super_admin'];
  const isAdmin =
    ADMIN_TYPES.includes(req.user?.user_type) ||
    req.user?.roles?.some(r => ADMIN_TYPES.includes(r));

  if (!isAdmin) {
    return res.status(403).json({ success: false, message: 'Admin access required' });
  }
  next();
};

/**
 * cfoOrAdmin
 * ──────────────────────────────────────────────────────────────
 * Allows access for CFO, admin, superadmin, or budget_owner users.
 * Used on financial routes (allocations, budgets) where multiple
 * elevated roles need read/write access.
 *
 * @param {import('express').Request}  req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
const cfoOrAdmin = (req, res, next) => {
  const ADMIN_TYPES   = ['admin', 'superadmin', 'super_admin'];
  const FINANCE_TYPES = ['cfo', 'finance', 'finance_admin', 'finance_user', 'accountant'];

  const isAdmin       = ADMIN_TYPES.includes(req.user?.user_type) ||
                        req.user?.roles?.some(r => ADMIN_TYPES.includes(r));
  const isFinanceOrCFO = FINANCE_TYPES.includes(req.user?.user_type) ||
                         req.user?.roles?.some(r => FINANCE_TYPES.includes(r));
  const isBudgetOwner = req.user?.user_type === 'budget_owner' ||
                        req.user?.roles?.includes('budget_owner');

  if (!isFinanceOrCFO && !isAdmin && !isBudgetOwner) {
    return res.status(403).json({ success: false, message: 'Unauthorized: Financial or Admin access required' });
  }
  next();
};

const db = require('../db');

/**
 * financeHeadOnly
 * ──────────────────────────────────────────────────────────────
 * Strictly restricts Budget Allocation endpoints to the Finance Head
 * (NOT Admin, NOT SuperAdmin, NOT Budget Owner).
 */
const financeHeadOnly = async (req, res, next) => {
  try {
    const userType = String(req.user?.user_type || '').toLowerCase();
    const rolesLower = (req.user?.roles || []).map(r => String(r).toLowerCase());

    const isFinanceHead = userType === 'finance_admin' || rolesLower.includes('finance_admin');

    if (!isFinanceHead) {
      return res.status(403).json({
        success: false,
        message: 'Forbidden: Only Finance Head (finance_admin) is authorized to manage Budget Allocations.'
      });
    }
    next();
  } catch (err) {
    console.error('[financeHeadOnly Error]:', err);
    return res.status(500).json({ success: false, message: 'Authorization check failed' });
  }
};

module.exports = { authMiddleware, superAdminOnly, adminOrSuperAdmin, cfoOrAdmin, financeHeadOnly };
