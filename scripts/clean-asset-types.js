/**
 * G-CARS 2 — Cleanup script for polluted/scanner rows in capex_master_asset_type
 *
 * Usage on server:
 *   node scripts/clean-asset-types.js --dry-run   # Preview rows to be deleted (no changes)
 *   node scripts/clean-asset-types.js             # Delete all unreferenced junk/scanner rows
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const db = require('../src/db');

const isDryRun = process.argv.includes('--dry-run');

function isScannerPayload(name) {
  const s = String(name || '').trim();
  if (!s) return true;
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFD<>{}$\\`]/.test(s)) return true;
  if (/^zj|WEB-INF|etc\/passwd|\.\.\//i.test(s)) return true;
  return false;
}

async function run() {
  console.log(`=== G-CARS Asset Types Cleanup (${isDryRun ? 'DRY RUN' : 'LIVE'}) ===`);

  const [[{ totalBefore }]] = await db.query('SELECT COUNT(*) AS totalBefore FROM capex_master_asset_type');
  console.log(`Total rows before cleanup: ${totalBefore}`);

  const [rows] = await db.query(`
    SELECT id, asset_owner, asset_group, asset_name, sap_asset_class, block_key, procurement_indicator, status
    FROM capex_master_asset_type
    ORDER BY id ASC
  `);

  const [usedInReq] = await db.query('SELECT DISTINCT asset_type FROM capex_request WHERE asset_type IS NOT NULL');
  const [usedInMatrix] = await db.query('SELECT DISTINCT asset_type FROM capex_budget_determination_matrix WHERE asset_type IS NOT NULL');
  const protectedIds = new Set([
    ...usedInReq.map(r => Number(r.asset_type)),
    ...usedInMatrix.map(r => Number(r.asset_type)),
  ]);

  const toDelete = [];
  const skippedProtected = [];

  for (const row of rows) {
    const missingSap = row.sap_asset_class === null || row.sap_asset_class === '' || Number(row.sap_asset_class) === 0;
    const missingBlock = !row.block_key || String(row.block_key).trim() === '';
    const badName = isScannerPayload(row.asset_name);

    if (missingSap || missingBlock || badName) {
      if (protectedIds.has(Number(row.id))) {
        skippedProtected.push(row);
      } else {
        toDelete.push(row);
      }
    }
  }

  console.log(`Junk/scanner rows matched for deletion: ${toDelete.length}`);
  if (skippedProtected.length > 0) {
    console.log(`Skipped (referenced by requests/budget matrix): ${skippedProtected.length}`);
  }

  if (toDelete.length > 0) {
    console.log('Sample rows to delete (first 15):');
    toDelete.slice(0, 15).forEach(r => {
      console.log(`  - [id=${r.id}] name="${r.asset_name}" sap=${r.sap_asset_class} block=${r.block_key}`);
    });
  }

  if (isDryRun) {
    console.log('DRY RUN complete — no rows were deleted. Run without --dry-run to apply.');
    process.exit(0);
  }

  if (toDelete.length > 0) {
    const ids = toDelete.map(r => r.id);
    const BATCH = 200;
    let deleted = 0;
    for (let i = 0; i < ids.length; i += BATCH) {
      const chunk = ids.slice(i, i + BATCH);
      const placeholders = chunk.map(() => '?').join(',');
      const [res] = await db.query(`DELETE FROM capex_master_asset_type WHERE id IN (${placeholders})`, chunk);
      deleted += res.affectedRows || 0;
    }
    console.log(`✅ Deleted ${deleted} junk/scanner row(s).`);
  } else {
    console.log('✅ No junk rows found to delete.');
  }

  const [[{ totalAfter }]] = await db.query('SELECT COUNT(*) AS totalAfter FROM capex_master_asset_type');
  console.log(`Total rows after cleanup: ${totalAfter}`);
  process.exit(0);
}

run().catch(err => {
  console.error('❌ Cleanup failed:', err.message);
  process.exit(1);
});
