import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';

let supabaseClient = null;
function getSupabase() {
  if (!supabaseClient) {
    supabaseClient = createClient(
      process.env.SUPABASE_URL,
      process.env.SUPABASE_SERVICE_ROLE_KEY,
      { auth: { persistSession: false, autoRefreshToken: false } }
    );
  }
  return supabaseClient;
}

const ROLE_ACCOUNTS = {
  superadmin: { username: 'superadmin', full_name: 'Super Admin', role: 'super_admin' },
  admin1: { username: 'admin1', full_name: 'Admin 1', role: 'admin_gudang' },
  admin2: { username: 'admin2', full_name: 'Admin 2', role: 'admin_gudang' },
  owner: { username: 'owner', full_name: 'Owner', role: 'owner' }
};

function secret() {
  return process.env.FABMAT_SESSION_SECRET || 'fabmat-internal-consist-2026';
}

function makeToken(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 14 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function checkToken(req) {
  const raw = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (!raw.includes('.')) return null;
  const [body, sig] = raw.split('.');
  const expected = crypto.createHmac('sha256', secret()).update(body).digest('base64url');
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return data.exp && Date.now() <= data.exp ? data : null;
  } catch {
    return null;
  }
}

export default async function handler(req, res) {
  const action = String(req.query.action || req.body?.action || '').trim();

  if (action === 'login') {
    if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
    const roleKey = String(req.body?.role_key || req.body?.username || '').trim().toLowerCase();
    const acc = ROLE_ACCOUNTS[roleKey];
    if (!acc) return res.status(400).json({ ok: false, error: 'Pilihan role tidak valid.' });

    return res.status(200).json({
      ok: true,
      token: makeToken(acc),
      user: acc
    });
  }

  const user = checkToken(req);
  if (!user) return res.status(401).json({ ok: false, error: 'Sesi habis, silakan pilih role kembali.' });

  const canWrite = ['admin_gudang', 'super_admin'].includes(user.role);
  const isSuperAdmin = user.role === 'super_admin';
  const supabase = getSupabase();

  try {
    if (action === 'bootstrap') {
      const [
        { data: items, error: e1 },
        { data: loans, error: e2 },
        { data: outLogs },
        { data: locations },
        { data: units },
        { data: workers },
        { data: receivers }
      ] = await Promise.all([
        supabase
          .from('fabmat_items')
          .select('id, name, size_spec, category, unit, stock_qty, location, tool_condition')
          .eq('is_active', true)
          .order('name'),
        supabase
          .from('fabmat_tool_loans')
          .select('id, item_id, project_name, borrower_worker, issued_by_admin, qty, status, borrowed_at, returned_at, loan_date')
          .order('borrowed_at', { ascending: false })
          .limit(80),
        supabase
          .from('fabmat_outbound_logs')
          .select('item_id, project_name, category_snapshot')
          .order('created_at', { ascending: false })
          .limit(100),
        supabase.from('fabmat_locations').select('id, name').order('name'),
        supabase.from('fabmat_units').select('id, name').order('name'),
        supabase.from('fabmat_workers').select('id, name').order('name'),
        supabase.from('fabmat_receivers').select('id, name').order('name')
      ]);

      if (e1) throw e1;
      if (e2) throw e2;

      const filteredItems = (items || []).filter(
        (it) => !(it.category === 'material_reuse' && Number(it.stock_qty) <= 0)
      );

      return res.status(200).json({
        ok: true,
        items: filteredItems,
        loans: loans || [],
        recent_outbound: outLogs || [],
        locations: locations || [],
        units: units || [],
        workers: workers || [],
        receivers: receivers || []
      });
    }

    if (action === 'add_master') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!isSuperAdmin) return res.status(403).json({ ok: false, error: 'Khusus SuperAdmin.' });
      const kind = String(req.body?.kind || '').trim();
      const name = String(req.body?.name || '').trim();
      if (!name) return res.status(400).json({ ok: false, error: 'Nama wajib diisi.' });

      const tableMap = {
        location: 'fabmat_locations',
        unit: 'fabmat_units',
        worker: 'fabmat_workers',
        receiver: 'fabmat_receivers'
      };
      const targetTable = tableMap[kind];
      if (!targetTable) return res.status(400).json({ ok: false, error: 'Jenis master tidak dikenal.' });

      const { error } = await supabase.from(targetTable).insert({ name });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true });
    }

    if (action === 'reset_data') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!isSuperAdmin) return res.status(403).json({ ok: false, error: 'Khusus SuperAdmin.' });

      const { error: rpcErr } = await supabase.rpc('reset_fabmat_operational_data');
      if (!rpcErr) {
        return res.status(200).json({ ok: true });
      }

      await supabase.from('fabmat_inbound_lines').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      await supabase.from('fabmat_inbound_batches').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      await supabase.from('fabmat_outbound_logs').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      await supabase.from('fabmat_tool_loans').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      const { error: eItems } = await supabase.from('fabmat_items').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      if (eItems) return res.status(400).json({ ok: false, error: eItems.message });

      const { error: eWorkers } = await supabase.from('fabmat_workers').delete().neq('id', '00000000-0000-0000-0000-000000000000');
      if (eWorkers) return res.status(400).json({ ok: false, error: eWorkers.message });

      return res.status(200).json({ ok: true });
    }

    if (action === 'inbound') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      const payload = { ...req.body.payload, received_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('process_inbound_batch', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    if (action === 'outbound') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      const payload = { ...req.body.payload, issued_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('process_outbound_item', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    if (action === 'move_location') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      const { data, error } = await supabase.rpc('move_fabmat_item_location', { p_payload: req.body.payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    if (action === 'borrow_tool') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      const payload = { ...req.body.payload, issued_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('borrow_tool_item', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    if (action === 'return_tool') {
      if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses ditolak.' });
      const payload = { ...req.body.payload, returned_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('return_tool_loan', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    if (action === 'daily_summary') {
      const date = String(req.query.date || new Date().toISOString().slice(0, 10));
      const [{ data: inbound }, { data: outbound }, { data: loans }] = await Promise.all([
        supabase
          .from('fabmat_inbound_batches')
          .select('id, inbound_type, handed_over_by, received_by_admin, inbound_date, fabmat_inbound_lines(name_snapshot, size_spec_snapshot, unit_snapshot, location_snapshot, qty)')
          .eq('inbound_date', date)
          .order('created_at', { ascending: false }),
        supabase
          .from('fabmat_outbound_logs')
          .select('id, project_name, taken_by_worker, issued_by_admin, qty, tx_date, fabmat_items(name, size_spec, unit)')
          .eq('tx_date', date)
          .order('created_at', { ascending: false }),
        supabase
          .from('fabmat_tool_loans')
          .select('id, item_id, project_name, borrower_worker, issued_by_admin, qty, status, borrowed_at, loan_date')
          .eq('loan_date', date)
          .order('borrowed_at', { ascending: false })
      ]);

      return res.status(200).json({
        ok: true,
        date,
        inbound: inbound || [],
        outbound: outbound || [],
        loans: loans || []
      });
    }

    return res.status(400).json({ ok: false, error: 'Action tidak dikenal' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Server error' });
  }
}
