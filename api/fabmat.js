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

const ACCOUNTS = [
  { username: 'admin1', full_name: 'Admin Gudang 1', role: 'admin_gudang', env: 'FABMAT_PIN_ADMIN', fallback: '1234' },
  { username: 'admin2', full_name: 'Admin Gudang 2', role: 'admin_gudang', env: 'FABMAT_PIN_ADMIN', fallback: '1234' },
  { username: 'owner', full_name: 'Owner Consist', role: 'owner', env: 'FABMAT_PIN_OWNER', fallback: '2026' },
  { username: 'superadmin', full_name: 'Super Admin IDEA', role: 'super_admin', env: 'FABMAT_PIN_SUPERADMIN', fallback: '9999' }
];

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

  // 1. LOGIN INTERNAL SEDERHANA
  if (action === 'login') {
    if (req.method !== 'POST') return res.status(405).json({ ok: false, error: 'Method not allowed' });
    const username = String(req.body?.username || '').trim().toLowerCase();
    const pin = String(req.body?.pin ?? req.body?.password ?? '').trim();
    const acc = ACCOUNTS.find((a) => a.username === username);
    const validPin = acc ? String(process.env[acc.env] || acc.fallback).trim() : '';

    if (!acc || !pin || pin !== validPin) {
      return res.status(401).json({ ok: false, error: 'Akun atau PIN salah.' });
    }
    return res.status(200).json({
      ok: true,
      token: makeToken({ username: acc.username, full_name: acc.full_name, role: acc.role }),
      user: { username: acc.username, full_name: acc.full_name, role: acc.role }
    });
  }

  // Semua aksi di bawah ini wajib punya token valid
  const user = checkToken(req);
  if (!user) return res.status(401).json({ ok: false, error: 'Sesi habis, silakan login ulang.' });

  const canWrite = ['admin_gudang', 'super_admin'].includes(user.role);
  const supabase = getSupabase();

  try {
    // 2. AMBIL DATA STOK 4 KOLOM + AUTOSUGGESTION + LOANS AKTIF
    if (action === 'bootstrap') {
      const [{ data: items, error: e1 }, { data: loans, error: e2 }, { data: outLogs }] = await Promise.all([
        supabase.from('fabmat_items').select('*').eq('is_active', true).order('name'),
        supabase.from('fabmat_tool_loans').select('*').eq('status', 'borrowed').order('borrowed_at', { ascending: false }),
        supabase.from('fabmat_outbound_logs').select('item_id, project_name, category_snapshot').order('created_at', { ascending: false }).limit(150)
      ]);
      if (e1) throw e1;
      if (e2) throw e2;

      return res.status(200).json({
        ok: true,
        items: items || [],
        loans: loans || [],
        recent_outbound: outLogs || []
      });
    }

    // 3. SIMPAN BATCH BARANG MASUK / RETUR SISA
    if (action === 'inbound') {
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses hanya untuk Admin Gudang.' });
      const payload = { ...req.body.payload, received_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('process_inbound_batch', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    // 4. CATAT BARANG KELUAR PROYEK
    if (action === 'outbound') {
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses hanya untuk Admin Gudang.' });
      const payload = { ...req.body.payload, issued_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('process_outbound_item', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    // 5. CATAT PEMINJAMAN TOOL
    if (action === 'borrow_tool') {
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses hanya untuk Admin Gudang.' });
      const payload = { ...req.body.payload, issued_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('borrow_tool_item', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    // 6. PENGEMBALIAN TOOL AKTIF
    if (action === 'return_tool') {
      if (!canWrite) return res.status(403).json({ ok: false, error: 'Akses hanya untuk Admin Gudang.' });
      const payload = { ...req.body.payload, returned_by_admin: user.full_name };
      const { data, error } = await supabase.rpc('return_tool_loan', { p_payload: payload });
      if (error) return res.status(400).json({ ok: false, error: error.message });
      return res.status(200).json({ ok: true, result: data });
    }

    // 7. REKAP HARIAN
    if (action === 'daily_summary') {
      const date = String(req.query.date || new Date().toISOString().slice(0, 10));
      const [{ data: inbound }, { data: outbound }] = await Promise.all([
        supabase.from('fabmat_inbound_batches')
          .select('*, fabmat_inbound_lines(*)')
          .eq('inbound_date', date)
          .order('created_at', { ascending: false }),
        supabase.from('fabmat_outbound_logs')
          .select('*, fabmat_items(name, size_spec, unit, location)')
          .eq('tx_date', date)
          .order('created_at', { ascending: false })
      ]);
      return res.status(200).json({ ok: true, date, inbound: inbound || [], outbound: outbound || [] });
    }

    return res.status(400).json({ ok: false, error: 'Action tidak dikenal' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Server error' });
  }
}
