const crypto = require('crypto');

const CONN = process.env.DATABASE_URL || '';
let HOST = '';
try { HOST = new URL(CONN).hostname; } catch (e) {}

async function run(body) {
  const r = await fetch('https://' + HOST + '/sql', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Neon-Connection-String': CONN },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.message || 'db error');
  return j;
}
async function q(query, params) { return (await run({ query, params: params || [] })).rows; }

let ready;
function init() {
  if (!ready) {
    ready = (async () => {
      const stmts = [
        'CREATE TABLE IF NOT EXISTS settings (key text PRIMARY KEY, value text NOT NULL DEFAULT \'\')',
        'CREATE TABLE IF NOT EXISTS services (id serial PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT \'\', icon text NOT NULL DEFAULT \'📣\', price_from integer NOT NULL DEFAULT 0, sort integer NOT NULL DEFAULT 0, active boolean NOT NULL DEFAULT true)',
        'CREATE TABLE IF NOT EXISTS packages (id serial PRIMARY KEY, name text NOT NULL, tagline text NOT NULL DEFAULT \'\', price integer NOT NULL DEFAULT 0, unit text NOT NULL DEFAULT \'شهريًا\', features text NOT NULL DEFAULT \'\', popular boolean NOT NULL DEFAULT false, sort integer NOT NULL DEFAULT 0, active boolean NOT NULL DEFAULT true)',
        'CREATE TABLE IF NOT EXISTS orders (id serial PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(), customer_name text NOT NULL, phone text NOT NULL, email text NOT NULL DEFAULT \'\', item_type text NOT NULL, item_name text NOT NULL, price integer NOT NULL DEFAULT 0, notes text NOT NULL DEFAULT \'\', payment_method text NOT NULL DEFAULT \'\', payment_ref text NOT NULL DEFAULT \'\', status text NOT NULL DEFAULT \'new\', admin_note text NOT NULL DEFAULT \'\')',
        'CREATE TABLE IF NOT EXISTS login_attempts (id serial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now())',
        "INSERT INTO settings(key,value) VALUES ('store_name','متجر الإمام للتسويق الإلكتروني'),('tagline','نكبّر مشروعك أونلاين: إعلانات، تصميم، وإدارة صفحات'),('vodafone_number','01XXXXXXXXX'),('instapay_handle','yourname@instapay'),('whatsapp','201XXXXXXXXX'),('about','نساعد أصحاب المشاريع والمتاجر على الوصول لعملاء أكتر من خلال خدمات تسويق إلكتروني بأسعار مناسبة وتسليم في الميعاد.') ON CONFLICT (key) DO NOTHING",
        "INSERT INTO services(name,description,icon,price_from,sort) SELECT * FROM (VALUES ('إدارة صفحات السوشيال ميديا','إدارة كاملة لصفحات فيسبوك وإنستجرام: محتوى، جدولة، وردود.','📱',500,1),('إعلانات ممولة','تصميم وإدارة حملات إعلانية على فيسبوك وإنستجرام وتيك توك.','🎯',400,2),('تصميم بوستات وهوية','تصميم بوستات، شعار، وهوية بصرية تناسب نشاطك.','🎨',150,3),('كتابة محتوى تسويقي','كتابة بوستات وإعلانات ومحتوى مقنع لمنتجاتك.','✍️',100,4),('تحسين محركات البحث SEO','تحسين ظهور موقعك في نتائج جوجل.','🔍',600,5)) AS v(a,b,c,d,e) WHERE NOT EXISTS (SELECT 1 FROM services)",
        "INSERT INTO packages(name,tagline,price,unit,features,popular,sort) SELECT * FROM (VALUES ('الأساسية','للبداية',1000,'شهريًا','12 بوست تصميم\n١ منصة سوشيال\nتقرير شهري',false,1),('المتقدمة','الأكثر طلبًا',2500,'شهريًا','20 بوست تصميم\n٢ منصة سوشيال\nحملة إعلانية واحدة\nردود على الرسائل\nتقرير أسبوعي',true,2),('الاحترافية','للمشاريع الكبيرة',5000,'شهريًا','30 بوست وفيديو قصير\n٣ منصات سوشيال\n٣ حملات إعلانية\nإدارة كاملة للصفحات\nمتابعة يومية',false,3)) AS v(a,b,c,d,e,f,g) WHERE NOT EXISTS (SELECT 1 FROM packages)",
      ];
      await run({ queries: stmts.map((s) => ({ query: s, params: [] })) });
    })().catch((e) => { ready = null; throw e; });
  }
  return ready;
}

function hashPw(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const h = crypto.scryptSync(pw, salt, 32).toString('hex');
  return salt + ':' + h;
}
function checkPw(pw, stored) {
  const [salt, h] = stored.split(':');
  const c = crypto.scryptSync(pw, salt, 32);
  const b = Buffer.from(h, 'hex');
  return b.length === c.length && crypto.timingSafeEqual(b, c);
}
function sign(stored, exp) {
  return exp + '.' + crypto.createHmac('sha256', stored).update(String(exp)).digest('hex');
}
function getCookie(req, name) {
  const m = (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(name + '='));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : '';
}
async function getStored() {
  const r = await q("SELECT value FROM settings WHERE key='admin_hash'");
  return r[0] ? r[0].value : '';
}
async function isAdmin(req) {
  const stored = await getStored();
  if (!stored) return false;
  const tok = getCookie(req, 'adm');
  const [exp] = tok.split('.');
  if (!exp || Number(exp) < Date.now()) return false;
  const want = sign(stored, exp);
  return tok.length === want.length && crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(want));
}
function setSession(res, stored) {
  const exp = Date.now() + 7 * 24 * 3600 * 1000;
  res.setHeader('Set-Cookie', 'adm=' + encodeURIComponent(sign(stored, exp)) + '; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=' + 7 * 24 * 3600);
}
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}
async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = '';
  for await (const c of req) { s += c; if (s.length > 50000) break; }
  try { return JSON.parse(s || '{}'); } catch (e) { return {}; }
}
const str = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
const int = (v) => Math.max(0, Math.min(100000000, parseInt(v, 10) || 0));
const PUBLIC_KEYS = ['store_name', 'tagline', 'vodafone_number', 'instapay_handle', 'whatsapp', 'about'];
const STATUSES = ['new', 'paid', 'in_progress', 'done', 'cancelled'];

const TABLES = {
  services: { cols: { name: (v) => str(v, 120), description: (v) => str(v, 500), icon: (v) => str(v, 8) || '📣', price_from: int, sort: int, active: (v) => v === true || v === 'true' } },
  packages: { cols: { name: (v) => str(v, 120), tagline: (v) => str(v, 120), price: int, unit: (v) => str(v, 40), features: (v) => str(v, 1500), popular: (v) => v === true || v === 'true', sort: int, active: (v) => v === true || v === 'true' } },
};

module.exports = async (req, res) => {
  try {
    if (!HOST) return send(res, 500, { error: 'not configured' });
    await init();
    const url = new URL(req.url, 'http://x');
    const r = url.searchParams.get('r') || '';
    const body = req.method === 'POST' ? await readBody(req) : {};

    // ---- public ----
    if (r === 'store' && req.method === 'GET') {
      const [s, sv, pk] = await Promise.all([
        q('SELECT key,value FROM settings'),
        q('SELECT id,name,description,icon,price_from FROM services WHERE active ORDER BY sort,id'),
        q('SELECT id,name,tagline,price,unit,features,popular FROM packages WHERE active ORDER BY sort,id'),
      ]);
      const settings = {};
      s.forEach((x) => { if (PUBLIC_KEYS.includes(x.key)) settings[x.key] = x.value; });
      return send(res, 200, { settings, services: sv, packages: pk });
    }
    if (r === 'order' && req.method === 'POST') {
      const name = str(body.customer_name, 100), phone = str(body.phone, 30);
      if (name.length < 2 || phone.replace(/\D/g, '').length < 10) return send(res, 400, { error: 'اكتب اسمك ورقم موبايل صحيح' });
      const type = body.item_type === 'package' ? 'package' : 'service';
      const rows = type === 'package'
        ? await q('SELECT name, price FROM packages WHERE id=$1 AND active', [int(body.item_id)])
        : await q('SELECT name, price_from AS price FROM services WHERE id=$1 AND active', [int(body.item_id)]);
      if (!rows[0]) return send(res, 400, { error: 'الخدمة غير متاحة' });
      const recent = await q("SELECT count(*)::int AS n FROM orders WHERE created_at > now() - interval '1 hour'");
      if (recent[0].n > 60) return send(res, 429, { error: 'حاول بعد قليل' });
      const pm = ['vodafone', 'instapay'].includes(body.payment_method) ? body.payment_method : '';
      const o = await q('INSERT INTO orders(customer_name,phone,email,item_type,item_name,price,notes,payment_method,payment_ref) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id',
        [name, phone, str(body.email, 120), type, rows[0].name, rows[0].price, str(body.notes, 1000), pm, str(body.payment_ref, 100)]);
      return send(res, 200, { ok: true, id: o[0].id, price: rows[0].price });
    }
    if (r === 'status' && req.method === 'GET') {
      return send(res, 200, { setup: !(await getStored()), admin: await isAdmin(req) });
    }
    if (r === 'setup' && req.method === 'POST') {
      if (await getStored()) return send(res, 403, { error: 'تم الإعداد بالفعل' });
      const pw = String(body.password || '');
      if (pw.length < 8) return send(res, 400, { error: 'كلمة السر لازم 8 حروف على الأقل' });
      const h = hashPw(pw);
      await q("INSERT INTO settings(key,value) VALUES ('admin_hash',$1) ON CONFLICT (key) DO NOTHING", [h]);
      setSession(res, h);
      return send(res, 200, { ok: true });
    }
    if (r === 'login' && req.method === 'POST') {
      const stored = await getStored();
      if (!stored) return send(res, 400, { error: 'لسه ما اتعملش إعداد' });
      const fails = await q("SELECT count(*)::int AS n FROM login_attempts WHERE at > now() - interval '15 minutes'");
      if (fails[0].n >= 8) return send(res, 429, { error: 'محاولات كتير. جرب بعد 15 دقيقة' });
      if (!checkPw(String(body.password || ''), stored)) {
        await q('INSERT INTO login_attempts DEFAULT VALUES');
        await new Promise((x) => setTimeout(x, 800));
        return send(res, 401, { error: 'كلمة السر غلط' });
      }
      setSession(res, stored);
      return send(res, 200, { ok: true });
    }
    if (r === 'logout') {
      res.setHeader('Set-Cookie', 'adm=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
      return send(res, 200, { ok: true });
    }

    // ---- admin only ----
    if (!(await isAdmin(req))) return send(res, 401, { error: 'غير مصرح' });

    if (r === 'admin/data' && req.method === 'GET') {
      const [s, sv, pk, od] = await Promise.all([
        q('SELECT key,value FROM settings'),
        q('SELECT * FROM services ORDER BY sort,id'),
        q('SELECT * FROM packages ORDER BY sort,id'),
        q('SELECT * FROM orders ORDER BY id DESC LIMIT 500'),
      ]);
      const settings = {};
      s.forEach((x) => { if (PUBLIC_KEYS.includes(x.key)) settings[x.key] = x.value; });
      return send(res, 200, { settings, services: sv, packages: pk, orders: od });
    }
    if (r === 'admin/settings' && req.method === 'POST') {
      for (const k of PUBLIC_KEYS) if (k in body) await q('INSERT INTO settings(key,value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value', [k, str(body[k], 500)]);
      return send(res, 200, { ok: true });
    }
    if (r === 'admin/save' && req.method === 'POST') {
      const t = TABLES[body.table];
      if (!t) return send(res, 400, { error: 'bad table' });
      const keys = Object.keys(t.cols);
      const vals = keys.map((k) => t.cols[k](body[k]));
      if (!vals[0]) return send(res, 400, { error: 'الاسم مطلوب' });
      if (body.id) {
        await q('UPDATE ' + body.table + ' SET ' + keys.map((k, i) => k + '=$' + (i + 2)).join(',') + ' WHERE id=$1', [int(body.id), ...vals]);
      } else {
        await q('INSERT INTO ' + body.table + '(' + keys.join(',') + ') VALUES (' + keys.map((k, i) => '$' + (i + 1)).join(',') + ')', vals);
      }
      return send(res, 200, { ok: true });
    }
    if (r === 'admin/delete' && req.method === 'POST') {
      if (!TABLES[body.table] && body.table !== 'orders') return send(res, 400, { error: 'bad table' });
      await q('DELETE FROM ' + body.table + ' WHERE id=$1', [int(body.id)]);
      return send(res, 200, { ok: true });
    }
    if (r === 'admin/order' && req.method === 'POST') {
      const st = STATUSES.includes(body.status) ? body.status : null;
      if (st) await q('UPDATE orders SET status=$2 WHERE id=$1', [int(body.id), st]);
      if ('admin_note' in body) await q('UPDATE orders SET admin_note=$2 WHERE id=$1', [int(body.id), str(body.admin_note, 500)]);
      return send(res, 200, { ok: true });
    }
    if (r === 'admin/password' && req.method === 'POST') {
      const stored = await getStored();
      if (!checkPw(String(body.old || ''), stored)) return send(res, 401, { error: 'كلمة السر الحالية غلط' });
      const pw = String(body.password || '');
      if (pw.length < 8) return send(res, 400, { error: 'كلمة السر لازم 8 حروف على الأقل' });
      const h = hashPw(pw);
      await q("UPDATE settings SET value=$1 WHERE key='admin_hash'", [h]);
      setSession(res, h);
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    return send(res, 500, { error: 'خطأ في الخادم' });
  }
};
