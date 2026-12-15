/**
 * Prepare 1 — тренажёр: сервер на Google Apps Script.
 * Роли: teacher (учитель), student (ученик), parent (родитель).
 *
 * Установка (подробно — в apps-script/README.md):
 *  1. Откройте Google Таблицу → Расширения → Apps Script.
 *  2. Замените весь код этим файлом и сохраните.
 *  3. Выберите функцию setup и нажмите «Выполнить» (один раз).
 *     На листе «Accounts» появится учитель с логином teacher и кодом первого входа.
 *  4. Начать развёртывание → Веб-приложение → «Выполнять от моего имени»,
 *     доступ «Все» → скопируйте URL (…/exec) в index.html (SHEET_URL).
 */

var SH = {
  users: ['Accounts', ['login', 'role', 'name', 'group', 'children', 'code', 'salt', 'hash', 'created']],
  sessions: ['Sessions', ['token', 'login', 'created']],
  tasks: ['Tasks', ['id', 'group', 'unit', 'modes', 'due', 'note', 'created']],
  scores: ['Scores', ['time', 'login', 'name', 'group', 'unit', 'mode', 'score', 'total', 'pct', 'mistakes']]
};
var SESSION_DAYS = 180;
var MAX_FAILS = 10; // неудачных попыток входа за 15 минут

/* ---------- entry points ---------- */
function doGet() {
  return out({ ok: true, app: 'prepare1', v: 2 });
}

function doPost(e) {
  var req;
  try { req = JSON.parse(e.postData.contents); } catch (err) { return out({ ok: false, err: 'bad_request' }); }
  var lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    ensureSheets();
    return out(handle(req || {}));
  } catch (err) {
    return out({ ok: false, err: String(err && err.message || err) });
  } finally {
    lock.releaseLock();
  }
}

function setup() {
  ensureSheets();
  var u = rows('users').filter(function (r) { return r.role === 'teacher'; })[0];
  Logger.log('Учитель: логин ' + u.login + (u.code ? ', код первого входа ' + u.code : ' (уже активирован)'));
}

/* ---------- router ---------- */
function handle(q) {
  var a = q.action;
  if (a === 'login') return login(q);
  if (a === 'activate') return activate(q);
  var me = auth(q.token);
  if (!me) return { ok: false, err: 'auth' };
  if (a === 'me') return { ok: true, user: pub(me) };
  if (a === 'logout') { delWhere('sessions', function (r) { return r.token === String(q.token); }); return { ok: true }; }
  if (a === 'password') return changePassword(me, q);
  if (a === 'report') return report(me, q);
  if (a === 'myData') return myData(me);
  if (me.role !== 'teacher') return { ok: false, err: 'forbidden' };
  if (a === 'tData') return { ok: true, users: rows('users').map(pubT), tasks: rows('tasks').map(task), scores: rows('scores').map(score) };
  if (a === 'addUser') return addUser(q);
  if (a === 'editUser') return editUser(q);
  if (a === 'resetUser') return resetUser(q);
  if (a === 'delUser') return delUser(me, q);
  if (a === 'addTask') return addTask(q);
  if (a === 'delTask') { delWhere('tasks', function (r) { return r.id === String(q.id); }); return { ok: true }; }
  return { ok: false, err: 'unknown_action' };
}

/* ---------- auth ---------- */
function login(q) {
  var lg = normLogin(q.login);
  if (tooManyFails(lg)) return { ok: false, err: 'locked' };
  var u = findUser(lg);
  if (!u || !u.hash || hash(String(q.password || ''), u.salt) !== u.hash) { fail(lg); return { ok: false, err: 'bad_login' }; }
  return { ok: true, token: newSession(u.login), user: pub(u) };
}

function activate(q) {
  var lg = normLogin(q.login);
  if (tooManyFails(lg)) return { ok: false, err: 'locked' };
  var u = findUser(lg);
  if (!u || !u.code || String(u.code) !== String(q.code || '').trim()) { fail(lg); return { ok: false, err: 'bad_code' }; }
  var p = String(q.password || '');
  if (p.length < 6) return { ok: false, err: 'short_password' };
  var salt = Utilities.getUuid();
  update('users', u._row, { code: '', salt: salt, hash: hash(p, salt) });
  return { ok: true, token: newSession(u.login), user: pub(u) };
}

function changePassword(me, q) {
  if (hash(String(q.old || ''), me.salt) !== me.hash) return { ok: false, err: 'bad_login' };
  var p = String(q.password || '');
  if (p.length < 6) return { ok: false, err: 'short_password' };
  var salt = Utilities.getUuid();
  update('users', me._row, { salt: salt, hash: hash(p, salt) });
  return { ok: true };
}

function auth(token) {
  if (!token) return null;
  var s = rows('sessions').filter(function (r) { return r.token === String(token); })[0];
  if (!s) return null;
  if (new Date() - toDate(s.created) > SESSION_DAYS * 864e5) return null;
  var u = findUser(s.login);
  return u && u.hash ? u : null;
}

function newSession(lg) {
  var t = Utilities.getUuid() + Utilities.getUuid().replace(/-/g, '');
  append('sessions', { token: t, login: lg, created: new Date() });
  return t;
}

function tooManyFails(lg) { return +(CacheService.getScriptCache().get('f_' + lg) || 0) >= MAX_FAILS; }
function fail(lg) { var c = CacheService.getScriptCache(), k = 'f_' + lg; c.put(k, String(+(c.get(k) || 0) + 1), 900); }

function hash(p, salt) {
  var h = salt + '|' + p;
  for (var i = 0; i < 200; i++) {
    h = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, h + '|' + salt, Utilities.Charset.UTF_8)
      .map(function (b) { return ((b + 256) % 256).toString(16).replace(/^(.)$/, '0$1'); }).join('');
  }
  return 'h:' + h;
}

/* ---------- student / parent ---------- */
function report(me, q) {
  if (me.role !== 'student') return { ok: true, skipped: true };
  var items = (q.items || []).slice(0, 200);
  var have = {};
  rows('scores').forEach(function (r) { if (r.login === me.login) have[iso(r.time)] = 1; });
  items.forEach(function (it) {
    var tm = iso(it.time || new Date());
    if (have[tm]) return; // повтор той же отправки
    append('scores', {
      time: tm, login: me.login, name: me.name, group: me.group,
      unit: clean(it.unit, 20), mode: clean(it.mode, 20), score: +it.score || 0, total: +it.total || 0,
      pct: Math.max(0, Math.min(100, +it.pct || 0)), mistakes: clean(it.mistakes, 3000)
    });
  });
  return { ok: true };
}

function myData(me) {
  var users = rows('users'), tasks = rows('tasks').map(task), scores = rows('scores').map(score);
  if (me.role === 'student') {
    return { ok: true, user: pub(me), tasks: tasksFor(tasks, me), scores: scores.filter(function (s) { return s.login === me.login; }) };
  }
  if (me.role === 'parent') {
    var kids = splitList(me.children).map(function (lg) { return users.filter(function (u) { return u.login === lg && u.role === 'student'; })[0]; })
      .filter(Boolean).map(function (k) {
        return { login: k.login, name: k.name, group: k.group, tasks: tasksFor(tasks, k), scores: scores.filter(function (s) { return s.login === k.login; }) };
      });
    return { ok: true, user: pub(me), children: kids };
  }
  return { ok: true, user: pub(me) };
}

function tasksFor(tasks, st) {
  return tasks.filter(function (t) { return t.group === '*' || t.group === st.group || t.group === '@' + st.login; });
}

/* ---------- teacher ---------- */
function addUser(q) {
  var role = q.role === 'parent' ? 'parent' : q.role === 'teacher' ? 'teacher' : 'student';
  var name = clean(q.name, 80);
  if (!name) return { ok: false, err: 'need_name' };
  var group = role === 'student' ? clean(q.group, 30) : '';
  if (role === 'student' && !group) return { ok: false, err: 'need_group' };
  var lg = q.login ? normLogin(q.login) : autoLogin(name);
  if (!/^[a-z][a-z0-9._-]{2,29}$/.test(lg)) return { ok: false, err: 'bad_login_format' };
  if (findUser(lg)) return { ok: false, err: 'login_taken' };
  var children = role === 'parent' ? childList(q.children) : '';
  var code = newCode();
  append('users', { login: lg, role: role, name: name, group: group, children: children, code: code, salt: '', hash: '', created: new Date() });
  return { ok: true, user: pubT(findUser(lg)) };
}

function editUser(q) {
  var u = findUser(normLogin(q.login));
  if (!u) return { ok: false, err: 'not_found' };
  var ch = {};
  if (q.name != null && clean(q.name, 80)) ch.name = clean(q.name, 80);
  if (u.role === 'student' && q.group != null && clean(q.group, 30)) ch.group = clean(q.group, 30);
  if (u.role === 'parent' && q.children != null) ch.children = childList(q.children);
  update('users', u._row, ch);
  return { ok: true, user: pubT(findUser(u.login)) };
}

function resetUser(q) {
  var u = findUser(normLogin(q.login));
  if (!u) return { ok: false, err: 'not_found' };
  update('users', u._row, { code: newCode(), salt: '', hash: '' });
  delWhere('sessions', function (r) { return r.login === u.login; });
  return { ok: true, user: pubT(findUser(u.login)) };
}

function delUser(me, q) {
  var lg = normLogin(q.login);
  if (lg === me.login) return { ok: false, err: 'self' };
  delWhere('users', function (r) { return r.login === lg; });
  delWhere('sessions', function (r) { return r.login === lg; });
  return { ok: true };
}

function addTask(q) {
  var unit = clean(q.unit, 20);
  var modes = (q.modes || []).map(function (m) { return clean(m, 20); }).filter(Boolean);
  if (!/^[de]?[ur]\d+$/.test(unit) || !modes.length) return { ok: false, err: 'bad_task' };
  var group = clean(q.group, 40) || '*';
  var due = /^\d{4}-\d{2}-\d{2}$/.test(q.due || '') ? +String(q.due).replace(/-/g, '') : '';
  var t = { id: Utilities.getUuid().slice(0, 8), group: group, unit: unit, modes: modes.join(','), due: due, note: clean(q.note, 300), created: new Date() };
  append('tasks', t);
  return { ok: true, task: task(t) };
}

/* ---------- views ---------- */
function pub(u) {
  return { login: u.login, role: u.role, name: u.name, group: u.group, children: splitList(u.children) };
}
function pubT(u) {
  var p = pub(u); p.code = u.code ? String(u.code) : ''; p.active = !!u.hash; p.created = iso(u.created); return p;
}
function task(t) {
  var d = String(t.due || '');
  return { id: String(t.id), group: String(t.group), unit: String(t.unit), modes: splitList(t.modes),
    due: /^\d{8}$/.test(d) ? d.slice(0, 4) + '-' + d.slice(4, 6) + '-' + d.slice(6) : '', note: String(t.note || ''), created: iso(t.created) };
}
function score(s) {
  return { time: iso(s.time), login: s.login, name: s.name, group: s.group, unit: String(s.unit), mode: String(s.mode),
    score: +s.score, total: +s.total, pct: +s.pct, mistakes: String(s.mistakes || '') };
}

/* ---------- helpers ---------- */
function out(o) { return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON); }
function iso(v) { var d = toDate(v); return isNaN(d) ? String(v || '') : d.toISOString(); }
function isDate(v) { return Object.prototype.toString.call(v) === '[object Date]'; }
function toDate(v) { return isDate(v) ? v : new Date(String(v)); }
function clean(v, n) { return String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().replace(/^[=+\-@]+/, '').slice(0, n); }
function splitList(v) { return String(v || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean); }
function normLogin(v) { return String(v || '').trim().toLowerCase(); }
function newCode() { return String(100000 + Math.floor(Math.random() * 900000)); }
function findUser(lg) { lg = normLogin(lg); return rows('users').filter(function (r) { return r.login === lg; })[0] || null; }
function childList(v) {
  var all = rows('users');
  return (Array.isArray(v) ? v : splitList(v)).map(normLogin)
    .filter(function (lg) { return all.some(function (u) { return u.login === lg && u.role === 'student'; }); }).join(',');
}

var TR = { 'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ё': 'yo', 'ж': 'j', 'з': 'z', 'и': 'i', 'й': 'y', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n',
  'о': 'o', 'п': 'p', 'р': 'r', 'с': 's', 'т': 't', 'у': 'u', 'ф': 'f', 'х': 'x', 'ц': 'ts', 'ч': 'ch', 'ш': 'sh', 'щ': 'sh', 'ъ': '', 'ы': 'i', 'ь': '',
  'э': 'e', 'ю': 'yu', 'я': 'ya', 'ў': 'o', 'қ': 'q', 'ғ': 'g', 'ҳ': 'h' };
function autoLogin(name) {
  var base = String(name).toLowerCase().split(/\s+/)[0].split('').map(function (c) { return TR[c] != null ? TR[c] : c; }).join('').replace(/[^a-z0-9]/g, '');
  if (!/^[a-z]/.test(base)) base = 'user' + base;
  base = base.slice(0, 20);
  if (base.length < 3) base = (base + 'user').slice(0, 4);
  for (var i = 0; i < 500; i++) {
    var lg = base + (10 + Math.floor(Math.random() * 90));
    if (!findUser(lg)) return lg;
  }
  throw new Error('no_login');
}

/* ---------- sheet storage ---------- */
function sheet(k) { return SpreadsheetApp.getActiveSpreadsheet().getSheetByName(SH[k][0]); }

function ensureSheets() {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  Object.keys(SH).forEach(function (k) {
    if (!ss.getSheetByName(SH[k][0])) {
      var s = ss.insertSheet(SH[k][0]);
      s.appendRow(SH[k][1]);
      s.setFrozenRows(1);
    }
  });
  if (!rows('users').some(function (r) { return r.role === 'teacher'; })) {
    append('users', { login: 'teacher', role: 'teacher', name: 'Teacher', group: '', children: '', code: newCode(), salt: '', hash: '', created: new Date() });
  }
}

function rows(k) {
  var cols = SH[k][1], v = sheet(k).getDataRange().getValues();
  var res = [];
  for (var i = 1; i < v.length; i++) {
    var o = { _row: i + 1 };
    cols.forEach(function (c, j) {
      var x = v[i][j];
      o[c] = isDate(x) || typeof x === 'number' && (c === 'score' || c === 'total' || c === 'pct') ? x : String(x == null ? '' : x);
    });
    if (o[cols[0]] !== '') res.push(o);
  }
  return res;
}

function append(k, o) { sheet(k).appendRow(SH[k][1].map(function (c) { return o[c] == null ? '' : o[c]; })); }

function update(k, row, ch) {
  var s = sheet(k);
  SH[k][1].forEach(function (c, j) { if (c in ch) s.getRange(row, j + 1).setValue(ch[c]); });
}

function delWhere(k, f) {
  var s = sheet(k), list = rows(k).filter(f);
  for (var i = list.length - 1; i >= 0; i--) s.deleteRow(list[i]._row);
}
