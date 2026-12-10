/* 2027 Planning Board — 모든 데이터는 잠금 해제 시에만 복호화됩니다. */
(function () {
  'use strict';

  var AAD = new TextEncoder().encode('my-planning-board:v1');
  var CAL_AAD = new TextEncoder().encode('my-planning-board:cal:v1');
  var LS_KEY = 'piltong.planning.state.v3';
  var STAY_KEY = 'piltong.planning.stay.v1';        // 이 기기 자동 잠금 해제 열쇠
  var STAY_PREF_KEY = 'piltong.planning.stay.pref'; // 마지막으로 고른 체크 상태(기본은 체크)
  var errors = (window.__appErrors = window.__appErrors || []);
  window.addEventListener('error', function (e) { errors.push(String(e.message || e.error)); });
  window.addEventListener('unhandledrejection', function (e) {
    errors.push('promise: ' + ((e.reason && e.reason.message) || e.reason));
  });

  /* ───────────── utilities ───────────── */
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function pad(n) { return String(n).padStart(2, '0'); }
  function dateKey(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function addDays(d, n) { var x = new Date(d.getFullYear(), d.getMonth(), d.getDate()); x.setDate(x.getDate() + n); return x; }
  function mondayOf(d) { var x = new Date(d.getFullYear(), d.getMonth(), d.getDate()); var w = (x.getDay() + 6) % 7; x.setDate(x.getDate() - w); return x; }
  function isoWeek(d) {
    var t = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
    var day = t.getUTCDay() || 7;
    t.setUTCDate(t.getUTCDate() + 4 - day);
    var y0 = new Date(Date.UTC(t.getUTCFullYear(), 0, 1));
    return { year: t.getUTCFullYear(), week: Math.ceil((((t - y0) / 86400000) + 1) / 7) };
  }
  function weekKey(d) { var i = isoWeek(d); return i.year + '-W' + pad(i.week); }
  var WD = ['일', '월', '화', '수', '목', '금', '토'];
  function fmtDate(d) { return d.getFullYear() + '년 ' + (d.getMonth() + 1) + '월 ' + d.getDate() + '일 ' + WD[d.getDay()] + '요일'; }
  function fmtMD(d) { return (d.getMonth() + 1) + '.' + d.getDate(); }
  function won(n) { return (Math.round(Number(n) || 0)).toLocaleString('ko-KR') + '원'; }
  function comma(n) { return (Math.round(Number(n) || 0)).toLocaleString('ko-KR'); }
  function parseNum(s) { var v = Number(String(s).replace(/[^0-9.-]/g, '')); return isFinite(v) ? Math.round(v) : 0; }
  function uid() { return 'e' + Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-3); }
  function avg(nums) { if (!nums.length) return null; return Math.round(nums.reduce(function (a, b) { return a + b; }, 0) / nums.length); }

  function b64d(s) {
    var bin = atob(s), u = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    return u;
  }
  function b64e(buf) {
    var u = new Uint8Array(buf), s = '';
    for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
    return btoa(s);
  }

  /* ───────────── crypto + state ───────────── */
  var PLAN = null, KEY = null, STATE = null, SAVE_T = null, CALDATA = null;

  function deriveKey(pw, salt, iter, extractable) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, !!extractable, ['encrypt', 'decrypt']
        );
      });
  }
  function decryptPlan(key) {
    return crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64d(VAULT.iv), additionalData: AAD }, key, b64d(VAULT.ct)
    ).then(function (pt) {
      return { key: key, plan: JSON.parse(new TextDecoder().decode(pt)) };
    });
  }

  /* ── 이 기기에서 로그인 유지 ──
     공개 배포 파일(vault.js·cal.js)은 그대로 암호문이다. 여기 localStorage에는
     이 기기에서만 쓰는 복호화 열쇠(raw AES 키)와 검증용 메타(salt·iter)를 둔다.
     잠금 버튼이나 체크 해제 시 이 열쇠를 즉시 지운다. */
  function storeStayKey(key) {
    if (!key.extractable) return Promise.resolve();
    return crypto.subtle.exportKey('raw', key).then(function (raw) {
      try {
        localStorage.setItem(STAY_KEY, JSON.stringify({
          v: 1, k: b64e(raw), salt: VAULT.salt, iter: VAULT.iter, at: Date.now()
        }));
      } catch (e) { errors.push('stay-store: ' + e.message); }
    }).catch(function (e) { errors.push('stay-export: ' + e.message); });
  }
  function readStayKey() {
    try {
      var o = JSON.parse(localStorage.getItem(STAY_KEY) || 'null');
      if (!o || o.v !== 1 || !o.k) return null;
      return o;
    } catch (e) { return null; }
  }
  function clearStayKey() {
    try { localStorage.removeItem(STAY_KEY); } catch (e) { /* 저장소를 못 쓰는 브라우저 */ }
  }
  // 저장된 열쇠로 비밀번호 없이 연다. 열쇠가 지난 비밀번호·지난 salt로 만든 것이라
  // 복호화에 실패하면 그 열쇠를 지우고 잠금 화면을 그대로 둔다.
  function autoUnlock() {
    var saved = readStayKey();
    if (!saved) return Promise.resolve(false);
    if (saved.salt !== VAULT.salt || saved.iter !== VAULT.iter) {
      clearStayKey();
      return Promise.resolve(false);
    }
    return crypto.subtle.importKey('raw', b64d(saved.k), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
      .then(decryptPlan)
      .then(function (res) {
        return showApp(res.key, res.plan).then(function () { return true; });
      })
      .catch(function (e) {
        errors.push('stay-unlock: ' + (e && e.message));
        clearStayKey();
        return false;
      });
  }

  function openVault(pw, stay) {
    var salt = b64d(VAULT.salt);
    return deriveKey(pw, salt, VAULT.iter, !!stay).then(function (key) {
      return decryptPlan(key).then(function (res) {
        if (!stay) { clearStayKey(); return res; }
        return storeStayKey(key).then(function () { return res; });
      });
    });
  }

  /* Calendar payload (assets/cal.js) is encrypted with the same PIN and key. */
  function openCalendar(key) {
    if (!window.CAL || !window.CAL.ct) return Promise.resolve(null);
    try {
      return crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64d(window.CAL.iv), additionalData: CAL_AAD }, key, b64d(window.CAL.ct)
      ).then(function (pt) {
        return JSON.parse(new TextDecoder().decode(pt));
      }).catch(function () { return null; });
    } catch (e) {
      return Promise.resolve(null);
    }
  }

  function freshState() {
    return {
      v: 3,
      years: [PLAN.yearly.year],
      areas: {},
      months: {}, weeks: {}, days: {},
      dreams: { done: {}, text: {}, hidden: {}, extra: {} },
      finance: {},
      content: { done: {}, text: {}, hidden: {}, extra: {}, rtext: {}, rhours: {} },
      perf: { done: {}, text: {}, extra: {}, hidden: {}, hours: {}, weekLimit: 40 },
      customGoals: [],
      lifeLinks: {},
      life: null,
      calAreaOverrides: {},
      updatedAt: null
    };
  }
  function normalize(s) {
    s = (s && typeof s === 'object') ? s : {};
    s.v = 3;
    var base = PLAN.yearly.year;

    s.years = (Array.isArray(s.years) ? s.years : []).map(Number).filter(function (y) { return y > 1900; });
    if (!s.years.length) s.years = [base];
    if (s.years.indexOf(base) < 0) s.years.unshift(base);
    s.years.sort(function (a, b) { return a - b; });

    s.areas = s.areas || {};
    var areaKeys = Object.keys(s.areas);
    var looksYearly = areaKeys.some(function (k) { return /^\d{4}$/.test(k); });
    if (!looksYearly && areaKeys.length) {
      var oldAreas = s.areas;
      s.areas = {}; s.areas[base] = oldAreas;
    }
    s.years.forEach(function (y) { if (!s.areas[y]) s.areas[y] = {}; });

    s.months = s.months || {};
    s.weeks = s.weeks || {};
    s.days = s.days || {};
    s.dreams = s.dreams || {};
    s.dreams.done = s.dreams.done || {};
    s.dreams.text = s.dreams.text || {};
    s.dreams.hidden = s.dreams.hidden || {};
    s.dreams.extra = s.dreams.extra || {};
    s.finance = s.finance || {};
    // 콘텐츠 발행 체크리스트: 예전 저장 기록에는 이 칸이 없으므로 여기서 더해 준다.
    // 지운 기본 항목은 hidden 에 남겨 두어 다시 살아나지 않게 한다.
    s.content = (s.content && typeof s.content === 'object') ? s.content : {};
    ['done', 'text', 'hidden', 'extra', 'rtext', 'rhours'].forEach(function (k) {
      if (!s.content[k] || typeof s.content[k] !== 'object') s.content[k] = {};
    });
    s.perf = s.perf || {};
    s.perf.done = s.perf.done || {};
    s.perf.text = s.perf.text || {};
    s.perf.extra = s.perf.extra || {};
    s.perf.hidden = s.perf.hidden || {};
    s.perf.hours = (s.perf.hours && typeof s.perf.hours === 'object') ? s.perf.hours : {};
    if (typeof s.perf.weekLimit !== 'number' || s.perf.weekLimit < 0) s.perf.weekLimit = 40;
    s.customGoals = Array.isArray(s.customGoals) ? s.customGoals : [];
    s.lifeLinks = s.lifeLinks || {};
    // 캘린더 일정 영역 직접 지정 — 사용자가 배지에서 고른 값은 자동 분류보다 우선하고
    // 재동기화·새로고침 뒤에도 그대로 남는다. (키: 이벤트 id + 날짜/시각/제목 지문)
    s.calAreaOverrides = (s.calAreaOverrides && typeof s.calAreaOverrides === 'object' && !Array.isArray(s.calAreaOverrides))
      ? s.calAreaOverrides : {};
    s.life = seedLifeIfNeeded(s.life);
    s.northStar = typeof s.northStar === 'string' ? s.northStar : '';
    return s;
  }

  function loadState() {
    var raw = null;
    try { raw = localStorage.getItem(LS_KEY); } catch (e) {
      return Promise.resolve({ state: freshState(), warn: '이 브라우저에서는 자동 저장을 쓸 수 없습니다. 백업 파일로 보관해 주세요.' });
    }
    if (!raw) return Promise.resolve({ state: freshState(), warn: null });
    try {
      var o = JSON.parse(raw);
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(o.iv), additionalData: AAD }, KEY, b64d(o.ct))
        .then(function (pt) { return { state: normalize(JSON.parse(new TextDecoder().decode(pt))), warn: null }; })
        .catch(function () { return { state: freshState(), warn: '이 기기의 저장 기록을 읽지 못해 새로 시작합니다.' }; });
    } catch (e) {
      return Promise.resolve({ state: freshState(), warn: null });
    }
  }

  function saveState(now) {
    if (!KEY || !STATE) return Promise.resolve();
    STATE.updatedAt = new Date().toISOString();
    clearTimeout(SAVE_T);
    var run = function () {
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var json = JSON.stringify(STATE);
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: AAD }, KEY, new TextEncoder().encode(json))
        .then(function (ct) {
          try {
            localStorage.setItem(LS_KEY, JSON.stringify({ v: 3, iv: b64e(iv), ct: b64e(ct), at: Date.now() }));
            markSaved();
          } catch (e) {
            errors.push('save-store: ' + e.message);
            markSaveBlocked();
          }
        })
        .catch(function (e) { errors.push('save: ' + e.message); });
    };
    if (now) return run();
    SAVE_T = setTimeout(run, 320);
    return Promise.resolve();
  }

  function markSaved() {
    var el = $('#saveState');
    if (!el) return;
    var d = new Date();
    el.textContent = '저장됨 ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    el.classList.add('live');
    setTimeout(function () { el && el.classList.remove('live'); }, 1200);
  }
  function markSaveBlocked() {
    var el = $('#saveState');
    if (el) { el.textContent = '저장 불가'; el.classList.add('live'); }
  }

  var toastT = null;
  function toast(msg) {
    var el = $('#toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(function () { el.classList.remove('show'); }, 2200);
  }

  /* ───────────── domain: weeks, months, days ───────────── */
  function weeksOfYear(year) {
    var start = mondayOf(new Date(year, 0, 1));
    var end = mondayOf(new Date(year, 11, 31));
    var out = [], d = new Date(start), n = 1;
    while (d <= end) {
      var e = addDays(d, 6);
      out.push({ key: weekKey(d), start: new Date(d), end: e, no: n, iso: isoWeek(d) });
      d = addDays(d, 7); n++;
    }
    return out;
  }
  var WEEKS_CACHE = {};
  function weekList(year) { if (!WEEKS_CACHE[year]) WEEKS_CACHE[year] = weeksOfYear(year); return WEEKS_CACHE[year]; }

  function seedGoals() {
    var defs = PLAN.yearly.monthDefaults || [{ text: '', link: '' }, { text: '', link: '' }, { text: '', link: '' }];
    return defs.map(function (x) { return { text: x.text || '', link: x.link || '' }; });
  }
  function monthGoalObj(md, i) {
    var g = md.goals[i];
    if (typeof g === 'string') { g = { text: g, link: '' }; md.goals[i] = g; }
    if (!g || typeof g !== 'object') { g = { text: '', link: '' }; md.goals[i] = g; }
    if (typeof g.text !== 'string') g.text = '';
    if (typeof g.link !== 'string') g.link = '';
    return g;
  }
  function monthData(key) {
    if (!STATE.months[key]) STATE.months[key] = { goals: seedGoals(), items: seedMonth(key), memo: '' };
    var m = STATE.months[key];
    if (!Array.isArray(m.goals) || !m.goals.length) m.goals = seedGoals();
    m.goals.forEach(function (g, i) { monthGoalObj(m, i); });
    if (!m.items) m.items = [];
    if (typeof m.memo !== 'string') m.memo = '';
    return m;
  }
  function seedMonth(key) {
    var y = Number(key.slice(0, 4)), m = Number(key.slice(5, 7));
    var c = PLAN.yearly.cadence, items = [];
    (c.monthly || []).forEach(function (it, i) {
      items.push({ id: 'seed-m-' + i, text: it.text, area: it.area, done: false });
    });
    if ((c.quarterMonths || []).indexOf(m) >= 0) {
      (c.quarterly || []).forEach(function (it, i) {
        items.push({ id: 'seed-q-' + i, text: it.text, area: it.area, done: false });
      });
    }
    if (y === PLAN.yearly.year) {
      var hy = (c.halfYear || {})[String(m)];
      if (hy) hy.forEach(function (it, i) {
        items.push({ id: 'seed-h-' + i, text: it.text, area: it.area, done: false });
      });
    }
    return items;
  }

  function weekData(key) {
    if (!STATE.weeks[key]) STATE.weeks[key] = { core: [{ text: '', done: false }, { text: '', done: false }, { text: '', done: false }], check: { done: false, note: '' } };
    var w = STATE.weeks[key];
    if (!w.core || w.core.length !== 3) {
      w.core = [0, 1, 2].map(function (i) { return (w.core && w.core[i]) || { text: '', done: false }; });
    }
    if (!w.check) w.check = { done: false, note: '' };
    if (typeof w.check.note !== 'string') w.check.note = '';
    return w;
  }
  function dayData(key) {
    if (!STATE.days[key]) STATE.days[key] = { tasks: [], memo: '' };
    var d = STATE.days[key];
    if (!d.tasks) d.tasks = [];
    if (typeof d.memo !== 'string') d.memo = '';
    return d;
  }

  /* ───────────── domain: content publishing (채널 + 키워드 한 줄) ─────────────
     기본 항목은 PLAN.content 에 있고, 체크·문구·지움은 STATE.content 에만 둔다.
     기본 항목을 지우면 hidden 에 표시해 다시 나타나지 않게 한다. */
  function contentPlan() { return (PLAN && PLAN.content) || {}; }
  function contentChannel(ch) {
    var c = (contentPlan().channels || {})[ch];
    return c || { icon: '📣', name: '콘텐츠' };
  }
  function contentTag(ch) { var c = contentChannel(ch); return c.icon + ' ' + c.name; }
  function contentStore() {
    if (!STATE.content || typeof STATE.content !== 'object') STATE.content = {};
    var c = STATE.content;
    ['done', 'text', 'hidden', 'extra', 'rtext'].forEach(function (k) {
      if (!c[k] || typeof c[k] !== 'object') c[k] = {};
    });
    return c;
  }
  function contentDone(id) { return !!contentStore().done[id]; }
  function contentDayItems(dayKey) {
    var st = contentStore();
    var base = ((contentPlan().days || {})[dayKey] || []).filter(function (it) {
      return !st.hidden[it.id];
    }).map(function (it) {
      var over = st.text[it.id];
      return { id: it.id, ch: it.ch, text: (typeof over === 'string' && over) ? over : it.text, base: true };
    });
    var extra = (st.extra[dayKey] || []).map(function (it) {
      return { id: it.id, ch: it.ch, text: it.text, base: false };
    });
    return base.concat(extra);
  }
  function contentRoutine(wk) {
    var st = contentStore();
    return (contentPlan().weekRoutine || []).map(function (it) {
      var k = wk + '|' + it.id;
      return {
        id: it.id, ch: it.ch, hint: it.hint || '',
        text: typeof st.rtext[k] === 'string' ? st.rtext[k] : (it.text || ''),
        hours: typeof st.rhours[k] === 'number' ? st.rhours[k] : (Number(it.hours) || 0),
        done: !!st.done[k]
      };
    });
  }
  function contentWeekItems(ws) {
    var out = [];
    for (var i = 0; i < 7; i++) {
      var d = addDays(ws, i);
      out.push({ date: d, key: dateKey(d), items: contentDayItems(dateKey(d)) });
    }
    return out;
  }
  function contentRate(ws) {
    var done = 0, total = 0;
    contentWeekItems(ws).forEach(function (x) {
      x.items.forEach(function (it) { total++; if (contentDone(it.id)) done++; });
    });
    contentRoutine(weekKey(ws)).forEach(function (it) { total++; if (it.done) done++; });
    return { done: done, total: total, pct: total ? Math.round(done / total * 100) : 0 };
  }
  function contentChannelOptions(sel) {
    var chs = contentPlan().channels || {};
    return Object.keys(chs).map(function (k) {
      return '<option value="' + esc(k) + '"' + (k === sel ? ' selected' : '') + '>' +
        esc(chs[k].icon + ' ' + chs[k].name) + '</option>';
    }).join('');
  }

  /* ───────────── domain: years, areas ───────────── */
  function areaStore(year) {
    if (!STATE.areas[year]) STATE.areas[year] = {};
    return STATE.areas[year];
  }
  function areaState(id, year) {
    var store = areaStore(year || view.year);
    if (!store[id]) store[id] = { done: {}, text: {}, memo: '', extra: [] };
    var a = store[id];
    a.done = a.done || {}; a.extra = a.extra || []; a.text = a.text || {};
    if (typeof a.memo !== 'string') a.memo = '';
    return a;
  }
  function areaActions(a, year) {
    var st = areaState(a.id, year);
    var list = [];
    (a.actions || []).forEach(function (t, i) {
      var id = a.id + ':a:' + i;
      list.push({ id: id, text: st.text[id] || t, half: false });
    });
    if (a.second && a.second.actions) a.second.actions.forEach(function (t, i) {
      var id = a.id + ':b:' + i;
      list.push({ id: id, text: st.text[id] || t, half: true });
    });
    st.extra.forEach(function (x) { list.push({ id: x.id, text: x.text, extra: true }); });
    return list;
  }
  function yearProgress(year) {
    var done = 0, total = 0;
    PLAN.yearly.areas.forEach(function (a) {
      var st = areaState(a.id, year);
      areaActions(a, year).forEach(function (it) { total++; if (st.done[it.id]) done++; });
    });
    return { done: done, total: total, pct: total ? Math.round(done / total * 100) : 0 };
  }

  /* ───────────── domain: goals + performance ───────────── */
  function allGoals() { return PLAN.yearly.goals.concat(STATE.customGoals || []); }
  function goalById(id) {
    var list = allGoals();
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  function goalTodos(g) {
    var list = (g.todos || []).map(function (t) {
      return { id: t.id, text: STATE.perf.text[g.id + '|' + t.id] || t.text, cycle: t.cycle, hours: perfHours(g.id, t), base: true };
    }).filter(function (t) { return !STATE.perf.hidden[g.id + '|' + t.id]; });
    (STATE.perf.extra[g.id] || []).forEach(function (t) {
      list.push({ id: t.id, text: t.text, cycle: t.cycle, hours: Number(t.hours) || 0, base: false });
    });
    return list;
  }
  // 할 일 1회에 드는 예상 시간(시간 단위). 기본값은 plan.json 의 hours, 고친 값은 STATE.perf.hours.
  function perfHours(gid, t) {
    var o = STATE.perf.hours && STATE.perf.hours[gid + '|' + t.id];
    if (typeof o === 'number') return o;
    return Number(t.hours) || 0;
  }
  function fmtHours(h) {
    var n = Math.round((Number(h) || 0) * 100) / 100;
    return n % 1 ? String(n) : String(n);
  }
  function weekLimitHours() {
    var v = STATE.perf && STATE.perf.weekLimit;
    return typeof v === 'number' && v >= 0 ? v : 40;
  }
  // 주간 반복 To-Do + 이번 주 콘텐츠 루틴의 예상 시간을 모아 큰 것부터 정렬합니다.
  function weekLoadList() {
    var out = [];
    allGoals().forEach(function (g) {
      goalTodos(g).forEach(function (t) {
        if (t.cycle === 'week' && t.hours > 0) out.push({ label: t.text, hours: t.hours });
      });
    });
    contentRoutine(weekKey(new Date())).forEach(function (it) {
      if (it.hours > 0) out.push({ label: contentTag(it.ch) + (it.text ? ' · ' + it.text : ''), hours: it.hours });
    });
    return out.sort(function (a, b) { return b.hours - a.hours; });
  }
  function weekLoadHours(list) {
    var l = list || weekLoadList();
    return Math.round(l.reduce(function (a, x) { return a + x.hours; }, 0) * 10) / 10;
  }
  function perfKey(gid, period, tid) { return gid + '|' + period + '|' + tid; }
  function perfDone(gid, period, tid) { return !!STATE.perf.done[perfKey(gid, period, tid)]; }
  function perfSet(gid, period, tid, on) {
    var k = perfKey(gid, period, tid);
    if (on) STATE.perf.done[k] = true; else delete STATE.perf.done[k];
  }
  function weekScope(date) { return { type: 'week', key: weekKey(date) }; }
  function monthScope(key) {
    var y = Number(key.slice(0, 4)), m = Number(key.slice(5, 7));
    var first = new Date(y, m - 1, 1), last = new Date(y, m, 0);
    var weeks = [], d = mondayOf(first);
    while (d <= last) { weeks.push(weekKey(d)); d = addDays(d, 7); }
    return { type: 'month', key: key, weeks: weeks };
  }
  function yearScope(year) {
    var months = [];
    for (var m = 1; m <= 12; m++) months.push(year + '-' + pad(m));
    return { type: 'year', key: String(year), weeks: weekList(year).map(function (w) { return w.key; }), months: months };
  }
  function perfInstances(g, scope) {
    var out = [];
    goalTodos(g).forEach(function (t) {
      if (t.cycle === 'week') {
        if (scope.type === 'week') out.push({ t: t, period: scope.key, cycle: 'week' });
        else (scope.weeks || []).forEach(function (wk) { out.push({ t: t, period: wk, cycle: 'week', inMonth: true }); });
      } else if (scope.type === 'month') {
        out.push({ t: t, period: scope.key, cycle: 'month' });
      } else if (scope.type === 'year') {
        (scope.months || []).forEach(function (mk) { out.push({ t: t, period: mk, cycle: 'month', inMonth: true }); });
      }
    });
    return out;
  }
  function perfRate(g, scope) {
    var inst = perfInstances(g, scope);
    var d = inst.filter(function (i) { return perfDone(g.id, i.period, i.t.id); }).length;
    return { done: d, total: inst.length, pct: inst.length ? Math.round(d / inst.length * 100) : 0 };
  }
  function perfAll(scope) {
    var d = 0, t = 0;
    allGoals().forEach(function (g) { var r = perfRate(g, scope); d += r.done; t += r.total; });
    return { done: d, total: t, pct: t ? Math.round(d / t * 100) : 0 };
  }
  function perfRowsHTML(g, scope, onlyCycle) {
    var inst = perfInstances(g, scope).filter(function (i) { return !i.inMonth; });
    if (onlyCycle) inst = inst.filter(function (i) { return i.cycle === onlyCycle; });
    if (!inst.length) return '<p class="empty">항목이 없습니다. ＋로 더해 보세요.</p>';
    return '<div class="list">' + inst.map(function (i) {
      var done = perfDone(g.id, i.period, i.t.id);
      return [
        '<div class="row-item ' + (done ? 'done' : '') + '">',
        '  <input type="checkbox" data-act="perf-toggle" data-goal="' + g.id + '" data-todo="' + i.t.id + '" data-period="' + i.period + '" data-cycle="' + i.cycle + '" ' + (done ? 'checked' : '') + '>',
        '  <span class="txt" contenteditable="true" data-act="perf-text" data-goal="' + g.id + '" data-todo="' + i.t.id + '" data-base="' + (i.t.base ? 1 : 0) + '">' + esc(i.t.text) + '</span>',
        '  <span class="tag">' + (i.cycle === 'week' ? '주' : '월') + '</span>',
        '  <label class="hrs" title="한 번에 드는 예상 시간"><input type="number" min="0" step="0.25" inputmode="decimal" data-act="perf-hours" data-goal="' + g.id + '" data-todo="' + i.t.id + '" data-base="' + (i.t.base ? 1 : 0) + '" value="' + fmtHours(i.t.hours) + '"><span>h</span></label>',
        i.t.base ? '' : '  <button class="del" data-act="perf-del" data-goal="' + g.id + '" data-todo="' + i.t.id + '" aria-label="삭제">×</button>',
        '</div>'
      ].join('');
    }).join('') + '</div>';
  }
  function perfGoalCardHTML(g, rowsScope, rateScope) {
    var r = perfRate(g, rateScope || rowsScope);
    var inst = perfInstances(g, rowsScope);
    var weekly = inst.filter(function (i) { return i.inMonth; });
    var weeklyDone = weekly.filter(function (i) { return perfDone(g.id, i.period, i.t.id); }).length;
    var extra = rowsScope.type === 'month' && weekly.length ? '<div class="gp-week">주간 항목 ' + weeklyDone + ' / ' + weekly.length + ' 완료</div>' : '';
    var parent = goalParentLabel(g);
    return [
      '<article class="card perf-goal" style="' + areaVarsByName(g.area) + '">',
      '  <div class="gp-head"><h3>' + esc(g.label) + '</h3><span class="pct">' + r.pct + '<small>%</small></span></div>',
      '  <div class="gp-sub">' + esc(g.sub || '') + (g.area ? ' · ' + esc(g.area) : '') + '</div>',
      parent ? '  <div class="gp-parent">↳ ' + esc(parent) + '</div>' : '',
      '  <div class="bar"><i style="width:' + r.pct + '%"></i></div>',
      extra,
      '  <div class="label" style="margin-top:12px">' + (rowsScope.type === 'week' ? '이 주 할 일' : '이 달 할 일') + '</div>',
      perfRowsHTML(g, rowsScope, rowsScope.type === 'month' ? 'month' : null),
      '  <div class="perf-add">' +
        '<button class="dadd" data-act="perf-add" data-goal="' + g.id + '" data-cycle="week">＋ 주간</button>' +
        '<button class="dadd" data-act="perf-add" data-goal="' + g.id + '" data-cycle="month">＋ 월간</button>' +
        '<button class="dadd" data-act="goal-to-month" data-goal="' + g.id + '">→ 이 달 목표</button>' +
      '</div>',
      '</article>'
    ].join('\n');
  }
  function goalParentLabel(g) {
    var out = '';
    lifeEachItem(function (it, r, d) {
      if (!out && lifeLinksFor(it.id).indexOf(g.id) >= 0) out = d.title + ' · ' + it.text;
    });
    return out;
  }
  function currentMonthKey() { var n = new Date(); return n.getFullYear() + '-' + pad(n.getMonth() + 1); }

  /* ───────────── domain: life roadmap (editable) ─────────────
     PLAN.life.decades 는 처음 한 번만 STATE.life.decades 로 옮겨 심고(seed),
     그 뒤로는 STATE 안의 나무가 원본입니다. 기본 항목은 lifeItemId(d, ri, ii)
     그대로의 ID를 가지므로 예전에 저장된 lifeLinks 와 그대로 맞물립니다. */
  function lifeGhost(title) { var m = String(title || '').match(/\d+/); return m ? m[0] : ''; }

  function seedLifeIfNeeded(prev) {
    prev = (prev && typeof prev === 'object') ? prev : {};
    var trash = Array.isArray(prev.trash) ? prev.trash : [];
    if (prev.seeded && Array.isArray(prev.decades)) { prev.trash = trash; return prev; }
    var src = (PLAN && PLAN.life && PLAN.life.decades) || [];
    var decades = src.map(function (d, di) {
      var id = d.id || ('d' + (di + 1) * 10);
      return {
        id: id, title: d.title || '', range: d.range || '', head: d.head || '', base: true,
        rows: (d.rows || []).map(function (r, ri) {
          return {
            label: r.label || '',
            items: (r.items || []).map(function (text, ii) {
              return { id: lifeItemId({ id: id }, ri, ii), text: String(text) };
            })
          };
        })
      };
    });
    return { seeded: true, decades: decades, trash: trash };
  }

  function lifeData() {
    var L = seedLifeIfNeeded(STATE.life);
    STATE.life = L;
    if (!Array.isArray(L.decades)) L.decades = [];
    if (!Array.isArray(L.trash)) L.trash = [];
    L.decades.forEach(function (d) {
      if (!d.id) d.id = 'ld' + uid();
      if (!Array.isArray(d.rows)) d.rows = [];
      if (typeof d.title !== 'string') d.title = '';
      if (typeof d.range !== 'string') d.range = '';
      if (typeof d.head !== 'string') d.head = '';
      d.rows.forEach(function (r) {
        if (typeof r.label !== 'string') r.label = '';
        if (!Array.isArray(r.items)) r.items = [];
        r.items.forEach(function (it) {
          if (!it.id) it.id = 'li' + uid();
          if (typeof it.text !== 'string') it.text = '';
        });
      });
    });
    return L;
  }
  function lifeDecades() { return lifeData().decades; }
  function lifeDecadeById(id) {
    var list = lifeDecades();
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  function lifeEachItem(fn) {
    lifeDecades().forEach(function (d) {
      d.rows.forEach(function (r) { r.items.forEach(function (it) { fn(it, r, d); }); });
    });
  }
  function lifeFindItem(id) {
    var hit = null;
    lifeEachItem(function (it, r, d) { if (!hit && it.id === id) hit = { item: it, row: r, decade: d }; });
    return hit;
  }
  function lifeCurrentDecadeId() {
    var list = lifeDecades();
    if (!list.length) return 'all';
    var y = new Date().getFullYear();
    for (var i = 0; i < list.length; i++) {
      var m = String(list[i].range || '').match(/(\d{4})\s*[~\-–]\s*(\d{4})/);
      if (m && y >= Number(m[1]) && y <= Number(m[2])) return list[i].id;
    }
    return list[0].id;
  }
  function lifeSelected() {
    var L = lifeData();
    var sel = view.lifeSel || L.sel || lifeCurrentDecadeId();
    if (sel !== 'all' && !lifeDecadeById(sel)) sel = lifeCurrentDecadeId();
    return sel;
  }
  function lifePillHTML() {
    var decs = lifeDecades();
    var sel = lifeSelected();
    var pill = function (id, label, extra) {
      return '<button class="lifetab' + (id === sel ? ' on' : '') + (extra ? ' ' + extra : '') +
        '" data-act="life-pick" data-dec="' + esc(id) + '" role="tab" aria-selected="' + (id === sel) + '">' + esc(label) + '</button>';
    };
    return [
      '<div class="lifetabs" role="tablist" aria-label="연령대 선택">',
      decs.map(function (d) { return pill(d.id, d.title || '연령대'); }).join(''),
      pill('all', '전체'),
      '<button class="lifetab add" data-act="life-dec-add" title="새 연령대 추가">＋ 연령대</button>',
      '</div>'
    ].join('');
  }

  /* ───────────── domain: life links ───────────── */
  function lifeItemId(d, ri, ii) { return d.id + ':' + ri + ':' + ii; }
  function lifeLinksFor(id) {
    var base = (PLAN.lifeLinks && PLAN.lifeLinks[id]) || [];
    var extra = STATE.lifeLinks[id] || [];
    var out = base.slice();
    extra.forEach(function (x) { if (out.indexOf(x) < 0) out.push(x); });
    return out;
  }
  function lifeItemRate(id) {
    var goals = lifeLinksFor(id).map(goalById).filter(Boolean);
    if (!goals.length) return null;
    return avg(goals.map(function (g) { return perfRate(g, monthScope(currentMonthKey())).pct; }));
  }
  function lifeItemColor(id) {
    var goals = lifeLinksFor(id).map(goalById).filter(Boolean);
    return goals.length ? areaColorByName(goals[0].area) : null;
  }

  /* ───────────── domain: finance ───────────── */
  function finMonth(key) {
    if (!STATE.finance[key]) STATE.finance[key] = { entries: [], hours: 0 };
    var m = STATE.finance[key];
    if (!m.entries) m.entries = [];
    if (typeof m.hours !== 'number') m.hours = 0;
    return m;
  }
  function finPeek(key) { return STATE.finance[key] || { entries: [], hours: 0 }; }
  function computeTotals(entries) {
    var t = { income: 0, expense: 0, saving: 0, biz: 0, net: 0, cats: { income: {}, expense: {}, saving: {} } };
    var bizCats = {};
    (PLAN.finance.categories.expense || []).forEach(function (c) { if (c.biz) bizCats[c.name] = true; });
    entries.forEach(function (e) {
      var amt = Number(e.amount) || 0;
      if (e.type === 'income') { t.income += amt; t.cats.income[e.category] = (t.cats.income[e.category] || 0) + amt; }
      else if (e.type === 'expense') {
        t.expense += amt; t.cats.expense[e.category] = (t.cats.expense[e.category] || 0) + amt;
        if (bizCats[e.category]) t.biz += amt;
      } else {
        t.saving += amt; t.cats.saving[e.category] = (t.cats.saving[e.category] || 0) + amt;
      }
    });
    t.net = t.income - t.expense;
    return t;
  }
  function yearFin(year) {
    var t = { income: 0, expense: 0, saving: 0, biz: 0, net: 0, hours: 0, cats: { income: {}, expense: {}, saving: {} } };
    Object.keys(STATE.finance).forEach(function (k) {
      if (k.slice(0, 4) !== String(year)) return;
      var m = STATE.finance[k] || {};
      var x = computeTotals(m.entries || []);
      t.income += x.income; t.expense += x.expense; t.saving += x.saving; t.biz += x.biz; t.net += x.net;
      t.hours += Number(m.hours) || 0;
      ['income', 'expense', 'saving'].forEach(function (g) {
        Object.keys(x.cats[g]).forEach(function (c) { t.cats[g][c] = (t.cats[g][c] || 0) + x.cats[g][c]; });
      });
    });
    return t;
  }

  /* ───────────── domain: Google Calendar (synced) ───────────── */
  function calEvents() { return (CALDATA && Array.isArray(CALDATA.events)) ? CALDATA.events : []; }
  function calOnDate(key) {
    return calEvents().filter(function (e) {
      return e.start <= key && key < (e.end || e.start);
    }).sort(function (a, b) {
      var at = a.startTime || '', bt = b.startTime || '';
      if (at === bt) return 0;
      return at < bt ? -1 : 1;
    });
  }
  function calAreaInfo(id) {
    var list = PLAN.yearly.areas || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  /* ── 일정 영역 직접 지정 ──
     자동 분류(e.area)는 그대로 두고, 사용자가 배지에서 고른 영역만
     STATE.calAreaOverrides 에 남긴다. 키는 이벤트 id(구글 캘린더 id라 재동기화해도 같다)와
     '날짜|시각|제목' 지문을 함께 써서, 일정이 지워졌다 다시 만들어져 id가 바뀌어도 살아남는다. */
  function calSig(e) { return [e.start || '', e.startTime || '', e.title || ''].join('|'); }
  function calOverrides() {
    if (!STATE.calAreaOverrides || typeof STATE.calAreaOverrides !== 'object' || Array.isArray(STATE.calAreaOverrides)) {
      STATE.calAreaOverrides = {};
    }
    return STATE.calAreaOverrides;
  }
  function calAreaOf(e) {
    var ov = calOverrides();
    var byId = e.id ? ov[e.id] : '';
    if (byId && calAreaInfo(byId)) return byId;
    var bySig = ov[calSig(e)];
    if (bySig && calAreaInfo(bySig)) return bySig;
    return e.area;
  }
  function calAreaLabel(id) {
    var a = calAreaInfo(id);
    return a ? (String(a.name).split(' / ')[0]) : '일정';
  }
  function calAreaOptions(sel) {
    var opts = (PLAN.yearly.areas || []).map(function (a) {
      return '<option value="' + esc(a.id) + '"' + (a.id === sel ? ' selected' : '') + '>' +
        esc((a.icon ? a.icon + ' ' : '') + String(a.name).split(' / ')[0]) + '</option>';
    }).join('');
    if (!calAreaInfo(sel)) opts = '<option value="" selected>일정</option>' + opts;
    return opts;
  }
  // 배지·왼쪽 컬러 바를 다시 그리지 않고 그 자리에서 바로 바꾼다(포커스 유지).
  function calPaintArea(evId, areaId) {
    var c = areaId ? areaColor(areaId) : null;
    $$('select[data-act="cal-area"]').forEach(function (sel) {
      if (sel.getAttribute('data-ev') !== evId) return;
      var row = sel.closest('.cal-row');
      if (row && c) row.setAttribute('style', areaVars(c));
      sel.value = areaId || '';
      sel.title = '영역 바꾸기 — ' + calAreaLabel(areaId);
    });
  }
  function calSetArea(evId, dayKey, areaId) {
    var ev = null;
    calEvents().forEach(function (e) { if (!ev && e.id === evId) ev = e; });
    if (!ev) return;
    var ov = calOverrides();
    if (areaId && calAreaInfo(areaId) && areaId !== ev.area) {
      ov[ev.id] = areaId;
      ov[calSig(ev)] = areaId;
    } else {
      // 자동 분류와 같아지면 지정을 지워 둔다(나중에 분류 규칙이 바뀌면 다시 자동으로 따른다).
      delete ov[ev.id];
      delete ov[calSig(ev)];
      areaId = calAreaOf(ev);
    }
    var dd = STATE.days[dayKey];
    var touched = false;
    if (dd && dd.tasks) {
      var tx = calTaskText(ev), name = calAreaInfo(areaId) ? calAreaInfo(areaId).name : '';
      dd.tasks.forEach(function (t) {
        if (t.from === 'cal' && t.text === tx && t.area !== name) { t.area = name; touched = true; }
      });
    }
    // 바로 저장한다 — 배지를 바꾸고 곸 기기를 닫아도 고른 영역이 남도록.
    saveState(true);
    // 이미 그 날 할 일로 담아 둔 항목이 있으면 목록의 영역 태그까지 다시 그린다.
    if (touched) refreshPerf(); else calPaintArea(evId, areaId);
    toast('일정 영역을 바꿨습니다 — ' + calAreaLabel(areaId));
  }
  /* ── 영역 컬러: 일/직업 노랑 · 가정/재정 핑크 · 자기개발 파랑 · 건강 초록 · 봉사/신앙 보라 · 영적 청록 ── */
  var AREA_FALLBACK = { main: '#C8A24A', bg: '#F3E9D2', text: '#8F6B2C' };
  function areaColor(id) {
    var list = PLAN.yearly.areas || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i].color || AREA_FALLBACK;
    return AREA_FALLBACK;
  }
  function areaColorByName(name) {
    if (!name) return null;
    var list = PLAN.yearly.areas || [];
    var n = String(name).replace(/\s/g, '');
    for (var i = 0; i < list.length; i++) {
      var an = String(list[i].name || '').replace(/\s/g, '');
      if (an && (an === n || an.indexOf(n) >= 0 || n.indexOf(an) >= 0)) return areaColor(list[i].id);
    }
    return null;
  }
  function areaVars(c) {
    if (!c) c = AREA_FALLBACK;
    return '--ac:' + c.main + ';--acbg:' + c.bg + ';--actx:' + c.text;
  }
  function areaVarsByName(name) { return areaVars(areaColorByName(name)); }
  function areaTagHTML(name) {
    if (!name) return '';
    return '<span class="atag" style="background:' + esc(areaColorByName(name).bg) + ';color:' + esc(areaColorByName(name).text) + '">' + esc(name) + '</span>';
  }
  function calTimeText(e) {
    if (e.allDay || !e.startTime) return '종일';
    return e.startTime + (e.endTime ? '~' + e.endTime : '');
  }
  function calTaskText(e) { return (e.startTime ? e.startTime + ' ' : '') + e.title; }
  function calTaskAdded(e, dayKey) {
    var dd = STATE.days[dayKey];
    if (!dd || !dd.tasks) return false;
    var tx = calTaskText(e);
    return dd.tasks.some(function (x) { return x.text === tx; });
  }
  function calSyncedLabel() {
    if (!CALDATA || !CALDATA.generatedAt) return '구글 캘린더';
    return '동기화 ' + String(CALDATA.generatedAt).slice(5, 10).replace('-', '.') + ' · ' + calEvents().length + '건';
  }
  function calRowHTML(e, dayKey) {
    var areaId = calAreaOf(e);
    var a = calAreaInfo(areaId);
    var added = calTaskAdded(e, dayKey);
    var c = a ? areaColor(a.id) : null;
    return [
      '<div class="cal-row' + (e.allDay ? ' allday' : '') + '"' + (c ? ' style="' + areaVars(c) + '"' : '') + '>',
      '  <span class="ct">' + esc(calTimeText(e)) + '</span>',
      '  <span class="cn">' + esc(e.title) + (e.place ? '<em>' + esc(e.place) + '</em>' : '') + '</span>',
      '  <select class="cbadge" data-act="cal-area" data-ev="' + esc(e.id) + '" data-date="' + dayKey + '"' +
        ' aria-label="' + esc(e.title) + ' 영역 바꾸기" title="영역 바꾸기 — ' + esc(calAreaLabel(areaId)) + '">' +
        calAreaOptions(areaId) + '</select>',
      '  <button class="cadd no-print' + (added ? ' on' : '') + '" data-act="cal-to-task" data-ev="' + esc(e.id) + '" data-date="' + dayKey + '"' +
        (added ? ' disabled' : '') + ' title="' + (added ? '이미 그 날 할 일에 있습니다' : '그 날 할 일에 담기') + '">' + (added ? '✓' : '＋') + '</button>',
      '</div>'
    ].join('');
  }
  function calListHTML(list, dayKey) {
    return '<div class="cal-list">' + list.map(function (e) { return calRowHTML(e, dayKey); }).join('') + '</div>';
  }
  function calDaySectionHTML(dayKey) {
    if (!calEvents().length) return '';
    var list = calOnDate(dayKey);
    return '<div class="field cal-field"><div class="label"><span>📅 구글 캘린더</span> <span class="hint">' + esc(calSyncedLabel()) + ' · 배지를 눌러 영역 변경</span></div>' +
      (list.length ? calListHTML(list, dayKey) : '<p class="empty">이 날은 캘린더 일정이 없습니다.</p>') +
      '</div>';
  }
  function calRangeHTML(from, to) {
    if (!calEvents().length) return '';
    var rows = [];
    var d = new Date(from.getFullYear(), from.getMonth(), from.getDate());
    while (d <= to) {
      var dk = dateKey(d), list = calOnDate(dk);
      if (list.length) {
        rows.push('<div class="cal-day"><div class="cd-head' + (dk === dateKey(new Date()) ? ' today' : '') + '">' +
          (d.getMonth() + 1) + '/' + d.getDate() + ' ' + WD[d.getDay()] + '</div>' + calListHTML(list, dk) + '</div>');
      }
      d = addDays(d, 1);
    }
    return rows.join('');
  }
  function calOnMonth(key) {
    var y = Number(key.slice(0, 4)), m = Number(key.slice(5, 7));
    var first = key + '-01', last = key + '-' + pad(new Date(y, m, 0).getDate());
    return calEvents().filter(function (e) {
      return e.start <= last && (e.end || e.start) > first;
    });
  }
  function calWeekHTML(ws) {
    if (!calEvents().length) return '';
    var body = calRangeHTML(ws, addDays(ws, 6));
    return [
      '<div class="card cal-card" style="margin-top:14px">',
      '  <div class="sec-head"><h2>📅 이 주의 일정</h2><span class="aside">' + esc(calSyncedLabel()) + ' · 배지로 변경</span></div>',
      body || '  <p class="empty">이 주에는 캘린더 일정이 없습니다.</p>',
      '</div>'
    ].join('\n');
  }
  function calMonthHTML(key) {
    if (!calEvents().length) return '';
    var y = Number(key.slice(0, 4)), m = Number(key.slice(5, 7));
    var body = calRangeHTML(new Date(y, m - 1, 1), new Date(y, m, 0));
    var n = calOnMonth(key).length;
    return [
      '<div class="card cal-card" style="margin-top:14px">',
      '  <details class="cal-fold" open>',
      '    <summary><span>📅 ' + m + '월 일정 (' + n + ')</span><span class="aside">' + esc(calSyncedLabel()) + '</span></summary>',
      body || '  <p class="empty">이 달에는 캘린더 일정이 없습니다.</p>',
      '  </details>',
      '</div>'
    ].join('\n');
  }
  function calAddTask(evId, dayKey) {
    var ev = null;
    calEvents().forEach(function (e) { if (!ev && e.id === evId) ev = e; });
    if (!ev) return;
    var dd = dayData(dayKey);
    var text = calTaskText(ev);
    if (dd.tasks.some(function (t) { return t.text === text; })) { toast('이미 그 날 할 일에 있습니다'); return; }
    var info = calAreaInfo(calAreaOf(ev));
    dd.tasks.push({ id: 't' + uid(), text: text, done: false, from: 'cal', area: info ? info.name : '' });
    saveState(); refreshPerf();
    toast('그 날 할 일에 담았습니다');
  }

  /* ───────────── view state + shell ───────────── */
  var TABS = [
    { id: 'yearly', label: '📅 2027 올해 플랜', short: '📅 플랜' },
    { id: 'life', label: '🗺️ 인생 로드맵', short: '🗺️ 로드맵' },
    { id: 'dream', label: '✨ 빅 드림 리스트', short: '✨ 빅드림' },
    { id: 'decl', label: '📜 나의 선언문', short: '📜 선언문' },
    { id: 'roi', label: '📈 나의 ROI 지표', short: '📈 ROI' }
  ];
  var view = { tab: 'yearly', sub: 'day', year: 0, monthKey: '', weekStart: null, day: null, stampWeek: null, finMonth: '', lifeEdit: null, lifeSel: null };

  function initView() {
    var today = new Date();
    var y = PLAN.yearly.year;
    if (STATE.years.indexOf(today.getFullYear()) >= 0) y = today.getFullYear();
    view.year = y;
    // 일간·주간·월간은 연간 계획 연도와 별개로 오늘 날짜에서 시작합니다.
    view.monthKey = today.getFullYear() + '-' + pad(today.getMonth() + 1);
    view.weekStart = mondayOf(today);
    view.day = new Date(today.getFullYear(), today.getMonth(), today.getDate());
    view.finMonth = currentMonthKey();
  }

  function buildShell() {
    var app = document.getElementById('app');
    app.innerHTML = [
      '<header class="top">',
      '  <div class="top-row">',
      '    <div class="brand"><span class="brand-mark">필통</span><span class="brand-sub">PLANNING BOARD</span></div>',
      '    <div class="top-actions">',
      '      <span class="save-state" id="saveState">자동 저장</span>',
      '      <button class="tbtn" data-act="open-check" title="계획 점검"><span class="ti">🔍</span><span class="tbtn-tx">계획 점검</span></button>',
      '      <button class="tbtn" id="btnExport" title="백업 내보내기"><span class="ti">💾</span><span class="tbtn-tx">백업 내보내기</span></button>',
      '      <button class="tbtn" id="btnImport" title="백업 불러오기"><span class="ti">📂</span><span class="tbtn-tx">백업 불러오기</span></button>',
      '      <button class="tbtn" id="btnPrint" title="인쇄 / PDF"><span class="ti">🖨</span><span class="tbtn-tx">인쇄 / PDF</span></button>',
      '      <button class="tbtn" id="btnLock" title="잠금"><span class="ti">🔒</span><span class="tbtn-tx">잠금</span></button>',
      '    </div>',
      '  </div>',
      '  <div class="north" id="northBar">',
      '    <div class="north-inner">',
      '      <div class="north-left">',
      '        <span class="n-label">NORTH STAR</span>',
      '        <span class="north-text" contenteditable="true" data-act="north-star" spellcheck="false">' + esc(STATE.northStar || PLAN.meta.northStar || '') + '</span>',
      '      </div>',
      '      <div class="north-right" id="northMetrics"></div>',
      '    </div>',
      '  </div>',
      '  <nav class="tabs" id="tabs" role="tablist"></nav>',
      '</header>',
      '<main>',
      '  <section class="tab-panel" id="panel-yearly" role="tabpanel"></section>',
      '  <section class="tab-panel" id="panel-life" role="tabpanel"></section>',
      '  <section class="tab-panel" id="panel-dream" role="tabpanel"></section>',
      '  <section class="tab-panel" id="panel-decl" role="tabpanel"></section>',
      '  <section class="tab-panel" id="panel-roi" role="tabpanel"></section>',
      '  <p class="footnote">필통의 뇌과학 경영 · 플래닝 보드 · 모든 기록은 이 기기에 암호화되어 저장됩니다.</p>',
      '</main>',
      '<div class="toast" id="toast"></div>',
      '<div class="modal" id="checkModal" hidden>',
      '  <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="checkTitle">',
      '    <div class="modal-head"><h2 id="checkTitle">계획 점검</h2><span class="save-state" id="checkDate"></span><button class="modal-x" data-act="close-check" aria-label="닫기">×</button></div>',
      '    <div class="modal-body" id="checkBody"></div>',
      '    <div class="modal-foot">',
      '      <button class="btn" data-act="copy-summary">AI 검수용 요약 복사</button>',
      '      <span class="roi-note">필통에게 붙여넣으면 이번 주·이번 달 계획과 ROI를 함께 검수받을 수 있습니다.</span>',
      '    </div>',
      '  </div>',
      '</div>',
      '<input type="file" id="importFile" accept="application/json,.json" hidden>'
    ].join('\n');

    $('#tabs').innerHTML = TABS.map(function (t) {
      return '<button class="tab" role="tab" data-tab="' + t.id + '" aria-selected="false">' +
        '<span class="tab-full">' + t.label + '</span><span class="tab-short">' + t.short + '</span></button>';
    }).join('');

    $('#tabs').addEventListener('click', function (e) {
      var b = e.target.closest('[data-tab]');
      if (b) setTab(b.getAttribute('data-tab'));
    });
    $('#btnExport').addEventListener('click', exportBackup);
    $('#btnImport').addEventListener('click', function () { $('#importFile').click(); });
    $('#importFile').addEventListener('change', function (e) {
      var f = e.target.files && e.target.files[0];
      if (f) importBackup(f);
      e.target.value = '';
    });
    $('#btnPrint').addEventListener('click', doPrint);
    $('#btnLock').addEventListener('click', function () {
      // 저장된 자동 잠금 해제 열쇠를 즉시 지우고 저장한 뒤 잠금 화면으로 돌아간다.
      clearStayKey();
      var done = false;
      var go = function () {
        if (done) return;
        done = true;
        location.reload();
      };
      saveState(true).then(go, go);
      setTimeout(go, 2500);
    });

    app.addEventListener('click', onClick);
    app.addEventListener('change', onChange);
    app.addEventListener('input', onInput);
    app.addEventListener('focusout', onBlur);
    app.addEventListener('keydown', onKey);

    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      if (view.stampWeek) { view.stampWeek = null; renderYearView(); return; }
      var m = $('#checkModal');
      if (m && !m.hidden) m.hidden = true;
    });
  }

  function setTab(id) {
    view.tab = id;
    $$('#tabs .tab').forEach(function (b) { b.setAttribute('aria-selected', String(b.getAttribute('data-tab') === id)); });
    $$('.tab-panel').forEach(function (p) { p.classList.toggle('active', p.id === 'panel-' + id); });
    renderTab(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
  function renderTab(id) {
    if (id === 'yearly') renderYearly();
    else if (id === 'life') renderLife();
    else if (id === 'dream') renderDream();
    else if (id === 'decl') renderDecl();
    else if (id === 'roi') renderROI();
  }
  function renderAll() {
    renderYearly(); renderLife(); renderDream(); renderDecl(); renderROI();
    setTab(view.tab);
  }

  /* ───────────── yearly ───────────── */
  function yearBarHTML() {
    return [
      '<div class="year-bar">',
      '  <button class="navbtn" data-act="year-prev" aria-label="이전 해">‹</button>',
      '  <div class="yb-now">' + view.year + '년<small>연간 계획</small></div>',
      '  <button class="navbtn" data-act="year-next" aria-label="다음 해">›</button>',
      '  <div class="yb-right">',
      '    <select data-act="year-select" aria-label="연도 선택">' +
        STATE.years.map(function (y) { return '<option value="' + y + '"' + (y === view.year ? ' selected' : '') + '>' + y + '년</option>'; }).join('') +
      '    </select>',
      '    <button class="yb-add" data-act="year-add">＋ 연도 추가</button>',
      '  </div>',
      '</div>'
    ].join('\n');
  }

  function heroStatsHTML() {
    var pr = yearProgress(view.year);
    var ws = weekList(view.year);
    var doneW = ws.filter(function (w) { return STATE.weeks[w.key] && STATE.weeks[w.key].check && STATE.weeks[w.key].check.done; }).length;
    var today = new Date();
    var tasks = (STATE.days[dateKey(today)] && STATE.days[dateKey(today)].tasks) || [];
    var doneT = tasks.filter(function (t) { return t.done; }).length;
    return [
      '<div class="stat-chip"><span class="k">' + view.year + ' 전체 진행률</span><span class="v">' + pr.pct + '<em>%</em></span></div>',
      '<div class="stat-chip"><span class="k">셀프 점검</span><span class="v">' + doneW + '<em>/ ' + ws.length + '주</em></span></div>',
      '<div class="stat-chip"><span class="k">오늘 할 일</span><span class="v">' + doneT + '<em>/ ' + tasks.length + '</em></span></div>'
    ].join('');
  }

  function renderYearly() {
    var p = $('#panel-yearly');
    var h = PLAN.yearly.headline;
    p.innerHTML = [
      yearBarHTML(),
      '<div id="heroWrap">',
      '<div class="hero">',
      '  <div class="hero-ghost">' + view.year + '</div>',
      '  <div class="hero-year">YEARLY PLAN · ' + view.year + '</div>',
      '  <h1>' + esc(PLAN.meta.owner) + ' 님의 ' + view.year + '년<small>' + esc(PLAN.meta.board) + '</small></h1>',
      '  <p class="hero-tag">' + esc(PLAN.meta.tagline) + '</p>',
      '  <div class="hero-stats" id="heroStats">' + heroStatsHTML() + '</div>',
      view.year === PLAN.yearly.year ? [
        '  <div class="hero-head">',
        '    <div class="head-box"><h4>BUSINESS</h4><ul>' + h.business.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>',
        '    <div class="head-box"><h4>PERSONAL</h4><ul>' + h.personal.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>',
        '  </div>'
      ].join('\n') : '  <p class="hero-note">' + esc(PLAN.meta.board) + ' 구조를 그대로 이어받아 새로 채우는 해입니다. 10년 계획에서 목표를 내려받아 이 해의 계획을 세워 보세요.</p>',
      '</div>',
      '</div>',
      '<div class="subtabs" id="subtabs" role="tablist">',
      ['day:일간', 'week:주간', 'month:월간', 'year:연간'].map(function (s) {
        var parts = s.split(':');
        return '<button class="subtab" role="tab" data-sub="' + parts[0] + '" aria-selected="false">' + parts[1] + '</button>';
      }).join(''),
      '</div>',
      '<div class="view" id="view-year"></div>',
      '<div class="view" id="view-month"></div>',
      '<div class="view" id="view-week"></div>',
      '<div class="view" id="view-day"></div>'
    ].join('\n');

    $('#subtabs').addEventListener('click', function (e) {
      var b = e.target.closest('[data-sub]');
      if (b) setSub(b.getAttribute('data-sub'));
    });

    setSub(view.sub);
  }

  function setSub(sub) {
    view.sub = sub;
    $$('#subtabs .subtab').forEach(function (b) { b.setAttribute('aria-selected', String(b.getAttribute('data-sub') === sub)); });
    $$('#panel-yearly .view').forEach(function (v) { v.classList.toggle('active', v.id === 'view-' + sub); });
    var hw = $('#heroWrap');
    if (hw) hw.style.display = sub === 'year' ? '' : 'none';
    var yb = $('#panel-yearly .year-bar');
    if (yb) yb.style.display = sub === 'year' ? '' : 'none';
    renderYearView();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function renderYearView() {
    refreshHeader();
    $('#heroStats').innerHTML = heroStatsHTML();
    if (view.sub === 'year') {
      var openMap = {};
      $$('#view-year details.half[open]').forEach(function (d) { openMap[d.getAttribute('data-area')] = true; });
      $('#view-year').innerHTML = [
        '<div class="sec-head"><h2>' + view.year + '년 영역별 목표</h2><span class="aside">체크한 만큼 진행률이 오릅니다</span></div>',
        '<div class="grid areas">',
        summaryCardHTML(yearProgress(view.year)),
        PLAN.yearly.areas.map(function (a) { return areaCardHTML(a, openMap, view.year); }).join(''),
        '</div>',
        perfSectionHTML(),
        routineHTML(view.year)
      ].join('\n');
    } else if (view.sub === 'month') {
      renderMonth();
    } else if (view.sub === 'week') {
      renderWeek();
    } else {
      renderDay();
    }
  }

  function summaryCardHTML(pr) {
    var rows = PLAN.yearly.areas.map(function (a) {
      var st = areaState(a.id, view.year);
      var acts = areaActions(a, view.year);
      var done = acts.filter(function (i) { return st.done[i.id]; }).length;
      var pct = acts.length ? Math.round(done / acts.length * 100) : 0;
      return '<div class="mini" style="' + areaVars(areaColor(a.id)) + '"><span>' + esc(a.name) + '</span><span class="bar"><i style="width:' + pct + '%"></i></span><span>' + pct + '%</span></div>';
    }).join('');
    return [
      '<article class="card summary">',
      '  <div class="sum-left">',
      '    <div class="label">TOTAL PROGRESS · ' + view.year + '</div>',
      '    <div class="big">' + pr.pct + '<small>%</small></div>',
      '    <p class="lead" style="margin-top:6px">' + pr.done + ' / ' + pr.total + '개 실천 항목</p>',
      '  </div>',
      '  <div class="sum-right"><div class="mini-rows">' + rows + '</div></div>',
      '</article>'
    ].join('\n');
  }

  function areaCardHTML(a, openMap, year) {
    openMap = openMap || {};
    var st = areaState(a.id, year);
    var acts = areaActions(a, year);
    var doneN = acts.filter(function (i) { return st.done[i.id]; }).length;
    var pct = acts.length ? Math.round(doneN / acts.length * 100) : 0;

    function list(items) {
      return '<div class="list">' + items.map(function (it) {
        var isDone = !!st.done[it.id];
        var del = it.extra ? '<button class="del" data-act="del-area-item" data-area="' + a.id + '" data-id="' + it.id + '" aria-label="삭제">×</button>' : '';
        return [
          '<div class="row-item ' + (isDone ? 'done' : '') + '">',
          '  <input type="checkbox" data-act="toggle-area" data-area="' + a.id + '" data-id="' + it.id + '" ' + (isDone ? 'checked' : '') + '>',
          '  <span class="txt" contenteditable="true" data-act="area-item-text" data-area="' + a.id + '" data-id="' + it.id + '" data-extra="' + (it.extra ? 1 : 0) + '">' + esc(it.text) + '</span>',
          del,
          '</div>'
        ].join('');
      }).join('') + '</div>';
    }

    var firstActs = acts.filter(function (x) { return !x.half; });
    var secondActs = acts.filter(function (x) { return x.half; });
    var secondBlock = a.second ? [
      '<details class="half" data-area="' + a.id + '"' + (openMap[a.id] ? ' open' : '') + '>',
      '  <summary>하반기 실천 점검</summary>',
      '  <div class="inner">',
      '    <div><div class="label">목표</div><div class="chips">' + (a.second.goals || []).map(function (g) { return '<span class="chip">' + esc(g) + '</span>'; }).join('') + '</div></div>',
      '    <div><div class="label">실천내용</div>' + list(secondActs) + '</div>',
      '    <div class="meta-row"><span class="k">시간·비용</span><span>' + (a.second.timecost || []).map(esc).join(' · ') + '</span></div>',
      '  </div>',
      '</details>'
    ].join('\n') : '';

    return [
      '<article class="card area" style="' + areaVars(areaColor(a.id)) + '">',
      '  <div class="area-top"><span class="ico">' + a.icon + '</span><h3>' + esc(a.name) + '</h3><span class="pct">' + pct + '<small>%</small></span></div>',
      '  <div class="bar"><i style="width:' + pct + '%"></i></div>',
      '  <div><div class="label">목표</div><div class="chips">' + (a.goals || []).map(function (g) { return '<span class="chip gold">' + esc(g) + '</span>'; }).join('') + '</div></div>',
      '  <div><div class="label">실천내용 · 체크</div>' + list(firstActs) + '</div>',
      '  <button class="add-inline" data-act="add-area-item" data-area="' + a.id + '">＋ 실천 항목 추가</button>',
      '  <div class="meta-row"><span class="k">시간·비용</span><span>' + (a.timecost || []).map(esc).join(' · ') + '</span></div>',
      secondBlock,
      '  <label class="memo"><span class="label">평가 · 메모</span><textarea data-act="area-memo" data-area="' + a.id + '" placeholder="이 영역의 진행 상황, 아쉬운 점, 다음 한 걸음">' + esc(st.memo) + '</textarea></label>',
      '</article>'
    ].join('\n');
  }

  function routineHTML(year) {
    var ws = weekList(year);
    var doneN = ws.filter(function (w) { return STATE.weeks[w.key] && STATE.weeks[w.key].check && STATE.weeks[w.key].check.done; }).length;
    var pct = ws.length ? Math.round(doneN / ws.length * 100) : 0;
    var cells = ws.map(function (w) {
      var c = (STATE.weeks[w.key] && STATE.weeks[w.key].check) || {};
      var cls = c.done ? 'done' : '';
      if (view.stampWeek === w.key) cls += ' sel';
      return '<button class="stamp ' + cls + '" data-act="stamp" data-week="' + w.key + '" title="' + w.no + '주차 · ' + fmtMD(w.start) + '~' + fmtMD(w.end) + '">' +
        '<span class="n">' + w.no + '</span>' +
        (c.done ? '<span class="mark">✓</span>' : '<span class="rng">' + fmtMD(w.start) + '</span>') +
        '</button>';
    }).join('');

    var editor = '';
    if (view.stampWeek) {
      var wk = ws.filter(function (w) { return w.key === view.stampWeek; })[0];
      if (wk) {
        var c = weekData(wk.key).check;
        editor = [
          '<div class="stamp-editor" id="stampEditor">',
          '  <div class="se-head"><h4>' + wk.no + '주차 · ' + fmtMD(wk.start) + ' ~ ' + fmtMD(wk.end) + '</h4><button class="close" data-act="close-stamp" aria-label="닫기">×</button></div>',
          '  <label class="check ' + (c.done ? 'done' : '') + '"><input type="checkbox" data-act="stamp-done" data-week="' + wk.key + '" ' + (c.done ? 'checked' : '') + '><span>이번 주 명상·심리 셀프 점검을 마쳤습니다 (15분)</span></label>',
          '  <textarea data-act="stamp-note" data-week="' + wk.key + '" placeholder="한 주를 한 줄로 돌아봅니다. 예: 급할수록 멈추고 숨을 골랐다.">' + esc(c.note) + '</textarea>',
          '</div>'
        ].join('\n');
      }
    }

    return [
      '<section class="card routine" style="margin-top:16px">',
      '  <div class="sec-head"><h2>주 1회 명상·심리 셀프 점검</h2><span class="aside">완료 <b>' + doneN + '</b> / ' + ws.length + '주</span></div>',
      '  <p class="lead">매주 한 번 15분, 한 주를 돌아보고 한 줄을 남깁니다. 선언문의 “미루는 습관을 보완하기 위해”를 지키는 자리입니다.</p>',
      '  <div class="bar lg" style="margin-top:14px"><i style="width:' + pct + '%"></i></div>',
      '  <div class="stamps">' + cells + '</div>',
      editor,
      '</section>'
    ].join('\n');
  }

  /* ───────────── performance section ───────────── */
  function perfSummaryHTML(wk, mo, annual) {
    var load = weekLoadHours();
    var limit = weekLimitHours();
    var cells = [
      '<div class="perf-big"><span class="k">이 주 전체 수행률</span><b>' + wk.pct + '<small>%</small></b><div class="bar lg"><i style="width:' + wk.pct + '%"></i></div><span class="s">' + wk.done + ' / ' + wk.total + ' 항목</span>' +
        '<span class="s wk-load' + (load > limit ? ' over' : '') + '">주간 예상 ' + fmtHours(load) + '시간 / 한도 ' + fmtHours(limit) + '시간</span></div>',
      '<div class="perf-big"><span class="k">이 달 전체 수행률</span><b>' + mo.pct + '<small>%</small></b><div class="bar lg"><i style="width:' + mo.pct + '%"></i></div><span class="s">' + mo.done + ' / ' + mo.total + ' 항목</span></div>'
    ];
    if (annual) cells.push('<div class="perf-big wide"><span class="k">' + view.year + '년 전체 수행률</span><b>' + annual.pct + '<small>%</small></b><div class="bar lg"><i style="width:' + annual.pct + '%"></i></div><span class="s">' + annual.done + ' / ' + annual.total + ' 항목 · 주간·월간 To-Do 합산</span></div>');
    return '<div class="perf-sum">' + cells.join('') + '</div>';
  }

  function perfSectionHTML() {
    var wk = perfAll(weekScope(view.weekStart));
    var mo = perfAll(monthScope(view.monthKey));
    var an = perfAll(yearScope(view.year));
    return [
      '<section class="sec">',
      '  <div class="sec-head"><h2>목표별 성과</h2><span class="aside">체크할 때마다 상위 목표까지 함께 오릅니다</span></div>',
      perfSummaryHTML(wk, mo, an),
      '  <p class="lead" style="margin:12px 0 14px">10년 계획에서 내려온 목표를 주간·월간 할 일로 쪼개 두었습니다. 문장은 눌러서 고치고, 필요한 항목은 ＋로 더하세요.</p>',
      '  <div class="grid goals">',
      allGoals().map(function (g) { return perfGoalCardHTML(g, weekScope(view.weekStart), monthScope(view.monthKey)); }).join(''),
      '  <button class="add-goal" data-act="goal-add">＋ 새 목표</button>',
      '  </div>',
      '</section>'
    ].join('\n');
  }

  /* ───────────── month ───────────── */
  function weekPerfHTML(ws) {
    var all = perfAll(weekScope(ws));
    var load = weekLoadHours(weekLoadList());
    var limit = weekLimitHours();
    var over = load > limit;
    return [
      '<section class="card" style="margin-top:14px">',
      '  <div class="sec-head"><h2>이 주 목표 To-Do</h2><span class="aside">수행률 ' + all.pct + '% · ' + all.done + '/' + all.total + '</span></div>',
      '  <div class="bar lg" style="margin-bottom:10px"><i style="width:' + all.pct + '%"></i></div>',
      '  <div class="wk-load' + (over ? ' over' : '') + '">주간 예상 ' + fmtHours(load) + '시간 / 한도 ' + fmtHours(limit) + '시간' +
        (over ? ' · 한도를 ' + fmtHours(Math.round((load - limit) * 10) / 10) + '시간 넘었습니다' : '') + '</div>',
      allGoals().map(function (g) {
        var r = perfRate(g, weekScope(ws));
        var parent = goalParentLabel(g);
        var sameName = g.area && String(g.area).replace(/\s/g, '') === String(g.label).replace(/\s/g, '');
        return '<div class="perf-group"><div class="pg-head"><h4>' + esc(g.label) + '</h4>' +
          (g.area && !sameName ? areaTagHTML(g.area) : '') +
          (parent ? '<span class="pg-parent">' + esc(parent) + '</span>' : '') +
          '<span class="pg-pct">' + r.pct + '%</span></div>' + perfRowsHTML(g, weekScope(ws), 'week') + '</div>';
      }).join(''),
      '</section>'
    ].join('\n');
  }

  function monthPerfHTML(key) {
    var all = perfAll(monthScope(key));
    return [
      '<section class="sec">',
      '  <div class="sec-head"><h2>이 달의 목표 To-Do</h2><span class="aside">수행률 ' + all.pct + '% · ' + all.done + '/' + all.total + '</span></div>',
      '  <div class="grid goals">',
      allGoals().map(function (g) { return perfGoalCardHTML(g, monthScope(key), monthScope(key)); }).join(''),
      '  </div>',
      '</section>'
    ].join('\n');
  }

  function renderMonth() {
    refreshHeader();
    var key = view.monthKey;
    var y = Number(key.slice(0, 4)), m = Number(key.slice(5, 7));
    var d = monthData(key);
    var months = [];
    for (var i = 1; i <= 12; i++) {
      var mk = y + '-' + pad(i);
      var md = STATE.months[mk];
      var has = md && ((md.items && md.items.length) || (md.goals && md.goals.some(function (g) { return g && g.text; })));
      months.push('<button class="mon ' + (has ? 'has' : '') + '" data-act="month-select" data-month="' + mk + '" aria-selected="' + (mk === key) + '">' + i + '월</button>');
    }

    var goalRows = d.goals.map(function (g, i) {
      var obj = monthGoalObj(d, i);
      var goal = obj.link ? goalById(obj.link) : null;
      var rate = goal ? perfRate(goal, monthScope(key)) : null;
      return [
        '<div class="goal-line">',
        '  <div class="goal-input">',
        '    <span class="num">' + (i + 1) + '</span>',
        '    <input type="text" data-act="month-goal" data-i="' + i + '" value="' + esc(obj.text) + '" placeholder="이 달의 핵심 목표 ' + (i + 1) + '">',
        '    <button class="del" data-act="del-month-goal" data-i="' + i + '" aria-label="목표 삭제">×</button>',
        '  </div>',
        '  <div class="goal-under">',
        '    <select data-act="month-goal-link" data-i="' + i + '" aria-label="상위 목표 연결">',
        '      <option value="">상위 목표 연결 안 함</option>',
        allGoals().map(function (x) { return '<option value="' + x.id + '"' + (x.id === obj.link ? ' selected' : '') + '>' + esc(x.label) + '</option>'; }).join(''),
        '    </select>',
        rate ? '    <span class="gp-week">수행률 ' + rate.pct + '% (' + rate.done + '/' + rate.total + ')</span>' : '    <span class="gp-muted">연결하면 수행률이 자동으로 오릅니다</span>',
        goal ? '    <button class="linkbtn" data-act="to-week">주간 To-Do →</button>' : '',
        '  </div>',
        '</div>'
      ].join('');
    }).join('');

    var items = d.items.map(function (it) {
      return [
        '<div class="row-item ' + (it.done ? 'done' : '') + '">',
        '  <input type="checkbox" data-act="toggle-month" data-id="' + it.id + '" ' + (it.done ? 'checked' : '') + '>',
        '  <span class="txt" contenteditable="true" data-act="month-item-text" data-id="' + it.id + '">' + esc(it.text) + '</span>',
        it.area ? '<span class="tag" style="background:' + esc((areaColorByName(it.area) || AREA_FALLBACK).bg) + ';color:' + esc((areaColorByName(it.area) || AREA_FALLBACK).text) + '">' + esc(it.area) + '</span>' : '',
        '  <button class="del" data-act="del-month" data-id="' + it.id + '" aria-label="삭제">×</button>',
        '</div>'
      ].join('');
    }).join('') || '<p class="empty">아직 항목이 없습니다. 아래에 적거나, 플랜 항목에서 가져와 보세요.</p>';

    var groups = PLAN.yearly.areas.map(function (a) {
      var chips = [].concat(a.actions || [], (a.second && a.second.actions) || []).filter(function (v, i, arr) { return arr.indexOf(v) === i; });
      return '<div class="grp" style="' + areaVars(areaColor(a.id)) + '"><div class="gn">' + esc(a.name) + '</div><div class="chips">' +
        chips.map(function (t) { return '<button class="chip" data-act="pick-plan" data-text="' + esc(t) + '" data-area="' + esc(a.name) + '">' + esc(t) + '</button>'; }).join('') +
        '</div></div>';
    }).join('');

    var goalChips = '<div class="grp"><div class="gn">2027 목표</div><div class="chips">' +
      allGoals().map(function (g) { return '<button class="chip gold" data-act="pick-goal" data-goal="' + g.id + '">' + esc(g.label) + '</button>'; }).join('') +
      '</div></div>';

    $('#view-month').innerHTML = [
      '<div class="picker">',
      '  <button class="navbtn" data-act="month-prev" aria-label="지난달">‹</button>',
      '  <div class="cur">' + y + '년<small>월간 계획</small></div>',
      '  <button class="navbtn" data-act="month-next" aria-label="다음달">›</button>',
      '  <button class="today" data-act="month-this">이번 달</button>',
      '</div>',
      '<div class="months">' + months.join('') + '</div>',
      '<div class="card">',
      '  <div class="panel-head"><h2>' + y + '년 ' + m + '월</h2><span class="sub">이 달의 핵심 목표와 할 일</span></div>',
      '  <div class="field"><div class="label"><span>이 달의 핵심 목표</span> <span class="hint">상위 목표를 연결하면 수행률이 자동 집계됩니다</span></div>',
      '    <div class="goal-lines">' + goalRows + '</div>',
      '    <button class="add-inline" data-act="add-month-goal">＋ 목표 한 줄 더</button>',
      '  </div>',
      '  <div class="field"><div class="label">체크리스트</div><div class="list" id="monthList">' + items + '</div>',
      '    <div class="add-row"><input type="text" id="monthAdd" placeholder="할 일을 적고 Enter"><button class="btn" data-act="add-month">추가</button></div>',
      '  </div>',
      '  <div class="field"><div class="label">이 달의 메모</div><textarea class="memo-area" data-act="month-memo" placeholder="이 달의 흐름, 결정한 것, 남은 것">' + esc(d.memo) + '</textarea></div>',
      '  <details class="plan-pick"><summary>플랜 항목에서 가져오기</summary><div class="groups">' + goalChips + groups + '</div></details>',
      '</div>',
      calMonthHTML(key),
      monthPerfHTML(key)
    ].join('\n');
  }

  /* ───────────── content checklist (day / week) ───────────── */
  function contentRowHTML(it, dayKey) {
    var done = contentDone(it.id);
    return [
      '<div class="row-item ' + (done ? 'done' : '') + '">',
      '  <input type="checkbox" data-act="cont-toggle" data-id="' + esc(it.id) + '" data-date="' + esc(dayKey) + '" ' + (done ? 'checked' : '') + '>',
      '  <span class="tag ctag">' + esc(contentTag(it.ch)) + '</span>',
      '  <span class="txt" contenteditable="true" data-act="cont-text" data-id="' + esc(it.id) + '" data-date="' + esc(dayKey) + '" data-base="' + (it.base ? 1 : 0) + '">' + esc(it.text) + '</span>',
      '  <button class="del" data-act="cont-del" data-id="' + esc(it.id) + '" data-date="' + esc(dayKey) + '" data-base="' + (it.base ? 1 : 0) + '" aria-label="삭제">×</button>',
      '</div>'
    ].join('');
  }

  function contentDaySectionHTML(dayKey) {
    var items = contentDayItems(dayKey);
    var doneN = items.filter(function (it) { return contentDone(it.id); }).length;
    return [
      '<div class="field cont-field">',
      '  <div class="label"><span>📣 오늘 콘텐츠</span> <span class="hint">' +
        (items.length ? '채널 + 키워드 한 줄 · ' + doneN + '/' + items.length + ' 완료' : '채널 + 키워드 한 줄') + '</span></div>',
      items.length
        ? '  <div class="list">' + items.map(function (it) { return contentRowHTML(it, dayKey); }).join('') + '</div>'
        : '  <p class="empty">오늘 예정된 콘텐츠가 없습니다. 아래에 한 줄 적어 두세요.</p>',
      '  <div class="add-row cont-add-row">',
      '    <select id="contCh" aria-label="채널">' + contentChannelOptions('blog') + '</select>',
      '    <input type="text" id="contAdd" placeholder="제목·키워드 한 줄 (예: 소거는 삭제가 아닙니다)">',
      '    <button class="btn" data-act="cont-add" data-date="' + esc(dayKey) + '">추가</button>',
      '  </div>',
      '</div>'
    ].join('\n');
  }

  function contentWeekHTML(ws) {
    var wk = weekKey(ws);
    var r = contentRate(ws);
    var todayK = dateKey(new Date());
    var withItems = contentWeekItems(ws).filter(function (x) { return x.items.length; });
    var body = withItems.length ? withItems.map(function (x) {
      return [
        '<div class="cont-day' + (x.key === todayK ? ' today' : '') + '">',
        '  <div class="cont-day-h">' + (x.date.getMonth() + 1) + '/' + x.date.getDate() + ' <span>' + WD[x.date.getDay()] + '</span></div>',
        '  <div class="list">' + x.items.map(function (it) { return contentRowHTML(it, x.key); }).join('') + '</div>',
        '</div>'
      ].join('');
    }).join('') : '<p class="empty">이 주에는 아직 예정된 콘텐츠가 없습니다. 일간 화면에서 하루에 한 줄씩 넣어 보세요.</p>';

    var routine = contentRoutine(wk).map(function (it) {
      return [
        '<div class="cont-rt ' + (it.done ? 'done' : '') + '">',
        '  <input type="checkbox" data-act="contr-toggle" data-id="' + esc(it.id) + '" data-week="' + esc(wk) + '" ' + (it.done ? 'checked' : '') + '>',
        '  <span class="tag ctag">' + esc(contentTag(it.ch)) + '</span>',
        '  <input type="text" class="rtx" data-act="contr-text" data-id="' + esc(it.id) + '" data-week="' + esc(wk) + '" value="' + esc(it.text) + '" placeholder="' + esc(it.hint || '이번 주 키워드 한 줄') + '">',
        '  <label class="hrs" title="이번 주 예상 시간"><input type="number" min="0" step="0.25" inputmode="decimal" data-act="contr-hours" data-id="' + esc(it.id) + '" data-week="' + esc(wk) + '" value="' + fmtHours(it.hours) + '"><span>h</span></label>',
        '</div>'
      ].join('');
    }).join('');

    return [
      '<section class="card cont-card" style="margin-top:14px">',
      '  <div class="sec-head"><h2>📣 이 주 콘텐츠</h2><span class="aside">' + r.done + ' / ' + r.total + ' 완료 · ' + fmtMD(ws) + '~' + fmtMD(addDays(ws, 6)) + '</span></div>',
      '  <div class="cont-days">' + body + '</div>',
      '  <div class="cont-routine">',
      '    <div class="label"><span>채널별 주간 루틴</span> <span class="hint">이번 주 키워드를 적고 체크합니다</span></div>',
      routine,
      '  </div>',
      '</section>'
    ].join('\n');
  }

  /* ───────────── week ───────────── */
  function renderWeek() {
    refreshHeader();
    var ws = new Date(view.weekStart);
    var we = addDays(ws, 6);
    var key = weekKey(ws);
    var w = weekData(key);
    var iso = isoWeek(ws);
    var wl = weekList(view.year);
    var wIdx = -1;
    for (var wi = 0; wi < wl.length; wi++) { if (wl[wi].key === key) { wIdx = wi; break; } }
    var weekLabel = (wIdx >= 0 ? view.year : iso.year) + '년 ' + (wIdx >= 0 ? wIdx + 1 : iso.week) + '주차';

    var cores = w.core.map(function (c, i) {
      return [
        '<label class="core-row ' + (c.done ? 'done' : '') + '">',
        '  <span class="num">' + (i + 1) + '</span>',
        '  <input type="checkbox" data-act="core-done" data-i="' + i + '" ' + (c.done ? 'checked' : '') + '>',
        '  <input type="text" data-act="core-text" data-i="' + i + '" value="' + esc(c.text) + '" placeholder="이 주의 핵심 ' + (i + 1) + '">',
        '</label>'
      ].join('');
    }).join('');

    var days = [];
    for (var i = 0; i < 7; i++) {
      var dd = addDays(ws, i);
      var dk = dateKey(dd);
      var tasks = (STATE.days[dk] && STATE.days[dk].tasks) || [];
      var open = tasks.filter(function (t) { return !t.done; }).length;
      var isToday = dk === dateKey(new Date());
      var cls = 'wday' + (isToday ? ' today' : '') + (i === 6 ? ' sat' : '') + (i === 0 ? ' sun' : '');
      days.push('<button class="' + cls + '" data-act="pick-day" data-date="' + dk + '"><span class="dw">' + WD[dd.getDay()] + '</span><span class="dn">' + dd.getDate() + '</span><span class="cnt">' + (tasks.length ? (tasks.length - open) + '/' + tasks.length : '') + '</span></button>');
    }

    $('#view-week').innerHTML = [
      '<div class="picker">',
      '  <button class="navbtn" data-act="week-prev" aria-label="지난주">‹</button>',
      '  <div class="cur">' + weekLabel + '<small>' + fmtMD(ws) + ' ~ ' + fmtMD(we) + '</small></div>',
      '  <button class="navbtn" data-act="week-next" aria-label="다음주">›</button>',
      '  <button class="today" data-act="week-this">이번 주</button>',
      '  <input type="date" data-act="week-jump" value="' + dateKey(ws) + '">',
      '</div>',
      '<div class="card">',
      '  <div class="panel-head"><h2>이 주의 핵심 3가지</h2><span class="sub">' + fmtMD(ws) + ' ~ ' + fmtMD(we) + '</span></div>',
      '  <div class="core3">' + cores + '</div>',
      '</div>',
      calWeekHTML(ws),
      contentWeekHTML(ws),
      '<div class="card" style="margin-top:14px">',
      '  <div class="sec-head"><h2>주 1회 명상·심리 셀프 점검</h2><span class="aside">' + (w.check.done ? '이 주 완료' : '아직 남음') + '</span></div>',
      '  <label class="check ' + (w.check.done ? 'done' : '') + '"><input type="checkbox" data-act="week-check" ' + (w.check.done ? 'checked' : '') + '><span>이번 주 점검을 마쳤습니다 · 15분</span></label>',
      '  <textarea class="memo-area" data-act="week-note" placeholder="한 줄 회고 — 이번 주에 알아차린 것, 다음 주에 바꿀 한 가지">' + esc(w.check.note) + '</textarea>',
      '</div>',
      weekPerfHTML(ws),
      '<div class="sec" style="margin-top:22px"><div class="sec-head"><h2>이 주의 하루</h2><span class="aside">날짜를 누르면 일간으로 이동합니다</span></div>',
      '  <div class="week-days">' + days.join('') + '</div>',
      '</div>'
    ].join('\n');
  }

  /* ───────────── day ───────────── */
  function renderDay() {
    refreshHeader();
    var d = view.day;
    var key = dateKey(d);
    var day = dayData(key);
    var wk = weekList(d.getFullYear()).filter(function (w) { return w.key === weekKey(d); })[0];
    var wdata = wk ? (STATE.weeks[wk.key] || null) : null;
    var mkey = d.getFullYear() + '-' + pad(d.getMonth() + 1);
    var mdata = STATE.months[mkey] || null;

    var tasks = day.tasks.map(function (t) {
      return [
        '<div class="row-item ' + (t.done ? 'done' : '') + '">',
        '  <input type="checkbox" data-act="task-toggle" data-id="' + t.id + '" ' + (t.done ? 'checked' : '') + '>',
        '  <span class="txt" contenteditable="true" data-act="task-text" data-id="' + t.id + '">' + esc(t.text) + '</span>',
        t.area ? '  <span class="tag" style="background:' + esc((areaColorByName(t.area) || AREA_FALLBACK).bg) + ';color:' + esc((areaColorByName(t.area) || AREA_FALLBACK).text) + '">' + esc(t.area) + '</span>' : '',
        '  <button class="del" data-act="task-del" data-id="' + t.id + '" aria-label="삭제">×</button>',
        '</div>'
      ].join('');
    }).join('') || '<p class="empty">오늘의 할 일을 적어 보세요.</p>';

    var weekRef = '';
    if (wdata && wdata.core.some(function (c) { return c.text; })) {
      weekRef = '<div class="side-card" style="margin-top:12px"><h4>이 주의 핵심</h4><ul class="side-list">' +
        wdata.core.filter(function (c) { return c.text; }).map(function (c, i) {
          return '<li><span class="b">' + (i + 1) + '</span><span' + (c.done ? ' style="text-decoration:line-through;color:#9AA1A6"' : '') + '>' + esc(c.text) + '</span></li>';
        }).join('') + '</ul></div>';
    }
    var monthRef = '';
    if (mdata && mdata.goals && mdata.goals.some(function (g) { return g && (g.text || (typeof g === 'string' && g)); })) {
      monthRef = '<div class="side-card" style="margin-top:12px"><h4>' + (d.getMonth() + 1) + '월의 핵심 목표</h4><ul class="side-list">' +
        mdata.goals.filter(function (g) { return g && (g.text || typeof g === 'string'); }).map(function (g, i) {
          var text = typeof g === 'string' ? g : g.text;
          return '<li><span class="b">' + (i + 1) + '</span><span>' + esc(text) + '</span></li>';
        }).join('') + '</ul></div>';
    }

    $('#view-day').innerHTML = [
      '<div class="picker">',
      '  <button class="navbtn" data-act="day-prev" aria-label="어제">‹</button>',
      '  <div class="cur">' + (d.getMonth() + 1) + '월 ' + d.getDate() + '일<small>' + WD[d.getDay()] + '요일 · ' + d.getFullYear() + '</small></div>',
      '  <button class="navbtn" data-act="day-next" aria-label="내일">›</button>',
      '  <button class="today" data-act="day-this">오늘</button>',
      '  <input type="date" data-act="day-jump" value="' + key + '">',
      '</div>',
      '<div class="day-grid' + (weekRef || monthRef ? '' : ' wide') + '">',
      '  <div class="card">',
      '    <div class="panel-head"><h2>' + fmtDate(d) + '</h2></div>',
      calDaySectionHTML(key),
      '    <div class="field"><div class="label">오늘 할 일</div><div class="list" id="dayList">' + tasks + '</div>',
      '      <div class="add-row"><input type="text" id="dayAdd" placeholder="할 일을 적고 Enter"><button class="btn" data-act="task-add">추가</button></div>',
      '    </div>',
      contentDaySectionHTML(key),
      '    <div class="field"><div class="label">오늘의 메모</div><textarea class="memo-area" data-act="day-memo" placeholder="오늘의 한 줄, 결정, 감사">' + esc(day.memo) + '</textarea></div>',
      '  </div>',
      '  <aside>' + weekRef + monthRef + '</aside>',
      '</div>'
    ].join('\n');
  }

  /* ───────────── life ───────────── */
  function lifeOverall() {
    if (!PLAN.life) return null;
    var rates = [];
    lifeEachItem(function (it) {
      var rt = lifeItemRate(it.id);
      if (rt !== null) rates.push(rt);
    });
    return avg(rates);
  }

  function refreshHeader() {
    var el = $('#northMetrics');
    if (!el || !STATE || !PLAN) return;
    var n = northNumbers();
    el.innerHTML = [
      '<div class="nm"><b>' + n.overall + '<small>%</small></b>',
      '  <span>연간 ' + n.y + ' · 주간 ' + n.w + (n.life !== null ? ' · 10년 ' + n.life : '') + '</span>',
      '</div>',
      '<div class="north-bar"><i style="width:' + Math.min(100, n.overall) + '%"></i></div>'
    ].join('');
  }

  function northNumbers() {
    var y = yearProgress(view.year).pct;
    var w = perfAll(weekScope(view.weekStart)).pct;
    var life = lifeOverall();
    var parts = [y, w];
    if (life !== null) parts.push(life);
    var overall = Math.round(parts.reduce(function (a, b) { return a + b; }, 0) / parts.length);
    return { y: y, w: w, life: life, overall: overall };
  }

  function lifeRowHTML(d, ri) {
    var r = d.rows[ri];
    var editing = view.lifeEdit === d.id;
    var body = r.items.length ? r.items.map(function (it) {
      var rate = lifeItemRate(it.id);
      var lc = lifeItemColor(it.id);
      return [
        '<div class="li">',
        '  <span class="t" contenteditable="true" spellcheck="false" data-act="life-item-text" data-id="' + esc(it.id) + '">' + esc(it.text) + '</span>',
        rate !== null
          ? '  <span class="lr"' + (lc ? ' style="' + areaVars(lc) + '"' : '') + '><i style="width:' + rate + '%"></i></span><b class="lp"' + (lc ? ' style="color:' + esc(lc.text) + '"' : '') + '>' + rate + '%</b>'
          : '  <button class="ladd" data-act="life-goal" data-item="' + esc(it.id) + '" title="2027 목표로 연결">＋ 목표</button>',
        '  <button class="lidel no-print" data-act="life-item-del" data-dec="' + esc(d.id) + '" data-id="' + esc(it.id) + '" aria-label="항목 삭제" title="항목 삭제">×</button>',
        '</div>'
      ].join('');
    }).join('') : '<p class="lrow-empty">아직 항목이 없습니다.</p>';

    return [
      '<div class="tl-row">',
      '  <div class="l"><span contenteditable="true" spellcheck="false" data-act="life-row-label" data-dec="' + esc(d.id) + '" data-row="' + ri + '">' + esc(r.label || '영역') + '</span>' +
        (editing ? '<button class="lrow-del no-print" data-act="life-row-del" data-dec="' + esc(d.id) + '" data-row="' + ri + '" aria-label="영역 삭제" title="영역 삭제">×</button>' : '') + '</div>',
      '  <div class="items">',
      body,
      '    <button class="lrow-add no-print" data-act="life-item-add" data-dec="' + esc(d.id) + '" data-row="' + ri + '" title="이 영역에 항목 추가">＋ 항목</button>',
      '  </div>',
      '</div>'
    ].join('\n');
  }

  function lifeDecadeEditHTML(d) {
    return [
      '<div class="ldec-edit-box no-print">',
      '  <div class="leb-grid">',
      '    <label>연령대<input type="text" data-act="life-dec-title" data-dec="' + esc(d.id) + '" value="' + esc(d.title) + '" placeholder="예: 90대"></label>',
      '    <label>기간<input type="text" data-act="life-dec-range" data-dec="' + esc(d.id) + '" value="' + esc(d.range) + '" placeholder="예: 2059 ~ 2068"></label>',
      '    <label class="wide">부제<input type="text" data-act="life-dec-head" data-dec="' + esc(d.id) + '" value="' + esc(d.head) + '" placeholder="이 시기를 한 줄로"></label>',
      '  </div>',
      '  <div class="leb-foot">',
      '    <button class="dadd" data-act="life-row-add" data-dec="' + esc(d.id) + '">＋ 영역 추가</button>',
      '    <button class="leb-del" data-act="life-dec-del" data-dec="' + esc(d.id) + '">연령대 삭제</button>',
      '    <button class="leb-done" data-act="life-dec-edit" data-dec="' + esc(d.id) + '">완료</button>',
      '  </div>',
      '</div>'
    ].join('\n');
  }

  function lifeTrashHTML() {
    var tr = lifeData().trash;
    if (!tr.length) return '';
    var k = { item: 'life-item-restore', row: 'life-row-restore', decade: 'life-dec-restore' };
    function btn(x, label) {
      return '<button data-act="' + k[x.kind] + '" data-tid="' + esc(x.tid) + '">' + esc(label) + ' ↩</button>';
    }
    function group(kind, label, text) {
      var list = tr.filter(function (x) { return x.kind === kind; });
      if (!list.length) return '';
      return '<p class="lt-label">' + label + '</p>' +
        list.map(function (x) { return btn(x, text(x)); }).join('');
    }
    return [
      '<details class="lifetrash no-print">',
      '  <summary>삭제한 항목 복원 (' + tr.length + ')</summary>',
      '  <div class="lt-body">',
      group('item', '항목', function (x) { return x.item.text + (x.decadeTitle ? ' · ' + x.decadeTitle : ''); }),
      group('row', '영역', function (x) { return (x.row.label || '영역') + (x.decadeTitle ? ' · ' + x.decadeTitle : ''); }),
      group('decade', '연령대', function (x) { return x.decade.title || '연령대'; }),
      '  </div>',
      '</details>'
    ].join('\n');
  }

  function focusLifeItem(id) {
    var node = $('#panel-life [data-act="life-item-text"][data-id="' + id + '"]');
    if (!node) return;
    node.focus();
    var range = document.createRange();
    range.selectNodeContents(node);
    var sel = window.getSelection();
    sel.removeAllRanges(); sel.addRange(range);
  }

  function renderLife() {
    refreshHeader();
    var v = PLAN.life.vision;
    var decs = lifeDecades();
    var sel = lifeSelected();
    var shown = sel === 'all' ? decs : decs.filter(function (d) { return d.id === sel; });
    var html = [
      '<div class="sec-head"><h2>인생 로드맵</h2><span class="aside">10년 → 연간 → 월간 → 주간</span></div>',
      lifePillHTML(),
      '<p class="lead" style="margin:12px 0 14px">연령대를 골라 한 장씩 봅니다. 항목 문구는 눌러서 고치고, ＋로 더하고 ×로 지웁니다. 지운 항목은 아래에서 되살릴 수 있습니다.</p>',
      '<ol class="timeline' + (sel === 'all' ? '' : ' single') + '">'
    ].join('\n');

    shown.forEach(function (d) {
      var rates = [];
      d.rows.forEach(function (r) {
        r.items.forEach(function (it) { var rt = lifeItemRate(it.id); if (rt !== null) rates.push(rt); });
      });
      var dRate = avg(rates);
      var editing = view.lifeEdit === d.id;
      var ghost = lifeGhost(d.title);
      html += [
        '<li class="tl-item">',
        '  <div class="tl-card">',
        ghost ? '    <div class="ghost">' + esc(ghost) + '</div>' : '',
        '    <div class="tl-head"><h3>' + esc(d.title || '연령대') + '</h3><span class="range">' + esc(d.range) + '</span><span class="head">' + esc(d.head) + '</span>' +
          '<button class="ldec-edit no-print" data-act="life-dec-edit" data-dec="' + esc(d.id) + '" aria-label="연령대 수정" title="연령대 수정">✎</button></div>',
        dRate !== null ? '    <div class="decade-rate"><span class="bar"><i style="width:' + dRate + '%"></i></span><span class="dr">연결 목표 수행률 ' + dRate + '%</span></div>' : '',
        editing ? lifeDecadeEditHTML(d) : '',
        '    <div class="tl-rows">',
        d.rows.map(function (r, ri) { return lifeRowHTML(d, ri); }).join(''),
        '    </div>',
        '  </div>',
        '</li>'
      ].join('\n');
    });

    html += '</ol>';
    if (!shown.length) html += '<p class="empty" style="margin-left:2px">연령대가 없습니다. 위의 ＋ 연령대 버튼으로 더해 보세요.</p>';
    html += lifeTrashHTML();
    html += [
      '<div class="vision" style="margin-top:20px">',
      '  <div class="vbox"><h4>VISION · 오늘의 사명</h4><ul>' + v.now.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>',
      '  <div class="vbox"><h4>MISSION · 인생의 큰 그림</h4><ul>' + v.big.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>',
      '</div>'
    ].join('\n');
    html += '<details class="half" style="margin-top:8px;border:0"><summary>지나온 30·40대 보기</summary><div class="card" style="margin-top:12px">' +
      PLAN.life.past.map(function (p) {
        return '<div class="tl-row" style="margin-bottom:12px"><div class="l">' + esc(p.title) + '</div><div class="items">' +
          p.rows.map(function (r) { return '<span>' + esc(r.label) + ': ' + r.items.map(esc).join(', ') + '</span>'; }).join('') + '</div></div>';
      }).join('') + '</div></details>';

    $('#panel-life').innerHTML = html;
  }

  /* ───────────── dream ───────────── */
  function dreamItems(row, col) {
    var key = row.id + ':' + col.id;
    var base = (row.cells[col.id] || []).map(function (t, i) {
      return { id: 'bd-' + key + '-' + i, text: STATE.dreams.text['bd-' + key + '-' + i] || t, base: true };
    }).filter(function (x) { return !STATE.dreams.hidden[x.id]; });
    var extra = (STATE.dreams.extra[key] || []).map(function (x) {
      return { id: x.id, text: x.text, base: false };
    });
    return base.concat(extra);
  }

  function renderDream() {
    var total = 0, doneAll = 0;
    PLAN.dream.rows.forEach(function (r) {
      PLAN.dream.columns.forEach(function (c) {
        dreamItems(r, c).forEach(function (it) { total++; if (STATE.dreams.done[it.id]) doneAll++; });
      });
    });
    var pct = total ? Math.round(doneAll / total * 100) : 0;

    var cols = PLAN.dream.columns.map(function (c) {
      var cTotal = 0, cDone = 0;
      PLAN.dream.rows.forEach(function (r) {
        dreamItems(r, c).forEach(function (it) { cTotal++; if (STATE.dreams.done[it.id]) cDone++; });
      });
      var cpct = cTotal ? Math.round(cDone / cTotal * 100) : 0;

      var groups = PLAN.dream.rows.map(function (r) {
        var items = dreamItems(r, c).map(function (it) {
          var isDone = !!STATE.dreams.done[it.id];
          return [
            '<div class="ditem ' + (isDone ? 'done' : '') + '">',
            '  <input type="checkbox" data-act="dream-toggle" data-id="' + it.id + '" ' + (isDone ? 'checked' : '') + '>',
            '  <span class="txt" contenteditable="true" data-act="dream-text" data-id="' + it.id + '">' + esc(it.text) + '</span>',
            '  <button class="del" data-act="dream-del" data-id="' + it.id + '" data-extra="' + (it.base ? 0 : 1) + '" title="숨기기">×</button>',
            '</div>'
          ].join('');
        }).join('');
        return '<div class="dgroup"><div class="gl">' + esc(r.label) + '</div>' + items +
          '<button class="dadd" data-act="dream-add" data-col="' + c.id + '" data-row="' + r.id + '">＋ 추가</button></div>';
      }).join('');

      var hiddenIds = [];
      PLAN.dream.rows.forEach(function (r) {
        (r.cells[c.id] || []).forEach(function (t, i) {
          var id = 'bd-' + r.id + ':' + c.id + '-' + i;
          if (STATE.dreams.hidden[id]) hiddenIds.push({ id: id, text: STATE.dreams.text[id] || t });
        });
      });
      var hiddenBlock = hiddenIds.length ? '<div class="dhidden">숨긴 항목 ' + hiddenIds.length + '개<br>' +
        hiddenIds.map(function (x) { return '<button data-act="dream-restore" data-id="' + x.id + '">' + esc(x.text) + ' ↩</button>'; }).join('') + '</div>' : '';

      return [
        '<section class="dcol">',
        '  <h3>' + esc(c.label) + '<span class="cnt">' + cDone + '/' + cTotal + '</span></h3>',
        '  <div class="bar"><i style="width:' + cpct + '%"></i></div>',
        groups,
        hiddenBlock,
        '</section>'
      ].join('\n');
    }).join('');

    $('#panel-dream').innerHTML = [
      '<div class="sec-head"><h2>빅 드림 리스트</h2><span class="aside">' + doneAll + ' / ' + total + ' 달성 · ' + pct + '%</span></div>',
      '<p class="lead">2005년 선언문에서 이어온 “되고 싶은 모습”을 5개의 시선으로 나눠 두었습니다. 이룬 것은 체크해 두세요.</p>',
      '<div class="bar lg" style="margin:16px 0 22px"><i style="width:' + pct + '%"></i></div>',
      '<div class="dream-grid">' + cols + '</div>'
    ].join('\n');
  }

  function addDream(rowId, colId) {
    var key = rowId + ':' + colId;
    if (!STATE.dreams.extra[key]) STATE.dreams.extra[key] = [];
    var id = 'dx' + uid();
    STATE.dreams.extra[key].push({ id: id, text: '새 꿈 항목', done: false });
    saveState(); renderDream();
    var node = $('#panel-dream [data-act="dream-text"][data-id="' + id + '"]');
    if (node) {
      node.focus();
      var range = document.createRange();
      range.selectNodeContents(node);
      var s = window.getSelection();
      s.removeAllRanges(); s.addRange(range);
    }
  }

  /* ───────────── declaration ───────────── */
  function renderDecl() {
    var d = PLAN.declaration;
    $('#panel-decl').innerHTML = [
      '<div class="decl-wrap">',
      '  <article class="decl">',
      '    <h2>' + esc(d.title) + '</h2>',
      '    <div class="date">' + esc(d.date) + ' · ' + esc(d.signature) + '</div>',
      d.paragraphs.map(function (p) {
        return '<p>' + p.map(function (line, i) {
          if (p.length === 1) return '<strong>' + esc(line) + '</strong>';
          return i === p.length - 1 ? '<strong>' + esc(line) + '</strong>' : '<span class="soft">' + esc(line) + '</span>';
        }).join('<br>') + '</p>';
      }).join(''),
      '    <div class="sign">' + esc(d.date) + ' <b>' + esc(d.signature) + '</b></div>',
      '  </article>',
      '  <section class="sec">',
      '    <div class="sec-head"><h2>올해의 핵심 다짐</h2><span class="aside">선언문 → 올해의 실천</span></div>',
      '    <p class="lead">' + esc(d.note) + '</p>',
      '    <ol class="pledges">',
      d.pledges.map(function (p) {
        return '<li class="pledge"><div class="q">“' + esc(p.quote) + '”</div><span class="tag">' + esc(p.tag) + '</span><div class="p">' + esc(p.practice) + '</div></li>';
      }).join(''),
      '    </ol>',
      '  </section>',
      '</div>'
    ].join('\n');
  }

  /* ───────────── ROI ───────────── */
  function finYearMonth(key) { return { y: Number(key.slice(0, 4)), m: Number(key.slice(5, 7)) }; }

  function renderROI() {
    refreshHeader();
    var key = view.finMonth;
    var ym = finYearMonth(key);
    var m = finPeek(key);
    var t = computeTotals(m.entries || []);
    var yt = yearFin(ym.y);
    var hours = Number(m.hours) || 0;
    var roi = t.biz > 0 ? Math.round((t.income - t.biz) / t.biz * 100) : null;
    var mult = t.biz > 0 ? Math.round(t.income / t.biz) : null;
    var hourly = hours > 0 ? Math.round(t.income / hours) : null;
    var yRoi = yt.biz > 0 ? Math.round((yt.income - yt.biz) / yt.biz * 100) : null;
    var yMult = yt.biz > 0 ? Math.round(yt.income / yt.biz) : null;
    var yHourly = yt.hours > 0 ? Math.round(yt.income / yt.hours) : null;

    var months = [];
    for (var i = 1; i <= 12; i++) {
      var mk = ym.y + '-' + pad(i);
      var md = STATE.finance[mk];
      var has = md && md.entries && md.entries.length;
      months.push('<button class="mon ' + (has ? 'has' : '') + '" data-act="fin-month" data-month="' + mk + '" aria-selected="' + (mk === key) + '">' + i + '월</button>');
    }

    var tgt = function (id, fb) {
      var found = PLAN.finance.targets.filter(function (x) { return x.id === id; })[0];
      return found || fb;
    };
    var incomeTarget = tgt('income', { monthly: 20000000 });
    var pensionTarget = tgt('pension', { monthly: 7500000 });

    var targets = PLAN.finance.targets.map(function (tg) {
      var cur = 0;
      if (tg.id === 'income') cur = yt.income;
      else if (tg.match) cur = yt.cats.saving[tg.match] || 0;
      var pct = tg.annual ? Math.round(cur / tg.annual * 100) : 0;
      return [
        '<article class="card goal-card">',
        '  <div class="gt"><h3>' + esc(tg.label) + '</h3><b>' + pct + '%</b></div>',
        '  <div class="bar"><i style="width:' + Math.min(100, pct) + '%"></i></div>',
        '  <div class="nums">' + won(cur) + ' <span>/ ' + won(tg.annual) + '</span></div>',
        '  <div class="note">' + esc(tg.note) + '<br>' + esc(tg.long) + '</div>',
        '</article>'
      ].join('\n');
    }).join('');

    var groups = ['income', 'expense', 'saving'].map(function (gtype) {
      var label = gtype === 'income' ? '수입' : gtype === 'expense' ? '지출' : '저축 · 적립';
      var list = m.entries.filter(function (x) { return x.type === gtype; });
      var sum = list.reduce(function (a, x) { return a + (Number(x.amount) || 0); }, 0);
      var rows = list.map(function (en) {
        var cats = PLAN.finance.categories[en.type] || [];
        return [
          '<div class="entry">',
          '  <select data-act="fin-edit" data-id="' + en.id + '" data-field="category">' +
            cats.map(function (c) { return '<option value="' + esc(c.name) + '"' + (c.name === en.category ? ' selected' : '') + '>' + esc(c.name) + '</option>'; }).join('') +
          '  </select>',
          '  <input type="text" data-act="fin-edit" data-id="' + en.id + '" data-field="memo" value="' + esc(en.memo || '') + '" placeholder="메모">',
          '  <input type="text" class="amount" inputmode="numeric" data-act="fin-edit" data-id="' + en.id + '" data-field="amount" value="' + comma(en.amount) + '">',
          '  <button class="del" data-act="fin-del" data-id="' + en.id + '" aria-label="삭제">×</button>',
          '</div>'
        ].join('');
      }).join('') || '<p class="empty">기록이 없습니다.</p>';
      return '<div class="entry-group"><h4>' + label + '<span class="sum">' + won(sum) + '</span></h4>' + rows + '</div>';
    }).join('');

    var catRows = Object.keys(t.cats.expense).sort(function (a, b) { return t.cats.expense[b] - t.cats.expense[a]; }).map(function (c) {
      var amt = t.cats.expense[c];
      var w = t.expense ? Math.round(amt / t.expense * 100) : 0;
      return '<div class="cb"><span>' + esc(c) + '</span><span class="bar"><i style="width:' + w + '%"></i></span><span class="amt">' + won(amt) + '</span></div>';
    }).join('');

    var flowRows = [];
    for (var j = 1; j <= 12; j++) {
      var fk = ym.y + '-' + pad(j);
      var ft = computeTotals((STATE.finance[fk] && STATE.finance[fk].entries) || []);
      flowRows.push('<tr class="clickable ' + (fk === key ? 'sel' : '') + '" data-act="flow-pick" data-month="' + fk + '"><td>' + j + '월</td><td>' + (ft.income ? comma(ft.income) : '—') + '</td><td>' + (ft.expense ? comma(ft.expense) : '—') + '</td><td>' + (ft.saving ? comma(ft.saving) : '—') + '</td><td>' + ((ft.income || ft.expense) ? comma(ft.net) : '—') + '</td></tr>');
    }

    var addOptions = function (type) {
      return (PLAN.finance.categories[type] || []).map(function (c) { return '<option value="' + esc(c.name) + '">' + esc(c.name) + '</option>'; }).join('');
    };

    $('#panel-roi').innerHTML = [
      '<div class="sec-head"><h2>나의 ROI 지표</h2><span class="aside">재정 · 성과 · ' + ym.y + '년</span></div>',

      '<div class="picker">',
      '  <button class="navbtn" data-act="fin-prev" aria-label="지난달">‹</button>',
      '  <div class="cur">' + ym.y + '년 ' + ym.m + '월<small>월간 수지</small></div>',
      '  <button class="navbtn" data-act="fin-next" aria-label="다음달">›</button>',
      '  <button class="today" data-act="fin-this">이번 달</button>',
      '</div>',
      '<div class="months">' + months.join('') + '</div>',

      '<div class="fin-top">',
      '  <div class="fin-tile"><div class="k">수입</div><div class="v">' + won(t.income) + '</div><div class="s">목표 ' + won(incomeTarget.monthly) + '의 ' + (t.income ? Math.round(t.income / incomeTarget.monthly * 100) : 0) + '%</div></div>',
      '  <div class="fin-tile"><div class="k">지출</div><div class="v">' + won(t.expense) + '</div><div class="s">사업 투입 ' + won(t.biz) + '</div></div>',
      '  <div class="fin-tile gold"><div class="k">적립</div><div class="v">' + won(t.saving) + '</div><div class="s">목표 ' + won(pensionTarget.monthly) + '의 ' + (t.saving ? Math.round(t.saving / pensionTarget.monthly * 100) : 0) + '%</div></div>',
      '  <div class="fin-tile ' + (t.net >= 0 ? 'pos' : 'neg') + '"><div class="k">순수익</div><div class="v">' + won(t.net) + '</div><div class="s">수입 − 지출</div></div>',
      '</div>',

      '<section class="sec">',
      '  <div class="sec-head"><h2>목표 수행률</h2><span class="aside">플랜과 연결</span></div>',
      '  <div class="card">',
      perfSummaryHTML(perfAll(weekScope(new Date())), perfAll(monthScope(key))),
      '    <div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap;align-items:center">',
      '      <button class="btn ghost" data-act="goto-week">이번 주 할 일 채우기</button>',
      '      <span class="roi-note">수행률이 오르면 이번 달 수입·적립 기록도 함께 채워 보세요. 성과와 재정이 한 화면에서 이어집니다.</span>',
      '    </div>',
      '  </div>',
      '</section>',

      '<section class="sec">',
      '  <div class="sec-head"><h2>목표 대비 달성률</h2><span class="aside">' + ym.y + '년 누적</span></div>',
      '  <div class="grid goals">' + targets + '</div>',
      '</section>',

      '<section class="sec">',
      '  <div class="sec-head"><h2>투입 대비 ROI</h2><span class="aside">사업 투입비 기준</span></div>',
      '  <div class="card">',
      '    <div class="roi-grid">',
      '      <div class="roi"><span class="k">이번 달 ROI</span><b>' + (roi === null ? '—' : comma(roi) + '%') + '</b><span class="s">' + (mult === null ? '사업 투입비를 기록하면 계산됩니다' : '수입 ÷ 투입비 ' + mult + '배') + '</span></div>',
      '      <div class="roi"><span class="k">시간당 수익</span><b>' + (hourly === null ? '—' : won(hourly)) + '</b><span class="s">' + (hourly === null ? '투입 시간을 적으면 계산됩니다' : hours + '시간 기준') + '</span></div>',
      '      <div class="roi"><span class="k">' + ym.y + '년 누적 ROI</span><b>' + (yRoi === null ? '—' : comma(yRoi) + '%') + '</b><span class="s">' + (yMult === null ? '아직 사업 투입비 기록 없음' : '수입 ÷ 투입비 ' + yMult + '배') + '</span></div>',
      '      <div class="roi"><span class="k">연 누적 시간당</span><b>' + (yHourly === null ? '—' : won(yHourly)) + '</b><span class="s">' + (yt.hours ? comma(yt.hours) + '시간 기준' : '투입 시간을 적으면 계산됩니다') + '</span></div>',
      '    </div>',
      '    <div class="roi-inputs">',
      '      <label>이번 달 투입 시간 <input type="number" min="0" step="0.5" data-act="fin-hours" value="' + (hours || '') + '" placeholder="0"> 시간</label>',
      '      <span class="roi-note">계획 기준 — 월 수입 2,000만 ÷ 운영비 20~50만 = <b>40~100배</b>. ROI는 (수입 − 사업 투입비) ÷ 사업 투입비입니다.</span>',
      '    </div>',
      '  </div>',
      '</section>',

      '<section class="sec">',
      '  <div class="sec-head"><h2>월별 내역</h2><span class="aside">' + ym.y + '년 ' + ym.m + '월 · 직접 추가·수정·삭제</span></div>',
      '  <div class="card">',
      '    <form class="add-entry" id="finAdd">',
      '      <select name="type"><option value="income">수입</option><option value="expense">지출</option><option value="saving">저축·적립</option></select>',
      '      <select name="category" id="finCat">' + addOptions('income') + '</select>',
      '      <input type="text" name="memo" placeholder="메모 (예: 1기 강좌 8명)">',
      '      <input type="text" name="amount" class="amount" inputmode="numeric" placeholder="금액 (원)">',
      '      <button type="submit" class="btn">추가</button>',
      '    </form>',
      groups,
      (catRows ? '<div class="field"><div class="label">지출 구성</div><div class="cat-break">' + catRows + '</div></div>' : ''),
      '  </div>',
      '</section>',

      '<section class="sec">',
      '  <div class="sec-head"><h2>' + ym.y + '년 월별 흐름</h2><span class="aside">줄을 누르면 그 달로 이동합니다</span></div>',
      '  <div class="card flow-wrap"><table class="flow">',
      '    <thead><tr><th>월</th><th>수입</th><th>지출</th><th>적립</th><th>순수익</th></tr></thead>',
      '    <tbody>' + flowRows.join('') + '</tbody>',
      '    <tfoot><tr><td>합계</td><td>' + comma(yt.income) + '</td><td>' + comma(yt.expense) + '</td><td>' + comma(yt.saving) + '</td><td>' + comma(yt.net) + '</td></tr></tfoot>',
      '  </table></div>',
      '</section>'
    ].join('\n');

    var form = $('#finAdd');
    if (form) {
      form.addEventListener('change', function (e) {
        if (e.target.name === 'type') refreshFinCategories();
      });
      form.addEventListener('submit', function (e) { e.preventDefault(); addEntry(); });
    }
  }

  function refreshFinCategories() {
    var form = $('#finAdd'); if (!form) return;
    var type = form.elements.type.value;
    var sel = form.elements.category;
    sel.innerHTML = (PLAN.finance.categories[type] || []).map(function (c) {
      return '<option value="' + esc(c.name) + '">' + esc(c.name) + '</option>';
    }).join('');
  }
  function addEntry() {
    var form = $('#finAdd'); if (!form) return;
    var type = form.elements.type.value;
    var category = form.elements.category.value;
    var memo = form.elements.memo.value.trim();
    var amount = parseNum(form.elements.amount.value);
    if (!amount) { toast('금액을 적어 주세요'); form.elements.amount.focus(); return; }
    var m = finMonth(view.finMonth);
    m.entries.push({ id: 'f' + uid(), type: type, category: category, memo: memo, amount: amount });
    saveState(); renderROI(); toast('기록을 추가했습니다');
  }

  /* ───────────── plan check ───────────── */
  function monthPeek(key) { return STATE.months[key] || { goals: seedGoals(), items: [], memo: '' }; }

  function monthlyPlanCost() {
    var sum = 0;
    PLAN.yearly.areas.forEach(function (a) {
      (a.timecost || []).forEach(function (t) {
        if (/저축|적립|0원/.test(t)) return;
        var m = t.match(/([\d,]+)\s*만/g);
        if (!m) return;
        var nums = m.map(function (x) { return parseNum(x); });
        sum += Math.max.apply(null, nums);
      });
    });
    return sum * 10000;
  }

  function recentChecks(n) {
    var out = 0;
    var mon = mondayOf(new Date());
    for (var i = 0; i < n; i++) {
      var k = weekKey(addDays(mon, -7 * i));
      if (STATE.weeks[k] && STATE.weeks[k].check && STATE.weeks[k].check.done) out++;
    }
    return out;
  }

  function checkData() {
    var items = [];
    var goals = allGoals();
    var links = {};
    var lifeTotal = 0, lifeLinked = 0;
    lifeEachItem(function (it) {
      var ls = lifeLinksFor(it.id);
      lifeTotal++;
      if (ls.length) lifeLinked++;
      ls.forEach(function (g) { links[g] = true; });
    });

    var unlinked = goals.filter(function (g) { return !links[g.id]; });
    if (unlinked.length) {
      items.push({ type: 'warn', title: '10년 목표와 연결되지 않은 연간 목표', detail: unlinked.map(function (g) { return g.label; }).join(', ') + ' — 인생 로드맵에서 ＋목표로 연결해 주세요.', act: 'goto-life', btn: '로드맵' });
    } else {
      items.push({ type: 'ok', title: '모든 연간 목표가 10년 계획과 연결되어 있습니다', detail: '목표 ' + goals.length + '개 모두 상위 계획을 가지고 있습니다.' });
    }

    if (lifeTotal - lifeLinked > 0) {
      items.push({ type: 'info', title: '아직 연간 목표로 내려오지 않은 10년 항목', detail: lifeTotal + '개 중 ' + lifeLinked + '개만 연결되어 있습니다. 다음 해 계획을 세울 때 하나씩 내려보내면 좋습니다.', act: 'goto-life', btn: '로드맵' });
    }

    var mk = currentMonthKey();
    var md = monthPeek(mk);
    var monthUnlinked = 0, monthFilled = 0;
    (md.goals || []).forEach(function (g, i) {
      var o = typeof g === 'string' ? { text: g, link: '' } : g;
      if (!o || !o.text) return;
      monthFilled++;
      if (!o.link) monthUnlinked++;
    });
    if (monthUnlinked) {
      items.push({ type: 'warn', title: '이번 달 목표에 상위 목표 연결이 없습니다', detail: monthUnlinked + '개 목표가 연결되지 않아 수행률이 집계되지 않습니다.', act: 'goto-month', btn: '월간' });
    } else if (monthFilled) {
      items.push({ type: 'ok', title: '이번 달 목표가 상위 목표와 연결되어 있습니다', detail: monthFilled + '개 목표의 수행률이 주간 To-Do에서 자동 집계됩니다.' });
    }

    var noTodo = goals.filter(function (g) { return goalTodos(g).length === 0; });
    if (noTodo.length) {
      items.push({ type: 'warn', title: 'To-Do가 배정되지 않은 목표', detail: noTodo.map(function (g) { return g.label; }).join(', ') + ' — 목표별 성과에서 주간·월간 할 일을 더해 주세요.', act: 'goto-year', btn: '성과' });
    }

    var weekly = goals.reduce(function (a, g) {
      return a + goalTodos(g).filter(function (t) { return t.cycle === 'week'; }).length;
    }, 0);
    var loadList = weekLoadList();
    var load = weekLoadHours(loadList);
    var limit = weekLimitHours();
    var top = loadList.slice(0, 3).map(function (x) { return x.label + ' ' + fmtHours(x.hours) + 'h'; }).join(' · ');
    items.push({
      type: load > limit ? 'warn' : 'ok',
      title: '주간 총 예상 시간 ' + fmtHours(load) + '시간 / 한도 ' + fmtHours(limit) + '시간',
      detail: load > limit
        ? '한도를 ' + fmtHours(Math.round((load - limit) * 10) / 10) + '시간 넘었습니다. 가장 큰 항목 — ' + (top || '없음') + '. 시간을 줄이거나 다음 주로 옮겨 보세요.'
        : '여유 ' + fmtHours(Math.round((limit - load) * 10) / 10) + '시간. 주간 반복 할 일 ' + weekly + '개 · 가장 큰 항목 — ' + (top || '없음') + '.',
      act: 'goto-week', btn: '주간'
    });

    var cost = monthlyPlanCost();
    var income = 0;
    PLAN.finance.targets.forEach(function (t) { if (t.id === 'income') income = t.monthly || 0; });
    if (cost && income) {
      var ratio = Math.round(cost / income * 100);
      items.push({
        type: ratio > 30 ? 'warn' : 'ok',
        title: '월 비용 합계 ' + won(cost) + ' (수입 목표의 ' + ratio + '%)',
        detail: ratio > 30 ? '플랜상 월 비용이 수입 목표의 30%를 넘습니다. 항목을 줄이거나 수입 목표를 다시 확인해 주세요.' : '플랜상 월 비용은 수입 목표의 ' + ratio + '%로 여유가 있습니다. 실제 지출은 ROI 지표에 기록해 주세요.',
        act: 'goto-roi', btn: 'ROI'
      });
    }

    var hasRoutine = false, hasRest = false;
    goals.forEach(function (g) {
      goalTodos(g).forEach(function (t) {
        if (/셀프 점검/.test(t.text)) hasRoutine = true;
        if (/가족|쉼|휴식/.test(t.text)) hasRest = true;
      });
    });
    var recent = recentChecks(4);
    if (!hasRoutine) {
      items.push({ type: 'warn', title: '주 1회 셀프 점검이 빠져 있습니다', detail: '선언문의 “미루는 습관을 보완하기 위해”에 맞춰 주간 점검 항목을 하나 넣어 주세요.', act: 'goto-week', btn: '주간' });
    } else if (recent === 0) {
      items.push({ type: 'warn', title: '최근 4주간 셀프 점검 기록이 없습니다', detail: '바쁠수록 15분 점검이 미루어지기 쉽습니다. 이번 주에 하나 기록해 보세요.', act: 'goto-week', btn: '주간' });
    } else {
      items.push({ type: 'ok', title: '최근 4주 중 ' + recent + '주 셀프 점검 기록', detail: '선언문의 자기 점검 조항을 지키고 있습니다.' });
    }
    if (!hasRest) {
      items.push({ type: 'info', title: '주간 To-Do에 가족·회복 항목이 없습니다', detail: '선언문의 가족 책임과 과로 경계를 위해 “가족과 주말 시간” 같은 항목을 하나 두는 편이 좋습니다.', act: 'goto-year', btn: '성과' });
    }

    var warns = items.filter(function (i) { return i.type === 'warn'; }).length;
    items.sort(function (a, b) {
      var rank = { warn: 0, info: 1, ok: 2 };
      return rank[a.type] - rank[b.type];
    });
    return { items: items, warns: warns, goals: goals.length, weekly: weekly, lifeTotal: lifeTotal, lifeLinked: lifeLinked, monthKey: mk };
  }

  function renderCheck() {
    var d = checkData();
    var n = northNumbers();
    var yr = yearProgress(view.year);
    var head = [
      '<div class="modal-sum">',
      '  <div class="msum"><b>' + n.overall + '%</b>전체 완성도</div>',
      '  <div class="msum"><b>' + yr.pct + '%</b>' + view.year + ' 진행률</div>',
      '  <div class="msum"><b>' + d.goals + '</b>목표 · 주간 To-Do ' + d.weekly + '</div>',
      '  <div class="msum"><b>' + d.warns + '</b>주의 항목</div>',
      '</div>',
      '<div class="wk-limit">',
      '  <span>주간 한도</span>',
      '  <input type="number" min="0" step="1" inputmode="decimal" data-act="week-limit" value="' + fmtHours(weekLimitHours()) + '" aria-label="주간 한도 시간">',
      '  <span>시간</span>',
      '  <em>할 일마다 붙은 예상 시간을 더해 한도와 비교합니다.</em>',
      '</div>'
    ].join('');
    var cards = d.items.map(function (it) {
      var ic = it.type === 'warn' ? '!' : it.type === 'ok' ? '✓' : 'i';
      return '<div class="chk ' + it.type + '"><span class="ic">' + ic + '</span><div class="chk-tx"><h4>' + esc(it.title) + '</h4><p>' + esc(it.detail) + '</p></div>' +
        (it.act ? '<button class="go" data-act="' + it.act + '">' + it.btn + '</button>' : '') + '</div>';
    }).join('');
    $('#checkBody').innerHTML = head + cards +
      '<p class="lead" style="margin-top:12px">이 점검은 보드 안의 계획·체크·기록만으로 계산합니다. 외부로 보내는 데이터는 없습니다.</p>';
  }

  function openCheck() {
    var el = $('#checkDate');
    if (el) el.textContent = dateKey(new Date());
    renderCheck();
    var m = $('#checkModal');
    if (m) m.hidden = false;
  }

  function summaryText() {
    var n = northNumbers();
    var yr = yearProgress(view.year);
    var L = [];
    L.push('[플래닝 보드 요약 · ' + dateKey(new Date()) + ']');
    L.push('북극성: ' + (STATE.northStar || PLAN.meta.northStar || ''));
    L.push('전체 완성도: ' + n.overall + '% (연간 ' + n.y + ' · 주간 ' + n.w + (n.life !== null ? ' · 10년 ' + n.life : '') + ')');
    L.push(view.year + '년 영역 진행률: ' + yr.pct + '% (' + yr.done + '/' + yr.total + ')');
    L.push('');
    L.push('■ 목표별 수행률 (이번 달 ' + currentMonthKey() + ')');
    allGoals().forEach(function (g) {
      var r = perfRate(g, monthScope(currentMonthKey()));
      var p = goalParentLabel(g);
      L.push('- ' + g.label + ': ' + r.pct + '% (' + r.done + '/' + r.total + ')' + (p ? ' · 상위: ' + p : ' · 상위 연결 없음'));
    });
    L.push('');
    L.push('■ 이번 달(' + view.monthKey + ') 핵심 목표');
    var md = monthPeek(view.monthKey);
    (md.goals || []).forEach(function (g, i) {
      var o = typeof g === 'string' ? { text: g, link: '' } : g;
      if (!o || !o.text) return;
      var goal = o.link ? goalById(o.link) : null;
      var rate = goal ? perfRate(goal, monthScope(view.monthKey)).pct : null;
      L.push((i + 1) + '. ' + o.text + (rate !== null ? ' — 수행률 ' + rate + '%' : ' — 상위 목표 연결 없음'));
    });
    L.push('');
    L.push('■ 이번 주 핵심 3가지 (' + weekKey(new Date()) + ')');
    var wd = STATE.weeks[weekKey(new Date())];
    if (wd && wd.core) {
      wd.core.forEach(function (c, i) { if (c.text) L.push((i + 1) + '. ' + (c.done ? '[완료] ' : '') + c.text); });
      if (!wd.core.some(function (c) { return c.text; })) L.push('(아직 비어 있음)');
    } else L.push('(아직 비어 있음)');
    L.push('');
    L.push('■ 이번 주 목표 To-Do');
    allGoals().forEach(function (g) {
      var todos = goalTodos(g).filter(function (t) { return t.cycle === 'week'; });
      if (!todos.length) return;
      L.push('- ' + g.label);
      todos.forEach(function (t) {
        L.push('  ' + (perfDone(g.id, weekKey(new Date()), t.id) ? '[x]' : '[ ]') + ' ' + t.text + ' (' + fmtHours(t.hours) + 'h)');
      });
    });
    L.push('- 주간 총 예상 시간: ' + fmtHours(weekLoadHours()) + '시간 / 한도 ' + fmtHours(weekLimitHours()) + '시간 (콘텐츠 주간 루틴 포함)');
    L.push('');
    L.push('■ 이 주 콘텐츠 (채널 + 키워드)');
    var cws = mondayOf(new Date());
    var anyContent = false;
    contentWeekItems(cws).forEach(function (x) {
      x.items.forEach(function (it) {
        anyContent = true;
        L.push('- ' + (x.date.getMonth() + 1) + '/' + x.date.getDate() + ' ' + contentTag(it.ch) + ': ' +
          (contentDone(it.id) ? '[x] ' : '[ ] ') + it.text);
      });
    });
    contentRoutine(weekKey(cws)).forEach(function (it) {
      if (!it.text) return;
      anyContent = true;
      L.push('- 주간 루틴 ' + contentTag(it.ch) + ': ' + (it.done ? '[x] ' : '[ ] ') + it.text);
    });
    if (!anyContent) L.push('(아직 비어 있음)');
    L.push('');
    var fy = Number(currentMonthKey().slice(0, 4));
    var yf = yearFin(fy);
    var mf = computeTotals(finPeek(currentMonthKey()).entries || []);
    L.push('■ 재정 (' + fy + '년 누적 / ' + currentMonthKey() + ')');
    L.push('- 수입: ' + won(yf.income) + ' / 이번 달 ' + won(mf.income));
    L.push('- 지출: ' + won(yf.expense) + ' (사업 투입 ' + won(yf.biz) + ') / 이번 달 ' + won(mf.expense));
    L.push('- 저축·적립: ' + won(yf.saving) + ' / 이번 달 ' + won(mf.saving));
    var roiM = mf.biz > 0 ? Math.round((mf.income - mf.biz) / mf.biz * 100) : null;
    L.push('- 이번 달 ROI: ' + (roiM === null ? '투입비 기록 없음' : roiM + '%') + ' / 투입 시간 ' + (Number(finPeek(currentMonthKey()).hours) || 0) + '시간');
    L.push('');
    L.push('■ 최근 4주 셀프 점검: ' + recentChecks(4) + '/4주');
    L.push('');
    L.push('이 계획의 균형·과부하·빠진 항목·우선순위를 검수해 주세요.');
    return L.join('\n');
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    toast(ok ? '요약을 복사했습니다. 필통에게 붙여넣어 주세요' : '복사하지 못했습니다');
  }
  function copySummary() {
    var text = summaryText();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        toast('요약을 복사했습니다. 필통에게 붙여넣어 주세요');
      }).catch(function () { fallbackCopy(text); });
    } else {
      fallbackCopy(text);
    }
  }

  /* ───────────── actions ───────────── */
  function refreshPerf() {
    if (view.tab === 'roi') renderROI();
    else if (view.tab === 'life') renderLife();
    else renderYearView();
  }

  function addMonthItem() {
    var input = $('#monthAdd');
    if (!input) return;
    var v = input.value.trim();
    if (!v) return;
    var d = monthData(view.monthKey);
    d.items.push({ id: 'm' + uid(), text: v, area: '', done: false });
    input.value = '';
    saveState(); renderMonth();
  }
  function addTask() {
    var input = $('#dayAdd');
    if (!input) return;
    var v = input.value.trim();
    if (!v) return;
    var d = dayData(dateKey(view.day));
    d.tasks.push({ id: 't' + uid(), text: v, done: false });
    input.value = '';
    saveState(); renderDay();
  }
  function addContentItem(dayKey) {
    var input = $('#contAdd');
    if (!input || !dayKey) return;
    var v = input.value.trim();
    if (!v) return;
    var sel = $('#contCh');
    var c = contentStore();
    if (!c.extra[dayKey]) c.extra[dayKey] = [];
    c.extra[dayKey].push({ id: 'cx' + uid(), ch: (sel && sel.value) || 'blog', text: v });
    input.value = '';
    saveState();
    renderDay();
  }
  function delContentItem(id, dayKey, isBase) {
    var c = contentStore();
    if (isBase) {
      c.hidden[id] = true;
      delete c.done[id];
      delete c.text[id];
    } else {
      c.extra[dayKey] = (c.extra[dayKey] || []).filter(function (x) { return x.id !== id; });
      delete c.done[id];
    }
    saveState();
    if (view.sub === 'week') renderWeek(); else renderDay();
  }
  function setYear(y) {
    if (STATE.years.indexOf(y) < 0) return;
    view.year = y;
    var now = new Date();
    if (y === now.getFullYear()) {
      view.monthKey = y + '-' + pad(now.getMonth() + 1);
      view.weekStart = mondayOf(now);
      view.day = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    } else {
      view.monthKey = y + '-01';
      view.weekStart = mondayOf(new Date(y, 0, 1));
      view.day = new Date(y, 0, 1);
    }
    view.stampWeek = null;
    renderYearly();
  }
  function addYear() {
    var max = Math.max.apply(null, STATE.years);
    var y = max + 1;
    STATE.years.push(y);
    STATE.years.sort(function (a, b) { return a - b; });
    areaStore(y);
    saveState();
    setYear(y);
    toast(y + '년 계획을 열었습니다');
  }
  function addGoalParent(itemId, label, sub, area) {
    var id = 'cg' + uid();
    STATE.customGoals.push({
      id: id, label: label, sub: sub || '', area: area || '',
      todos: [{ id: 't1', text: '이번 주 첫 걸음', cycle: 'week' }]
    });
    if (itemId) {
      if (!STATE.lifeLinks[itemId]) STATE.lifeLinks[itemId] = [];
      if (STATE.lifeLinks[itemId].indexOf(id) < 0) STATE.lifeLinks[itemId].push(id);
    }
    saveState();
    return id;
  }
  function goalToMonth(gid, monthKey) {
    var g = goalById(gid);
    if (!g) return;
    var md = monthData(monthKey);
    var exists = md.goals.some(function (x) { var o = typeof x === 'string' ? { text: x, link: '' } : x; return o.link === gid; });
    if (exists) { toast('이 달에 이미 연결되어 있습니다'); return; }
    md.goals.push({ text: g.label, link: gid });
    saveState(); renderYearView();
    toast('이 달의 목표로 내려보냈습니다');
  }

  /* ───────────── life editing actions ───────────── */
  function lifeAddItem(decId, rowIdx) {
    var d = lifeDecadeById(decId);
    if (!d || !d.rows[rowIdx]) return;
    var id = 'li' + uid();
    d.rows[rowIdx].items.push({ id: id, text: '새 항목' });
    saveState(); renderLife(); focusLifeItem(id);
  }

  function lifeDelItem(decId, itemId) {
    var d = lifeDecadeById(decId);
    if (!d) return;
    var hit = null, row = null, idx = -1;
    d.rows.forEach(function (r) {
      r.items.forEach(function (it, i) {
        if (!hit && it.id === itemId) { hit = it; row = r; idx = i; }
      });
    });
    if (!hit) return;
    row.items.splice(idx, 1);
    lifeData().trash.push({
      kind: 'item', tid: 'tr' + uid(), decadeId: d.id, decadeTitle: d.title,
      rowLabel: row.label, index: idx, item: { id: hit.id, text: hit.text }
    });
    saveState(); renderLife();
    toast('항목을 지웠습니다 · 아래에서 되살릴 수 있습니다');
  }

  function lifeRestoreItem(tid) {
    var L = lifeData();
    var idx = -1;
    L.trash.forEach(function (x, i) { if (x.tid === tid) idx = i; });
    if (idx < 0) return;
    var tr = L.trash[idx];
    var d = lifeDecadeById(tr.decadeId);
    if (!d) { toast('연령대가 없어 되살리지 못했습니다'); return; }
    var row = d.rows.filter(function (r) { return r.label === tr.rowLabel; })[0];
    if (!row) { row = { label: tr.rowLabel || '영역', items: [] }; d.rows.push(row); }
    if (!row.items.some(function (it) { return it.id === tr.item.id; })) {
      row.items.splice(Math.max(0, Math.min(Number(tr.index) || 0, row.items.length)), 0, tr.item);
    }
    L.trash.splice(idx, 1);
    view.lifeSel = tr.decadeId;
    L.sel = tr.decadeId;
    saveState(); renderLife(); toast('항목을 되살렸습니다');
  }

  function lifeDelRow(decId, rowIdx) {
    var L = lifeData();
    var d = lifeDecadeById(decId);
    if (!d || !d.rows[rowIdx]) return;
    var row = d.rows.splice(rowIdx, 1)[0];
    L.trash.push({ kind: 'row', tid: 'tr' + uid(), decadeId: d.id, decadeTitle: d.title, index: rowIdx, row: row });
    saveState(); renderLife();
    toast('영역을 지웠습니다 · 아래에서 되살릴 수 있습니다');
  }

  function lifeRestoreRow(tid) {
    var L = lifeData();
    var idx = -1;
    L.trash.forEach(function (x, i) { if (x.tid === tid) idx = i; });
    if (idx < 0) return;
    var tr = L.trash[idx];
    var d = lifeDecadeById(tr.decadeId);
    if (!d) { toast('연령대가 없어 되살리지 못했습니다'); return; }
    d.rows.splice(Math.max(0, Math.min(Number(tr.index) || 0, d.rows.length)), 0, tr.row);
    L.trash.splice(idx, 1);
    view.lifeSel = d.id;
    L.sel = d.id;
    saveState(); renderLife(); toast('영역을 되살렸습니다');
  }

  function lifeAddDecade() {
    var L = lifeData();
    var last = L.decades[L.decades.length - 1];
    var labels = (last && last.rows.length) ? last.rows.map(function (r) { return r.label; })
      : ['신체적 / 경제적', '정신적 / 자기개발', '사회적(가족) / 커뮤니케이션', '영적'];
    var d = {
      id: 'ld' + uid(), title: '새 연령대', range: '', head: '', base: false,
      rows: labels.map(function (label) { return { label: label, items: [] }; })
    };
    L.decades.push(d);
    view.lifeEdit = d.id;
    view.lifeSel = d.id;
    L.sel = d.id;
    saveState(); renderLife();
    var input = $('#panel-life [data-act="life-dec-title"][data-dec="' + d.id + '"]');
    if (input) { input.focus(); input.select(); }
    toast('연령대를 더했습니다 · 제목과 기간을 채워 주세요');
  }

  function lifeDelDecade(decId) {
    var L = lifeData();
    var idx = -1;
    L.decades.forEach(function (d, i) { if (d.id === decId) idx = i; });
    if (idx < 0) return;
    var d = L.decades[idx];
    L.decades.splice(idx, 1);
    L.trash.push({ kind: 'decade', tid: 'tr' + uid(), index: idx, decade: d });
    if (view.lifeEdit === decId) view.lifeEdit = null;
    if (view.lifeSel === decId) view.lifeSel = 'all';
    if (L.sel === decId) L.sel = 'all';
    saveState(); renderLife();
    toast('연령대를 지웠습니다 · 아래에서 되살릴 수 있습니다');
  }

  function lifeRestoreDecade(tid) {
    var L = lifeData();
    var idx = -1;
    L.trash.forEach(function (x, i) { if (x.tid === tid) idx = i; });
    if (idx < 0) return;
    var tr = L.trash[idx];
    if (L.decades.some(function (d) { return d.id === tr.decade.id; })) { L.trash.splice(idx, 1); saveState(); renderLife(); return; }
    L.decades.splice(Math.max(0, Math.min(Number(tr.index) || 0, L.decades.length)), 0, tr.decade);
    L.trash.splice(idx, 1);
    view.lifeSel = tr.decade.id;
    L.sel = tr.decade.id;
    saveState(); renderLife(); toast('연령대를 되살렸습니다');
  }

  function onClick(e) {
    var t = e.target.closest('[data-act]');
    if (!t) {
      if (e.target.id === 'checkModal') e.target.hidden = true;
      return;
    }
    var act = t.getAttribute('data-act');

    if (act === 'open-check') { openCheck(); return; }
    if (act === 'close-check') { var cm = $('#checkModal'); if (cm) cm.hidden = true; return; }
    if (act === 'copy-summary') { copySummary(); return; }
    if (act === 'goto-year') { var c1 = $('#checkModal'); if (c1) c1.hidden = true; setTab('yearly'); setSub('year'); return; }
    if (act === 'goto-month') { var c2 = $('#checkModal'); if (c2) c2.hidden = true; setTab('yearly'); setSub('month'); return; }
    if (act === 'goto-week') { var c3 = $('#checkModal'); if (c3) c3.hidden = true; setTab('yearly'); setSub('week'); return; }
    if (act === 'goto-life') { var c4 = $('#checkModal'); if (c4) c4.hidden = true; setTab('life'); return; }
    if (act === 'goto-roi') { var c5 = $('#checkModal'); if (c5) c5.hidden = true; setTab('roi'); return; }

    if (act === 'year-prev' || act === 'year-next') {
      var idx = STATE.years.indexOf(view.year);
      var next = STATE.years[idx + (act === 'year-next' ? 1 : -1)];
      if (next === undefined) { toast('＋ 연도 추가로 다음 해를 열 수 있습니다'); return; }
      setYear(next);
    } else if (act === 'year-add') {
      addYear();
    } else if (act === 'stamp') {
      view.stampWeek = t.getAttribute('data-week');
      renderYearView();
      var ed = $('#stampEditor');
      if (ed) ed.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } else if (act === 'close-stamp') {
      view.stampWeek = null; renderYearView();
    } else if (act === 'add-area-item') {
      var areaId = t.getAttribute('data-area');
      var st = areaState(areaId, view.year);
      st.extra.push({ id: 'x' + uid(), text: '새 실천 항목', done: false });
      saveState(); renderYearView();
    } else if (act === 'del-area-item') {
      var aid = t.getAttribute('data-area'), xid = t.getAttribute('data-id');
      var s = areaState(aid, view.year);
      s.extra = s.extra.filter(function (x) { return x.id !== xid; });
      delete s.done[xid]; delete s.text[xid];
      saveState(); renderYearView();
    } else if (act === 'month-select') {
      view.monthKey = t.getAttribute('data-month');
      renderMonth();
    } else if (act === 'month-prev' || act === 'month-next') {
      var my = Number(view.monthKey.slice(0, 4)), mm = Number(view.monthKey.slice(5, 7)) + (act === 'month-next' ? 1 : -1);
      if (mm < 1) { mm = 12; my--; } if (mm > 12) { mm = 1; my++; }
      view.monthKey = my + '-' + pad(mm);
      renderMonth();
    } else if (act === 'month-this') {
      var n = new Date();
      view.monthKey = n.getFullYear() + '-' + pad(n.getMonth() + 1);
      if (STATE.years.indexOf(n.getFullYear()) < 0) { STATE.years.push(n.getFullYear()); STATE.years.sort(); }
      view.year = n.getFullYear();
      renderYearly();
    } else if (act === 'add-month') {
      addMonthItem();
    } else if (act === 'del-month') {
      var md = monthData(view.monthKey);
      var id = t.getAttribute('data-id');
      md.items = md.items.filter(function (x) { return x.id !== id; });
      saveState(); renderMonth();
    } else if (act === 'pick-plan') {
      var d2 = monthData(view.monthKey);
      d2.items.push({ id: 'p' + uid(), text: t.getAttribute('data-text'), area: t.getAttribute('data-area'), done: false, fromPlan: true });
      saveState(); renderMonth(); toast('이 달에 담았습니다');
    } else if (act === 'add-month-goal') {
      var md2 = monthData(view.monthKey);
      md2.goals.push({ text: '', link: '' });
      saveState(); renderMonth();
    } else if (act === 'del-month-goal') {
      var md3 = monthData(view.monthKey);
      var gi = Number(t.getAttribute('data-i'));
      if (md3.goals.length <= 1) { toast('목표는 한 줄 이상 두어 주세요'); return; }
      md3.goals.splice(gi, 1);
      saveState(); renderMonth();
    } else if (act === 'pick-goal') {
      goalToMonth(t.getAttribute('data-goal'), view.monthKey);
    } else if (act === 'goal-to-month') {
      goalToMonth(t.getAttribute('data-goal'), view.monthKey);
    } else if (act === 'to-week') {
      setSub('week');
    } else if (act === 'week-prev' || act === 'week-next') {
      view.weekStart = addDays(view.weekStart, act === 'week-next' ? 7 : -7);
      renderWeek();
    } else if (act === 'week-this') {
      view.weekStart = mondayOf(new Date()); renderWeek();
    } else if (act === 'day-prev' || act === 'day-next') {
      view.day = addDays(view.day, act === 'day-next' ? 1 : -1);
      renderDay();
    } else if (act === 'day-this') {
      var now2 = new Date(); view.day = new Date(now2.getFullYear(), now2.getMonth(), now2.getDate()); renderDay();
    } else if (act === 'pick-day') {
      view.day = new Date(t.getAttribute('data-date') + 'T00:00:00');
      setSub('day');
    } else if (act === 'task-add') {
      addTask();
    } else if (act === 'cont-add') {
      addContentItem(t.getAttribute('data-date'));
    } else if (act === 'cont-del') {
      delContentItem(t.getAttribute('data-id'), t.getAttribute('data-date'), t.getAttribute('data-base') === '1');
    } else if (act === 'task-del') {
      var dd = dayData(dateKey(view.day));
      var tid = t.getAttribute('data-id');
      dd.tasks = dd.tasks.filter(function (x) { return x.id !== tid; });
      saveState(); renderDay();
    } else if (act === 'perf-add') {
      var gid = t.getAttribute('data-goal');
      if (!STATE.perf.extra[gid]) STATE.perf.extra[gid] = [];
      STATE.perf.extra[gid].push({ id: 'px' + uid(), text: '새 할 일', cycle: t.getAttribute('data-cycle') || 'week', hours: 0.5 });
      saveState(); refreshPerf();
    } else if (act === 'perf-del') {
      var gid2 = t.getAttribute('data-goal'), pid = t.getAttribute('data-todo');
      STATE.perf.extra[gid2] = (STATE.perf.extra[gid2] || []).filter(function (x) { return x.id !== pid; });
      saveState(); refreshPerf();
    } else if (act === 'goal-add') {
      addGoalParent('', '새 목표', '직접 만든 목표', '');
      refreshPerf();
      toast('새 목표를 만들었습니다');
    } else if (act === 'cal-to-task') {
      calAddTask(t.getAttribute('data-ev'), t.getAttribute('data-date'));
    } else if (act === 'life-goal') {
      var itemId = t.getAttribute('data-item');
      var found = findLifeItem(itemId);
      if (!found) return;
      addGoalParent(itemId, found.text, found.decade.title + ' · ' + found.row.label, found.row.label);
      renderLife();
      toast('연간 목표로 연결했습니다 · 목표별 성과에서 주간 To-Do를 더하세요');
    } else if (act === 'life-item-add') {
      lifeAddItem(t.getAttribute('data-dec'), Number(t.getAttribute('data-row')));
    } else if (act === 'life-pick') {
      var pick = t.getAttribute('data-dec');
      view.lifeSel = pick;
      lifeData().sel = pick;
      saveState(); renderLife();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (act === 'life-item-del') {
      lifeDelItem(t.getAttribute('data-dec'), t.getAttribute('data-id'));
    } else if (act === 'life-item-restore') {
      lifeRestoreItem(t.getAttribute('data-tid'));
    } else if (act === 'life-row-restore') {
      lifeRestoreRow(t.getAttribute('data-tid'));
    } else if (act === 'life-dec-add') {
      lifeAddDecade();
    } else if (act === 'life-dec-edit') {
      var editId = t.getAttribute('data-dec');
      view.lifeEdit = view.lifeEdit === editId ? null : editId;
      renderLife();
      if (view.lifeEdit) {
        var ti = $('#panel-life [data-act="life-dec-title"][data-dec="' + editId + '"]');
        if (ti) ti.focus();
      }
    } else if (act === 'life-dec-del') {
      lifeDelDecade(t.getAttribute('data-dec'));
    } else if (act === 'life-dec-restore') {
      lifeRestoreDecade(t.getAttribute('data-tid'));
    } else if (act === 'life-row-add') {
      var rd = lifeDecadeById(t.getAttribute('data-dec'));
      if (!rd) return;
      rd.rows.push({ label: '새 영역', items: [] });
      saveState(); renderLife();
      toast('영역을 더했습니다 · 이름을 눌러 고치세요');
    } else if (act === 'life-row-del') {
      lifeDelRow(t.getAttribute('data-dec'), Number(t.getAttribute('data-row')));
    } else if (act === 'goto-week') {
      setTab('yearly'); setSub('week');
    } else if (act === 'dream-add') {
      addDream(t.getAttribute('data-row'), t.getAttribute('data-col'));
    } else if (act === 'dream-del') {
      var bid = t.getAttribute('data-id');
      if (t.getAttribute('data-extra') === '1') {
        Object.keys(STATE.dreams.extra).forEach(function (k) {
          STATE.dreams.extra[k] = STATE.dreams.extra[k].filter(function (x) { return x.id !== bid; });
        });
      } else {
        STATE.dreams.hidden[bid] = true;
      }
      delete STATE.dreams.done[bid];
      saveState(); renderDream();
    } else if (act === 'dream-restore') {
      delete STATE.dreams.hidden[t.getAttribute('data-id')];
      saveState(); renderDream();
    } else if (act === 'fin-month') {
      view.finMonth = t.getAttribute('data-month'); renderROI();
    } else if (act === 'fin-this') {
      var t0 = new Date(); view.finMonth = t0.getFullYear() + '-' + pad(t0.getMonth() + 1); renderROI();
    } else if (act === 'fin-prev' || act === 'fin-next') {
      var fy = Number(view.finMonth.slice(0, 4)), fm = Number(view.finMonth.slice(5, 7)) + (act === 'fin-next' ? 1 : -1);
      if (fm < 1) { fm = 12; fy--; } if (fm > 12) { fm = 1; fy++; }
      view.finMonth = fy + '-' + pad(fm); renderROI();
    } else if (act === 'fin-del') {
      var fmd = finMonth(view.finMonth);
      var eid = t.getAttribute('data-id');
      fmd.entries = fmd.entries.filter(function (x) { return x.id !== eid; });
      saveState(); renderROI();
    } else if (act === 'flow-pick') {
      view.finMonth = t.getAttribute('data-month'); renderROI();
    }
  }

  function findLifeItem(itemId) {
    var hit = lifeFindItem(itemId);
    return hit ? { text: hit.item.text, row: hit.row, decade: hit.decade } : null;
  }

  function onChange(e) {
    var t = e.target;
    var act = t.getAttribute('data-act');
    if (!act) return;
    if (act === 'cal-area') {
      calSetArea(t.getAttribute('data-ev'), t.getAttribute('data-date'), t.value);
    } else if (act === 'year-select') {
      setYear(Number(t.value));
    } else if (act === 'toggle-area') {
      var st = areaState(t.getAttribute('data-area'), view.year);
      var id = t.getAttribute('data-id');
      if (t.checked) st.done[id] = true; else delete st.done[id];
      saveState(); renderYearView();
    } else if (act === 'toggle-month') {
      var md = monthData(view.monthKey);
      var it = md.items.filter(function (x) { return x.id === t.getAttribute('data-id'); })[0];
      if (it) { it.done = t.checked; saveState(); renderMonth(); }
    } else if (act === 'core-done') {
      weekData(weekKey(view.weekStart)).core[Number(t.getAttribute('data-i'))].done = t.checked;
      saveState(); renderWeek();
    } else if (act === 'week-check' || act === 'stamp-done') {
      var key = act === 'stamp-done' ? t.getAttribute('data-week') : weekKey(view.weekStart);
      var c = weekData(key).check;
      c.done = t.checked;
      saveState();
      if (act === 'stamp-done') renderYearView(); else renderWeek();
      if (c.done) toast('이 주 점검을 기록했습니다');
    } else if (act === 'task-toggle') {
      var day = dayData(dateKey(view.day));
      var task = day.tasks.filter(function (x) { return x.id === t.getAttribute('data-id'); })[0];
      if (task) { task.done = t.checked; saveState(); renderDay(); }
    } else if (act === 'cont-toggle') {
      var cc = contentStore();
      var ci = t.getAttribute('data-id');
      if (t.checked) cc.done[ci] = true; else delete cc.done[ci];
      saveState();
      if (view.sub === 'week') renderWeek(); else renderDay();
    } else if (act === 'contr-toggle') {
      var cw = contentStore();
      var ck = t.getAttribute('data-week') + '|' + t.getAttribute('data-id');
      if (t.checked) cw.done[ck] = true; else delete cw.done[ck];
      saveState(); renderWeek();
    } else if (act === 'perf-toggle') {
      perfSet(t.getAttribute('data-goal'), t.getAttribute('data-period'), t.getAttribute('data-todo'), t.checked);
      saveState(); refreshPerf();
    } else if (act === 'perf-hours') {
      var hg = t.getAttribute('data-goal'), ht = t.getAttribute('data-todo');
      var hv = Math.max(0, Number(String(t.value).replace(',', '.')) || 0);
      if (!STATE.perf.hours) STATE.perf.hours = {};
      if (t.getAttribute('data-base') === '1') {
        STATE.perf.hours[hg + '|' + ht] = hv;
      } else {
        (STATE.perf.extra[hg] || []).forEach(function (x) { if (x.id === ht) x.hours = hv; });
      }
      saveState(); refreshPerf();
    } else if (act === 'contr-hours') {
      var chk = t.getAttribute('data-week') + '|' + t.getAttribute('data-id');
      var chv = Math.max(0, Number(String(t.value).replace(',', '.')) || 0);
      contentStore().rhours[chk] = chv;
      saveState(); renderWeek();
    } else if (act === 'week-limit') {
      STATE.perf.weekLimit = Math.max(0, Number(String(t.value).replace(',', '.')) || 0);
      saveState(); renderCheck();
    } else if (act === 'dream-toggle') {
      var did = t.getAttribute('data-id');
      if (t.checked) STATE.dreams.done[did] = true; else delete STATE.dreams.done[did];
      saveState(); renderDream();
    } else if (act === 'week-jump') {
      if (t.value) { view.weekStart = mondayOf(new Date(t.value + 'T00:00:00')); renderWeek(); }
    } else if (act === 'day-jump') {
      if (t.value) { view.day = new Date(t.value + 'T00:00:00'); renderDay(); }
    } else if (act === 'month-goal-link') {
      var md4 = monthData(view.monthKey);
      var g = monthGoalObj(md4, Number(t.getAttribute('data-i')));
      g.link = t.value;
      saveState(); renderMonth();
    } else if (act === 'fin-edit' || act === 'fin-hours') {
      onFinChange(t);
    }
  }

  function onInput(e) {
    var t = e.target;
    var act = t.getAttribute('data-act');
    if (!act) return;
    if (act === 'area-memo') {
      areaState(t.getAttribute('data-area'), view.year).memo = t.value;
      saveState();
    } else if (act === 'month-goal') {
      var md = monthData(view.monthKey);
      monthGoalObj(md, Number(t.getAttribute('data-i'))).text = t.value;
      saveState();
    } else if (act === 'month-memo') {
      monthData(view.monthKey).memo = t.value;
      saveState();
      var b = $('#view-month .mon[aria-selected="true"]');
      if (b) b.classList.add('has');
    } else if (act === 'core-text') {
      weekData(weekKey(view.weekStart)).core[Number(t.getAttribute('data-i'))].text = t.value;
      saveState();
    } else if (act === 'week-note') {
      weekData(weekKey(view.weekStart)).check.note = t.value;
      saveState();
    } else if (act === 'contr-text') {
      var cs = contentStore();
      cs.rtext[t.getAttribute('data-week') + '|' + t.getAttribute('data-id')] = t.value;
      saveState();
    } else if (act === 'stamp-note') {
      weekData(t.getAttribute('data-week')).check.note = t.value;
      saveState();
    } else if (act === 'day-memo') {
      dayData(dateKey(view.day)).memo = t.value;
      saveState();
    } else if (act === 'life-dec-title' || act === 'life-dec-range' || act === 'life-dec-head') {
      var ld = lifeDecadeById(t.getAttribute('data-dec'));
      if (!ld) return;
      var lf = act === 'life-dec-title' ? 'title' : act === 'life-dec-range' ? 'range' : 'head';
      ld[lf] = t.value;
      saveState();
      var card = t.closest('.tl-card');
      if (card) {
        if (lf === 'title') {
          var h3 = card.querySelector('.tl-head h3'); if (h3) h3.textContent = t.value || '연령대';
          var gh = card.querySelector('.ghost'); if (gh) gh.textContent = lifeGhost(t.value);
        } else if (lf === 'range') {
          var rg = card.querySelector('.tl-head .range'); if (rg) rg.textContent = t.value;
        } else {
          var hd = card.querySelector('.tl-head .head'); if (hd) hd.textContent = t.value;
        }
      }
    }
  }

  function onBlur(e) {
    var t = e.target;
    if (!t.getAttribute) return;
    var act = t.getAttribute('data-act');
    var text = (t.textContent || '').trim();

    if (act === 'life-dec-title') {
      var lead = lifeDecadeById(t.getAttribute('data-dec'));
      if (lead && !String(t.value || '').trim()) { lead.title = '연령대'; saveState(); renderLife(); }
      return;
    }
    if (t.getAttribute('contenteditable') !== 'true') return;
    if (act === 'month-item-text') {
      var md = STATE.months[view.monthKey];
      var it = md && md.items.filter(function (x) { return x.id === t.getAttribute('data-id'); })[0];
      if (it) { it.text = text; saveState(); }
    } else if (act === 'cont-text') {
      var cs = contentStore();
      var cid = t.getAttribute('data-id');
      if (t.getAttribute('data-base') === '1') {
        if (text) cs.text[cid] = text; else delete cs.text[cid];
      } else {
        var cdk = t.getAttribute('data-date');
        (cs.extra[cdk] || []).forEach(function (x) { if (x.id === cid) x.text = text || '새 콘텐츠'; });
      }
      saveState();
    } else if (act === 'area-item-text') {
      var aid = t.getAttribute('data-area'), id = t.getAttribute('data-id');
      var st = areaState(aid, view.year);
      if (t.getAttribute('data-extra') === '1') {
        var ex = st.extra.filter(function (x) { return x.id === id; })[0];
        if (ex) ex.text = text || '새 실천 항목';
      } else if (text) {
        st.text[id] = text;
      } else {
        delete st.text[id];
      }
      saveState();
    } else if (act === 'task-text') {
      var d = dayData(dateKey(view.day));
      var task = d.tasks.filter(function (x) { return x.id === t.getAttribute('data-id'); })[0];
      if (task) task.text = text;
      saveState();
    } else if (act === 'dream-text') {
      var did = t.getAttribute('data-id');
      if (did.indexOf('dx') === 0) {
        Object.keys(STATE.dreams.extra).forEach(function (k) {
          STATE.dreams.extra[k].forEach(function (x) { if (x.id === did) x.text = text || '새 꿈 항목'; });
        });
      } else if (text) {
        STATE.dreams.text[did] = text;
      } else {
        delete STATE.dreams.text[did];
      }
      saveState();
    } else if (act === 'perf-text') {
      var pg = t.getAttribute('data-goal'), pt = t.getAttribute('data-todo');
      if (t.getAttribute('data-base') === '1') {
        if (text) STATE.perf.text[pg + '|' + pt] = text; else delete STATE.perf.text[pg + '|' + pt];
      } else {
        (STATE.perf.extra[pg] || []).forEach(function (x) { if (x.id === pt) x.text = text || '새 할 일'; });
      }
      saveState();
    } else if (act === 'north-star') {
      if (!text) { t.textContent = PLAN.meta.northStar || ''; STATE.northStar = ''; }
      else STATE.northStar = text === (PLAN.meta.northStar || '') ? '' : text;
      saveState();
    } else if (act === 'life-item-text') {
      var lhit = lifeFindItem(t.getAttribute('data-id'));
      if (!lhit) return;
      if (!text) { renderLife(); return; }
      if (text !== lhit.item.text) { lhit.item.text = text; saveState(); }
    } else if (act === 'life-row-label') {
      var ldc = lifeDecadeById(t.getAttribute('data-dec'));
      var lrow = ldc && ldc.rows[Number(t.getAttribute('data-row'))];
      if (!lrow) return;
      if (!text) { renderLife(); return; }
      if (text !== lrow.label) { lrow.label = text; saveState(); }
    }
  }

  function onKey(e) {
    if (e.key !== 'Enter') return;
    if (e.target.id === 'monthAdd') { e.preventDefault(); addMonthItem(); return; }
    if (e.target.id === 'dayAdd') { e.preventDefault(); addTask(); return; }
    if (e.target.id === 'contAdd') { e.preventDefault(); addContentItem(dateKey(view.day)); return; }
    if (e.target.getAttribute && e.target.getAttribute('contenteditable') === 'true') {
      e.preventDefault();
      e.target.blur();
    }
  }

  function onFinChange(t) {
    var act = t.getAttribute('data-act');
    if (act === 'fin-hours') {
      var m = finMonth(view.finMonth);
      m.hours = Math.max(0, Number(String(t.value).replace(/[^0-9.]/g, '')) || 0);
      saveState(); renderROI();
      return;
    }
    var m2 = finMonth(view.finMonth);
    var id = t.getAttribute('data-id');
    var field = t.getAttribute('data-field');
    var e = m2.entries.filter(function (x) { return x.id === id; })[0];
    if (!e) return;
    if (field === 'amount') { e.amount = parseNum(t.value); t.value = comma(e.amount); }
    else if (field === 'memo') { e.memo = t.value; }
    else if (field === 'category') { e.category = t.value; }
    saveState();
    if (field !== 'memo') renderROI();
  }

  /* ───────────── backup / print ───────────── */
  function exportBackup() {
    var payload = { app: 'my-planning-board', v: 3, exportedAt: new Date().toISOString(), plan: PLAN, state: STATE };
    var iv = crypto.getRandomValues(new Uint8Array(12));
    crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: AAD }, KEY, new TextEncoder().encode(JSON.stringify(payload)))
      .then(function (ct) {
        var file = {
          app: 'my-planning-board', v: 3, encrypted: true, kdf: VAULT.kdf, iter: VAULT.iter,
          salt: VAULT.salt, iv: b64e(iv), ct: b64e(ct), exportedAt: new Date().toISOString()
        };
        var blob = new Blob([JSON.stringify(file, null, 1)], { type: 'application/json' });
        var a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = '플래닝보드_백업_' + dateKey(new Date()).replace(/-/g, '') + '.json';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 3000);
        toast('백업 파일을 내려받았습니다');
      })
      .catch(function (err) { errors.push('export: ' + err.message); toast('백업을 만들지 못했습니다'); });
  }

  function importBackup(file) {
    file.text().then(function (txt) {
      var obj;
      try { obj = JSON.parse(txt); } catch (e) { throw new Error('JSON 형식이 아닙니다'); }
      if (!obj.encrypted) return obj;
      if (obj.salt !== VAULT.salt) throw new Error('다른 설정으로 만든 백업입니다');
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(obj.iv), additionalData: AAD }, KEY, b64d(obj.ct))
        .then(function (pt) { return JSON.parse(new TextDecoder().decode(pt)); });
    }).then(function (data) {
      var st = data.state || data;
      if (!st || typeof st !== 'object' || (!st.areas && !st.months && !st.days && !st.finance)) throw new Error('백업 내용을 찾지 못했습니다');
      if (!confirm('지금 보드의 체크·메모·수지 기록을 백업 파일의 내용으로 바꿉니다.\n계속할까요?')) return;
      STATE = normalize(st);
      return saveState(true).then(function () {
        initView();
        renderAll();
        toast('백업을 불러왔습니다');
      });
    }).catch(function (err) {
      errors.push('import: ' + err.message);
      toast(err.message === '다른 설정으로 만든 백업입니다' ? '이 보드의 비밀번호로 만든 백업만 불러올 수 있습니다' : '백업을 불러오지 못했습니다: ' + err.message);
    });
  }

  function doPrint() {
    var opened = $$('details').filter(function (d) { return !d.open; });
    opened.forEach(function (d) { d.open = true; });
    setTimeout(function () {
      window.print();
      setTimeout(function () { opened.forEach(function (d) { d.open = false; }); }, 400);
    }, 120);
  }

  /* ───────────── boot ───────────── */
  function showApp(key, plan) {
    KEY = key; PLAN = plan;
    return loadState().then(function (r) {
      STATE = r.state;
      return openCalendar(key).then(function (cal) {
        CALDATA = cal;
        initView();
        buildShell();
        renderAll();
        var lock = document.getElementById('lock');
        lock.classList.add('closing');
        document.getElementById('app').hidden = false;
        document.title = PLAN.meta.title;
        setTimeout(function () { lock.style.display = 'none'; }, 380);
        if (r.warn) toast(r.warn);
        saveState(true);
      });
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    var form = document.getElementById('lockForm');
    var input = document.getElementById('pw');
    var msg = document.getElementById('lockMsg');
    var btn = document.getElementById('lockBtn');
    var stayBox = document.getElementById('stayLogin');
    var tries = 0;

    if (!window.VAULT) {
      msg.className = 'lock-msg';
      msg.textContent = '보드 데이터를 불러오지 못했습니다. 페이지를 새로 고쳐 주세요.';
      btn.disabled = true;
      return;
    }

    // ‘이 기기에서 로그인 유지’ — 한 번도 고른 적이 없으면 체크(기본값).
    // 지난번에 직접 체크를 풀었다면 그 선택을 기억한다.
    var pref = null;
    try { pref = localStorage.getItem(STAY_PREF_KEY); } catch (e) { /* 저장소 사용 불가 */ }
    if (stayBox) stayBox.checked = pref !== '0';
    if (stayBox) {
      stayBox.addEventListener('change', function () {
        try { localStorage.setItem(STAY_PREF_KEY, stayBox.checked ? '1' : '0'); } catch (e) { /* 무시 */ }
        // 체크를 풀면 이미 저장된 열쇠도 바로 지운다.
        if (!stayBox.checked) clearStayKey();
      });
    }

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var pw = input.value;
      var stay = !!(stayBox && stayBox.checked);
      if (!pw) { msg.className = 'lock-msg'; msg.textContent = '비밀번호를 입력해 주세요.'; return; }
      btn.disabled = true;
      msg.className = 'lock-msg busy';
      msg.textContent = '여는 중…';
      openVault(pw, stay).then(function (res) {
        return showApp(res.key, res.plan);
      }).catch(function () {
        tries++;
        btn.disabled = false;
        input.value = '';
        input.focus();
        msg.className = 'lock-msg';
        msg.textContent = '비밀번호가 맞지 않습니다. 다시 확인해 주세요.';
        if (tries >= 3) {
          setTimeout(function () { msg.textContent = '비밀번호가 맞지 않습니다. 대소문자와 띄어쓰기를 확인해 주세요.'; }, 1200);
        }
      });
    });

    // 이 기기에 저장된 열쇠가 있으면 비밀번호를 묻지 않고 바로 연다.
    if (readStayKey()) {
      btn.disabled = true;
      msg.className = 'lock-msg busy';
      msg.textContent = '이 기기에서 여는 중…';
      autoUnlock().then(function (opened) {
        if (opened) {
          toast('이 기기에서 자동으로 열렸습니다 · 상단 🔒 잠금으로 잠글 수 있습니다');
          return;
        }
        btn.disabled = false;
        msg.className = 'lock-msg';
        msg.textContent = '';
        if (input) input.focus();
      }).catch(function () {
        btn.disabled = false;
        msg.className = 'lock-msg';
        msg.textContent = '';
        if (input) input.focus();
      });
    } else if (input) {
      input.focus();
    }
  });
})();
