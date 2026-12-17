'use strict';

const $ = (id) => document.getElementById(id);
const state = { me: null, chats: [], current: null, messages: [], reply: null, ws: null, tab: 'chats' };

// إنشاء العناصر بدون innerHTML لمنع حقن الأكواد (XSS)
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

async function api(path, method = 'GET', body) {
  const options = { method, headers: {} };
  if (body instanceof FormData) options.body = body;
  else if (body) {
    options.body = JSON.stringify(body);
    options.headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && state.me) location.reload();
    throw new Error(typeof data.detail === 'string' ? data.detail : 'حصل خطأ، حاول تاني');
  }
  return data;
}

let toastTimer;
function toast(text) {
  $('toast').textContent = text;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($('toast').hidden = true), 3500);
}
const guard = (fn) => async (...args) => {
  try { await fn(...args); } catch (err) { toast(err.message); }
};

const arDigits = '٠١٢٣٤٥٦٧٨٩';
const toAscii = (s) => s.replace(/[٠-٩]/g, (d) => arDigits.indexOf(d));
const timeOf = (ts) => new Date(ts * 1000).toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' });
const dayOf = (ts) => new Date(ts * 1000).toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long' });
const fileUrl = (id) => `/files/${id}`;

function avatar(name, fileId) {
  if (fileId) return el('img', { className: 'avatar', src: fileUrl(fileId), alt: '' });
  return el('span', { className: 'avatar', textContent: (name || '?').trim().charAt(0) });
}

function preview(m) {
  if (!m) return '';
  if (m.deleted) return 'تم حذف الرسالة';
  const icons = { image: '📷 صورة', video: '🎬 فيديو', audio: '🎤 رسالة صوتية', file: '📄 ملف' };
  return m.text || icons[m.kind] || '';
}

/* ───────────── تسجيل الدخول ───────────── */
const auth = { phone: '', ticket: '' };

function showStep(name) {
  for (const form of document.querySelectorAll('.step')) form.hidden = form.id !== `step-${name}`;
  $('auth-error').textContent = '';
  $(`step-${name}`).querySelector('input, select')?.focus();
}

function onSubmit(id, handler) {
  $(id).addEventListener('submit', async (e) => {
    e.preventDefault();
    const button = e.target.querySelector('.primary');
    button.disabled = true;
    $('auth-error').textContent = '';
    try { await handler(); } catch (err) { $('auth-error').textContent = err.message; }
    button.disabled = false;
  });
}

async function requestCode() {
  const { sms } = await api('/api/auth/request', 'POST', { phone: auth.phone });
  showStep('code');
  $('code-hint').textContent = sms
    ? `بعتنا رسالة SMS على ${auth.phone}`
    : `وضع التجربة: الكود مطبوع في نافذة تشغيل السيرفر (للرقم ${auth.phone})`;
}

function authNext(result) {
  if (result.step === 'done') return location.reload();
  auth.ticket = result.ticket;
  showStep(result.step);
}

onSubmit('step-phone', async () => {
  const local = toAscii($('phone').value).replace(/[^\d+]/g, '');
  auth.phone = local.startsWith('+') ? local : $('country').value + local.replace(/^0+/, '');
  await requestCode();
});
onSubmit('step-code', async () =>
  authNext(await api('/api/auth/verify', 'POST', { phone: auth.phone, code: $('code').value })));
onSubmit('step-pin', async () =>
  authNext(await api('/api/auth/pin', 'POST', { ticket: auth.ticket, pin: $('pin').value })));
onSubmit('step-profile', async () =>
  authNext(await api('/api/auth/register', 'POST', {
    ticket: auth.ticket, name: $('reg-name').value, about: $('reg-about').value,
    pin: $('reg-pin').value, accept_terms: $('reg-terms').checked,
  })));
$('resend').onclick = () => requestCode().catch((e) => ($('auth-error').textContent = e.message));
for (const b of document.querySelectorAll('.back')) b.onclick = () => showStep('phone');

/* ───────────── قائمة المحادثات ───────────── */
let listSequence = 0;
async function loadChats() {
  const sequence = ++listSequence;
  const chats = await api('/api/chats');
  if (sequence !== listSequence) return;
  state.chats = chats;
  renderChatList();
  if (state.current) {
    const fresh = chats.find((c) => c.id === state.current.id);
    if (fresh) { state.current = fresh; renderHeader(); } else closeChat();
  }
}

function renderChatList() {
  const term = $('filter').value.trim().toLowerCase();
  const items = state.chats
    .filter((c) => c.title.toLowerCase().includes(term))
    .map((c) => {
      const button = el('button', { className: `row${state.current?.id === c.id ? ' active' : ''}` },
        avatar(c.title, c.avatar),
        el('span', { className: 'grow' },
          el('span', { className: 'top' }, el('strong', { textContent: c.title }),
            el('time', { textContent: c.last ? timeOf(c.last.created_at) : '' })),
          el('span', { className: 'top' }, el('small', { textContent: preview(c.last) }),
            c.unread > 0 && el('span', { className: 'badge', textContent: c.unread }))));
      button.onclick = guard(() => openChat(c.id));
      return el('li', {}, button);
    });
  $('chat-list').replaceChildren(...items);
  if (!items.length) $('chat-list').append(el('li', { className: 'row muted', textContent: 'مفيش محادثات لسه' }));
  const unread = state.chats.reduce((n, c) => n + c.unread, 0);
  document.title = unread ? `(${unread}) مرسال` : 'مرسال';
}

/* ───────────── المحادثة المفتوحة ───────────── */
async function openChat(id) {
  if (!state.chats.some((c) => c.id === id)) await loadChats();
  state.current = state.chats.find((c) => c.id === id);
  if (!state.current) return;
  state.reply = null;
  $('reply-bar').hidden = true;
  $('empty').hidden = true;
  $('chat').hidden = false;
  $('app').classList.add('in-chat');
  $('messages').replaceChildren();
  renderHeader();
  await loadMessages();
  renderChatList();
  markRead();
}

function closeChat() {
  state.current = null;
  $('chat').hidden = true;
  $('empty').hidden = false;
  $('app').classList.remove('in-chat');
  renderChatList();
}

async function loadMessages() {
  const id = state.current.id;
  const messages = await api(`/api/chats/${id}/messages`);
  if (state.current?.id !== id) return;
  state.messages = messages;
  state.hasOlder = messages.length === 50;
  renderMessages(true);
}

function lastSeenText(user) {
  if (user.online) return 'متصل الآن';
  if (!user.last_seen) return user.phone;
  return `آخر ظهور ${dayOf(user.last_seen)} ${timeOf(user.last_seen)}`;
}

function renderHeader() {
  const c = state.current;
  $('chat-avatar').replaceChildren(avatar(c.title, c.avatar));
  $('chat-title').textContent = c.title;
  if (!c.typing) $('chat-sub').textContent = c.is_group ? c.members.map((m) => m.name).join('، ') : lastSeenText(c.peer);
  $('btn-voice-call').hidden = $('btn-video-call').hidden = c.is_group;
  updateTicks();
}

function markRead() {
  if (state.current && !document.hidden) api(`/api/chats/${state.current.id}/read`, 'POST').catch(() => {});
}

function tickState(m) {
  const c = state.current;
  if (m.id <= c.read_upto) return ['✓✓', 'ticks read', 'تمت القراءة'];
  if (m.id <= c.delivered_upto) return ['✓✓', 'ticks', 'تم التوصيل'];
  return ['✓', 'ticks', 'تم الإرسال'];
}

function updateTicks() {
  for (const m of state.messages) {
    const node = document.querySelector(`[data-ticks="${m.id}"]`);
    if (node) [node.textContent, node.className, node.title] = tickState(m);
  }
}

function media(m) {
  if (!m.file) return null;
  const src = fileUrl(m.file.id);
  if (m.kind === 'image') return el('img', { src, alt: m.file.name, onload: keepBottom });
  if (m.kind === 'video') return el('video', { src, controls: true, preload: 'metadata' });
  if (m.kind === 'audio') return el('audio', { src, controls: true, preload: 'metadata' });
  return el('a', { href: src }, '📄 ', el('bdi', { textContent: m.file.name }), ' ', el('bdi', { textContent: `(${Math.ceil(m.file.size / 1024)} KB)` }));
}

let stickToBottom = true;
function keepBottom() {
  if (stickToBottom) $('messages').scrollTop = $('messages').scrollHeight;
}
$('messages').addEventListener('scroll', () => {
  const box = $('messages');
  stickToBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
});

function bubble(m) {
  const mine = m.sender_id === state.me.id;
  const node = el('div', { className: `msg${mine ? ' mine' : ''}` });
  node.dataset.id = m.id;
  if (state.current.is_group && !mine) node.append(el('div', { className: 'who', textContent: m.sender_name }));
  if (m.forwarded && !m.deleted) node.append(el('div', { className: 'muted', textContent: '↪ رسالة محولة' }));
  if (m.reply) {
    node.append(el('div', { className: 'quote' }, el('b', { textContent: m.reply.sender_name }),
      el('div', { textContent: preview(m.reply) })));
  }
  if (m.deleted) node.append(el('div', { className: 'muted', textContent: '🚫 تم حذف هذه الرسالة' }));
  else node.append(...[media(m), m.text && el('div', { className: 'text', textContent: m.text })].filter(Boolean));
  const ticks = el('span');
  if (mine) {
    ticks.dataset.ticks = m.id;
    [ticks.textContent, ticks.className, ticks.title] = tickState(m);
  }
  node.append(el('div', { className: 'meta' },
    m.edited && !m.deleted && el('span', { textContent: 'معدلة' }),
    el('span', { textContent: timeOf(m.created_at) }), mine && ticks));
  node.onclick = (e) => {
    if (!['A', 'AUDIO', 'VIDEO'].includes(e.target.tagName) && !String(getSelection())) messageMenu(m);
  };
  return node;
}

function renderMessages(toBottom) {
  const box = $('messages');
  const wasAt = box.scrollHeight - box.scrollTop;
  const nodes = [];
  if (state.hasOlder) nodes.push(el('button', { className: 'older', textContent: 'عرض رسائل أقدم', onclick: guard(loadOlder) }));
  let day = '';
  for (const m of state.messages) {
    if (dayOf(m.created_at) !== day) {
      day = dayOf(m.created_at);
      nodes.push(el('div', { className: 'day', textContent: day }));
    }
    nodes.push(m.kind === 'system' ? el('div', { className: 'system', textContent: m.text }) : bubble(m));
  }
  box.replaceChildren(...nodes);
  stickToBottom = toBottom;
  box.scrollTop = toBottom ? box.scrollHeight : box.scrollHeight - wasAt;
}

async function loadOlder() {
  const id = state.current.id;
  const older = await api(`/api/chats/${id}/messages?before=${state.messages[0].id}`);
  if (state.current?.id !== id) return;
  state.hasOlder = older.length === 50;
  state.messages = [...older, ...state.messages];
  renderMessages(false);
}

/* ───────────── النوافذ ───────────── */
function dialog(title, ...content) {
  const close = el('button', { textContent: 'إغلاق', type: 'button', onclick: () => $('dialog').close() });
  $('dialog-body').replaceChildren(el('h3', { textContent: title }), ...content.filter(Boolean),
    el('div', { className: 'actions' }, close));
  if (!$('dialog').open) $('dialog').showModal();
}

const action = (label, fn, className = '') =>
  el('button', { type: 'button', textContent: label, className, onclick: guard(fn) });

function messageMenu(m) {
  if (m.deleted) return dialog('الرسالة', action('حذف عندي', () => removeMessage(m, false), 'danger'));
  const mine = m.sender_id === state.me.id;
  dialog('الرسالة',
    action('رد', () => {
      state.reply = m;
      $('reply-text').textContent = `رد على ${m.sender_name}: ${preview(m)}`;
      $('reply-bar').hidden = false;
      $('dialog').close();
      $('text').focus();
    }),
    m.text && action('نسخ', async () => { await navigator.clipboard.writeText(m.text); $('dialog').close(); }),
    action('تحويل', () => dialog('تحويل إلى', ...state.chats.map((c) => action(c.title, async () => {
      await api(`/api/messages/${m.id}/forward`, 'POST', { chat_id: c.id });
      $('dialog').close();
      toast('تم التحويل');
    })))),
    mine && m.kind === 'text' && !m.forwarded && action('تعديل', () => {
      const input = el('textarea', { value: m.text, rows: 3, maxLength: 4000 });
      dialog('تعديل الرسالة', input, action('حفظ', async () => {
        await api(`/api/messages/${m.id}`, 'PUT', { text: input.value });
        $('dialog').close();
      }, 'primary'));
    }),
    action('حذف عندي', () => removeMessage(m, false), 'danger'),
    mine && action('حذف عند الجميع', () => removeMessage(m, true), 'danger'));
}

async function removeMessage(m, everyone) {
  await api(`/api/messages/${m.id}?everyone=${everyone}`, 'DELETE');
  $('dialog').close();
}

const fullPhone = (value) => {
  const v = toAscii(value).replace(/[^\d+]/g, '');
  if (!v || v.startsWith('+')) return v;
  // رقم محلي: نستخدم مفتاح دولة المستخدم الحالي
  const codes = [...$('country').options].map((o) => o.value);
  const mine = codes.find((c) => state.me.phone.startsWith(c)) || '+20';
  return mine + v.replace(/^0+/, '');
};
const phoneInput = (placeholder) => el('input', { type: 'tel', dir: 'ltr', placeholder });

$('btn-new-chat').onclick = () => {
  const phone = phoneInput('01012345678');
  dialog('محادثة جديدة', el('label', { textContent: 'رقم الموبايل' }), phone,
    action('بدء المحادثة', async () => {
      const { id } = await api('/api/chats/direct', 'POST', { phone: fullPhone(phone.value) });
      $('dialog').close();
      await openChat(id);
    }, 'primary'));
};

$('btn-new-group').onclick = () => {
  const title = el('input', { maxLength: 50, placeholder: 'اسم المجموعة' });
  const phones = el('textarea', { rows: 4, dir: 'ltr', placeholder: '01012345678\n01098765432' });
  dialog('مجموعة جديدة', title, el('label', { textContent: 'أرقام الأعضاء (رقم في كل سطر)' }), phones,
    action('إنشاء', async () => {
      const list = phones.value.split('\n').map(fullPhone).filter(Boolean);
      const { id } = await api('/api/chats/group', 'POST', { title: title.value, phones: list });
      $('dialog').close();
      await openChat(id);
    }, 'primary'));
};

$('chat-info').onclick = () => {
  const c = state.current;
  const clear = action('مسح المحادثة عندي', async () => {
    if (!confirm('مسح كل الرسائل عندك؟')) return;
    await api(`/api/chats/${c.id}/clear`, 'POST');
    $('dialog').close();
    await loadMessages();
  }, 'danger');
  if (!c.is_group) {
    const p = c.peer;
    return dialog(p.name, avatar(p.name, p.avatar), el('div', { textContent: p.phone, dir: 'ltr' }),
      el('div', { textContent: p.about }), clear,
      action(c.blocked_by_me ? 'إلغاء الحظر' : 'حظر', async () => {
        await api(`/api/users/${p.id}/block`, c.blocked_by_me ? 'DELETE' : 'POST');
        $('dialog').close();
      }, 'danger'));
  }
  const members = c.members.map((m) => el('div', { className: 'list-row' }, avatar(m.name, m.avatar),
    el('span', { className: 'grow', textContent: m.name + (m.is_admin ? ' (مشرف)' : '') }),
    c.is_admin && m.id !== state.me.id && action('إزالة', async () => {
      await api(`/api/chats/${c.id}/members/${m.id}`, 'DELETE');
      $('dialog').close();
    }, 'danger')));
  const phone = phoneInput('رقم عضو جديد');
  dialog(c.title, ...members,
    c.is_admin && phone,
    c.is_admin && action('إضافة عضو', async () => {
      await api(`/api/chats/${c.id}/members`, 'POST', { phone: fullPhone(phone.value) });
      $('dialog').close();
    }, 'primary'),
    clear,
    action('مغادرة المجموعة', async () => {
      if (!confirm('تغادر المجموعة؟')) return;
      await api(`/api/chats/${c.id}/members/${state.me.id}`, 'DELETE');
      $('dialog').close();
    }, 'danger'));
};

$('btn-search').onclick = () => {
  const input = el('input', { type: 'search', placeholder: 'كلمة البحث' });
  const results = el('div');
  input.oninput = guard(async () => {
    const q = input.value.trim();
    if (!q) return results.replaceChildren();
    const found = await api(`/api/chats/${state.current.id}/search?q=${encodeURIComponent(q)}`);
    results.replaceChildren(...found.map((m) => el('p', { textContent: `${m.sender_name} (${dayOf(m.created_at)}): ${m.text}` })));
    if (!found.length) results.append(el('p', { className: 'muted', textContent: 'مفيش نتائج' }));
  });
  dialog('بحث في المحادثة', input, results);
};

async function uploadFile(file, name) {
  if (file.size > 16 * 1024 * 1024) throw new Error('الملف أكبر من 16 ميجا');
  const form = new FormData();
  form.append('file', file, name || file.name);
  return api('/api/upload', 'POST', form);
}

$('btn-settings').onclick = () => {
  const me = state.me;
  const name = el('input', { value: me.name, maxLength: 40 });
  const about = el('input', { value: me.about, maxLength: 140, placeholder: 'نبذة' });
  const photo = el('input', { type: 'file', accept: 'image/*' });
  const current = el('input', { type: 'password', placeholder: 'رمز PIN الحالي', maxLength: 6, hidden: !me.has_pin });
  const next = el('input', { type: 'password', placeholder: 'رمز PIN الجديد (6 أرقام)', maxLength: 6 });
  const savePin = async (value) => {
    await api('/api/me/pin', 'PUT', { current: current.value, new: value });
    state.me = await api('/api/me');
    $('dialog').close();
    toast('تم تحديث التحقق بخطوتين');
  };
  dialog('الإعدادات',
    el('div', { textContent: me.phone, dir: 'ltr' }), name, about,
    el('label', { textContent: 'الصورة الشخصية' }), photo,
    action('حفظ البيانات', async () => {
      const image = photo.files[0] ? (await uploadFile(photo.files[0])).id : me.avatar;
      await api('/api/me', 'PUT', { name: name.value, about: about.value, avatar: image });
      state.me = await api('/api/me');
      renderMe();
      $('dialog').close();
    }, 'primary'),
    el('hr'), el('strong', { textContent: 'التحقق بخطوتين' }), current, next,
    action('حفظ الرمز', () => { if (!next.value) throw new Error('اكتب الرمز الجديد'); return savePin(next.value); }),
    me.has_pin && action('إلغاء الرمز', () => savePin(''), 'danger'),
    el('hr'),
    action('تفعيل الإشعارات', async () => toast(await Notification.requestPermission() === 'granted' ? 'اتفعلت' : 'مرفوضة من المتصفح')),
    action('تسجيل الخروج', async () => { await api('/api/auth/logout', 'POST'); location.reload(); }, 'danger'),
    action('تسجيل الخروج من كل الأجهزة', async () => { await api('/api/auth/logout_all', 'POST'); location.reload(); }, 'danger'));
};

function renderMe() {
  $('my-avatar').replaceChildren(avatar(state.me.name, state.me.avatar));
}

/* ───────────── الإرسال ───────────── */
async function sendMessage(extra) {
  const chatId = state.current.id;
  await api(`/api/chats/${chatId}/messages`, 'POST', { reply_to: state.reply?.id, ...extra });
  state.reply = null;
  $('reply-bar').hidden = true;
}

let sending = false;
const submitText = guard(async () => {
  const text = $('text').value.trim();
  if (!text || sending) return;
  sending = true;
  try {
    await sendMessage({ text });
    $('text').value = '';
    $('emoji-panel').hidden = true;
  } finally { sending = false; }
});
$('composer').addEventListener('submit', (e) => { e.preventDefault(); submitText(); });

let lastTyping = 0;
$('text').addEventListener('input', () => {
  if (state.ws?.readyState === 1 && Date.now() - lastTyping > 2000) {
    lastTyping = Date.now();
    state.ws.send(JSON.stringify({ type: 'typing', chat_id: state.current.id }));
  }
});
$('text').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && matchMedia('(pointer: fine)').matches) {
    e.preventDefault();
    $('composer').requestSubmit();
  }
});
$('btn-attach').onclick = () => $('file-input').click();
$('file-input').onchange = guard(async () => {
  const file = $('file-input').files[0];
  $('file-input').value = '';
  if (!file) return;
  const chatId = state.current.id;
  toast('جاري رفع الملف...');
  const uploaded = await uploadFile(file);
  if (state.current?.id !== chatId) return;
  await sendMessage({ file_id: uploaded.id });
});
$('reply-cancel').onclick = () => { state.reply = null; $('reply-bar').hidden = true; };

const emojis = '😀 😂 🤣 😊 😍 😘 😎 🤔 😅 😢 😭 😡 🥰 😴 🤲 👍 👎 👏 🙏 💪 👌 ✌️ 👋 ❤️ 💔 🔥 🎉 🌹 ☕ ⚽ ✅ ❌'.split(' ');
$('emoji-panel').append(...emojis.map((e) => el('button', {
  type: 'button', textContent: e, onclick: () => { $('text').value += e; $('text').focus(); },
})));
$('btn-emoji').onclick = () => ($('emoji-panel').hidden = !$('emoji-panel').hidden);

// تسجيل الرسائل الصوتية: ضغطة للبدء وضغطة للإرسال
let recorder = null;
$('btn-record').onclick = guard(async () => {
  if (recorder) return recorder.stop();
  if (!navigator.mediaDevices) throw new Error('الميكروفون يحتاج HTTPS أو localhost');
  const chatId = state.current.id;
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  const chunks = [];
  recorder = new MediaRecorder(stream);
  recorder.ondataavailable = (e) => chunks.push(e.data);
  recorder.onstop = guard(async () => {
    const type = recorder.mimeType;
    recorder = null;
    $('btn-record').classList.remove('recording');
    stream.getTracks().forEach((t) => t.stop());
    if (state.current?.id !== chatId) return toast('اتلغى التسجيل لأنك سبت المحادثة');
    const blob = new Blob(chunks, { type });
    const uploaded = await uploadFile(blob, type.includes('mp4') ? 'voice.m4a' : 'voice.webm');
    await sendMessage({ file_id: uploaded.id });
  });
  recorder.start();
  $('btn-record').classList.add('recording');
  toast('جاري التسجيل... اضغط 🎤 تاني للإرسال');
});

/* ───────────── الحالة ───────────── */
async function loadStatuses() {
  const groups = await api('/api/statuses');
  const add = el('button', { className: 'row' }, avatar('+'),
    el('span', { className: 'grow' }, el('strong', { textContent: 'إضافة حالة' }),
      el('small', { textContent: 'تختفي بعد 24 ساعة' })));
  add.onclick = () => {
    const text = el('textarea', { rows: 3, maxLength: 500, placeholder: 'اكتب حالتك' });
    const color = el('input', { type: 'color', value: '#4f46b8' });
    const photo = el('input', { type: 'file', accept: 'image/*' });
    dialog('حالة جديدة', text, el('label', { textContent: 'لون الخلفية' }), color,
      el('label', { textContent: 'أو صورة' }), photo,
      action('نشر', async () => {
        const file = photo.files[0] ? (await uploadFile(photo.files[0])).id : null;
        await api('/api/statuses', 'POST', { text: text.value, color: color.value, file_id: file });
        $('dialog').close();
        await loadStatuses();
      }, 'primary'));
  };
  const items = groups.map((g) => {
    const face = avatar(g.name, g.avatar);
    if (g.items.some((s) => !s.seen) && g.user_id !== state.me.id) face.classList.add('ring');
    const row = el('button', { className: 'row' }, face,
      el('span', { className: 'grow' },
        el('strong', { textContent: g.user_id === state.me.id ? 'حالتي' : g.name }),
        el('small', { textContent: timeOf(g.items.at(-1).created_at) })));
    row.onclick = () => showStory(g, 0);
    return el('li', {}, row);
  });
  $('status-list').replaceChildren(el('li', {}, add), ...items);
}

function showStory(group, index) {
  const s = group.items[index];
  const close = () => { $('story').hidden = true; loadStatuses().catch(() => {}); };
  if (!s) return close();
  const body = el('div', { className: 'body' },
    s.file_id && el('img', { src: fileUrl(s.file_id), alt: '' }), el('div', { textContent: s.text }));
  body.style.background = s.color;
  const mine = group.user_id === state.me.id;
  $('story').replaceChildren(
    el('strong', { textContent: `${group.name} · ${timeOf(s.created_at)} · ${index + 1}/${group.items.length}` }),
    body,
    mine && el('small', { textContent: s.viewers.length ? `شافها: ${s.viewers.join('، ')}` : 'لسه محدش شافها' }),
    el('div', { className: 'call-actions' },
      el('button', { textContent: index + 1 < group.items.length ? 'التالي' : 'تم', onclick: () => showStory(group, index + 1) }),
      mine && action('حذف', async () => { await api(`/api/statuses/${s.id}`, 'DELETE'); close(); }),
      el('button', { textContent: 'إغلاق', onclick: close })));
  $('story').hidden = false;
  if (!mine) api(`/api/statuses/${s.id}/view`, 'POST').catch(() => {});
}

function switchTab(tab) {
  state.tab = tab;
  $('tab-chats').classList.toggle('active', tab === 'chats');
  $('tab-status').classList.toggle('active', tab === 'status');
  $('chat-list').hidden = $('filter').hidden = tab !== 'chats';
  $('status-list').hidden = tab !== 'status';
  if (tab === 'status') loadStatuses().catch((e) => toast(e.message));
}

/* ───────────── المكالمات (WebRTC) ───────────── */
let call = null;
const rtcConfig = { iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] };

function signal(target, actionName, extra = {}) {
  if (state.ws?.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'call', chat_id: target.chatId, call_id: target.id,
      action: actionName, video: target.video, ...extra }));
  }
}

function showCall(name, status, incoming) {
  $('call').hidden = false;
  $('call-name').textContent = name;
  $('call-state').textContent = status;
  $('call-accept').hidden = !incoming;
  $('call-mute').hidden = incoming;
  $('call-mute').textContent = 'كتم';
}

function endCall(notify = true, message = '') {
  if (!call) return;
  if (notify) signal(call, call.incoming && !call.pc ? 'reject' : 'end');
  call.stream?.getTracks().forEach((t) => t.stop());
  call.pc?.close();
  call = null;
  $('remote-video').srcObject = $('local-video').srcObject = null;
  $('call').hidden = true;
  if (message) toast(message);
}

async function connectPeer(current) {
  if (!navigator.mediaDevices) throw new Error('المكالمات تحتاج HTTPS أو localhost');
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: current.video });
  if (call !== current) { stream.getTracks().forEach((t) => t.stop()); return false; }
  current.stream = stream;
  current.pc = new RTCPeerConnection(rtcConfig);
  stream.getTracks().forEach((t) => current.pc.addTrack(t, stream));
  $('local-video').srcObject = stream;
  $('local-video').hidden = !current.video;
  current.pc.onicecandidate = (e) => e.candidate && signal(current, 'ice', { candidate: e.candidate });
  current.pc.ontrack = (e) => ($('remote-video').srcObject = e.streams[0]);
  current.pc.onconnectionstatechange = () => {
    if (call !== current) return;
    if (current.pc.connectionState === 'connected') $('call-state').textContent = 'متصل';
    if (current.pc.connectionState === 'failed') endCall(true, 'فشل الاتصال');
  };
  return true;
}

async function flushIce(current) {
  while (current.pc?.remoteDescription && current.ice.length) await current.pc.addIceCandidate(current.ice.shift());
}

async function startCall(video) {
  if (call) return;
  const chat = state.current;
  const current = { id: Math.random().toString(36).slice(2), chatId: chat.id, video, ice: [] };
  call = current;
  showCall(chat.title, 'جاري الاتصال...', false);
  try {
    if (!(await connectPeer(current))) return;
    await current.pc.setLocalDescription(await current.pc.createOffer());
    signal(current, 'offer', { sdp: current.pc.localDescription });
  } catch (err) { endCall(false); throw err; }
}

async function acceptCall() {
  const current = call;
  $('call-accept').hidden = true;
  $('call-mute').hidden = false;
  $('call-state').textContent = 'جاري التوصيل...';
  try {
    if (!(await connectPeer(current))) return;
    await current.pc.setRemoteDescription(current.offer);
    await current.pc.setLocalDescription(await current.pc.createAnswer());
    signal(current, 'answer', { sdp: current.pc.localDescription });
    await flushIce(current);
  } catch (err) { endCall(true); throw err; }
}

async function onCallSignal(data) {
  if (data.action === 'offer') {
    const incoming = { id: data.call_id, chatId: data.chat_id, video: data.video, offer: data.sdp, incoming: true, ice: [] };
    if (call) return signal(incoming, 'busy');
    call = incoming;
    showCall(data.from.name, data.video ? 'مكالمة فيديو واردة' : 'مكالمة صوتية واردة', true);
    notify(data.from.name, 'مكالمة واردة');
    return;
  }
  if (!call || data.call_id !== call.id) return;
  if (data.action === 'answer') { await call.pc.setRemoteDescription(data.sdp); await flushIce(call); }
  else if (data.action === 'ice') { call.ice.push(data.candidate); await flushIce(call); }
  else {
    const reasons = { reject: 'تم رفض المكالمة', busy: 'المستخدم مشغول', unavailable: 'المستخدم غير متصل', end: 'انتهت المكالمة' };
    endCall(false, reasons[data.action] || '');
  }
}

$('btn-voice-call').onclick = guard(() => startCall(false));
$('btn-video-call').onclick = guard(() => startCall(true));
$('call-accept').onclick = guard(acceptCall);
$('call-end').onclick = () => endCall(true);
$('call-mute').onclick = () => {
  const track = call?.stream?.getAudioTracks()[0];
  if (!track) return;
  track.enabled = !track.enabled;
  $('call-mute').textContent = track.enabled ? 'كتم' : 'إلغاء الكتم';
};

/* ───────────── الأحداث اللحظية ───────────── */
function notify(title, body) {
  if (document.hidden && window.Notification?.permission === 'granted') {
    new Notification(title, { body, icon: '/static/logo.svg' });
  }
}

let listTimer;
const scheduleChats = () => {
  clearTimeout(listTimer);
  listTimer = setTimeout(() => loadChats().catch(() => {}), 120);
};
let typingTimer;

const handlers = {
  message({ chat_id, message }) {
    if (state.current?.id === chat_id && !state.messages.some((m) => m.id === message.id)) {
      const mine = message.sender_id === state.me.id;
      state.messages.push(message);
      renderMessages(mine || stickToBottom);
      if (!mine) markRead();
    }
    if (message.sender_id !== state.me.id) notify(message.sender_name, preview(message));
    scheduleChats();
  },
  message_update({ chat_id, message }) {
    if (state.current?.id === chat_id) {
      const i = state.messages.findIndex((m) => m.id === message.id);
      if (i >= 0) { state.messages[i] = message; renderMessages(stickToBottom); }
    }
    scheduleChats();
  },
  receipts({ chat_id, delivered_upto, read_upto }) {
    if (state.current?.id === chat_id) {
      Object.assign(state.current, { delivered_upto, read_upto });
      updateTicks();
    }
    scheduleChats();
  },
  refresh({ chat_id }) {
    loadChats().then(() => {
      if (state.current && state.current.id === chat_id) return loadMessages();
    }).catch(() => {});
  },
  typing({ chat_id, name }) {
    if (state.current?.id !== chat_id) return;
    state.current.typing = true;
    $('chat-sub').textContent = state.current.is_group ? `${name} يكتب...` : 'يكتب...';
    clearTimeout(typingTimer);
    typingTimer = setTimeout(() => {
      if (state.current) { state.current.typing = false; renderHeader(); }
    }, 3000);
  },
  presence: scheduleChats,
  call: (data) => onCallSignal(data).catch(() => endCall(true, 'تعذر إتمام المكالمة')),
};

function connect() {
  state.ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`);
  state.ws.onmessage = (e) => {
    const data = JSON.parse(e.data);
    handlers[data.type]?.(data);
  };
  state.ws.onopen = () => {
    loadChats().then(() => state.current && loadMessages()).catch(() => {});
  };
  state.ws.onclose = (e) => {
    if (e.code === 4401) return location.reload();
    setTimeout(connect, 2000);
  };
}

/* ───────────── البداية ───────────── */
$('filter').oninput = renderChatList;
$('tab-chats').onclick = () => switchTab('chats');
$('tab-status').onclick = () => switchTab('status');
$('btn-back').onclick = closeChat;
$('btn-theme').onclick = () => {
  const dark = document.documentElement.classList.toggle('dark');
  localStorage.setItem('theme', dark ? 'dark' : 'light');
};
document.addEventListener('visibilitychange', () => !document.hidden && markRead());
if ((localStorage.getItem('theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark') {
  document.documentElement.classList.add('dark');
}

(async () => {
  try {
    state.me = await api('/api/me');
  } catch {
    $('auth').hidden = false;
    showStep('phone');
    return;
  }
  $('app').hidden = false;
  renderMe();
  connect();
})();
