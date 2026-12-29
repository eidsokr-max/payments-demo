/* =========================================================================
   المحاكاة: خمس خطوات الدفع، كلها في المتصفح.
   مفيش سيرفر، مفيش إنترنت، مفيش مفاتيح، مفيش فلوس.
   الـ HMAC هنا بيتحسب بجد (SHA-256 مكتوب تحت)، عشان تشوف التوقيع بيتغير
   لما حد يلمس الرسالة.
   ========================================================================= */

/* ------------------------- SHA-256 + HMAC (بجد) ------------------------- */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

function sha256Bytes(bytes) {
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const len = bytes.length;
  const totalLen = (((len + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(totalLen);
  buf.set(bytes);
  buf[len] = 0x80;

  const view = new DataView(buf.buffer);
  const bitLen = len * 8;
  view.setUint32(totalLen - 8, Math.floor(bitLen / 4294967296), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);

  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) >>> 0;
      const s1 = (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];

    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + t1) >>> 0;
      d = c; c = b; b = a;
      a = (t1 + t2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
  return out;
}

const encoder = new TextEncoder();

function toHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hmacSha256(keyString, messageBytes) {
  let keyBytes = encoder.encode(keyString);
  if (keyBytes.length > 64) keyBytes = sha256Bytes(keyBytes);

  const block = new Uint8Array(64);
  block.set(keyBytes);

  const inner = new Uint8Array(64 + messageBytes.length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = block[i] ^ 0x36;
    outer[i] = block[i] ^ 0x5c;
  }
  inner.set(messageBytes, 64);
  outer.set(sha256Bytes(inner), 64);

  return toHex(sha256Bytes(outer));
}

/* ------------------------------ الحالة ------------------------------ */

const SECRET = 'demo_secret_change_me'; // في الحقيقي ده مفتاح البوابة، ومحدش يشوفه
const PRODUCT = { name: 'موبايل X100 — 128 جيجا', amountCents: 850000, currency: 'EGP' };

const state = {
  step: 1,
  order: null,
  intention: null,
  webhookBody: null,
  webhookSignature: null,
  tampered: false,
  paid: false,
};

const STEP_LABELS = [
  'نية الدفع',
  'صفحة البوابة',
  'العميل بيدفع',
  'الويب هوك',
  'التأكيد',
];

const stage = document.getElementById('stage');
const consoleEl = document.getElementById('console');
const stepsEl = document.getElementById('steps');
const lanes = {
  customer: document.getElementById('lane-customer'),
  merchant: document.getElementById('lane-merchant'),
  gateway: document.getElementById('lane-gateway'),
};

/* ------------------------------ أدوات ------------------------------ */

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function now() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

function log(message, cls = '') {
  const line = document.createElement('div');
  line.className = 'line';
  line.innerHTML = `<span class="t">${now()}</span>  <span class="${cls}">${escapeHtml(message)}</span>`;
  consoleEl.appendChild(line);
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

function escapeHtml(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function jsonHtml(value) {
  const json = JSON.stringify(value, null, 2);
  return escapeHtml(json).replace(/("(?:[^"\\]|\\.)*")(\s*:)?/g, (match, str, colon) => {
    if (colon) return `<span class="k">${str}</span>${colon}`;
    return `<span class="s">${str}</span>`;
  });
}

function money(cents) {
  return (cents / 100).toLocaleString('en-EG', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function setLanes({ active, done = [] }) {
  Object.entries(lanes).forEach(([name, el]) => {
    el.classList.toggle('active', name === active);
    el.classList.toggle('done', done.includes(name));
  });
}

function renderSteps() {
  stepsEl.innerHTML = STEP_LABELS.map((label, index) => {
    const number = index + 1;
    const cls = state.step === number ? 'active' : state.step > number ? 'done' : '';
    const mark = state.step > number ? '✓' : number;
    return `<div class="step-chip ${cls}"><span class="n">${mark}</span>${label}</div>`;
  }).join('');
}

/* ------------------------------ الخطوات ------------------------------ */

function render() {
  renderSteps();
  stage.classList.remove('fade-in');
  void stage.offsetWidth; // إعادة تشغيل الأنيميشن
  stage.classList.add('fade-in');

  if (state.step === 1) renderStep1();
  if (state.step === 2) renderStep2();
  if (state.step === 3) renderStep3();
  if (state.step === 4) renderStep4();
  if (state.step === 5) renderStep5();
}

/* الخطوة 1: العميل بيدوس ادفع */
function renderStep1() {
  setLanes({ active: 'customer' });
  stage.innerHTML = `
    <h2 style="margin-top:0">1. العميل بيدوس "ادفع"</h2>
    <p style="color:var(--ink-soft);margin-top:0">
      المتصفح بيبعت طلب لسيرفرك. بص على الطلب: فيه اسم المنتج بس.
      <strong>مفيش أي بيانات كارت</strong>، لأن العميل لسه ما كتبهاش.
    </p>
    <pre class="json">${jsonHtml({ method: 'POST', url: '/create-payment', body: { productId: 'phone-1' } })}</pre>
    <div class="row-actions">
      <button class="btn btn-primary" id="payNow">ادفع ${money(PRODUCT.amountCents)} جنيه</button>
    </div>
  `;

  document.getElementById('payNow').addEventListener('click', async (event) => {
    event.currentTarget.disabled = true;
    state.order = {
      id: 'ord_' + Math.random().toString(16).slice(2, 10),
      product: PRODUCT.name,
      amountCents: PRODUCT.amountCents,
      currency: PRODUCT.currency,
      status: 'pending',
    };
    log(`POST /create-payment  →  أوردر جديد ${state.order.id} | ${money(state.order.amountCents)} ${state.order.currency}`, 'info');
    await sleep(450);
    state.step = 2;
    render();
  });
}

/* الخطوة 2: سيرفرك بيطلب نية دفع */
function renderStep2() {
  setLanes({ active: 'merchant', done: ['customer'] });

  state.intention = {
    id: 'pi_' + Math.random().toString(16).slice(2, 10),
    client_secret: 'cs_' + Math.random().toString(36).slice(2, 14),
    amount: state.order.amountCents,
    currency: state.order.currency,
  };

  const request = {
    amount: state.order.amountCents,
    currency: state.order.currency,
    special_reference: state.order.id,
    payment_methods: [1234567],
  };
  const response = {
    id: state.intention.id,
    client_secret: state.intention.client_secret,
    checkout_url: 'https://accept.paymob.com/unifiedcheckout/?publicKey=pk_...&clientSecret=' + state.intention.client_secret,
  };

  stage.innerHTML = `
    <h2 style="margin-top:0">2. سيرفرك بيطلب "نية دفع" من البوابة</h2>
    <p style="color:var(--ink-soft);margin-top:0">
      السيرفر بيقول للبوابة: "فيه أوردر بـ ${money(state.order.amountCents)} جنيه، جهّزيه".
      البوابة بترد برقم العملية ومفتاح صغير، وبرابط صفحة الدفع.
      <br />المفتاح السري (<code>sk_...</code>) بيتحط في الهيدر هنا، و<strong>عمره ما بيروح للمتصفح</strong>.
    </p>

    <div style="display:grid;gap:6px">
      <div class="badge merchant" style="justify-self:start">الطلب → البوابة</div>
      <pre class="json">${jsonHtml(request)}</pre>
      <div class="badge gateway" style="justify-self:start">الرد ← البوابة</div>
      <pre class="json">${jsonHtml(response)}</pre>
    </div>

    <div class="row-actions">
      <button class="btn btn-primary" id="goGateway">كمّل: روح على صفحة البوابة</button>
    </div>
  `;

  log(`POST https://accept.paymob.com/v1/intention/  →  ${state.intention.id}`, 'info');

  document.getElementById('goGateway').addEventListener('click', async () => {
    log('المتصفح بيتحوّل على صفحة البوابة (موقع تاني خالص)', 'info');
    await sleep(400);
    state.step = 3;
    render();
  });
}

/* الخطوة 3: العميل بيدفع على صفحة البوابة */
function renderStep3() {
  setLanes({ active: 'gateway', done: ['customer', 'merchant'] });

  stage.innerHTML = `
    <h2 style="margin-top:0">3. العميل بيكتب الكارت على صفحة البوابة</h2>
    <p style="color:var(--ink-soft);margin-top:0">
      الشاشة اللي تحت دي مش صفحتك، دي صفحة البوابة. رقم الكارت بيدخل هنا وبيفضل هنا.
      سيرفرك مش شايفه ولا بيستقبله.
    </p>

    <div style="background:linear-gradient(160deg,#2b1259,#4c1d95);border-radius:16px;padding:18px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <strong style="color:#fff">بوابة الدفع</strong>
        <span class="badge" style="background:rgba(255,255,255,.15);color:#fff">TEST MODE</span>
      </div>
      <div style="background:#fff;border-radius:14px;padding:16px">
        <div style="display:flex;justify-content:space-between;margin-bottom:14px">
          <span style="font-size:12.5px;color:#5a6472;font-weight:700">المطلوب دفعه</span>
          <strong style="font-size:18px">${money(state.order.amountCents)} ${state.order.currency}</strong>
        </div>
        <div class="field">
          <label for="simCard">رقم الكارت</label>
          <input class="input mono" id="simCard" value="4242 4242 4242 4242" maxlength="23" inputmode="numeric" />
        </div>
        <div class="field-row">
          <div class="field">
            <label for="simExp">تاريخ الانتهاء</label>
            <input class="input mono" id="simExp" value="12/30" maxlength="5" />
          </div>
          <div class="field">
            <label for="simCvv">CVV</label>
            <input class="input mono" id="simCvv" value="123" maxlength="4" />
          </div>
        </div>
        <button class="btn btn-gateway btn-block" id="simPay">ادفع</button>
        <p class="hint" style="text-align:center;margin-top:10px">كارت تجريبي. مفيش أي بنك هنا.</p>
      </div>
    </div>
  `;

  document.getElementById('simPay').addEventListener('click', async (event) => {
    const btn = event.currentTarget;
    const digits = document.getElementById('simCard').value.replace(/\D/g, '');
    if (!luhn(digits)) {
      log('❌ رقم الكارت مش صح (Luhn). استخدم 4242 4242 4242 4242', 'bad');
      btn.textContent = 'الكارت مش صح، جرب تاني';
      return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> بننفّذ...';
    log('العميل دفع على صفحة البوابة. الكارت فضل عند البوابة.', 'info');
    await sleep(800);

    buildWebhook();
    state.step = 4;
    render();
  });
}

/* الخطوة 4: الويب هوك + التوقيع */
function buildWebhook() {
  state.webhookBody = {
    event: 'payment.succeeded',
    orderId: state.order.id,
    providerPaymentId: state.intention.id,
    amountCents: state.order.amountCents,
    currency: state.order.currency,
    status: 'paid',
  };
  // التوقيع بيتحسب على النص الخام وقت الإرسال
  state.webhookSignature = hmacSha256(SECRET, encoder.encode(JSON.stringify(state.webhookBody)));
  state.tampered = false;
}

function renderStep4() {
  setLanes({ active: 'merchant', done: ['customer', 'gateway'] });

  stage.innerHTML = `
    <h2 style="margin-top:0">4. البوابة بتبعت "ويب هوك" لسيرفرك</h2>
    <p style="color:var(--ink-soft);margin-top:0">
      رسالة POST بتيجي من البوابة على رابط في موقعك، من غير ما حد يطلبها.
      معاها توقيع في الهيدر، والتوقيع ده هو اللي يثبت إنها من البوابة مش من واحد بيعمل نفسه.
    </p>

    <div class="badge gateway" style="justify-self:start">جسم الرسالة (JSON)</div>
    <pre class="json" id="whBody">${jsonHtml(state.webhookBody)}</pre>

    <div class="sig-box">
      <span class="sig-label">x-signature (اللي جاي مع الرسالة)</span>
      <span id="sigSent">${state.webhookSignature}</span>
    </div>

    <label class="toggle">
      <input type="checkbox" id="tamperBox" />
      <span>جرّب الغش: غيّر المبلغ لـ 1 جنيه قبل ما السيرفر يتحقق</span>
    </label>

    <div class="row-actions">
      <button class="btn btn-primary" id="verifyBtn">اتأكد من التوقيع</button>
    </div>

    <div id="verifyResult" style="margin-top:14px"></div>
  `;

  document.getElementById('tamperBox').addEventListener('change', (event) => {
    state.tampered = event.target.checked;
    const body = state.tampered ? { ...state.webhookBody, amountCents: 100 } : state.webhookBody;
    document.getElementById('whBody').innerHTML = jsonHtml(body);
    if (state.tampered) log('⚠️ حد غيّر المبلغ في الرسالة لـ 1 جنيه', 'warn');
  });

  document.getElementById('verifyBtn').addEventListener('click', async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> بنحسب التوقيع...';

    const receivedBody = state.tampered ? { ...state.webhookBody, amountCents: 100 } : state.webhookBody;
    const expected = hmacSha256(SECRET, encoder.encode(JSON.stringify(receivedBody)));

    log('POST /webhook  →  وصلت رسالة، بنحسب HMAC-SHA256 على النص الخام...', 'info');
    await sleep(700);

    const ok = expected === state.webhookSignature;
    const resultEl = document.getElementById('verifyResult');

    if (ok) {
      log('التوقيع صح ✅ الرسالة من البوابة فعلاً ومحدش غيّر فيها', 'ok');
      resultEl.innerHTML = `
        <div class="sig-box" style="margin-bottom:12px">
          <span class="sig-label">التوقيع اللي حسبناه</span>
          <span>${expected}</span>
        </div>
        <div class="big-status ok">✅ التوقيع مطابق</div>
        <div class="row-actions">
          <button class="btn btn-primary" id="askGateway">كمّل: اسأل البوابة بنفسك</button>
        </div>
      `;
      document.getElementById('askGateway').addEventListener('click', async () => {
        state.step = 5;
        render();
      });
    } else {
      log('❌ التوقيع مش مطابق. الرسالة مرفوضة والأوردر فضل pending', 'bad');
      resultEl.innerHTML = `
        <div class="sig-box" style="margin-bottom:12px">
          <span class="sig-label">التوقيع اللي حسبناه (على الرسالة المعدّلة)</span>
          <span>${expected}</span>
        </div>
        <div class="big-status bad">❌ التوقيع مش مطابق، الرسالة اترفضت</div>
        <p class="hint" style="margin-top:10px">
          ده بالظبط اللي بيحصل لما حد يحاول يزوّر ويب هوك. التوقيع اتغيّر أول ما المبلغ اتغيّر،
          فالسيرفر عرف إن الرسالة مش أصلية ورفضها. الأوردر فضل <strong>pending</strong> ومحدش استلم حاجة.
        </p>
        <div class="row-actions">
          <button class="btn btn-ghost" id="retryClean">جرّب تاني من غير غش</button>
        </div>
      `;
      document.getElementById('retryClean').addEventListener('click', () => {
        state.tampered = false;
        buildWebhook();
        log('هنعيد من الأول من غير تعديل', 'info');
        render();
      });
    }
  });
}

/* الخطوة 5: السيرفر بيسأل البوابة بنفسه */
function renderStep5() {
  setLanes({ active: 'merchant', done: ['customer', 'gateway'] });

  stage.innerHTML = `
    <h2 style="margin-top:0">5. سيرفرك بيسأل البوابة بنفسه</h2>
    <p style="color:var(--ink-soft);margin-top:0">
      التوقيع قال إن الرسالة أصلية، لكن لسه فيه سؤال: <strong>هل الدفع تم فعلاً؟</strong>
      يمكن الدفع اترجع (refund)، أو الرسالة اتكررت، أو المفتاح نفسه اتسرق.
      عشان كده سيرفرك بيروح للبوابة API ويسألها.
    </p>

    <pre class="json" id="verifyCall">${jsonHtml({
      method: 'GET',
      url: 'https://accept.paymob.com/api/acceptance/transactions/' + state.intention.id,
      headers: { Authorization: 'Token sk_... (على السيرفر بس)' },
    })}</pre>

    <div id="verifyOut"></div>
  `;

  const out = document.getElementById('verifyOut');
  out.innerHTML = '<div class="big-status wait"><span class="spinner" style="border-top-color:#475569;border-color:rgba(71,85,105,.3)"></span> بنسأل البوابة...</div>';

  setTimeout(() => {
    const amountOk = state.webhookBody.amountCents === state.order.amountCents;
    log('GET /api/acceptance/transactions/...  →  البوابة ردت: success = true', 'info');

    if (!amountOk) {
      out.innerHTML = '<div class="big-status bad">المبلغ مش مطابق، مرفوض</div>';
      return;
    }

    state.order.status = 'paid';
    state.order.paidAt = new Date();
    state.paid = true;

    log('✅ البوابة أكّدت إن الدفع تم. الأوردر بقى PAID', 'ok');

    out.innerHTML = `
      <div class="big-status ok" style="margin-bottom:14px">✅ الأوردر بقى PAID</div>
      <div class="receipt">
        <div class="row"><span>رقم الأوردر</span><span>${state.order.id}</span></div>
        <div class="row"><span>المنتج</span><span style="direction:rtl;font-family:inherit">${state.order.product}</span></div>
        <div class="row"><span>المبلغ</span><span>${money(state.order.amountCents)} ${state.order.currency}</span></div>
        <div class="row"><span>الحالة</span><span>PAID</span></div>
        <div class="row"><span>وقت الدفع</span><span>${state.order.paidAt.toLocaleTimeString('ar-EG')}</span></div>
      </div>
      <p class="hint" style="margin-top:14px">
        خلصت الخمس خطوات. في الحقيقة هنا بقى بيتبعت المنتج، أو بتتطبع الفاتورة،
        وبيوصل للعميل إيميل. وكل ده حصل من غير ما سيرفرك يشوف رقم الكارت.
      </p>
      <div class="row-actions">
        <button class="btn btn-ghost" id="again">اعمل العملية من الأول</button>
      </div>
    `;

    document.getElementById('again').addEventListener('click', reset);
  }, 900);
}

function luhn(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

/* ------------------------------ تشغيل ------------------------------ */

function reset() {
  state.step = 1;
  state.order = null;
  state.intention = null;
  state.webhookBody = null;
  state.webhookSignature = null;
  state.tampered = false;
  state.paid = false;
  consoleEl.innerHTML = '';
  Object.values(lanes).forEach((el) => el.classList.remove('active', 'done'));
  log('يلا نبدأ من الأول', 'info');
  render();
}

log('المحاكاة جاهزة. مفيش فلوس حقيقية، ولا بيانات كارت حقيقية.', 'info');
log('التوقيع هنا HMAC-SHA256 حقيقي، محسوب بالمفتاح "' + SECRET + '"', 'warn');
render();
