/**
 * مثال تعليمي: سيرفر صغير لبوابة دفع
 * -----------------------------------
 * اللي بيعمله الملف ده، بالترتيب:
 *   1) POST /create-payment   → بيعمل أوردر عندنا + "نية دفع" عند البوابة
 *   2) GET  /orders/:id       → حالة الأوردر (الصفحة بتسأل عليه)
 *   3) POST /webhook          → البوابة بتكلمنا: اتحقق من التوقيع، وبعدين اسأل البوابة تاني
 *   4) POST /mock-gateway/pay → البوابة الوهمية (بتشتغل في وضع demo بس)
 *
 * قاعدة المشروع الذهبية: بيانات الكارت عمرها ما بتوصل للسيرفر ده.
 */

'use strict';

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

// ===== تحميل ملف .env من غير مكتبات زيادة =====
(function loadEnvFile() {
  const envPath = path.join(__dirname, '..', '.env');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    if (process.env[key] === undefined) process.env[key] = value;
  }
})();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;

// demo = بوابة وهمية | paymob | kashier
const PROVIDER = (process.env.PAYMENT_PROVIDER || 'demo').toLowerCase();

// المفتاح اللي بنوقّع بيه الويب هوك في الوضع التجريبي.
// في الحقيقي ده مفتاح البوابة (Paymob HMAC secret / Kashier Payment API key).
const DEMO_HMAC_SECRET = process.env.DEMO_HMAC_SECRET || 'demo_secret_change_me';

// المنتج الوهمي بتاعنا
const PRODUCT = {
  id: 'phone-1',
  name: 'موبايل X100 — 128 جيجا',
  amountCents: 850000, // 8,500.00 جنيه. البوابات بتشتغل بالقروش، مش بالجنيه.
  currency: 'EGP',
};

// ===== التخزين =====
// في مشروع حقيقي ده بيبقى قاعدة بيانات. هنا Map في الذاكرة، يعني لو السيرفر
// اتقفل كل حاجة بتتمسح. ده مقصود: المشروع تعليمي ومش محتاج قاعدة بيانات.
const orders = new Map(); // orderId -> order
const mockIntentions = new Map(); // intentionId -> نية الدفع عند البوابة الوهمية

// ===== سجل بسيط بيوضح الخطوات في الترمنال =====
function log(step, message) {
  const stamp = new Date().toISOString().slice(11, 19);
  console.log(`${stamp} ${step ? `[${step}] ` : '      '}${message}`);
}

// ===== express =====
// محتاجين نحتفظ بالجسم الخام (raw body) عشان نحسب التوقيع عليه.
// لو حسبنا التوقيع على JSON بعد ما يتفك، ترتيب الحقول ممكن يتغير والتوقيع يطلع غلط.
app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  })
);
app.use(express.static(path.join(__dirname, '..', 'docs')));

// ===== 1) إنشاء الدفع =====
app.post('/create-payment', async (req, res) => {
  try {
    const order = {
      id: 'ord_' + crypto.randomBytes(4).toString('hex'),
      product: PRODUCT.name,
      amountCents: PRODUCT.amountCents,
      currency: PRODUCT.currency,
      status: 'pending', // pending | paid | failed
      createdAt: new Date().toISOString(),
      paidAt: null,
      providerPaymentId: null,
    };
    orders.set(order.id, order);

    log('1/5', `أوردر جديد ${order.id} | المبلغ ${money(order.amountCents)} ${order.currency}`);

    // بنطلب من البوابة "نية دفع": المبلغ + رقم الأوردر بتاعنا.
    // لاحظ إننا مش بنبعت أي بيانات كارت هنا، ومش بنستقبلها من العميل.
    const intention = await gateway.createIntention({
      orderId: order.id,
      amountCents: order.amountCents,
      currency: order.currency,
    });

    order.providerPaymentId = intention.providerPaymentId;

    log('2/5', `البوابة رجّعت نية دفع: ${intention.providerPaymentId}`);
    log('3/5', 'العميل اتحوّل لصفحة البوابة (الكارت بيتكتب هناك، مش عندنا)');

    res.json({
      orderId: order.id,
      redirectUrl: intention.redirectUrl,
      mode: PROVIDER,
    });
  } catch (err) {
    console.error('فشل إنشاء الدفع:', err);
    res.status(500).json({ error: 'مش قادر أعمل الدفع دلوقتي' });
  }
});

// ===== 2) حالة الأوردر (صفحة النتيجة بتسأل هنا) =====
app.get('/orders/:id', (req, res) => {
  const order = orders.get(req.params.id);
  if (!order) return res.status(404).json({ error: 'الأوردر مش موجود' });
  res.json({
    id: order.id,
    status: order.status,
    product: order.product,
    amountCents: order.amountCents,
    currency: order.currency,
    paidAt: order.paidAt,
  });
});

// ===== 3) الويب هوك: البوابة بتكلمنا =====
app.post('/webhook', async (req, res) => {
  log('4/5', 'وصل webhook | بنتحقق من التوقيع...');

  // (أ) التحقق من التوقيع الأول. لو غلط، منكمّلش خالص.
  const verdict = verifyWebhook(req);
  if (!verdict.ok) {
    log('', `❌ التوقيع غلط (${verdict.reason}). الرسالة مرفوضة، والأوردر فضل pending`);
    return res.status(401).json({ error: 'توقيع غير صالح' });
  }
  log('', `التوقيع صح ✅ (${verdict.algorithm})`);

  const payload = req.body || {};
  const orderId = readOrderId(payload);
  const order = orders.get(orderId);

  if (!order) {
    log('', `ويب هوك لأوردر مش معروف: ${orderId}`);
    return res.status(404).json({ error: 'أوردر غير معروف' });
  }

  // (ب) الويب هوك ممكن يتكرر. لو الأوردر متسجل مدفوع خلاص، رد 200 وامشي.
  // دي حاجة اسمها idempotency: نفس الرسالة توصل 5 مرات، النتيجة واحدة.
  if (order.status === 'paid') {
    log('', `الأوردر ${order.id} متسجل paid خلاص، مش هنعمل حاجة (idempotency)`);
    return res.sendStatus(200);
  }

  // (ج) قارن المبلغ باللي عندك. لو البوابة بتقول مبلغ تاني، فيه حاجة غلط.
  const webhookAmount = readAmountCents(payload);
  if (webhookAmount !== null && webhookAmount !== order.amountCents) {
    log('', `⚠️ المبلغ في الويب هوك (${webhookAmount}) مش زي الأوردر (${order.amountCents}). مرفوض.`);
    return res.status(400).json({ error: 'المبلغ مش مطابق' });
  }

  // (د) الخطوة المهمة: منثقش في الرسالة لوحدها، بنسأل البوابة بنفسنا.
  const providerPaymentId = readProviderPaymentId(payload) || order.providerPaymentId;
  log('5/5', `بنسأل البوابة عن ${providerPaymentId} ...`);

  const realStatus = await gateway.getPaymentStatus({ order, providerPaymentId, payload });

  if (realStatus === 'paid') {
    order.status = 'paid';
    order.paidAt = new Date().toISOString();
    log('', 'البوابة قالت: paid ✅');
    log('', `الأوردر ${order.id} بقى PAID`);
  } else if (realStatus === 'failed') {
    order.status = 'failed';
    log('', 'البوابة قالت: failed ❌ → الأوردر failed');
  } else {
    log('', `البوابة لسه بتقول: ${realStatus} → الأوردر سايبه ${order.status}`);
  }

  res.sendStatus(200);
});

// ===== 4) البوابة الوهمية (وضع demo بس) =====
// في الحقيقي الجزء ده كله عند شركة البوابة، مش في سيرفرك.
// حطناه هنا عشان تقدر تجرب الفلو كامل من غير مفاتيح ولا إنترنت.

app.get('/mock-gateway/intent/:id', (req, res) => {
  const intention = mockIntentions.get(req.params.id);
  if (!intention) return res.status(404).json({ error: 'نية الدفع مش موجودة' });
  res.json({
    id: intention.id,
    orderId: intention.orderId,
    amountCents: intention.amountCents,
    currency: intention.currency,
    status: intention.status,
  });
});

app.post('/mock-gateway/pay', async (req, res) => {
  if (PROVIDER !== 'demo') return res.status(404).json({ error: 'ده بيشتغل في وضع demo بس' });

  const { intent, cardNumber, tamper } = req.body || {};
  const intention = mockIntentions.get(intent);
  if (!intention) return res.status(404).json({ error: 'نية الدفع مش موجودة' });

  // تحقق شكلي من الكارت. ده مش تحقق حقيقي (البوابة هي اللي بتعمل ده)،
  // بس بيمنعك تكتب رقم عشوائي وتفتكر إن فيه دفع حصل.
  const digits = String(cardNumber || '').replace(/\D/g, '');
  if (!luhn(digits)) {
    return res.status(400).json({ error: 'رقم الكارت مش صح. استخدم الكارت التجريبي 4242 4242 4242 4242' });
  }

  intention.status = 'paid';
  intention.paidAt = new Date().toISOString();

  // البوابة بتبعت الويب هوك لسيرفرك لوحدها، من غير ما العميل يعمل حاجة.
  await deliverMockWebhook(intention, { tamper: Boolean(tamper) });

  res.json({ ok: true, redirectUrl: `/result.html?order=${encodeURIComponent(intention.orderId)}` });
});

// بتبني جسم الرسالة وتوقّعه، وبعدين تبعته لـ /webhook زي ما البوابة بتعمل بالظبط.
async function deliverMockWebhook(intention, options = {}) {
  const body = {
    event: 'payment.succeeded',
    providerPaymentId: intention.id,
    orderId: intention.orderId,
    amountCents: intention.amountCents,
    currency: intention.currency,
    status: 'paid',
    paidAt: intention.paidAt,
  };

  // زرار "غيّر المبلغ" في صفحة البوابة الوهمية: بيغيّر المبلغ بعد التوقيع،
  // عشان تشوف بعينك إن التوقيع بيكشف أي تعديل.
  let raw = JSON.stringify(body);
  const signature = signDemoPayload(raw);
  if (options.tamper) {
    raw = JSON.stringify({ ...body, amountCents: 100 }); // بقى 1 جنيه بدل 8500
  }

  try {
    await fetch(`${BASE_URL}/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-demo-signature': signature },
      body: raw,
    });
  } catch (err) {
    console.error('مش قادر أبعت الويب هوك:', err.message);
  }
}

function signDemoPayload(raw) {
  return crypto.createHmac('sha256', DEMO_HMAC_SECRET).update(raw).digest('hex');
}

// ===== التحقق من التوقيع حسب البوابة =====
function verifyWebhook(req) {
  if (PROVIDER === 'paymob') return paymobVerifyWebhook(req);
  if (PROVIDER === 'kashier') return kashierVerifyWebhook(req);
  return demoVerifyWebhook(req);
}

function demoVerifyWebhook(req) {
  const received = String(req.headers['x-demo-signature'] || '');
  if (!received) return { ok: false, reason: 'مفيش توقيع في الهيدر' };

  const expected = signDemoPayload(req.rawBody ? req.rawBody.toString('utf8') : '');
  if (!safeEqual(expected, received)) return { ok: false, reason: 'التوقيع مش مطابق' };
  return { ok: true, algorithm: 'HMAC-SHA256' };
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ===== قراءة الحقول (كل بوابة بتسمي الحقول بشكل مختلف) =====
function readOrderId(payload) {
  if (PROVIDER === 'paymob') return payload?.obj?.order?.merchant_order_id || payload?.order?.merchant_order_id;
  if (PROVIDER === 'kashier') return payload?.data?.merchantOrderId;
  return payload.orderId;
}

function readAmountCents(payload) {
  if (PROVIDER === 'paymob') {
    const cents = payload?.obj?.amount_cents ?? payload?.amount_cents;
    return cents === undefined ? null : Number(cents);
  }
  if (PROVIDER === 'kashier') {
    // Kashier بيبعت المبلغ بالجنيه (مش بالقروش)
    const amount = payload?.data?.amount;
    return amount === undefined ? null : Math.round(Number(amount) * 100);
  }
  return payload.amountCents ?? null;
}

function readProviderPaymentId(payload) {
  if (PROVIDER === 'paymob') return payload?.obj?.id ? String(payload.obj.id) : null;
  if (PROVIDER === 'kashier') return payload?.data?.kashierOrderId || null;
  return payload.providerPaymentId || null;
}

// ===== الطبقة اللي بتختار البوابة =====
const gateway = {
  async createIntention(args) {
    if (PROVIDER === 'paymob') return paymobCreateIntention(args);
    if (PROVIDER === 'kashier') return kashierCreatePayment(args);
    return mockCreateIntention(args);
  },
  async getPaymentStatus({ order, providerPaymentId, payload }) {
    if (PROVIDER === 'paymob') return paymobGetPaymentStatus(payload);
    if (PROVIDER === 'kashier') return kashierGetPaymentStatus(order);
    return mockIntentions.get(providerPaymentId)?.status || 'pending';
  },
};

function mockCreateIntention({ orderId, amountCents, currency }) {
  const id = 'pi_mock_' + crypto.randomBytes(4).toString('hex');
  mockIntentions.set(id, {
    id,
    orderId,
    amountCents,
    currency,
    status: 'pending',
    createdAt: new Date().toISOString(),
  });
  return { providerPaymentId: id, redirectUrl: `/mock-gateway.html?intent=${id}` };
}

// ============================================================
// ============ Paymob: الكود الحقيقي =========================
// ============================================================
// متشتغلش غير لما PAYMENT_PROVIDER=paymob والمفاتيح تكون في .env
//
// المفاتيح من لوحة تحكم Paymob (Developers / Settings -> API Keys):
//   PAYMOB_SECRET_KEY      = المفتاح السري (سيرفر بس)
//   PAYMOB_PUBLIC_KEY      = المفتاح العام (ده اللي بيروح لصفحة الدفع)
//   PAYMOB_INTEGRATION_ID  = رقم نوع الدفع (كارت / محفظة)
//   PAYMOB_HMAC_SECRET     = مفتاح التحقق من الويب هوك
//
// دوكيومنتيشن:
//   https://developers.paymob.com/paymob-docs/api-reference/intention-api/create-intention
//   https://developers.paymob.com/paymob-docs/developers/webhook-callbacks-and-hmac/hmac/hmac-transaction-callback

async function paymobCreateIntention({ orderId, amountCents, currency }) {
  // TODO(مفاتيح): متحطش المفتاح هنا. خليه في .env
  const secretKey = process.env.PAYMOB_SECRET_KEY;
  const publicKey = process.env.PAYMOB_PUBLIC_KEY;
  const integrationId = process.env.PAYMOB_INTEGRATION_ID;

  if (!secretKey || !publicKey || !integrationId) {
    throw new Error('مفاتيح Paymob ناقصة. راجع .env (PAYMOB_SECRET_KEY / PAYMOB_PUBLIC_KEY / PAYMOB_INTEGRATION_ID)');
  }

  // 1) إنشاء "نية دفع". المبلغ بالقروش، والعملة لازم تكون زي عملة الـ integration.
  const response = await fetch('https://accept.paymob.com/v1/intention/', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Token ${secretKey}`,
    },
    body: JSON.stringify({
      amount: amountCents,
      currency,
      payment_methods: [Number(integrationId)],
      items: [
        {
          name: PRODUCT.name,
          amount: amountCents,
          description: 'منتج تجريبي',
          quantity: 1,
        },
      ],
      billing_data: {
        first_name: 'Test',
        last_name: 'User',
        email: 'test@example.com',
        phone_number: '+201000000000',
        street: 'NA',
        building: 'NA',
        floor: 'NA',
        apartment: 'NA',
        city: 'NA',
        state: 'NA',
        country: 'EG',
        postal_code: 'NA',
      },
      // ده اللي بيربط دفع البوابة بالأوردر بتاعك. خليه فريد لكل أوردر.
      special_reference: orderId,
    }),
  });

  if (!response.ok) {
    throw new Error(`Paymob رفض إنشاء النية: ${response.status} ${await response.text()}`);
  }

  const data = await response.json();

  // 2) رابط صفحة الدفع الموحّدة. لاحظ: المفتاح العام بس اللي بيظهر هنا.
  return {
    providerPaymentId: String(data.id),
    redirectUrl: `https://accept.paymob.com/unifiedcheckout/?publicKey=${encodeURIComponent(publicKey)}&clientSecret=${encodeURIComponent(data.client_secret)}`,
  };
}

function paymobVerifyWebhook(req) {
  const received = String(req.query.hmac || '');
  if (!received) return { ok: false, reason: 'مفيش hmac في الرابط' };

  const body = req.body || {};
  const obj = body.obj || body; // POST بيبعت obj، GET بيبعت الحقول على طول
  const order = obj.order || {};

  // Paymob: قيم 20 حقل بالترتيب الثابت ده، ملزوقة ورا بعض من غير فواصل،
  // وبعدين HMAC-SHA512 (مش 256) بالمفتاح السري بتاع التوقيع.
  const orderedValues = [
    obj.amount_cents,
    obj.created_at,
    obj.currency,
    obj.error_occured,
    obj.has_parent_transaction,
    obj.id,
    obj.integration_id,
    obj.is_3d_secure,
    obj.is_auth,
    obj.is_capture,
    obj.is_refunded,
    obj.is_standalone_payment,
    obj.is_voided,
    order.id,
    obj.owner,
    obj.pending,
    obj.source_data?.pan,
    obj.source_data?.sub_type,
    obj.source_data?.type,
    obj.success,
  ];

  const concatenated = orderedValues.map((v) => (v === undefined || v === null ? '' : String(v))).join('');

  // TODO(مفاتيح): PAYMOB_HMAC_SECRET من لوحة تحكم Paymob (مش نفس المفتاح السري)
  const secret = process.env.PAYMOB_HMAC_SECRET;
  if (!secret) return { ok: false, reason: 'PAYMOB_HMAC_SECRET مش متظبط في .env' };

  const expected = crypto.createHmac('sha512', secret).update(concatenated).digest('hex');

  if (!safeEqual(expected, received)) return { ok: false, reason: 'التوقيع مش مطابق' };
  return { ok: true, algorithm: 'HMAC-SHA512 (20 حقل)' };
}

async function paymobGetPaymentStatus(payload) {
  // TODO(تحقق): راجع المسار الحالي في دوكيومنتيشن Paymob قبل الإطلاق.
  // الفكرة: مش بنثق في الويب هوك، بنسأل Paymob عن حالة العملية برقمها.
  const transactionId = payload?.obj?.id || payload?.id;
  if (!transactionId) return 'pending';

  const response = await fetch(`https://accept.paymob.com/api/acceptance/transactions/${transactionId}`, {
    headers: { Authorization: `Token ${process.env.PAYMOB_SECRET_KEY}` },
  });

  if (!response.ok) return 'pending';
  const data = await response.json();

  if (data.success === true) return 'paid';
  if (data.pending === true) return 'pending';
  return 'failed';
}

// ============================================================
// ============ Kashier: الكود الحقيقي ========================
// ============================================================
// متشتغلش غير لما PAYMENT_PROVIDER=kashier والمفاتيح تكون في .env
//
// المفاتيح من لوحة تحكم Kashier (Integrations):
//   KASHIER_MID                = رقم التاجر (مش سري)
//   KASHIER_PAYMENT_API_KEY    = مفتاح الدفع (سيرفر بس، بيوقّع الأوردر والويب هوك)
//
// دوكيومنتيشن:
//   https://developers.kashier.io/docs/direct-api/hashing
//   https://developers.kashier.io/docs/webhooks

async function kashierCreatePayment({ orderId, amountCents, currency }) {
  // TODO(مفاتيح): متحطش المفتاح هنا. خليه في .env
  const mid = process.env.KASHIER_MID;
  const apiKey = process.env.KASHIER_PAYMENT_API_KEY;

  if (!mid || !apiKey) {
    throw new Error('مفاتيح Kashier ناقصة. راجع .env (KASHIER_MID / KASHIER_PAYMENT_API_KEY)');
  }

  // Kashier بيشتغل بالجنيه (مش بالقروش)
  const amount = (amountCents / 100).toFixed(2);

  // الهاش: HMAC-SHA256 على المسار ده بالمفتاح بتاعك
  const path = `/?payment=${mid}.${orderId}.${amount}.${currency}`;
  const hash = crypto.createHmac('sha256', apiKey).update(path).digest('hex');

  // mode=test في التجارب، mode=live في الحقيقي
  const mode = process.env.KASHIER_MODE === 'live' ? 'live' : 'test';
  const query = new URLSearchParams({
    merchantId: mid,
    orderId,
    amount,
    currency,
    hash,
    mode,
    merchantRedirect: `${BASE_URL}/result.html?order=${encodeURIComponent(orderId)}`,
    serverWebhook: `${BASE_URL}/webhook`,
    allowedMethods: 'card',
  });

  return {
    providerPaymentId: orderId,
    redirectUrl: `https://checkout.kashier.io/?${query.toString()}`,
  };
}

function kashierVerifyWebhook(req) {
  const received = String(req.headers['x-kashier-signature'] || '');
  if (!received) return { ok: false, reason: 'مفيش x-kashier-signature في الهيدر' };

  const data = req.body?.data || {};
  const keys = Array.isArray(data.signatureKeys) ? [...data.signatureKeys] : [];

  if (keys.length === 0) return { ok: false, reason: 'مفيش signatureKeys في الرسالة' };

  // Kashier: رتّب أسماء الحقول أبجدياً، واعمل سلسلة key=value&key=value
  // (القيم بس هي اللي بتتعملها URL encode)، وبعدين HMAC-SHA256 بمفتاح الدفع.
  const payloadString = keys
    .sort()
    .map((key) => `${key}=${encodeURIComponent(data[key] ?? '')}`)
    .join('&');

  const apiKey = process.env.KASHIER_PAYMENT_API_KEY;
  if (!apiKey) return { ok: false, reason: 'KASHIER_PAYMENT_API_KEY مش متظبط في .env' };

  const expected = crypto.createHmac('sha256', apiKey).update(payloadString).digest('hex');

  if (!safeEqual(expected, received)) return { ok: false, reason: 'التوقيع مش مطابق' };
  return { ok: true, algorithm: 'HMAC-SHA256 (signatureKeys)' };
}

async function kashierGetPaymentStatus(order) {
  // TODO(تحقق): راجع مسار الاستعلام الحالي في دوكيومنتيشن Kashier قبل الإطلاق.
  const mid = process.env.KASHIER_MID;
  const apiKey = process.env.KASHIER_PAYMENT_API_KEY;

  const response = await fetch(
    `https://api.kashier.io/v3/payment/?merchantId=${encodeURIComponent(mid)}&merchantOrderId=${encodeURIComponent(order.id)}`,
    { headers: { Authorization: `Bearer ${apiKey}` } }
  );

  if (!response.ok) return 'pending';
  const data = await response.json();
  const status = String(data?.status || data?.data?.status || '').toUpperCase();

  if (status === 'SUCCESS') return 'paid';
  if (status === 'FAILURE' || status === 'DECLINED') return 'failed';
  return 'pending';
}

// ===== أدوات صغيرة =====
function money(cents) {
  return (cents / 100).toLocaleString('en-EG', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

// خوارزمية Luhn: بتتحقق إن رقم الكارت شكله صح (مش إنه كارت حقيقي)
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

// ===== التشغيل =====
app.listen(PORT, () => {
  console.log('');
  console.log('✅ السيرفر شغال على ' + BASE_URL);
  if (PROVIDER === 'demo') {
    console.log('   الوضع: demo (بوابة وهمية) — مفيش فلوس حقيقية ولا مفاتيح');
    console.log('   افتح في المتصفح: ' + BASE_URL);
  } else {
    console.log(`   الوضع: ${PROVIDER} (حقيقي) — اتأكد إن المفاتيح في .env`);
    console.log('   ⚠️  لو المفاتيح ناقصة، إنشاء الدفع هيفشل برسالة واضحة.');
  }
  console.log('');
});
