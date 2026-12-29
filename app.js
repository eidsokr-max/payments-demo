/**
 * صفحة المتجر: زرار الدفع.
 *
 * أهم حاجة تلاحظها في الملف ده: مفيش أي بيانات كارت هنا.
 * بنقول للسيرفر "عايز أدفع"، والسيرفر بيرجع لنا رابط صفحة البوابة،
 * واحنا بنحوّل المتصفح على الرابط ده. خلاص.
 */

const payBtn = document.getElementById('payBtn');
const notice = document.getElementById('notice');

payBtn.addEventListener('click', async () => {
  payBtn.disabled = true;
  payBtn.innerHTML = '<span class="spinner"></span> بنجهّز الدفع...';
  notice.innerHTML = '';

  try {
    const response = await fetch('/create-payment', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ productId: 'phone-1' }),
    });

    if (!response.ok) throw new Error('السيرفر رد بـ ' + response.status);

    const data = await response.json();

    // السيرفر رجّع لنا مكان صفحة البوابة. بنروح عليها.
    window.location.href = data.redirectUrl;
  } catch (err) {
    // أشهر سبب للفشل: الصفحة دي مفتوحة من GitHub Pages، ومفيش سيرفر شغال.
    payBtn.disabled = false;
    payBtn.textContent = 'ادفع الآن';
    notice.innerHTML = `
      <div class="notice warn">
        <strong>مفيش سيرفر شغال.</strong>
        الصفحة دي محتاجة السيرفر بتاعك يشتغل عندك (الملف <code>server/server.js</code>)
        عشان يعمل الدفع ويتكلم مع البوابة. افتح الترمنال واكتب:
        <code>npm install</code> وبعدين <code>npm start</code>، وبعدها افتح
        <code>http://localhost:3000</code>.<br /><br />
        ومش محتاج كل ده عشان تشوف الفلو: عندك
        <a href="simulation.html"><strong>المحاكاة</strong></a> شغالة في المتصفح على طول.
      </div>`;
  }
});
