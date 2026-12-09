const test = require("node:test");
const assert = require("node:assert/strict");
const mail = require("./mail.js");

test("suspicious urls are defanged and credentials in the backend URL are rejected", () => {
  const urls = mail.extractSuspiciousUrls("See http://10.1.2.3/login and https://evil.xyz/a");
  assert.equal(urls.length, 2);
  assert.ok(urls.every((item) => !item.defanged.includes("http")));
  assert.equal(mail.normalizeBackendUrl("http://user:secret@127.0.0.1:8000"), "");
  assert.equal(mail.normalizeBackendUrl("http://127.0.0.1:8000/api"), "http://127.0.0.1:8000");
});

test("analysis payload truncates the body and does not record unless asked", () => {
  const payload = mail.buildAnalysisPayload({
    provider: "gmail",
    subject: "Account",
    sender: "a@example.test",
    body: "x".repeat(mail.MAX_BODY_CHARS + 25),
  }, false);
  assert.equal(payload.body.length, mail.MAX_BODY_CHARS);
  assert.equal(payload.truncated, true);
  assert.equal(payload.record, false);
  assert.equal(payload.provider, "gmail");
});

test("banner shows a two-decimal model percentage and does not confirm phishing", () => {
  const high = mail.bannerView({ prediction: "phishing", phishing_probability: 0.997534 });
  assert.equal(high.percent, "99.75%");
  assert.equal(high.risk, "high");
  assert.match(high.headline, /99\.75%/);
  assert.match(high.headline, /not confirmed phishing/);
  assert.match(high.recommendation, /Do not open links/);

  const low = mail.bannerView({ prediction: "legitimate", phishing_probability: 0.006039 });
  assert.equal(low.percent, "0.60%");
  assert.equal(low.risk, "low");
  assert.match(low.recommendation, /not confirmation/);

  const uncertain = mail.bannerView({ prediction: "legitimate", phishing_probability: 0.35 });
  assert.equal(uncertain.percent, "35.00%");
  assert.equal(uncertain.risk, "medium");

  const missing = mail.bannerView({ prediction: "phishing" });
  assert.equal(missing.percent, "");
  assert.match(missing.headline, /did not return a probability/);
  assert.equal(missing.risk, "high");
});
