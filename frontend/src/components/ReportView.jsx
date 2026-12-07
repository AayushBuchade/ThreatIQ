const card = 'bg-[#111827] border border-slate-800 rounded-xl p-5';

const toneDot = {
  caution: 'bg-rose-400',
  lower: 'bg-emerald-400',
  unknown: 'bg-slate-500',
};

const toneText = {
  caution: 'text-rose-200',
  lower: 'text-emerald-200',
  unknown: 'text-slate-200',
};

const authLabel = {
  pass: 'Pass',
  fail: 'Fail',
  unknown: 'Unknown',
  unverified: 'Unverified',
  not_verified: 'Not verified',
};

const authClass = {
  pass: 'border-emerald-700 text-emerald-200',
  fail: 'border-rose-700 text-rose-200',
  unknown: 'border-amber-700 text-amber-200',
  unverified: 'border-slate-600 text-slate-300',
  not_verified: 'border-amber-700 text-amber-200',
};

function Section({ title, children }) {
  return (
    <section className={card}>
      <h2 className="text-lg font-semibold text-white">{title}</h2>
      <div className="mt-3 text-base leading-relaxed text-slate-200">{children}</div>
    </section>
  );
}

export default function SimpleReport({ simple }) {
  const records = simple?.records || [];
  if (!records.length) return null;
  return (
    <div className="space-y-4">
      {records.map((item, index) => (
        <article key={`${item.likelihood}-${index}`} className="space-y-4">
          <section className={`${card} border-l-4 ${item.tone === 'caution' ? 'border-l-rose-400' : item.tone === 'lower' ? 'border-l-emerald-400' : 'border-l-slate-500'}`}>
            <p className="text-sm text-slate-400">Phishing likelihood</p>
            <div className="mt-2 flex items-center gap-3">
              <span className={`h-3 w-3 rounded-full ${toneDot[item.tone] || toneDot.unknown}`} />
              <p className={`text-2xl font-semibold ${toneText[item.tone] || toneText.unknown}`}>{item.likelihood}</p>
            </div>
            <p className="mt-3 text-base leading-relaxed text-slate-100">{item.verdict}</p>
          </section>
          <Section title="What this is about"><p>{item.about}</p></Section>
          <Section title="Why it was flagged">
            <ul className="space-y-2">
              {(item.why_flagged || []).map((reason) => <li key={reason}>{reason}</li>)}
            </ul>
          </Section>
          <Section title="Sender authenticity">
            <p>{item.sender_detail}</p>
            <ul className="mt-4 space-y-2">
              {(item.authentication || []).map((check) => (
                <li key={check.check} className="space-y-1 text-sm">
                  <div className="flex items-center justify-between gap-3">
                    <span>{check.check}</span>
                    <span className={`rounded-full border px-2 py-0.5 ${authClass[check.result] || authClass.not_verified}`}>{authLabel[check.result] || 'Unverified'}</span>
                  </div>
                  {check.detail && <p className="text-slate-400">{check.detail}</p>}
                </li>
              ))}
            </ul>
            <p className="mt-3 text-sm text-slate-400">{simple.authentication_note}</p>
          </Section>
          <div className="grid lg:grid-cols-2 gap-4">
            <Section title="Possible consequences">
              <p className="text-amber-100">{item.possible_consequences}</p>
            </Section>
            <Section title="Confirmed impact">
              <p>{item.confirmed_impact}</p>
            </Section>
          </div>
          <Section title="What to do">
            <ol className="space-y-3">
              {(item.recommendations || []).map((step) => (
                <li key={step.priority} className="flex gap-3">
                  <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 text-sm text-cyan-200">{step.priority}</span>
                  <span>{step.action}</span>
                </li>
              ))}
            </ol>
          </Section>
          <Section title="Final verdict">
            <p>{item.final_verdict}</p>
            <p className="mt-3 text-sm text-slate-400">{item.uncertainty}</p>
          </Section>
        </article>
      ))}
    </div>
  );
}

export { card };
