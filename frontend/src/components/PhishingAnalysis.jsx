import React, { useState } from 'react';
import { AlertCircle, Mail } from 'lucide-react';
import { analyzeEmail, analyzeEml } from '../services/api';
import SimpleReport from './ReportView';

export default function PhishingAnalysis() {
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [body, setBody] = useState('');
  const [record, setRecord] = useState(false);
  const [rawHeaders, setRawHeaders] = useState('');
  const [clientIp, setClientIp] = useState('');
  const [emlFile, setEmlFile] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    if (!emlFile && !body.trim()) {
      setError('Email body is empty.');
      setResult(null);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const data = emlFile
        ? await analyzeEml(emlFile, { record, clientIp })
        : await analyzeEmail({
          subject,
          sender,
          body,
          record,
          raw_headers: rawHeaders,
          client_ip: clientIp,
        });
      setResult(data);
    } catch (err) {
      setResult(null);
      setError(err.message || 'Email analysis failed. No prediction was returned.');
    } finally {
      setBusy(false);
    }
  };

  const phishing = result?.prediction === 'phishing';

  return (
    <section className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Email analysis</h1>
        <p className="text-base text-slate-400 mt-1 leading-relaxed">
          Local classifier. The simple report is a model estimate, not confirmation. The mail extension uses this same API.
        </p>
      </div>

      <form onSubmit={submit} className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <label className="block text-xs text-slate-400">
            Subject
            <input
              value={subject}
              onChange={(event) => setSubject(event.target.value)}
              className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
            />
          </label>
          <label className="block text-xs text-slate-400">
            Sender
            <input
              value={sender}
              onChange={(event) => setSender(event.target.value)}
              className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
            />
          </label>
        </div>
        <label className="block text-xs text-slate-400">
          Body
          <textarea
            value={body}
            onChange={(event) => setBody(event.target.value)}
            rows={8}
            required
            className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
          />
        </label>
        <button
          type="button"
          className="text-xs text-cyan-300"
          onClick={() => {
            setSubject('Example: account notice');
            setSender('example-sender@example.com');
            setBody('This is example text for the form. It is not a stored alert. Please review the account notice.');
          }}
        >
          Fill example
        </button>
        <label className="block text-xs text-slate-400">
          Original .eml file
          <input
            type="file"
            accept=".eml,message/rfc822"
            className="mt-1 block text-sm text-slate-300"
            onChange={(event) => setEmlFile(event.target.files?.[0] || null)}
          />
        </label>
        <label className="block text-xs text-slate-400">
          Raw headers
          <textarea
            value={rawHeaders}
            onChange={(event) => setRawHeaders(event.target.value)}
            rows={4}
            placeholder="Paste original headers, including Authentication-Results, if you have them."
            className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
          />
        </label>
        <label className="block text-xs text-slate-400">
          Connecting IP for SPF
          <input
            value={clientIp}
            onChange={(event) => setClientIp(event.target.value)}
            placeholder="Only if you observed it. A header IP is not used."
            className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
          />
        </label>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={record}
            onChange={(event) => setRecord(event.target.checked)}
            className="accent-cyan-500"
          />
          Record this analysis in security events
        </label>
        <button
          type="submit"
          disabled={busy}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-sm font-medium text-white"
        >
          <Mail className="w-4 h-4" />
          {busy ? 'Analyzing…' : 'Analyze email'}
        </button>
      </form>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-sm flex items-start gap-2">
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="space-y-4">
          <SimpleReport simple={result.simple} />
          <details className="bg-[#111827] border border-slate-800 rounded-xl p-5">
            <summary className="cursor-pointer text-base font-semibold text-slate-200">Technical analysis</summary>
            <div className="mt-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="text-sm text-slate-400">Stored classifier label</p>
                  <p className={`text-xl font-semibold mt-1 ${phishing ? 'text-rose-300' : 'text-emerald-300'}`}>
                    {result.prediction}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-sm text-slate-400">Raw phishing probability</p>
                  <p className="text-xl font-mono text-slate-100 mt-1">{result.phishing_probability}</p>
                </div>
              </div>
              <p className="text-sm text-slate-400">
                Model {result.model_version} · {result.model_name} · scikit-learn {result.sklearn_version}
              </p>
              <p className="text-sm text-slate-500">{result.attribution_note}</p>
              {result.token_contributions?.length > 0 && (
                <div>
                  <p className="text-sm text-slate-400 mb-2">Linear token weights</p>
                  <ul className="space-y-1">
                    {result.token_contributions.map((item) => (
                      <li key={item.token} className="flex items-center justify-between text-sm font-mono text-slate-300">
                        <span>{item.token}</span>
                        <span className={item.contribution > 0 ? 'text-rose-300' : 'text-emerald-300'}>
                          {item.contribution}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {result.event_id && (
                <p className="text-sm text-slate-400">
                  {result.duplicate
                    ? `Already recorded as ${result.event_id}. No second event was created.`
                    : `Recorded as ${result.event_id}.`}
                </p>
              )}
              {result.record_error && <p className="text-sm text-rose-300">{result.record_error}</p>}
              {result.authentication?.header_claims?.length > 0 && (
                <div>
                  <p className="text-sm text-slate-400">Header claims</p>
                  <ul className="mt-2 space-y-1 text-sm text-slate-300">
                    {result.authentication.header_claims.map((claim, index) => (
                      <li key={`${claim.method}-${index}`}>
                        {claim.method}={claim.result} at {claim.authserv_id || 'unknown host'} · {claim.trusted ? 'trusted receiver' : 'unverified claim'}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {result.authentication?.attachments_ignored > 0 && (
                <p className="text-sm text-slate-400">{result.authentication.attachments_ignored} attachment(s) were not opened.</p>
              )}
              {result.threat_intelligence && (
                <div className="border-t border-slate-800 pt-3">
                  <p className="text-sm text-slate-400">Threat intelligence</p>
                  <p className="text-sm text-slate-400 mt-1">{result.threat_intelligence.detail}</p>
                  <p className="text-sm text-slate-500 mt-1">
                    {result.threat_intelligence.indicators?.length || 0} extracted indicator(s). The phishing probability was not changed.
                  </p>
                </div>
              )}
            </div>
          </details>
        </div>
      )}
    </section>
  );
}
