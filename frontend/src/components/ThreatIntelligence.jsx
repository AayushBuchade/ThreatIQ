import React, { useState } from 'react';
import { AlertCircle, Search } from 'lucide-react';
import { lookupThreatIntel } from '../services/api';

const statusTone = {
  ok: 'text-cyan-300',
  evaluated: 'text-slate-200',
  unavailable: 'text-amber-200',
  rate_limited: 'text-amber-200',
  error: 'text-rose-300',
  unknown: 'text-slate-300',
  not_applicable: 'text-slate-500',
};

function ProviderCard({ provider }) {
  const counts = [
    ['Malicious', provider.malicious],
    ['Suspicious', provider.suspicious],
    ['Harmless', provider.harmless],
    ['Undetected', provider.undetected],
    ['Abuse confidence', provider.abuse_confidence_score],
    ['Reports', provider.total_reports],
  ].filter(([, value]) => value !== null && value !== undefined);

  return (
    <article className="bg-[#0a0f1d] border border-slate-800 rounded-lg p-4">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-white">{provider.source}</p>
        <p className={`text-xs font-mono ${statusTone[provider.status] || 'text-slate-300'}`}>{provider.status}</p>
      </div>
      <p className="text-xs text-slate-400 mt-2">{provider.detail}</p>
      {provider.cached && <p className="text-[11px] text-slate-500 mt-1">Served from the TTL cache.</p>}
      {provider.findings?.length > 0 && (
        <ul className="mt-2 space-y-1 text-xs text-slate-300">
          {provider.findings.map((finding) => <li key={finding}>{finding}</li>)}
        </ul>
      )}
      {counts.length > 0 && (
        <dl className="mt-3 grid grid-cols-2 gap-2 text-xs">
          {counts.map(([label, value]) => (
            <div key={label}>
              <dt className="text-slate-500">{label}</dt>
              <dd className="font-mono text-slate-100">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </article>
  );
}

export default function ThreatIntelligence() {
  const [kind, setKind] = useState('url');
  const [value, setValue] = useState('');
  const [record, setRecord] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    if (!value.trim()) {
      setError(kind === 'url' ? 'Enter one URL.' : 'Enter one IP address.');
      setResult(null);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const data = await lookupThreatIntel({
        url: kind === 'url' ? value.trim() : '',
        ip: kind === 'ip' ? value.trim() : '',
        record,
      });
      setResult(data);
    } catch (err) {
      setResult(null);
      setError(err.message || 'Threat intelligence lookup failed. No reputation was returned.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Threat intelligence</h1>
        <p className="text-sm text-slate-400 mt-1">
          Local URL checks plus optional VirusTotal and AbuseIPDB reputation. A missing API key stays unavailable. These results do not change the phishing probability.
        </p>
      </div>

      <form onSubmit={submit} className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex gap-2">
          {['url', 'ip'].map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => { setKind(option); setResult(null); setError(null); }}
              className={`px-3 py-1.5 rounded-lg text-xs border ${
                kind === option
                  ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/40'
                  : 'bg-[#0a0f1d] text-slate-400 border-slate-700'
              }`}
            >
              {option === 'url' ? 'URL' : 'IP address'}
            </button>
          ))}
        </div>
        <label className="block text-xs text-slate-400">
          {kind === 'url' ? 'URL' : 'IP address'}
          <input
            value={value}
            onChange={(event) => setValue(event.target.value)}
            placeholder={kind === 'url' ? 'https://example.com/path' : '8.8.8.8'}
            className="mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100"
          />
          <button type="button" className="mt-2 text-cyan-300" onClick={() => setValue(kind === 'url' ? 'http://example.com/login' : '8.8.8.8')}>Fill example</button>
        </label>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={record} onChange={(event) => setRecord(event.target.checked)} className="accent-cyan-500" />
          Record this lookup in security events
        </label>
        <button
          type="submit"
          disabled={busy}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-sm font-medium text-white"
        >
          <Search className="w-4 h-4" />
          {busy ? 'Looking up…' : 'Look up'}
        </button>
      </form>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-sm flex items-start gap-2">
          <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="space-y-3">
          <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
            <p className="text-[11px] uppercase tracking-wide text-slate-500">Indicator</p>
            <p className="font-mono text-sm text-slate-100 mt-1 break-all">{result.indicator}</p>
            <p className="text-xs text-slate-500 mt-2">This evidence does not alter the phishing model probability.</p>
            {result.event_id && (
              <p className="text-xs text-slate-400 mt-2">
                {result.duplicate
                  ? `Already recorded as ${result.event_id}. No second event was created.`
                  : `Recorded as ${result.event_id}.`}
              </p>
            )}
            {result.record_error && <p className="text-xs text-rose-300 mt-2">{result.record_error}</p>}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {result.providers.map((provider) => (
              <ProviderCard key={provider.source} provider={provider} />
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
