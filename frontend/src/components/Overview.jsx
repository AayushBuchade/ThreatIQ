import React, { useEffect, useState } from 'react';
import { AlertCircle, ArrowRight } from 'lucide-react';
import { fetchOverview } from '../services/api';
import InvestigationLinks from './InvestigationLinks';

const card = 'bg-[#111827] border border-slate-800 rounded-xl p-4';

export default function Overview() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [showGuide, setShowGuide] = useState(() => localStorage.getItem('threatiq-onboarding-dismissed') !== '1');

  const load = () => {
    setLoading(true);
    setError('');
    fetchOverview()
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const maxActivity = Math.max(1, ...(data?.activity || []).map((item) => item.count));
  const distribution = data?.distribution || {};
  const distributionTotal = Object.values(distribution).reduce((sum, value) => sum + value, 0) || 1;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Command overview</h1>
          <p className="text-sm text-slate-400 mt-1">Counts and records from the stored event and incident tables.</p>
        </div>
        <button type="button" onClick={load} className="px-3 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300">Refresh</button>
      </div>
      {showGuide && (
        <section className="bg-[#111827] border border-cyan-900 rounded-xl p-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm text-white">Start an investigation</h2>
              <p className="text-xs text-slate-400 mt-1">Use stored records. Example buttons fill forms and do not submit a result.</p>
            </div>
            <button type="button" className="text-xs text-slate-400" onClick={() => { localStorage.setItem('threatiq-onboarding-dismissed', '1'); setShowGuide(false); }}>Dismiss</button>
          </div>
          <div className="mt-3 flex flex-wrap gap-2 text-xs">
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#events">Live monitoring</a>
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#email">Email analysis</a>
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#intel">Threat intelligence</a>
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#vulnerabilities">Vulnerabilities</a>
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#paths">Observed graph</a>
            <a className="px-2 py-1 rounded border border-slate-700 text-cyan-300" href="#demo">Demo Lab</a>
          </div>
        </section>
      )}
      {loading && <p className="text-sm text-slate-400">Loading stored metrics…</p>}
      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-sm flex gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {data && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            {[
              ['Inventory index', data.risk.inventory_index, 'text-cyan-300'],
              ['Open incidents', data.risk.open_incidents, 'text-white'],
              ['Stored events', data.risk.stored_events, 'text-white'],
              ['Critical', distribution.critical || 0, 'text-rose-300'],
            ].map(([label, value, color]) => (
              <article key={label} className={card}>
                <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
                <p className={`text-3xl font-semibold mt-2 ${color}`}>{value}</p>
              </article>
            ))}
          </div>
          <p className="text-xs text-slate-500">{data.risk.basis}</p>
          {data.risk.synthetic_events > 0 && (
            <p className="text-xs text-amber-200">
              Demo metrics, excluded from the index and distribution: {data.risk.synthetic_events} synthetic row(s)
              {data.risk.synthetic_by_severity ? ` (${data.risk.synthetic_by_severity.critical || 0} critical, ${data.risk.synthetic_by_severity.high || 0} high, ${data.risk.synthetic_by_severity.medium || 0} medium, ${data.risk.synthetic_by_severity.low || 0} low)` : ''}.
              They are not observed detections.
            </p>
          )}
          <div className="grid lg:grid-cols-5 gap-4">
            <section className={`${card} lg:col-span-3`}>
              <h2 className="text-sm text-white">Activity, last 7 days</h2>
              <div className="mt-4 flex items-end gap-2 h-36">
                {data.activity.map((item) => (
                  <div key={item.day} className="flex-1 flex flex-col items-center justify-end h-full">
                    <span className="text-[10px] text-slate-400 mb-1">{item.count}</span>
                    <div className="w-full bg-cyan-500/80 rounded-t" style={{ height: `${Math.max(4, (item.count / maxActivity) * 100)}%` }} />
                    <span className="text-[10px] text-slate-500 mt-2">{item.day.slice(5)}</span>
                  </div>
                ))}
              </div>
            </section>
            <section className={`${card} lg:col-span-2`}>
              <h2 className="text-sm text-white">Threat distribution</h2>
              <ul className="mt-4 space-y-3">
                {['critical', 'high', 'medium', 'low'].map((name) => (
                  <li key={name}>
                    <div className="flex justify-between text-xs text-slate-400"><span className="capitalize">{name}</span><span>{distribution[name] || 0}</span></div>
                    <div className="mt-1 h-1.5 bg-slate-800 rounded"><div className="h-1.5 bg-cyan-500 rounded" style={{ width: `${((distribution[name] || 0) / distributionTotal) * 100}%` }} /></div>
                  </li>
                ))}
              </ul>
            </section>
          </div>
          <div className="grid lg:grid-cols-2 gap-4">
            <section className={card}>
              <div className="flex items-center justify-between">
                <h2 className="text-sm text-white">Recent alerts</h2>
                <a href="#events" className="text-xs text-cyan-300 inline-flex items-center gap-1">Investigate <ArrowRight className="w-3 h-3" /></a>
              </div>
              {data.alerts.length === 0 && <p className="text-sm text-slate-400 mt-4">No stored alerts.</p>}
              <ul className="mt-3 divide-y divide-slate-800">
                {data.alerts.map((alert) => (
                  <li key={alert.event_id} className="py-3">
                    <a href={`#explain`} className="block hover:text-cyan-200" onClick={() => sessionStorage.setItem('threatiq-explain', alert.event_id)}>
                      <p className="text-sm text-slate-100">{alert.event_type} · {alert.severity}</p>
                      <p className="text-xs text-slate-500 mt-1">{alert.message}</p>
                    </a>
                    <div className="mt-2"><InvestigationLinks eventId={alert.event_id} sourceIp={alert.source_ip} /></div>
                  </li>
                ))}
              </ul>
            </section>
            <section className={card}>
              <div className="flex items-center justify-between">
                <h2 className="text-sm text-white">Incidents</h2>
                <a href="#incidents" className="text-xs text-cyan-300">Open queue</a>
              </div>
              {data.incidents.length === 0 && <p className="text-sm text-slate-400 mt-4">No incidents recorded.</p>}
              <ul className="mt-3 space-y-2">
                {data.incidents.map((incident) => (
                  <li key={incident.incident_id} className="text-sm">
                    <p className="text-slate-100">{incident.title}</p>
                    <p className="text-xs text-slate-500">{incident.severity} · {incident.status}</p>
                  </li>
                ))}
              </ul>
            </section>
          </div>
          <section className={card}>
            <h2 className="text-sm text-white">Gemini briefing</h2>
            <p className="text-xs text-slate-500 mt-1">{data.briefing.detail}</p>
            {data.briefing.text ? (
              <p className="text-sm text-slate-200 mt-3">{data.briefing.text}</p>
            ) : (
              <p className="text-sm text-slate-400 mt-3">No briefing text.</p>
            )}
          </section>
        </>
      )}
    </div>
  );
}
