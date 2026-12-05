import React, { useEffect, useState } from 'react';
import {
  askCopilot, createIncident, explainEvent, fetchAssumptions, fetchIncidents,
  fetchPaths, fetchRisk, runSimulation, updateIncidentStatus,
} from '../services/api';

const card = 'bg-[#111827] border border-slate-800 rounded-xl p-5';
const input = 'mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100';

function Panel({ title, note, children }) {
  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">{title}</h1>
        <p className="text-sm text-slate-400 mt-1">{note}</p>
      </div>
      {children}
    </section>
  );
}

export default function SocPage({ section }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState(() => ({ eventId: sessionStorage.getItem('threatiq-explain') || '' }));

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setError('');
    setLoading(false);
    const loaders = {
      risk: fetchRisk,
      paths: fetchPaths,
      assumptions: fetchAssumptions,
      incidents: fetchIncidents,
    };
    if (!loaders[section]) return undefined;
    setLoading(true);
    loaders[section]()
      .then((value) => { if (!cancelled) setData(value); })
      .catch((err) => { if (!cancelled) setError(err.message); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [section]);

  const run = async (action) => {
    setError('');
    try {
      setData(await action());
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-4">
      {error && <p className="text-sm text-rose-300">{error}</p>}
      {loading && <p className="text-sm text-slate-400">Loading stored records…</p>}
      {section === 'risk' && (
        <Panel title="Risk inventory" note={data?.basis || 'Counting stored rows.'}>
          <div className={`${card} grid grid-cols-2 md:grid-cols-5 gap-3`}>
            <div><p className="text-xs text-slate-500">Index</p><p className="text-2xl text-cyan-300">{data ? data.inventory_index : '—'}</p></div>
            {['critical', 'high', 'medium', 'low'].map((name) => (
              <div key={name}>
                <p className="text-xs text-slate-500 capitalize">{name}</p>
                <p className="text-2xl text-slate-100">{data?.by_severity?.[name] ?? '—'}</p>
                <div className="mt-2 h-1.5 bg-slate-800 rounded"><div className="h-1.5 bg-cyan-500 rounded" style={{ width: `${Math.min(100, (data?.by_severity?.[name] || 0) * 10)}%` }} /></div>
              </div>
            ))}
          </div>
          <p className="text-xs text-slate-500">Open incidents: {data?.open_incidents ?? '—'}. Stored events in the four severities: {data?.stored_events ?? '—'}.</p>
        </Panel>
      )}
      {section === 'paths' && (
        <Panel title="Attack paths" note={data?.basis || 'Stored source IPs only.'}>
          <div className={card}>
            {(data?.edges || []).length === 0 && !loading && <p className="text-sm text-slate-400">No stored events have a source IP.</p>}
            <ul className="space-y-2 text-sm">
              {(data?.edges || []).map((edge) => (
                <li key={`${edge.source_ip}-${edge.destination_ip}-${edge.event_type}`} className="font-mono text-slate-300">
                  {edge.source_ip} → {edge.destination_ip || 'no destination'} · {edge.event_type} · {edge.severity} · {edge.count}
                </li>
              ))}
            </ul>
          </div>
        </Panel>
      )}
      {section === 'assumptions' && (
        <Panel title="Assumption checks" note="Configuration checks only. Optional keys are reported as unavailable, not as failures of a control.">
          <div className="grid md:grid-cols-2 gap-3">
            {(data?.checks || []).map((check) => (
              <article key={check.name} className={card}>
                <p className="text-sm text-white">{check.name}</p>
                <p className="text-xs font-mono text-cyan-300 mt-1">{check.status}</p>
                <p className="text-xs text-slate-400 mt-2">{check.detail}</p>
              </article>
            ))}
          </div>
        </Panel>
      )}
      {section === 'incidents' && (
        <Panel title="Incidents" note="An incident links stored event IDs. Status changes are saved.">
          <form className={`${card} space-y-3`} onSubmit={(event) => {
            event.preventDefault();
            run(async () => {
              await createIncident({
                title: form.title || '',
                severity: form.severity || 'medium',
                summary: form.summary || '',
                event_ids: (form.eventIds || '').split(',').map((item) => item.trim()).filter(Boolean),
              });
              return fetchIncidents();
            });
          }}>
            <input className={input} placeholder="Title" value={form.title || ''} onChange={(event) => setForm({ ...form, title: event.target.value })} />
            <input className={input} placeholder="Event IDs, comma separated" value={form.eventIds || ''} onChange={(event) => setForm({ ...form, eventIds: event.target.value })} />
            <select className={input} value={form.severity || 'medium'} onChange={(event) => setForm({ ...form, severity: event.target.value })}>
              {['low', 'medium', 'high', 'critical'].map((item) => <option key={item}>{item}</option>)}
            </select>
            <button className="px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Create incident</button>
          </form>
          <div className="space-y-3">
            {(data?.incidents || []).map((incident) => (
              <article key={incident.incident_id} className={card}>
                <p className="text-white">{incident.title}</p>
                <p className="text-xs text-slate-400 mt-1">{incident.incident_id} · {incident.severity} · {incident.status}</p>
                <p className="text-xs font-mono text-slate-500 mt-1">{incident.event_ids.join(', ')}</p>
                <div className="flex flex-wrap gap-2 mt-3">
                  {['investigating', 'remediated', 'closed'].map((status) => (
                    <button key={status} type="button" className="text-xs px-2 py-1 rounded border border-slate-700 text-slate-300" onClick={() => run(async () => {
                      await updateIncidentStatus(incident.incident_id, status);
                      return fetchIncidents();
                    })}>{status}</button>
                  ))}
                </div>
              </article>
            ))}
          </div>
        </Panel>
      )}
      {section === 'explain' && (
        <Panel title="Explanation" note="Stored fields plus an on-demand Isolation Forest assessment. Token weights are not recomputed and LIME is not run.">
          <form className={card} onSubmit={(event) => { event.preventDefault(); run(() => explainEvent(form.eventId || '')); }}>
            <input className={input} placeholder="Event ID" value={form.eventId || ''} onChange={(event) => setForm({ ...form, eventId: event.target.value })} />
            <button className="mt-3 px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Explain stored event</button>
          </form>
          {data?.event_id && (
            <div className={card}>
              <p className="text-sm text-white">{data.event_type} · stored threat score {data.stored_threat_score}</p>
              <p className="text-xs text-slate-400 mt-2">{data.note}</p>
              <p className="text-xs text-slate-300 mt-2">Anomaly status: {data.anomaly?.status}. Score: {data.anomaly?.model_score ?? 'not computed'}.</p>
            </div>
          )}
        </Panel>
      )}
      {section === 'copilot' && (
        <Panel title="Record search" note="Searches stored events and incidents. It does not call a language model.">
          <form className={card} onSubmit={(event) => { event.preventDefault(); run(() => askCopilot(form.question || '')); }}>
            <input className={input} placeholder="Search terms" value={form.question || ''} onChange={(event) => setForm({ ...form, question: event.target.value })} />
            <button className="mt-3 px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Search records</button>
          </form>
          {data?.answer && (
            <div className={card}>
              <p className="text-sm text-slate-200">{data.answer}</p>
              <ul className="mt-3 space-y-1 text-xs font-mono text-slate-400">
                {(data.events || []).map((item) => <li key={item.event_id}>{item.event_id} · {item.event_type}</li>)}
                {(data.incidents || []).map((item) => <li key={item.incident_id}>{item.incident_id} · {item.title}</li>)}
              </ul>
            </div>
          )}
        </Panel>
      )}
      {section === 'simulation' && (
        <Panel title="Loss simulation" note="Uses only the numbers you enter. The result is not an observed loss.">
          <form className={`${card} grid md:grid-cols-2 gap-3`} onSubmit={(event) => {
            event.preventDefault();
            run(() => runSimulation({
              trials: Number(form.trials || 500),
              loss_low: Number(form.loss_low || 0),
              loss_high: Number(form.loss_high || 0),
              annual_events: Number(form.annual_events || 0),
              seed: Number(form.seed || 42),
            }));
          }}>
            {['trials', 'loss_low', 'loss_high', 'annual_events', 'seed'].map((name) => (
              <label key={name} className="text-xs text-slate-400">{name}
                <input className={input} value={form[name] || ''} onChange={(event) => setForm({ ...form, [name]: event.target.value })} />
              </label>
            ))}
            <button className="px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Run simulation</button>
          </form>
          {data?.mean !== undefined && (
            <div className={card}>
              <p className="text-xs text-slate-400">{data.basis}</p>
              <p className="text-sm text-slate-100 mt-2">Mean {data.mean} · p50 {data.p50} · p90 {data.p90}</p>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
