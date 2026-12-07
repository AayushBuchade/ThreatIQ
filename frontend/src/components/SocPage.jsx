import React, { useEffect, useState } from 'react';
import {
  askCopilot, createIncident, explainEvent, fetchAssumptions, fetchIncidents,
  fetchPaths, fetchRisk, runSimulation, updateIncidentStatus, analyzeEvents, summarizeIncident,
} from '../services/api';
import ObservedGraph from './ObservedGraph';
import SimpleReport from './ReportView';

const card = 'bg-[#111827] border border-slate-800 rounded-xl p-5';
const input = 'mt-1 w-full rounded-lg bg-[#0a0f1d] border border-slate-700 px-3 py-2 text-sm text-slate-100';

const severityClass = {
  critical: 'border-rose-700 text-rose-200',
  high: 'border-rose-800 text-rose-300',
  medium: 'border-amber-700 text-amber-200',
  low: 'border-slate-600 text-slate-200',
};

function storedPercent(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  return `${(number * 100).toFixed(2)}%`;
}

function ThreatReport({ data }) {
  if (!data?.event_id) return null;
  const report = data.report || {};
  const classification = report.threat_classification || {};
  const probability = data.stored_attributes?.phishing_probability;
  const percent = storedPercent(probability);
  const tokens = data.token_evidence?.contributions || [];
  const maxToken = Math.max(...tokens.map((item) => Math.abs(Number(item.contribution) || 0)), 0);
  const evidence = report.verified_evidence || [];
  const missing = report.missing_information || [];
  const related = report.related_events || {};
  const anomaly = report.anomaly_assessment || {};
  return (
    <div className="space-y-4">
      <SimpleReport simple={report.simple} />
      <details className={card}>
        <summary className="cursor-pointer text-base font-semibold text-slate-200">Technical analysis</summary>
        <div className="mt-4 space-y-4">
      <div className="grid md:grid-cols-4 gap-3">
        <div className={`${card} border ${severityClass[data.severity] || 'border-slate-700 text-slate-200'}`}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Severity</p>
          <p className="text-xl mt-1 capitalize">{data.severity || 'not stored'}</p>
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Stored threat score</p>
          <p className="text-xl text-cyan-300 mt-1">{data.stored_threat_score ?? 'not stored'}</p>
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Phishing probability</p>
          <p className="text-xl text-slate-100 mt-1">{percent || 'not stored'}</p>
          {percent && <p className="text-[11px] text-slate-500 mt-1">Stored value {probability}</p>}
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Classification</p>
          <p className="text-sm text-slate-100 mt-2">{classification.event_type || data.event_type}</p>
          <p className="text-[11px] text-slate-500 mt-1">{classification.prediction ? `Stored prediction ${classification.prediction}` : 'No stored prediction'}</p>
        </div>
      </div>
      <div className={card}>
        <p className="text-[11px] uppercase tracking-wide text-cyan-300">Executive summary</p>
        <p className="text-sm text-slate-100 mt-2">{report.executive_summary || data.note}</p>
        <p className="text-xs text-slate-500 mt-2">{classification.basis}</p>
      </div>
      <div className="grid lg:grid-cols-2 gap-3">
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Detection reasoning</p>
          <ul className="mt-2 space-y-2 text-xs text-slate-300">
            {(report.detection_reasoning || []).map((item) => <li key={item}>{item}</li>)}
            {(report.detection_reasoning || []).length === 0 && <li>No stored reasoning fields were available.</li>}
          </ul>
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Potential impact</p>
          <p className="text-xs text-amber-200 mt-2">Missing information</p>
          <p className="text-sm text-slate-300 mt-1">{report.potential_impact?.detail || 'No impact value is stored.'}</p>
        </div>
      </div>
      <div className={card}>
        <p className="text-[11px] uppercase tracking-wide text-emerald-300">Confirmed evidence</p>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-slate-500">
              <tr><th className="text-left py-1">Field</th><th className="text-left py-1">Stored value</th><th className="text-left py-1">Status</th></tr>
            </thead>
            <tbody>
              {evidence.map((item, index) => (
                <tr key={`${item.label}-${index}`} className="border-t border-slate-800 text-slate-300">
                  <td className="py-1 pr-3 font-mono">{item.label}</td>
                  <td className="py-1 pr-3">{String(item.value)}</td>
                  <td className="py-1 text-emerald-300">{item.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {evidence.length === 0 && <p className="text-xs text-slate-400">No confirmed fields were returned.</p>}
        </div>
      </div>
      {data.stored_attributes?.email_authentication?.checks && (
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Authentication evidence</p>
          <ul className="mt-2 space-y-2 text-xs text-slate-300">
            {data.stored_attributes.email_authentication.checks.map((item) => (
              <li key={item.check}>
                <span className="font-mono text-cyan-300">{item.check} {item.result}</span>
                <span className="block text-slate-400 mt-1">{item.explanation}</span>
              </li>
            ))}
          </ul>
          {data.stored_attributes.email_authentication.sender_summary && (
            <p className="text-xs text-slate-400 mt-2">{data.stored_attributes.email_authentication.sender_summary}</p>
          )}
        </div>
      )}
      <div className={card}>
        <p className="text-[11px] uppercase tracking-wide text-slate-500">Token contributions</p>
        <p className="text-xs text-slate-400 mt-2">{data.token_evidence?.detail || data.note}</p>
        {data.token_evidence?.status === 'unavailable' && <p className="text-xs text-amber-200 mt-2">Missing information. No chart was drawn.</p>}
        {tokens.length > 0 && (
          <ul className="mt-3 space-y-2">
            {tokens.map((item) => {
              const width = maxToken ? (Math.abs(Number(item.contribution) || 0) / maxToken) * 100 : 0;
              const positive = Number(item.contribution) >= 0;
              return (
                <li key={item.token} className="text-xs font-mono text-slate-300">
                  <div className="flex justify-between gap-3"><span>{item.token}</span><span>{item.contribution}</span></div>
                  <div className="mt-1 h-1.5 bg-slate-800 rounded"><div className={`h-1.5 rounded ${positive ? 'bg-cyan-500' : 'bg-rose-500'}`} style={{ width: `${width}%` }} /></div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      <div className="grid lg:grid-cols-2 gap-3">
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Anomaly assessment</p>
          <p className="text-xs text-amber-200 mt-2">{anomaly.label === 'assessment' ? 'Model assessment, not a confirmed incident' : 'Missing information'}</p>
          <p className="text-sm text-slate-200 mt-1">Status: {anomaly.status || data.anomaly?.status || 'not computed'}</p>
          <p className="text-xs text-slate-400 mt-1">Score: {anomaly.model_score ?? data.anomaly?.model_score ?? 'not computed'}</p>
          <p className="text-xs text-slate-500 mt-2">{anomaly.detail || data.anomaly?.detail}</p>
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Related events</p>
          <p className="text-xs text-slate-500 mt-2">{related.basis}</p>
          {(related.events || []).length === 0 && (related.incidents || []).length === 0 && <p className="text-xs text-amber-200 mt-2">Missing information. No other stored event shares an address or incident.</p>}
          <ul className="mt-2 space-y-1 text-xs font-mono text-slate-300">
            {(related.events || []).map((item) => (
              <li key={item.event_id}>{item.event_id} · {item.event_type}{item.dataset ? ' · synthetic demo' : ''}</li>
            ))}
            {(related.incidents || []).map((item) => (
              <li key={item.incident_id}>{item.incident_id} · {item.status}</li>
            ))}
          </ul>
        </div>
      </div>
      <div className={card}>
        <p className="text-[11px] uppercase tracking-wide text-cyan-300">Recommended actions</p>
        <ul className="mt-2 space-y-2">
          {(report.recommended_actions || []).map((item) => (
            <li key={item.action} className="text-sm text-slate-200">{item.action}<span className="block text-xs text-slate-500 mt-1">{item.basis}</span></li>
          ))}
          {(report.recommended_actions || []).length === 0 && <li className="text-xs text-slate-400">No action was generated from stored fields.</li>}
        </ul>
      </div>
      <div className="grid lg:grid-cols-2 gap-3">
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-amber-200">Missing information</p>
          <ul className="mt-2 space-y-1 text-xs text-slate-300">
            {missing.map((item) => <li key={`${item.item}-${item.event_id || ''}`}>{item.detail}</li>)}
            {missing.length === 0 && <li>No missing stored fields were reported.</li>}
          </ul>
        </div>
        <div className={card}>
          <p className="text-[11px] uppercase tracking-wide text-slate-500">Limitations</p>
          <ul className="mt-2 space-y-1 text-xs text-slate-400">
            {(report.limitations || []).map((item) => <li key={item}>{item}</li>)}
            <li>{data.note}</li>
          </ul>
        </div>
      </div>
        </div>
      </details>
    </div>
  );
}

function AnalysisCard({ analysis }) {
  if (!analysis) return null;
  return (
    <div className="space-y-4">
      <SimpleReport simple={analysis.report?.simple} />
      {!analysis.report?.simple && <p className="text-base leading-relaxed text-slate-100">{analysis.summary}</p>}
      <details className={card}>
        <summary className="cursor-pointer text-base font-semibold text-slate-200">Technical analysis</summary>
        <div className="mt-4 space-y-3">
          <p className="text-xs uppercase tracking-wide text-slate-500">{analysis.source} · {analysis.cached ? 'cached' : 'not cached'}</p>
          <p className="text-sm text-slate-300">{analysis.summary}</p>
          <p className="text-xs text-slate-500">{analysis.detail}</p>
          <ul className="space-y-2">
            {(analysis.findings || []).map((finding) => (
              <li key={`${finding.event_ids.join('-')}-${finding.statement}`} className="text-xs text-slate-300">
                {finding.statement}
                <span className="block font-mono text-cyan-300 mt-1">{finding.event_ids.join(', ')}</span>
              </li>
            ))}
          </ul>
          {(analysis.missing_event_ids || []).length > 0 && (
            <p className="text-xs text-amber-200">Unverified IDs were not sent: {analysis.missing_event_ids.join(', ')}</p>
          )}
          {(analysis.rejected_citations || []).length > 0 && (
            <p className="text-xs text-amber-200">Rejected citations: {analysis.rejected_citations.join(', ')}</p>
          )}
        </div>
      </details>
    </div>
  );
}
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
  const [analysis, setAnalysis] = useState(null);
  const [analysisError, setAnalysisError] = useState('');
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [thread, setThread] = useState([]);
  const [form, setForm] = useState(() => ({ eventId: sessionStorage.getItem('threatiq-explain') || '' }));

  useEffect(() => {
    if (section === 'explain') {
      const eventId = sessionStorage.getItem('threatiq-explain') || '';
      if (eventId) setForm((current) => ({ ...current, eventId }));
    }
    if (section === 'incidents') {
      const eventId = sessionStorage.getItem('threatiq-incident-event') || '';
      if (eventId) setForm((current) => ({ ...current, eventIds: current.eventIds || eventId }));
    }
  }, [section]);

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setError('');
    setLoading(false);
    setAnalysis(null);
    setAnalysisError('');
    setThread([]);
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

  const askModel = async (action) => {
    setAnalysisError('');
    setAnalysisLoading(true);
    try {
      setAnalysis(await action());
    } catch (err) {
      setAnalysis(null);
      setAnalysisError(err.message);
    } finally {
      setAnalysisLoading(false);
    }
  };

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
          {data?.synthetic_events > 0 && (
            <p className="text-xs text-slate-500">Demo metrics, excluded from the index: {data.synthetic_events} synthetic row(s) ({data.synthetic_by_severity?.critical ?? 0} critical, {data.synthetic_by_severity?.high ?? 0} high, {data.synthetic_by_severity?.medium ?? 0} medium, {data.synthetic_by_severity?.low ?? 0} low).</p>
          )}
        </Panel>
      )}
      {section === 'paths' && (
        <Panel title="Attack paths" note={data?.basis || 'Stored source IPs only.'}>
          <ObservedGraph />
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
            <button type="button" className="text-xs text-cyan-300" onClick={() => setForm({
              ...form,
              title: form.title || 'Example incident title',
              eventIds: form.eventIds || sessionStorage.getItem('threatiq-incident-event') || sessionStorage.getItem('threatiq-explain') || '',
              severity: form.severity || 'medium',
            })}>Fill example</button>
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
                  <button type="button" className="text-xs px-2 py-1 rounded border border-cyan-800 text-cyan-300" onClick={() => askModel(() => summarizeIncident(incident.incident_id))}>Summarize</button>
                </div>
                {analysis?.incident_id === incident.incident_id && <div className="mt-3"><AnalysisCard analysis={analysis} /></div>}
              </article>
            ))}
            {analysisLoading && <p className="text-sm text-slate-400">Requesting summary…</p>}
            {analysisError && <p className="text-sm text-rose-300">{analysisError}</p>}
          </div>
        </Panel>
      )}
      {section === 'explain' && (
        <Panel title="Threat intelligence report" note="The simple report is the default. Technical scores, identifiers, and model limits stay folded until you open them. A model label is not confirmation.">
          <form className={card} onSubmit={(event) => {
            event.preventDefault();
            run(() => explainEvent(form.eventId || ''));
          }}>
            <input className={input} placeholder="Event ID" value={form.eventId || ''} onChange={(event) => setForm({ ...form, eventId: event.target.value })} />
            <button className="mt-3 px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Explain stored event</button>
          </form>
          <ThreatReport data={data} />
          {data?.event_id && (
            <button type="button" className="px-3 py-2 rounded-lg border border-cyan-800 text-sm text-cyan-200" onClick={() => askModel(() => analyzeEvents([data.event_id], 'Analyze this stored event'))}>Analyze stored event</button>
          )}
          {analysisLoading && section === 'explain' && <p className="text-sm text-slate-400">Requesting analysis…</p>}
          {analysisError && section === 'explain' && <p className="text-sm text-rose-300">{analysisError}</p>}
          {section === 'explain' && <AnalysisCard analysis={analysis} />}
        </Panel>
      )}
      {section === 'copilot' && (
        <Panel title="SOC Copilot" note="Search stays on stored rows. Gemini runs only when you ask, and only with a configured key. Otherwise the answer is a local summary.">
          <form className={card} onSubmit={(event) => { event.preventDefault(); run(() => askCopilot(form.question || '')); }}>
            <input className={input} placeholder="Search terms" value={form.question || ''} onChange={(event) => setForm({ ...form, question: event.target.value })} />
            <button type="button" className="mt-2 text-xs text-cyan-300" onClick={() => setForm({ ...form, question: form.question || 'login failure' })}>Fill example</button>
            <div className="mt-3 flex flex-wrap gap-2">
              <button className="px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white" type="submit">Search records</button>
              <button className="px-3 py-2 rounded-lg border border-cyan-800 text-sm text-cyan-200" type="button" onClick={() => {
                const question = form.question || '';
                askModel(async () => {
                  const result = await askCopilot(question, {
                    useGemini: true,
                    history: thread.slice(-6),
                  });
                  setData(result);
                  setThread((current) => [
                    ...current,
                    { role: 'user', text: question },
                    { role: 'assistant', text: result.analysis?.summary || result.answer },
                  ].slice(-6));
                  return result.analysis;
                });
              }}>Ask Gemini</button>
            </div>
          </form>
          {analysisLoading && <p className="text-sm text-slate-400">Requesting analysis…</p>}
          {analysisError && <p className="text-sm text-rose-300">{analysisError}</p>}
          {data?.answer && (
            <div className={card}>
              <p className="text-sm text-slate-200">{data.answer}</p>
              <ul className="mt-3 space-y-1 text-xs font-mono text-slate-400">
                {(data.events || []).map((item) => <li key={item.event_id}>{item.event_id} · {item.event_type}</li>)}
                {(data.incidents || []).map((item) => <li key={item.incident_id}>{item.incident_id} · {item.title}</li>)}
              </ul>
            </div>
          )}
          <AnalysisCard analysis={analysis} />
          {thread.length > 0 && (
            <div className={card}>
              <p className="text-xs uppercase tracking-wide text-slate-500">Conversation</p>
              <ul className="mt-2 space-y-2">
                {thread.map((turn, index) => (
                  <li key={`${turn.role}-${index}`} className="text-xs text-slate-300"><span className="text-cyan-300">{turn.role}</span> · {turn.text}</li>
                ))}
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
