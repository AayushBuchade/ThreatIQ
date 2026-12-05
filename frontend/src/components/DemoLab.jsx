import React, { useState } from 'react';
import { seedDemoLab } from '../services/api';
import InvestigationLinks from './InvestigationLinks';

export default function DemoLab() {
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const seed = () => {
    setLoading(true);
    setError('');
    seedDemoLab()
      .then(setResult)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  };

  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">Demo Lab</h1>
        <p className="text-sm text-slate-400 mt-1">Writes labeled synthetic rows into the same database. They are not observed detections and are marked synthetic_demo.</p>
      </div>
      <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 text-sm text-amber-100">
        Synthetic demo. Counts on the command overview include these rows and report them separately.
      </div>
      <button type="button" onClick={seed} disabled={loading} className="px-3 py-2 rounded-lg bg-cyan-600 text-sm text-white disabled:opacity-60">
        {loading ? 'Writing labeled rows…' : 'Load synthetic example'}
      </button>
      {error && <p className="text-sm text-rose-300">{error}</p>}
      {result && (
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-3">
          <p className="text-xs text-slate-400">{result.basis}</p>
          <p className="text-sm text-slate-200">{result.created ? 'Stored new synthetic rows.' : 'Synthetic rows were already stored.'}</p>
          <ul className="space-y-2">
            {result.event_ids.map((eventId) => (
              <li key={eventId} className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-300">
                {eventId}
                <InvestigationLinks eventId={eventId} sourceIp="198.51.100.50" />
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
