import React, { useEffect, useState } from 'react';
import { fetchPaths } from '../services/api';
import { investigateIp } from './InvestigationLinks';

export default function ObservedGraph() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchPaths()
      .then(setData)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  const edges = data?.edges || [];
  const nodes = [];
  edges.forEach((edge) => {
    [edge.source_ip, edge.destination_ip].forEach((ip) => {
      if (ip && !nodes.includes(ip)) nodes.push(ip);
    });
  });

  return (
    <section className="bg-[#111827] border border-slate-800 rounded-xl p-5">
      <h2 className="text-sm text-white">Observed network</h2>
      <p className="text-xs text-slate-500 mt-1">{data?.basis || 'Counts of stored events that have a source IP.'}</p>
      {loading && <p className="text-sm text-slate-400 mt-4">Loading stored edges…</p>}
      {error && <p className="text-sm text-rose-300 mt-4">{error}</p>}
      {!loading && edges.length === 0 && <p className="text-sm text-slate-400 mt-4">No stored events have a source IP.</p>}
      {edges.length > 0 && (
        <svg viewBox="0 0 640 280" className="mt-4 w-full h-64" role="img" aria-label="Observed source and destination addresses">
          {edges.slice(0, 12).map((edge) => {
            const from = nodePoint(nodes, edge.source_ip);
            const to = nodePoint(nodes, edge.destination_ip || edge.source_ip);
            return (
              <line key={`${edge.source_ip}-${edge.destination_ip}-${edge.event_type}`} x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke="#22d3ee" strokeOpacity="0.45" />
            );
          })}
          {nodes.slice(0, 16).map((ip) => {
            const point = nodePoint(nodes, ip);
            return (
              <g key={ip} onClick={() => investigateIp(ip)} className="cursor-pointer">
                <circle cx={point.x} cy={point.y} r="16" fill="#0a0f1d" stroke="#22d3ee" />
                <text x={point.x} y={point.y + 28} textAnchor="middle" fill="#cbd5e1" fontSize="10">{ip}</text>
              </g>
            );
          })}
        </svg>
      )}
    </section>
  );
}

function nodePoint(nodes, ip) {
  const index = Math.max(0, nodes.indexOf(ip));
  const angle = (Math.PI * 2 * index) / Math.max(nodes.length, 1);
  return { x: 320 + Math.cos(angle) * 180, y: 130 + Math.sin(angle) * 80 };
}
