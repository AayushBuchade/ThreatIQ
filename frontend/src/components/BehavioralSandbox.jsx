import React, { useEffect, useState } from 'react';
import { fetchSandboxStatus } from '../services/api';

export default function BehavioralSandbox() {
  const [label, setLabel] = useState('Not Configured');

  useEffect(() => {
    let cancelled = false;
    fetchSandboxStatus()
      .then((data) => {
        if (!cancelled && data?.status === 'not_configured') setLabel('Not Configured');
      })
      .catch(() => {
        if (!cancelled) setLabel('Not Configured');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Behavioral Sandbox</h1>
        <p className="text-sm text-slate-400 mt-1">Local sample execution is not available.</p>
      </div>
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5">
        <p className="text-lg text-amber-200">{label}</p>
        <p className="text-sm text-slate-400 mt-2">VirtualBox is planned. No sample was executed.</p>
      </div>
    </section>
  );
}
