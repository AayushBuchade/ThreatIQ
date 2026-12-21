import React, { useEffect, useState } from 'react';
import { fetchSandboxIsolation, fetchSandboxStatus, fetchSandboxVms } from '../services/api';

const checkLabel = { pass: 'Pass', fail: 'Fail', unknown: 'Unknown' };
const checkClass = {
  pass: 'text-emerald-300',
  fail: 'text-rose-300',
  unknown: 'text-amber-200',
};

export default function BehavioralSandbox() {
  const [status, setStatus] = useState(null);
  const [vms, setVms] = useState(null);
  const [isolation, setIsolation] = useState({});
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    fetchSandboxStatus()
      .then((data) => {
        if (!cancelled) setStatus(data);
      })
      .catch(() => {
        if (!cancelled) setError('Sandbox status could not be read.');
      });
    fetchSandboxVms()
      .then((data) => {
        if (cancelled) return;
        setVms(data);
        (data.vms || []).forEach((vm) => {
          fetchSandboxIsolation(vm.uuid)
            .then((report) => {
              if (!cancelled) setIsolation((current) => ({ ...current, [vm.uuid]: report }));
            })
            .catch(() => {
              if (!cancelled) {
                setIsolation((current) => ({
                  ...current,
                  [vm.uuid]: { checks: [], detail: 'Isolation checks could not be read.' },
                }));
              }
            });
        });
      })
      .catch(() => {
        if (!cancelled) setError('The virtual machine list could not be read.');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const ready = status?.configured ? 'Configured' : 'Not Configured';
  const available = status?.available ? 'Available' : 'Not available';
  const version = status?.version || 'Not available';

  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">Behavioral Sandbox</h1>
        <p className="text-sm text-slate-400 mt-1">Local sample execution is not available.</p>
      </div>
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-2">
        {error && <p className="text-sm text-rose-300">{error}</p>}
        <p className="text-lg text-amber-200">Sandbox readiness: {ready}</p>
        <p className="text-sm text-slate-200">VirtualBox: {status ? available : 'Not available'}</p>
        <p className="text-sm text-slate-200">Version: {status ? version : 'Not available'}</p>
        <p className="text-sm text-slate-400">{status?.detail || 'No sample was executed.'}</p>
      </div>
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-2">
        <p className="text-sm text-slate-200">Virtual machines</p>
        {!vms && !error && <p className="text-sm text-slate-400">Reading the VirtualBox VM list…</p>}
        {vms && vms.vms.length === 0 && (
          <p className="text-sm text-slate-400">{vms.detail || 'No virtual machines were discovered.'}</p>
        )}
        {vms?.vms?.length > 0 && (
          <ul className="space-y-2">
            {vms.vms.map((vm) => (
              <li key={vm.uuid} className="text-sm text-slate-200">
                {vm.name}
                <span className="block font-mono text-xs text-slate-400">{vm.uuid}</span>
                <span className="text-xs text-slate-400">{vm.running ? 'Running' : 'Not running'}</span>
                <ul className="mt-1 space-y-1">
                  {(isolation[vm.uuid]?.checks || []).map((item) => (
                    <li key={item.check} className={`text-xs ${checkClass[item.result] || checkClass.unknown}`}>
                      {item.check}: {checkLabel[item.result] || 'Unknown'}
                    </li>
                  ))}
                </ul>
                {isolation[vm.uuid]?.detail && (
                  <span className="block text-xs text-slate-500">{isolation[vm.uuid].detail}</span>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
