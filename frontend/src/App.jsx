import React, { useState, useEffect } from 'react';
import Navbar from './components/Navbar';
import Sidebar from './components/Sidebar';
import SystemHealthCard from './components/SystemHealthCard';
import TelemetryFeed from './components/TelemetryFeed';
import LiveMonitoring from './components/LiveMonitoring';
import PhishingAnalysis from './components/PhishingAnalysis';
import ThreatIntelligence from './components/ThreatIntelligence';
import VulnerabilityDashboard from './components/VulnerabilityDashboard';
import SocPage from './components/SocPage';
import Overview from './components/Overview';
import DemoLab from './components/DemoLab';
import BehavioralSandbox from './components/BehavioralSandbox';
import { fetchHealth, fetchSystemStatus } from './services/api';

function useSection() {
  const read = () => window.location.hash.replace('#', '') || 'overview';
  const [section, setSection] = useState(read);

  useEffect(() => {
    const onChange = () => setSection(read());
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);

  return section;
}

export default function App() {
  const section = useSection();
  const [healthData, setHealthData] = useState(null);
  const [systemStatus, setSystemStatus] = useState(null);

  const loadOverview = async () => {
    const [hData, sData] = await Promise.all([
      fetchHealth().catch(() => ({ status: 'error' })),
      fetchSystemStatus().catch(() => null),
    ]);
    setHealthData(hData);
    setSystemStatus(sData);
  };

  useEffect(() => {
    loadOverview();
    const interval = setInterval(loadOverview, 15000);
    return () => clearInterval(interval);
  }, []);

  const showOverview = section === 'overview';
  const showSettings = section === 'settings' || section === 'developer';

  return (
    <div className="min-h-screen bg-[#0a0f1d] flex text-slate-200">
      <Sidebar />

      <div className="flex-1 flex flex-col min-w-0 md:pl-64">
        <Navbar systemHealthy={healthData?.status === 'ok'} />

        <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
          {section === 'events' && <LiveMonitoring />}

          {section === 'email' && <PhishingAnalysis />}

          {section === 'intel' && <ThreatIntelligence />}

          {section === 'vulnerabilities' && <VulnerabilityDashboard />}

          {section === 'demo' && <DemoLab />}

          {section === 'sandbox' && <BehavioralSandbox />}

          {['risk', 'paths', 'assumptions', 'incidents', 'explain', 'copilot', 'simulation'].includes(section) && (
            <SocPage section={section} />
          )}

          {(showSettings) && (
            <section className="space-y-4">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-white">Settings</h1>
                <p className="text-sm text-slate-400 mt-1">Service status and test-event tools. These controls are not part of the analyst queue.</p>
              </div>
              <SystemHealthCard healthData={healthData} systemStatus={systemStatus} loading={!healthData} onRefresh={loadOverview} />
              <a href="#assumptions" className="block bg-[#111827] border border-slate-800 rounded-xl px-5 py-4 text-sm text-cyan-300">Open assumption checks</a>
              <TelemetryFeed onEventCreated={loadOverview} />
            </section>
          )}

          {showOverview && <Overview />}
        </main>

        <footer className="border-t border-slate-800/80 bg-[#0c1322]/50 py-4 text-center text-xs text-slate-500">
          ThreatIQ SOC
        </footer>
      </div>
    </div>
  );
}
