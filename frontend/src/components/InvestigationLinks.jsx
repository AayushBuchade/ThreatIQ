export function investigateEvent(eventId) {
  if (eventId) sessionStorage.setItem('threatiq-explain', eventId);
  window.location.hash = 'explain';
}

export function investigateIp(sourceIp) {
  if (sourceIp) sessionStorage.setItem('threatiq-source-ip', sourceIp);
  window.location.hash = 'events';
}

export function openIncidentDraft(eventId) {
  if (eventId) sessionStorage.setItem('threatiq-incident-event', eventId);
  window.location.hash = 'incidents';
}

const linkClass = 'text-[11px] px-2 py-1 rounded border border-slate-700 text-cyan-300 hover:border-cyan-700';

export default function InvestigationLinks({ eventId, sourceIp }) {
  return (
    <div className="flex flex-wrap gap-2">
      {eventId && <button type="button" className={linkClass} onClick={() => investigateEvent(eventId)}>Explain</button>}
      {eventId && <button type="button" className={linkClass} onClick={() => openIncidentDraft(eventId)}>Open incident</button>}
      {sourceIp && <button type="button" className={linkClass} onClick={() => investigateIp(sourceIp)}>Events from IP</button>}
      {sourceIp && (
        <a className={linkClass} href="#paths">Observed graph</a>
      )}
    </div>
  );
}
