/**
 * ThreatIQ API Client Service
 * Connects React frontend to FastAPI backend endpoints.
 */

const API_BASE = '/api/v1';

export async function fetchHealth() {
  const response = await fetch(`${API_BASE}/health`);
  if (!response.ok) {
    throw new Error(`Health check failed with status: ${response.status}`);
  }
  return response.json();
}

export async function fetchSystemStatus() {
  const response = await fetch(`${API_BASE}/system/status`);
  if (!response.ok) {
    throw new Error(`Failed to fetch system status: ${response.status}`);
  }
  return response.json();
}

export async function fetchModules() {
  const response = await fetch(`${API_BASE}/system/modules`);
  if (!response.ok) {
    throw new Error(`Failed to fetch modules status: ${response.status}`);
  }
  return response.json();
}

export async function sendTelemetryPing(sampleData = {}) {
  const response = await fetch(`${API_BASE}/events/test-ping`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(sampleData),
  });
  if (!response.ok) {
    throw new Error(`Telemetry ping failed: ${response.status}`);
  }
  return response.json();
}

function eventQuery(params = {}, { includeLimit = false } = {}) {
  const query = new URLSearchParams();
  if (includeLimit && params.limit) query.set('limit', String(params.limit));
  if (params.severity) query.set('severity', params.severity);
  if (params.eventType) query.set('event_type', params.eventType);
  if (params.sourceIp) query.set('source_ip', params.sourceIp);
  if (params.q) query.set('q', params.q);
  const text = query.toString();
  return text ? `?${text}` : '';
}

export async function fetchRecentEvents(params = {}) {
  const response = await fetch(`${API_BASE}/events/recent${eventQuery(params, { includeLimit: true })}`);
  if (!response.ok) {
    throw new Error(`Failed to fetch recent events: ${response.status}`);
  }
  return response.json();
}

export async function fetchAnomalyEvaluation() {
  const response = await fetch(`${API_BASE}/events/anomaly-evaluation`);
  if (!response.ok) {
    throw new Error(`Failed to load anomaly evaluation: ${response.status}`);
  }
  return response.json();
}

export async function fetchEventAnomaly(eventId) {
  const response = await fetch(`${API_BASE}/events/${encodeURIComponent(eventId)}/anomaly`);
  if (!response.ok) {
    throw new Error(`Failed to assess anomaly: ${response.status}`);
  }
  return response.json();
}

export async function analyzeEmail(payload) {
  const response = await fetch(`${API_BASE}/email/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail;
    const message = typeof detail === 'string'
      ? detail
      : Array.isArray(detail)
        ? detail.map((item) => item.msg).filter(Boolean).join(' ')
        : `Email analysis failed: ${response.status}`;
    throw new Error(message || `Email analysis failed: ${response.status}`);
  }
  return data;
}

export async function lookupThreatIntel(payload) {
  const response = await fetch(`${API_BASE}/threat-intel/lookup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail;
    const message = typeof detail === 'string'
      ? detail
      : Array.isArray(detail)
        ? detail.map((item) => item.msg).filter(Boolean).join(' ')
        : `Threat intelligence lookup failed: ${response.status}`;
    throw new Error(message || `Threat intelligence lookup failed: ${response.status}`);
  }
  return data;
}

export async function fetchEventSummary(params = {}) {
  const response = await fetch(`${API_BASE}/events/summary${eventQuery(params)}`);
  if (!response.ok) {
    throw new Error(`Failed to fetch event summary: ${response.status}`);
  }
  return response.json();
}

function vulnerabilityError(data, fallback) {
  const detail = data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map((item) => item.msg).filter(Boolean).join(' ') || fallback;
  }
  return fallback;
}

export async function assessVulnerability(payload) {
  const response = await fetch(`${API_BASE}/vulnerabilities/lookup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(vulnerabilityError(data, `Vulnerability lookup failed: ${response.status}`));
  }
  return data;
}

export async function prioritizeVulnerabilities(payload) {
  const response = await fetch(`${API_BASE}/vulnerabilities/prioritize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(vulnerabilityError(data, `Vulnerability ranking failed: ${response.status}`));
  }
  return data;
}

async function readApi(response, fallback) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail;
    throw new Error(typeof detail === 'string' ? detail : fallback);
  }
  return data;
}

export function fetchOverview() {
  return fetch(`${API_BASE}/operations/overview`).then((response) => readApi(response, 'Overview failed'));
}

export function fetchRisk() {
  return fetch(`${API_BASE}/operations/risk`).then((response) => readApi(response, 'Risk summary failed'));
}

export function fetchPaths() {
  return fetch(`${API_BASE}/operations/paths`).then((response) => readApi(response, 'Attack path query failed'));
}

export function fetchAssumptions() {
  return fetch(`${API_BASE}/operations/assumptions`).then((response) => readApi(response, 'Assumption checks failed'));
}

export function fetchIncidents() {
  return fetch(`${API_BASE}/operations/incidents`).then((response) => readApi(response, 'Incident list failed'));
}

export function createIncident(payload) {
  return fetch(`${API_BASE}/operations/incidents`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  }).then((response) => readApi(response, 'Incident was not created'));
}

export function updateIncidentStatus(incidentId, statusValue) {
  return fetch(`${API_BASE}/operations/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: statusValue }),
  }).then((response) => readApi(response, 'Incident status was not updated'));
}

export function explainEvent(eventId) {
  return fetch(`${API_BASE}/operations/explain/${encodeURIComponent(eventId)}`).then((response) => readApi(response, 'Explanation failed'));
}

export function askCopilot(question, options = {}) {
  return fetch(`${API_BASE}/operations/copilot`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      question,
      use_gemini: Boolean(options.useGemini),
      event_ids: options.eventIds || [],
      history: options.history || [],
    }),
  }).then((response) => readApi(response, 'Search failed'));
}

export function analyzeEvents(eventIds, question = '') {
  return fetch(`${API_BASE}/operations/copilot/events`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event_ids: eventIds, question, use_gemini: true }),
  }).then((response) => readApi(response, 'Event analysis failed'));
}

export function summarizeIncident(incidentId) {
  return fetch(`${API_BASE}/operations/incidents/${encodeURIComponent(incidentId)}/summary`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ use_gemini: true }),
  }).then((response) => readApi(response, 'Incident summary failed'));
}

export function runSimulation(payload) {
  return fetch(`${API_BASE}/operations/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  }).then((response) => readApi(response, 'Simulation failed'));
}

