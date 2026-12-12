export interface ScanProfile {
  id: string;
  name_ar: string;
  name_en: string;
  impact_classification: string;
  requires_active_approval: boolean;
  tools: string[];
  what_it_does_ar: string;
  why_we_use_it_ar: string;
  what_it_proves_ar: string;
  what_it_does_not_cover_ar: string;
}

export interface Engagement {
  id: string;
  name: string;
  client_name: string;
  authorization_ref: string;
  authorization_status: string;
  allow_active_scans: boolean;
  created_at: string;
  scopes?: Array<{ id: string; target_type: string; value: string }>;
  exclusions?: Array<{ id: string; target_type: string; value: string; reason?: string }>;
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}
