export type Endpoint = {
  id: string;
  hostname: string;
  operating_system: string;
  architecture: string;
  agent_version: string;
  last_seen: string | null;
  status: string;
};
export type Event = {
  id: string;
  endpoint_id: string;
  timestamp: string;
  event_type: string;
  pid: number;
  ppid: number | null;
  executable: string | null;
  command_line: string[] | null;
  uid: number | null;
};
export type Alert = {
  id: string;
  endpoint_id: string;
  rule_id: string;
  severity: string;
  title: string;
  description?: string;
  notes?: string;
  timestamp: string;
  status: string;
  evidence: { event_id: string; timestamp: string }[];
  mitre_techniques: string[];
  process_events?: {
    id: string;
    pid: number;
    executable: string | null;
    timestamp: string;
  }[];
};
export type Statistics = {
  endpoints: number;
  events: number;
  active_alerts: number;
};
export type Rule = {
  id: string;
  name: string;
  description: string;
  severity: string;
  enabled: boolean;
  rule_definition: {
    event_types: string[];
    executable_prefixes: string[];
    mitre_techniques: string[];
  };
};

export async function get<T>(path: string, token: string): Promise<T> {
  const response = await fetch(`/api/v1/${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}

export async function patch<T>(
  path: string,
  token: string,
  body: object,
): Promise<T> {
  const response = await fetch(`/api/v1/${path}`, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json() as Promise<T>;
}
