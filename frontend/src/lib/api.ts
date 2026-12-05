import type {
  AttackerConfigResponse,
  BenchmarkResponse,
  ReplayResponse,
  SendMessageResponse,
  SessionInitResponse,
  WorkspaceStateResponse,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export function getWebSocketUrl(): string {
  const wsBase = API_BASE.replace(/^http/, "ws");
  return `${wsBase}/ws/relay`;
}

export function getFileDownloadUrl(
  nodeId: "alice" | "bob",
  messageId: string
): string {
  return `${API_BASE}/api/files/${nodeId}/${messageId}`;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody.detail) detail = errBody.detail;
    } catch {
      // keep default status text
    }
    throw new Error(detail);
  }

  return (await res.json()) as T;
}

export async function fetchWorkspaceState(): Promise<WorkspaceStateResponse> {
  return requestJson<WorkspaceStateResponse>("/api/state", {
    cache: "no-store",
  });
}

export async function initSession(
  ecdsaEnabled: boolean,
  mitmAttack: boolean
): Promise<SessionInitResponse> {
  return requestJson<SessionInitResponse>("/api/session/init", {
    method: "POST",
    body: JSON.stringify({
      ecdsa_enabled: ecdsaEnabled,
      mitm_attack: mitmAttack,
    }),
  });
}

export async function resetWorkspace(): Promise<WorkspaceStateResponse> {
  return requestJson<WorkspaceStateResponse>("/api/session/reset", {
    method: "POST",
  });
}

export async function sendMessage(payload: {
  sender: "alice" | "bob";
  message_type: "text" | "file";
  plaintext?: string;
  filename?: string;
  mime_type?: string;
  file_base64?: string;
}): Promise<SendMessageResponse> {
  return requestJson<SendMessageResponse>("/api/messages/send", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateAttackerConfig(payload: {
  mitm_active?: boolean;
  tamper_next_packet?: boolean;
}): Promise<AttackerConfigResponse> {
  return requestJson<AttackerConfigResponse>("/api/attacker/config", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function replayPacket(packetId: string): Promise<ReplayResponse> {
  return requestJson<ReplayResponse>(`/api/attacker/replay/${packetId}`, {
    method: "POST",
  });
}

export async function runBenchmark(
  iterations: number
): Promise<BenchmarkResponse> {
  return requestJson<BenchmarkResponse>("/api/benchmark/run", {
    method: "POST",
    body: JSON.stringify({ iterations }),
  });
}
