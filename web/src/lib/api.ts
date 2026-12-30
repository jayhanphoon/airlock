// Calls to the local airlock hub. Browser POSTs must send X-Airlock-UI, which
// the hub requires so that cross-site pages cannot trigger them.

const UI_HEADER = { "X-Airlock-UI": "1", "Content-Type": "application/json" };

async function check(res: Response): Promise<Response> {
  if (!res.ok) {
    const text = (await res.text()).trim();
    throw new Error(`${res.status} ${text || res.statusText}`);
  }
  return res;
}

export async function fetchStatus(signal?: AbortSignal): Promise<import("./types").StatusResponse> {
  const res = await check(await fetch("/api/status", { signal, cache: "no-store" }));
  return res.json();
}

export async function decide(id: string, approve: boolean): Promise<void> {
  await check(
    await fetch(`/api/approve/${encodeURIComponent(id)}`, {
      method: "POST",
      headers: UI_HEADER,
      body: JSON.stringify({ approve }),
    }),
  );
}

export type Scenario = "env-leak" | "rm-rf" | "sudo-prompt";

export async function simulate(scenario: Scenario): Promise<void> {
  await check(
    await fetch("/api/simulate", {
      method: "POST",
      headers: UI_HEADER,
      body: JSON.stringify({ scenario }),
    }),
  );
}
