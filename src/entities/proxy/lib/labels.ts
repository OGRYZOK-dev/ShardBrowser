import type { ProxyEntry } from "../model/types";

/// A country flag is two regional indicators. Windows draws that pair as
/// "JP" or "KR". Subscription names open with one; the list already shows
/// the country as its own flag, so the emoji is only noise.
const LEADING_FLAGS = /^\s*(?:[\u{1F1E6}-\u{1F1FF}]{2}\uFE0F?(?:\s|[|\u00B7・•‧∙,，\-–—/\\])*)+/u;

/// The name as a person should read it: leading flag emoji dropped.
/// A name that was only a flag comes back empty.
export function visibleProxyName(name: string): string {
  return name.replace(LEADING_FLAGS, "").trim();
}

/// How a list names a proxy: its name, else its address.
export const proxyLabel = (p: ProxyEntry): string => visibleProxyName(p.name) || `${p.host}:${p.port}`;

/// The labels more than one proxy has (three called "standart resi"): those
/// proxies need their address and country beside the name to be told apart.
export function duplicateLabels(proxies: readonly ProxyEntry[]): Set<string> {
  const seen = new Set<string>();
  const twice = new Set<string>();
  for (const p of proxies) {
    const label = proxyLabel(p);
    if (seen.has(label)) twice.add(label);
    else seen.add(label);
  }
  return twice;
}

/// A proxy's address as a picker's hint: `host:port`, and for a proxy whose
/// label another proxy shares, `host:port, CC` with the country code when it
/// is known.
export function proxyAddressHint(p: ProxyEntry, shared: boolean): string {
  const address = `${p.host}:${p.port}`;
  return shared && p.country ? `${address}, ${p.country.toUpperCase()}` : address;
}
