import type { Hysteria2Config, ProxyEntry } from "../model/types";

export const HYSTERIA2_SCHEMES = ["hysteria2://", "hy2://"] as const;

export type Hysteria2Obfs = "" | "salamander";

export function isHysteria2Uri(raw: string): boolean {
  return /^(?:hysteria2|hy2):\/\//i.test(raw.trim());
}

export function emptyHysteria2Config(): Hysteria2Config {
  return {
    sni: "",
    insecure: false,
    pin_sha256: "",
    obfs: "",
    obfs_password: "",
    mport: "",
    up: "",
    down: "",
    hop_interval: "",
    fast_open: false,
  };
}

export function normalizePinSha256(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  const stripped = trimmed.replace(/^(?:sha256|SHA256)[:/]/, "").trim();
  const hexOnly = stripped.replace(/[:\- ]+/g, "");
  if (hexOnly && /^[0-9a-f]+$/i.test(hexOnly)) {
    return hexOnly.toLowerCase();
  }
  return stripped;
}

export function normalizeBandwidthValue(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "";
  return /^\d+$/.test(trimmed) ? `${trimmed} mbps` : trimmed;
}

export function normalizeHopInterval(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "";
  return /^\d+$/.test(trimmed) ? `${trimmed}s` : trimmed;
}

export function normalizeHysteria2Config(raw?: Partial<Hysteria2Config> | null): Hysteria2Config {
  const obfsRaw = (raw?.obfs ?? "").trim().toLowerCase();
  const obfs = !obfsRaw || obfsRaw === "none" ? "" : obfsRaw;
  const obfs_password = obfs ? (raw?.obfs_password ?? "").trim() : "";
  return {
    sni: (raw?.sni ?? "").trim(),
    insecure: Boolean(raw?.insecure),
    pin_sha256: normalizePinSha256(raw?.pin_sha256),
    obfs,
    obfs_password,
    mport: (raw?.mport ?? "").trim(),
    up: normalizeBandwidthValue(raw?.up),
    down: normalizeBandwidthValue(raw?.down),
    hop_interval: normalizeHopInterval(raw?.hop_interval),
    fast_open: Boolean(raw?.fast_open),
  };
}

export function sameHysteria2Config(
  a?: Partial<Hysteria2Config> | null,
  b?: Partial<Hysteria2Config> | null,
): boolean {
  const na = normalizeHysteria2Config(a);
  const nb = normalizeHysteria2Config(b);
  return (
    na.sni === nb.sni &&
    na.insecure === nb.insecure &&
    na.pin_sha256 === nb.pin_sha256 &&
    na.obfs === nb.obfs &&
    na.obfs_password === nb.obfs_password &&
    na.mport === nb.mport &&
    na.up === nb.up &&
    na.down === nb.down &&
    na.hop_interval === nb.hop_interval &&
    na.fast_open === nb.fast_open
  );
}

function parseGoDurationSeconds(raw: string): number | null {
  const s = raw.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) return Number(s);
  let idx = 0;
  let total = 0;
  const partRe = /(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h)/gi;
  partRe.lastIndex = 0;
  while (idx < s.length) {
    const m = partRe.exec(s);
    if (!m || m.index !== idx) return null;
    const val = Number(m[1]);
    if (!Number.isFinite(val)) return null;
    const unit = m[2].toLowerCase();
    const mult =
      unit === "h"
        ? 3600
        : unit === "m"
          ? 60
          : unit === "s"
            ? 1
            : unit === "ms"
              ? 1e-3
              : unit === "ns"
                ? 1e-9
                : 1e-6;
    total += val * mult;
    idx = partRe.lastIndex;
  }
  return total;
}

/** Validate Hysteria2 UI fields before save. Returns an error code or `null` when valid. */
export function hysteria2ValidationError(
  raw?: Partial<Hysteria2Config> | null,
): "obfs" | "obfs_password" | "mport" | "hop_interval" | null {
  const cfg = normalizeHysteria2Config(raw);
  if (cfg.obfs && cfg.obfs !== "salamander") {
    return "obfs";
  }
  if (cfg.obfs === "salamander" && !cfg.obfs_password) {
    return "obfs_password";
  }
  if (cfg.mport && !parseHysteria2PortSpec(cfg.mport)) {
    return "mport";
  }
  if (cfg.hop_interval) {
    const secs = parseGoDurationSeconds(cfg.hop_interval);
    if (secs === null || secs < 5) {
      return "hop_interval";
    }
  }
  return null;
}

function decodePctKeepPlus(raw: string): string {
  return raw.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
}

function encodeUriComponentStrict(raw: string): string {
  return encodeURIComponent(raw).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function extractFlagCountry(name: string): string {
  const cps = [...name];
  for (let i = 0; i + 1 < cps.length; i++) {
    const a = cps[i].codePointAt(0) ?? 0;
    const b = cps[i + 1].codePointAt(0) ?? 0;
    if (a >= 0x1f1e6 && a <= 0x1f1ff && b >= 0x1f1e6 && b <= 0x1f1ff) {
      return String.fromCharCode(65 + (a - 0x1f1e6), 65 + (b - 0x1f1e6));
    }
  }
  return "";
}

/** Parse either a single port `"443"` or port-hop range `"20000-30000,40000"`. */
export function parseHysteria2PortSpec(spec: string): { port: number; mport: string } | null {
  const clean = spec.trim();
  if (!clean) return null;
  if (/^\d+$/.test(clean)) {
    const p = Number(clean);
    if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
    return { port: p, mport: "" };
  }
  let firstPort: number | null = null;
  for (const part of clean.split(",")) {
    const seg = part.trim();
    if (!seg) return null;
    const dash = seg.indexOf("-");
    if (dash === -1) {
      if (!/^\d+$/.test(seg)) return null;
      const p = Number(seg);
      if (p < 1 || p > 65535) return null;
      if (firstPort === null) firstPort = p;
    } else {
      const aStr = seg.slice(0, dash).trim();
      const bStr = seg.slice(dash + 1).trim();
      if (!/^\d+$/.test(aStr) || !/^\d+$/.test(bStr)) return null;
      const a = Number(aStr);
      const b = Number(bStr);
      if (a < 1 || b > 65535 || a > b) return null;
      if (firstPort === null) firstPort = a;
    }
  }
  return firstPort === null ? null : { port: firstPort, mport: clean };
}

function parseBoolParam(v: string): boolean {
  const s = v.trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes";
}

export function parseHysteria2Uri(rawLine: string): Omit<ProxyEntry, "id"> | null {
  const trimmed = rawLine.trim();
  const match = /^(?:hysteria2|hy2):\/\//i.exec(trimmed);
  if (!match) return null;

  const body = trimmed.slice(match[0].length);
  const hashIdx = body.indexOf("#");
  const beforeFrag = hashIdx === -1 ? body : body.slice(0, hashIdx);
  const fragRaw = hashIdx === -1 ? "" : body.slice(hashIdx + 1).trim();

  const qIdx = beforeFrag.indexOf("?");
  const authority = qIdx === -1 ? beforeFrag : beforeFrag.slice(0, qIdx);
  const query = qIdx === -1 ? "" : beforeFrag.slice(qIdx + 1);

  const atIdx = authority.lastIndexOf("@");
  let username = "";
  let password = "";
  let hostportRaw = authority;
  if (atIdx !== -1) {
    const authRaw = authority.slice(0, atIdx);
    hostportRaw = authority.slice(atIdx + 1);
    const colonIdx = authRaw.indexOf(":");
    if (colonIdx !== -1) {
      username = decodePctKeepPlus(authRaw.slice(0, colonIdx)).trim();
      password = decodePctKeepPlus(authRaw.slice(colonIdx + 1));
    } else {
      password = decodePctKeepPlus(authRaw);
    }
  }

  const hostport = hostportRaw.trim().replace(/\/+$/, "");
  if (!hostport || /\s/.test(hostport)) return null;

  let host = "";
  let port = 443;
  let mportFromAuthority = "";

  const wasBracketed = hostport.startsWith("[");
  if (wasBracketed) {
    const end = hostport.indexOf("]");
    if (end === -1) return null;
    host = hostport.slice(1, end).trim();
    const after = hostport.slice(end + 1).trim();
    if (after) {
      if (!after.startsWith(":")) return null;
      const parsedPort = parseHysteria2PortSpec(after.slice(1));
      if (!parsedPort) return null;
      port = parsedPort.port;
      mportFromAuthority = parsedPort.mport;
    }
  } else {
    const lastColon = hostport.lastIndexOf(":");
    if (lastColon === -1) {
      host = hostport;
    } else {
      host = hostport.slice(0, lastColon).trim();
      const parsedPort = parseHysteria2PortSpec(hostport.slice(lastColon + 1));
      if (!parsedPort) return null;
      port = parsedPort.port;
      mportFromAuthority = parsedPort.mport;
    }
  }

  if (!host || /\s/.test(host) || (!wasBracketed && host.includes(":"))) return null;

  const cfg = emptyHysteria2Config();
  if (mportFromAuthority) {
    cfg.mport = mportFromAuthority;
  }

  if (query) {
    for (const pair of query.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const k = decodePctKeepPlus(eq === -1 ? pair : pair.slice(0, eq)).trim().toLowerCase();
      const v = decodePctKeepPlus(eq === -1 ? "" : pair.slice(eq + 1)).trim();
      switch (k) {
        case "sni":
          cfg.sni = v;
          break;
        case "insecure":
          cfg.insecure = parseBoolParam(v);
          break;
        case "pinsha256":
        case "pin_sha256":
          cfg.pin_sha256 = v;
          break;
        case "obfs":
          cfg.obfs = v.toLowerCase() === "none" ? "" : v.toLowerCase();
          break;
        case "obfs-password":
        case "obfs_password":
          cfg.obfs_password = v;
          break;
        case "mport":
          if (v) {
            if (!parseHysteria2PortSpec(v)) return null;
            cfg.mport = v;
          }
          break;
        case "up":
        case "upmbps":
          cfg.up = v;
          break;
        case "down":
        case "downmbps":
          cfg.down = v;
          break;
        case "hopinterval":
        case "hop-interval":
        case "hop_interval":
          cfg.hop_interval = v;
          break;
        case "fastopen":
        case "fast_open":
          cfg.fast_open = parseBoolParam(v);
          break;
      }
    }
  }

  const decodedName = decodePctKeepPlus(fragRaw).trim();
  const name = decodedName || `${host}:${port}`;
  return {
    name,
    kind: "hysteria2",
    host,
    port,
    username,
    password,
    country: extractFlagCountry(name),
    notes: "",
    hysteria2: normalizeHysteria2Config(cfg),
  };
}

export function formatHysteria2Uri(
  entry: Pick<ProxyEntry, "name" | "host" | "port" | "username" | "password" | "hysteria2">,
): string {
  const cfg = normalizeHysteria2Config(entry.hysteria2);
  const host =
    entry.host.includes(":") && !entry.host.startsWith("[")
      ? `[${entry.host}]`
      : entry.host;

  let auth = "";
  if (entry.username && entry.password) {
    auth = `${encodeUriComponentStrict(entry.username)}:${encodeUriComponentStrict(entry.password)}@`;
  } else if (entry.password) {
    auth = `${encodeUriComponentStrict(entry.password)}@`;
  } else if (entry.username) {
    auth = `${encodeUriComponentStrict(entry.username)}@`;
  }

  const params: string[] = [];
  const push = (k: string, v?: string) => {
    if (v) params.push(`${k}=${encodeUriComponentStrict(v)}`);
  };
  push("sni", cfg.sni);
  if (cfg.insecure) push("insecure", "1");
  push("pinSHA256", cfg.pin_sha256);
  push("obfs", cfg.obfs);
  if (cfg.obfs === "salamander") push("obfs-password", cfg.obfs_password);
  push("mport", cfg.mport);
  push("up", cfg.up);
  push("down", cfg.down);
  push("hopInterval", cfg.hop_interval);
  if (cfg.fast_open) push("fastOpen", "1");

  let uri = `hysteria2://${auth}${host}:${entry.port}`;
  if (params.length > 0) uri += `?${params.join("&")}`;
  if (entry.name && entry.name !== `${entry.host}:${entry.port}`) {
    uri += `#${encodeUriComponentStrict(entry.name)}`;
  }
  return uri;
}

export function hysteria2SummaryTags(entry: Pick<ProxyEntry, "hysteria2">): string[] {
  const cfg = normalizeHysteria2Config(entry.hysteria2);
  const tags: string[] = ["QUIC"];
  if (cfg.obfs === "salamander") tags.push("Salamander");
  if (cfg.mport) tags.push(cfg.mport);
  if (cfg.sni) tags.push(cfg.sni);
  return tags;
}
