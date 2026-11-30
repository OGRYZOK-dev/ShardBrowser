import { test } from "node:test";
import assert from "node:assert/strict";
import {
  formatHysteria2Uri,
  hysteria2ValidationError,
  normalizeHysteria2Config,
  parseHysteria2PortSpec,
  parseHysteria2Uri,
  sameHysteria2Config,
} from "./hysteria2.ts";

test("parseHysteria2Uri parses standard, hy2 alias, IPv6, port-hop, and preserves +", () => {
  const link =
    "hy2://user+1:p@ss+word@2001:db8::1:20000-30000/?sni=cdn.example.net&insecure=1&obfs=salamander&obfs-password=ob+fs%3Dpw&up=50&down=200%20mbps&hopInterval=30&fastOpen=1#%F0%9F%87%B3%F0%9F%87%B1%20Amsterdam%20Hy2";
  // Authority has IPv6 without brackets only invalid; bracketed IPv6 works:
  assert.equal(parseHysteria2Uri(link), null);

  const valid =
    "hy2://alice%2B1:bob+pw@[2001:db8::1]:20000-30000/?sni=cdn.example.net&insecure=1&pinSHA256=sha256:AA:BB:CC:DD&obfs=salamander&obfs-password=ob+fs%3Dpw&up=50&down=200%20mbps&hopInterval=30&fastOpen=1#%F0%9F%87%B3%F0%9F%87%B1%20Amsterdam%20Hy2";
  const parsed = parseHysteria2Uri(valid);
  assert.ok(parsed);
  assert.equal(parsed.kind, "hysteria2");
  assert.equal(parsed.host, "2001:db8::1");
  assert.equal(parsed.port, 20000);
  assert.equal(parsed.username, "alice+1");
  assert.equal(parsed.password, "bob+pw");
  assert.equal(parsed.country, "NL");
  assert.equal(parsed.name, "🇳🇱 Amsterdam Hy2");
  assert.equal(parsed.hysteria2?.sni, "cdn.example.net");
  assert.equal(parsed.hysteria2?.insecure, true);
  assert.equal(parsed.hysteria2?.pin_sha256, "aabbccdd");
  assert.equal(parsed.hysteria2?.obfs, "salamander");
  assert.equal(parsed.hysteria2?.obfs_password, "ob+fs=pw");
  assert.equal(parsed.hysteria2?.mport, "20000-30000");
  assert.equal(parsed.hysteria2?.up, "50 mbps");
  assert.equal(parsed.hysteria2?.down, "200 mbps");
  assert.equal(parsed.hysteria2?.hop_interval, "30s");
  assert.equal(parsed.hysteria2?.fast_open, true);

  const formatted = formatHysteria2Uri(parsed);
  const roundtrip = parseHysteria2Uri(formatted);
  assert.ok(roundtrip);
  assert.equal(roundtrip.username, "alice+1");
  assert.equal(roundtrip.password, "bob+pw");
  assert.equal(sameHysteria2Config(roundtrip.hysteria2, parsed.hysteria2), true);
});

test("parseHysteria2Uri defaults port to 443 and handles single-token auth", () => {
  const parsed = parseHysteria2Uri("hysteria2://secret-token@hy.example.com/#Edge");
  assert.ok(parsed);
  assert.equal(parsed.port, 443);
  assert.equal(parsed.username, "");
  assert.equal(parsed.password, "secret-token");
  assert.equal(parsed.name, "Edge");
  assert.equal(formatHysteria2Uri(parsed), "hysteria2://secret-token@hy.example.com:443#Edge");
});

test("parseHysteria2PortSpec and validation reject invalid ranges and short hopInterval", () => {
  assert.deepEqual(parseHysteria2PortSpec("443"), { port: 443, mport: "" });
  assert.deepEqual(parseHysteria2PortSpec("20000-30000,40000"), {
    port: 20000,
    mport: "20000-30000,40000",
  });
  assert.equal(parseHysteria2PortSpec("30000-20000"), null);
  assert.equal(parseHysteria2PortSpec("0"), null);

  assert.equal(
    hysteria2ValidationError({ obfs: "salamander", obfs_password: "" }),
    "obfs_password",
  );
  assert.equal(hysteria2ValidationError({ hop_interval: "4" }), "hop_interval");
  assert.equal(hysteria2ValidationError({ hop_interval: "4.9s" }), "hop_interval");
  assert.equal(hysteria2ValidationError({ hop_interval: "4999ms" }), "hop_interval");
  assert.equal(hysteria2ValidationError({ hop_interval: "0.08m" }), "hop_interval");
  assert.equal(hysteria2ValidationError({ hop_interval: "bogus" }), "hop_interval");
  assert.equal(hysteria2ValidationError({ hop_interval: "5000ms" }), null);
  assert.equal(hysteria2ValidationError({ hop_interval: "1m" }), null);
  assert.equal(
    hysteria2ValidationError(normalizeHysteria2Config({ obfs: "salamander", obfs_password: "ok", hop_interval: "15" })),
    null,
  );
  assert.equal(hysteria2ValidationError({ obfs: "foo" }), "obfs");
  assert.equal(hysteria2ValidationError({ mport: "30000-20000" }), "mport");
  assert.equal(parseHysteria2Uri("hysteria2://pw@example.com:443/?mport=30000-20000"), null);
  const partialPct = parseHysteria2Uri("hysteria2://%20alice%20:pw@example.com:443/#50%25%20off%ZZ");
  assert.ok(partialPct);
  assert.equal(partialPct.username, "alice");
  assert.equal(partialPct.name, "50% off%ZZ");
});
