import assert from "node:assert/strict";
import test from "node:test";
import { proxyLabel, visibleProxyName } from "./labels.ts";
import type { ProxyEntry } from "../model/types.ts";

test("leading flag emoji is not part of the shown name", () => {
  assert.equal(visibleProxyName("🇯🇵 ⚡ ⭐ Хабаровск - Япония #4"), "⚡ ⭐ Хабаровск - Япония #4");
  assert.equal(visibleProxyName("🇰🇷 Хабаровск - Южная Корея #7"), "Хабаровск - Южная Корея #7");
  assert.equal(visibleProxyName("🇳🇱 Amsterdam 10G"), "Amsterdam 10G");
  assert.equal(visibleProxyName("  🇯🇵🇩🇪  Node"), "Node");
  assert.equal(visibleProxyName("🇯🇵 | Node"), "Node");
  assert.equal(visibleProxyName("🇯🇵"), "");
  assert.equal(visibleProxyName("Node 🇯🇵"), "Node 🇯🇵");
  assert.equal(visibleProxyName("⚡ 🇯🇵 Node"), "⚡ 🇯🇵 Node");
});

test("a name that is only a flag falls back to the address", () => {
  const p = { name: "🇯🇵", host: "66.90.92.52", port: 443 } as ProxyEntry;
  assert.equal(proxyLabel(p), "66.90.92.52:443");
  assert.equal(proxyLabel({ ...p, name: "🇯🇵 ⚡ Хабаровск #3" }), "⚡ Хабаровск #3");
});
