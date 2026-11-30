import { useEffect, useMemo, useState, type ReactNode } from "react";
import { IconButton } from "@proxyshard/shardx-ui-kit";
import { EyeIcon, EyeOffIcon } from "../../shared/icons";
import { CountryFlag } from "../../shared/ui/CountryFlag";
import { SelectField } from "../../shared/ui/SelectField";
import { PropertyRow, PropertySheet, PropertyValue } from "../../shared/ui/peek";
import { toast } from "../../shared/model/toast";
import { useT } from "../../shared/i18n";
import { normalizeHysteria2Config, normalizeVlessConfig, useProxy, vlessSummaryTags, type ProxyEntry } from "../../entities/proxy";
import { PS_SIGNATURES, psActive, psSignatureSet } from "../../entities/proxyshard";

const KIND = { socks5: "SOCKS5", http: "HTTP", https: "HTTPS", vless: "VLESS", hysteria2: "HYSTERIA2" } as const;

/// A proxy's details, read: label and value rows, as the profile panel's.
/// Nothing here changes the proxy; Edit in the header opens the dialog where
/// it is changed and saved by hand. The password is dots until the eye shows
/// it (and then it is on the screen, not just in the page).
export function Details({ proxy: p }: { proxy: ProxyEntry }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  const subName = useProxy((s) =>
    p.subscription_id ? s.subscriptions.find((sub) => sub.id === p.subscription_id)?.name : undefined,
  );
  const none = t("proxyPeek.none");
  const isVless = p.kind === "vless";
  const vless = isVless ? normalizeVlessConfig(p.vless) : null;
  const hy2 = p.kind === "hysteria2" ? normalizeHysteria2Config(p.hysteria2) : null;
  const hy2Bandwidth = hy2 ? [hy2.up, hy2.down].filter(Boolean).join(" / ") : "";
  const hy2Summary = hy2
    ? [
        "QUIC",
        hy2.sni,
        hy2.obfs === "salamander" ? "Salamander" : hy2.obfs,
        hy2.mport,
        hy2Bandwidth,
        hy2.fast_open ? t("proxyEditor.hy2FastOpen") : "",
        hy2.insecure ? t("proxyEditor.hy2Insecure") : "",
        hy2.pin_sha256,
      ].filter(Boolean).join(" / ")
    : "";
  const row = (id: string, label: string, value: ReactNode, opts: { empty?: boolean; wrap?: boolean; mono?: boolean; selectable?: boolean } = {}) => (
    <PropertyRow id={id} label={label}>
      {() => (
        <PropertyValue empty={opts.empty} wrap={opts.wrap}>
          <span {...(opts.selectable ? { "data-selectable": "" } : {})} className={opts.mono ? "mono min-w-0 truncate" : opts.wrap ? "min-w-0 whitespace-pre-wrap break-words" : "min-w-0 truncate"}>{value}</span>
        </PropertyValue>
      )}
    </PropertyRow>
  );
  return (
    <PropertySheet>
      {/* 2 px between 32 px rows, as the profile panel's. */}
      <div className="flex flex-col gap-[2px]">
        {row("type", t("proxyEditor.typeLabel"), KIND[p.kind])}
        {row("host", t("proxyEditor.hostLabel"), p.host, { mono: true, selectable: true })}
        {row("port", t("proxyEditor.portLabel"), p.port, { mono: true, selectable: true })}
        {isVless ? (
          <PropertyRow id="uuid" label={t("proxyEditor.uuidLabel")}>
            {() => (
              <>
                <PropertyValue empty={!p.username}>
                  {!p.username ? <span className="truncate">{none}</span>
                    : shown ? <span data-selectable className="mono min-w-0 truncate">{p.username}</span>
                    : <span aria-hidden="true" className="min-w-0 truncate">••••••••</span>}
                </PropertyValue>
                {p.username && (
                  <IconButton
                    size="3xsmall"
                    label={t("proxyPeek.showUuid")}
                    aria-pressed={shown}
                    icon={shown ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                    onClick={() => setShown((v) => !v)}
                  />
                )}
              </>
            )}
          </PropertyRow>
        ) : (
          <>
            {row("username", p.kind === "hysteria2" ? t("proxyEditor.hy2AuthUser") : t("proxyEditor.usernameLabel"), p.username || none, { empty: !p.username, selectable: !!p.username })}
            <PropertyRow id="password" label={p.kind === "hysteria2" ? t("proxyEditor.hy2AuthPass") : t("proxyEditor.passwordLabel")}>
              {() => (
                <>
                  <PropertyValue empty={!p.password}>
                    {!p.password ? <span className="truncate">{none}</span>
                      : shown ? <span data-selectable className="mono min-w-0 truncate">{p.password}</span>
                      : <span aria-hidden="true" className="min-w-0 truncate">••••••••</span>}
                  </PropertyValue>
                  {p.password && (
                    // One name, "Show password"; whether it is shown is `aria-pressed` (PC-073).
                    <IconButton
                      size="3xsmall"
                      label={t("proxyPeek.showPassword")}
                      aria-pressed={shown}
                      icon={shown ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                      onClick={() => setShown((v) => !v)}
                    />
                  )}
                </>
              )}
            </PropertyRow>
          </>
        )}
        {vless && row("vless-summary", t("proxyPeek.vlessConfig"), vlessSummaryTags(vless, { plain: t("proxyEditor.vlessPlain") }).join(" / "))}
        {vless?.flow && row("vless-flow", t("proxyEditor.vlessFlow"), vless.flow, { mono: true, selectable: true })}
        {vless?.sni && row("vless-sni", t("proxyEditor.vlessSni"), vless.sni, { mono: true, selectable: true })}
        {vless?.fingerprint && row("vless-fp", t("proxyEditor.vlessFingerprint"), vless.fingerprint, { mono: true })}
        {vless?.public_key && row("vless-pbk", t("proxyEditor.vlessPublicKey"), vless.public_key, { mono: true, selectable: true })}
        {vless?.short_id && row("vless-sid", t("proxyEditor.vlessShortId"), vless.short_id, { mono: true, selectable: true })}
        {vless?.pinned_peer_cert_sha256 && row("vless-pcs", t("proxyEditor.vlessPinnedCert"), vless.pinned_peer_cert_sha256, { mono: true, selectable: true })}
        {vless?.verify_peer_cert_by_name && row("vless-vcn", t("proxyEditor.vlessVerifyCertName"), vless.verify_peer_cert_by_name, { mono: true, selectable: true })}
        {vless?.host && row("vless-host", t("proxyEditor.vlessHost"), vless.host, { mono: true, selectable: true })}
        {vless?.path && row("vless-path", t("proxyEditor.vlessPath"), vless.path, { mono: true, selectable: true })}
        {vless?.service_name && row("vless-svc", t("proxyEditor.vlessServiceName"), vless.service_name, { mono: true, selectable: true })}
        {vless?.mode && row("vless-mode", t("proxyEditor.vlessMode"), vless.mode, { mono: true })}
        {vless?.alpn && row("vless-alpn", t("proxyEditor.vlessAlpn"), vless.alpn, { mono: true })}
        {vless?.allow_insecure && row("vless-insecure", t("proxyEditor.vlessAllowInsecure"), t("proxyEditor.enabled"))}
        {vless && vless.encryption && vless.encryption !== "none" && row("vless-enc", t("proxyEditor.vlessEncryption"), vless.encryption, { mono: true, selectable: true })}
        {hy2 && row("hy2-summary", t("proxyPeek.hy2Config"), hy2Summary)}
        {hy2?.sni && row("hy2-sni", t("proxyEditor.hy2Sni"), hy2.sni, { mono: true, selectable: true })}
        {hy2?.obfs && row("hy2-obfs", t("proxyEditor.hy2Obfs"), hy2.obfs === "salamander" ? "Salamander" : hy2.obfs, { mono: true })}
        {hy2?.mport && row("hy2-mport", t("proxyEditor.hy2Mport"), hy2.mport, { mono: true, selectable: true })}
        {hy2 && hy2Bandwidth && row("hy2-bw", hy2.up && hy2.down ? `${t("proxyEditor.hy2Up")} / ${t("proxyEditor.hy2Down")}` : hy2.up ? t("proxyEditor.hy2Up") : t("proxyEditor.hy2Down"), hy2Bandwidth, { mono: true, selectable: true })}
        {hy2?.hop_interval && row("hy2-hop", t("proxyEditor.hy2HopInterval"), hy2.hop_interval, { mono: true })}
        {hy2?.fast_open && row("hy2-fast", t("proxyEditor.hy2FastOpen"), t("proxyEditor.enabled"))}
        {hy2?.insecure && row("hy2-insecure", t("proxyEditor.hy2Insecure"), t("proxyEditor.enabled"))}
        {hy2?.pin_sha256 && row("hy2-pin", t("proxyEditor.hy2CertSha256"), hy2.pin_sha256, { mono: true, selectable: true })}
        <PropertyRow id="country" label={t("proxyEditor.countryLabel")}>
          {() => (
            <PropertyValue empty={!p.country}>
              {p.country ? (
                <>
                  <CountryFlag cc={p.country} height={14} />
                  <span className="truncate">{p.country}</span>
                </>
              ) : <span className="truncate">{none}</span>}
            </PropertyValue>
          )}
        </PropertyRow>
        {row("notes", t("proxyPeek.notes"), p.notes || t("peek.noNotes"), { empty: !p.notes, wrap: true, selectable: !!p.notes })}
        {subName && row("subscription", t("proxyPeek.subscription"), subName, { selectable: true })}
      </div>
      <Signature proxy={p} />
    </PropertySheet>
  );
}

/// A proxy from a ProxyShard DC/ISP order (its notes carry the order id) can
/// change the p0f OS signature of its IP. It applies at once, as a command
/// does: it changes the order at ProxyShard, not this proxy's saved fields.
function Signature({ proxy }: { proxy: ProxyEntry }) {
  const t = useT();
  const orderId = useMemo(() => {
    const m = proxy.notes.match(/ProxyShard (?:order|订单) (\d+)/);
    return m ? Number(m[1]) : null;
  }, [proxy.notes]);
  const [current, setCurrent] = useState("");
  useEffect(() => {
    if (!orderId) return;
    let alive = true;
    psActive(orderId)
      .then((r) => { if (alive) setCurrent((r.data ?? []).find((d: { ip: string }) => d.ip === proxy.host)?.signature ?? ""); })
      .catch(() => {});
    return () => { alive = false; };
  }, [orderId, proxy.host]);
  if (!orderId) return null;
  return (
    <div className="mt-stack-md">
      <SelectField
        label={t("proxyEditor.signatureLabel", { n: orderId })}
        value={current}
        placeholder={t("proxyEditor.signatureKeep")}
        options={PS_SIGNATURES}
        onChange={(sig) => {
          if (!sig || sig === current) return;
          psSignatureSet(orderId, [{ ip: proxy.host, signature: sig }])
            .then(() => { setCurrent(sig); toast.ok(t("proxyEditor.p0fSet", { sig })); })
            .catch((e) => toast.fail({ title: t("proxyEditor.p0fFailed"), detail: e }));
        }}
      />
    </div>
  );
}
