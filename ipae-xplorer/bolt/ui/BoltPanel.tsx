/**
 * The control panel of the virtual bench: a drawer in the bottom-left corner
 * of the app (mounted by main.tsx when the ipae-sim plugin is active) to
 * start and stop a simulated run, choose its scenario and settings, and act
 * on it while it runs — trigger GetEIMPackage, send the card on a trip, ask
 * a DNS lookup, pull the card out, start a timer, take the eIM down, switch
 * the proxy between mitm and relay… The events of the run reach the tabs
 * through the app's own live mode.
 */
import { useState } from 'react';
import { ChevronDown, ChevronUp, Cpu, Globe, Play, Radio, Server, ServerOff, Square, Timer, Zap } from 'lucide-react';
import type { BenchConfig } from '../sim/config.ts';
import { useBoltBench } from './useBoltBench.ts';

const DOT: Record<string, string> = {
  running: 'bg-[#4ade80] animate-pulse',
  stopping: 'bg-[#fbbf24] animate-pulse',
  exited: 'bg-[#8b92a8]',
  idle: 'bg-[#4a5068]',
};

const field = 'w-full bg-[#0b0e17] border border-[#252a3a] rounded-md px-2 py-1 text-xs text-[#e4e6ed] focus:outline-hidden focus:border-[#3b82f6] disabled:opacity-50';
const label = 'text-[11px] text-[#8b92a8]';
const button = 'flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#c0c4d4] hover:text-white hover:border-[#3b82f6] transition-colors disabled:opacity-40 disabled:hover:border-[#252a3a]';
const section = 'text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold';

function Row({ children }: { children: React.ReactNode }) {
  return <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 items-center">{children}</div>;
}

export function BoltPanel() {
  const [open, setOpen] = useState(true);
  const bench = useBoltBench(open);
  const [tripHost, setTripHost] = useState('');
  const [tripSni, setTripSni] = useState(true);
  const [tripEsipa, setTripEsipa] = useState(true);
  const [dnsHost, setDnsHost] = useState('eim-unknown.example.net');
  const [timerSeconds, setTimerSeconds] = useState(5);
  const [showConfig, setShowConfig] = useState(false);
  const [showNotes, setShowNotes] = useState(true);

  const status = bench.status?.bench ?? null;
  const state = status?.state ?? 'idle';
  const running = state === 'running';
  const cfg = bench.config;
  const isLive = (path: string) => bench.liveSettings.includes(path);
  /** Edits a setting: live ones reach the running bench at once, the others wait for the next start. */
  const set = (sectionName: keyof BenchConfig, key: string, value: unknown) => void bench.saveConfig({ [sectionName]: { [key]: value } });
  const canEdit = (path: string) => !running || isLive(path);

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="fixed bottom-3 left-3 z-40 flex items-center gap-2 px-3 py-2 rounded-xl bg-[#8b5cf6] hover:bg-[#7c3aed] text-white text-xs font-medium shadow-lg shadow-[#8b5cf6]/20"
        title="Open the virtual bench control panel"
      >
        <Cpu className="w-4 h-4" /> Virtual bench
        <span className={`inline-block w-2 h-2 rounded-full ${DOT[state] ?? DOT.idle}`} />
      </button>
    );
  }

  return (
    <div className="fixed bottom-3 left-3 z-40 w-[400px] max-w-[calc(100vw-1.5rem)] max-h-[78vh] flex flex-col rounded-xl border border-[#252a3a] bg-[#12151f] text-[#e4e6ed] shadow-2xl shadow-black/50" id="bolt-panel">
      <div className="flex items-center gap-2 px-3 py-2 border-b border-[#1e2230]">
        <Cpu className="w-4 h-4 text-[#8b5cf6]" />
        <span className="text-sm font-bold">Virtual bench</span>
        <span className="flex items-center gap-1.5 text-[11px] text-[#8b92a8]">
          <span className={`inline-block w-2 h-2 rounded-full ${DOT[state] ?? DOT.idle}`} />
          {state}
          {status && running ? ` · ${status.elapsed_s.toFixed(1)} s · x${status.speed}` : ''}
          {bench.status?.runs ? ` · run ${bench.status.runs}` : ''}
        </span>
        <div className="flex-1" />
        <button onClick={() => setOpen(false)} className="text-[#6b7290] hover:text-[#c0c4d4]" title="Collapse">
          <ChevronDown className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-2 space-y-3 text-xs">
        {bench.error && <p className="text-[#f87171] text-[11px]">{bench.error}</p>}

        <div className="flex items-center gap-2">
          {running ? (
            <button onClick={() => void bench.stop()} className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#dc2626] hover:bg-[#b91c1c] text-white text-xs font-medium">
              <Square className="w-3.5 h-3.5" /> Stop the bench
            </button>
          ) : (
            <button onClick={() => void bench.start()} className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#8b5cf6] hover:bg-[#7c3aed] text-white text-xs font-medium" disabled={state === 'stopping'}>
              <Play className="w-3.5 h-3.5" /> Start the bench + live view
            </button>
          )}
          <span className="text-[11px] text-[#6b7290] flex items-center gap-1" title="The events stream through the app's live mode, like the real bridge">
            <Radio className="w-3 h-3" /> {bench.label}
          </span>
        </div>

        {status && (
          <div className="grid grid-cols-3 gap-2 text-[11px]">
            <div className="rounded-lg bg-[#0d1019] border border-[#1e2230] p-2">
              <p className="text-[#6b7290]">modem · {status.modem.phase}</p>
              <p>
                life {status.modem.life} · trips {status.modem.trips_done}
                {status.modem.trip ? ` · ${status.modem.trip}` : ''}
              </p>
              <p className="text-[#8b92a8]">
                channels {status.modem.channels.length > 0 ? status.modem.channels.join(', ') : 'none'} · card {status.modem.card_present ? 'in' : 'out'}
              </p>
            </div>
            <div className="rounded-lg bg-[#0d1019] border border-[#1e2230] p-2">
              <p className="text-[#6b7290]">proxy · {status.tls_mode}</p>
              <p>
                {status.proxy.connections} conn · {status.proxy.tls_sessions} TLS
              </p>
              <p className="text-[#8b92a8]">{status.proxy.listening ? 'listening' : 'closed'} · {status.proxy.active_connections} active</p>
            </div>
            <div className="rounded-lg bg-[#0d1019] border border-[#1e2230] p-2">
              <p className="text-[#6b7290]">eIM · {status.eim.behaviour}</p>
              <p>{status.eim.requests} request(s)</p>
              <p className="text-[#8b92a8]">{status.eim.up ? 'up' : 'down'}</p>
            </div>
          </div>
        )}

        <div className="space-y-1.5">
          <p className={section}>Act on the run</p>
          <div className="flex flex-wrap gap-1.5">
            <button className={button} disabled={!running} onClick={() => void bench.control({ action: 'trigger' })} title="OPEN LOGICAL CHANNEL, SELECT TACv3, trigger 40 01 01: the card starts a trip">
              <Zap className="w-3 h-3" /> Trigger GetEIMPackage
            </button>
            <button className={button} disabled={!running} onClick={() => void bench.control(status?.modem.card_present ? { action: 'removeCard' } : { action: 'insertCard' })}>
              {status?.modem.card_present ? 'Pull the card out' : 'Put the card back'}
            </button>
            <button className={button} disabled={!running} onClick={() => void bench.control(status?.eim.up ? { action: 'eimDown' } : { action: 'eimUp' })} title="Nobody listens on the eIM hosts: the upstream connection is refused">
              {status?.eim.up ? <ServerOff className="w-3 h-3" /> : <Server className="w-3 h-3" />} {status?.eim.up ? 'Take the eIM down' : 'Bring the eIM up'}
            </button>
            <button className={button} disabled={!running} onClick={() => void bench.control({ action: 'timer', id: 3, seconds: timerSeconds })} title="TIMER MANAGEMENT start: expires into an ENVELOPE TIMER EXPIRATION">
              <Timer className="w-3 h-3" /> Timer 3 =
            </button>
            <input className={`${field} w-14`} type="number" min={1} max={3600} value={timerSeconds} onChange={e => setTimerSeconds(Number(e.target.value) || 1)} style={{ width: '3.5rem' }} />
            <button className={button} disabled={!running} onClick={() => void bench.control({ action: 'displayText', text: 'Hello from the control panel' })}>
              DISPLAY TEXT
            </button>
          </div>
          <div className="flex items-center gap-1.5">
            <input className={field} placeholder={`trip host (default ${cfg?.proxy.default_eim_host ?? ''})`} value={tripHost} onChange={e => setTripHost(e.target.value)} />
            <label className="flex items-center gap-1 text-[11px] text-[#8b92a8] whitespace-nowrap">
              <input type="checkbox" checked={tripSni} onChange={e => setTripSni(e.target.checked)} /> SNI
            </label>
            <label className="flex items-center gap-1 text-[11px] text-[#8b92a8] whitespace-nowrap">
              <input type="checkbox" checked={tripEsipa} onChange={e => setTripEsipa(e.target.checked)} /> ESipa
            </label>
            <button className={button} disabled={!running} onClick={() => void bench.control({ action: 'trip', host: tripHost, sni: tripSni, requests: tripEsipa ? 'esipa' : 'none' })} title="The next trigger sends the card to this host: DNS, then TLS through the proxy (without SNI: sni_fallback and a certificate checked against the address)">
              <Globe className="w-3 h-3" /> Trip
            </button>
          </div>
          <div className="flex items-center gap-1.5">
            <input className={field} placeholder="name to resolve" value={dnsHost} onChange={e => setDnsHost(e.target.value)} />
            <button className={button} disabled={!running} onClick={() => void bench.control({ action: 'dns', host: dnsHost })} title="A DNS-only trip: OPEN CHANNEL (UDP), the query, the synthetic answer (dns_unknown_host when the name is not one of eim_hosts), CLOSE CHANNEL">
              <Globe className="w-3 h-3" /> DNS lookup
            </button>
          </div>
          {bench.message && <p className="text-[11px] text-[#93c5fd] wrap-break-word">{bench.message}</p>}
        </div>

        {cfg && (
          <div className="space-y-1.5">
            <button className="flex items-center gap-1 text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold" onClick={() => setShowConfig(v => !v)}>
              {showConfig ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />} Settings {running ? '(live ones apply now, the others at the next start)' : ''}
            </button>
            {showConfig && (
              <Row>
                <span className={label}>scenario</span>
                <select className={field} value={cfg.scenario} disabled={running} onChange={e => void bench.saveConfig({ scenario: e.target.value })}>
                  <option value="sample">sample (the samples/ story, stops by itself)</option>
                  <option value="endless">endless (a trip at every trigger until stopped)</option>
                </select>
                <span className={label}>speed</span>
                <select className={field} value={cfg.speed} disabled={running} onChange={e => void bench.saveConfig({ speed: Number(e.target.value) })}>
                  {[0.5, 1, 2, 5, 10, 20, 50].map(s => (
                    <option key={s} value={s}>
                      x{s}
                    </option>
                  ))}
                </select>
                <span className={label}>log level</span>
                <select className={field} value={cfg.log_level} disabled={running} onChange={e => void bench.saveConfig({ log_level: e.target.value })}>
                  <option value="DEBUG">DEBUG (bytes in the log)</option>
                  <option value="INFO">INFO (lengths and hashes)</option>
                </select>
                <span className={label}>proxy.tls_mode</span>
                <select className={field} value={cfg.proxy.tls_mode} disabled={!canEdit('proxy.tls_mode')} onChange={e => set('proxy', 'tls_mode', e.target.value)}>
                  <option value="mitm">mitm (double TLS termination, plaintext logged)</option>
                  <option value="relay">relay (TLS end to end, bytes bridged)</option>
                </select>
                <span className={label}>proxy.default_eim_host</span>
                <input className={field} value={cfg.proxy.default_eim_host} disabled={running} onChange={e => set('proxy', 'default_eim_host', e.target.value)} />
                <span className={label}>proxy.eim_hosts</span>
                <input className={field} value={cfg.proxy.eim_hosts.join(', ')} disabled={running} onChange={e => set('proxy', 'eim_hosts', e.target.value.split(/[,\s]+/).filter(Boolean))} />
                <span className={label}>proxy.corporate_proxy_url</span>
                <input className={field} placeholder="(direct)" value={cfg.proxy.corporate_proxy_url ?? ''} disabled={!canEdit('proxy.corporate_proxy_url')} onChange={e => set('proxy', 'corporate_proxy_url', e.target.value || null)} />
                <span className={label}>proxy.mitm_verify_upstream</span>
                <input type="checkbox" checked={cfg.proxy.mitm_verify_upstream} disabled={!canEdit('proxy.mitm_verify_upstream')} onChange={e => set('proxy', 'mitm_verify_upstream', e.target.checked)} />
                <span className={label}>proxy holds the eIM CA (mitm_upstream_ca_file)</span>
                <input type="checkbox" checked={cfg.proxy.mitm_upstream_ca_file} disabled={!canEdit('proxy.mitm_upstream_ca_file')} onChange={e => set('proxy', 'mitm_upstream_ca_file', e.target.checked)} />
                <span className={label}>card trusts the proxy CA</span>
                <input type="checkbox" checked={cfg.card.trusts_proxy_ca} disabled={!canEdit('card.trusts_proxy_ca')} onChange={e => set('card', 'trusts_proxy_ca', e.target.checked)} />
                <span className={label}>card trusts the eIM CA (relay)</span>
                <input type="checkbox" checked={cfg.card.trusts_eim_ca} disabled={!canEdit('card.trusts_eim_ca')} onChange={e => set('card', 'trusts_eim_ca', e.target.checked)} />
                <span className={label}>card.unknown_host (2nd trip)</span>
                <input className={field} value={cfg.card.unknown_host} disabled={running} onChange={e => set('card', 'unknown_host', e.target.value)} />
                <span className={label}>2nd trip without SNI</span>
                <input type="checkbox" checked={cfg.card.second_trip_without_sni} disabled={running} onChange={e => set('card', 'second_trip_without_sni', e.target.checked)} />
                <span className={label}>card.poll_interval_s</span>
                <input className={field} type="number" min={1} max={255} value={cfg.card.poll_interval_s} disabled={running} onChange={e => set('card', 'poll_interval_s', Number(e.target.value))} />
                <span className={label}>card.idle_polls_before_close</span>
                <input className={field} type="number" min={0} max={100} value={cfg.card.idle_polls_before_close} disabled={!canEdit('card.idle_polls_before_close')} onChange={e => set('card', 'idle_polls_before_close', Number(e.target.value))} />
                <span className={label}>tac.interval_seconds</span>
                <input className={field} type="number" min={1} max={3600} value={cfg.tac.interval_seconds} disabled={!canEdit('tac.interval_seconds')} onChange={e => set('tac', 'interval_seconds', Number(e.target.value))} />
                <span className={label}>tac.busy_retry_seconds</span>
                <input className={field} type="number" min={1} max={3600} value={cfg.tac.busy_retry_seconds} disabled={!canEdit('tac.busy_retry_seconds')} onChange={e => set('tac', 'busy_retry_seconds', Number(e.target.value))} />
                <span className={label}>eim.behaviour</span>
                <select className={field} value={cfg.eim.behaviour} disabled={!canEdit('eim.behaviour')} onChange={e => set('eim', 'behaviour', e.target.value)}>
                  <option value="noPackage">200 · eimPackageError noEimPackageAvailable</option>
                  <option value="http500">500 · Internal Server Error (JSON body)</option>
                  <option value="http404">404 · Not Found</option>
                  <option value="silent">silent · never answers (idle timeout)</option>
                </select>
                <span className={label}>eim.response_delay_ms</span>
                <input className={field} type="number" min={0} max={600000} value={cfg.eim.response_delay_ms} disabled={!canEdit('eim.response_delay_ms')} onChange={e => set('eim', 'response_delay_ms', Number(e.target.value))} />
                <span className={label}>proxy.tls_max_idle_s</span>
                <input className={field} type="number" min={1} max={3600} value={cfg.proxy.tls_max_idle_s} disabled={running} onChange={e => set('proxy', 'tls_max_idle_s', Number(e.target.value))} />
              </Row>
            )}
          </div>
        )}

        <div className="space-y-1">
          <button className="flex items-center gap-1 text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold" onClick={() => setShowNotes(v => !v)}>
            {showNotes ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />} Card and eIM notes
          </button>
          {showNotes && (
            <div className="rounded-lg bg-[#0b0e17] border border-[#1e2230] p-2 font-mono text-[10px] text-[#8b92a8] max-h-40 overflow-y-auto space-y-0.5">
              {bench.notes.length === 0 ? <p className="text-[#4a5068]">Nothing yet. Start the bench.</p> : bench.notes.slice(-40).map((n, i) => <p key={`${n.at}-${i}`}>{n.text}</p>)}
            </div>
          )}
        </div>

        <p className="text-[10px] text-[#4a5068]">
          A simulated bench: the real modem and proxy logic ported to TypeScript on an in-memory network, a scripted card, a fake eIM, a virtual TLS. See bolt/README.md.
        </p>
      </div>
    </div>
  );
}

export default BoltPanel;
