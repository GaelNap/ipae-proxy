import { useMemo, useState } from 'react';
import {
  Lock,
  ExternalLink,
  AlertTriangle,
  ChevronRight,
  RotateCcw,
  Plus,
  Trash2,
  ArrowRight,
  ArrowLeft,
  Pencil,
} from 'lucide-react';
import {
  CIPHER_SUITES,
  NAMED_GROUPS,
  SIGNATURE_ALGORITHMS,
} from '../utils/tlsAnnotator';
import {
  buildCustomSession,
  defaultSessionConfig,
  annotateMessages,
  parseHexInput,
  KEY_SHARE_SIZES,
  type SessionConfig,
  type SessionExtensionsConfig,
  type BuiltMessage,
} from '../utils/tlsSessionBuilder';
import { RecordList } from './TlsRecordView';

const suiteEntries = Object.entries(CIPHER_SUITES)
  .map(([code, name]) => ({ code: Number(code), name }))
  .sort((a, b) => a.code - b.code);

const groupEntries = Object.entries(NAMED_GROUPS)
  .map(([code, name]) => ({ code: Number(code), name }))
  .sort((a, b) => a.code - b.code);

const sigAlgEntries = Object.entries(SIGNATURE_ALGORITHMS)
  .map(([code, name]) => ({ code: Number(code), name }))
  .sort((a, b) => a.code - b.code);

const hex4 = (n: number) => `0x${n.toString(16).padStart(4, '0')}`;

function FieldLabel({ children }: { children: React.ReactNode }) {
  return <p className="text-[11px] text-[#6b7290] uppercase tracking-wider font-semibold mb-1.5">{children}</p>;
}

function TextInput({ value, onChange, placeholder, mono = false }: { value: string; onChange: (v: string) => void; placeholder?: string; mono?: boolean }) {
  return (
    <input
      type="text"
      value={value}
      onChange={e => onChange(e.target.value)}
      placeholder={placeholder}
      className={`w-full px-3 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-xs text-[#c8ccd8] ${mono ? 'font-mono' : ''} placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors`}
    />
  );
}

function HexInput({ label, value, onChange, expected }: { label: string; value: string; onChange: (v: string) => void; expected?: number }) {
  const count = parseHexInput(value).length;
  const mismatch = expected !== undefined && count !== expected && count > 0;
  return (
    <div>
      <FieldLabel>
        {label}
        <span className={`ml-2 normal-case tracking-normal font-normal ${mismatch ? 'text-[#fbbf24]' : 'text-[#4a5068]'}`}>
          {count}{expected !== undefined ? `/${expected}` : ''} bytes{count === 0 && expected !== undefined ? ' (empty = pattern)' : ''}
        </span>
      </FieldLabel>
      <textarea
        value={value}
        onChange={e => onChange(e.target.value)}
        rows={2}
        spellCheck={false}
        className="w-full px-3 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-xs text-[#5eead4] font-mono placeholder-[#3a4058] focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors resize-y"
      />
    </div>
  );
}

function ToggleChip({ active, label, onClick, title }: { active: boolean; label: string; onClick: () => void; title?: string }) {
  return (
    <button
      onClick={onClick}
      title={title}
      className={`text-[11px] px-2.5 py-1.5 rounded-lg border transition-colors font-mono ${
        active
          ? 'bg-[#3b82f6]/10 border-[#3b82f6]/40 text-[#93c5fd]'
          : 'bg-[#161a26] border-[#252a3a] text-[#4a5068] hover:text-[#8b92a8]'
      }`}
    >
      {label}
    </button>
  );
}

function CheckList({ options, selected, onToggle }: { options: { code: number; name: string }[]; selected: number[]; onToggle: (code: number) => void }) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-0.5 max-h-56 overflow-y-auto pr-2">
      {options.map(opt => (
        <label key={opt.code} className="flex items-center gap-2 text-[11px] text-[#8b92a8] hover:text-[#c8ccd8] cursor-pointer py-0.5 select-none">
          <input
            type="checkbox"
            checked={selected.includes(opt.code)}
            onChange={() => onToggle(opt.code)}
            className="accent-[#3b82f6] shrink-0"
          />
          <span className="font-mono text-[#4a5068] shrink-0">{hex4(opt.code)}</span>
          <span className="font-mono truncate" title={opt.name}>{opt.name}</span>
        </label>
      ))}
    </div>
  );
}

interface EditableMessage extends BuiltMessage {
  edited?: boolean;
}

export function TlsSessionLab() {
  const [config, setConfig] = useState<SessionConfig>(() => defaultSessionConfig('1.3'));
  const [custom, setCustom] = useState<EditableMessage[] | null>(null);

  const update = (patch: Partial<SessionConfig>) => {
    setConfig(c => ({ ...c, ...patch }));
    setCustom(null);
  };
  const updateExt = (patch: Partial<SessionExtensionsConfig>) => {
    setConfig(c => ({ ...c, extensions: { ...c.extensions, ...patch } }));
    setCustom(null);
  };
  const switchVersion = (v: '1.2' | '1.3') => {
    setConfig(c => defaultSessionConfig(v, c.host));
    setCustom(null);
  };

  const built = useMemo(() => buildCustomSession(config), [config]);
  const messages: EditableMessage[] = custom ?? built.messages;
  const records = useMemo(() => annotateMessages(messages), [messages]);

  const editMessage = (index: number, hex: string) => {
    const base = custom ?? built.messages.map(m => ({ ...m }));
    const next = base.map((m, i) => (i === index ? { ...m, hex, edited: true } : m));
    setCustom(next);
  };
  const removeMessage = (index: number) => {
    const base = custom ?? built.messages.map(m => ({ ...m }));
    setCustom(base.filter((_, i) => i !== index));
  };
  const addMessage = (direction: 'client' | 'server') => {
    const base = custom ?? built.messages.map(m => ({ ...m }));
    setCustom([...base, { direction, label: 'Custom message', hex: '', edited: true, note: 'Hand-written bytes added in the byte editor.' }]);
  };

  const toggleSuite = (code: number) =>
    update({
      cipherSuites: config.cipherSuites.includes(code)
        ? config.cipherSuites.filter(c => c !== code)
        : [...config.cipherSuites, code],
    });

  const e = config.extensions;
  const totalBytes = messages.reduce((n, m) => n + parseHexInput(m.hex).length, 0);
  const keyShareSize = KEY_SHARE_SIZES[config.keyShareGroup] ?? 32;

  return (
    <>
      <div className="bg-[#12151f] rounded-xl border border-[#1e2230] p-4 space-y-5">
        <p className="text-xs text-[#6b7290] leading-relaxed">
          Set up your own TLS session following{' '}
          <a href="https://tls12.xargs.org/#open-all" target="_blank" rel="noreferrer" className="text-[#93c5fd] hover:underline inline-flex items-center gap-0.5">
            The Illustrated TLS 1.2 Connection <ExternalLink className="w-3 h-3" />
          </a>{' '}
          and{' '}
          <a href="https://tls13.xargs.org/#open-all" target="_blank" rel="noreferrer" className="text-[#93c5fd] hover:underline inline-flex items-center gap-0.5">
            The Illustrated TLS 1.3 Connection <ExternalLink className="w-3 h-3" />
          </a>
          . Every change below regenerates the messages and their byte-by-byte interpretation live; cryptographic
          material uses deterministic illustrative patterns unless you provide your own bytes.
        </p>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-x-6 gap-y-4">
          <div>
            <FieldLabel>Version</FieldLabel>
            <div className="flex gap-1.5">
              {(['1.2', '1.3'] as const).map(v => (
                <ToggleChip key={v} active={config.version === v} label={`TLS ${v}`} onClick={() => switchVersion(v)} />
              ))}
              <button
                onClick={() => switchVersion(config.version)}
                title="Reset all parameters to the xargs.org-style defaults"
                className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
              >
                <RotateCcw className="w-3 h-3" />
                Reset
              </button>
            </div>
          </div>
          <div>
            <FieldLabel>Server name (SNI)</FieldLabel>
            <div className="flex items-center gap-2">
              <ToggleChip active={e.sni} label={e.sni ? 'on' : 'off'} onClick={() => updateExt({ sni: !e.sni })} title="Include the server_name extension" />
              <TextInput value={config.host} onChange={v => update({ host: v })} placeholder="example.ulfheim.net" mono />
            </div>
          </div>
          <div>
            <FieldLabel>ALPN protocols <span className="normal-case tracking-normal font-normal text-[#4a5068]">(comma-separated, empty = omitted)</span></FieldLabel>
            <TextInput value={e.alpn} onChange={v => updateExt({ alpn: v })} placeholder="h2, http/1.1" mono />
          </div>

          <HexInput label="Client random" value={config.clientRandom} onChange={v => update({ clientRandom: v })} expected={32} />
          <HexInput label="Session ID (0–32 bytes)" value={config.sessionId} onChange={v => update({ sessionId: v })} />
          <HexInput label="Server random" value={config.serverRandom} onChange={v => update({ serverRandom: v })} expected={32} />
        </div>

        <details className="group border border-[#1e2230] rounded-lg bg-[#0f1320]">
          <summary className="cursor-pointer list-none px-3 py-2 flex items-center gap-2 text-xs text-[#8b92a8] hover:text-[#c0c4d4] select-none">
            <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
            Cipher suites offered by the client — {config.cipherSuites.length} selected (selection order = offer order)
          </summary>
          <div className="px-3 pb-3">
            <CheckList options={suiteEntries} selected={config.cipherSuites} onToggle={toggleSuite} />
          </div>
        </details>

        <details className="group border border-[#1e2230] rounded-lg bg-[#0f1320]">
          <summary className="cursor-pointer list-none px-3 py-2 flex items-center gap-2 text-xs text-[#8b92a8] hover:text-[#c0c4d4] select-none">
            <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
            Extensions — supported_groups ({e.supportedGroups.length}), signature_algorithms ({e.signatureAlgorithms.length}), flags
          </summary>
          <div className="px-3 pb-3 space-y-4">
            <div>
              <FieldLabel>supported_groups</FieldLabel>
              <div className="flex flex-wrap gap-1.5">
                {groupEntries.map(g => (
                  <ToggleChip
                    key={g.code}
                    active={e.supportedGroups.includes(g.code)}
                    label={g.name}
                    onClick={() =>
                      updateExt({
                        supportedGroups: e.supportedGroups.includes(g.code)
                          ? e.supportedGroups.filter(c => c !== g.code)
                          : [...e.supportedGroups, g.code],
                      })
                    }
                  />
                ))}
              </div>
            </div>
            <div>
              <FieldLabel>signature_algorithms</FieldLabel>
              <CheckList
                options={sigAlgEntries}
                selected={e.signatureAlgorithms}
                onToggle={code =>
                  updateExt({
                    signatureAlgorithms: e.signatureAlgorithms.includes(code)
                      ? e.signatureAlgorithms.filter(c => c !== code)
                      : [...e.signatureAlgorithms, code],
                  })
                }
              />
            </div>
            <div>
              <FieldLabel>Flag extensions</FieldLabel>
              <div className="flex flex-wrap gap-1.5">
                <ToggleChip active={e.ecPointFormats} label="ec_point_formats" onClick={() => updateExt({ ecPointFormats: !e.ecPointFormats })} />
                <ToggleChip active={e.sessionTicket} label="session_ticket" onClick={() => updateExt({ sessionTicket: !e.sessionTicket })} />
                <ToggleChip active={e.encryptThenMac} label="encrypt_then_mac" onClick={() => updateExt({ encryptThenMac: !e.encryptThenMac })} />
                <ToggleChip active={e.extendedMasterSecret} label="extended_master_secret" onClick={() => updateExt({ extendedMasterSecret: !e.extendedMasterSecret })} />
                {config.version === '1.2' && (
                  <>
                    <ToggleChip active={e.renegotiationInfo} label="renegotiation_info" onClick={() => updateExt({ renegotiationInfo: !e.renegotiationInfo })} />
                    <ToggleChip active={e.statusRequest} label="status_request" onClick={() => updateExt({ statusRequest: !e.statusRequest })} />
                  </>
                )}
              </div>
            </div>
          </div>
        </details>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-x-6 gap-y-4">
          <div>
            <FieldLabel>{config.version === '1.3' ? 'key_share group' : 'ECDHE named curve'}</FieldLabel>
            <select
              value={config.keyShareGroup}
              onChange={ev => update({ keyShareGroup: Number(ev.target.value) })}
              className="w-full px-3 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-xs text-[#c8ccd8] font-mono focus:outline-hidden focus:border-[#3b82f6] transition-colors"
            >
              {groupEntries.map(g => (
                <option key={g.code} value={g.code}>
                  {hex4(g.code)} — {g.name}
                </option>
              ))}
            </select>
          </div>
          <HexInput label={config.version === '1.3' ? 'Client key share (public key)' : 'Client key exchange key'} value={config.clientKeyShare} onChange={v => update({ clientKeyShare: v })} expected={keyShareSize} />
          <HexInput label={config.version === '1.3' ? 'Server key share (public key)' : 'Server key exchange key'} value={config.serverKeyShare} onChange={v => update({ serverKeyShare: v })} expected={keyShareSize} />

          <div>
            <FieldLabel>Cipher suite selected by the server</FieldLabel>
            <select
              value={config.serverCipherSuite}
              onChange={ev => update({ serverCipherSuite: Number(ev.target.value) })}
              className="w-full px-3 py-2 bg-[#161a26] border border-[#252a3a] rounded-lg text-xs text-[#c8ccd8] font-mono focus:outline-hidden focus:border-[#3b82f6] transition-colors"
            >
              <optgroup label="Offered by the client">
                {suiteEntries.filter(s => config.cipherSuites.includes(s.code)).map(s => (
                  <option key={s.code} value={s.code}>{hex4(s.code)} — {s.name}</option>
                ))}
              </optgroup>
              <optgroup label="Not offered (a real client would abort)">
                {suiteEntries.filter(s => !config.cipherSuites.includes(s.code)).map(s => (
                  <option key={s.code} value={s.code}>{hex4(s.code)} — {s.name}</option>
                ))}
              </optgroup>
            </select>
          </div>
          <div>
            <FieldLabel>Client application data</FieldLabel>
            <TextInput value={config.clientAppData} onChange={v => update({ clientAppData: v })} placeholder="ping" mono />
          </div>
          <div>
            <FieldLabel>Server application data</FieldLabel>
            <TextInput value={config.serverAppData} onChange={v => update({ serverAppData: v })} placeholder="pong" mono />
          </div>
        </div>
      </div>

      {(built.warnings.length > 0 || custom) && (
        <div className="p-3.5 bg-[#281d0d] rounded-xl border border-[#40300a] space-y-1.5">
          {custom && (
            <div className="flex items-start gap-2">
              <Pencil className="w-4 h-4 text-[#fbbf24] shrink-0 mt-0.5" />
              <p className="text-xs text-[#fcd34d]">
                Byte-level edits are active — the interpretation below reflects your edited bytes. Changing any
                parameter above regenerates the messages and discards the edits.
              </p>
            </div>
          )}
          {built.warnings.map((w, i) => (
            <div key={i} className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-[#fbbf24] shrink-0 mt-0.5" />
              <p className="text-xs text-[#fcd34d]">{w}</p>
            </div>
          ))}
        </div>
      )}

      <details className="group bg-[#12151f] rounded-xl border border-[#1e2230]">
        <summary className="cursor-pointer list-none px-4 py-2.5 flex items-center gap-2 text-xs text-[#8b92a8] hover:text-[#c0c4d4] select-none">
          <ChevronRight className="w-3.5 h-3.5 transition-transform group-open:rotate-90" />
          Message bytes (advanced) — edit, add or remove raw messages; interpretation updates live
        </summary>
        <div className="px-4 pb-4 space-y-3">
          {messages.map((m, i) => {
            const isClient = m.direction === 'client';
            return (
              <div key={i}>
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className={`flex items-center gap-1 text-[10px] font-semibold px-1.5 py-0.5 rounded border ${
                      isClient ? 'bg-[#0d1f33] text-[#93c5fd] border-[#1e3a5f]' : 'bg-[#241533] text-[#c4b5fd] border-[#3b2a5a]'
                    }`}
                  >
                    {isClient ? <ArrowRight className="w-2.5 h-2.5" /> : <ArrowLeft className="w-2.5 h-2.5" />}
                    {isClient ? 'client' : 'server'}
                  </span>
                  <span className="text-xs text-[#c0c4d4] font-medium">{m.label}</span>
                  <span className="text-[10px] text-[#4a5068] font-mono">{parseHexInput(m.hex).length} B</span>
                  {m.edited && (
                    <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded-sm border bg-[#281d0d] text-[#fbbf24] border-[#40300a]">edited</span>
                  )}
                  <button
                    onClick={() => removeMessage(i)}
                    className="ml-auto p-1 hover:bg-[#252a3a] rounded-sm transition-colors"
                    title="Remove this message"
                  >
                    <Trash2 className="w-3 h-3 text-[#6b7290]" />
                  </button>
                </div>
                <textarea
                  value={m.hex}
                  onChange={ev => editMessage(i, ev.target.value)}
                  rows={2}
                  spellCheck={false}
                  className="w-full px-3 py-2 bg-[#0b0e17] border border-[#252a3a] rounded-lg text-[11px] text-[#5eead4] font-mono focus:outline-hidden focus:border-[#3b82f6] focus:ring-1 focus:ring-[#3b82f6]/30 transition-colors resize-y"
                />
              </div>
            );
          })}
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => addMessage('client')}
              className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#93c5fd] hover:bg-[#1a1f2e] transition-colors"
            >
              <Plus className="w-3 h-3" /> Add client message
            </button>
            <button
              onClick={() => addMessage('server')}
              className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#c4b5fd] hover:bg-[#1a1f2e] transition-colors"
            >
              <Plus className="w-3 h-3" /> Add server message
            </button>
            {custom && (
              <button
                onClick={() => setCustom(null)}
                className="flex items-center gap-1.5 text-[11px] px-2.5 py-1.5 rounded-lg border bg-[#161a26] border-[#252a3a] text-[#6b7290] hover:text-[#c0c4d4] transition-colors"
              >
                <RotateCcw className="w-3 h-3" /> Reset bytes to generated
              </button>
            )}
          </div>
        </div>
      </details>

      <section>
        <div className="flex items-center gap-2 mb-2">
          <Lock className="w-4 h-4 text-[#3b82f6]" />
          <h2 className="text-sm font-bold text-[#e4e6ed]">{built.title}</h2>
          <span className="text-xs text-[#4a5068] font-mono">
            {records.length} record(s) · {totalBytes} bytes
          </span>
          <a
            href={built.docUrl}
            target="_blank"
            rel="noreferrer"
            className="text-xs text-[#93c5fd] hover:underline inline-flex items-center gap-0.5 ml-auto"
          >
            full illustrated reference <ExternalLink className="w-3 h-3" />
          </a>
        </div>
        <RecordList records={records} />
      </section>
    </>
  );
}
