/**
 * The configuration of the virtual bench: the sections of the real
 * config.toml the simulation honours (proxy, tac, behavior, bip, pcsc,
 * logging), plus the knobs of what the real bench cannot choose — the card
 * and the eIM, which are simulated here. The control panel edits it; the
 * check script runs it headless.
 */

import type { Level } from './log.ts';

/** The CA name the proxy's leaf certificates are issued by (the anchor the card must hold). */
export const PROXY_CA_NAME = 'Lab MCS ECDSA CA';
/** The CA name the eIM certificates are issued by (what mitm_upstream_ca_file holds). */
export const EIM_CA_NAME = 'Lab eIM TAC ECDSA CA';

export type TlsMode = 'mitm' | 'relay';
export type Scenario = 'sample' | 'endless';
export type EimBehaviour = 'noPackage' | 'http500' | 'http404' | 'silent';

export interface ProxySection {
  local_host: string;
  local_port: number;
  tls_mode: TlsMode;
  eim_hosts: string[];
  default_eim_host: string;
  eim_port: number;
  dns_a_record: string;
  dns_aaaa_record: string;
  dns_ttl_seconds: number;
  corporate_proxy_url: string | null;
  tls_max_idle_s: number;
  peek_timeout_s: number;
  mitm_cert_mode: 'static' | 'ca';
  mitm_verify_upstream: boolean;
  /** True: the proxy holds the eIM CA (mitm_upstream_ca_file); false: the upstream handshake fails on verification. */
  mitm_upstream_ca_file: boolean;
  mitm_handshake_timeout_s: number;
  mitm_log_plaintext: boolean;
}

export interface TacSection {
  trigger_on_start: boolean;
  periodic_enabled: boolean;
  interval_seconds: number;
  busy_retry_seconds: number;
  v3_aid_hex: string;
  get_eim_package_data_hex: string;
}

export interface BehaviorSection {
  run_mobile_sim_init_sequence: boolean;
  auto_select_menu: boolean;
  auto_select_menu_text: string;
  send_timer_expiration_event: boolean;
  send_location_status_event: boolean;
  retrigger_menu_after_timer_expiration: boolean;
  poll_interval_seconds_default: number;
  main_loop_sleep_s: number;
}

export interface BipSection {
  max_channel_data_per_terminal_response: number;
  default_buffer_size: number;
  max_buffer_size: number;
  read_wait_s: number;
  max_channels: number;
}

export interface PcscSection {
  reconnect_backoff_initial_s: number;
  reconnect_backoff_max_s: number;
  reconnect_backoff_factor: number;
}

export interface TerminalSection {
  terminal_profile_hex: string;
  imei_hex: string;
  plmn_mcc: string;
  plmn_mnc: string;
  location_lac_hex: string;
  location_cell_id_hex: string;
  access_technology: number;
  usim_aid: string;
}

/** The simulated eUICC / IPAe. */
export interface CardSection {
  /** The card holds the proxy's lab CA: TLS #1 succeeds in mode mitm. */
  trusts_proxy_ca: boolean;
  /** The card holds the eIM CA: the end-to-end TLS of mode relay succeeds. */
  trusts_eim_ca: boolean;
  /** The eIM the first trip goes to ('' = proxy.default_eim_host). */
  trip_host: string;
  /** The name of the second trip of the sample scenario (not one of eim_hosts → dns_unknown_host). */
  unknown_host: string;
  /** The second trip sends no SNI and checks the certificate against the resolved address (sni_fallback, bad_certificate). */
  second_trip_without_sni: boolean;
  /** The card asks POLL INTERVAL for this many seconds. */
  poll_interval_s: number;
  /** STATUS polls the card lets pass with the TLS channel open after the last response (keep-alive). */
  idle_polls_before_close: number;
  /** Timer 1 (expires during the run) and timer 2 (read and deactivated), in seconds. */
  timer1_s: number;
  timer2_s: number;
  /** The sample scenario: after the card is re-inserted, the TAC applet is "not found" (SELECT → 6A82). */
  applet_missing_after_reinsert: boolean;
  /** The name the reader reports. */
  reader_name: string;
}

export interface EimSection {
  /** How getEimPackage is answered. */
  behaviour: EimBehaviour;
  /** False: nobody listens on the eIM hosts (connection refused). */
  up: boolean;
  /** Milliseconds the eIM takes to answer (virtual time). */
  response_delay_ms: number;
}

export interface BenchConfig {
  scenario: Scenario;
  /** Virtual seconds per real second. */
  speed: number;
  log_level: Level;
  proxy: ProxySection;
  tac: TacSection;
  behavior: BehaviorSection;
  bip: BipSection;
  pcsc: PcscSection;
  terminal: TerminalSection;
  card: CardSection;
  eim: EimSection;
}

export const DEFAULT_EIM_HOSTS = ['eim-demo-lab.eu.tac.thalescloud.io', 'eim-demo.eu.tac.thalescloud.io', 'eim-verizon-staginglab.us.tac.thalescloud.io'];

export function defaultConfig(): BenchConfig {
  return {
    scenario: 'sample',
    speed: 1,
    log_level: 'DEBUG',
    proxy: {
      local_host: '127.0.0.1',
      local_port: 8443,
      tls_mode: 'mitm',
      eim_hosts: [...DEFAULT_EIM_HOSTS],
      default_eim_host: DEFAULT_EIM_HOSTS[0],
      eim_port: 443,
      dns_a_record: '127.0.0.1',
      dns_aaaa_record: '::1',
      dns_ttl_seconds: 60,
      corporate_proxy_url: null,
      tls_max_idle_s: 30,
      peek_timeout_s: 1.0,
      mitm_cert_mode: 'static',
      mitm_verify_upstream: true,
      mitm_upstream_ca_file: true,
      mitm_handshake_timeout_s: 10,
      mitm_log_plaintext: true,
    },
    tac: {
      trigger_on_start: false,
      periodic_enabled: true,
      interval_seconds: 4,
      busy_retry_seconds: 2,
      v3_aid_hex: 'A00000084455F1279166010101',
      get_eim_package_data_hex: '400101',
    },
    behavior: {
      run_mobile_sim_init_sequence: true,
      auto_select_menu: true,
      auto_select_menu_text: 'Get Eim Package',
      send_timer_expiration_event: true,
      send_location_status_event: false,
      retrigger_menu_after_timer_expiration: false,
      poll_interval_seconds_default: 1.0,
      main_loop_sleep_s: 0.1,
    },
    bip: {
      max_channel_data_per_terminal_response: 237,
      default_buffer_size: 1400,
      max_buffer_size: 1400,
      read_wait_s: 0.2,
      max_channels: 7,
    },
    pcsc: {
      reconnect_backoff_initial_s: 0.5,
      reconnect_backoff_max_s: 5.0,
      reconnect_backoff_factor: 2.0,
    },
    terminal: {
      terminal_profile_hex: 'FBF7FF7F1F0E0FCF4100001FE38698040740000000002000000000000000',
      imei_hex: '35374589362765F6',
      plmn_mcc: '208',
      plmn_mnc: '01',
      location_lac_hex: '0001',
      location_cell_id_hex: '0001',
      access_technology: 0x08,
      usim_aid: 'A0000000871002F230FF018907020000',
    },
    card: {
      trusts_proxy_ca: true,
      trusts_eim_ca: true,
      trip_host: '',
      unknown_host: 'eim-other-lab.eu.tac.thalescloud.io',
      second_trip_without_sni: true,
      poll_interval_s: 3,
      idle_polls_before_close: 2,
      timer1_s: 1,
      timer2_s: 300,
      applet_missing_after_reinsert: true,
      reader_name: 'Virtual PC/SC reader (ipae-xplorer/bolt) 00 00',
    },
    eim: {
      behaviour: 'noPackage',
      up: true,
      response_delay_ms: 0,
    },
  };
}

/** Deep-merges a partial configuration (one level per section) over the defaults. */
export function mergeConfig(base: BenchConfig, patch: Partial<Record<keyof BenchConfig, unknown>>): BenchConfig {
  const out = { ...base } as Record<string, unknown>;
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue;
    const current = out[key];
    if (current !== null && typeof current === 'object' && !Array.isArray(current) && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = { ...(current as Record<string, unknown>), ...(value as Record<string, unknown>) };
    } else {
      out[key] = value;
    }
  }
  return out as unknown as BenchConfig;
}

const SPEEDS = [0.5, 1, 2, 5, 10, 20, 50, 100];

/** Validates what the panel or an API client sent; returns the problems found. */
export function validateConfig(cfg: BenchConfig): string[] {
  const problems: string[] = [];
  if (!SPEEDS.includes(cfg.speed)) problems.push(`speed must be one of ${SPEEDS.join(', ')}`);
  if (cfg.scenario !== 'sample' && cfg.scenario !== 'endless') problems.push('scenario must be sample or endless');
  if (!['DEBUG', 'INFO', 'WARNING', 'ERROR'].includes(cfg.log_level)) problems.push('log_level must be DEBUG, INFO, WARNING or ERROR');
  if (cfg.proxy.tls_mode !== 'mitm' && cfg.proxy.tls_mode !== 'relay') problems.push('proxy.tls_mode must be mitm or relay');
  if (!Array.isArray(cfg.proxy.eim_hosts) || cfg.proxy.eim_hosts.length === 0) problems.push('proxy.eim_hosts must name at least one host');
  if (!cfg.proxy.default_eim_host) problems.push('proxy.default_eim_host is required');
  if (!(cfg.tac.interval_seconds >= 1)) problems.push('tac.interval_seconds must be ≥ 1');
  if (!(cfg.tac.busy_retry_seconds >= 1)) problems.push('tac.busy_retry_seconds must be ≥ 1');
  if (!(cfg.card.poll_interval_s >= 1 && cfg.card.poll_interval_s <= 255)) problems.push('card.poll_interval_s must be 1…255');
  if (!['noPackage', 'http500', 'http404', 'silent'].includes(cfg.eim.behaviour)) problems.push('eim.behaviour is unknown');
  return problems;
}
