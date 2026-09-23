export interface TraceItem {
  id: number;
  instructionName: string;
  commandHex: string;
  responseHex: string;
  timestamp: number;
  formattedTime: string;
}

export interface TimestampedChunk {
  hex: string;
  timestamp: number;
  formattedTime: string;
  /**
   * 'outgoing' leaves the card towards the network (SEND DATA), 'incoming'
   * comes back from the network (RECEIVE DATA).
   */
  direction: 'outgoing' | 'incoming';
  /** BIP channel identifier (1–7); 0 when the trace does not say. */
  channel: number;
  itemIndex: number;
  /** Id of the BIP session (one OPEN CHANNEL … CLOSE CHANNEL) the chunk belongs to. */
  session: number;
}

/**
 * How an OPEN CHANNEL command is meant: 'internal' sets up the bearer only
 * (no transport level TLV, typically qualifier 09 asking for the DNS server
 * addresses), 'udp' and 'tcp' open a client connection to a destination.
 */
export type OpenChannelType = 'internal' | 'udp' | 'tcp' | 'other';

/**
 * One Bearer Independent Protocol session: the life of a channel from its
 * OPEN CHANNEL command to its CLOSE CHANNEL command, with every byte that
 * went through it.
 */
export interface BipSession {
  /** 1-based, in trace order. */
  id: number;
  /** BIP channel identifier (1–7) assigned by the terminal; 0 while unknown. */
  channelId: number;
  /**
   * Index of the trace item carrying the OPEN CHANNEL command — or the first
   * data seen on the channel when the open was not captured.
   */
  openItemIndex: number;
  /**
   * Index of the trace item carrying the CLOSE CHANNEL command; undefined
   * while the channel is still open at the end of the trace.
   */
  closeItemIndex?: number;
  timestamp: number;
  formattedTime: string;
  /** True when the OPEN CHANNEL command itself is missing from the trace. */
  implicit: boolean;
  /** 'TCP', 'UDP', … from the transport level TLV of the OPEN CHANNEL command. */
  transport?: string;
  /** Internal, UDP or TCP open channel; undefined when the OPEN CHANNEL was not captured. */
  channelType?: OpenChannelType;
  /** Data destination address, as dotted IPv4 or IPv6 text. */
  address?: string;
  /** The same address as four bytes when it is IPv4. */
  ipv4?: number[];
  port?: number;
  /** General result of the OPEN CHANNEL terminal response; undefined without one. */
  opened?: boolean;
  linkEstablished?: boolean;
  /** Channel data in trace order, both directions. */
  chunks: TimestampedChunk[];
}

/** Where an export was written. */
export interface ExportDestination {
  /**
   * 'folder'   — written straight into the loaded trace's folder
   * 'picker'   — written where the user pointed the save dialog
   * 'download' — handed to the browser's download folder
   */
  kind: 'folder' | 'picker' | 'download';
  fileName: string;
  folderName?: string;
}

/** File type an export is saved as (save dialog filter and download MIME type). */
export interface ExportFileType {
  description: string;
  mimeType: string;
  extension: string;
}

/** Which files an export writes: the text2pcap hex dump and/or the pcapng capture. */
export interface ExportFormats {
  hexdump: boolean;
  pcapng: boolean;
}

export interface GsmExportResult {
  count: number;
  /** The formats that were asked for when the export ran. */
  formats: ExportFormats;
  /** The hex dump; null when the user cancelled the save (or the format was not asked for). */
  destination: ExportDestination | null;
  /** The pcapng capture of the same frames; null when cancelled or not asked for. */
  pcapDestination: ExportDestination | null;
}

export interface TlsExportResult {
  count: number;
  dnsCount: number;
  formats: ExportFormats;
  /** The hex dump; null when cancelled or not asked for. */
  destination: ExportDestination | null;
  /** The pcapng capture of the same frames; null when cancelled or not asked for. */
  pcapDestination: ExportDestination | null;
}

export interface TableExportResult {
  count: number;
  destination: ExportDestination | null;
}
