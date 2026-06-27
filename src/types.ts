export type AnalyzerVerdict = 'Safe' | 'Suspicious' | 'Malicious';

export interface ThreatIndicator {
  id: string;
  type: 'domain' | 'header' | 'link' | 'content' | 'pixel' | 'sender' | 'urgency';
  value: string;
  description: string;
  severity: 'low' | 'medium' | 'high';
}

export interface XRayHighlight {
  id: string;
  target: string;
  analysis: string;
  category: 'tracking_pixel' | 'typosquatting' | 'hidden_redirect' | 'other';
  startIdx?: number;
  endIdx?: number;
}

export interface PacketLogItem {
  id: string;
  label: string;
  value: string;
  description: string;
  status: 'info' | 'warning' | 'critical' | 'pass';
  group: 'SMTP Headers' | 'DNS Records' | 'HTTP Handshake' | 'Payload Metadata';
}

export interface AttackOrigin {
  country: string;
  countryCode: string;
  ip: string;
  isp: string;
  lat: number;
  lng: number;
}

export interface ThreatReport {
  id: string;
  riskScore: number;
  verdict: AnalyzerVerdict;
  threatType: string;
  indicators: ThreatIndicator[];
  xrayHighlights: XRayHighlight[];
  packetLog: PacketLogItem[];
  attackOrigin: AttackOrigin;
  detailedSummary: string; // Markdown text
  timestamp: string;
  contentType: 'email' | 'url' | 'sms';
  rawContent: string;
}

export interface GlobalAlert {
  id: string;
  timestamp: string;
  targetRegion: string;
  attackerIp: string;
  attackType: string;
  severity: 'low' | 'medium' | 'high';
  lng: number;
  lat: number;
}
