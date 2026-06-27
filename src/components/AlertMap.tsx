import { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { ShieldAlert, Globe, Radio, Cpu, Activity, Zap } from 'lucide-react';
import { GlobalAlert } from '../types';

// Coordinates of major cities for SVG overlay (x, y on a 1000x500 map)
const CRITICAL_HUBS = [
  { name: 'New York', lat: 40.7128, lng: -74.0060, x: 260, y: 190, country: 'US' },
  { name: 'London', lat: 51.5074, lng: -0.1278, x: 490, y: 150, country: 'UK' },
  { name: 'Tokyo', lat: 35.6762, lng: 139.6503, x: 860, y: 200, country: 'JP' },
  { name: 'Sydney', lat: -33.8688, lng: 151.2093, x: 910, y: 410, country: 'AU' },
  { name: 'Sao Paulo', lat: -23.5505, lng: -46.6333, x: 350, y: 370, country: 'BR' },
  { name: 'Frankfurt', lat: 50.1109, lng: 8.6821, x: 515, y: 155, country: 'DE' },
  { name: 'Singapore', lat: 1.3521, lng: 103.8198, x: 790, y: 300, country: 'SG' },
  { name: 'Mumbai', lat: 19.0760, lng: 72.8777, x: 720, y: 240, country: 'IN' },
  { name: 'Cape Town', lat: -33.9249, lng: 18.4241, x: 550, y: 400, country: 'ZA' },
  { name: 'Amsterdam', lat: 52.3676, lng: 4.9041, x: 502, y: 146, country: 'NL' },
  { name: 'Moscow', lat: 55.7558, lng: 37.6173, x: 580, y: 130, country: 'RU' }
];

const ATTACK_TYPES = [
  { type: 'Credential Harvesting', severity: 'high' as const },
  { type: 'Typosquatting Phish', severity: 'high' as const },
  { type: 'Mime Spoofing Relay', severity: 'medium' as const },
  { type: 'Hidden Redirect Link', severity: 'medium' as const },
  { type: 'Tracking Pixel Beacon', severity: 'low' as const },
  { type: 'Smishing SMS Campaign', severity: 'high' as const },
  { type: 'BEC Executive Fraud', severity: 'high' as const },
  { type: 'IDN Homograph Attack', severity: 'high' as const }
];

const ATTACKER_IPS = [
  { ip: '185.220.101.5', isp: 'Tor Exit Node', country: 'Germany' },
  { ip: '95.105.14.88', isp: 'Rostelecom', country: 'Russia' },
  { ip: '103.241.12.19', isp: 'VNG Cloud', country: 'Vietnam' },
  { ip: '41.204.180.2', isp: 'Liquid Telecom', country: 'Kenya' },
  { ip: '198.51.100.23', isp: 'Shaw Transit', country: 'Canada' },
  { ip: '210.122.9.45', isp: 'KT Corp', country: 'South Korea' },
  { ip: '185.190.140.8', isp: 'Anonymized Hosting', country: 'Netherlands' }
];

export default function AlertMap() {
  const [alerts, setAlerts] = useState<GlobalAlert[]>([]);
  const [activePings, setActivePings] = useState<(GlobalAlert & { x: number; y: number; hubName: string })[]>([]);
  const [firehoseRate, setFirehoseRate] = useState<number>(1.2); // seconds between packets
  const [totals, setTotals] = useState({
    blocked: 14208,
    activeThreats: 84,
    compromisedSms: 219
  });

  const scrollRef = useRef<HTMLDivElement>(null);

  // Generate continuous active breach simulation stream
  useEffect(() => {
    const generateAlert = () => {
      const sourceHub = CRITICAL_HUBS[Math.floor(Math.random() * CRITICAL_HUBS.length)];
      // Choose target that isn't source
      let targetHub = CRITICAL_HUBS[Math.floor(Math.random() * CRITICAL_HUBS.length)];
      while (targetHub.name === sourceHub.name) {
        targetHub = CRITICAL_HUBS[Math.floor(Math.random() * CRITICAL_HUBS.length)];
      }

      const attackInfo = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
      const attackerInfo = ATTACKER_IPS[Math.floor(Math.random() * ATTACKER_IPS.length)];

      const newAlert: GlobalAlert = {
        id: `alt_${Math.random().toString(36).substr(2, 9)}`,
        timestamp: new Date().toLocaleTimeString(),
        targetRegion: targetHub.name,
        attackerIp: attackerInfo.ip,
        attackType: `${attackInfo.type} [via ${attackerInfo.isp}]`,
        severity: attackInfo.severity,
        lat: targetHub.lat,
        lng: targetHub.lng
      };

      // Add to alert log (max 15 entries for top-tier UI performance under stream load)
      setAlerts((prev) => {
        const updated = [newAlert, ...prev];
        return updated.slice(0, 15);
      });

      // Spawn a visual ping at the target coordinates
      const pingData = {
        ...newAlert,
        x: targetHub.x,
        y: targetHub.y,
        hubName: targetHub.name
      };
      
      setActivePings((prev) => [...prev, pingData].slice(-6)); // max 6 active visual map ripples

      // Auto-increment stats counters
      setTotals((prev) => ({
        blocked: prev.blocked + (Math.random() > 0.3 ? 1 : 0),
        activeThreats: Math.max(12, prev.activeThreats + (Math.random() > 0.5 ? 1 : -1)),
        compromisedSms: prev.compromisedSms + (Math.random() > 0.8 ? 1 : 0)
      }));

      // Cleanup single ping animation after 2.5s
      setTimeout(() => {
        setActivePings((prev) => prev.filter(p => p.id !== newAlert.id));
      }, 2500);
    };

    // Initialize with first few entries
    for (let i = 0; i < 5; i++) {
      generateAlert();
    }

    const interval = setInterval(generateAlert, firehoseRate * 1000);
    return () => clearInterval(interval);
  }, [firehoseRate]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 bg-zinc-950 p-6 rounded-2xl border border-zinc-800/80 shadow-2xl relative overflow-hidden">
      
      {/* Dynamic Glow Accent */}
      <div className="absolute top-0 right-0 w-80 h-80 bg-rose-500/5 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-0 left-0 w-80 h-80 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />

      {/* Map + Controls Frame (Span 2) */}
      <div className="xl:col-span-2 flex flex-col justify-between">
        
        {/* Header and Controller */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b border-zinc-800/80 pb-4 mb-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-rose-500/10 border border-rose-500/20 text-rose-400">
              <Globe className="h-5 w-5 animate-spin-slow" />
            </div>
            <div>
              <h3 className="font-sans font-medium text-lg text-zinc-100 tracking-tight flex items-center gap-2">
                Global Phishing Threat Index Map
                <span className="inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-mono font-medium bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse">
                  <Activity className="h-2.5 w-2.5 mr-1" /> LIVE DEPLOYED
                </span>
              </h3>
              <p className="text-zinc-400 text-xs font-mono">Real-time cyber threat telemetry and active spoofing drops</p>
            </div>
          </div>

          {/* Firehose Frequency Controls */}
          <div className="flex items-center gap-2 bg-zinc-900 border border-zinc-800 p-1.5 rounded-xl self-end sm:self-auto">
            <span className="text-[10px] font-mono text-zinc-500 px-2 flex items-center gap-1">
              <Zap className="h-3 w-3 text-amber-500" /> FEED INTERVAL:
            </span>
            <button 
              onClick={() => setFirehoseRate(0.5)}
              className={`px-2.5 py-1 text-xs font-mono rounded-lg transition-all ${firehoseRate === 0.5 ? 'bg-rose-500/20 border border-rose-500/30 text-rose-300' : 'text-zinc-400 hover:text-zinc-200'}`}
              id="btn-firehose-fast"
            >
              0.5s (SOC Feed)
            </button>
            <button 
              onClick={() => setFirehoseRate(1.2)}
              className={`px-2.5 py-1 text-xs font-mono rounded-lg transition-all ${firehoseRate === 1.2 ? 'bg-rose-500/20 border border-rose-500/30 text-rose-300' : 'text-zinc-400 hover:text-zinc-200'}`}
              id="btn-firehose-med"
            >
              1.2s
            </button>
            <button 
              onClick={() => setFirehoseRate(3.0)}
              className={`px-2.5 py-1 text-xs font-mono rounded-lg transition-all ${firehoseRate === 3.0 ? 'bg-rose-500/20 border border-rose-500/30 text-rose-300' : 'text-zinc-400 hover:text-zinc-200'}`}
              id="btn-firehose-slow"
            >
              3s
            </button>
          </div>
        </div>

        {/* Dynamic Vector Map Stage */}
        <div className="relative w-full aspect-[2/1] bg-zinc-900/60 border border-zinc-900 rounded-xl overflow-hidden flex items-center justify-center p-2">
          
          {/* Futuristic grid background overlay */}
          <div className="absolute inset-0 bg-[linear-gradient(to_right,#1f29370f_1px,transparent_1px),linear-gradient(to_bottom,#1f29370f_1px,transparent_1px)] bg-[size:24px_24px] pointer-events-none" />

          {/* Minimalist Tech Vector Map representing landmass coordinates */}
          <svg className="w-full h-full opacity-35 text-zinc-800" viewBox="0 0 1000 500" fill="currentColor">
            {/* North America */}
            <path d="M120,80 L280,80 L320,130 L280,190 L180,210 L140,160 Z" />
            {/* South America */}
            <path d="M260,250 L340,250 L390,340 L340,450 L310,450 L260,320 Z" />
            {/* Greenland */}
            <path d="M350,30 L430,30 L400,90 L340,70 Z" />
            {/* Africa */}
            <path d="M460,220 L580,200 L610,260 L590,360 L550,420 L480,310 L440,250 Z" />
            {/* Europe */}
            <path d="M450,110 L560,90 L610,140 L540,200 L450,180 L420,130 Z" />
            {/* Asia */}
            <path d="M600,80 L880,80 L920,220 L810,320 L720,320 L660,220 L580,180 Z" />
            {/* Australia */}
            <path d="M780,350 L880,340 L910,420 L830,440 L760,380 Z" />
          </svg>

          {/* Hub Dots */}
          {CRITICAL_HUBS.map((hub) => (
            <div
              key={hub.name}
              className="absolute group"
              style={{ left: `${hub.x / 10}%`, top: `${hub.y / 5}%` }}
            >
              <div className="h-2 w-2 rounded-full bg-zinc-700/80 group-hover:bg-cyan-400 transition-all border border-zinc-900 cursor-help" />
              
              {/* Tooltip */}
              <div className="absolute bottom-4 left-1/2 -translate-x-1/2 hidden group-hover:flex flex-col bg-zinc-950 border border-zinc-800 px-2 py-1 rounded text-[10px] font-mono text-zinc-200 whitespace-nowrap z-50 shadow-xl pointer-events-none">
                <span className="font-semibold">{hub.name} Hub</span>
                <span className="text-zinc-500">Lat: {hub.lat}, Lng: {hub.lng}</span>
              </div>
            </div>
          ))}

          {/* Real-time Ping Ripples */}
          <AnimatePresence>
            {activePings.map((ping) => (
              <div
                key={ping.id}
                className="absolute z-20 pointer-events-none -translate-x-1/2 -translate-y-1/2 flex items-center justify-center"
                style={{ left: `${ping.x / 10}%`, top: `${ping.y / 5}%` }}
              >
                {/* Core Ripple */}
                <motion.div
                  initial={{ scale: 0.1, opacity: 1 }}
                  animate={{ scale: 3.5, opacity: 0 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 2, ease: 'easeOut' }}
                  className={`absolute h-8 w-8 rounded-full border ${
                    ping.severity === 'high' ? 'border-rose-500/80 bg-rose-500/5' : 'border-amber-400/80 bg-amber-400/5'
                  }`}
                />
                
                {/* Outer Wave */}
                <motion.div
                  initial={{ scale: 0.1, opacity: 0.8 }}
                  animate={{ scale: 6, opacity: 0 }}
                  exit={{ opacity: 0 }}
                  transition={{ duration: 2.5, ease: 'easeOut', delay: 0.2 }}
                  className={`absolute h-8 w-8 rounded-full border-2 ${
                    ping.severity === 'high' ? 'border-rose-500/40' : 'border-amber-400/40'
                  }`}
                />

                {/* Central Dot */}
                <span className={`relative flex h-3 w-3`}>
                  <span className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                    ping.severity === 'high' ? 'bg-rose-400' : 'bg-amber-400'
                  }`} />
                  <span className={`relative inline-flex rounded-full h-3 w-3 ${
                    ping.severity === 'high' ? 'bg-rose-500' : 'bg-amber-500'
                  }`} />
                </span>

                {/* Micro Flag Overlay */}
                <motion.div
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  className="absolute top-4 bg-zinc-950/95 text-[10px] text-zinc-200 border border-zinc-800 px-2 py-1 rounded shadow-lg flex items-center gap-1.5 whitespace-nowrap font-mono z-30"
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${ping.severity === 'high' ? 'bg-rose-500' : 'bg-amber-500'}`} />
                  <span className="text-zinc-400">Target:</span>
                  <span className="font-semibold text-zinc-100">{ping.hubName}</span>
                </motion.div>
              </div>
            ))}
          </AnimatePresence>
        </div>

        {/* Dynamic Aggregation Grid */}
        <div className="grid grid-cols-3 gap-4 mt-4 pt-4 border-t border-zinc-800/80">
          <div className="bg-zinc-900/50 border border-zinc-900 p-3 rounded-xl">
            <div className="text-[10px] font-mono text-zinc-500">ATTACKS BLOCKED</div>
            <div className="text-xl font-mono font-bold text-zinc-100 mt-1 flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-emerald-400" />
              {totals.blocked.toLocaleString()}
            </div>
          </div>
          <div className="bg-zinc-900/50 border border-zinc-900 p-3 rounded-xl">
            <div className="text-[10px] font-mono text-zinc-500">ACTIVE CAMPAIGNS</div>
            <div className="text-xl font-mono font-bold text-rose-400 mt-1 flex items-center gap-2">
              <Radio className="h-4 w-4 text-rose-400 animate-pulse" />
              {totals.activeThreats}
            </div>
          </div>
          <div className="bg-zinc-900/50 border border-zinc-900 p-3 rounded-xl">
            <div className="text-[10px] font-mono text-zinc-500">SMISHING LOGS</div>
            <div className="text-xl font-mono font-bold text-amber-400 mt-1 flex items-center gap-2">
              <Cpu className="h-4 w-4 text-amber-400" />
              {totals.compromisedSms}
            </div>
          </div>
        </div>
      </div>

      {/* Live Stream Panel (Span 1) */}
      <div className="xl:col-span-1 flex flex-col justify-between border-t xl:border-t-0 xl:border-l border-zinc-800/80 pt-6 xl:pt-0 xl:pl-6 h-full max-h-[550px]">
        <div className="mb-3">
          <h4 className="font-sans font-semibold text-sm text-zinc-200 uppercase tracking-wider flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-rose-500 animate-pulse" />
            Real-time Threat Firehose
          </h4>
          <p className="text-xs text-zinc-500 font-mono mt-1">High-frequency ingress log pipeline</p>
        </div>

        {/* Scrollable Feed Container */}
        <div 
          ref={scrollRef}
          className="flex-1 overflow-y-auto space-y-2 pr-1 custom-scrollbar min-h-[350px] max-h-[420px]"
        >
          <AnimatePresence initial={false}>
            {alerts.map((alert) => (
              <motion.div
                key={alert.id}
                initial={{ opacity: 0, x: 20 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, height: 0 }}
                className={`p-2.5 rounded-xl border font-mono text-xs transition-colors ${
                  alert.severity === 'high' 
                    ? 'bg-rose-950/20 border-rose-900/40 hover:bg-rose-950/30 text-rose-300' 
                    : alert.severity === 'medium'
                    ? 'bg-amber-950/10 border-amber-900/30 hover:bg-amber-950/20 text-amber-300'
                    : 'bg-zinc-900 border-zinc-800 hover:bg-zinc-800/80 text-zinc-400'
                }`}
              >
                <div className="flex justify-between items-center mb-1">
                  <span className="text-[10px] text-zinc-500 font-bold">{alert.timestamp}</span>
                  <span className={`px-1 rounded text-[9px] uppercase font-bold tracking-wider ${
                    alert.severity === 'high' 
                      ? 'bg-rose-500/15 text-rose-400 border border-rose-500/20' 
                      : alert.severity === 'medium'
                      ? 'bg-amber-500/15 text-amber-400 border border-amber-500/20'
                      : 'bg-zinc-800 text-zinc-400 border border-zinc-700'
                  }`}>
                    {alert.severity}
                  </span>
                </div>
                <div className="font-semibold text-zinc-200 truncate">{alert.attackType}</div>
                <div className="flex justify-between items-center mt-1.5 text-[10px] text-zinc-500">
                  <span>SRC: {alert.attackerIp}</span>
                  <span className="text-zinc-400">TGT: <b className="text-zinc-300">{alert.targetRegion}</b></span>
                </div>
              </motion.div>
            ))}
          </AnimatePresence>
        </div>

        {/* Legend */}
        <div className="mt-4 pt-3 border-t border-zinc-800/80 flex justify-between text-[10px] font-mono text-zinc-500">
          <span className="flex items-center gap-1">
            <span className="h-1.5 w-1.5 rounded-full bg-rose-500" /> Malicious Drop
          </span>
          <span className="flex items-center gap-1">
            <span className="h-1.5 w-1.5 rounded-full bg-amber-500" /> Suspicious Pivot
          </span>
          <span className="flex items-center gap-1">
            <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" /> Secure Node
          </span>
        </div>
      </div>
    </div>
  );
}
