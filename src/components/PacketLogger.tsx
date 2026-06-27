import { useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { Terminal, ChevronRight, ChevronDown, CheckCircle, AlertTriangle, AlertOctagon, Info, ShieldAlert } from 'lucide-react';
import { PacketLogItem } from '../types';

interface PacketLoggerProps {
  logs: PacketLogItem[];
  riskScore: number;
}

export default function PacketLogger({ logs, riskScore }: PacketLoggerProps) {
  const [selectedLogId, setSelectedLogId] = useState<string | null>(null);
  const [activeGroup, setActiveGroup] = useState<'all' | 'SMTP Headers' | 'DNS Records' | 'HTTP Handshake' | 'Payload Metadata'>('all');

  // Group logs
  const groups = ['all', 'SMTP Headers', 'DNS Records', 'HTTP Handshake', 'Payload Metadata'] as const;

  const filteredLogs = activeGroup === 'all' 
    ? logs 
    : logs.filter(log => log.group === activeGroup);

  const getStatusBadge = (status: PacketLogItem['status']) => {
    switch (status) {
      case 'pass':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            <CheckCircle className="h-3 w-3" /> PASS
          </span>
        );
      case 'warning':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <AlertTriangle className="h-3 w-3" /> WARN
          </span>
        );
      case 'critical':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-rose-500/10 text-rose-400 border border-rose-500/20">
            <AlertOctagon className="h-3 w-3 animate-pulse" /> CRIT
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium bg-zinc-800 text-zinc-400 border border-zinc-700">
            <Info className="h-3 w-3" /> INFO
          </span>
        );
    }
  };

  const selectedLog = logs.find(log => log.id === selectedLogId);

  return (
    <div className="bg-zinc-950 rounded-2xl border border-zinc-800/80 p-6 shadow-xl overflow-hidden font-mono relative">
      
      {/* Dynamic header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-zinc-800/80 pb-4 mb-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
            <Terminal className="h-5 w-5" />
          </div>
          <div>
            <h3 className="font-sans font-medium text-lg text-zinc-100 tracking-tight">
              Forensic Log & Packet Inspector
            </h3>
            <p className="text-zinc-500 text-xs mt-0.5">Dissect envelope records, RFC-822 protocols, and network handshake frames</p>
          </div>
        </div>

        {/* Group Filter Tabs */}
        <div className="flex flex-wrap gap-1.5 bg-zinc-900/60 border border-zinc-800/80 p-1 rounded-xl">
          {groups.map((group) => (
            <button
              key={group}
              onClick={() => {
                setActiveGroup(group);
                setSelectedLogId(null);
              }}
              className={`px-3 py-1 rounded-lg text-xs font-mono transition-all ${
                activeGroup === group
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shadow-md'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
              id={`tab-packet-${group.replace(/\s+/g, '-').toLowerCase()}`}
            >
              {group === 'all' ? 'Show All' : group}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Packet Records Table/List */}
        <div className="lg:col-span-2 space-y-1.5 max-h-[400px] overflow-y-auto pr-1">
          {filteredLogs.length === 0 ? (
            <div className="text-center py-12 text-zinc-500 text-sm">
              No packet segments generated for this query. Initiate a secure scan.
            </div>
          ) : (
            filteredLogs.map((log) => {
              const isSelected = log.id === selectedLogId;
              return (
                <div key={log.id} className="flex flex-col">
                  <button
                    onClick={() => setSelectedLogId(isSelected ? null : log.id)}
                    className={`w-full flex items-center justify-between p-3 rounded-xl border text-left transition-all group ${
                      isSelected
                        ? 'bg-zinc-900/80 border-cyan-500/40 shadow-inner'
                        : 'bg-zinc-900/40 border-zinc-900 hover:bg-zinc-900/60 hover:border-zinc-800/80'
                    }`}
                    id={`btn-packet-row-${log.id}`}
                  >
                    <div className="flex items-center gap-3 truncate">
                      <div className="text-zinc-500">
                        {isSelected ? <ChevronDown className="h-4 w-4 text-cyan-400" /> : <ChevronRight className="h-4 w-4 group-hover:text-cyan-400 transition-colors" />}
                      </div>
                      <div className="truncate">
                        <div className="text-[10px] text-zinc-500 font-bold uppercase tracking-wider">{log.group}</div>
                        <div className="text-sm font-semibold text-zinc-200 truncate mt-0.5">{log.label}</div>
                      </div>
                    </div>

                    <div className="flex items-center gap-4 shrink-0">
                      <div className="hidden sm:block text-xs font-mono text-zinc-400 truncate max-w-[120px] bg-zinc-950/80 px-2 py-1 rounded-md border border-zinc-800/40">
                        {log.value}
                      </div>
                      {getStatusBadge(log.status)}
                    </div>
                  </button>

                  {/* Mobile Value View if folded */}
                  {!isSelected && (
                    <div className="sm:hidden px-10 text-[10px] text-zinc-500 -mt-1 mb-2">
                      Val: {log.value}
                    </div>
                  )}

                  {/* Inline Expanded info for smooth drill-down on small/medium screens */}
                  <AnimatePresence>
                    {isSelected && (
                      <motion.div
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                        className="overflow-hidden lg:hidden"
                      >
                        <div className="bg-zinc-900 border-x border-b border-cyan-500/20 p-4 rounded-b-xl space-y-3">
                          <div>
                            <span className="text-zinc-500 text-[10px] font-bold block">TELEMETRY READING</span>
                            <span className="text-xs text-zinc-200 font-semibold">{log.value}</span>
                          </div>
                          <div>
                            <span className="text-zinc-500 text-[10px] font-bold block">FORENSIC SIGNIFICANCE</span>
                            <p className="text-xs text-zinc-400 mt-1 leading-relaxed">{log.description}</p>
                          </div>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })
          )}
        </div>

        {/* Drill-down Sidebar Detail View (Always displayed on large displays) */}
        <div className="lg:col-span-1 bg-zinc-900/40 rounded-xl border border-zinc-900/80 p-5 flex flex-col justify-between min-h-[300px]">
          {selectedLog ? (
            <div className="space-y-4">
              <div className="border-b border-zinc-800/80 pb-3">
                <div className="flex justify-between items-start">
                  <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded bg-zinc-800 text-zinc-400 border border-zinc-700">
                    {selectedLog.group}
                  </span>
                  {getStatusBadge(selectedLog.status)}
                </div>
                <h4 className="text-zinc-100 font-bold text-base mt-2">{selectedLog.label}</h4>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <span className="text-zinc-500 font-bold block text-[10px]">RECORD VALUE / RAW PAYLOAD</span>
                  <div className="bg-zinc-950/80 border border-zinc-800/80 p-2.5 rounded-lg text-rose-300 font-mono select-all break-all overflow-x-auto mt-1 max-h-[80px]">
                    {selectedLog.value}
                  </div>
                </div>

                <div>
                  <span className="text-zinc-500 font-bold block text-[10px]">SECURITY FORENSIC FEEDBACK</span>
                  <p className="text-zinc-400 mt-1 leading-relaxed">
                    {selectedLog.description}
                  </p>
                </div>

                <div className="bg-cyan-950/10 border border-cyan-900/20 p-3 rounded-lg flex items-start gap-2 text-cyan-400/90 text-[11px] leading-relaxed">
                  <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                  <div>
                    <span className="font-bold">Remediation Target:</span> Verify DNS and DKIM keys inside your corporate firewall. Do not trust spoofed relays.
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center text-center p-6 text-zinc-500">
              <Terminal className="h-10 w-10 text-zinc-700 mb-3 animate-pulse" />
              <h4 className="font-sans font-medium text-sm text-zinc-400 mb-1">Drill-Down Inspector</h4>
              <p className="text-xs leading-relaxed">Click any forensic log row on the left to pull up real-time packet-level descriptions and RFC security validations.</p>
            </div>
          )}

          {/* Quick Stats Summary */}
          <div className="border-t border-zinc-800/80 pt-4 mt-4 flex items-center justify-between text-[11px] text-zinc-500">
            <span>Critical Errors: {logs.filter(l => l.status === 'critical').length}</span>
            <span>Warning Pins: {logs.filter(l => l.status === 'warning').length}</span>
          </div>
        </div>

      </div>
    </div>
  );
}
