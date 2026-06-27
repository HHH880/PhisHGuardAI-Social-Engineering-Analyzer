import React, { useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { Eye, Code, Flame, HelpCircle, AlertTriangle, ShieldCheck, MapPin, Sparkles } from 'lucide-react';
import { XRayHighlight } from '../types';

interface XRayViewProps {
  rawContent: string;
  contentType: 'email' | 'url' | 'sms';
  highlights: XRayHighlight[];
  riskScore: number;
}

export default function XRayView({ rawContent, contentType, highlights, riskScore }: XRayViewProps) {
  const [activeTab, setActiveTab] = useState<'raw' | 'xray' | 'preview'>('xray');
  const [selectedHighlightId, setSelectedHighlightId] = useState<string | null>(null);

  // Helper to split text by highlight matches and render them as inline interactive elements
  const renderXRayContent = () => {
    if (!highlights || highlights.length === 0) {
      return (
        <div className="text-zinc-400 leading-relaxed whitespace-pre-wrap font-mono p-4">
          {rawContent}
        </div>
      );
    }

    // A simple, bulletproof substring replacement that handles formatting safely in React
    // We search the targets inside rawContent and build structured segments
    let segments: { text: string; highlight?: XRayHighlight }[] = [];
    
    // Find positions of all highlights
    let matches: { start: number; end: number; highlight: XRayHighlight }[] = [];
    
    highlights.forEach((hl) => {
      const idx = rawContent.indexOf(hl.target);
      if (idx !== -1) {
        matches.push({
          start: idx,
          end: idx + hl.target.length,
          highlight: hl
        });
      }
    });

    // Sort matches by start index
    matches.sort((a, b) => a.start - b.start);

    // Filter out overlapping matches
    let nonOverlappingMatches: typeof matches = [];
    let lastEnd = 0;
    matches.forEach((m) => {
      if (m.start >= lastEnd) {
        nonOverlappingMatches.push(m);
        lastEnd = m.end;
      }
    });

    // Build segments
    let currentIndex = 0;
    nonOverlappingMatches.forEach((match) => {
      // Add text before match
      if (match.start > currentIndex) {
        segments.push({
          text: rawContent.substring(currentIndex, match.start)
        });
      }
      // Add highlighted text
      segments.push({
        text: rawContent.substring(match.start, match.end),
        highlight: match.highlight
      });
      currentIndex = match.end;
    });

    // Add remaining text
    if (currentIndex < rawContent.length) {
      segments.push({
        text: rawContent.substring(currentIndex)
      });
    }

    if (segments.length === 0) {
      return <span className="whitespace-pre-wrap break-all">{rawContent}</span>;
    }

    return (
      <div className="font-mono text-xs md:text-sm leading-relaxed whitespace-pre-wrap break-all p-4 select-text">
        {segments.map((seg, i) => {
          if (!seg.highlight) {
            return <span key={i} className="text-zinc-400">{seg.text}</span>;
          }

          const hl = seg.highlight;
          const isSelected = selectedHighlightId === hl.id;
          
          let colorClass = "bg-rose-500/20 text-rose-300 border-rose-500/50 hover:bg-rose-500/30";
          if (hl.category === 'tracking_pixel') colorClass = "bg-amber-500/20 text-amber-300 border-amber-500/50 hover:bg-amber-500/30";
          if (hl.category === 'hidden_redirect') colorClass = "bg-purple-500/20 text-purple-300 border-purple-500/50 hover:bg-purple-500/30";

          return (
            <span key={i} className="relative inline">
              <button
                onClick={() => setSelectedHighlightId(isSelected ? null : hl.id)}
                className={`px-1 rounded border cursor-help transition-all duration-200 font-bold ${colorClass} ${
                  isSelected ? 'ring-2 ring-cyan-400 ring-offset-2 ring-offset-zinc-950 scale-105' : ''
                }`}
                title="Click for Deep Analysis"
                id={`btn-xray-highlight-${hl.id}`}
              >
                {seg.text}
              </button>

              {/* Popover detailed tooltip */}
              <AnimatePresence>
                {isSelected && (
                  <motion.div
                    initial={{ opacity: 0, y: 10, scale: 0.95 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: 10, scale: 0.95 }}
                    className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 w-72 bg-zinc-950 border border-zinc-800 p-4 rounded-xl shadow-2xl z-50 text-left font-sans normal-case"
                  >
                    <div className="flex items-center gap-1.5 mb-1.5 text-xs font-bold font-mono tracking-wider">
                      {hl.category === 'typosquatting' && (
                        <span className="text-rose-400 flex items-center gap-1">
                          <AlertTriangle className="h-3.5 w-3.5" /> LOOKALIKE DOMAIN
                        </span>
                      )}
                      {hl.category === 'tracking_pixel' && (
                        <span className="text-amber-400 flex items-center gap-1">
                          <Eye className="h-3.5 w-3.5" /> TRACKING BEACON
                        </span>
                      )}
                      {hl.category === 'hidden_redirect' && (
                        <span className="text-purple-400 flex items-center gap-1">
                          <Flame className="h-3.5 w-3.5" /> OBFUSCATED REDIRECT
                        </span>
                      )}
                      {hl.category === 'other' && (
                        <span className="text-cyan-400 flex items-center gap-1">
                          <HelpCircle className="h-3.5 w-3.5" /> ANOMALY DETECTED
                        </span>
                      )}
                    </div>

                    <div className="text-xs text-zinc-100 font-mono font-semibold break-all bg-zinc-900 border border-zinc-800 p-1.5 rounded mb-2 max-h-[60px] overflow-y-auto">
                      {hl.target}
                    </div>

                    <p className="text-xs text-zinc-300 leading-relaxed mb-3">
                      {hl.analysis}
                    </p>

                    <div className="flex justify-between items-center text-[10px] font-mono text-zinc-500 border-t border-zinc-900 pt-2">
                      <span>Click highlight to close</span>
                      <span className="text-cyan-400 font-bold flex items-center gap-1">
                        <Sparkles className="h-3 w-3" /> PHISHGUARD AI
                      </span>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </span>
          );
        })}
      </div>
    );
  };

  // Helper to generate a visual mockup in Sandboxed Preview
  const renderPreviewContent = () => {
    if (contentType === 'url') {
      return (
        <div className="p-6 text-center space-y-4">
          <div className="bg-zinc-900 border border-zinc-800 p-3 rounded-lg max-w-lg mx-auto flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse shrink-0" />
            <span className="text-xs font-mono text-zinc-400 truncate break-all">{rawContent}</span>
          </div>
          <div className="border border-zinc-900 p-8 rounded-2xl bg-zinc-950 max-w-md mx-auto">
            <AlertTriangle className="h-12 w-12 text-rose-500 mx-auto mb-3 animate-bounce" />
            <h4 className="font-sans font-bold text-zinc-100">Sandbox Safety Intercept</h4>
            <p className="text-zinc-400 text-xs mt-2 leading-relaxed">
              This URL destination contains typo-squatted identifiers targeting corporate credential structures. Loading has been sandboxed to protect session tokens.
            </p>
          </div>
        </div>
      );
    }

    if (contentType === 'sms') {
      return (
        <div className="max-w-xs mx-auto bg-zinc-900 rounded-3xl border border-zinc-800 p-4 shadow-2xl relative">
          <div className="h-6 w-24 bg-zinc-950 rounded-full mx-auto mb-6 flex items-center justify-center border border-zinc-800/60">
            <div className="h-1.5 w-1.5 rounded-full bg-zinc-800" />
          </div>
          <div className="text-center text-[10px] font-mono text-zinc-500 mb-4">Text Message • Today</div>
          <div className="bg-zinc-950 border border-zinc-850 p-3.5 rounded-2xl text-xs text-zinc-200 leading-relaxed space-y-3 shadow-md">
            <div>{rawContent}</div>
            <div className="border-t border-zinc-900 pt-2 flex items-center gap-1.5 text-[9px] font-bold text-rose-400 uppercase font-mono tracking-wider">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" /> SMS Spreading Spoof Vector
            </div>
          </div>
        </div>
      );
    }

    // Email Preview Render
    return (
      <div className="border border-zinc-900 rounded-2xl overflow-hidden bg-zinc-950 max-w-2xl mx-auto shadow-lg text-left font-sans text-sm">
        <div className="bg-zinc-900 p-4 border-b border-zinc-850 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-zinc-500">Security Verdict:</span>
            {riskScore > 75 ? (
              <span className="text-rose-400 font-bold flex items-center gap-1">
                <AlertTriangle className="h-3 w-3" /> High Risk Payload
              </span>
            ) : (
              <span className="text-emerald-400 font-bold flex items-center gap-1">
                <ShieldCheck className="h-3 w-3" /> Fully Clean Code
              </span>
            )}
          </div>
          <div className="text-zinc-200">
            <span className="text-zinc-500 text-xs font-mono mr-2">From:</span> Executive Security Verification &lt;auth-service@unaligned-verify.org&gt;
          </div>
          <div className="text-zinc-200">
            <span className="text-zinc-500 text-xs font-mono mr-2">Subject:</span> [URGENT] Verify corporate credential parameters instantly
          </div>
        </div>
        <div className="p-6 text-zinc-300 space-y-4">
          <p className="font-semibold text-zinc-100">Attention Employee,</p>
          <p className="leading-relaxed">
            A login attempt from a secure foreign coordinates IP was locked down. Please click the link below to verify your corporate active credentials and maintain system integrity.
          </p>
          <div className="p-3 bg-zinc-900/50 border border-zinc-900 rounded-lg text-center">
            <button className="px-5 py-2.5 bg-rose-600 hover:bg-rose-500 text-white rounded-xl text-xs font-semibold tracking-wider font-mono shadow-md">
              SECURE LOG PORTAL
            </button>
          </div>
          <div className="text-[10px] text-zinc-600 font-mono text-center">
            Powered by unaligned security protocols. Message ID: rfc-94103.
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="bg-zinc-950 rounded-2xl border border-zinc-800/80 p-6 shadow-xl relative overflow-hidden">
      
      {/* Decorative radar lines */}
      <div className="absolute top-0 left-0 w-full h-[2px] bg-gradient-to-r from-transparent via-cyan-500/40 to-transparent animate-pulse" />

      {/* Title block */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-b border-zinc-800/80 pb-4 mb-4">
        <div>
          <h3 className="font-sans font-medium text-lg text-zinc-100 tracking-tight flex items-center gap-2">
            Workspace Sandbox Viewport
            <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] font-mono text-cyan-400 uppercase">
              {contentType} Scan
            </span>
          </h3>
          <p className="text-zinc-500 text-xs mt-0.5 font-sans">Hover and click highlighted neon nodes to dissect hidden trackers and redirects.</p>
        </div>

        {/* View Selection Tabs */}
        <div className="flex items-center gap-1 bg-zinc-900 border border-zinc-800 p-1 rounded-xl shrink-0 self-end sm:self-auto">
          <button
            onClick={() => setActiveTab('xray')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-sans font-medium transition-all ${
              activeTab === 'xray'
                ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
            id="tab-xray-lens"
          >
            <Sparkles className="h-3.5 w-3.5" /> AI X-Ray Lens
          </button>
          <button
            onClick={() => setActiveTab('preview')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-sans font-medium transition-all ${
              activeTab === 'preview'
                ? 'bg-zinc-800 text-zinc-200 border border-zinc-700'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
            id="tab-xray-preview"
          >
            <Eye className="h-3.5 w-3.5" /> Layout Preview
          </button>
          <button
            onClick={() => setActiveTab('raw')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-sans font-medium transition-all ${
              activeTab === 'raw'
                ? 'bg-zinc-800 text-zinc-200 border border-zinc-700'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
            id="tab-xray-raw"
          >
            <Code className="h-3.5 w-3.5" /> Plain Source
          </button>
        </div>
      </div>

      {/* Main viewport area */}
      <div className="bg-zinc-900/40 border border-zinc-900 rounded-xl overflow-hidden min-h-[250px] relative">
        {activeTab === 'raw' && (
          <div className="p-4 overflow-x-auto select-all selection:bg-cyan-500/30 selection:text-cyan-200 font-mono text-xs md:text-sm text-zinc-400 leading-relaxed max-h-[450px] whitespace-pre-wrap">
            {rawContent}
          </div>
        )}

        {activeTab === 'xray' && (
          <div className="relative max-h-[450px] overflow-y-auto">
            {renderXRayContent()}
          </div>
        )}

        {activeTab === 'preview' && (
          <div className="p-4 overflow-y-auto max-h-[450px]">
            {renderPreviewContent()}
          </div>
        )}
      </div>

      {/* Highlights Sidebar legend */}
      {highlights.length > 0 && activeTab === 'xray' && (
        <div className="mt-4 pt-4 border-t border-zinc-800/80">
          <h4 className="font-sans font-semibold text-xs text-zinc-400 uppercase tracking-wider mb-2.5">
            Discovered Vulnerability Vectors ({highlights.length})
          </h4>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {highlights.map((hl) => (
              <button
                key={hl.id}
                onClick={() => setSelectedHighlightId(selectedHighlightId === hl.id ? null : hl.id)}
                className={`p-3 rounded-xl border text-left transition-all ${
                  selectedHighlightId === hl.id 
                    ? 'bg-cyan-950/20 border-cyan-500/40 shadow-md ring-1 ring-cyan-500/20' 
                    : 'bg-zinc-900/60 border-zinc-900 hover:bg-zinc-900'
                }`}
                id={`btn-xray-legend-${hl.id}`}
              >
                <div className="flex items-center gap-2 mb-1.5 text-[10px] font-mono font-bold tracking-wider">
                  <span className={`h-2 w-2 rounded-full ${
                    hl.category === 'typosquatting' ? 'bg-rose-500' :
                    hl.category === 'tracking_pixel' ? 'bg-amber-500' : 'bg-purple-500'
                  }`} />
                  <span className="uppercase text-zinc-300">{hl.category.replace('_', ' ')}</span>
                </div>
                <div className="text-xs text-zinc-100 font-mono font-semibold truncate mb-1">{hl.target}</div>
                <p className="text-[11px] text-zinc-400 line-clamp-2">{hl.analysis}</p>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
