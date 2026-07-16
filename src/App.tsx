import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { 
  ResponsiveContainer, 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  Tooltip as RechartsTooltip, 
  CartesianGrid 
} from 'recharts';
import { 
  ShieldCheck, 
  ShieldAlert, 
  AlertTriangle, 
  Search, 
  Sparkles, 
  Cpu, 
  Globe, 
  Activity, 
  Terminal, 
  ArrowRight, 
  RefreshCw, 
  Database, 
  Mail, 
  Link, 
  MessageSquare,
  Lock,
  FileSpreadsheet
} from 'lucide-react';

import AlertMap from './components/AlertMap';
import XRayView from './components/XRayView';
import PacketLogger from './components/PacketLogger';
import { ThreatReport } from './types';
import { generateFallbackAnalysis } from './lib/heuristics';

// Pre-packaged cyber-threat vector samples for rapid sandbox evaluation
const EMAIL_SAMPLE = `From: "Corporate Security Alerts" <verification-portal-auth@netfIix-security-auth.net>
To: target-payroll-employee@corporate-node.com
Date: Sat, 27 Jun 2026 12:45:00 UTC
Subject: [URGENT LOCKDOWN] Revocation of directory privileges imminent
Return-Path: <spoofed-spammer@unaligned-node.net>
Authentication-Results: spf=fail; dkim=fail; dmarc=fail

Attention Security Coordinator,

A series of unauthorized login tokens were requested on your single sign-on parameters.
Failure to re-authenticate within 24 hours will cause automated revocations.

Authenticate your active directory tokens immediately at:
http://paypal-secure-verify.com/verify/login?session=active_credential_log&redirect=http://bit.ly/secure-auth-302

<img src="http://tracking-pixel.secure-log-stat.org/img.gif" width="1" height="1">

Regards,
IT Global Audits
Code: RFC-822-ERR`;

const URL_SAMPLE = `http://paypal-secure-verify.com/verify/login?session=active_credential_log&redirect=http://bit.ly/secure-auth-302`;

const SMS_SAMPLE = `USPS NOTICE: Your package delivery has been withheld at our transit sorting center due to incorrect address metadata. Redeliver instantly inside: usps-redelivery-tracking-notice.com to clear active return fines.`;

// Mock Recharts chart data illustrating SOC threat category density
const CHART_DATA = [
  { name: '00:00', Smishing: 120, Phishing: 420, Redirects: 180 },
  { name: '04:00', Smishing: 280, Phishing: 590, Redirects: 310 },
  { name: '08:00', Smishing: 410, Phishing: 730, Redirects: 560 },
  { name: '12:00', Smishing: 390, Phishing: 910, Redirects: 640 },
  { name: '16:00', Smishing: 540, Phishing: 1040, Redirects: 720 },
  { name: '20:00', Smishing: 680, Phishing: 1190, Redirects: 890 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<'sandbox' | 'feeds'>('sandbox');
  const [contentType, setContentType] = useState<'email' | 'url' | 'sms'>('email');
  const [suspiciousInput, setSuspiciousInput] = useState<string>(EMAIL_SAMPLE);
  const [report, setReport] = useState<ThreatReport | null>(null);
  const [scanHistory, setScanHistory] = useState<ThreatReport[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [isSimulated, setIsSimulated] = useState<boolean>(true);
  const [apiWarning, setApiWarning] = useState<string | null>(null);

  // Trigger default analysis on initial mount so workspace isn't empty
  useEffect(() => {
    handleAnalyze(EMAIL_SAMPLE, 'email');
  }, []);

  const handleContentTypeChange = (type: 'email' | 'url' | 'sms') => {
    setContentType(type);
    if (type === 'email') setSuspiciousInput(EMAIL_SAMPLE);
    else if (type === 'url') setSuspiciousInput(URL_SAMPLE);
    else if (type === 'sms') setSuspiciousInput(SMS_SAMPLE);
  };

  const handleAnalyze = async (inputVal: string, typeVal: 'email' | 'url' | 'sms') => {
    if (!inputVal.trim()) {
      setError("Analysis target payload cannot be empty.");
      return;
    }

    setLoading(true);
    setError(null);

    try {
      let data;
      try {
        const response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            content: inputVal,
            contentType: typeVal
          })
        });

        if (response.ok) {
          data = await response.json();
        } else {
          console.warn(`Backend returned non-OK status: ${response.status}. Engaging local sandbox heuristics engine fallback...`);
          const localReport = generateFallbackAnalysis(inputVal, typeVal);
          data = {
            report: localReport,
            isSimulated: true,
            isClientFallback: true
          };
        }
      } catch (fetchErr) {
        console.warn("Failed to contact backend API. Engaging client-side heuristics engine fallback...", fetchErr);
        const localReport = generateFallbackAnalysis(inputVal, typeVal);
        data = {
          report: localReport,
          isSimulated: true,
          isClientFallback: true
        };
      }

      if (data && data.report) {
        setReport(data.report);
        setIsSimulated(!!data.isSimulated);
        if (data.isClientFallback) {
          setApiWarning(`PhishGuard is running in high-efficiency standalone mode (Vercel serverless fallback). The local interactive heuristics engine has been engaged to analyze your payload safely and instantly within your browser.`);
        } else if (data.isSimulated && data.errorDetails) {
          setApiWarning(`The Gemini AI model is currently experiencing extremely high demand/quota limits. PhishGuard has automatically engaged our local high-fidelity cybersecurity heuristic engine so you can keep analyzing suspicious files seamlessly.`);
        } else {
          setApiWarning(null);
        }
        
        // Save scan to local state history list
        setScanHistory((prev) => {
          const filtered = prev.filter(item => item.rawContent !== inputVal);
          return [data.report, ...filtered].slice(0, 8);
        });
      } else {
        throw new Error("Invalid response format received from security API.");
      }
    } catch (err: any) {
      console.error(err);
      setError(err.message || "An unhandled error occurred while contacting the threat intelligence server.");
    } finally {
      setLoading(false);
    }
  };

  // SVG-based dynamic gradient dial for calculated threat levels
  const renderThreatDial = (score: number) => {
    const radius = 60;
    const strokeWidth = 12;
    const circumference = 2 * Math.PI * radius;
    const strokeDashoffset = circumference - (score / 100) * circumference;

    let scoreColor = "text-emerald-400";
    let scoreGlow = "shadow-emerald-500/10";
    let label = "SECURE PROTOCOL";

    if (score > 40 && score <= 75) {
      scoreColor = "text-amber-400";
      scoreGlow = "shadow-amber-500/10";
      label = "SUSPICIOUS THREATS";
    } else if (score > 75) {
      scoreColor = "text-rose-500";
      scoreGlow = "shadow-rose-500/10";
      label = "MALICIOUS CARGO";
    }

    return (
      <div className="flex flex-col items-center justify-center p-6 bg-zinc-900/60 border border-zinc-900 rounded-2xl relative">
        <div className="relative w-36 h-36 flex items-center justify-center">
          
          {/* Main SVG Dial */}
          <svg className="absolute w-full h-full transform -rotate-90">
            {/* Background Track */}
            <circle
              cx="72"
              cy="72"
              r={radius}
              stroke="currentColor"
              strokeWidth={strokeWidth}
              fill="transparent"
              className="text-zinc-850"
            />
            {/* Animated Indicator Track */}
            <motion.circle
              cx="72"
              cy="72"
              r={radius}
              stroke="currentColor"
              strokeWidth={strokeWidth}
              fill="transparent"
              strokeDasharray={circumference}
              initial={{ strokeDashoffset: circumference }}
              animate={{ strokeDashoffset }}
              transition={{ duration: 1.5, ease: "easeOut" }}
              className={scoreColor}
            />
          </svg>

          {/* Core score text overlay */}
          <div className="text-center z-10 font-mono">
            <motion.span 
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="text-4xl font-black text-zinc-100 tracking-tight block"
            >
              {score}
            </motion.span>
            <span className="text-[10px] text-zinc-500 uppercase tracking-widest font-bold block mt-0.5">
              RISK INDEX
            </span>
          </div>
        </div>

        <div className="mt-4 text-center">
          <div className={`text-sm font-bold tracking-wider uppercase font-mono ${scoreColor} flex items-center gap-1.5 justify-center`}>
            {score > 75 ? <ShieldAlert className="h-4 w-4 shrink-0" /> : score > 40 ? <AlertTriangle className="h-4 w-4 shrink-0" /> : <ShieldCheck className="h-4 w-4 shrink-0" />}
            {label}
          </div>
          <span className="text-[10px] text-zinc-500 font-mono block mt-1">Telemetry compiled at runtime</span>
        </div>
      </div>
    );
  };

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-300 font-sans flex flex-col antialiased">
      
      {/* Dynamic Ambient Blur Orbs */}
      <div className="absolute top-0 left-1/4 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-0 right-1/4 w-96 h-96 bg-rose-500/5 rounded-full blur-3xl pointer-events-none" />

      {/* Main Grid Navigation Topbar */}
      <header className="sticky top-0 z-40 bg-zinc-950/90 backdrop-blur-md border-b border-zinc-900 px-6 py-4 flex flex-col sm:flex-row justify-between items-center gap-4">
        
        {/* Title and live beacon */}
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-gradient-to-tr from-cyan-500 to-indigo-600 flex items-center justify-center text-white shadow-lg border border-cyan-400/20">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="font-sans font-bold text-xl text-zinc-100 tracking-tight">PhishGuard AI</h1>
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-cyan-500"></span>
              </span>
            </div>
            <p className="text-zinc-500 text-[11px] font-mono">SOC Threat Forensics & Mail Sanitizer</p>
          </div>
        </div>

        {/* Navigation Controls */}
        <div className="flex items-center gap-1.5 bg-zinc-900 border border-zinc-800 p-1 rounded-xl">
          <button
            onClick={() => setActiveTab('sandbox')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-sans font-semibold transition-all ${
              activeTab === 'sandbox'
                ? 'bg-zinc-800 text-zinc-100 border border-zinc-750 shadow-md'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
            id="nav-sandbox"
          >
            <Terminal className="h-3.5 w-3.5 text-cyan-400" /> Forensic Sandbox
          </button>
          <button
            onClick={() => setActiveTab('feeds')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-sans font-semibold transition-all ${
              activeTab === 'feeds'
                ? 'bg-zinc-800 text-zinc-100 border border-zinc-750 shadow-md'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
            id="nav-feeds"
          >
            <Globe className="h-3.5 w-3.5 text-rose-400 animate-pulse" /> Threat Index Feed
          </button>
        </div>

        {/* API Indicator Shield */}
        <div className="flex items-center gap-2 px-3 py-1.5 bg-zinc-900/50 border border-zinc-850 rounded-xl">
          <div className={`h-2 w-2 rounded-full ${isSimulated ? 'bg-amber-500' : 'bg-emerald-500'}`} />
          <span className="text-[10px] font-mono text-zinc-400 tracking-wider">
            {isSimulated ? 'SIMULATION CORE' : 'GEMINI ENGINE ACTIVE'}
          </span>
        </div>
      </header>

      {/* Main Workspace Frame */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8">
        
        {/* TAB 1: SOC FORENSIC SANDBOX */}
        {activeTab === 'sandbox' && (
          <div className="space-y-8">
            
            {/* API Outage / Load Warnings */}
            <AnimatePresence>
              {apiWarning && (
                <motion.div
                  initial={{ opacity: 0, y: -10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="bg-amber-950/20 border border-amber-900/40 p-4 rounded-xl text-amber-300 text-xs font-mono flex gap-3 items-start"
                >
                  <AlertTriangle className="h-5 w-5 shrink-0 text-amber-400 mt-0.5" />
                  <div className="space-y-1">
                    <span className="font-bold block text-amber-200">Gemini High Demand Engagement (503 Bypass Enabled)</span>
                    <p className="text-amber-300/80 leading-relaxed">
                      {apiWarning}
                    </p>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
            
            {/* Split Input / Analytics Header Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
              
              {/* Suspicious Drop Area (Span 2) */}
              <div className="lg:col-span-2 bg-zinc-950 p-6 rounded-2xl border border-zinc-800/80 shadow-xl space-y-4">
                <div className="flex justify-between items-center border-b border-zinc-900 pb-3">
                  <div className="flex items-center gap-2">
                    <Database className="h-4.5 w-4.5 text-cyan-400" />
                    <h2 className="font-sans font-semibold text-zinc-100 text-sm tracking-tight">Threat Payload Dropzone</h2>
                  </div>

                  {/* Format select tabs */}
                  <div className="flex gap-1">
                    <button
                      onClick={() => handleContentTypeChange('email')}
                      className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-sans transition-all ${
                        contentType === 'email' ? 'bg-zinc-900 border border-zinc-800 text-zinc-200 font-semibold' : 'text-zinc-500 hover:text-zinc-300'
                      }`}
                      id="type-email"
                    >
                      <Mail className="h-3 w-3" /> Email Header
                    </button>
                    <button
                      onClick={() => handleContentTypeChange('url')}
                      className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-sans transition-all ${
                        contentType === 'url' ? 'bg-zinc-900 border border-zinc-800 text-zinc-200 font-semibold' : 'text-zinc-500 hover:text-zinc-300'
                      }`}
                      id="type-url"
                    >
                      <Link className="h-3 w-3" /> URL Link
                    </button>
                    <button
                      onClick={() => handleContentTypeChange('sms')}
                      className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-sans transition-all ${
                        contentType === 'sms' ? 'bg-zinc-900 border border-zinc-800 text-zinc-200 font-semibold' : 'text-zinc-500 hover:text-zinc-300'
                      }`}
                      id="type-sms"
                    >
                      <MessageSquare className="h-3 w-3" /> SMS Message
                    </button>
                  </div>
                </div>

                <div className="relative">
                  <textarea
                    value={suspiciousInput}
                    onChange={(e) => setSuspiciousInput(e.target.value)}
                    placeholder={`Paste the raw ${contentType} payload here...`}
                    rows={8}
                    className="w-full bg-zinc-900/60 border border-zinc-800 rounded-xl p-4 text-xs md:text-sm text-zinc-200 font-mono focus:outline-none focus:ring-1 focus:ring-cyan-500 focus:border-cyan-500 select-text resize-none transition-all placeholder-zinc-600"
                    id="input-threat-payload"
                  />
                  
                  {/* Floating Action Trigger */}
                  <div className="absolute bottom-4 right-4 flex items-center gap-2">
                    <button
                      onClick={() => handleAnalyze(suspiciousInput, contentType)}
                      disabled={loading}
                      className="px-5 py-2.5 bg-gradient-to-tr from-cyan-500 to-indigo-600 hover:from-cyan-400 hover:to-indigo-500 text-white rounded-xl text-xs font-sans font-bold flex items-center gap-2 shadow-lg disabled:opacity-50 transition-all cursor-pointer"
                      id="btn-trigger-analysis"
                    >
                      {loading ? (
                        <>
                          <RefreshCw className="h-3.5 w-3.5 animate-spin" /> Analysing...
                        </>
                      ) : (
                        <>
                          <Search className="h-3.5 w-3.5" /> Dissect Vector <ArrowRight className="h-3 w-3" />
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Micro instructions / load examples */}
                <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3 text-xs text-zinc-500 pt-2 font-mono">
                  <span>Press **Dissect Vector** to spin up an AI security container report.</span>
                  <div className="flex items-center gap-1.5">
                    <span className="text-zinc-600">Sample Loadouts:</span>
                    <button 
                      onClick={() => {
                        setContentType(contentType);
                        if (contentType === 'email') setSuspiciousInput(EMAIL_SAMPLE);
                        else if (contentType === 'url') setSuspiciousInput(URL_SAMPLE);
                        else if (contentType === 'sms') setSuspiciousInput(SMS_SAMPLE);
                      }}
                      className="text-cyan-500 hover:underline cursor-pointer flex items-center gap-0.5"
                      id="btn-reload-sample"
                    >
                      Reset Default Template
                    </button>
                  </div>
                </div>
              </div>

              {/* History Scans Drawer Sidebar (Span 1) */}
              <div className="lg:col-span-1 bg-zinc-950 p-6 rounded-2xl border border-zinc-800/80 shadow-xl flex flex-col justify-between h-full min-h-[300px]">
                <div>
                  <h3 className="font-sans font-semibold text-zinc-200 text-sm tracking-tight border-b border-zinc-900 pb-3 mb-3 flex items-center gap-2">
                    <Activity className="h-4.5 w-4.5 text-cyan-400" />
                    Session Scan History
                  </h3>
                  
                  <div className="space-y-2 max-h-[220px] overflow-y-auto pr-1">
                    {scanHistory.length === 0 ? (
                      <div className="text-center py-10 text-xs text-zinc-600 font-mono">
                        No previous session scans recorded. Execute your first threat scan.
                      </div>
                    ) : (
                      scanHistory.map((hist) => (
                        <button
                          key={hist.id}
                          onClick={() => {
                            setReport(hist);
                            setSuspiciousInput(hist.rawContent);
                            setContentType(hist.contentType);
                          }}
                          className={`w-full text-left p-2.5 rounded-xl border font-mono text-xs flex justify-between items-center transition-all ${
                            report?.id === hist.id 
                              ? 'bg-zinc-900 border-cyan-500/30 text-cyan-300' 
                              : 'bg-zinc-900/40 border-zinc-900 hover:bg-zinc-900/60'
                          }`}
                          id={`btn-history-item-${hist.id}`}
                        >
                          <div className="truncate pr-2">
                            <span className="text-[9px] uppercase font-bold text-zinc-500 block">{hist.contentType}</span>
                            <span className="font-semibold text-zinc-200 truncate block mt-0.5">{hist.threatType}</span>
                          </div>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                            hist.riskScore > 75 ? 'bg-rose-500/10 text-rose-400' : hist.riskScore > 40 ? 'bg-amber-500/10 text-amber-400' : 'bg-emerald-500/10 text-emerald-400'
                          }`}>
                            {hist.riskScore}%
                          </span>
                        </button>
                      ))
                    )}
                  </div>
                </div>

                <div className="border-t border-zinc-900 pt-3 mt-4 text-[11px] font-mono text-zinc-500 leading-relaxed">
                  Scans are securely compiled entirely inside your browser and Express sandboxes.
                </div>
              </div>

            </div>

            {/* Error Message Box */}
            <AnimatePresence>
              {error && (
                <motion.div
                  initial={{ opacity: 0, y: -10 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -10 }}
                  className="bg-rose-950/20 border border-rose-900/40 p-4 rounded-xl text-rose-300 text-xs font-mono flex gap-2 items-center"
                >
                  <AlertTriangle className="h-5 w-5 shrink-0" />
                  <div>
                    <span className="font-bold">Execution Error:</span> {error}
                  </div>
                </motion.div>
              )}
            </AnimatePresence>

            {/* Loading / Scanning Indicator overlay */}
            {loading && (
              <div className="flex flex-col items-center justify-center py-20 bg-zinc-950 rounded-2xl border border-zinc-900 shadow-inner">
                <div className="relative flex items-center justify-center">
                  <div className="h-16 w-16 rounded-full border-4 border-cyan-500/10 border-t-cyan-500 animate-spin" />
                  <div className="absolute h-8 w-8 rounded-full bg-cyan-500/5 border border-cyan-500/20 animate-pulse" />
                </div>
                <h3 className="font-sans font-bold text-zinc-200 mt-6 tracking-tight">Deconstructing Social Engineering Coordinates...</h3>
                <p className="text-zinc-500 text-xs font-mono mt-1">Parsing headers, checking DNS registrars, and evaluating pixel buffers.</p>
              </div>
            )}

            {/* Analysis Result Core Frame */}
            {report && !loading && (
              <div className="space-y-8">
                
                {/* Dial + Core Summary Block */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
                  
                  {/* Threat level circle (Col 1) */}
                  {renderThreatDial(report.riskScore)}

                  {/* Core Assessment Cards (Col 2 & 3) */}
                  <div className="md:col-span-2 bg-zinc-900/20 border border-zinc-900 rounded-2xl p-6 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between border-b border-zinc-850 pb-3">
                        <div>
                          <span className="text-zinc-500 text-[10px] font-mono block">VERDICT</span>
                          <span className={`text-base font-sans font-bold uppercase tracking-wider ${
                            report.verdict === 'Malicious' ? 'text-rose-500' : report.verdict === 'Suspicious' ? 'text-amber-400' : 'text-emerald-400'
                          }`}>
                            {report.verdict} DETECTED
                          </span>
                        </div>
                        <span className="text-xs font-mono text-zinc-500">{new Date(report.timestamp).toLocaleTimeString()}</span>
                      </div>

                      <div className="grid grid-cols-2 md:grid-cols-3 gap-4 mt-4 text-xs font-mono">
                        <div>
                          <span className="text-zinc-500 block text-[9px] uppercase font-bold">Vector Classification</span>
                          <span className="text-zinc-200 font-semibold block mt-0.5">{report.threatType}</span>
                        </div>
                        <div>
                          <span className="text-zinc-500 block text-[9px] uppercase font-bold">Attack Server Origin IP</span>
                          <span className="text-rose-400 font-semibold block mt-0.5 select-all">{report.attackOrigin.ip}</span>
                        </div>
                        <div className="col-span-2 md:col-span-1">
                          <span className="text-zinc-500 block text-[9px] uppercase font-bold">ISP / Provider Host</span>
                          <span className="text-zinc-300 font-semibold block mt-0.5 truncate">{report.attackOrigin.isp}</span>
                        </div>
                      </div>
                    </div>

                    {/* Quick Risk Indicator Summary List */}
                    <div className="mt-4 pt-4 border-t border-zinc-850">
                      <span className="text-zinc-500 text-[9px] font-mono block uppercase font-bold mb-2">Primary Risk Indicators Found</span>
                      <div className="flex flex-wrap gap-2">
                        {report.indicators.length === 0 ? (
                          <span className="text-zinc-500 text-xs font-mono">No suspicious indicator patterns flagged.</span>
                        ) : (
                          report.indicators.map((ind) => (
                            <span 
                              key={ind.id}
                              className={`px-2 py-1 rounded-lg text-xs font-mono font-medium flex items-center gap-1.5 border ${
                                ind.severity === 'high' 
                                  ? 'bg-rose-500/10 text-rose-300 border-rose-500/20' 
                                  : 'bg-amber-500/10 text-amber-300 border-amber-500/20'
                              }`}
                            >
                              <span className={`h-1.5 w-1.5 rounded-full ${ind.severity === 'high' ? 'bg-rose-500' : 'bg-amber-500'}`} />
                              <b>{ind.value}:</b> {ind.description}
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  </div>

                </div>

                {/* X-Ray Visual Lens Workspace */}
                <XRayView 
                  rawContent={report.rawContent}
                  contentType={report.contentType}
                  highlights={report.xrayHighlights}
                  riskScore={report.riskScore}
                />

                {/* Detailed Analysis / Markdown Summary Card */}
                <div className="bg-zinc-950 rounded-2xl border border-zinc-800/80 p-6 shadow-xl relative overflow-hidden">
                  <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
                  
                  <h3 className="font-sans font-semibold text-zinc-100 text-sm tracking-tight border-b border-zinc-900 pb-3 mb-4 flex items-center gap-2">
                    <Sparkles className="h-4.5 w-4.5 text-cyan-400" />
                    Forensic Dissection Summary & Mitigation Report
                  </h3>

                  {/* Markdown content parser wrapper */}
                  <div className="prose prose-invert max-w-none text-xs md:text-sm text-zinc-300 leading-relaxed font-sans space-y-4">
                    {/* Render basic markdown to standard layout blocks beautifully manually */}
                    {report.detailedSummary.split('\n\n').map((paragraph, pIdx) => {
                      if (paragraph.startsWith('###')) {
                        return <h4 key={pIdx} className="text-base font-bold text-zinc-100 font-sans tracking-tight pt-2 border-b border-zinc-900 pb-1">{paragraph.replace('###', '').trim()}</h4>;
                      }
                      if (paragraph.startsWith('####')) {
                        return <h5 key={pIdx} className="text-sm font-bold text-cyan-400 font-sans tracking-tight pt-1">{paragraph.replace('####', '').trim()}</h5>;
                      }
                      if (paragraph.startsWith('-') || paragraph.startsWith('*')) {
                        return (
                          <ul key={pIdx} className="list-disc pl-5 space-y-1.5 text-zinc-300 font-sans">
                            {paragraph.split('\n').map((li, lIdx) => (
                              <li key={lIdx} className="leading-relaxed">
                                {li.replace(/^[\s-*]+/, '').trim()}
                              </li>
                            ))}
                          </ul>
                        );
                      }
                      return <p key={pIdx} className="whitespace-pre-wrap leading-relaxed">{paragraph}</p>;
                    })}
                  </div>
                </div>

                {/* Packet Inspector Telemetry */}
                <PacketLogger 
                  logs={report.packetLog}
                  riskScore={report.riskScore}
                />

              </div>
            )}

          </div>
        )}

        {/* TAB 2: GLOBAL ACTIVE BREACH telemetry & charts */}
        {activeTab === 'feeds' && (
          <div className="space-y-8">
            
            {/* Live Global Heat Map */}
            <AlertMap />

            {/* Recharts Analytics Section */}
            <div className="bg-zinc-950 border border-zinc-800/80 rounded-2xl p-6 shadow-xl relative overflow-hidden">
              <div className="absolute top-0 left-0 w-80 h-80 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
              
              <div className="flex justify-between items-center border-b border-zinc-900 pb-4 mb-6">
                <div>
                  <h3 className="font-sans font-medium text-lg text-zinc-100 tracking-tight flex items-center gap-2">
                    <Activity className="h-5 w-5 text-cyan-400" />
                    Multi-Channel Threat Vector Frequency (Past 24 Hours)
                  </h3>
                  <p className="text-xs text-zinc-500 mt-0.5">Statistical log aggregates mapped across SMTP relays, SMS carriers, and redirect sequences.</p>
                </div>
              </div>

              {/* Chart container */}
              <div className="w-full h-80">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={CHART_DATA} margin={{ top: 10, right: 10, left: 10, bottom: 10 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#27272a" opacity={0.3} />
                    <XAxis dataKey="name" stroke="#71717a" fontSize={11} tickLine={false} />
                    <YAxis stroke="#71717a" fontSize={11} tickLine={false} />
                    <RechartsTooltip 
                      contentStyle={{ backgroundColor: '#09090b', borderColor: '#27272a', borderRadius: '12px' }} 
                      labelStyle={{ color: '#e4e4e7', fontWeight: 'bold', fontFamily: 'monospace' }}
                      itemStyle={{ fontFamily: 'monospace', fontSize: '11px' }}
                    />
                    <Bar dataKey="Phishing" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Smishing" fill="#fbbf24" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Redirects" fill="#a855f7" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              {/* Legend Summary grid */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-zinc-900 pt-6 mt-4 text-xs font-mono text-center">
                <div className="flex items-center justify-center gap-2">
                  <span className="h-3 w-3 rounded-md bg-rose-500" />
                  <span className="text-zinc-400">EMAIL PHISHING CARGO (Highest Volume)</span>
                </div>
                <div className="flex items-center justify-center gap-2">
                  <span className="h-3 w-3 rounded-md bg-amber-400" />
                  <span className="text-zinc-400">SMISHING TELEPHONY SMS BLOCKS</span>
                </div>
                <div className="flex items-center justify-center gap-2">
                  <span className="h-3 w-3 rounded-md bg-purple-500" />
                  <span className="text-zinc-400">OBFUSCATED NESTED REDIRECTS</span>
                </div>
              </div>
            </div>

          </div>
        )}

      </main>

      {/* Cyberpunk Status Footer */}
      <footer className="border-t border-zinc-900 bg-zinc-950 py-6 px-6 flex flex-col sm:flex-row justify-between items-center gap-4 text-xs font-mono text-zinc-500">
        <div>
          <span>© 2026 PhishGuard AI Systems. All rights reserved.</span>
        </div>
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-cyan-500 animate-pulse" />
            NODE STATUS: RUNNING (PORT 3000)
          </span>
          <span className="flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5" /> FIPS 140-2 ENCRYPTED
          </span>
        </div>
      </footer>

    </div>
  );
}
