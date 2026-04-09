/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect, useRef, FormEvent, ReactNode } from 'react';
import { 
  Shield, 
  Search, 
  BookOpen, 
  AlertTriangle, 
  History, 
  ChevronRight, 
  CheckCircle2, 
  AlertCircle, 
  ExternalLink, 
  MessageSquare, 
  Briefcase, 
  PhoneCall,
  ArrowRight,
  RefreshCw,
  Flag,
  Info,
  Lock
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import { GoogleGenAI } from "@google/genai";

// Types
interface ScanResult {
  trust_score: number;
  verdict: string;
  flags: string[];
  scam_type: string;
  recommended_action: string;
  timestamp: number;
  message: string;
}

interface HistoryItem extends ScanResult {
  id: string;
}

interface ScamType {
  id: string;
  name: string;
  description: string;
  signs: string[];
  action: string;
}

const SCAM_TYPES: ScamType[] = [
  {
    id: 'bvn',
    name: 'BVN / Banking Impersonation',
    description: 'Scammers pretend to be from your bank or the Central Bank, claiming your account is blocked or needs verification.',
    signs: ['Urgent threats of account freezing', 'Requests for full BVN or PIN', 'Messages from unofficial phone numbers'],
    action: 'Never share your PIN or BVN via text. Visit your bank branch in person.'
  },
  {
    id: 'job',
    name: 'Fake Job Listings',
    description: 'High-paying jobs that require an upfront "processing fee", "training fee", or "laptop fee".',
    signs: ['Salary is too high for the role', 'Request for payment before starting', 'Interviews held only on WhatsApp/Telegram'],
    action: 'Real companies never ask for money to give you a job. Research the company thoroughly.'
  },
  {
    id: 'phishing',
    name: 'JAMB / NYSC Portal Phishing',
    description: 'Fake websites designed to look like government portals to steal student or corps member login details.',
    signs: ['Slightly misspelled URLs (e.g., jamb-gov.ng)', 'Requests for login details via WhatsApp', 'Promises of "upgrading" results'],
    action: 'Only use official .gov.ng websites. Never pay anyone to upgrade your scores.'
  },
  {
    id: 'deepfake',
    name: 'Deepfake Voice / Money Requests',
    description: 'AI-generated voice notes that sound like a family member or boss asking for urgent money.',
    signs: ['Unexpected urgent request for money', 'Voice sounds slightly robotic or "off"', 'Request to send to an unknown account'],
    action: 'Call the person back on their known number to verify. Ask a "secret" question only they would know.'
  },
  {
    id: 'romance',
    name: 'Romance Fraud',
    description: 'Scammers build a relationship over weeks, then suddenly have a "medical emergency" or "customs issue" requiring money.',
    signs: ['Person refuses to video call', 'Relationship moves very fast', 'Constant requests for small then large sums of money'],
    action: 'Never send money to someone you have not met in person.'
  },
  {
    id: 'otp',
    name: 'OTP Harvesting',
    description: 'Scammers call you pretending to be customer service and ask for the code just sent to your phone.',
    signs: ["Someone calling to \"help\" you with a problem you didn't report", "Direct request for a 6-digit code"],
    action: 'Never share your OTP with anyone. Banks will never ask for it.'
  }
];

const DEMO_MESSAGE = "Dear customer, your BVN has been flagged for suspicious activity. To avoid a 48-hour account freeze, transfer ₦5,000 verification fee to 0123456789 (GTBank) immediately. Call 08012345678 for assistance. This is urgent.";

export default function App() {
  const [activeTab, setActiveTab] = useState<'scan' | 'scams' | 'report' | 'history'>('scan');
  const [scanSubTab, setScanSubTab] = useState<'text' | 'job' | 'call'>('text');
  const [apiKey, setApiKey] = useState(localStorage.getItem('trustscan_api_key') || '');
  const [message, setMessage] = useState(DEMO_MESSAGE);
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [reportForm, setReportForm] = useState({ type: '', platform: '', description: '' });
  const [reportSuccess, setReportSuccess] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Load history on mount
  useEffect(() => {
    const savedHistory = localStorage.getItem('trustscan_history');
    if (savedHistory) {
      try {
        setHistory(JSON.parse(savedHistory));
      } catch (e) {
        console.error("Failed to parse history", e);
      }
    }
  }, []);

  // Save API key to localStorage
  useEffect(() => {
    localStorage.setItem('trustscan_api_key', apiKey);
  }, [apiKey]);

  // Save history to localStorage
  useEffect(() => {
    localStorage.setItem('trustscan_history', JSON.stringify(history));
  }, [history]);

  const handleScan = async () => {
    if (!apiKey) {
      setError("Please enter your Gemini API key at the top.");
      return;
    }
    if (!message.trim()) {
      setError("Please enter a message to scan.");
      return;
    }

    setIsScanning(true);
    setError(null);
    setResult(null);

    try {
      const ai = new GoogleGenAI({ apiKey });
      const systemInstruction = `
You are a scam detection AI assistant. A user has submitted the following message for analysis. Your job is to determine whether it is a scam.

Analyze the message for:
- Urgency and pressure tactics
- Impersonation of banks, government agencies, or trusted organizations
- Requests for money, OTPs, or personal information
- Suspicious links or shortened URLs
- Grammar and phrasing patterns common in Nigerian/West African fraud
- Too-good-to-be-true offers (job listings, prizes, windfalls)

Respond ONLY with a valid JSON object in this exact format (no markdown, no preamble):
{
  "trust_score": <integer 0–100, where 0 = definite scam, 100 = fully trustworthy>,
  "verdict": "<one sentence plain-language verdict>",
  "flags": [
    "<flag 1 — specific red flag found in the message>",
    "<flag 2>",
    "<flag 3>"
  ],
  "scam_type": "<detected scam type or 'Unknown'>",
  "recommended_action": "<one clear sentence on what the user should do>"
}
`;

      const response = await ai.models.generateContent({
        model: "gemini-2.0-flash",
        contents: `${systemInstruction}\n\nMessage to analyze:\n"${message}"`,
      });

      const text = response.text;
      if (!text) throw new Error("Empty response from AI");

      // Clean the response in case it contains markdown code blocks
      const cleanedText = text.replace(/```json\n?/, '').replace(/\n?```/, '').trim();
      const parsedResult = JSON.parse(cleanedText) as ScanResult;
      
      const resultWithTimestamp = {
        ...parsedResult,
        timestamp: Date.now(),
        message: message
      };

      setResult(resultWithTimestamp);
      
      // Add to history
      const newHistoryItem: HistoryItem = {
        ...resultWithTimestamp,
        id: Math.random().toString(36).substring(7)
      };
      setHistory(prev => [newHistoryItem, ...prev].slice(0, 5));

    } catch (err: any) {
      console.error("Scan failed", err);
      setError(err.message || "Failed to scan message. Please check your API key and connection.");
    } finally {
      setIsScanning(false);
    }
  };

  const handleReportSubmit = (e: FormEvent) => {
    e.preventDefault();
    setReportSuccess(true);
    setTimeout(() => {
      setReportSuccess(false);
      setReportForm({ type: '', platform: '', description: '' });
      setActiveTab('scan');
    }, 3000);
  };

  const getScoreColor = (score: number) => {
    if (score <= 30) return 'bg-red-100 text-red-700 border-red-200';
    if (score <= 60) return 'bg-amber-100 text-amber-700 border-amber-200';
    return 'bg-green-100 text-green-700 border-green-200';
  };

  const getScoreBadge = (score: number) => {
    if (score <= 30) return 'High scam risk';
    if (score <= 60) return 'Suspicious — proceed with caution';
    return 'Looks safe';
  };

  return (
    <div className="min-h-screen bg-gray-50 font-sans text-gray-900 flex flex-col items-center">
      {/* Header */}
      <header className="w-full bg-[#1A1A2E] text-white py-4 px-6 flex flex-col items-center sticky top-0 z-50 shadow-lg">
        <div className="w-full max-w-[480px] flex justify-between items-center mb-3">
          <div className="flex items-center gap-1 text-xl font-bold tracking-tight">
            TrustScan<span className="text-[#4ECDC4] text-3xl leading-none">.</span>
          </div>
          <div className="flex items-center gap-2 bg-white/10 px-3 py-1.5 rounded-full border border-white/20">
            <Lock className="w-3.5 h-3.5 text-[#4ECDC4]" />
            <input 
              type="password" 
              placeholder="Gemini API Key" 
              className="bg-transparent border-none outline-none text-xs w-24 placeholder:text-white/40"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="w-full max-w-[480px] flex-1 pb-24 px-4 pt-6">
        <AnimatePresence mode="wait">
          {/* Tab 1: Scan */}
          {activeTab === 'scan' && (
            <motion.div 
              key="scan"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="space-y-6"
            >
              {!result ? (
                <div className="bg-white rounded-2xl p-6 shadow-sm border border-gray-100">
                  <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
                    <Search className="w-5 h-5 text-[#1A1A2E]" />
                    Scan Message
                  </h2>
                  
                  {/* Sub-tabs */}
                  <div className="flex gap-2 mb-4 bg-gray-100 p-1 rounded-lg">
                    {(['text', 'job', 'call'] as const).map((tab) => (
                      <button
                        key={tab}
                        onClick={() => setScanSubTab(tab)}
                        className={`flex-1 py-2 text-xs font-medium rounded-md transition-all ${
                          scanSubTab === tab 
                            ? 'bg-white text-[#1A1A2E] shadow-sm' 
                            : 'text-gray-500 hover:text-gray-700'
                        }`}
                      >
                        {tab === 'text' ? 'Text / Link' : tab === 'job' ? 'Job Listing' : 'Call Transcript'}
                      </button>
                    ))}
                  </div>

                  <textarea
                    className="w-full h-40 p-4 bg-gray-50 border border-gray-200 rounded-xl focus:ring-2 focus:ring-[#4ECDC4] focus:border-transparent outline-none transition-all resize-none text-sm leading-relaxed"
                    placeholder={
                      scanSubTab === 'text' 
                        ? "Paste SMS, WhatsApp message or link here..." 
                        : scanSubTab === 'job'
                        ? "Paste job description or offer details..."
                        : "Paste call transcript or voice note text..."
                    }
                    value={message}
                    onChange={(e) => setMessage(e.target.value)}
                  />

                  {error && (
                    <div className="mt-4 p-3 bg-red-50 border border-red-100 text-red-600 text-xs rounded-lg flex items-start gap-2">
                      <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                      {error}
                    </div>
                  )}

                  <button
                    onClick={handleScan}
                    disabled={isScanning}
                    className="w-full mt-6 bg-[#1A1A2E] text-white py-4 rounded-xl font-semibold flex items-center justify-center gap-2 hover:bg-[#2A2A4E] active:scale-[0.98] transition-all disabled:opacity-70"
                  >
                    {isScanning ? (
                      <>
                        <RefreshCw className="w-5 h-5 animate-spin" />
                        Scanning...
                      </>
                    ) : (
                      <>
                        <Shield className="w-5 h-5" />
                        Scan Now
                      </>
                    )}
                  </button>
                </div>
              ) : (
                <motion.div 
                  initial={{ opacity: 0, scale: 0.95 }}
                  animate={{ opacity: 1, scale: 1 }}
                  className="bg-white rounded-2xl overflow-hidden shadow-md border border-gray-100"
                >
                  {/* Result Card Header */}
                  <div className={`p-8 text-center border-b ${getScoreColor(result.trust_score)}`}>
                    <div className="text-5xl font-bold mb-2">{result.trust_score}</div>
                    <div className="text-xs uppercase tracking-widest font-bold opacity-80 mb-4">Trust Score</div>
                    <div className="inline-block px-4 py-1.5 rounded-full bg-white/50 text-sm font-bold border border-current/20">
                      {getScoreBadge(result.trust_score)}
                    </div>
                  </div>

                  {/* Result Body */}
                  <div className="p-6 space-y-6">
                    <div>
                      <h3 className="text-xs font-bold text-gray-400 uppercase tracking-wider mb-2">Verdict</h3>
                      <p className="text-gray-800 font-medium leading-relaxed">{result.verdict}</p>
                    </div>

                    <div className="flex items-center gap-3 p-3 bg-gray-50 rounded-xl border border-gray-100">
                      <div className="bg-[#1A1A2E] p-2 rounded-lg">
                        <AlertTriangle className="w-4 h-4 text-[#4ECDC4]" />
                      </div>
                      <div>
                        <h3 className="text-[10px] font-bold text-gray-400 uppercase">Scam Type</h3>
                        <p className="text-sm font-semibold text-gray-700">{result.scam_type}</p>
                      </div>
                    </div>

                    <div>
                      <h3 className="text-xs font-bold text-gray-400 uppercase tracking-wider mb-3">Red Flags Detected</h3>
                      <ul className="space-y-3">
                        {result.flags.map((flag, i) => (
                          <li key={i} className="flex items-start gap-3 text-sm text-gray-600">
                            <AlertCircle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                            {flag}
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="p-4 bg-[#1A1A2E]/5 border-l-4 border-[#1A1A2E] rounded-r-xl">
                      <h3 className="text-xs font-bold text-[#1A1A2E] uppercase mb-1">Recommended Action</h3>
                      <p className="text-sm text-gray-700 leading-relaxed">{result.recommended_action}</p>
                    </div>

                    <div className="flex gap-3 pt-4">
                      <button 
                        onClick={() => setResult(null)}
                        className="flex-1 py-3 border border-gray-200 text-gray-600 rounded-xl font-semibold text-sm hover:bg-gray-50 transition-all"
                      >
                        Scan another
                      </button>
                      <button 
                        onClick={() => {
                          setReportForm(prev => ({ ...prev, type: result.scam_type }));
                          setActiveTab('report');
                        }}
                        className="flex-1 py-3 bg-red-50 text-red-600 rounded-xl font-semibold text-sm hover:bg-red-100 transition-all flex items-center justify-center gap-2"
                      >
                        <Flag className="w-4 h-4" />
                        Report this
                      </button>
                    </div>
                  </div>
                </motion.div>
              )}
            </motion.div>
          )}

          {/* Tab 2: Scam Types */}
          {activeTab === 'scams' && (
            <motion.div 
              key="scams"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="space-y-4"
            >
              <h2 className="text-xl font-bold mb-6 flex items-center gap-2">
                <BookOpen className="w-6 h-6 text-[#1A1A2E]" />
                Common Scams
              </h2>
              {SCAM_TYPES.map((scam) => (
                <div key={scam.id} className="bg-white p-5 rounded-2xl shadow-sm border border-gray-100">
                  <h3 className="font-bold text-[#1A1A2E] mb-2">{scam.name}</h3>
                  <p className="text-sm text-gray-600 mb-4 leading-relaxed">{scam.description}</p>
                  
                  <div className="space-y-2 mb-4">
                    <h4 className="text-[10px] font-bold text-gray-400 uppercase">Warning Signs</h4>
                    <ul className="space-y-1.5">
                      {scam.signs.map((sign, i) => (
                        <li key={i} className="flex items-center gap-2 text-xs text-gray-500">
                          <div className="w-1 h-1 bg-amber-400 rounded-full" />
                          {sign}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="p-3 bg-green-50 rounded-xl flex items-start gap-3">
                    <CheckCircle2 className="w-4 h-4 text-green-600 shrink-0 mt-0.5" />
                    <div>
                      <h4 className="text-[10px] font-bold text-green-700 uppercase">What to do</h4>
                      <p className="text-xs text-green-800">{scam.action}</p>
                    </div>
                  </div>
                </div>
              ))}
            </motion.div>
          )}

          {/* Tab 3: Report */}
          {activeTab === 'report' && (
            <motion.div 
              key="report"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
            >
              <div className="bg-white rounded-2xl p-6 shadow-sm border border-gray-100">
                <h2 className="text-xl font-bold mb-6 flex items-center gap-2">
                  <Flag className="w-6 h-6 text-[#1A1A2E]" />
                  Report a Scam
                </h2>

                {reportSuccess ? (
                  <div className="py-12 text-center space-y-4">
                    <div className="w-16 h-16 bg-green-100 text-green-600 rounded-full flex items-center justify-center mx-auto">
                      <CheckCircle2 className="w-8 h-8" />
                    </div>
                    <h3 className="text-lg font-bold">Report Submitted</h3>
                    <p className="text-sm text-gray-500">Thank you for helping keep others safe. We will review this report.</p>
                  </div>
                ) : (
                  <form onSubmit={handleReportSubmit} className="space-y-5">
                    <div>
                      <label className="block text-xs font-bold text-gray-400 uppercase mb-2">Scam Type</label>
                      <select 
                        required
                        className="w-full p-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:ring-2 focus:ring-[#4ECDC4] text-sm"
                        value={reportForm.type}
                        onChange={(e) => setReportForm(prev => ({ ...prev, type: e.target.value }))}
                      >
                        <option value="">Select type...</option>
                        {SCAM_TYPES.map(s => <option key={s.id} value={s.name}>{s.name}</option>)}
                        <option value="Other">Other</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-bold text-gray-400 uppercase mb-2">Platform</label>
                      <select 
                        required
                        className="w-full p-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:ring-2 focus:ring-[#4ECDC4] text-sm"
                        value={reportForm.platform}
                        onChange={(e) => setReportForm(prev => ({ ...prev, platform: e.target.value }))}
                      >
                        <option value="">Select platform...</option>
                        <option value="WhatsApp">WhatsApp</option>
                        <option value="Email">Email</option>
                        <option value="Phone Call">Phone Call</option>
                        <option value="Job Site">Job Site</option>
                        <option value="Other">Other</option>
                      </select>
                    </div>

                    <div>
                      <label className="block text-xs font-bold text-gray-400 uppercase mb-2">Description</label>
                      <textarea 
                        required
                        className="w-full h-32 p-3 bg-gray-50 border border-gray-200 rounded-xl outline-none focus:ring-2 focus:ring-[#4ECDC4] text-sm resize-none"
                        placeholder="Provide details about the scam..."
                        value={reportForm.description}
                        onChange={(e) => setReportForm(prev => ({ ...prev, description: e.target.value }))}
                      />
                    </div>

                    <button 
                      type="submit"
                      className="w-full bg-red-600 text-white py-4 rounded-xl font-semibold hover:bg-red-700 transition-all shadow-lg shadow-red-200"
                    >
                      Submit Report
                    </button>
                  </form>
                )}
              </div>
            </motion.div>
          )}

          {/* Tab 4: History */}
          {activeTab === 'history' && (
            <motion.div 
              key="history"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              className="space-y-4"
            >
              <h2 className="text-xl font-bold mb-6 flex items-center gap-2">
                <History className="w-6 h-6 text-[#1A1A2E]" />
                Recent Scans
              </h2>

              {history.length === 0 ? (
                <div className="bg-white p-12 rounded-2xl text-center border border-dashed border-gray-300">
                  <History className="w-12 h-12 text-gray-300 mx-auto mb-4" />
                  <p className="text-gray-500 text-sm">No scan history yet.</p>
                </div>
              ) : (
                history.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => {
                      setResult(item);
                      setActiveTab('scan');
                    }}
                    className="w-full bg-white p-4 rounded-2xl shadow-sm border border-gray-100 flex items-center gap-4 text-left hover:bg-gray-50 transition-all group"
                  >
                    <div className={`w-12 h-12 rounded-xl flex items-center justify-center font-bold text-lg shrink-0 ${getScoreColor(item.trust_score)}`}>
                      {item.trust_score}
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-sm font-medium text-gray-800 truncate mb-1">{item.message}</p>
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] font-bold text-gray-400 uppercase">{new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                        <span className="w-1 h-1 bg-gray-300 rounded-full" />
                        <span className="text-[10px] font-bold text-gray-400 uppercase truncate">{item.scam_type}</span>
                      </div>
                    </div>
                    <ChevronRight className="w-5 h-5 text-gray-300 group-hover:text-gray-500 transition-all" />
                  </button>
                ))
              )}
            </motion.div>
          )}
        </AnimatePresence>
      </main>

      {/* Bottom Navigation */}
      <nav className="fixed bottom-0 w-full max-w-[480px] bg-white border-t border-gray-100 px-6 py-3 flex justify-between items-center z-50 shadow-[0_-4px_20px_rgba(0,0,0,0.05)]">
        <NavButton 
          active={activeTab === 'scan'} 
          onClick={() => setActiveTab('scan')} 
          icon={<Search className="w-6 h-6" />} 
          label="Scan" 
        />
        <NavButton 
          active={activeTab === 'scams'} 
          onClick={() => setActiveTab('scams')} 
          icon={<BookOpen className="w-6 h-6" />} 
          label="Types" 
        />
        <NavButton 
          active={activeTab === 'report'} 
          onClick={() => setActiveTab('report')} 
          icon={<Flag className="w-6 h-6" />} 
          label="Report" 
        />
        <NavButton 
          active={activeTab === 'history'} 
          onClick={() => setActiveTab('history')} 
          icon={<History className="w-6 h-6" />} 
          label="History" 
        />
      </nav>
    </div>
  );
}

function NavButton({ active, onClick, icon, label }: { active: boolean, onClick: () => void, icon: ReactNode, label: string }) {
  return (
    <button 
      onClick={onClick}
      className={`flex flex-col items-center gap-1 transition-all relative ${active ? 'text-[#3B6D11]' : 'text-gray-400'}`}
    >
      {icon}
      <span className="text-[10px] font-bold uppercase tracking-wider">{label}</span>
      {active && (
        <motion.div 
          layoutId="nav-indicator"
          className="absolute -top-3 w-8 h-1 bg-[#3B6D11] rounded-full"
        />
      )}
    </button>
  );
}
