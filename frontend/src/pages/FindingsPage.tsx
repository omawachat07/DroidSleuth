import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { 
  SearchCode, 
  Filter, 
  Terminal, 
  FileCode, 
  ChevronDown, 
  ChevronUp,
  CheckCircle2
} from 'lucide-react';
import { api } from '../services/api';
import type { Finding, Analysis } from '../types';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const FindingsPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialAnalysisId = searchParams.get('analysisId') || '';
  const initialSearch = searchParams.get('search') || '';

  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = useState<string>(initialAnalysisId);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState(initialSearch);
  const [selectedSeverity, setSelectedSeverity] = useState<string>('ALL');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);

  // Load available analyses list
  useEffect(() => {
    api.listAnalyses(50).then((data) => {
      setAnalyses(data);
      if (!selectedAnalysisId && data.length > 0) {
        setSelectedAnalysisId(data[0].id);
      }
    }).catch(console.error);
  }, []);

  // Fetch findings for the active analysis
  useEffect(() => {
    if (!selectedAnalysisId) return;
    setLoading(true);
    api.getFindings(selectedAnalysisId, {
      severity: selectedSeverity !== 'ALL' ? selectedSeverity : undefined,
      category: selectedCategory !== 'ALL' ? selectedCategory : undefined,
      search: searchQuery || undefined,
    })
      .then((data) => setFindings(data))
      .catch((err) => console.error(err))
      .finally(() => setLoading(false));
  }, [selectedAnalysisId, selectedSeverity, selectedCategory, searchQuery]);

  const severityOptions = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const categoryOptions = ['ALL', 'MANIFEST', 'CRYPTOGRAPHY', 'NETWORK', 'STORAGE', 'CODE'];

  const toggleExpand = (id: string) => {
    setExpandedFindingId(expandedFindingId === id ? null : id);
  };

  return (
    <div className="space-y-6">
      {/* Header and Analysis Selector */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
            <SearchCode className="w-5 h-5 text-indigo-400" />
            <span>Security Findings Explorer</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Filter, search, and inspect code-level vulnerabilities and technical evidence.
          </p>
        </div>

        {/* Analysis Switcher */}
        <div className="flex items-center space-x-2 w-full md:w-auto">
          <label className="text-xs font-mono text-slate-400 shrink-0">Target APK:</label>
          <select
            value={selectedAnalysisId}
            onChange={(e) => {
              setSelectedAnalysisId(e.target.value);
              setSearchParams({ analysisId: e.target.value });
            }}
            className="w-full md:w-64 px-3 py-2 rounded-xl bg-cyber-card border border-cyber-border text-xs font-mono text-slate-200 focus:outline-none focus:border-indigo-500"
          >
            {analyses.map((a) => (
              <option key={a.id} value={a.id}>
                {a.filename} ({a.risk_score}/100)
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="glass-panel p-5 rounded-2xl border border-cyber-border space-y-4">
        {/* Search Input */}
        <div className="relative">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search findings by rule ID, title, keyword, or file..."
            className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-cyber-dark/80 border border-cyber-border text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-indigo-500 transition"
          />
          <SearchCode className="w-4 h-4 text-slate-500 absolute left-3.5 top-3" />
        </div>

        {/* Filter Pills */}
        <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
          {/* Severity Pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-mono text-slate-500 mr-1 flex items-center">
              <Filter className="w-3 h-3 mr-1" /> Severity:
            </span>
            {severityOptions.map((sev) => (
              <button
                key={sev}
                onClick={() => setSelectedSeverity(sev)}
                className={`px-2.5 py-1 rounded-lg text-xs font-mono transition ${
                  selectedSeverity === sev
                    ? 'bg-indigo-600 text-white font-medium shadow-glow-indigo'
                    : 'bg-cyber-dark/60 text-slate-400 hover:text-white border border-cyber-border'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          {/* Category Dropdown */}
          <div className="flex items-center space-x-2">
            <span className="text-[11px] font-mono text-slate-500">Category:</span>
            <select
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value)}
              className="px-3 py-1 rounded-lg bg-cyber-dark/80 border border-cyber-border text-xs font-mono text-slate-300"
            >
              {categoryOptions.map((cat) => (
                <option key={cat} value={cat}>{cat}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Findings List */}
      <div className="space-y-4">
        {loading ? (
          <div className="flex flex-col items-center justify-center p-12 space-y-3">
            <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
            <p className="text-xs font-mono text-slate-400">Loading filtered findings...</p>
          </div>
        ) : findings.length > 0 ? (
          findings.map((f) => {
            const isExpanded = expandedFindingId === f.id;
            return (
              <div
                key={f.id}
                className="glass-panel rounded-2xl border border-cyber-border overflow-hidden transition-all duration-200"
              >
                {/* Header Row */}
                <div
                  onClick={() => toggleExpand(f.id)}
                  className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-3 cursor-pointer hover:bg-cyber-card/40"
                >
                  <div className="space-y-1.5 flex-1 pr-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} size="sm" />
                      <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-cyber-card text-indigo-300 border border-cyber-border">
                        {f.category}
                      </span>
                      <span className="text-[11px] font-mono text-slate-400">
                        Confidence: <strong className="text-slate-200">{f.confidence}</strong>
                      </span>
                      {f.cwe_id && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                          {f.cwe_id}
                        </span>
                      )}
                    </div>
                    <h3 className="text-sm font-mono font-bold text-white tracking-tight">
                      {f.title}
                    </h3>
                    <p className="text-xs text-slate-400 leading-relaxed line-clamp-2">
                      {f.description}
                    </p>
                  </div>

                  <div className="flex items-center space-x-3 shrink-0 self-end md:self-auto">
                    <span className="text-[10px] font-mono text-slate-500">
                      {isExpanded ? 'Hide Evidence' : 'Inspect Code Evidence'}
                    </span>
                    <button className="p-1 rounded bg-cyber-card border border-cyber-border text-slate-400">
                      {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                {/* Expanded Details & Evidence Drawer */}
                {isExpanded && (
                  <div className="p-5 pt-0 border-t border-cyber-border/60 bg-cyber-dark/40 space-y-4 mt-2">
                    {/* Location Tag */}
                    <div className="flex items-center space-x-2 text-xs font-mono text-slate-400 pt-3">
                      <FileCode className="w-4 h-4 text-cyan-400" />
                      <span>Target File:</span>
                      <span className="text-slate-200 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border select-all">
                        {f.target_file || 'AndroidManifest.xml'}
                      </span>
                      {f.line_number && (
                        <span>Line: <strong className="text-white">{f.line_number}</strong></span>
                      )}
                    </div>

                    {/* Technical Evidence Terminal */}
                    {f.evidence_items && f.evidence_items.length > 0 && (
                      <div className="space-y-1.5">
                        <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider flex items-center space-x-1.5">
                          <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                          <span>Technical Extracted Evidence</span>
                        </span>
                        <div className="p-4 rounded-xl bg-cyber-dark border border-cyber-border font-mono text-xs text-slate-200 overflow-x-auto select-all">
                          {f.evidence_items.map((ev) => (
                            <pre key={ev.id} className="whitespace-pre-wrap">{ev.snippet}</pre>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Remediation Guide */}
                    <div className="p-4 rounded-xl bg-indigo-950/20 border border-indigo-500/30 space-y-1.5">
                      <h4 className="text-xs font-mono font-bold text-indigo-300 flex items-center space-x-1.5">
                        <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                        <span>Recommended Remediation</span>
                      </h4>
                      <p className="text-xs text-slate-300 leading-relaxed font-sans">
                        {f.remediation}
                      </p>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        ) : (
          <div className="glass-panel p-10 rounded-2xl border border-cyber-border text-center space-y-2">
            <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
            <h4 className="text-sm font-mono font-bold text-white">No findings matched criteria</h4>
            <p className="text-xs font-mono text-slate-500">
              No security vulnerabilities match the current filter or search parameters.
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
