import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { 
  Download, 
  FileText, 
  Hash, 
  Layers, 
  ExternalLink, 
  ArrowRight
} from 'lucide-react';
import { api } from '../services/api';
import type { Analysis } from '../types';
import { RiskGauge } from '../components/common/RiskGauge';
import { SeverityBadge } from '../components/common/SeverityBadge';

export const AnalysisDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    if (!id) return;
    setLoading(true);
    api.getAnalysisDetail(id)
      .then((data) => {
        setAnalysis(data);
        setError(null);
      })
      .catch((err) => setError((err as Error).message))
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-4">
        <div className="w-10 h-10 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
        <p className="font-mono text-xs text-slate-400">Loading analysis details...</p>
      </div>
    );
  }

  if (error || !analysis) {
    return (
      <div className="p-8 text-center glass-panel rounded-2xl border border-rose-500/30 text-rose-300 font-mono text-sm">
        {error || 'Analysis record not found'}
      </div>
    );
  }

  const metadata = analysis.metadata;
  const sevCounts = analysis.severity_counts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const components = metadata?.exported_components || {};

  return (
    <div className="space-y-6">
      {/* Header Panel */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <div className="flex items-center space-x-2 text-xs font-mono text-slate-400 mb-1">
            <span className="text-cyan-400 font-semibold">{metadata?.package_name || 'unknown.package'}</span>
            <span>•</span>
            <span>v{metadata?.version_name || '1.0'}</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-white tracking-tight">
            {analysis.filename}
          </h2>
          <p className="text-xs font-mono text-slate-500 mt-1">
            Analysis ID: {analysis.id} • Processed {new Date(analysis.created_at).toLocaleString()}
          </p>
        </div>

        {/* Action Buttons */}
        <div className="flex flex-wrap items-center gap-3">
          <a
            href={api.getReportPdfUrl(analysis.id)}
            download
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-medium transition shadow-glow-indigo"
          >
            <Download className="w-3.5 h-3.5" />
            <span>PDF Report</span>
          </a>
          <a
            href={api.getReportJsonUrl(analysis.id)}
            download
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-cyber-card hover:bg-cyber-card/80 text-slate-200 border border-cyber-border text-xs font-mono font-medium transition"
          >
            <FileText className="w-3.5 h-3.5 text-cyan-400" />
            <span>JSON Export</span>
          </a>
          <button
            onClick={() => navigate(`/findings?analysisId=${analysis.id}`)}
            className="flex items-center space-x-1.5 px-4 py-2 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-mono font-medium transition shadow-glow-indigo"
          >
            <span>Explore All Findings</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Overview Grid: Risk Gauge & High-level Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Risk Score Card */}
        <div className="glass-panel p-6 rounded-2xl border border-cyber-border flex flex-col items-center justify-center text-center">
          <h3 className="text-xs font-mono uppercase tracking-wider text-slate-400 mb-4">
            Security Risk Rating
          </h3>
          <RiskGauge score={analysis.risk_score} level={analysis.risk_level} size={170} />
          <p className="text-xs text-slate-400 font-mono mt-4 max-w-xs leading-relaxed">
            Composite assessment derived from {analysis.findings?.length || 0} findings, weighted by impact and confidence.
          </p>
        </div>

        {/* Severity Counts Cards */}
        <div className="lg:col-span-2 glass-panel p-6 rounded-2xl border border-cyber-border flex flex-col justify-between space-y-4">
          <div>
            <h3 className="text-sm font-mono font-bold text-white mb-1">Vulnerability Severity Summary</h3>
            <p className="text-xs text-slate-400">Identified static security weaknesses across components</p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-center">
              <span className="text-[10px] font-mono text-rose-400 uppercase">Critical</span>
              <div className="text-2xl font-bold font-mono text-rose-400 mt-1">{sevCounts.CRITICAL}</div>
            </div>
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-center">
              <span className="text-[10px] font-mono text-amber-400 uppercase">High</span>
              <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{sevCounts.HIGH}</div>
            </div>
            <div className="p-3.5 rounded-xl bg-yellow-500/10 border border-yellow-500/30 text-center">
              <span className="text-[10px] font-mono text-yellow-400 uppercase">Medium</span>
              <div className="text-2xl font-bold font-mono text-yellow-400 mt-1">{sevCounts.MEDIUM}</div>
            </div>
            <div className="p-3.5 rounded-xl bg-sky-500/10 border border-sky-500/30 text-center">
              <span className="text-[10px] font-mono text-sky-400 uppercase">Low</span>
              <div className="text-2xl font-bold font-mono text-sky-400 mt-1">{sevCounts.LOW}</div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-500/10 border border-slate-500/30 text-center col-span-2 sm:col-span-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase">Info</span>
              <div className="text-2xl font-bold font-mono text-slate-300 mt-1">{sevCounts.INFO}</div>
            </div>
          </div>

          {/* Exported Components Attack Surface */}
          <div className="pt-3 border-t border-cyber-border">
            <span className="text-xs font-mono text-slate-400 block mb-2">Exported Attack Surface Breakdown:</span>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs font-mono">
              <div className="p-2 rounded bg-cyber-dark/60 border border-cyber-border flex justify-between">
                <span className="text-slate-400">Activities:</span>
                <span className="text-indigo-400 font-bold">{components.activities ?? 0}</span>
              </div>
              <div className="p-2 rounded bg-cyber-dark/60 border border-cyber-border flex justify-between">
                <span className="text-slate-400">Services:</span>
                <span className="text-indigo-400 font-bold">{components.services ?? 0}</span>
              </div>
              <div className="p-2 rounded bg-cyber-dark/60 border border-cyber-border flex justify-between">
                <span className="text-slate-400">Receivers:</span>
                <span className="text-indigo-400 font-bold">{components.receivers ?? 0}</span>
              </div>
              <div className="p-2 rounded bg-cyber-dark/60 border border-cyber-border flex justify-between">
                <span className="text-slate-400">Providers:</span>
                <span className="text-indigo-400 font-bold">{components.providers ?? 0}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Package Metadata & Fingerprints */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Hashes & SDK */}
        <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-4">
          <h3 className="text-sm font-mono font-bold text-white flex items-center space-x-2">
            <Hash className="w-4 h-4 text-cyan-400" />
            <span>Cryptographic Fingerprints & SDK</span>
          </h3>

          <div className="space-y-2.5 text-xs font-mono">
            <div>
              <span className="text-slate-500 block">SHA-256 Digest:</span>
              <span className="text-slate-200 select-all break-all">{metadata?.sha256 || 'N/A'}</span>
            </div>
            <div>
              <span className="text-slate-500 block">MD5 Digest:</span>
              <span className="text-slate-200 select-all">{metadata?.md5 || 'N/A'}</span>
            </div>
            <div className="grid grid-cols-2 gap-4 pt-2 border-t border-cyber-border">
              <div>
                <span className="text-slate-500 block">Min SDK:</span>
                <span className="text-slate-200 font-semibold">API {metadata?.min_sdk || 'N/A'}</span>
              </div>
              <div>
                <span className="text-slate-500 block">Target SDK:</span>
                <span className="text-slate-200 font-semibold">API {metadata?.target_sdk || 'N/A'}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Declared Permissions */}
        <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-3 flex flex-col">
          <h3 className="text-sm font-mono font-bold text-white flex items-center space-x-2">
            <Layers className="w-4 h-4 text-indigo-400" />
            <span>Declared Permissions ({metadata?.permissions?.length || 0})</span>
          </h3>

          <div className="flex-1 max-h-48 overflow-y-auto pr-1 space-y-1.5">
            {metadata?.permissions && metadata.permissions.length > 0 ? (
              metadata.permissions.map((perm, idx) => {
                const isDangerous = perm.includes('SMS') || perm.includes('LOCATION') || perm.includes('CAMERA') || perm.includes('STORAGE');
                return (
                  <div
                    key={idx}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center justify-between border ${
                      isDangerous
                        ? 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                        : 'bg-cyber-dark/60 text-slate-300 border-cyber-border'
                    }`}
                  >
                    <span className="truncate">{perm}</span>
                    {isDangerous && <span className="text-[9px] uppercase font-bold text-rose-400">Dangerous</span>}
                  </div>
                );
              })
            ) : (
              <p className="text-xs font-mono text-slate-500">No declared permissions found.</p>
            )}
          </div>
        </div>
      </div>

      {/* Top Priority Findings Preview */}
      <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-mono font-bold text-white">High Priority Findings Preview</h3>
            <p className="text-xs text-slate-400">Critical and high severity items requiring remediation</p>
          </div>
          <button
            onClick={() => navigate(`/findings?analysisId=${analysis.id}`)}
            className="text-xs font-mono text-indigo-400 hover:text-indigo-300 flex items-center space-x-1"
          >
            <span>View All ({analysis.findings?.length || 0})</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="divide-y divide-cyber-border/40">
          {analysis.findings && analysis.findings.length > 0 ? (
            analysis.findings.slice(0, 5).map((f) => (
              <div key={f.id} className="py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex items-center space-x-2">
                    <SeverityBadge severity={f.severity} size="sm" />
                    <span className="text-xs font-mono font-bold text-white">{f.title}</span>
                    {f.cwe_id && <span className="text-[10px] font-mono text-slate-500">{f.cwe_id}</span>}
                  </div>
                  <p className="text-xs text-slate-400 line-clamp-1">{f.description}</p>
                  <p className="text-[10px] font-mono text-slate-500">
                    Location: {f.target_file || 'Manifest'} {f.line_number ? `(Line ${f.line_number})` : ''}
                  </p>
                </div>
                <button
                  onClick={() => navigate(`/findings?analysisId=${analysis.id}&search=${encodeURIComponent(f.title)}`)}
                  className="self-start md:self-auto px-3 py-1 rounded bg-cyber-card hover:bg-indigo-600/20 text-slate-300 hover:text-white border border-cyber-border text-xs font-mono transition"
                >
                  View Details
                </button>
              </div>
            ))
          ) : (
            <p className="text-xs font-mono text-slate-400 py-4">No findings detected.</p>
          )}
        </div>
      </div>
    </div>
  );
};
