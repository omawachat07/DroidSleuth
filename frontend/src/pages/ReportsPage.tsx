import React, { useEffect, useState } from 'react';
import { FileText, Download } from 'lucide-react';
import { api } from '../services/api';
import type { Analysis } from '../types';

export const ReportsPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [selectedAnalysis, setSelectedAnalysis] = useState<Analysis | null>(null);

  useEffect(() => {
    api.listAnalyses(50).then((data) => {
      setAnalyses(data);
      if (data.length > 0) {
        setSelectedAnalysis(data[0]);
      }
    }).catch(console.error);
  }, []);

  const handleSelect = async (id: string) => {
    try {
      const detail = await api.getAnalysisDetail(id);
      setSelectedAnalysis(detail);
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
            <FileText className="w-5 h-5 text-indigo-400" />
            <span>Security Assessment Reporting Center</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Generate and export stakeholder-ready executive summaries and machine-readable JSON artifacts.
          </p>
        </div>

        {selectedAnalysis && (
          <div className="flex items-center space-x-3">
            <a
              href={api.getReportPdfUrl(selectedAnalysis.id)}
              download
              className="flex items-center space-x-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-medium transition shadow-glow-indigo"
            >
              <Download className="w-4 h-4" />
              <span>Download PDF</span>
            </a>
            <a
              href={api.getReportJsonUrl(selectedAnalysis.id)}
              download
              className="flex items-center space-x-1.5 px-4 py-2 rounded-xl bg-cyber-card hover:bg-cyber-card/80 text-slate-200 border border-cyber-border text-xs font-mono font-medium transition"
            >
              <FileText className="w-4 h-4 text-cyan-400" />
              <span>Download JSON</span>
            </a>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        {/* Left selection list */}
        <div className="lg:col-span-1 glass-panel p-4 rounded-2xl border border-cyber-border space-y-2 max-h-[70vh] overflow-y-auto">
          <h3 className="text-xs font-mono uppercase text-slate-400 px-2 mb-2 font-bold">Select Assessment</h3>
          {analyses.map((a) => (
            <div
              key={a.id}
              onClick={() => handleSelect(a.id)}
              className={`p-3 rounded-xl cursor-pointer transition text-xs font-mono border ${
                selectedAnalysis?.id === a.id
                  ? 'bg-indigo-600/20 text-white border-indigo-500/40 shadow-glow-indigo'
                  : 'bg-cyber-dark/50 text-slate-400 border-cyber-border hover:bg-cyber-card'
              }`}
            >
              <div className="font-semibold truncate">{a.filename}</div>
              <div className="flex items-center justify-between text-[10px] text-slate-500 mt-1">
                <span>Score: {a.risk_score}/100</span>
                <span>{new Date(a.created_at).toLocaleDateString()}</span>
              </div>
            </div>
          ))}
        </div>

        {/* Right Preview */}
        <div className="lg:col-span-3 glass-panel p-8 rounded-2xl border border-cyber-border space-y-6">
          {selectedAnalysis ? (
            <div className="space-y-6">
              {/* Document Mock Preview */}
              <div className="border-b border-cyber-border pb-4 flex justify-between items-center">
                <div>
                  <h3 className="text-lg font-mono font-bold text-white uppercase tracking-tight">
                    Executive Assessment Summary
                  </h3>
                  <p className="text-xs font-mono text-slate-400">
                    Target: {selectedAnalysis.filename}
                  </p>
                </div>
                <span className="text-xs font-mono px-3 py-1 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/30">
                  {selectedAnalysis.risk_score}/100 ({selectedAnalysis.risk_level})
                </span>
              </div>

              {/* Assessment Meta Table */}
              <div className="grid grid-cols-2 gap-4 text-xs font-mono bg-cyber-dark/60 p-4 rounded-xl border border-cyber-border">
                <div>
                  <span className="text-slate-500 block">Assessment Target:</span>
                  <span className="text-white font-semibold">{selectedAnalysis.filename}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Package Identifier:</span>
                  <span className="text-cyan-400">{selectedAnalysis.metadata?.package_name || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Assessment Date:</span>
                  <span className="text-white">{new Date(selectedAnalysis.created_at).toUTCString()}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">SHA-256 Digest:</span>
                  <span className="text-slate-300 select-all truncate block">{selectedAnalysis.metadata?.sha256 || 'N/A'}</span>
                </div>
              </div>

              {/* Summary Points */}
              <div className="space-y-3 font-sans text-xs text-slate-300 leading-relaxed">
                <h4 className="font-mono font-bold text-white text-sm">Key Evaluation Highlights</h4>
                <ul className="list-disc pl-5 space-y-1.5 text-slate-400">
                  <li>
                    Static assessment discovered <strong>{selectedAnalysis.findings?.length || 0} security issues</strong> across manifest definitions, configurations, and source patterns.
                  </li>
                  <li>
                    Evaluated against CWE and OWASP MASVS baseline standards for Android mobile application posture.
                  </li>
                  <li>
                    Decompiled Dalvik bytecode was scanned for high-entropy hardcoded secrets, weak cryptographic primitives, and exported IPC interfaces.
                  </li>
                </ul>
              </div>

              {/* Notice */}
              <div className="p-4 rounded-xl bg-cyber-dark border border-cyber-border text-xs font-mono text-slate-400">
                <p>
                  <strong>Export Notice:</strong> Click the buttons at the top right to download the finalized, styled ReportLab PDF document or JSON payload for your DevSecOps pipeline.
                </p>
              </div>
            </div>
          ) : (
            <div className="p-12 text-center text-slate-500 font-mono text-xs">
              Select an assessment from the left panel to preview reports.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
