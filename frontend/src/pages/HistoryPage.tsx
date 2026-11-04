import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { History, Download } from 'lucide-react';
import { api } from '../services/api';
import type { Analysis } from '../types';

export const HistoryPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<Analysis[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    api.listAnalyses(100)
      .then(setAnalyses)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, []);

  const filtered = analyses.filter((a) =>
    a.filename.toLowerCase().includes(search.toLowerCase()) ||
    a.id.toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
            <History className="w-5 h-5 text-indigo-400" />
            <span>Analysis Audit History</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Complete historical log of static security assessments and exported reports.
          </p>
        </div>

        {/* Search */}
        <div className="w-full md:w-72">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by filename or ID..."
            className="w-full px-3.5 py-2 rounded-xl bg-cyber-card border border-cyber-border text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-indigo-500"
          />
        </div>
      </div>

      {/* Table */}
      <div className="glass-panel rounded-2xl border border-cyber-border overflow-hidden">
        {loading ? (
          <div className="flex flex-col items-center justify-center p-12 space-y-3">
            <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
            <p className="text-xs font-mono text-slate-400">Loading assessment history...</p>
          </div>
        ) : filtered.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-cyber-border text-slate-400 bg-cyber-dark/50">
                  <th className="py-3 px-4">Application / Filename</th>
                  <th className="py-3 px-4">File Size</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Risk Rating</th>
                  <th className="py-3 px-4">Assessment Date</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/40">
                {filtered.map((a) => (
                  <tr key={a.id} className="hover:bg-cyber-card/60 transition">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-white max-w-[240px] truncate">{a.filename}</div>
                      <div className="text-[10px] text-slate-500 truncate">{a.id}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {(a.file_size / (1024 * 1024)).toFixed(2)} MB
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2.5 py-0.5 rounded text-[10px] font-medium border ${
                        a.status === 'COMPLETED' ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30' :
                        a.status === 'FAILED' ? 'bg-rose-500/15 text-rose-400 border-rose-500/30' :
                        'bg-indigo-500/15 text-indigo-400 border-indigo-500/30 animate-pulse'
                      }`}>
                        {a.status}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span className={`font-bold ${
                        a.risk_score >= 75 ? 'text-rose-400' :
                        a.risk_score >= 50 ? 'text-amber-400' :
                        a.risk_score >= 25 ? 'text-yellow-400' : 'text-emerald-400'
                      }`}>
                        {a.risk_score}/100 ({a.risk_level})
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-400">
                      {new Date(a.created_at).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="flex items-center justify-end space-x-2">
                        <a
                          href={api.getReportPdfUrl(a.id)}
                          title="Download PDF Report"
                          download
                          className="p-1.5 rounded bg-cyber-card hover:bg-indigo-600/20 text-slate-300 hover:text-white border border-cyber-border transition"
                        >
                          <Download className="w-3.5 h-3.5 text-indigo-400" />
                        </a>
                        <button
                          onClick={() => navigate(`/analyses/${a.id}`)}
                          className="px-2.5 py-1 rounded bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 border border-indigo-500/30 text-xs transition"
                        >
                          View Results
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-12 text-center text-slate-500 font-mono text-xs">
            No analyses found matching search query.
          </div>
        )}
      </div>
    </div>
  );
};
