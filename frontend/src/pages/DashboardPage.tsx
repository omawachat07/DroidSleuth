import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  ShieldAlert, 
  AlertTriangle, 
  CheckCircle, 
  FileSearch, 
  ArrowUpRight, 
  UploadCloud, 
  PlayCircle,
  Activity
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell } from 'recharts';
import { api } from '../services/api';
import type { DashboardStats, Analysis } from '../types';

export const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [runningDemo, setRunningDemo] = useState(false);
  const navigate = useNavigate();

  const fetchStats = async () => {
    try {
      setLoading(true);
      const data = await api.getDashboardStats();
      setStats(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const handleRunDemo = async () => {
    try {
      setRunningDemo(true);
      const demo = await api.loadDemoAnalysis();
      navigate(`/analyses/${demo.id}`);
    } catch (err) {
      alert('Failed to launch demo: ' + (err as Error).message);
    } finally {
      setRunningDemo(false);
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] space-y-4">
        <div className="w-10 h-10 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin" />
        <p className="font-mono text-xs text-slate-400">Loading security assessment metrics...</p>
      </div>
    );
  }

  const chartData = [
    { name: 'Critical', count: stats?.critical_findings || 0, color: '#F43F5E' },
    { name: 'High', count: stats?.high_findings || 0, color: '#F59E0B' },
    { name: 'Medium', count: stats?.medium_findings || 0, color: '#EAB308' },
    { name: 'Low', count: stats?.low_findings || 0, color: '#06B6D4' },
    { name: 'Info', count: stats?.info_findings || 0, color: '#64748B' },
  ];

  return (
    <div className="space-y-6">
      {/* Top Banner & Quick Actions */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass">
        <div>
          <h2 className="text-xl font-bold font-mono tracking-tight text-white flex items-center space-x-2">
            <span>Security Assessment Dashboard</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Aggregated static security metrics across all analyzed Android package files.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={handleRunDemo}
            disabled={runningDemo}
            className="flex items-center space-x-2 px-4 py-2 rounded-xl bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/40 text-xs font-mono font-medium transition shadow-glow-indigo disabled:opacity-50"
          >
            <PlayCircle className="w-4 h-4 text-cyan-400" />
            <span>{runningDemo ? 'Loading...' : 'Run Demo Benchmark'}</span>
          </button>
          <button
            onClick={() => navigate('/analyze')}
            className="flex items-center space-x-2 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-medium transition shadow-glow-indigo"
          >
            <UploadCloud className="w-4 h-4" />
            <span>New APK Analysis</span>
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="glass-panel p-5 rounded-2xl border border-cyber-border">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider">Total Analyses</span>
            <FileSearch className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{stats?.total_analyses || 0}</div>
          <p className="text-[10px] text-slate-500 mt-1">Processed APKs</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider">Total Findings</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{stats?.total_findings || 0}</div>
          <p className="text-[10px] text-slate-500 mt-1">Security flaws detected</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-mono text-rose-400 uppercase tracking-wider">Critical Flaws</span>
            <ShieldAlert className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-rose-400">{stats?.critical_findings || 0}</div>
          <p className="text-[10px] text-slate-500 mt-1">High-impact exposures</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-mono text-amber-400 uppercase tracking-wider">High Risk</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-400">{stats?.high_findings || 0}</div>
          <p className="text-[10px] text-slate-500 mt-1">Immediate remediation</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border col-span-2 lg:col-span-1">
          <div className="flex items-center justify-between mb-2">
            <span className="text-[11px] font-mono text-slate-400 uppercase tracking-wider">Avg Risk Score</span>
            <CheckCircle className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{stats?.average_risk_score || 0}/100</div>
          <p className="text-[10px] text-slate-500 mt-1">Composite severity rating</p>
        </div>
      </div>

      {/* Charts & Activity Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution Bar Chart */}
        <div className="lg:col-span-1 glass-panel p-6 rounded-2xl border border-cyber-border flex flex-col">
          <h3 className="text-sm font-bold font-mono text-white mb-1">Vulnerability Distribution</h3>
          <p className="text-xs text-slate-400 mb-6">Categorized by severity weightings</p>

          <div className="flex-1 w-full min-h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <XAxis dataKey="name" stroke="#64748B" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748B" fontSize={11} tickLine={false} allowDecimals={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0D131F', borderColor: '#1C2638', borderRadius: '8px', fontSize: '12px' }}
                  cursor={{ fill: 'rgba(255, 255, 255, 0.04)' }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {chartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Recent Analyses Table */}
        <div className="lg:col-span-2 glass-panel p-6 rounded-2xl border border-cyber-border flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold font-mono text-white">Recent Security Assessments</h3>
              <p className="text-xs text-slate-400">Latest APKs processed through the static engine</p>
            </div>
            <button
              onClick={() => navigate('/history')}
              className="text-xs font-mono text-indigo-400 hover:text-indigo-300 flex items-center space-x-1"
            >
              <span>View All</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {stats?.recent_analyses && stats.recent_analyses.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-cyber-border text-slate-400">
                    <th className="py-2.5 px-3">Application / File</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Risk Score</th>
                    <th className="py-2.5 px-3">Date</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border/40">
                  {stats.recent_analyses.map((a: Analysis) => (
                    <tr key={a.id} className="hover:bg-cyber-card/60 transition">
                      <td className="py-3 px-3 font-medium text-white max-w-[200px] truncate">
                        {a.filename}
                      </td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] ${
                          a.status === 'COMPLETED' ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30' :
                          a.status === 'FAILED' ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30' :
                          'bg-indigo-500/15 text-indigo-400 border border-indigo-500/30 animate-pulse'
                        }`}>
                          {a.status}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-semibold">
                        <span className={
                          a.risk_score >= 75 ? 'text-rose-400' :
                          a.risk_score >= 50 ? 'text-amber-400' :
                          a.risk_score >= 25 ? 'text-yellow-400' : 'text-emerald-400'
                        }>
                          {a.risk_score}/100
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-400">
                        {new Date(a.created_at).toLocaleDateString()}
                      </td>
                      <td className="py-3 px-3 text-right">
                        <button
                          onClick={() => navigate(`/analyses/${a.id}`)}
                          className="px-2.5 py-1 rounded bg-cyber-card hover:bg-indigo-600/20 text-slate-300 hover:text-white border border-cyber-border transition"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center p-8 text-center border border-dashed border-cyber-border rounded-xl">
              <FileSearch className="w-8 h-8 text-slate-500 mb-2" />
              <p className="text-sm font-mono text-slate-300">No APK analyses in database</p>
              <p className="text-xs text-slate-500 max-w-sm mt-1 mb-4">
                Upload your first Android package or launch the benchmark demo to explore security findings.
              </p>
              <div className="flex space-x-3">
                <button
                  onClick={handleRunDemo}
                  className="px-3.5 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-mono font-medium"
                >
                  Run Demo Benchmark
                </button>
                <button
                  onClick={() => navigate('/analyze')}
                  className="px-3.5 py-1.5 rounded-lg bg-cyber-card text-slate-300 border border-cyber-border text-xs font-mono"
                >
                  Upload APK
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
