import React from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  ShieldAlert, 
  Cpu, 
  FileCheck2, 
  Lock, 
  Layers, 
  ArrowRight, 
  CheckCircle2, 
  PlayCircle
} from 'lucide-react';
import { api } from '../services/api';

export const LandingPage: React.FC = () => {
  const navigate = useNavigate();
  const [loadingDemo, setLoadingDemo] = React.useState(false);

  const handleLaunchDemo = async () => {
    try {
      setLoadingDemo(true);
      const demo = await api.loadDemoAnalysis();
      navigate(`/analyses/${demo.id}`);
    } catch {
      navigate('/dashboard');
    } finally {
      setLoadingDemo(false);
    }
  };

  return (
    <div className="min-h-screen bg-cyber-dark text-slate-100 flex flex-col relative overflow-hidden">
      {/* Glow Orbs */}
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] bg-indigo-600/15 rounded-full blur-[140px] pointer-events-none" />
      <div className="absolute top-3/4 right-10 w-[400px] h-[400px] bg-cyan-600/10 rounded-full blur-[120px] pointer-events-none" />

      {/* Navigation */}
      <header className="max-w-7xl mx-auto w-full p-6 flex justify-between items-center z-20">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-indigo-600 to-cyan-500 flex items-center justify-center shadow-glow-indigo">
            <ShieldAlert className="w-6 h-6 text-white" />
          </div>
          <span className="font-mono font-bold text-xl tracking-tight text-white">DroidSleuth</span>
        </div>

        <div className="flex items-center space-x-4">
          <button
            onClick={() => navigate('/dashboard')}
            className="px-4 py-2 rounded-xl bg-cyber-card hover:bg-cyber-card/80 text-white text-xs font-mono font-medium border border-cyber-border transition"
          >
            Dashboard
          </button>
          <button
            onClick={() => navigate('/analyze')}
            className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-semibold transition shadow-glow-indigo"
          >
            Analyze APK
          </button>
        </div>
      </header>

      {/* Hero Section */}
      <main className="flex-1 max-w-6xl mx-auto w-full px-6 pt-16 pb-24 z-10 flex flex-col items-center text-center">
        <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-indigo-600/10 border border-indigo-500/30 text-indigo-400 text-xs font-mono mb-8">
          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
          <span>Automated Android Static Application Security Testing (SAST)</span>
        </div>

        <h1 className="text-4xl sm:text-6xl font-extrabold tracking-tight max-w-4xl leading-tight sm:leading-tight mb-6">
          Precision Security Assessment for{' '}
          <span className="bg-gradient-to-r from-indigo-400 via-cyan-300 to-white bg-clip-text text-transparent">
            Android Applications
          </span>
        </h1>

        <p className="text-base sm:text-lg text-slate-400 max-w-2xl mb-10 leading-relaxed">
          DroidSleuth unpacks Android APK packages, audits binary XML configurations, inspects decompiled Dalvik bytecode, identifies security weaknesses, and generates executive and technical PDF reports.
        </p>

        <div className="flex flex-col sm:flex-row items-center gap-4 mb-20 w-full sm:w-auto">
          <button
            onClick={() => navigate('/analyze')}
            className="w-full sm:w-auto px-7 py-3.5 rounded-xl bg-gradient-to-r from-indigo-600 to-indigo-500 hover:from-indigo-500 hover:to-indigo-400 text-white text-sm font-mono font-semibold flex items-center justify-center space-x-2 shadow-glow-indigo transition duration-200"
          >
            <span>Upload & Analyze APK</span>
            <ArrowRight className="w-4 h-4" />
          </button>

          <button
            onClick={handleLaunchDemo}
            disabled={loadingDemo}
            className="w-full sm:w-auto px-7 py-3.5 rounded-xl glass-panel glass-panel-hover text-slate-200 text-sm font-mono font-semibold flex items-center justify-center space-x-2 border border-cyber-border transition duration-200"
          >
            <PlayCircle className="w-4 h-4 text-cyan-400" />
            <span>{loadingDemo ? 'Launching Demo...' : 'Explore Benchmark Demo'}</span>
          </button>
        </div>

        {/* Feature Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 w-full text-left">
          <div className="glass-panel p-6 rounded-2xl glass-panel-hover border border-cyber-border">
            <div className="w-10 h-10 rounded-xl bg-indigo-500/10 border border-indigo-500/20 flex items-center justify-center mb-4 text-indigo-400">
              <Layers className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-white mb-2 font-mono">Binary XML & Manifest Audit</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Decodes binary AndroidManifest.xml directly to inspect exported activities, broadcast receivers, content providers, debuggable flags, and excessive dangerous permissions.
            </p>
          </div>

          <div className="glass-panel p-6 rounded-2xl glass-panel-hover border border-cyber-border">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-4 text-cyan-400">
              <Cpu className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-white mb-2 font-mono">Decompiled Source Inspection</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Supervises JADX decompilation and runs static security rules detecting embedded AWS/Google API keys, ECB ciphers, disabled TLS verification, and insecure local storage.
            </p>
          </div>

          <div className="glass-panel p-6 rounded-2xl glass-panel-hover border border-cyber-border">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center mb-4 text-emerald-400">
              <FileCheck2 className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-white mb-2 font-mono">Explainable Risk Scoring</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Transparent 0–100 risk score based on severity weights, confidence multipliers, and CWE mappings. Exports executive-ready PDF summaries and machine-readable JSON reports.
            </p>
          </div>
        </div>

        {/* Defense & Security Notice */}
        <div className="mt-16 w-full glass-panel p-6 rounded-2xl border border-cyber-border/80 text-left flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
          <div className="flex items-center space-x-3.5">
            <div className="w-9 h-9 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400 shrink-0">
              <Lock className="w-5 h-5" />
            </div>
            <div>
              <h4 className="text-sm font-semibold text-white font-mono">Defensive Engineering & Isolation</h4>
              <p className="text-xs text-slate-400">
                Uploaded APKs are strictly parsed statically. No host execution, with built-in Zip Slip, Zip Bomb, and subprocess timeout defenses.
              </p>
            </div>
          </div>
          <div className="flex items-center space-x-2 text-xs font-mono text-emerald-400 shrink-0">
            <CheckCircle2 className="w-4 h-4" />
            <span>Zero Runtime Detonation</span>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-cyber-border/60 py-8 px-6 text-center text-xs font-mono text-slate-500">
        <p>DroidSleuth • Android Mobile Application Security Analysis Platform • Built with React, TypeScript & FastAPI</p>
      </footer>
    </div>
  );
};
