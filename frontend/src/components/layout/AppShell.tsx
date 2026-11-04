import React, { useState, useEffect } from 'react';
import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { 
  ShieldAlert, 
  LayoutDashboard, 
  UploadCloud, 
  SearchCode, 
  History, 
  FileText, 
  Settings, 
  Info, 
  PlayCircle,
  Menu,
  X,
  ExternalLink,
  Activity
} from 'lucide-react';
import { api } from '../../services/api';

interface Props {
  children: React.ReactNode;
}

export const AppShell: React.FC<Props> = ({ children }) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [backendHealth, setBackendHealth] = useState<'healthy' | 'offline' | 'checking'>('checking');
  const [loadingDemo, setLoadingDemo] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    api.getHealth()
      .then(() => setBackendHealth('healthy'))
      .catch(() => setBackendHealth('offline'));
  }, []);

  const handleRunDemo = async () => {
    try {
      setLoadingDemo(true);
      const demo = await api.loadDemoAnalysis();
      navigate(`/analyses/${demo.id}`);
    } catch (err) {
      alert('Failed to launch demo benchmark: ' + (err as Error).message);
    } finally {
      setLoadingDemo(false);
    }
  };

  const navItems = [
    { name: 'Overview', to: '/dashboard', icon: LayoutDashboard },
    { name: 'New Analysis', to: '/analyze', icon: UploadCloud },
    { name: 'Findings Explorer', to: '/findings', icon: SearchCode },
    { name: 'Analysis History', to: '/history', icon: History },
    { name: 'Reports', to: '/reports', icon: FileText },
    { name: 'Settings', to: '/settings', icon: Settings },
    { name: 'About', to: '/about', icon: Info },
  ];

  const isLanding = location.pathname === '/';

  if (isLanding) {
    return <>{children}</>;
  }

  return (
    <div className="min-h-screen bg-cyber-dark text-slate-100 flex flex-col md:flex-row relative overflow-x-hidden">
      {/* Background radial accent glow */}
      <div className="fixed top-0 left-1/4 w-96 h-96 bg-indigo-600/10 rounded-full blur-3xl pointer-events-none" />
      <div className="fixed bottom-0 right-1/4 w-96 h-96 bg-cyan-600/10 rounded-full blur-3xl pointer-events-none" />

      {/* Floating Sidebar (Desktop) */}
      <aside className="hidden md:flex flex-col w-64 m-4 mr-0 rounded-2xl glass-panel p-5 z-20 sticky top-4 h-[calc(100vh-2rem)] border border-cyber-border shadow-glass">
        {/* Logo */}
        <div className="flex items-center space-x-3 pb-6 border-b border-cyber-border/60">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-indigo-600 to-cyan-500 flex items-center justify-center shadow-glow-indigo">
            <ShieldAlert className="w-6 h-6 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-bold font-mono tracking-tight bg-gradient-to-r from-white via-slate-200 to-indigo-300 bg-clip-text text-transparent">
              DroidSleuth
            </h1>
            <p className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest">
              APK Static SAST
            </p>
          </div>
        </div>

        {/* Quick Demo Action */}
        <div className="my-5">
          <button
            onClick={handleRunDemo}
            disabled={loadingDemo}
            className="w-full flex items-center justify-center space-x-2 py-2.5 px-3 rounded-xl bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/40 text-xs font-mono font-medium transition duration-200 shadow-glow-indigo disabled:opacity-50"
          >
            <PlayCircle className="w-4 h-4 text-cyan-400 animate-pulse" />
            <span>{loadingDemo ? 'Initializing...' : 'Run Benchmark Demo'}</span>
          </button>
        </div>

        {/* Navigation items */}
        <nav className="flex-1 space-y-1.5 overflow-y-auto pr-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  `flex items-center space-x-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 ${
                    isActive
                      ? 'bg-indigo-600/20 text-white border border-indigo-500/40 shadow-glow-indigo'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-cyber-card/60'
                  }`
                }
              >
                <Icon className="w-4 h-4" />
                <span>{item.name}</span>
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Health Indicator */}
        <div className="pt-4 border-t border-cyber-border/60">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400 px-2 py-1.5 rounded-lg bg-cyber-card/80 border border-cyber-border">
            <span className="flex items-center space-x-2">
              <span
                className={`w-2 h-2 rounded-full ${
                  backendHealth === 'healthy' ? 'bg-emerald-400 shadow-[0_0_8px_#10B981]' : 'bg-rose-500'
                }`}
              />
              <span className="text-[11px]">{backendHealth === 'healthy' ? 'API Online' : 'API Offline'}</span>
            </span>
            <span className="text-[10px] text-slate-500">v1.0.0</span>
          </div>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="md:hidden flex items-center justify-between p-4 glass-panel border-b border-cyber-border sticky top-0 z-30">
        <div className="flex items-center space-x-2.5">
          <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center">
            <ShieldAlert className="w-5 h-5 text-white" />
          </div>
          <span className="font-mono font-bold text-base text-white">DroidSleuth</span>
        </div>
        <button
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
          className="p-2 rounded-lg bg-cyber-card text-slate-300 border border-cyber-border"
        >
          {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </header>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="md:hidden fixed inset-0 z-40 bg-cyber-dark/95 backdrop-blur-md p-6 flex flex-col space-y-4">
          <div className="flex justify-between items-center pb-4 border-b border-cyber-border">
            <span className="font-mono font-bold text-lg text-white">Navigation</span>
            <button onClick={() => setMobileMenuOpen(false)}>
              <X className="w-6 h-6 text-slate-400" />
            </button>
          </div>
          <nav className="flex-1 space-y-2">
            {navItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setMobileMenuOpen(false)}
                className="flex items-center space-x-3 px-4 py-3 rounded-xl text-slate-200 bg-cyber-card border border-cyber-border"
              >
                <item.icon className="w-5 h-5 text-indigo-400" />
                <span>{item.name}</span>
              </NavLink>
            ))}
          </nav>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 p-4 md:p-6 overflow-y-auto">
        {/* Floating Topbar */}
        <div className="hidden md:flex items-center justify-between p-3.5 px-6 rounded-2xl glass-panel border border-cyber-border mb-6 shadow-glass">
          <div className="flex items-center space-x-3 text-xs font-mono text-slate-400">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>Static Application Security Testing Engine</span>
            <span className="text-slate-600">•</span>
            <span className="text-slate-300">Android APK Assessment</span>
          </div>

          <div className="flex items-center space-x-4">
            <NavLink
              to="/"
              className="flex items-center space-x-1.5 text-xs font-mono text-slate-400 hover:text-indigo-300 transition"
            >
              <span>Landing Page</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </NavLink>
            <div className="w-px h-4 bg-cyber-border" />
            <button
              onClick={handleRunDemo}
              disabled={loadingDemo}
              className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-medium transition shadow-glow-indigo disabled:opacity-50"
            >
              {loadingDemo ? 'Running...' : 'Demo Benchmark'}
            </button>
          </div>
        </div>

        {/* Dynamic Page Outlet */}
        <main className="flex-1 pb-12">
          {children}
        </main>
      </div>
    </div>
  );
};
