import React from 'react';
import { Info, ShieldAlert, Award, Layers } from 'lucide-react';

export const AboutPage: React.FC = () => {
  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Title */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass">
        <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
          <Info className="w-5 h-5 text-indigo-400" />
          <span>About DroidSleuth</span>
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          A static application security testing platform engineered for mobile AppSec practitioners.
        </p>
      </div>

      {/* Main Philosophy Card */}
      <div className="glass-panel p-8 rounded-2xl border border-cyber-border space-y-4">
        <div className="flex items-center space-x-3 mb-2">
          <div className="w-9 h-9 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center text-indigo-300">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-mono font-bold text-white">Project Identity & Purpose</h3>
            <p className="text-xs text-slate-400 font-mono">Independent Full-Stack Android Security Engineering</p>
          </div>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed font-sans">
          DroidSleuth is designed to bridge the gap between high-level architectural configuration audits and granular, code-level static analysis for Android mobile packages. Rather than functioning as a black-box scanner or a superficial UI mockup, DroidSleuth implements a verifiable pipeline: pure Python binary XML decoding, Dalvik Executable (DEX) string pool inspection, sandboxed JADX process supervision, deterministic pattern matching, and an explainable mathematical risk formula.
        </p>
      </div>

      {/* OWASP MASVS & CWE Alignment */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-3">
          <div className="flex items-center space-x-2 text-indigo-400">
            <Award className="w-5 h-5" />
            <h4 className="text-sm font-mono font-bold text-white">OWASP MASVS Alignment</h4>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Mapped directly against the Mobile Application Security Verification Standard:
          </p>
          <ul className="text-xs font-mono text-slate-300 space-y-1.5 list-disc pl-4">
            <li><strong>MASVS-STORAGE</strong>: Insecure shared preferences & world-readable permissions.</li>
            <li><strong>MASVS-CRYPTO</strong>: Insecure ECB modes & broken MD5/SHA-1 hashing.</li>
            <li><strong>MASVS-NETWORK</strong>: Permissive TLS certificate trust & cleartext traffic.</li>
            <li><strong>MASVS-PLATFORM</strong>: Exported IPC activities, services, & content providers.</li>
          </ul>
        </div>

        <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-3">
          <div className="flex items-center space-x-2 text-cyan-400">
            <Layers className="w-5 h-5" />
            <h4 className="text-sm font-mono font-bold text-white">Zero Runtime Execution</h4>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Safety guarantees for analyzing untrusted binaries:
          </p>
          <ul className="text-xs font-mono text-slate-300 space-y-1.5 list-disc pl-4">
            <li><strong>Strict Static Parsing</strong>: No APK installation or native binary execution.</li>
            <li><strong>Archive Defenses</strong>: Rejection of Zip Slip paths and Zip Bomb decompression ratios.</li>
            <li><strong>Subprocess Fencing</strong>: 120-second timeout boundaries and capped JVM heap.</li>
            <li><strong>Ephemeral Cleanup</strong>: Decompiled source scratch trees wiped immediately.</li>
          </ul>
        </div>
      </div>

      {/* Technology Stack Credits */}
      <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-3">
        <h4 className="text-sm font-mono font-bold text-white">Technology Stack</h4>
        <div className="flex flex-wrap gap-2 text-xs font-mono">
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">FastAPI</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">Pydantic v2</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">SQLAlchemy 2.0</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">React 18</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">TypeScript</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">Tailwind CSS</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">ReportLab</span>
          <span className="px-3 py-1 rounded-lg bg-cyber-dark border border-cyber-border text-slate-300">JADX Decompiler</span>
        </div>
      </div>
    </div>
  );
};
