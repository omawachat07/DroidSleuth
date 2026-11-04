import React, { useEffect, useState } from 'react';
import { Settings, Shield, Cpu, CheckCircle2 } from 'lucide-react';
import { api } from '../services/api';

export const SettingsPage: React.FC = () => {
  const [health, setHealth] = useState<any>(null);

  useEffect(() => {
    api.getHealth()
      .then(setHealth)
      .catch(console.error);
  }, []);

  const activeRules = [
    { id: 'RULE-MAN-DEBUGGABLE', title: 'Application Is Debuggable', sev: 'CRITICAL', cat: 'MANIFEST', cwe: 'CWE-215' },
    { id: 'RULE-MAN-CLEARTEXT', title: 'Cleartext Network Traffic Allowed', sev: 'HIGH', cat: 'NETWORK', cwe: 'CWE-319' },
    { id: 'RULE-MAN-BACKUP', title: 'Application Data Backup Enabled', sev: 'MEDIUM', cat: 'STORAGE', cwe: 'CWE-200' },
    { id: 'RULE-MAN-EXPORTED-ACTIVITY', title: 'Exported Activity Without Permission', sev: 'HIGH', cat: 'MANIFEST', cwe: 'CWE-926' },
    { id: 'RULE-MAN-EXPORTED-PROVIDER', title: 'Exported Content Provider Without Guard', sev: 'CRITICAL', cat: 'MANIFEST', cwe: 'CWE-926' },
    { id: 'RULE-SRC-AWS-KEY', title: 'Hardcoded AWS Access Key ID', sev: 'CRITICAL', cat: 'CRYPTOGRAPHY', cwe: 'CWE-798' },
    { id: 'RULE-SRC-GOOGLE-API', title: 'Exposed Google Cloud / Maps API Key', sev: 'HIGH', cat: 'CRYPTOGRAPHY', cwe: 'CWE-798' },
    { id: 'RULE-SRC-PRIVATE-KEY', title: 'Embedded Cryptographic Private Key', sev: 'CRITICAL', cat: 'CRYPTOGRAPHY', cwe: 'CWE-312' },
    { id: 'RULE-SRC-ECB-CIPHER', title: 'Insecure Electronic Codebook (ECB) Mode', sev: 'HIGH', cat: 'CRYPTOGRAPHY', cwe: 'CWE-327' },
    { id: 'RULE-SRC-TRUST-ALL-CERTS', title: 'TLS Certificate Validation Disabled', sev: 'CRITICAL', cat: 'NETWORK', cwe: 'CWE-295' },
    { id: 'RULE-SRC-WORLD-READABLE', title: 'MODE_WORLD_READABLE File Creation', sev: 'HIGH', cat: 'STORAGE', cwe: 'CWE-732' },
  ];

  return (
    <div className="space-y-6">
      {/* Title */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass">
        <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
          <Settings className="w-5 h-5 text-indigo-400" />
          <span>Platform Configuration & Engine Health</span>
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Inspect backend environment health, decompilation capabilities, and static detection rule catalogues.
        </p>
      </div>

      {/* Environment Diagnostics */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="glass-panel p-5 rounded-2xl border border-cyber-border space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Backend API</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-lg font-bold font-mono text-white">FastAPI v{health?.version || '1.0.0'}</div>
          <p className="text-[11px] font-mono text-slate-500">Database: {health?.database || 'connected'}</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Decompiler Mode</span>
            <Cpu className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-lg font-bold font-mono text-white">
            {health?.jadx_available ? 'JADX Subprocess' : 'Native DEX Engine'}
          </div>
          <p className="text-[11px] font-mono text-slate-500">
            {health?.jadx_available ? 'External JADX available on PATH' : 'Pure Python DEX AST & String Pool'}
          </p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-cyber-border space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-slate-400 uppercase">Upload Boundaries</span>
            <Shield className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-lg font-bold font-mono text-white">50 MB Ceiling</div>
          <p className="text-[11px] font-mono text-slate-500">Zip Slip & Bomb Protection Active</p>
        </div>
      </div>

      {/* Rules Catalogue */}
      <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-4">
        <div>
          <h3 className="text-sm font-mono font-bold text-white">Active Detection Rules Catalogue</h3>
          <p className="text-xs text-slate-400">Deterministic security audit rules evaluated during analysis</p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-cyber-border text-slate-400 bg-cyber-dark/40">
                <th className="py-2.5 px-3">Rule Identifier</th>
                <th className="py-2.5 px-3">Title / Weakness</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">CWE Mapping</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/40">
              {activeRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-cyber-card/60 transition">
                  <td className="py-2.5 px-3 text-indigo-300 font-semibold">{rule.id}</td>
                  <td className="py-2.5 px-3 text-white">{rule.title}</td>
                  <td className="py-2.5 px-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      rule.sev === 'CRITICAL' ? 'bg-rose-500/15 text-rose-400 border border-rose-500/30' :
                      rule.sev === 'HIGH' ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30' :
                      'bg-yellow-500/15 text-yellow-400 border border-yellow-500/30'
                    }`}>
                      {rule.sev}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">{rule.cat}</td>
                  <td className="py-2.5 px-3 text-cyan-400">{rule.cwe}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
