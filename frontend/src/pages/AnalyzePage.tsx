import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  UploadCloud, 
  AlertCircle, 
  Terminal, 
  CheckCircle2, 
  Loader2, 
  ArrowRight
} from 'lucide-react';
import { api } from '../services/api';
import type { Analysis } from '../types';

export const AnalyzePage: React.FC = () => {
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [currentAnalysis, setCurrentAnalysis] = useState<Analysis | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [isDragOver, setIsDragOver] = useState(false);
  const navigate = useNavigate();
  const pollingRef = useRef<number | null>(null);

  const addLog = (msg: string) => {
    setLogs((prev) => [...prev, `[${new Date().toLocaleTimeString()}] ${msg}`]);
  };

  const handleFileDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const validateAndSetFile = (selectedFile: File) => {
    if (!selectedFile.name.toLowerCase().endsWith('.apk')) {
      setError('Invalid file type. Only Android package (.apk) files are accepted.');
      setFile(null);
      return;
    }
    if (selectedFile.size > 50 * 1024 * 1024) {
      setError('File exceeds maximum upload limit of 50MB.');
      setFile(null);
      return;
    }
    setError(null);
    setFile(selectedFile);
  };

  const handleStartAnalysis = async () => {
    if (!file) return;
    try {
      setUploading(true);
      setError(null);
      setLogs([]);
      addLog(`Initiating upload for ${file.name} (${(file.size / (1024 * 1024)).toFixed(2)} MB)...`);

      const analysis = await api.uploadAPK(file);
      setCurrentAnalysis(analysis);
      addLog(`Upload acknowledged. Assigned Analysis ID: ${analysis.id}`);
      addLog('Enqueued into isolated static analysis pipeline.');

      startPolling(analysis.id);
    } catch (err) {
      setError((err as Error).message);
      setUploading(false);
    }
  };

  const startPolling = (id: string) => {
    pollingRef.current = window.setInterval(async () => {
      try {
        const statusData = await api.getAnalysisStatus(id);
        setCurrentAnalysis((prev) => prev ? { ...prev, ...statusData } : statusData);

        if (statusData.current_stage === 'INTEGRITY_CHECK') {
          addLog('Stage 1: Verifying Zip magic bytes and computing cryptographic hashes (SHA-256)...');
        } else if (statusData.current_stage === 'MANIFEST_PARSING') {
          addLog('Stage 2: Decoding binary AndroidManifest.xml and extracting exported components...');
        } else if (statusData.current_stage === 'MANIFEST_RULES') {
          addLog('Stage 3: Running Manifest security rules against configuration flags...');
        } else if (statusData.current_stage === 'STATIC_ANALYSIS') {
          addLog('Stage 4: Inspecting Dalvik bytecode and decompiled source code for secrets & cryptography...');
        } else if (statusData.current_stage === 'RISK_SCORING') {
          addLog('Stage 5: Calculating composite risk rating and normalizing evidence snippets...');
        }

        if (statusData.status === 'COMPLETED') {
          addLog(`Analysis successfully completed! Risk Score: ${statusData.risk_score}/100 (${statusData.risk_level})`);
          if (pollingRef.current) clearInterval(pollingRef.current);
          setUploading(false);
        } else if (statusData.status === 'FAILED') {
          addLog(`Analysis failed: ${statusData.failure_reason || 'Unknown pipeline exception'}`);
          if (pollingRef.current) clearInterval(pollingRef.current);
          setUploading(false);
          setError(statusData.failure_reason || 'Analysis execution failed');
        }
      } catch {
        if (pollingRef.current) clearInterval(pollingRef.current);
        setUploading(false);
        setError('Lost connection to backend during polling');
      }
    }, 1500);
  };

  useEffect(() => {
    return () => {
      if (pollingRef.current) clearInterval(pollingRef.current);
    };
  }, []);

  const stages = [
    { key: 'INTEGRITY_CHECK', label: '1. Integrity & Archive Guard' },
    { key: 'MANIFEST_PARSING', label: '2. Binary XML Manifest Parser' },
    { key: 'MANIFEST_RULES', label: '3. Component & Permission Audit' },
    { key: 'STATIC_ANALYSIS', label: '4. Decompiled Source & DEX Scan' },
    { key: 'RISK_SCORING', label: '5. Risk Scoring & Normalization' },
  ];

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Title */}
      <div className="p-6 rounded-2xl glass-panel border border-cyber-border shadow-glass">
        <h2 className="text-xl font-bold font-mono text-white flex items-center space-x-2">
          <UploadCloud className="w-5 h-5 text-indigo-400" />
          <span>New Android Package Intake Studio</span>
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Upload an Android `.apk` package for automated static vulnerability and configuration assessment.
        </p>
      </div>

      {/* Error alert */}
      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-center space-x-2">
          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Upload Dropzone */}
      {!currentAnalysis && (
        <div
          onDragOver={(e) => { e.preventDefault(); setIsDragOver(true); }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={handleFileDrop}
          className={`border-2 border-dashed rounded-2xl p-10 text-center transition-all duration-200 glass-panel ${
            isDragOver ? 'border-indigo-500 bg-indigo-500/10 shadow-glow-indigo' : 'border-cyber-border hover:border-indigo-500/40'
          }`}
        >
          <input
            type="file"
            id="apk-upload"
            accept=".apk"
            onChange={handleFileInput}
            className="hidden"
          />

          <div className="flex flex-col items-center justify-center space-y-3">
            <div className="w-14 h-14 rounded-2xl bg-indigo-500/10 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
              <UploadCloud className="w-7 h-7" />
            </div>

            {file ? (
              <div className="space-y-1">
                <p className="font-mono text-sm font-semibold text-white">{file.name}</p>
                <p className="font-mono text-xs text-slate-400">
                  Size: {(file.size / (1024 * 1024)).toFixed(2)} MB • Ready for static inspection
                </p>
              </div>
            ) : (
              <div className="space-y-1">
                <p className="font-mono text-sm font-medium text-slate-200">
                  Drag and drop your Android APK file here
                </p>
                <p className="font-mono text-xs text-slate-500">
                  Maximum file size: 50MB • Supported format: .apk
                </p>
              </div>
            )}

            <div className="pt-2 flex items-center space-x-3">
              <label
                htmlFor="apk-upload"
                className="px-4 py-2 rounded-xl bg-cyber-card hover:bg-cyber-card/80 text-slate-200 border border-cyber-border text-xs font-mono font-medium cursor-pointer transition"
              >
                {file ? 'Select Different File' : 'Browse Local Files'}
              </label>

              {file && (
                <button
                  onClick={handleStartAnalysis}
                  disabled={uploading}
                  className="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-semibold transition shadow-glow-indigo flex items-center space-x-1.5 disabled:opacity-50"
                >
                  {uploading ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Ingesting...</span>
                    </>
                  ) : (
                    <>
                      <span>Execute Analysis</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </>
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Progress & Live Pipeline View */}
      {currentAnalysis && (
        <div className="space-y-6">
          {/* Progress Bar Panel */}
          <div className="glass-panel p-6 rounded-2xl border border-cyber-border space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-mono font-bold text-white flex items-center space-x-2">
                  <span>Static Pipeline Progress</span>
                  {currentAnalysis.status === 'PROCESSING' && (
                    <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                  )}
                  {currentAnalysis.status === 'COMPLETED' && (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  )}
                </h3>
                <p className="text-xs text-slate-400 mt-0.5 font-mono">
                  Target: {currentAnalysis.filename}
                </p>
              </div>

              <div className="text-right">
                <span className="text-xl font-bold font-mono text-indigo-400">
                  {currentAnalysis.progress}%
                </span>
              </div>
            </div>

            {/* Visual Bar */}
            <div className="w-full h-2.5 rounded-full bg-cyber-dark overflow-hidden border border-cyber-border">
              <div
                className={`h-full transition-all duration-500 ${
                  currentAnalysis.status === 'FAILED'
                    ? 'bg-rose-500'
                    : 'bg-gradient-to-r from-indigo-500 to-cyan-400'
                }`}
                style={{ width: `${currentAnalysis.progress}%` }}
              />
            </div>

            {/* Stages checklist */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-2">
              {stages.map((stage) => {
                const isFinished = currentAnalysis.progress === 100 || 
                  (stage.key === 'INTEGRITY_CHECK' && currentAnalysis.progress >= 35) ||
                  (stage.key === 'MANIFEST_PARSING' && currentAnalysis.progress >= 50) ||
                  (stage.key === 'MANIFEST_RULES' && currentAnalysis.progress >= 75) ||
                  (stage.key === 'STATIC_ANALYSIS' && currentAnalysis.progress >= 90);

                const isCurrent = currentAnalysis.current_stage === stage.key;

                return (
                  <div
                    key={stage.key}
                    className={`flex items-center space-x-2.5 p-2 rounded-lg text-xs font-mono border ${
                      isFinished
                        ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20'
                        : isCurrent
                        ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30 animate-pulse'
                        : 'bg-cyber-card/40 text-slate-500 border-cyber-border/40'
                    }`}
                  >
                    {isFinished ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    ) : isCurrent ? (
                      <Loader2 className="w-3.5 h-3.5 text-indigo-400 animate-spin shrink-0" />
                    ) : (
                      <div className="w-3.5 h-3.5 rounded-full border border-slate-600 shrink-0" />
                    )}
                    <span className="truncate">{stage.label}</span>
                  </div>
                );
              })}
            </div>

            {/* Results CTA */}
            {currentAnalysis.status === 'COMPLETED' && (
              <div className="pt-4 flex justify-end">
                <button
                  onClick={() => navigate(`/analyses/${currentAnalysis.id}`)}
                  className="px-6 py-2.5 rounded-xl bg-gradient-to-r from-emerald-600 to-indigo-600 hover:from-emerald-500 hover:to-indigo-500 text-white text-xs font-mono font-semibold transition shadow-glow-indigo flex items-center space-x-2"
                >
                  <span>Inspect Assessment Results</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            )}
          </div>

          {/* Terminal Logs Output */}
          <div className="glass-panel rounded-2xl border border-cyber-border overflow-hidden">
            <div className="px-4 py-2.5 bg-cyber-dark border-b border-cyber-border flex items-center justify-between text-xs font-mono text-slate-400">
              <div className="flex items-center space-x-2">
                <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                <span>Execution Logs Stream</span>
              </div>
              <span className="text-[10px] text-slate-500">Live Socket Output</span>
            </div>
            <div className="p-4 bg-cyber-dark/80 font-mono text-xs text-slate-300 space-y-1.5 max-h-56 overflow-y-auto">
              {logs.map((log, i) => (
                <div key={i} className="flex space-x-2">
                  <span className="text-cyan-400 select-none">&gt;</span>
                  <span className="leading-relaxed">{log}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
