export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type ConfidenceLevel = 'CONFIRMED' | 'HIGH' | 'MEDIUM' | 'LOW';
export type AnalysisStatus = 'QUEUED' | 'PROCESSING' | 'COMPLETED' | 'FAILED';

export interface Evidence {
  id: string;
  snippet: string;
  context_type: string;
}

export interface Finding {
  id: string;
  analysis_id: string;
  rule_id: string;
  title: string;
  category: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  description: string;
  remediation: string;
  cwe_id?: string;
  target_file?: string;
  line_number?: number;
  evidence_items: Evidence[];
}

export interface APKMetadata {
  sha256: string;
  md5: string;
  package_name?: string;
  version_name?: string;
  version_code?: number;
  min_sdk?: number;
  target_sdk?: number;
  total_files: number;
  permissions: string[];
  exported_components: {
    activities?: number;
    services?: number;
    receivers?: number;
    providers?: number;
    [key: string]: number | undefined;
  };
}

export interface Analysis {
  id: string;
  filename: string;
  file_size: number;
  status: AnalysisStatus;
  current_stage: string;
  progress: number;
  risk_score: number;
  risk_level: string;
  failure_reason?: string;
  created_at: string;
  completed_at?: string;
  metadata?: APKMetadata;
  findings?: Finding[];
  severity_counts?: Record<SeverityLevel, number>;
}

export interface DashboardStats {
  total_analyses: number;
  total_findings: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  info_findings: number;
  average_risk_score: number;
  recent_analyses: Analysis[];
  severity_distribution: Record<SeverityLevel, number>;
}
