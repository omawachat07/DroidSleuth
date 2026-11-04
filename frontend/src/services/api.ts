import type { Analysis, DashboardStats, Finding } from '../types';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1';

export const api = {
  async getHealth() {
    const res = await fetch(`${API_BASE_URL}/health`);
    if (!res.ok) throw new Error('Health check failed');
    return res.json();
  },

  async getDashboardStats(): Promise<DashboardStats> {
    const res = await fetch(`${API_BASE_URL}/dashboard/stats`);
    if (!res.ok) throw new Error('Failed to fetch dashboard metrics');
    return res.json();
  },

  async listAnalyses(limit = 50, offset = 0): Promise<Analysis[]> {
    const res = await fetch(`${API_BASE_URL}/analyses?limit=${limit}&offset=${offset}`);
    if (!res.ok) throw new Error('Failed to fetch analyses');
    return res.json();
  },

  async getAnalysisDetail(id: string): Promise<Analysis> {
    const res = await fetch(`${API_BASE_URL}/analyses/${id}`);
    if (!res.ok) throw new Error('Failed to fetch analysis details');
    return res.json();
  },

  async getAnalysisStatus(id: string) {
    const res = await fetch(`${API_BASE_URL}/analyses/${id}/status`);
    if (!res.ok) throw new Error('Failed to fetch analysis status');
    return res.json();
  },

  async uploadAPK(file: File): Promise<Analysis> {
    const formData = new FormData();
    formData.append('file', file);

    const res = await fetch(`${API_BASE_URL}/analyses`, {
      method: 'POST',
      body: formData,
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: 'Upload failed' }));
      throw new Error(err.detail || 'Upload failed');
    }
    return res.json();
  },

  async loadDemoAnalysis(): Promise<Analysis> {
    const res = await fetch(`${API_BASE_URL}/analyses/demo`, {
      method: 'POST',
    });
    if (!res.ok) throw new Error('Failed to load demo benchmark');
    return res.json();
  },

  async getFindings(
    analysisId: string,
    filters?: { severity?: string; category?: string; search?: string }
  ): Promise<Finding[]> {
    const params = new URLSearchParams();
    if (filters?.severity) params.append('severity', filters.severity);
    if (filters?.category) params.append('category', filters.category);
    if (filters?.search) params.append('search', filters.search);

    const res = await fetch(`${API_BASE_URL}/analyses/${analysisId}/findings?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch findings');
    return res.json();
  },

  getReportJsonUrl(analysisId: string) {
    return `${API_BASE_URL}/analyses/${analysisId}/reports/json`;
  },

  getReportPdfUrl(analysisId: string) {
    return `${API_BASE_URL}/analyses/${analysisId}/reports/pdf`;
  }
};
