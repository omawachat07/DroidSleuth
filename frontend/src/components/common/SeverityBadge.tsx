import React from 'react';
import type { SeverityLevel } from '../../types';

interface Props {
  severity: SeverityLevel | string;
  size?: 'sm' | 'md' | 'lg';
}

export const SeverityBadge: React.FC<Props> = ({ severity, size = 'md' }) => {
  const sev = severity.toUpperCase() as SeverityLevel;

  const styles: Record<SeverityLevel, string> = {
    CRITICAL: 'bg-rose-500/15 text-rose-400 border-rose-500/30 shadow-[0_0_12px_rgba(244,63,94,0.2)]',
    HIGH: 'bg-amber-500/15 text-amber-400 border-amber-500/30 shadow-[0_0_12px_rgba(245,158,11,0.2)]',
    MEDIUM: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
    LOW: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    INFO: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  };

  const sizeClasses = {
    sm: 'px-2 py-0.5 text-xs',
    md: 'px-2.5 py-1 text-xs tracking-wide',
    lg: 'px-3 py-1.5 text-sm font-semibold',
  };

  const badgeStyle = styles[sev] || styles.INFO;

  return (
    <span
      className={`inline-flex items-center font-mono font-medium rounded-md border uppercase ${badgeStyle} ${sizeClasses[size]}`}
    >
      <span className="w-1.5 h-1.5 rounded-full bg-current mr-1.5 animate-pulse" />
      {severity}
    </span>
  );
};
