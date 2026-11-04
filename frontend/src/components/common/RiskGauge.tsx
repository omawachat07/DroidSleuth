import React from 'react';

interface Props {
  score: number;
  level: string;
  size?: number;
}

export const RiskGauge: React.FC<Props> = ({ score, level, size = 160 }) => {
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  const getColor = (s: number) => {
    if (s >= 75) return '#F43F5E'; // Rose / Critical
    if (s >= 50) return '#F59E0B'; // Amber / High
    if (s >= 25) return '#EAB308'; // Yellow / Medium
    if (s > 0) return '#06B6D4';  // Cyan / Low
    return '#10B981';             // Emerald / Secure
  };

  const color = getColor(score);

  return (
    <div className="flex flex-col items-center justify-center relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="transform -rotate-90">
        {/* Background track */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke="#1C2638"
          strokeWidth={strokeWidth}
          fill="transparent"
        />
        {/* Animated Progress ring */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={color}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          fill="transparent"
          style={{
            transition: 'stroke-dashoffset 1s cubic-bezier(0.16, 1, 0.3, 1), stroke 0.5s ease',
            filter: `drop-shadow(0 0 10px ${color}66)`
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className="text-3xl font-bold font-mono tracking-tight text-white">{score}</span>
        <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Risk Score</span>
        <span
          className="text-xs font-mono font-semibold uppercase mt-0.5 px-2 py-0.5 rounded"
          style={{ color, backgroundColor: `${color}1A` }}
        >
          {level}
        </span>
      </div>
    </div>
  );
};
