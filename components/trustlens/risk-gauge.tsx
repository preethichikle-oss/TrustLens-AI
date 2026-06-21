"use client";

import React, { useEffect, useState } from 'react';
import { cn } from '@/lib/utils';

interface RiskGaugeProps {
  score: number;
  label?: string;
  showLabel?: boolean;
  size?: 'sm' | 'md' | 'lg';
  animated?: boolean;
}

export function RiskGauge({
  score,
  label,
  showLabel = true,
  size = 'md',
  animated = true
}: RiskGaugeProps) {
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    if (animated) {
      const duration = 1500;
      const startTime = Date.now();
      const startScore = displayScore;

      const animate = () => {
        const elapsed = Date.now() - startTime;
        const progress = Math.min(elapsed / duration, 1);

        // Easing function
        const easeOutCubic = 1 - Math.pow(1 - progress, 3);
        const currentScore = Math.round(startScore + (score - startScore) * easeOutCubic);

        setDisplayScore(currentScore);

        if (progress < 1) {
          requestAnimationFrame(animate);
        }
      };

      requestAnimationFrame(animate);
    } else {
      setDisplayScore(score);
    }
  }, [score, animated]);

  const getColor = (s: number) => {
    if (s >= 75) return { main: '#ef4444', glow: 'rgba(239, 68, 68, 0.5)' }; // Critical - Red
    if (s >= 50) return { main: '#f97316', glow: 'rgba(249, 115, 22, 0.5)' }; // High - Orange
    if (s >= 30) return { main: '#eab308', glow: 'rgba(234, 179, 8, 0.5)' }; // Medium - Yellow
    return { main: '#22c55e', glow: 'rgba(34, 197, 94, 0.5)' }; // Low - Green
  };

  const colors = getColor(displayScore);
  const rotation = (displayScore / 100) * 180 - 90;

  const sizeClasses = {
    sm: { container: 'w-32 h-20', font: 'text-2xl', needle: 60, center: 24 },
    md: { container: 'w-48 h-28', font: 'text-4xl', needle: 90, center: 28 },
    lg: { container: 'w-64 h-36', font: 'text-5xl', needle: 120, center: 36 },
  };

  const config = sizeClasses[size];

  return (
    <div className="flex flex-col items-center">
      <div
        className={cn("relative", config.container)}
        style={{
          background: `conic-gradient(from -180deg,
            #22c55e 0deg,
            #22c55e 54deg,
            #eab308 54deg,
            #eab308 90deg,
            #f97316 90deg,
            #f97316 126deg,
            #ef4444 126deg,
            #ef4444 180deg
          )`,
          borderRadius: '999px 999px 0 0',
        }}
      >
        {/* Inner dark circle for gauge face */}
        <div className="absolute inset-1 rounded-t-full bg-background">
          {/* Tick marks */}
          <div className="absolute inset-0 overflow-hidden rounded-t-full">
            {[0, 25, 50, 75, 100].map((tick, i) => (
              <div
                key={tick}
                className="absolute w-full h-full flex items-start justify-center pt-1"
                style={{ transform: `rotate(${(tick / 100) * 180 - 180}deg)` }}
              >
                <span
                  className="text-xs text-muted-foreground font-mono"
                  style={{
                    transform: `rotate(${180 - (tick / 100) * 180}deg)`,
                    transformOrigin: 'center',
                  }}
                >
                  {tick}
                </span>
              </div>
            ))}
          </div>

          {/* Needle */}
          <div
            className="absolute bottom-1/2 left-1/2 origin-bottom transition-transform duration-300"
            style={{
              width: 3,
              height: config.needle,
              transform: `translateX(-50%) rotate(${rotation}deg)`,
            }}
          >
            <div
              className="w-full h-full rounded-full shadow-lg"
              style={{
                background: `linear-gradient(to top, ${colors.main}, ${colors.main}dd)`,
                boxShadow: `0 0 10px ${colors.glow}`,
              }}
            />
          </div>

          {/* Center dot */}
          <div
            className="absolute bottom-1/2 left-1/2 rounded-full bg-border"
            style={{
              width: config.center,
              height: config.center,
              transform: 'translate(-50%, 50%)',
            }}
          >
            <div
              className="absolute inset-1 rounded-full"
              style={{ background: colors.main }}
            />
          </div>
        </div>
      </div>

      {/* Score display */}
      <div className={cn("mt-3 font-bold font-mono", config.font)}>
        <span style={{ color: colors.main }}>{displayScore}</span>
        <span className="text-muted-foreground text-lg">/100</span>
      </div>

      {showLabel && label && (
        <div className="mt-1 text-sm text-muted-foreground">{label}</div>
      )}
    </div>
  );
}

// Linear confidence meter
interface ConfidenceMeterProps {
  value: number;
  label?: string;
}

export function ConfidenceMeter({ value, label }: ConfidenceMeterProps) {
  const percentage = Math.round(value * 100);

  return (
    <div className="w-full">
      <div className="flex justify-between items-center mb-1">
        <span className="text-sm text-muted-foreground">{label || 'Confidence'}</span>
        <span className="text-sm font-mono text-foreground">{percentage}%</span>
      </div>
      <div className="h-2 rounded-full bg-muted overflow-hidden">
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{
            width: `${percentage}%`,
            background: `linear-gradient(90deg, hsl(185 100% 50%), hsl(150 85% 45%))`,
          }}
        />
      </div>
    </div>
  );
}

// Compact risk badge
interface RiskBadgeProps {
  level: string;
  size?: 'sm' | 'md' | 'lg';
  showPulse?: boolean;
}

export function RiskBadge({ level, size = 'md', showPulse = true }: RiskBadgeProps) {
  const config = {
    LOW: { color: 'bg-success', text: 'text-success-foreground', border: 'border-success' },
    MEDIUM: { color: 'bg-warning', text: 'text-warning-foreground', border: 'border-warning' },
    HIGH: { color: 'bg-orange-600', text: 'text-white', border: 'border-orange-500' },
    CRITICAL: { color: 'bg-destructive', text: 'text-destructive-foreground', border: 'border-destructive' },
  };

  const currentConfig = config[level as keyof typeof config] || config.LOW;

  const sizeClasses = {
    sm: 'px-2 py-0.5 text-xs',
    md: 'px-3 py-1 text-sm',
    lg: 'px-4 py-2 text-base',
  };

  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md font-semibold uppercase tracking-wider",
        currentConfig.color,
        currentConfig.text,
        sizeClasses[size],
        showPulse && level === 'CRITICAL' && 'animate-pulse'
      )}
      style={{
        boxShadow: level === 'CRITICAL' ? '0 0 15px rgba(239, 68, 68, 0.5)' : undefined,
      }}
    >
      {level}
    </span>
  );
}
