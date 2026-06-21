"use client";

import React from 'react';
import { Shield } from 'lucide-react';

export function Footer() {
  return (
    <footer className="w-full border-t border-border/30 py-4 px-6 bg-card/20">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          <span className="text-xs text-muted-foreground">
            TrustLens AI — Enterprise Multi-Modal Security Scanner
          </span>
        </div>
        <span className="text-xs text-muted-foreground/50">
          Privacy-First Threat Detection
        </span>
      </div>
    </footer>
  );
}

export function Header() {
  return null; // Header is now part of the sidebar layout
}
