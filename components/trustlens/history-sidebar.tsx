"use client";

import React, { useState, useEffect } from 'react';
import { History, FileText, Link, Smartphone, QrCode, Mail, Image, Trash2, RefreshCw, ChevronRight, Clock } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import type { HistoryResponse } from '@/lib/api';

interface HistorySidebarProps {
  userId?: string;
  onSelectScan: (scan: HistoryResponse) => void;
  onRefresh: () => void;
  isOpen: boolean;
  onClose: () => void;
}

const contentTypeIcons: Record<string, React.ReactNode> = {
  document: <FileText className="w-4 h-4" />,
  url: <Link className="w-4 h-4" />,
  apk: <Smartphone className="w-4 h-4" />,
  qr: <QrCode className="w-4 h-4" />,
  qr_code: <QrCode className="w-4 h-4" />,
  email: <Mail className="w-4 h-4" />,
  image: <Image className="w-4 h-4" />,
};

// Local storage key for history
const HISTORY_STORAGE_KEY = 'trustlens_history';

export function HistorySidebar({ userId, onSelectScan, onRefresh, isOpen, onClose }: HistorySidebarProps) {
  const [history, setHistory] = useState<HistoryResponse[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
    loadHistory();
  }, [userId]);

  const loadHistory = () => {
    setIsLoading(true);
    // Load from localStorage for demo (would use API in production)
    const stored = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (stored) {
      try {
        setHistory(JSON.parse(stored));
      } catch (e) {
        setHistory([]);
      }
    }
    setIsLoading(false);
  };

  const clearHistory = () => {
    localStorage.removeItem(HISTORY_STORAGE_KEY);
    setHistory([]);
  };

  const formatDate = (dateStr: string) => {
    try {
      const date = new Date(dateStr);
      return date.toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return 'Unknown date';
    }
  };

  const getRiskColor = (level: string) => {
    switch (level?.toUpperCase()) {
      case 'LOW': return 'text-success';
      case 'MEDIUM': return 'text-warning';
      case 'HIGH': return 'text-orange-500';
      case 'CRITICAL': return 'text-destructive';
      default: return 'text-muted-foreground';
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-y-0 right-0 w-80 bg-background border-l border-border shadow-2xl z-50 animate-slide-in-right">
      <div className="flex flex-col h-full">
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b border-border">
          <div className="flex items-center gap-2">
            <History className="w-5 h-5 text-primary" />
            <h2 className="text-lg font-semibold text-foreground">Scan History</h2>
          </div>
          <button
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground transition-colors"
          >
            <ChevronRight className="w-5 h-5" />
          </button>
        </div>

        {/* Actions */}
        <div className="flex gap-2 p-4 border-b border-border/50">
          <Button
            variant="outline"
            size="sm"
            onClick={loadHistory}
            disabled={isLoading}
            className="flex-1"
          >
            <RefreshCw className={cn("w-4 h-4 mr-1", isLoading && "animate-spin")} />
            Refresh
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={clearHistory}
            className="text-destructive hover:text-destructive"
          >
            <Trash2 className="w-4 h-4" />
          </Button>
        </div>

        {/* History List */}
        <ScrollArea className="flex-1">
          <div className="p-4 space-y-3">
            {history.length === 0 ? (
              <div className="text-center py-8">
                <History className="w-12 h-12 text-muted-foreground/50 mx-auto mb-3" />
                <p className="text-sm text-muted-foreground">No scan history yet</p>
                <p className="text-xs text-muted-foreground/75 mt-1">
                  Past scans will appear here
                </p>
              </div>
            ) : (
              history.map((scan) => (
                <Card
                  key={scan.id || scan.created_at}
                  className="bg-card/50 border-border/50 hover:border-primary/50 cursor-pointer transition-all duration-200"
                  onClick={() => onSelectScan(scan)}
                >
                  <CardContent className="p-3">
                    <div className="flex items-start gap-3">
                      <div className={cn(
                        "w-10 h-10 rounded-lg flex items-center justify-center",
                        getRiskColor(scan.risk_level),
                        "bg-muted/50"
                      )}>
                        {contentTypeIcons[scan.content_type] || <FileText className="w-4 h-4" />}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-medium text-foreground truncate">
                            {scan.filename || scan.content_type.toUpperCase()}
                          </span>
                          <Badge
                            variant="outline"
                            className={cn(
                              "text-xs",
                              scan.risk_level === 'LOW' && "border-success text-success",
                              scan.risk_level === 'MEDIUM' && "border-warning text-warning",
                              scan.risk_level === 'HIGH' && "border-orange-500 text-orange-500",
                              scan.risk_level === 'CRITICAL' && "border-destructive text-destructive"
                            )}
                          >
                            {scan.risk_score}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-1 mt-1">
                          <Clock className="w-3 h-3 text-muted-foreground" />
                          <span className="text-xs text-muted-foreground">
                            {formatDate(scan.created_at)}
                          </span>
                        </div>
                        <p className="text-xs text-muted-foreground mt-1 truncate">
                          {scan.verdict}
                        </p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </ScrollArea>

        {/* Footer Stats */}
        <div className="p-4 border-t border-border/50 bg-muted/20">
          <div className="grid grid-cols-3 gap-2 text-center">
            <div>
              <div className="text-2xl font-bold text-foreground">{history.length}</div>
              <div className="text-xs text-muted-foreground">Total Scans</div>
            </div>
            <div>
              <div className="text-2xl font-bold text-success">
                {history.filter(s => s.risk_level === 'LOW').length}
              </div>
              <div className="text-xs text-muted-foreground">Safe</div>
            </div>
            <div>
              <div className="text-2xl font-bold text-destructive">
                {history.filter(s => ['HIGH', 'CRITICAL'].includes(s.risk_level)).length}
              </div>
              <div className="text-xs text-muted-foreground">Dangerous</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// Helper to save scan to local storage
export function saveScanLocally(scan: HistoryResponse) {
  if (typeof window === 'undefined') return;
  const stored = localStorage.getItem(HISTORY_STORAGE_KEY);
  let history: HistoryResponse[] = [];

  try {
    history = stored ? JSON.parse(stored) : [];
  } catch {
    history = [];
  }

  // Add new scan at the beginning
  history = [scan, ...history.slice(0, 49)]; // Keep last 50

  localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
}
