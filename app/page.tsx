"use client";

import React, { useState, useCallback } from 'react';
import {
  Shield,
  ShieldCheck,
  FileSearch,
  Link,
  Smartphone,
  QrCode,
  Mail,
  Image,
  Lock,
  Zap,
  Eye,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  Home,
  Scan,
  Clock,
  Info,
  Globe,
  Brain,
  BarChart3,
  Search,
  Fingerprint,
  ArrowRight,
  MessageCircle,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ResultsDashboard } from '@/components/trustlens/results-dashboard';
import { HistorySidebar, saveScanLocally } from '@/components/trustlens/history-sidebar';
import { Footer } from '@/components/trustlens/footer';
import { AIAssistant } from '@/components/trustlens/ai-assistant';
import {
  URLScannerPage,
  DocumentScannerPage,
  EmailScannerPage,
  QRScannerPage,
  ScreenshotScannerPage,
  APKScannerPage,
} from '@/components/trustlens/scanner-pages';
import { type AnalysisResponse } from '@/lib/api';
import { toast } from 'sonner';

type ScannerType = 'url' | 'document' | 'email' | 'qr' | 'screenshot' | 'apk';
type View = 'home' | 'scanner' | 'results' | 'about' | 'assistant';
type SidebarPage = 'home' | 'scanner' | 'history' | 'about' | 'assistant';

const SCANNER_ITEMS = [
  { id: 'url' as ScannerType, label: 'URL Scanner', icon: Link },
  { id: 'document' as ScannerType, label: 'Document Scanner', icon: FileSearch },
  { id: 'email' as ScannerType, label: 'Email Scanner', icon: Mail },
  { id: 'qr' as ScannerType, label: 'QR Scanner', icon: QrCode },
  { id: 'screenshot' as ScannerType, label: 'Screenshot Scanner', icon: Image },
  { id: 'apk' as ScannerType, label: 'APK Scanner', icon: Smartphone },
];

export default function HomePage() {
  const [view, setView] = useState<View>('home');
  const [sidebarPage, setSidebarPage] = useState<SidebarPage>('home');
  const [scannerExpanded, setScannerExpanded] = useState(false);
  const [activeScanner, setActiveScanner] = useState<ScannerType | null>(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const handleResult = useCallback((data: AnalysisResponse) => {
    setResult(data);
    setView('results');

    saveScanLocally({
      id: data.scanId,
      user_id: 'local_user',
      content_type: data.contentType,
      filename: data.filename,
      risk_score: data.finalVerdict?.riskScore || 0,
      risk_level: data.finalVerdict?.riskLevel || 'UNKNOWN',
      verdict: data.finalVerdict?.verdict || '',
      created_at: data.timestamp,
    });
  }, []);

  const handleNewScan = useCallback(() => {
    setResult(null);
    setView('scanner');
  }, []);

  const handleScannerSelect = useCallback((scannerType: ScannerType) => {
    setActiveScanner(scannerType);
    setView('scanner');
    setSidebarPage('scanner');
  }, []);

  const handleScannerToggle = useCallback(() => {
    setScannerExpanded(!scannerExpanded);
  }, [scannerExpanded]);

  // Main navigation items
  const navItems: Array<{ id: SidebarPage; label: string; icon: any; expandable?: boolean }> = [
    { id: 'home', label: 'Home', icon: Home },
    { id: 'scanner', label: 'Scanner', icon: Scan, expandable: true },
    { id: 'history', label: 'History', icon: Clock },
    { id: 'about', label: 'About TrustLens', icon: Info },
    { id: 'assistant', label: 'AI Security Assistant', icon: MessageCircle },
  ];

  const navigateTo = (page: SidebarPage) => {
    setSidebarPage(page);
    setActiveScanner(null);
    if (page === 'about') setView('about');
    else if (page === 'assistant') setView('assistant');
    else if (page === 'home') setView('home');
    else if (page === 'scanner') {
      setView('scanner');
      if (!scannerExpanded) setScannerExpanded(true);
    }
  };

  const isActive = (page: SidebarPage) => sidebarPage === page;

  return (
    <div className="h-screen flex flex-col bg-background overflow-hidden">
      {/* Main Layout */}
      <div className="flex flex-1 overflow-hidden">
        {/* Left Sidebar */}
        <aside className={cn(
          "flex flex-col bg-card/30 border-r border-border/50 transition-all duration-300",
          sidebarCollapsed ? "w-14" : "w-52"
        )}>
          {/* Logo */}
          <div className="h-14 flex items-center px-3 border-b border-border/30">
            <Shield className="w-7 h-7 text-primary flex-shrink-0" />
            {!sidebarCollapsed && (
              <span className="ml-2 text-lg font-bold bg-gradient-to-r from-primary to-cyber-purple bg-clip-text text-transparent">
                TrustLens
              </span>
            )}
          </div>

          {/* Navigation */}
          <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
            {navItems.map(item => (
              <div key={item.id}>
                <button
                  onClick={() => item.expandable ? handleScannerToggle() : navigateTo(item.id)}
                  className={cn(
                    "w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-200",
                    isActive(item.id) || (item.id === 'scanner' && activeScanner)
                      ? "bg-primary/15 text-primary"
                      : "text-muted-foreground hover:text-foreground hover:bg-muted/30"
                  )}
                >
                  <item.icon className="w-5 h-5 flex-shrink-0" />
                  {!sidebarCollapsed && (
                    <>
                      <span className="flex-1 text-left">{item.label}</span>
                      {item.expandable && (
                        <ChevronDown className={cn(
                          "w-4 h-4 transition-transform duration-200",
                          scannerExpanded && "rotate-180"
                        )} />
                      )}
                    </>
                  )}
                </button>

                {/* Scanner submenu */}
                {item.id === 'scanner' && scannerExpanded && !sidebarCollapsed && (
                  <div className="mt-1 ml-3 pl-4 border-l border-border/30 space-y-0.5">
                    {SCANNER_ITEMS.map(scanner => (
                      <button
                        key={scanner.id}
                        onClick={() => handleScannerSelect(scanner.id)}
                        className={cn(
                          "w-full flex items-center gap-2 px-2 py-1.5 rounded-md text-xs font-medium transition-all duration-200",
                          activeScanner === scanner.id
                            ? "bg-primary/20 text-primary"
                            : "text-muted-foreground hover:text-foreground hover:bg-muted/20"
                        )}
                      >
                        <scanner.icon className="w-3.5 h-3.5" />
                        <span>{scanner.label}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </nav>

          {/* Collapse Toggle */}
          <div className="p-2 border-t border-border/30">
            <button
              onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
              className="w-full flex items-center justify-center gap-2 px-2 py-2 rounded-lg text-muted-foreground hover:text-foreground hover:bg-muted/30 transition-colors"
            >
              {sidebarCollapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
              {!sidebarCollapsed && <span className="text-xs">Collapse</span>}
            </button>
          </div>

          {/* Status */}
          {!sidebarCollapsed && (
            <div className="p-3 border-t border-border/30">
              <div className="p-2.5 rounded-lg bg-primary/5 border border-primary/20">
                <div className="flex items-center gap-2 mb-1">
                  <Lock className="w-3.5 h-3.5 text-primary" />
                  <span className="text-xs font-semibold text-primary">Privacy Shield</span>
                </div>
                <p className="text-[10px] text-muted-foreground">PII auto-masked before analysis</p>
              </div>
            </div>
          )}
        </aside>

        {/* Main Content */}
        <main className="flex-1 overflow-y-auto">
          {/* Processing Overlay */}
          {isProcessing && (
            <div className="fixed inset-0 bg-background/80 backdrop-blur-sm z-50 flex items-center justify-center">
              <div className="text-center">
                <div className="relative w-16 h-16 mx-auto mb-3">
                  <div className="absolute inset-0 rounded-full border-2 border-primary/30" />
                  <div className="absolute inset-0 rounded-full border-2 border-transparent border-t-primary animate-spin" />
                  <Shield className="absolute inset-0 m-auto w-7 h-7 text-primary" />
                </div>
                <p className="text-sm font-semibold text-foreground">Analyzing...</p>
                <p className="text-xs text-muted-foreground">Running multi-layer security checks</p>
              </div>
            </div>
          )}

          {/* Home View */}
          {view === 'home' && (
            <div className="max-w-4xl mx-auto px-6 py-10">
              <div className="text-center mb-10">
                <Badge className="mb-4 bg-primary/20 text-primary border-primary/30">
                  <Lock className="w-3 h-3 mr-1" /> Privacy-First Security Scanner
                </Badge>
                <h1 className="text-4xl md:text-5xl font-bold mb-4 bg-gradient-to-r from-primary via-cyber-purple to-secondary bg-clip-text text-transparent">
                  TrustLens AI
                </h1>
                <p className="text-lg text-muted-foreground max-w-2xl mx-auto mb-8">
                  Enterprise-grade multi-modal security scanner. Detect phishing, malware, and fraud in documents, URLs, APKs, and more.
                </p>
                <div className="flex items-center justify-center gap-4 flex-wrap">
                  <Button
                    size="lg"
                    onClick={() => { setScannerExpanded(true); navigateTo('scanner'); setActiveScanner('url'); }}
                    className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8 py-5 text-base"
                  >
                    <Shield className="w-5 h-5 mr-2" />
                    Start Security Scan
                  </Button>
                  <Button
                    size="lg"
                    variant="outline"
                    onClick={() => navigateTo('assistant')}
                    className="px-6 py-5 text-base border-primary/30 hover:bg-primary/10"
                  >
                    <MessageCircle className="w-5 h-5 mr-2 text-primary" />
                    Ask AI Security Advisor
                  </Button>
                </div>
              </div>

              {/* Scanner Type Cards */}
              <div className="mb-8">
                <h2 className="text-lg font-semibold text-foreground mb-4 text-center">Choose a Scanner</h2>
                <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                  {SCANNER_ITEMS.map(scanner => (
                    <button
                      key={scanner.id}
                      onClick={() => { setScannerExpanded(true); handleScannerSelect(scanner.id); }}
                      className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 hover:bg-card/60 transition-all duration-200 text-left group"
                    >
                      <scanner.icon className="w-6 h-6 text-primary mb-2 group-hover:scale-110 transition-transform" />
                      <div className="font-semibold text-sm text-foreground">{scanner.label}</div>
                      <p className="text-xs text-muted-foreground mt-1">
                        {scanner.id === 'url' && 'Analyze URLs for phishing and malware'}
                        {scanner.id === 'document' && 'Scan PDFs and documents for threats'}
                        {scanner.id === 'email' && 'Detect phishing and scam emails'}
                        {scanner.id === 'qr' && 'Preview QR destinations safely'}
                        {scanner.id === 'screenshot' && 'Identify fake apps and scams'}
                        {scanner.id === 'apk' && 'Analyze Android apps for malware'}
                      </p>
                    </button>
                  ))}
                </div>
              </div>

              {/* How It Works */}
              <div className="grid grid-cols-3 gap-3 mb-8">
                {[
                  { icon: Lock, title: 'Privacy Shield', desc: 'PII masked before analysis' },
                  { icon: Zap, title: 'Tier 1 + Tier 2', desc: 'Pattern matching + AI deep analysis' },
                  { icon: Eye, title: 'Explainable AI', desc: 'Weighted reasoning for every verdict' },
                ].map(item => (
                  <div key={item.title} className="p-4 rounded-lg bg-muted/15 border border-border/30 text-center">
                    <item.icon className="w-6 h-6 text-primary mx-auto mb-2" />
                    <div className="text-sm font-semibold text-foreground">{item.title}</div>
                    <div className="text-xs text-muted-foreground">{item.desc}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Scanner View */}
          {view === 'scanner' && (
            <>
              {!activeScanner && (
                <div className="max-w-4xl mx-auto px-6 py-8">
                  <div className="text-center mb-8">
                    <div className="inline-flex items-center gap-3 mb-3">
                      <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
                        <Scan className="w-6 h-6 text-primary" />
                      </div>
                      <h1 className="text-2xl font-bold text-foreground">Security Scanner</h1>
                    </div>
                    <p className="text-muted-foreground max-w-xl mx-auto">
                      Select a scanner type from the sidebar to begin your security analysis.
                    </p>
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                    {SCANNER_ITEMS.map(scanner => (
                      <button
                        key={scanner.id}
                        onClick={() => handleScannerSelect(scanner.id)}
                        className="p-5 rounded-xl bg-card/40 border border-border/40 hover:border-primary/40 hover:bg-card/60 transition-all duration-200 text-left group"
                      >
                        <scanner.icon className="w-8 h-8 text-primary mb-3 group-hover:scale-110 transition-transform" />
                        <div className="font-semibold text-base text-foreground">{scanner.label}</div>
                        <p className="text-xs text-muted-foreground mt-1">
                          {scanner.id === 'url' && 'Check URLs for phishing, typosquatting, and reputation'}
                          {scanner.id === 'document' && 'Scan PDFs, invoices for forgery and threats'}
                          {scanner.id === 'email' && 'Analyze emails for phishing and social engineering'}
                          {scanner.id === 'qr' && 'Decode and analyze QR code destinations'}
                          {scanner.id === 'screenshot' && 'Detect fake logos and visual scams'}
                          {scanner.id === 'apk' && 'Analyze Android apps for malware and privacy risks'}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {activeScanner === 'url' && (
                <URLScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}

              {activeScanner === 'document' && (
                <DocumentScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}

              {activeScanner === 'email' && (
                <EmailScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}

              {activeScanner === 'qr' && (
                <QRScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}

              {activeScanner === 'screenshot' && (
                <ScreenshotScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}

              {activeScanner === 'apk' && (
                <APKScannerPage
                  onResult={handleResult}
                  isProcessing={isProcessing}
                  setIsProcessing={setIsProcessing}
                />
              )}
            </>
          )}

          {/* Results View */}
          {view === 'results' && result && (
            <div className="max-w-4xl mx-auto px-6 py-6">
              <ResultsDashboard
                result={result}
                onNewScan={handleNewScan}
                onViewHistory={() => navigateTo('history')}
              />
            </div>
          )}

          {/* About View */}
          {view === 'about' && (
            <div className="max-w-4xl mx-auto px-6 py-8">
              {/* Hero */}
              <div className="text-center mb-10">
                <div className="inline-flex items-center gap-2 mb-4">
                  <Shield className="w-10 h-10 text-primary" />
                  <h1 className="text-3xl md:text-4xl font-bold bg-gradient-to-r from-primary to-cyber-purple bg-clip-text text-transparent">
                    About TrustLens
                  </h1>
                </div>
                <p className="text-muted-foreground max-w-2xl mx-auto leading-relaxed">
                  TrustLens is an AI-powered cybersecurity assistant that analyzes URLs, QR codes, PDFs, documents, emails, APK files, and screenshots to detect phishing, malware, impersonation attempts, scams, forged documents, suspicious links, and other cyber threats.
                </p>
              </div>

              {/* What TrustLens Does */}
              <section className="mb-10">
                <h2 className="text-xl font-bold text-foreground mb-4 flex items-center gap-2">
                  <Search className="w-5 h-5 text-primary" />
                  What TrustLens Does
                </h2>
                <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                  {[
                    { icon: Globe, label: 'URL Analysis', desc: 'Domain reputation, typosquatting detection, and phishing identification' },
                    { icon: QrCode, label: 'QR Analysis', desc: 'QR destination preview and malicious payload detection' },
                    { icon: Mail, label: 'Email Analysis', desc: 'Phishing detection, sender spoofing, and social engineering identification' },
                    { icon: FileSearch, label: 'Document Analysis', desc: 'PDF text extraction, forgery detection, and invoice scam analysis' },
                    { icon: Smartphone, label: 'APK Analysis', desc: 'Permission scanning, malware detection, and sandbox simulation' },
                    { icon: Image, label: 'Screenshot Analysis', desc: 'Fake logo detection, visual forgery, and branding impersonation' },
                  ].map(item => (
                    <div key={item.label} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all duration-200">
                      <item.icon className="w-6 h-6 text-primary mb-2" />
                      <h3 className="font-semibold text-sm text-foreground mb-1">{item.label}</h3>
                      <p className="text-xs text-muted-foreground leading-relaxed">{item.desc}</p>
                    </div>
                  ))}
                </div>
              </section>

              {/* How It Works */}
              <section className="mb-10">
                <h2 className="text-xl font-bold text-foreground mb-4 flex items-center gap-2">
                  <Zap className="w-5 h-5 text-primary" />
                  How TrustLens Works
                </h2>
                <div className="space-y-3">
                  {[
                    { step: 1, title: 'Content Input', desc: 'User uploads or enters content for analysis.', icon: Scan },
                    { step: 2, title: 'Tier 1 Pattern Analysis', desc: 'Fast heuristic engine checks for known threat indicators, suspicious patterns, brand impersonation, and typosquatting.', icon: Search },
                    { step: 3, title: 'Tier 2 AI Analysis', desc: 'Deep LLM reasoning performs contextual risk evaluation, identifies subtle threats, and provides detailed explanations.', icon: Brain },
                    { step: 4, title: 'Privacy Shield', desc: 'Sensitive information (PII) is automatically detected and masked before any processing occurs.', icon: Lock },
                    { step: 5, title: 'Results & Recommendations', desc: 'TrustLens generates a Risk Score, Risk Level, Explainable AI reasoning, and actionable security recommendations.', icon: BarChart3 },
                  ].map(item => (
                    <div key={item.step} className="flex items-start gap-4 p-4 rounded-lg bg-card/40 border border-border/40">
                      <div className="flex-shrink-0 w-10 h-10 rounded-full bg-primary/15 flex items-center justify-center">
                        <span className="text-sm font-bold text-primary">{item.step}</span>
                      </div>
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-1">
                          <item.icon className="w-4 h-4 text-primary" />
                          <h3 className="font-semibold text-sm text-foreground">{item.title}</h3>
                        </div>
                        <p className="text-xs text-muted-foreground leading-relaxed">{item.desc}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </section>

              {/* Key Features */}
              <section className="mb-10">
                <h2 className="text-xl font-bold text-foreground mb-4 flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-primary" />
                  Key Features
                </h2>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  {[
                    { icon: Lock, label: 'Privacy Shield', desc: 'PII Protection' },
                    { icon: Brain, label: 'Explainable AI', desc: 'Transparent reasoning' },
                    { icon: Globe, label: 'URL Reputation', desc: 'Domain trust checks' },
                    { icon: QrCode, label: 'QR Preview', desc: 'Destination inspection' },
                    { icon: Fingerprint, label: 'Fake Logo Detection', desc: 'Brand impersonation' },
                    { icon: Search, label: 'Typosquatting', desc: 'Domain similarity' },
                    { icon: BarChart3, label: 'Threat Scoring', desc: 'Weighted risk engine' },
                    { icon: Clock, label: 'Scan History', desc: 'Past analysis log' },
                  ].map(feature => (
                    <div key={feature.label} className="p-3 rounded-lg bg-card/40 border border-border/40 text-center hover:border-primary/40 transition-all duration-200">
                      <feature.icon className="w-5 h-5 text-primary mx-auto mb-2" />
                      <h3 className="text-xs font-semibold text-foreground">{feature.label}</h3>
                      <p className="text-[10px] text-muted-foreground">{feature.desc}</p>
                    </div>
                  ))}
                </div>
              </section>

              {/* Quote */}
              <section className="mb-10">
                <div className="relative p-8 rounded-xl bg-gradient-to-br from-primary/10 via-card/30 to-cyber-purple/10 border border-primary/20">
                  <div className="absolute top-3 left-4 text-6xl text-primary/20 font-serif">&ldquo;</div>
                  <blockquote className="relative z-10 text-center">
                    <p className="text-lg md:text-xl font-medium text-foreground italic leading-relaxed">
                      Trust is built through verification. In cybersecurity, every click deserves a second look.
                    </p>
                  </blockquote>
                  <div className="absolute bottom-3 right-4 text-6xl text-primary/20 font-serif">&rdquo;</div>
                </div>
              </section>

              {/* CTA */}
              <div className="text-center pb-8">
                <Button
                  size="lg"
                  onClick={() => { setScannerExpanded(true); navigateTo('scanner'); setActiveScanner('url'); }}
                  className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8 py-5 text-base"
                >
                  <Shield className="w-5 h-5 mr-2" />
                  Start Security Scan
                  <ArrowRight className="w-4 h-4 ml-2" />
                </Button>
              </div>
            </div>
          )}

          {/* AI Security Assistant View */}
          {view === 'assistant' && (
            <div className="h-full">
              <AIAssistant />
            </div>
          )}
        </main>
      </div>

      {/* Footer */}
      <Footer />

      {/* History Sidebar (overlay) */}
      {sidebarPage === 'history' && (
        <div className="fixed inset-0 z-50 flex">
          <div className="flex-1 bg-background/60 backdrop-blur-sm" onClick={() => setSidebarPage(view === 'home' ? 'home' : 'scanner')} />
          <HistorySidebar
            isOpen={true}
            onClose={() => setSidebarPage(view === 'home' ? 'home' : 'scanner')}
            onSelectScan={() => setSidebarPage('scanner')}
            onRefresh={() => {}}
          />
        </div>
      )}
    </div>
  );
}
