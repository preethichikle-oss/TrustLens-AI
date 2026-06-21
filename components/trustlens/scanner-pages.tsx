"use client";

import React, { useState, useCallback } from 'react';
import {
  Link,
  FileSearch,
  Mail,
  QrCode,
  Image,
  Smartphone,
  Globe,
  Shield,
  Lock,
  Eye,
  Brain,
  BarChart3,
  Search,
  Fingerprint,
  Zap,
  AlertTriangle,
  Upload,
  ArrowRight,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import {
  analyzeURL,
  analyzeDocument,
  analyzeEmail,
  analyzeQR,
  analyzeScreenshot,
  analyzeAPK,
  type AnalysisResponse,
} from '@/lib/api';
import { applyPrivacyShield } from '@/lib/privacy-shield';
import { toast } from 'sonner';
import { saveScanLocally } from './history-sidebar';

interface ScannerPageProps {
  onResult: (data: AnalysisResponse) => void;
  isProcessing: boolean;
  setIsProcessing: (v: boolean) => void;
}

// URL Scanner Page
export function URLScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [url, setUrl] = useState('');

  const handleScan = useCallback(async () => {
    if (!url.trim()) return;
    setIsProcessing(true);
    try {
      const result = await analyzeURL(url);
      onResult(result);
    } catch (error: any) {
      toast.error('URL Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [url, onResult, setIsProcessing]);

  const features = [
    { icon: Globe, title: 'URL Reputation Check', desc: 'Analyzes domain trust, age, and historical reputation' },
    { icon: Search, title: 'Typosquatting Detection', desc: 'Detects look-alike domains used for phishing' },
    { icon: Link, title: 'Shortened URL Detection', desc: 'Expands and analyzes shortened URLs (bit.ly, etc.)' },
    { icon: BarChart3, title: 'Domain Analysis', desc: 'Checks SSL certificates, DNS records, and hosting' },
    { icon: Brain, title: 'Explainable AI', desc: 'Provides detailed risk reasoning and recommendations' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <Link className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">URL Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Analyze any URL for phishing, malware, suspicious redirects, and reputation risks before you click.
        </p>
      </div>

      {/* Feature Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      {/* Input Section */}
      <div className="p-6 rounded-xl bg-card/30 border border-border/40">
        <div className="flex items-center gap-2 mb-4">
          <Globe className="w-5 h-5 text-primary" />
          <span className="font-semibold text-foreground">Enter URL to Analyze</span>
        </div>
        <div className="flex gap-3">
          <input
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            className="flex-1 px-4 py-3 rounded-lg bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-foreground placeholder:text-muted-foreground"
            disabled={isProcessing}
          />
          <Button
            onClick={handleScan}
            disabled={!url.trim() || isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Scanning...' : 'Scan'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
        <p className="mt-3 text-xs text-muted-foreground">
          The URL will be analyzed in a secure sandbox environment. We check domain reputation, SSL, typosquatting, and more.
        </p>
      </div>
    </div>
  );
}

// Document Scanner Page
export function DocumentScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(e.type === 'dragenter' || e.type === 'dragover');
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files?.[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileSelect = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files?.[0]) {
      setSelectedFile(e.target.files[0]);
    }
  }, []);

  const handleScan = useCallback(async () => {
    if (!selectedFile) return;
    setIsProcessing(true);
    try {
      const result = await analyzeDocument(selectedFile);
      onResult(result);
    } catch (error: any) {
      toast.error('Document Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [selectedFile, onResult, setIsProcessing]);

  const features = [
    { icon: Lock, title: 'PII Privacy Shield', desc: 'Masks personal information before analysis' },
    { icon: FileSearch, title: 'Text Extraction', desc: 'Extracts and analyzes text from PDFs and documents' },
    { icon: AlertTriangle, title: 'Forgery Detection', desc: 'Identifies potential document manipulation' },
    { icon: BarChart3, title: 'Document Risk Analysis', desc: 'Scores documents for scam and fraud indicators' },
    { icon: Brain, title: 'Explainable AI', desc: 'Detailed reasoning for every verdict' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <FileSearch className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">PDF & Document Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Upload PDFs, invoices, or documents to detect forgery, scams, and hidden threats.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      {/* Upload Area */}
      <div
        className={cn(
          "p-8 rounded-xl border-2 border-dashed transition-all duration-300",
          dragActive ? "border-primary bg-primary/10" : "border-border/40 hover:border-primary/40 bg-card/30"
        )}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        <div className="text-center">
          <div className="w-20 h-20 mx-auto mb-4 rounded-full bg-primary/10 flex items-center justify-center">
            <Upload className={cn("w-8 h-8 text-primary transition-transform", dragActive && "scale-110")} />
          </div>
          <input
            type="file"
            id="doc-upload"
            className="hidden"
            accept=".pdf,.doc,.docx,.txt,.csv"
            onChange={handleFileSelect}
            disabled={isProcessing}
          />
          <label
            htmlFor="doc-upload"
            className="cursor-pointer inline-flex items-center gap-2 px-6 py-3 rounded-lg font-semibold bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 transition-all"
          >
            {isProcessing ? 'Analyzing...' : 'Select Document'}
          </label>
          <p className="mt-3 text-sm text-muted-foreground">
            or drag and drop your document here
          </p>
          {selectedFile && (
            <div className="mt-4 p-3 rounded-lg bg-secondary/20 border border-secondary/30 inline-block">
              <span className="text-sm text-foreground">{selectedFile.name}</span>
              <span className="text-xs text-muted-foreground ml-2">({(selectedFile.size / 1024).toFixed(1)} KB)</span>
            </div>
          )}
          <div className="mt-4 text-xs text-muted-foreground">
            Supported: PDF, DOC, DOCX, TXT, CSV
          </div>
        </div>
      </div>

      {selectedFile && (
        <div className="mt-4 flex justify-center">
          <Button
            onClick={handleScan}
            disabled={isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Scanning...' : 'Start Analysis'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
      )}
    </div>
  );
}

// Email Scanner Page
export function EmailScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [emailContent, setEmailContent] = useState('');
  const [headers, setHeaders] = useState('');
  const [privacyAlert, setPrivacyAlert] = useState<{
    detected: boolean;
    types: string[];
    count: number;
  } | null>(null);

  const handleScan = useCallback(async () => {
    if (!emailContent.trim()) return;
    setIsProcessing(true);

    const shieldResult = applyPrivacyShield(emailContent);
    if (shieldResult.wasSanitized) {
      setPrivacyAlert({
        detected: true,
        types: shieldResult.summary.categories,
        count: shieldResult.summary.totalItems,
      });
      toast.info('Privacy Shield Active', {
        description: `${shieldResult.summary.totalItems} PII items masked before analysis`,
      });
    }

    try {
      const result = await analyzeEmail(shieldResult.sanitizedText, headers || undefined);
      onResult(result);
    } catch (error: any) {
      toast.error('Email Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [emailContent, headers, onResult, setIsProcessing]);

  const features = [
    { icon: Mail, title: 'Phishing Detection', desc: 'Identifies phishing attempts and fake emails' },
    { icon: AlertTriangle, title: 'Social Engineering', desc: 'Detects manipulation and urgency tactics' },
    { icon: Zap, title: 'Urgency Detection', desc: 'Flags pressure tactics like "act now!"' },
    { icon: Lock, title: 'Credential Theft Detection', desc: 'Finds fake login pages and password requests' },
    { icon: Brain, title: 'Explainable AI', desc: 'Shows why an email was flagged as risky' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <Mail className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">Email Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Paste suspicious email content to detect phishing, scams, and social engineering attacks.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      {privacyAlert?.detected && (
        <Alert className="mb-4 bg-primary/10 border-primary/30">
          <Lock className="h-4 w-4 text-primary" />
          <AlertTitle className="text-primary">Privacy Shield Active</AlertTitle>
          <AlertDescription className="text-muted-foreground">
            {privacyAlert.count} PII items masked: {privacyAlert.types.join(', ')}
          </AlertDescription>
        </Alert>
      )}

      {/* Input Area */}
      <div className="p-6 rounded-xl bg-card/30 border border-border/40">
        <div className="mb-4">
          <div className="flex items-center gap-2 mb-2">
            <Mail className="w-5 h-5 text-primary" />
            <span className="font-semibold text-foreground">Paste Email Content</span>
          </div>
          <textarea
            value={emailContent}
            onChange={(e) => setEmailContent(e.target.value)}
            placeholder="Paste the full email content here including sender, subject, and body..."
            rows={8}
            className="w-full px-4 py-3 rounded-lg bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-foreground placeholder:text-muted-foreground resize-none font-mono text-sm"
            disabled={isProcessing}
          />
        </div>

        <div className="mb-4">
          <div className="flex items-center gap-2 mb-2">
            <span className="text-sm text-muted-foreground">Raw Headers (Optional)</span>
          </div>
          <textarea
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
            placeholder="Received: from mail.example.com..."
            rows={3}
            className="w-full px-4 py-3 rounded-lg bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-foreground placeholder:text-muted-foreground resize-none font-mono text-xs"
            disabled={isProcessing}
          />
        </div>

        <div className="flex justify-end">
          <Button
            onClick={handleScan}
            disabled={!emailContent.trim() || isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Analyzing...' : 'Analyze Email'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
      </div>
    </div>
  );
}

// QR Scanner Page
export function QRScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(e.type === 'dragenter' || e.type === 'dragover');
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files?.[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileSelect = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files?.[0]) {
      setSelectedFile(e.target.files[0]);
    }
  }, []);

  const handleScan = useCallback(async () => {
    if (!selectedFile) return;
    setIsProcessing(true);
    try {
      const result = await analyzeQR(selectedFile);
      onResult(result);
    } catch (error: any) {
      toast.error('QR Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [selectedFile, onResult, setIsProcessing]);

  const features = [
    { icon: Eye, title: 'Destination Preview', desc: 'Shows where the QR code leads before you visit' },
    { icon: Globe, title: 'URL Reputation', desc: 'Checks if the destination is a known malicious site' },
    { icon: Link, title: 'Redirect Detection', desc: 'Identifies hidden redirects and tracking' },
    { icon: AlertTriangle, title: 'Suspicious Domain Detection', desc: 'Flags domains used in phishing campaigns' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <QrCode className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">QR Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Scan QR codes to preview destinations and detect malicious links before you visit.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      <div
        className={cn(
          "p-8 rounded-xl border-2 border-dashed transition-all duration-300",
          dragActive ? "border-primary bg-primary/10" : "border-border/40 hover:border-primary/40 bg-card/30"
        )}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        <div className="text-center">
          <div className="w-20 h-20 mx-auto mb-4 rounded-full bg-primary/10 flex items-center justify-center">
            <QrCode className={cn("w-8 h-8 text-primary transition-transform", dragActive && "scale-110")} />
          </div>
          <input
            type="file"
            id="qr-upload"
            className="hidden"
            accept=".png,.jpg,.jpeg,.gif,.bmp"
            onChange={handleFileSelect}
            disabled={isProcessing}
          />
          <label
            htmlFor="qr-upload"
            className="cursor-pointer inline-flex items-center gap-2 px-6 py-3 rounded-lg font-semibold bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 transition-all"
          >
            {isProcessing ? 'Analyzing...' : 'Select QR Image'}
          </label>
          <p className="mt-3 text-sm text-muted-foreground">
            or drag and drop a QR code image
          </p>
          {selectedFile && (
            <div className="mt-4 p-3 rounded-lg bg-secondary/20 border border-secondary/30 inline-block">
              <span className="text-sm text-foreground">{selectedFile.name}</span>
            </div>
          )}
          <div className="mt-4 text-xs text-muted-foreground">
            Supported: PNG, JPG, JPEG, GIF, BMP
          </div>
        </div>
      </div>

      {selectedFile && (
        <div className="mt-4 flex justify-center">
          <Button
            onClick={handleScan}
            disabled={isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Scanning...' : 'Start Analysis'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
      )}
    </div>
  );
}

// Screenshot Scanner Page
export function ScreenshotScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(e.type === 'dragenter' || e.type === 'dragover');
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files?.[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileSelect = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files?.[0]) {
      setSelectedFile(e.target.files[0]);
    }
  }, []);

  const handleScan = useCallback(async () => {
    if (!selectedFile) return;
    setIsProcessing(true);
    try {
      const result = await analyzeScreenshot(selectedFile);
      onResult(result);
    } catch (error: any) {
      toast.error('Screenshot Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [selectedFile, onResult, setIsProcessing]);

  const features = [
    { icon: Fingerprint, title: 'Fake Logo Detection', desc: 'Identifies counterfeit brand logos' },
    { icon: AlertTriangle, title: 'Scam Detection', desc: 'Detects common scam visual patterns' },
    { icon: Eye, title: 'OCR Text Analysis', desc: 'Extracts and analyzes text from images' },
    { icon: Shield, title: 'Visual Threat Detection', desc: 'Identifies impersonation attempts' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <Image className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">Screenshot Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Upload screenshots to detect fake apps, scam messages, and visual impersonations.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      <div
        className={cn(
          "p-8 rounded-xl border-2 border-dashed transition-all duration-300",
          dragActive ? "border-primary bg-primary/10" : "border-border/40 hover:border-primary/40 bg-card/30"
        )}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        <div className="text-center">
          <div className="w-20 h-20 mx-auto mb-4 rounded-full bg-primary/10 flex items-center justify-center">
            <Image className={cn("w-8 h-8 text-primary transition-transform", dragActive && "scale-110")} />
          </div>
          <input
            type="file"
            id="screenshot-upload"
            className="hidden"
            accept=".png,.jpg,.jpeg,.gif,.bmp"
            onChange={handleFileSelect}
            disabled={isProcessing}
          />
          <label
            htmlFor="screenshot-upload"
            className="cursor-pointer inline-flex items-center gap-2 px-6 py-3 rounded-lg font-semibold bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 transition-all"
          >
            {isProcessing ? 'Analyzing...' : 'Select Screenshot'}
          </label>
          <p className="mt-3 text-sm text-muted-foreground">
            or drag and drop an image
          </p>
          {selectedFile && (
            <div className="mt-4 p-3 rounded-lg bg-secondary/20 border border-secondary/30 inline-block">
              <span className="text-sm text-foreground">{selectedFile.name}</span>
            </div>
          )}
          <div className="mt-4 text-xs text-muted-foreground">
            Supported: PNG, JPG, JPEG, GIF, BMP
          </div>
        </div>
      </div>

      {selectedFile && (
        <div className="mt-4 flex justify-center">
          <Button
            onClick={handleScan}
            disabled={isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Scanning...' : 'Start Analysis'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
      )}
    </div>
  );
}

// APK Scanner Page
export function APKScannerPage({ onResult, isProcessing, setIsProcessing }: ScannerPageProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(e.type === 'dragenter' || e.type === 'dragover');
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files?.[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  }, []);

  const handleFileSelect = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files?.[0]) {
      setSelectedFile(e.target.files[0]);
    }
  }, []);

  const handleScan = useCallback(async () => {
    if (!selectedFile) return;
    setIsProcessing(true);
    try {
      const result = await analyzeAPK(selectedFile);
      onResult(result);
    } catch (error: any) {
      toast.error('APK Analysis Failed', { description: error.message });
    } finally {
      setIsProcessing(false);
    }
  }, [selectedFile, onResult, setIsProcessing]);

  const features = [
    { icon: Lock, title: 'Permission Analysis', desc: 'Reviews dangerous and sensitive permissions' },
    { icon: AlertTriangle, title: 'Malware Detection', desc: 'Identifies known malware signatures and behaviors' },
    { icon: BarChart3, title: 'Behavioral Analysis', desc: 'Simulates app behavior in sandbox environment' },
    { icon: Shield, title: 'Risk Assessment', desc: 'Comprehensive privacy and security scoring' },
  ];

  return (
    <div className="max-w-4xl mx-auto px-6 py-8">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-3 mb-3">
          <div className="w-12 h-12 rounded-full bg-primary/15 flex items-center justify-center">
            <Smartphone className="w-6 h-6 text-primary" />
          </div>
          <h1 className="text-2xl font-bold text-foreground">APK Scanner</h1>
        </div>
        <p className="text-muted-foreground max-w-xl mx-auto">
          Analyze Android APK files for malware, dangerous permissions, and privacy risks before installing.
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
        {features.map((f) => (
          <div key={f.title} className="p-4 rounded-lg bg-card/40 border border-border/40 hover:border-primary/40 transition-all">
            <f.icon className="w-5 h-5 text-primary mb-2" />
            <h3 className="text-sm font-semibold text-foreground mb-1">{f.title}</h3>
            <p className="text-xs text-muted-foreground">{f.desc}</p>
          </div>
        ))}
      </div>

      <div
        className={cn(
          "p-8 rounded-xl border-2 border-dashed transition-all duration-300",
          dragActive ? "border-primary bg-primary/10" : "border-border/40 hover:border-primary/40 bg-card/30"
        )}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        <div className="text-center">
          <div className="w-20 h-20 mx-auto mb-4 rounded-full bg-primary/10 flex items-center justify-center">
            <Smartphone className={cn("w-8 h-8 text-primary transition-transform", dragActive && "scale-110")} />
          </div>
          <input
            type="file"
            id="apk-upload"
            className="hidden"
            accept=".apk"
            onChange={handleFileSelect}
            disabled={isProcessing}
          />
          <label
            htmlFor="apk-upload"
            className="cursor-pointer inline-flex items-center gap-2 px-6 py-3 rounded-lg font-semibold bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 transition-all"
          >
            {isProcessing ? 'Analyzing...' : 'Select APK File'}
          </label>
          <p className="mt-3 text-sm text-muted-foreground">
            or drag and drop an APK file
          </p>
          {selectedFile && (
            <div className="mt-4 p-3 rounded-lg bg-secondary/20 border border-secondary/30 inline-block">
              <span className="text-sm text-foreground">{selectedFile.name}</span>
              <span className="text-xs text-muted-foreground ml-2">
                ({(selectedFile.size / (1024 * 1024)).toFixed(2)} MB)
              </span>
            </div>
          )}
          <div className="mt-4 text-xs text-muted-foreground">
            Supported: Android APK files only
          </div>
        </div>
      </div>

      {selectedFile && (
        <div className="mt-4 flex justify-center">
          <Button
            onClick={handleScan}
            disabled={isProcessing}
            className="bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25 px-8"
          >
            {isProcessing ? 'Scanning...' : 'Start Analysis'}
            {!isProcessing && <ArrowRight className="w-4 h-4 ml-2" />}
          </Button>
        </div>
      )}
    </div>
  );
}
