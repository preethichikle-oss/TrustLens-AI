"use client";

import React, { useState } from 'react';
import {
  AlertTriangle,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Info,
  ChevronRight,
  FileWarning,
  ExternalLink,
  CheckCircle,
  XCircle,
  AlertCircle,
  Lock,
  Brain,
  BarChart3,
  Globe,
  Smartphone,
  QrCode,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { RiskGauge, ConfidenceMeter, RiskBadge } from './risk-gauge';
import type { AnalysisResponse } from '@/lib/api';

interface ResultsDashboardProps {
  result: AnalysisResponse;
  onNewScan?: () => void;
  onViewHistory?: () => void;
}

// Extracted APK analysis card to avoid IIFE hydration issues
function APKAnalysisCard({ apk }: { apk: any }) {
  return (
    <Card className="bg-card/40 border-border/40">
      <CardHeader className="py-3 px-4">
        <CardTitle className="text-sm font-semibold flex items-center gap-2">
          <Smartphone className="w-4 h-4 text-primary" />
          APK Malware Scanning &amp; Sandbox
          <Badge variant="outline" className={cn(
            "text-[10px] ml-auto",
            apk.privacyRiskLevel === 'CRITICAL' ? 'border-destructive text-destructive' :
            apk.privacyRiskLevel === 'HIGH' ? 'border-orange-500 text-orange-500' :
            apk.privacyRiskLevel === 'MEDIUM' ? 'border-warning text-warning' :
            'border-success text-success'
          )}>
            {apk.privacyRiskLevel} Risk
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4 pb-3 space-y-3">
        {/* Risk Score Bar */}
        <div className="flex items-center gap-3 p-2 rounded bg-muted/20">
          <span className="text-xs text-muted-foreground">Privacy Score</span>
          <div className="flex-1 h-2 rounded-full bg-muted overflow-hidden">
            <div
              className={cn(
                "h-full rounded-full transition-all",
                apk.privacyRiskScore > 60 ? "bg-destructive" :
                apk.privacyRiskScore > 35 ? "bg-orange-500" :
                apk.privacyRiskScore > 15 ? "bg-warning" : "bg-success"
              )}
              style={{ width: `${apk.privacyRiskScore}%` }}
            />
          </div>
          <span className="text-xs font-mono text-foreground">{apk.privacyRiskScore}/100</span>
          <span className="text-xs text-muted-foreground mx-1">|</span>
          <span className="text-xs text-muted-foreground">Combined</span>
          <span className="text-xs font-mono text-foreground">{apk.combinedRiskScore}/100</span>
        </div>

        {/* Overall Verdict */}
        <div className={cn(
          "p-3 rounded text-xs",
          apk.privacyRiskLevel === 'CRITICAL' ? 'bg-destructive/10 border border-destructive/30' :
          apk.privacyRiskLevel === 'HIGH' ? 'bg-orange-500/10 border border-orange-500/30' :
          'bg-muted/20 border border-border/40'
        )}>
          <p className="font-semibold text-foreground">{apk.overallVerdict}</p>
        </div>

        {/* Dangerous Permission Combos */}
        {Array.isArray(apk.dangerousCombos) && apk.dangerousCombos.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-destructive mb-1.5 flex items-center gap-1">
              <AlertTriangle className="w-3 h-3" /> Dangerous Permission Combinations
            </p>
            {apk.dangerousCombos.map((combo: any, i: number) => (
              <div key={i} className="p-2 mb-1.5 rounded bg-destructive/10 border border-destructive/20 text-xs">
                <div className="flex items-center gap-1 mb-0.5">
                  <Badge variant="outline" className="text-[10px] border-destructive text-destructive">{combo.risk}</Badge>
                  <code className="font-mono text-foreground">{Array.isArray(combo.permissions) ? combo.permissions.join(' + ') : ''}</code>
                </div>
                <p className="text-muted-foreground">{combo.description}</p>
              </div>
            ))}
          </div>
        )}

        {/* Malware Behavior Indicators */}
        {Array.isArray(apk.malwareIndicators) && apk.malwareIndicators.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-foreground mb-1.5">Malware Behavior Indicators</p>
            {apk.malwareIndicators.map((mi: any, i: number) => (
              <div key={i} className={cn(
                "p-2 mb-1.5 rounded text-xs border",
                mi.severity === 'critical' ? 'bg-destructive/10 border-destructive/30' :
                mi.severity === 'high' ? 'bg-orange-500/10 border-orange-500/30' :
                'bg-warning/10 border-warning/30'
              )}>
                <div className="flex items-center gap-1.5 mb-0.5">
                  <Badge variant="outline" className={cn(
                    "text-[10px]",
                    mi.severity === 'critical' ? 'border-destructive text-destructive' :
                    mi.severity === 'high' ? 'border-orange-500 text-orange-500' :
                    'border-warning text-warning'
                  )}>{mi.severity}</Badge>
                  <span className="font-semibold text-foreground">{mi.name}</span>
                  <Badge variant="outline" className="text-[10px]">{mi.category}</Badge>
                </div>
                <p className="text-muted-foreground">{mi.description}</p>
                {Array.isArray(mi.matchedPatterns) && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {mi.matchedPatterns.map((p: string, j: number) => (
                      <code key={j} className="text-[10px] bg-muted/50 px-1 py-0.5 rounded text-foreground">{p}</code>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Permissions List */}
        {Array.isArray(apk.permissions) && apk.permissions.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-foreground mb-1.5">Detected Permissions ({apk.permissions.length})</p>
            <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
              {apk.permissions.map((p: any, i: number) => (
                <div key={i} className={cn(
                  "p-2 rounded text-xs",
                  p.severity === 'critical' ? 'bg-destructive/10 border border-destructive/20' :
                  p.severity === 'high' ? 'bg-orange-500/10 border border-orange-500/20' :
                  p.severity === 'medium' ? 'bg-warning/10 border border-warning/20' :
                  'bg-muted/20 border border-border/30'
                )}>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5">
                      <code className="font-mono font-semibold text-foreground">{p.name}</code>
                      <Badge variant="outline" className="text-[10px]">{p.category}</Badge>
                    </div>
                    <Badge variant="outline" className={cn(
                      "text-[10px]",
                      p.severity === 'critical' ? 'border-destructive text-destructive' :
                      p.severity === 'high' ? 'border-orange-500 text-orange-500' :
                      p.severity === 'medium' ? 'border-warning text-warning' :
                      'border-success text-success'
                    )}>{p.severity}</Badge>
                  </div>
                  <p className="text-muted-foreground mt-0.5">{p.riskExplanation}</p>
                  <p className="text-[10px] text-primary mt-0.5">{p.userAction}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Behavior Indicators */}
        {Array.isArray(apk.behaviorIndicators) && apk.behaviorIndicators.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-foreground mb-1">Behavior Indicators</p>
            <div className="flex flex-wrap gap-1">
              {apk.behaviorIndicators.map((b: string, i: number) => (
                <Badge key={i} variant="outline" className="text-xs border-warning/50 text-warning">{b}</Badge>
              ))}
            </div>
          </div>
        )}

        {/* Sandbox Simulation Results */}
        {apk.sandboxSimulation && (
          <div>
            <p className="text-xs font-semibold text-foreground mb-1.5">Sandbox Simulation</p>
            <SandboxPanels sandbox={apk.sandboxSimulation} />
          </div>
        )}

        {/* Risk Summary Grid */}
        <div className="grid grid-cols-2 gap-2 text-xs">
          <div className="p-2 rounded bg-muted/30">
            <span className="text-muted-foreground">Data Collection</span>
            <p className="text-foreground text-[10px]">{apk.dataCollectionRisk}</p>
          </div>
          <div className="p-2 rounded bg-muted/30">
            <span className="text-muted-foreground">Network Behavior</span>
            <p className="text-foreground text-[10px]">{apk.networkBehaviorRisk}</p>
          </div>
          <div className="p-2 rounded bg-muted/30">
            <span className="text-muted-foreground">Credential Theft</span>
            <p className="text-foreground text-[10px]">{apk.credentialTheftRisk}</p>
          </div>
          <div className="p-2 rounded bg-muted/30">
            <span className="text-muted-foreground">Privacy Risk Level</span>
            <p className={cn(
              "font-semibold",
              apk.privacyRiskLevel === 'CRITICAL' ? 'text-destructive' :
              apk.privacyRiskLevel === 'HIGH' ? 'text-orange-500' :
              apk.privacyRiskLevel === 'MEDIUM' ? 'text-warning' : 'text-success'
            )}>{apk.privacyRiskLevel}</p>
          </div>
        </div>

        {/* Security Recommendations */}
        {Array.isArray(apk.securityRecommendations) && apk.securityRecommendations.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-foreground mb-1">Security Recommendations</p>
            <ul className="space-y-0.5">
              {apk.securityRecommendations.map((rec: string, i: number) => (
                <li key={i} className="text-xs text-muted-foreground flex items-start gap-1">
                  <ChevronRight className="w-3 h-3 mt-0.5 text-primary flex-shrink-0" />
                  {rec}
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Sandbox panels sub-component
function SandboxPanels({ sandbox }: { sandbox: any }) {
  const levelBorder = (level: string) =>
    level === 'CRITICAL' ? 'bg-destructive/10 border-destructive/20' :
    level === 'HIGH' ? 'bg-orange-500/10 border-orange-500/20' :
    'bg-muted/20 border-border/30';

  const levelBadge = (level: string) =>
    level === 'CRITICAL' ? 'border-destructive text-destructive' :
    level === 'HIGH' ? 'border-orange-500 text-orange-500' :
    'border-success text-success';

  return (
    <>
      {/* Network Behavior */}
      <div className={cn("p-2 mb-1.5 rounded text-xs border", levelBorder(sandbox.networkBehavior?.level))}>
        <div className="flex items-center justify-between mb-1">
          <span className="font-semibold text-foreground">Network Behavior</span>
          <Badge variant="outline" className={cn("text-[10px]", levelBadge(sandbox.networkBehavior?.level))}>{sandbox.networkBehavior?.level}</Badge>
        </div>
        <div className="flex items-center gap-2 text-muted-foreground">
          <span>Score: {sandbox.networkBehavior?.score ?? 0}/100</span>
          {sandbox.networkBehavior?.canInterceptTraffic && <span className="text-destructive font-semibold">| Can intercept all traffic</span>}
          {sandbox.networkBehavior?.canExfiltrateData && <span className="text-warning">| Can exfiltrate data</span>}
          {sandbox.networkBehavior?.usesEncryption && <span className="text-success">| Uses encryption</span>}
        </div>
        {Array.isArray(sandbox.networkBehavior?.indicators) && sandbox.networkBehavior.indicators.length > 0 && (
          <div className="flex flex-wrap gap-1 mt-1">
            {sandbox.networkBehavior.indicators.map((ind: string, j: number) => (
              <Badge key={j} variant="outline" className="text-[10px]">{ind}</Badge>
            ))}
          </div>
        )}
      </div>

      {/* Data Collection */}
      <div className={cn("p-2 mb-1.5 rounded text-xs border", levelBorder(sandbox.dataCollection?.level))}>
        <div className="flex items-center justify-between mb-1">
          <span className="font-semibold text-foreground">Data Collection</span>
          <Badge variant="outline" className={cn("text-[10px]", levelBadge(sandbox.dataCollection?.level))}>{sandbox.dataCollection?.level}</Badge>
        </div>
        <div className="grid grid-cols-5 gap-1 text-muted-foreground">
          <span className={sandbox.dataCollection?.canAccessContacts ? 'text-destructive' : ''}>Contacts</span>
          <span className={sandbox.dataCollection?.canAccessMessages ? 'text-destructive' : ''}>Messages</span>
          <span className={sandbox.dataCollection?.canAccessLocation ? 'text-warning' : ''}>Location</span>
          <span className={sandbox.dataCollection?.canAccessMedia ? 'text-warning' : ''}>Media</span>
          <span className={sandbox.dataCollection?.canAccessHealth ? 'text-warning' : ''}>Health</span>
        </div>
      </div>

      {/* Credential Theft */}
      <div className={cn("p-2 mb-1.5 rounded text-xs border", levelBorder(sandbox.credentialTheft?.level))}>
        <div className="flex items-center justify-between mb-1">
          <span className="font-semibold text-foreground">Credential Theft</span>
          <Badge variant="outline" className={cn("text-[10px]", levelBadge(sandbox.credentialTheft?.level))}>{sandbox.credentialTheft?.level}</Badge>
        </div>
        <div className="grid grid-cols-4 gap-1 text-muted-foreground">
          <span className={sandbox.credentialTheft?.canInterceptOTPs ? 'text-destructive' : ''}>OTP Intercept</span>
          <span className={sandbox.credentialTheft?.canCreateOverlays ? 'text-destructive' : ''}>Overlays</span>
          <span className={sandbox.credentialTheft?.canHarvestPasswords ? 'text-warning' : ''}>Password Harvest</span>
          <span className={sandbox.credentialTheft?.canAccessKeyStore ? 'text-warning' : ''}>KeyStore</span>
        </div>
      </div>

      {/* Privacy Risk */}
      <div className={cn("p-2 mb-1.5 rounded text-xs border", levelBorder(sandbox.privacyRisk?.level))}>
        <div className="flex items-center justify-between mb-1">
          <span className="font-semibold text-foreground">Privacy Risk</span>
          <Badge variant="outline" className={cn("text-[10px]", levelBadge(sandbox.privacyRisk?.level))}>{sandbox.privacyRisk?.level}</Badge>
        </div>
        <div className="grid grid-cols-3 gap-1 text-muted-foreground">
          <span className={sandbox.privacyRisk?.canTrackLocation ? 'text-warning' : ''}>Location</span>
          <span className={sandbox.privacyRisk?.canRecordAudio ? 'text-destructive' : ''}>Mic</span>
          <span className={sandbox.privacyRisk?.canAccessCamera ? 'text-warning' : ''}>Camera</span>
          <span className={sandbox.privacyRisk?.canReadClipboard ? 'text-warning' : ''}>Clipboard</span>
          <span className={sandbox.privacyRisk?.canRunInBackground ? 'text-warning' : ''}>Background</span>
          <span className={sandbox.privacyRisk?.canAccessAccounts ? 'text-warning' : ''}>Accounts</span>
        </div>
      </div>

      {/* Evasion Detection */}
      {sandbox.evasionDetected && (sandbox.evasionDetected.antiEmulation || sandbox.evasionDetected.antiDebug || sandbox.evasionDetected.antiTamper || sandbox.evasionDetected.codeObfuscation || sandbox.evasionDetected.dynamicLoading) && (
        <div className="p-2 rounded bg-destructive/10 border border-destructive/20 text-xs">
          <p className="font-semibold text-destructive mb-1">Anti-Analysis / Evasion Techniques Detected</p>
          <div className="flex flex-wrap gap-1">
            {sandbox.evasionDetected.antiEmulation && <Badge variant="outline" className="text-[10px] border-destructive text-destructive">Emulator Detection</Badge>}
            {sandbox.evasionDetected.antiDebug && <Badge variant="outline" className="text-[10px] border-destructive text-destructive">Anti-Debug</Badge>}
            {sandbox.evasionDetected.antiTamper && <Badge variant="outline" className="text-[10px] border-orange-500 text-orange-500">Anti-Tamper</Badge>}
            {sandbox.evasionDetected.codeObfuscation && <Badge variant="outline" className="text-[10px] border-warning text-warning">Code Obfuscation</Badge>}
            {sandbox.evasionDetected.dynamicLoading && <Badge variant="outline" className="text-[10px] border-warning text-warning">Dynamic Loading</Badge>}
          </div>
          <p className="text-muted-foreground mt-1">{sandbox.evasionDetected.details}</p>
        </div>
      )}

      {/* Sandbox Verdict */}
      <div className="p-2 rounded bg-muted/20 border border-border/30 text-xs">
        <p className="font-semibold text-foreground">Sandbox Verdict</p>
        <p className="text-muted-foreground">{sandbox.overallSandboxVerdict}</p>
      </div>
    </>
  );
}

export function ResultsDashboard({ result, onNewScan, onViewHistory }: ResultsDashboardProps) {
  const verdict = result.finalVerdict || {
    riskScore: 50, riskLevel: 'UNKNOWN', confidence: 0.5, verdict: 'Analysis incomplete',
    suspectElements: [], recommendations: [], saferAlternatives: [],
  };

  const xai = result.xaiExplanation || {
    technical: '', nonTechnical: '', featureImportance: [], analysisSteps: [],
    riskBreakdown: [], reasoningPanel: '', confidenceExplanation: '',
  };

  const getRiskIcon = (level: string) => {
    switch (level) {
      case 'LOW': return <ShieldCheck className="w-6 h-6 text-success" />;
      case 'MEDIUM': return <Shield className="w-6 h-6 text-warning" />;
      case 'HIGH': return <AlertTriangle className="w-6 h-6 text-orange-500" />;
      case 'CRITICAL': return <ShieldAlert className="w-6 h-6 text-destructive" />;
      default: return <Info className="w-6 h-6 text-muted-foreground" />;
    }
  };

  // Safely access APK analysis
  const apkFullAnalysis = (result as any).apkAnalysis?.fullAnalysis;

  return (
    <div className="w-full space-y-5 animate-fade-in overflow-y-auto">
      {/* Compact Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          {getRiskIcon(verdict.riskLevel)}
          <div>
            <h2 className="text-lg font-bold text-foreground">Analysis Complete</h2>
            <p className="text-xs text-muted-foreground">
              {result.scanId} | {result.contentType.toUpperCase()} | {result.processingTimeMs}ms
            </p>
          </div>
        </div>
        <RiskBadge level={verdict.riskLevel} size="md" />
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-3 gap-3">
        <Card className="bg-card/40 border-border/40">
          <CardContent className="p-3 flex flex-col items-center">
            <RiskGauge score={verdict.riskScore} size="sm" showLabel={false} />
            <span className="text-xs text-muted-foreground mt-1">Risk Score</span>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/40">
          <CardContent className="p-3 space-y-2">
            <ConfidenceMeter value={verdict.confidence} label="Confidence" />
            {result.tier2Result?.analysis_breakdown && (
              <div className="space-y-1">
                {Object.entries(result.tier2Result.analysis_breakdown as Record<string, number>).map(([key, value]) => (
                  <div key={key} className="flex justify-between text-xs">
                    <span className="text-muted-foreground capitalize">{key.replace(/_/g, ' ')}</span>
                    <span className="font-mono text-foreground">{value}%</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/40">
          <CardContent className="p-3">
            <p className="text-xs text-muted-foreground mb-1">Verdict</p>
            <p className="text-sm text-foreground">{verdict.verdict}</p>
            <div className="mt-2 space-y-1">
              {verdict.recommendations.slice(0, 2).map((rec, i) => (
                <div key={i} className="flex items-start gap-1 text-xs">
                  <AlertCircle className="w-3 h-3 mt-0.5 text-primary flex-shrink-0" />
                  <span className="text-muted-foreground">{rec}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* URL Reputation Card */}
      {result.urlReputation && (
        <Card className="bg-card/40 border-border/40">
          <CardHeader className="py-3 px-4">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Globe className="w-4 h-4 text-primary" />
              URL Reputation
            </CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-3">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div>
                <span className="text-muted-foreground">Domain</span>
                <p className="font-mono text-foreground truncate">{result.urlReputation.domain}</p>
              </div>
              <div>
                <span className="text-muted-foreground">HTTPS</span>
                <p className={result.urlReputation.isHttps ? 'text-success' : 'text-destructive'}>
                  {result.urlReputation.isHttps ? 'Secure' : 'Not Secure'}
                </p>
              </div>
              <div>
                <span className="text-muted-foreground">Reputation</span>
                <p className="font-mono text-foreground">{result.urlReputation.reputationScore}/100</p>
              </div>
              <div>
                <span className="text-muted-foreground">Shortened</span>
                <p className={result.urlReputation.isShortened ? 'text-warning' : 'text-success'}>
                  {result.urlReputation.isShortened ? 'Yes - Hidden Destination' : 'No'}
                </p>
              </div>
            </div>
            {Array.isArray(result.urlReputation.riskFactors) && result.urlReputation.riskFactors.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-1">
                {result.urlReputation.riskFactors.map((f: string, i: number) => (
                  <Badge key={i} variant="outline" className="text-xs border-warning/50 text-warning">
                    {f}
                  </Badge>
                ))}
              </div>
            )}
            {Array.isArray(result.urlReputation.typosquattingChecks) && result.urlReputation.typosquattingChecks.some((t: any) => t.isTyposquat) && (
              <div className="mt-2 p-2 rounded bg-destructive/10 border border-destructive/30">
                <p className="text-xs text-destructive font-semibold">Typosquatting Detected!</p>
                {result.urlReputation.typosquattingChecks
                  .filter((t: any) => t.isTyposquat)
                  .map((t: any, i: number) => (
                    <p key={i} className="text-xs text-muted-foreground">
                      Possible impersonation of: {t.brand} (similarity: {(t.similarity * 100).toFixed(0)}%)
                    </p>
                  ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* QR Preview Card */}
      {(result as any).qrPreview && (
        <Card className="bg-card/40 border-border/40">
          <CardHeader className="py-3 px-4">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <QrCode className="w-4 h-4 text-primary" />
              QR Destination Preview
            </CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-3">
            {((result as any).qrPreview as any).qrDetected ? (
              <div className="space-y-2">
                <div className="p-3 rounded bg-muted/30 font-mono text-xs break-all">
                  {((result as any).qrPreview as any).content}
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="text-xs">
                    Type: {((result as any).qrPreview as any).contentType}
                  </Badge>
                  {((result as any).qrPreview as any).isUrl && ((result as any).qrPreview as any).destinationPreview && (
                    <>
                      <Badge variant="outline" className="text-xs">
                        Domain: {((result as any).qrPreview as any).destinationPreview.domain}
                      </Badge>
                      <Badge variant="outline" className={cn(
                        "text-xs",
                        ((result as any).qrPreview as any).destinationPreview.isHttps
                          ? "border-success/50 text-success"
                          : "border-destructive/50 text-destructive"
                      )}>
                        {((result as any).qrPreview as any).destinationPreview.isHttps ? 'HTTPS' : 'HTTP - Insecure'}
                      </Badge>
                    </>
                  )}
                </div>
                {((result as any).qrPreview as any).isSuspicious && (
                  <div className="p-2 rounded bg-warning/10 border border-warning/30">
                    <p className="text-xs text-warning font-semibold">Suspicious QR Destination</p>
                    {(Array.isArray(((result as any).qrPreview as any).suspiciousFlags) ? ((result as any).qrPreview as any).suspiciousFlags : []).map((f: string, i: number) => (
                      <p key={i} className="text-xs text-muted-foreground">- {f}</p>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">No QR code could be decoded from the image.</p>
            )}
          </CardContent>
        </Card>
      )}

      {/* APK Deep Analysis Card - uses extracted component instead of IIFE */}
      {apkFullAnalysis && <APKAnalysisCard apk={apkFullAnalysis} />}

      {/* XAI Dual-Tab Section */}
      <Card className="bg-card/40 border-border/40">
        <CardHeader className="py-3 px-4">
          <CardTitle className="text-sm font-semibold flex items-center gap-2">
            <Brain className="w-4 h-4 text-primary" />
            Explainable AI Analysis
          </CardTitle>
        </CardHeader>
        <CardContent className="px-4 pb-4">
          <Tabs defaultValue="non-technical" className="w-full">
            <TabsList className="grid w-full grid-cols-3 max-w-md mx-auto mb-4 h-8">
              <TabsTrigger value="non-technical" className="text-xs data-[state=active]:bg-primary data-[state=active]:text-primary-foreground">
                <Shield className="w-3 h-3 mr-1" />
                Overview
              </TabsTrigger>
              <TabsTrigger value="technical" className="text-xs data-[state=active]:bg-secondary data-[state=active]:text-secondary-foreground">
                <FileWarning className="w-3 h-3 mr-1" />
                Technical
              </TabsTrigger>
              <TabsTrigger value="reasoning" className="text-xs data-[state=active]:bg-accent data-[state=active]:text-accent-foreground">
                <BarChart3 className="w-3 h-3 mr-1" />
                Reasoning
              </TabsTrigger>
            </TabsList>

            {/* Overview Tab */}
            <TabsContent value="non-technical" className="space-y-3">
              <div className="p-4 rounded-lg bg-muted/20 border border-border/40">
                <h4 className="text-sm font-semibold text-primary mb-2">What This Means for You</h4>
                <p className="text-sm text-foreground leading-relaxed">
                  {xai.nonTechnical || 'Analysis summary not available.'}
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-success/10 border border-success/30">
                  <h4 className="text-xs font-semibold text-success mb-2 flex items-center gap-1">
                    <CheckCircle className="w-4 h-4" /> What To Do
                  </h4>
                  <ul className="space-y-1">
                    {verdict.recommendations.slice(0, 4).map((rec, i) => (
                      <li key={i} className="text-xs text-muted-foreground flex items-start gap-1">
                        <ChevronRight className="w-3 h-3 mt-0.5 text-success" />
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>

                {verdict.saferAlternatives?.length > 0 && (
                  <div className="p-3 rounded-lg bg-primary/10 border border-primary/30">
                    <h4 className="text-xs font-semibold text-primary mb-2 flex items-center gap-1">
                      <ExternalLink className="w-4 h-4" /> Safer Alternatives
                    </h4>
                    <ul className="space-y-1">
                      {verdict.saferAlternatives.slice(0, 4).map((alt, i) => (
                        <li key={i} className="text-xs text-muted-foreground flex items-start gap-1">
                          <ChevronRight className="w-3 h-3 mt-0.5 text-primary" />
                          {alt}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </TabsContent>

            {/* Technical Tab */}
            <TabsContent value="technical" className="space-y-3">
              <div className="p-3 rounded-lg bg-muted/20 border border-border/40 font-mono text-xs overflow-auto max-h-64">
                <pre className="whitespace-pre-wrap text-foreground">
                  {xai.technical || 'Technical details not available.'}
                </pre>
              </div>

              {xai.featureImportance?.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-foreground mb-2">Feature Importance</h4>
                  <div className="space-y-1.5">
                    {xai.featureImportance.slice(0, 8).map((feature, i) => (
                      <div key={i} className="flex items-center gap-2">
                        <span className="text-xs text-muted-foreground w-32 truncate">{feature.feature}</span>
                        <div className="flex-1 h-1.5 rounded-full bg-muted overflow-hidden">
                          <div
                            className="h-full rounded-full bg-gradient-to-r from-primary to-cyber-purple"
                            style={{ width: `${feature.weight * 100}%` }}
                          />
                        </div>
                        <span className="text-xs font-mono text-foreground w-8 text-right">
                          {(feature.weight * 100).toFixed(0)}%
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {xai.analysisSteps?.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-foreground mb-2">Analysis Pipeline</h4>
                  <div className="flex flex-wrap gap-1">
                    {xai.analysisSteps.map((step, i) => (
                      <Badge key={i} variant="outline" className="font-mono text-[10px]">
                        {i + 1}. {step.step}
                        {step.threatsFound !== undefined && ` (${step.threatsFound})`}
                        {step.riskScore !== undefined && ` - ${step.riskScore}`}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </TabsContent>

            {/* Reasoning Tab */}
            <TabsContent value="reasoning" className="space-y-3">
              {(xai.riskBreakdown?.length ?? 0) > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-foreground mb-2 flex items-center gap-1">
                    <BarChart3 className="w-3 h-3 text-primary" />
                    Risk Score Breakdown
                  </h4>
                  <div className="space-y-1.5">
                    {(xai.riskBreakdown || []).slice(0, 10).map((item, i) => (
                      <div key={i} className="flex items-center gap-2 p-2 rounded bg-muted/20">
                        <div className="w-8 text-right">
                          <span className="text-xs font-mono text-primary font-bold">+{item.weight}</span>
                        </div>
                        <div className="flex-1">
                          <span className="text-xs font-medium text-foreground capitalize">
                            {item.indicator.replace(/_/g, ' ')}
                          </span>
                          <p className="text-[10px] text-muted-foreground">{item.description}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {xai.reasoningPanel && (
                <div className="p-3 rounded-lg bg-primary/5 border border-primary/20">
                  <h4 className="text-xs font-semibold text-primary mb-1">Why This Verdict?</h4>
                  <p className="text-xs text-foreground leading-relaxed">{xai.reasoningPanel}</p>
                </div>
              )}

              {xai.confidenceExplanation && (
                <div className="p-3 rounded-lg bg-muted/20 border border-border/40">
                  <h4 className="text-xs font-semibold text-foreground mb-1">Confidence Explanation</h4>
                  <p className="text-xs text-muted-foreground">{xai.confidenceExplanation}</p>
                </div>
              )}
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>

      {/* Suspect Elements */}
      {verdict.suspectElements?.length > 0 && (
        <Card className="bg-card/40 border-border/40">
          <CardHeader className="py-3 px-4">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-warning" />
              Suspect Elements
            </CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-3 space-y-2">
            {verdict.suspectElements.slice(0, 6).map((element, i) => (
              <div key={i} className={cn(
                "p-2.5 rounded border text-xs",
                verdict.riskLevel === 'CRITICAL' ? "bg-destructive/10 border-destructive/30" :
                verdict.riskLevel === 'HIGH' ? "bg-orange-500/10 border-orange-500/30" :
                "bg-warning/10 border-warning/30"
              )}>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex-1">
                    <code className="font-mono text-foreground bg-muted/50 px-1.5 py-0.5 rounded">
                      {element.element}
                    </code>
                    <p className="text-muted-foreground mt-1">{element.reason}</p>
                  </div>
                  <XCircle className={cn(
                    "w-4 h-4 flex-shrink-0",
                    verdict.riskLevel === 'CRITICAL' ? "text-destructive" : "text-warning"
                  )} />
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Why TrustLens */}
      <div className="grid grid-cols-3 gap-2 text-xs">
        <div className="p-2.5 rounded-lg bg-muted/20 border border-border/30">
          <h5 className="font-semibold text-foreground">Tier 1</h5>
          <p className="text-muted-foreground">{result.tier1Result?.threatsDetected || 0} patterns</p>
        </div>
        <div className="p-2.5 rounded-lg bg-muted/20 border border-border/30">
          <h5 className="font-semibold text-foreground">Tier 2 AI</h5>
          <p className="text-muted-foreground">{result.tier2Result ? 'Completed' : 'N/A'}</p>
        </div>
        <div className="p-2.5 rounded-lg bg-muted/20 border border-border/30">
          <h5 className="font-semibold text-foreground">Type</h5>
          <p className="text-muted-foreground">{result.contentType.toUpperCase()}</p>
        </div>
      </div>

      {/* Action Buttons */}
      <div className="flex justify-center gap-3 pt-2 pb-4">
        <button
          onClick={onNewScan}
          className="px-5 py-2.5 rounded-lg font-semibold text-sm transition-all duration-300 bg-gradient-to-r from-primary to-cyber-purple text-background hover:shadow-lg hover:shadow-primary/25"
        >
          New Scan
        </button>
        {onViewHistory && (
          <button
            onClick={onViewHistory}
            className="px-5 py-2.5 rounded-lg font-semibold text-sm transition-all duration-300 border border-border hover:border-primary/50 text-foreground"
          >
            History
          </button>
        )}
      </div>
    </div>
  );
}
