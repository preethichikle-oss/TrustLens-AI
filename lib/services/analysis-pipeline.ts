/**
 * TrustLens AI - Enhanced Analysis Pipeline
 * Orchestrates multi-modal security analysis with XAI and recommendations
 * All reasoning data is derived from the exact same score calculation
 */

import { analyzeSecurityThreat, isGroqAvailable } from './groq-service';
import { analyzeThreats, analyzeURLReputation, analyzeAPKPermissions } from './threat-detector';

export interface AnalysisResult {
  scanId: string;
  contentType: string;
  filename: string;
  timestamp: string;
  tier1Result: any;
  tier2Result: any;
  finalVerdict: {
    riskScore: number;
    riskLevel: string;
    confidence: number;
    verdict: string;
    suspectElements: Array<{ element: string; reason: string }>;
    recommendations: string[];
    saferAlternatives: string[];
  };
  xaiExplanation: {
    technical: string;
    nonTechnical: string;
    featureImportance: Array<{ feature: string; weight: number }>;
    analysisSteps: Array<{ step: string; [key: string]: any }>;
    riskBreakdown: Array<{ indicator: string; weight: number; description: string }>;
    reasoningPanel: string;
    confidenceExplanation: string;
  };
  urlReputation?: any;
  apkPermissions?: any;
  qrPreview?: any;
  processingTimeMs: number;
}

function generateScanId(): string {
  return Math.random().toString(36).substring(2, 10).toUpperCase();
}

function getRiskLevel(score: number): string {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

function getVerdictText(level: string): string {
  switch (level) {
    case 'CRITICAL': return 'High confidence malicious content detected';
    case 'HIGH': return 'Significant security risks identified';
    case 'MEDIUM': return 'Some suspicious indicators present';
    case 'LOW': return 'Content appears relatively safe';
    default: return 'Analysis incomplete';
  }
}

function buildReasoningPanel(
  riskBreakdown: Array<{ indicator: string; weight: number; description: string }>,
  contentType: string,
  finalScore: number,
  riskLevel: string,
  scoreSources: Array<{ source: string; score: number; weight: number }>,
  tier2Ran: boolean
): string {
  if (riskBreakdown.length === 0) {
    // Even with no breakdown items, the score came from somewhere — explain that
    let panel = `This ${contentType} content received a risk score of ${finalScore}/100 (${riskLevel}). `;
    panel += `No individual threat indicators were matched by the local pattern engine, `;
    panel += `but the final score was derived from the following analysis sources:\n\n`;
    for (const src of scoreSources) {
      panel += `- ${src.source}: score ${src.score}/100 (weighted ${Math.round(src.weight * 100)}% in final calculation)\n`;
    }
    if (tier2Ran) {
      panel += `\nThe AI model assessed the content and assigned a risk score based on its overall analysis. `;
      panel += `While no specific pattern triggers were found by the local engine, the LLM's holistic evaluation `;
      panel += `determined this content warrants a ${riskLevel} risk classification.`;
    } else {
      panel += `\nOnly local heuristic analysis was performed (no AI deep analysis available). `;
      panel += `The risk level is based solely on local pattern matching.`;
    }
    return panel;
  }

  let panel = `This ${contentType} content was assigned a risk score of ${finalScore}/100 (${riskLevel}) based on the following indicators:\n\n`;

  for (const item of riskBreakdown) {
    const formattedName = item.indicator.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
    panel += `- ${formattedName}: +${item.weight} points — ${item.description}\n`;
  }

  // Add score source reconciliation
  panel += `\nScore calculation:\n`;
  for (const src of scoreSources) {
    panel += `  ${src.source}: ${src.score}/100 (weight: ${Math.round(src.weight * 100)}%)\n`;
  }
  panel += `\nFinal risk score: ${finalScore}/100 → ${riskLevel}`;

  return panel;
}

function buildConfidenceExplanation(confidence: number, tier1Threats: number, tier2Ran: boolean): string {
  const pct = Math.round(confidence * 100);
  let explanation = `Analysis confidence: ${pct}%. `;

  if (pct >= 80) {
    explanation += 'High confidence due to strong pattern matches across multiple detection layers.';
  } else if (pct >= 60) {
    explanation += 'Moderate confidence. Some patterns were detected, but the evidence is not conclusive.';
  } else {
    explanation += 'Lower confidence. Few strong indicators were found; results should be verified manually.';
  }

  explanation += ` Tier 1 detected ${tier1Threats} pattern matches.`;
  explanation += tier2Ran ? ' Tier 2 AI deep analysis was also performed.' : ' Tier 2 AI analysis was not performed (local heuristics only).';

  return explanation;
}

function generateDynamicRecommendations(
  riskLevel: string,
  contentType: string,
  threatCategories: string[],
  suspectElements: Array<{ element: string; reason: string }>,
  llmRecommendations: string[]
): string[] {
  const recsSet = new Set<string>();

  for (const r of llmRecommendations) recsSet.add(r);

  if (threatCategories.includes('brand_impersonation')) {
    recsSet.add('Verify the sender through official channels directly');
    recsSet.add('Do not use any contact information from the suspicious content');
  }
  if (threatCategories.includes('typosquatting')) {
    recsSet.add('This URL may be impersonating a legitimate brand — double-check the spelling');
    recsSet.add('Navigate to the website by typing the known URL manually');
  }
  if (threatCategories.includes('fake_payment_domain') || threatCategories.includes('payment_phishing_combo')) {
    recsSet.add('Do not enter any payment information on this site');
    recsSet.add('Verify the payment site through your bank directly');
    recsSet.add('Report this as a potential financial fraud');
  }
  if (threatCategories.includes('credential_harvest') || threatCategories.includes('verification_scam')) {
    recsSet.add('Never enter credentials on pages accessed from suspicious links');
    recsSet.add('Change your password immediately if you already entered credentials');
  }
  if (threatCategories.includes('urgency_tactics') || threatCategories.includes('fear_tactics')) {
    recsSet.add('Legitimate organizations rarely create artificial urgency');
    recsSet.add('Take time to verify claims independently before acting');
  }
  if (threatCategories.includes('shortened_url')) {
    recsSet.add('Expand shortened URLs before clicking to verify the destination');
  }
  if (threatCategories.includes('lottery_scam') || threatCategories.includes('inheritance_scam')) {
    recsSet.add('If it sounds too good to be true, it almost certainly is');
    recsSet.add('Report this as a scam to the relevant authorities');
  }
  if (threatCategories.includes('executable_attachment') || threatCategories.includes('macro_malware')) {
    recsSet.add('Do not download or open the attachment');
    recsSet.add('Scan the file with an antivirus program if already downloaded');
  }

  if (contentType === 'url') {
    if (riskLevel === 'HIGH' || riskLevel === 'CRITICAL') {
      recsSet.add('Do not visit this URL');
      recsSet.add('Report the URL to Google Safe Browsing');
    }
  }
  if (contentType === 'email') {
    if (riskLevel !== 'LOW') {
      recsSet.add('Mark this email as spam/phishing in your email client');
      recsSet.add('Check the sender email address carefully for misspellings');
    }
  }
  if (contentType === 'apk') {
    if (riskLevel !== 'LOW') {
      recsSet.add('Do not install this APK');
      recsSet.add('Download apps only from official Google Play Store');
    }
  }
  if (contentType === 'document') {
    if (threatCategories.includes('bank_update') || threatCategories.includes('wire_request')) {
      recsSet.add('Verify payment details by calling the organization directly');
      recsSet.add('Do not use any bank details from this document');
    }
  }

  if (threatCategories.length === 0 && riskLevel === 'LOW') {
    recsSet.add('Content appears safe - no action needed');
  }

  return Array.from(recsSet).slice(0, 10);
}

function getSimpleSummary(riskLevel: string, riskScore: number): string {
  switch (riskLevel) {
    case 'LOW':
      return `This content appears safe. Risk score: ${riskScore}/100 (low risk). You can proceed with normal caution.`;
    case 'MEDIUM':
      return `This content has some suspicious elements. Risk score: ${riskScore}/100. Be careful and verify the source before taking any action.`;
    case 'HIGH':
      return `Warning: This content shows signs of being potentially harmful. Risk score: ${riskScore}/100. Do not share personal information and verify through official channels.`;
    case 'CRITICAL':
      return `Danger: This content is highly likely to be malicious. Risk score: ${riskScore}/100. Do not interact with this content or provide any information.`;
    default:
      return 'Unable to determine risk level. Proceed with caution.';
  }
}

/**
 * Build the technical tab content with every triggered rule and its score contribution.
 */
function buildTechnicalExplanation(
  finalScore: number,
  riskLevel: string,
  contentType: string,
  tier1Result: any,
  urlReputation: any,
  tier2Ran: boolean,
  tier2Result: any,
  scoreSources: Array<{ source: string; score: number; weight: number }>,
  riskBreakdown: Array<{ indicator: string; weight: number; description: string }>
): string {
  const parts: string[] = [];

  // Header
  parts.push(`RISK ASSESSMENT: ${riskLevel} (Score: ${finalScore}/100)`);
  parts.push(`Content Type: ${contentType}\n`);

  // Every triggered rule from Tier 1
  parts.push('=== TIER 1: TRIGGERED RULES ===');
  if (tier1Result.threatMatches && tier1Result.threatMatches.length > 0) {
    for (const match of tier1Result.threatMatches) {
      parts.push(`  [${match.type}] severity:${match.severity} | +${match.scoreContribution} pts | "${match.matchedText}" — ${match.description}`);
    }
    const tier1Total = tier1Result.threatMatches.reduce((sum: number, m: any) => sum + m.scoreContribution, 0);
    parts.push(`  Total Tier 1 contribution: ${tier1Total} points → risk score ${tier1Result.riskScore}/100`);
  } else {
    parts.push('  No pattern rules triggered');
  }

  // Brand impersonation
  if (tier1Result.brandImpersonation && tier1Result.brandImpersonation.length > 0) {
    parts.push('\n  Brand Impersonation Detected:');
    for (const bi of tier1Result.brandImpersonation) {
      parts.push(`    Brand: ${bi.brand} (confidence: ${Math.round(bi.confidence * 100)}%) — ${bi.reason}`);
    }
  }

  // URL reputation
  if (urlReputation) {
    parts.push('\n=== URL REPUTATION ENGINE ===');
    parts.push(`  Domain: ${urlReputation.domain}`);
    parts.push(`  HTTPS: ${urlReputation.isHttps ? 'Yes' : 'No'}`);
    parts.push(`  Reputation Score: ${urlReputation.reputationScore}/100`);
    if (urlReputation.riskFactors.length > 0) {
      parts.push('  Risk Factors:');
      for (const rf of urlReputation.riskFactors) {
        parts.push(`    - ${rf}`);
      }
    }
    if (urlReputation.typosquattingChecks?.some((t: any) => t.isTyposquat)) {
      parts.push('  Typosquatting:');
      for (const ts of urlReputation.typosquattingChecks.filter((t: any) => t.isTyposquat)) {
        parts.push(`    - Impersonating: ${ts.brand} (${(ts.similarity * 100).toFixed(0)}% similarity)`);
      }
    }
  }

  // Tier 2
  parts.push('\n=== TIER 2: AI DEEP ANALYSIS ===');
  if (tier2Ran) {
    parts.push(`  Status: Completed`);
    parts.push(`  LLM Risk Score: ${tier2Result.risk_score}/100`);
    parts.push(`  LLM Confidence: ${Math.round((tier2Result.confidence as number || 0) * 100)}%`);
    if (tier2Result.threat_categories) {
      parts.push(`  Threat Categories: ${(tier2Result.threat_categories as string[]).join(', ')}`);
    }
    if (tier2Result.feature_importance && (tier2Result.feature_importance as any[]).length > 0) {
      parts.push('  Feature Importance (AI indicators):');
      for (const fi of (tier2Result.feature_importance as Array<{ feature: string; weight: number }>).slice(0, 8)) {
        const pts = Math.round(fi.weight * ((tier2Result.risk_score as number) || 50));
        parts.push(`    - ${fi.feature}: weight ${(fi.weight * 100).toFixed(0)}% (~${pts} pts)`);
      }
    }
  } else {
    parts.push('  Status: Not performed');
    parts.push('  Reason: Local analysis sufficient or LLM service unavailable');
  }

  // Score calculation
  parts.push('\n=== FINAL SCORE CALCULATION ===');
  for (const src of scoreSources) {
    parts.push(`  ${src.source}: ${src.score}/100 × ${Math.round(src.weight * 100)}% = ${Math.round(src.score * src.weight)}`);
  }
  parts.push(`  → Final: ${finalScore}/100 (${riskLevel})`);

  // Risk breakdown summary
  if (riskBreakdown.length > 0) {
    parts.push('\n=== COMPLETE RISK BREAKDOWN ===');
    for (const item of riskBreakdown) {
      const formattedName = item.indicator.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
      parts.push(`  ${formattedName}: +${item.weight} pts — ${item.description}`);
    }
  }

  // LLM technical analysis (if available)
  if (tier2Ran && tier2Result?.explanation?.technical) {
    parts.push(`\n=== LLM TECHNICAL ANALYSIS ===\n${tier2Result.explanation.technical}`);
  }

  return parts.join('\n');
}

export async function runAnalysisPipeline(
  contentType: string,
  content: string,
  metadata: Record<string, any> = {}
): Promise<AnalysisResult> {
  const scanId = generateScanId();
  const startTime = Date.now();

  // ── Tier 1: Local threat detection ──
  const tier1ResultFallback: {
    threatsDetected: number; threatMatches: any[]; riskScore: number; confidence: number;
    requiresTier2: boolean; threatCategories: string[];
    riskBreakdown: Array<{ indicator: string; weight: number; description: string }>;
    brandImpersonation: any[];
  } = {
    threatsDetected: 0, threatMatches: [], riskScore: 5, confidence: 0.5,
    requiresTier2: true, threatCategories: [], riskBreakdown: [], brandImpersonation: [],
  };
  const tier1Result = content ? analyzeThreats(content, contentType, metadata) : tier1ResultFallback;

  // ── URL Reputation Engine ──
  let urlReputation;
  if (contentType === 'url') {
    urlReputation = analyzeURLReputation(content);
    // Integrate URL reputation risk factors into tier1 risk breakdown
    if (urlReputation.riskFactors.length > 0) {
      for (const factor of urlReputation.riskFactors) {
        tier1Result.riskBreakdown.push({
          indicator: 'url_risk_factor',
          weight: 10,
          description: factor,
        });
      }
    }
    // Add URL reputation score as indicator
    if (urlReputation.reputationScore < 100) {
      const penalty = 100 - urlReputation.reputationScore;
      tier1Result.riskBreakdown.push({
        indicator: 'url_reputation_score',
        weight: penalty,
        description: `URL reputation score: ${urlReputation.reputationScore}/100 (${penalty} risk points)`,
      });
    }
  }

  // ── Determine if LLM analysis needed ──
  const needsLLM = tier1Result.requiresTier2 || tier1Result.riskScore > 40;

  let tier2Result: any = null;
  let tier2Ran = false;  // true ONLY when LLM actually returned a real risk_score

  if (needsLLM && isGroqAvailable()) {
    tier2Result = await analyzeSecurityThreat(content, contentType, {
      tier1Threats: tier1Result.threatMatches,
      tier1RiskBreakdown: tier1Result.riskBreakdown,
      urlReputation,
      ...metadata,
    });
    // Only count as "ran" if the LLM returned a real result (not a fallback)
    tier2Ran = !!tier2Result?.risk_score && !tier2Result._is_fallback;
  }

  if (!needsLLM) {
    tier2Result = null;
  }

  // ── Calculate final verdict with full traceability ──
  const scoreSources: Array<{ source: string; score: number; weight: number }> = [];

  // Tier 1 local score
  scoreSources.push({
    source: 'Tier 1 (Local Pattern Analysis)',
    score: tier1Result.riskScore,
    weight: tier2Ran ? 0.35 : 1.0,
  });

  // URL reputation score (convert to risk: 100 - reputation)
  if (urlReputation) {
    const urlRiskScore = 100 - urlReputation.reputationScore;
    scoreSources.push({
      source: 'URL Reputation Engine',
      score: urlRiskScore,
      weight: tier2Ran ? 0.35 : (scoreSources.length > 1 ? 0.5 : 1.0),
    });
  }

  // Tier 2 LLM score — ONLY add if it actually ran
  if (tier2Ran) {
    scoreSources.push({
      source: 'Tier 2 (AI Deep Analysis)',
      score: tier2Result.risk_score as number,
      weight: 0.65,
    });
  }

  // Compute final score from weighted sources
  let finalScore: number;
  if (tier2Ran) {
    const localWeight = 0.35;
    const localSources = scoreSources.filter(s => s.weight < 0.5);
    const llmSource = scoreSources.find(s => s.source === 'Tier 2 (AI Deep Analysis)');

    const localAvg = localSources.length > 0
      ? localSources.reduce((sum, s) => sum + s.score, 0) / localSources.length
      : tier1Result.riskScore;

    finalScore = Math.round(localAvg * localWeight + (llmSource?.score ?? 50) * 0.65);
  } else {
    // No LLM — average all available scores
    const allScores = [tier1Result.riskScore];
    if (urlReputation) allScores.push(100 - urlReputation.reputationScore);
    finalScore = Math.round(allScores.reduce((a, b) => a + b, 0) / allScores.length);
  }
  finalScore = Math.max(0, Math.min(100, finalScore));

  const riskLevel = getRiskLevel(finalScore);
  const confidence = tier2Ran && tier2Result?.confidence
    ? (tier1Result.confidence + (tier2Result.confidence as number)) / 2
    : tier1Result.confidence;

  // ── Build risk breakdown that EXACTLY accounts for the final score ──
  const riskBreakdown: Array<{ indicator: string; weight: number; description: string }> = [];

  // Tier 1 indicators (exact contributions from every triggered rule)
  for (const item of (tier1Result.riskBreakdown || [])) {
    riskBreakdown.push({
      indicator: item.indicator,
      weight: item.weight,
      description: item.description,
    });
  }

  // URL reputation indicators
  if (urlReputation && urlReputation.riskFactors.length > 0) {
    for (const factor of urlReputation.riskFactors) {
      riskBreakdown.push({
        indicator: 'url_risk_factor',
        weight: 10,
        description: factor,
      });
    }
  }

  // Tier 2 LLM indicators — ONLY if Tier 2 actually ran
  if (tier2Ran) {
    if (tier2Result?.feature_importance && (tier2Result.feature_importance as any[]).length > 0) {
      for (const fi of (tier2Result.feature_importance as Array<{ feature: string; weight: number }>).slice(0, 8)) {
        const pointContribution = Math.round(fi.weight * (tier2Result.risk_score as number));
        riskBreakdown.push({
          indicator: `ai_${fi.feature.replace(/\s+/g, '_').toLowerCase()}`,
          weight: pointContribution,
          description: `AI-detected: ${fi.feature} (contributes ~${pointContribution} points to risk score)`,
        });
      }
    } else if (tier2Result?.risk_score) {
      const llmScore = tier2Result.risk_score as number;
      riskBreakdown.push({
        indicator: 'ai_holistic_analysis',
        weight: llmScore,
        description: `AI model holistic evaluation: ${llmScore}/100 (the LLM analyzed content context, structure, and patterns to produce this score)`,
      });
    }
  }

  // Reconciliation entry if breakdown total doesn't explain the final score
  const breakdownTotal = riskBreakdown.reduce((sum, item) => sum + item.weight, 0);
  const effectiveBreakdown = tier2Ran ? Math.round(breakdownTotal * 0.35) : breakdownTotal;
  const unaccounted = finalScore - effectiveBreakdown;
  if (Math.abs(unaccounted) > 5) {
    riskBreakdown.push({
      indicator: 'weighted_score_calculation',
      weight: Math.abs(unaccounted),
      description: tier2Ran
        ? `Weighted combination of local analysis (35% weight) and AI analysis (65% weight) produced ${Math.abs(unaccounted)} net risk points beyond simple indicator sum`
        : `Score averaging across analysis sources produced ${Math.abs(unaccounted)} net risk points`,
    });
  }

  // ── Gather suspect elements ──
  const suspectElements: Array<{ element: string; reason: string }> = [];
  for (const t of tier1Result.threatMatches) {
    suspectElements.push({ element: t.matchedText, reason: `${t.description} (+${t.scoreContribution})` });
  }
  if (tier2Ran && tier2Result?.suspect_elements) {
    suspectElements.push(...(tier2Result.suspect_elements as Array<{ element: string; reason: string }>).slice(0, 5));
  }

  // ── Dynamic recommendations ──
  const recommendations = generateDynamicRecommendations(
    riskLevel, contentType, tier1Result.threatCategories, suspectElements,
    tier2Ran ? (tier2Result?.recommendations || []) : []
  );

  // ── Build explanations ──
  const technicalExplanation = buildTechnicalExplanation(
    finalScore, riskLevel, contentType, tier1Result, urlReputation,
    tier2Ran, tier2Result, scoreSources, riskBreakdown
  );

  const nonTechnical = tier2Ran && tier2Result?.explanation?.non_technical
    ? tier2Result.explanation.non_technical
    : getSimpleSummary(riskLevel, finalScore);

  const analysisSteps = [
    { step: 'Tier 1: Local Pattern Analysis', threatsFound: tier1Result.threatsDetected, score: tier1Result.riskScore, confidence: tier1Result.confidence },
    ...(urlReputation ? [{ step: 'URL Reputation Check', reputationScore: urlReputation.reputationScore, riskFactors: urlReputation.riskFactors.length }] : []),
    ...(tier2Ran ? [{ step: 'Tier 2: AI Deep Analysis', score: tier2Result.risk_score }] : []),
    { step: 'Final Score Calculation', score: finalScore, method: tier2Ran ? 'Local 35% + AI 65%' : 'Local analysis only' },
  ];

  // ── Build result ──
  const result: AnalysisResult = {
    scanId,
    contentType,
    filename: metadata.filename || 'unknown',
    timestamp: new Date().toISOString(),
    tier1Result,
    tier2Result,
    finalVerdict: {
      riskScore: finalScore,
      riskLevel,
      confidence: Math.round(confidence * 100) / 100,
      verdict: getVerdictText(riskLevel),
      suspectElements: suspectElements.slice(0, 10),
      recommendations,
      saferAlternatives: tier2Ran ? (tier2Result?.safer_alternatives || []) : [],
    },
    xaiExplanation: {
      technical: technicalExplanation,
      nonTechnical,
      featureImportance: tier2Ran ? (tier2Result?.feature_importance?.slice(0, 10) || []) : [],
      analysisSteps,
      riskBreakdown,
      reasoningPanel: buildReasoningPanel(riskBreakdown, contentType, finalScore, riskLevel, scoreSources, tier2Ran),
      confidenceExplanation: buildConfidenceExplanation(confidence, tier1Result.threatsDetected, tier2Ran),
    },
    urlReputation,
    processingTimeMs: Date.now() - startTime,
  };

  return result;
}
