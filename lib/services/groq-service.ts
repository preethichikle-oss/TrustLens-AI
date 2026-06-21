/**
 * TrustLens AI - Groq LLM Service (Node.js)
 * Handles all LLM-based analysis using Groq API
 */

import Groq from 'groq-sdk';

const GROQ_API_KEY = process.env.GROQ_API_KEY || '';
const GROQ_MODEL = 'llama-3.3-70b-versatile';
const GROQ_FALLBACK_MODEL = 'llama3-8b-8192';

let groqClient: Groq | null = null;

function getClient(): Groq | null {
  if (!GROQ_API_KEY) {
    console.warn('GROQ_API_KEY not configured');
    return null;
  }
  if (!groqClient) {
    groqClient = new Groq({ apiKey: GROQ_API_KEY });
  }
  return groqClient;
}

function buildSystemPrompt(contentType: string): string {
  const basePrompt = `You are TrustLens AI, an enterprise-grade security analysis engine. Your role is to analyze content for potential security threats, malicious patterns, and fraud indicators.

You must respond in valid JSON format with these exact fields:
{
    "risk_score": <0-100 integer>,
    "risk_level": "<LOW|MEDIUM|HIGH|CRITICAL>",
    "confidence": <0.0-1.0 float>,
    "threat_categories": ["list", "of", "detected", "threats"],
    "suspect_elements": [{"element": "suspicious item", "reason": "why it's suspicious", "weight": 0.0-1.0}],
    "analysis_breakdown": {
        "phishing_indicators": <score 0-100>,
        "malware_indicators": <score 0-100>,
        "social_engineering": <score 0-100>,
        "fraud_signals": <score 0-100>
    },
    "explanation": {
        "technical": "Detailed technical analysis explaining which indicators triggered, why they are suspicious, and how they contribute to the risk score. Include specific weighted contributions like 'Suspicious domain: +25, Urgent language: +15'.",
        "non_technical": "Simple plain-language explanation for regular users. Explain what the threat means in everyday terms, what could happen if they interact with it, and what they should do instead."
    },
    "recommendations": ["Specific actionable recommendations tailored to the detected threats"],
    "safer_alternatives": ["Safe alternatives if the content is dangerous"],
    "feature_importance": [{"feature": "indicator name", "weight": 0.0-1.0, "contribution": "points added to risk score"}]
}

Be thorough, objective, and security-focused. Explain your reasoning clearly. Never generate false positives or exaggerate threats.`;

  const typeSpecific: Record<string, string> = {
    document: 'Focus on document forgery, fake invoices, manipulated PDFs, suspicious templates, inconsistencies in formatting.',
    url: 'Evaluate domain reputation, URL structure, SSL status, redirect chains, phishing patterns, typosquatting.',
    email: 'Analyze sender spoofing, urgency tactics, suspicious links, grammar patterns, impersonation attempts.',
    image: 'Check for visual manipulation, logo spoofing, fake branding, screenshot forgery, deepfake indicators. Compare detected brand logos against known legitimate versions and flag discrepancies.',
    apk: 'Assess app permissions, suspicious API calls, malware signatures, data exfiltration risks, repackaging signs. Analyze sandbox behavior indicators including network communication, data collection, and credential theft potential.',
    qr_code: 'Evaluate encoded URL safety, redirects, phishing through QR, malicious payload detection. If URL is present, assess its domain reputation, suspicious keywords, and potential credential harvesting.',
  };

  const specific = typeSpecific[contentType] || '';
  return `${basePrompt}\n\nContent type context: ${specific}`;
}

function buildUserPrompt(content: string, contentType: string, context: Record<string, unknown>): string {
  let prompt = `Analyze the following ${contentType} for security threats:\n\n`;

  if (content) {
    prompt += `--- CONTENT ---\n${content.substring(0, 4000)}\n--- END CONTENT ---\n\n`;
  }

  if (Object.keys(context).length > 0) {
    prompt += '--- ADDITIONAL CONTEXT ---\n';
    for (const [key, value] of Object.entries(context)) {
      if (value) {
        prompt += `${key}: ${typeof value === 'object' ? JSON.stringify(value).substring(0, 500) : value}\n`;
      }
    }
    prompt += '--- END CONTEXT ---\n\n';
  }

  prompt += 'Provide your comprehensive security analysis in the specified JSON format.';
  return prompt;
}

function parseAnalysisResponse(responseText: string): Record<string, unknown> {
  try {
    const jsonStart = responseText.indexOf('{');
    const jsonEnd = responseText.lastIndexOf('}') + 1;

    if (jsonStart >= 0 && jsonEnd > jsonStart) {
      const jsonStr = responseText.substring(jsonStart, jsonEnd);
      const result = JSON.parse(jsonStr);

      result.risk_score = Math.max(0, Math.min(100, (result.risk_score as number) || 50));
      result.risk_level = (result.risk_level as string || 'MEDIUM').toUpperCase();
      result.confidence = Math.max(0, Math.min(1, (result.confidence as number) || 0.7));
      result._is_fallback = false;

      return result;
    }
  } catch (e) {
    console.error('JSON parsing error:', e);
  }

  return {
    risk_score: 0,
    risk_level: 'MEDIUM',
    confidence: 0.5,
    _is_fallback: true,
    threat_categories: ['analysis_incomplete'],
    suspect_elements: [],
    analysis_breakdown: {
      phishing_indicators: 50,
      malware_indicators: 0,
      social_engineering: 0,
      fraud_signals: 0
    },
    explanation: {
      technical: 'LLM response parsing failed, partial analysis available.',
      non_technical: 'We couldn\'t complete the full analysis. Please try again.'
    },
    recommendations: ['Retry analysis for complete results'],
    safer_alternatives: [],
    feature_importance: []
  };
}

function fallbackAnalysis(): Record<string, unknown> {
  return {
    risk_score: 0,
    risk_level: 'LOW',
    confidence: 0.4,
    _is_fallback: true,
    threat_categories: ['llm_unavailable'],
    suspect_elements: [],
    analysis_breakdown: {
      phishing_indicators: 0,
      malware_indicators: 0,
      social_engineering: 0,
      fraud_signals: 0
    },
    explanation: {
      technical: 'LLM service unavailable. Only local heuristic analysis performed.',
      non_technical: 'Our AI analyzer is temporarily unavailable. A basic check has been done.'
    },
    recommendations: ['Manual inspection recommended', 'Retry with AI when available'],
    safer_alternatives: [],
    feature_importance: []
  };
}

export async function analyzeSecurityThreat(
  content: string,
  contentType: string,
  context: Record<string, unknown> = {}
): Promise<Record<string, unknown>> {
  const client = getClient();

  if (!client) {
    return fallbackAnalysis();
  }

  const systemPrompt = buildSystemPrompt(contentType);
  const userPrompt = buildUserPrompt(content, contentType, context);

  try {
    const response = await client.chat.completions.create({
      model: GROQ_MODEL,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt }
      ],
      temperature: 0.2,
      max_tokens: 2048,
      top_p: 0.9
    });

    const resultText = response.choices[0]?.message?.content || '';
    return parseAnalysisResponse(resultText);
  } catch (error: unknown) {
    const err = error as { message?: string };
    console.error('Groq API error:', err?.message || error);

    // Try fallback model
    try {
      const response = await client.chat.completions.create({
        model: GROQ_FALLBACK_MODEL,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt }
        ],
        temperature: 0.2,
        max_tokens: 1024
      });

      const resultText = response.choices[0]?.message?.content || '';
      return parseAnalysisResponse(resultText);
    } catch (fallbackError) {
      console.error('Fallback model also failed:', fallbackError);
      return fallbackAnalysis();
    }
  }
}

export function isGroqAvailable(): boolean {
  return !!GROQ_API_KEY;
}
