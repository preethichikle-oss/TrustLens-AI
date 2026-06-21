/**
 * TrustLens AI - Enhanced Threat Detector
 * Tier 1: Fast heuristic-based threat detection with weighted indicators
 */

interface ThreatMatch {
  patternType: string;
  matchedText: string;
  severity: number;
  description: string;
  location: string;
  weight: number;
  scoreContribution: number;
}

interface ThreatPattern {
  pattern: RegExp;
  name: string;
  severity: number;
  weight: number;
  description: string;
}

// Phishing URL patterns with weights
const URL_PHISHING_PATTERNS: ThreatPattern[] = [
  { pattern: /https?:\/\/[^\s]*(?:login|signin|verify|secure|account|banking|update)[^\s]*\.(?:xyz|tk|ml|ga|cf|gq|pw|top|click|link|work|info)/gi, name: 'suspicious_tld', severity: 9, weight: 30, description: 'Suspicious TLD with phishing keywords' },
  { pattern: /https?:\/\/[^\s]*@(?:gmail|yahoo|hotmail|outlook)\.[^\s]*/gi, name: 'email_in_url', severity: 7, weight: 20, description: 'Email address embedded in URL' },
  { pattern: /https?:\/\/[^\s]*\.(?:com|net|org|in)\/(?:[^\s/]*-)?(?:login|signin|verify)[^\s]*/gi, name: 'path_spoofing', severity: 7, weight: 20, description: 'URL path mimics legitimate service login' },
  { pattern: /https?:\/\/[^\s]*(?:\d{4,}\.)+[^\s]*/gi, name: 'ip_domain_mimic', severity: 7, weight: 18, description: 'Domain structure mimics IP address' },
  { pattern: /https?:\/\/[^\s]*[@%][^\s]*/gi, name: 'encoded_chars', severity: 6, weight: 14, description: 'URL contains encoded characters' },
  { pattern: /(?:bit\.ly|tinyurl|goo\.gl|t\.co|is\.gd|ow\.ly)[^\s]*/gi, name: 'shortened_url', severity: 6, weight: 14, description: 'Shortened URL hides actual destination' },
  { pattern: /https?:\/\/[^\s]*(?:free|win|prize|lottery|winner|claim)[^\s]*/gi, name: 'scam_keywords', severity: 8, weight: 25, description: 'URL contains scam-related keywords' },
  { pattern: /https?:\/\/[^\s]*(?:login|signin|verify|secure|account)[^\s]*\.(?:com|net|org)[^\s]*\?(?:.*&)?(?:id|session|token|auth)=/gi, name: 'credential_harvest', severity: 9, weight: 35, description: 'URL with credential harvesting parameters' },
  // Fake payment domain patterns
  { pattern: /https?:\/\/[^\s]*(?:pay|payment|checkout|billing|invoice|receipt|refund|transaction|secure-pay|epay|onlinepay|e-payment)[^\s]*\.(?:xyz|tk|ml|ga|cf|gq|pw|top|click|link|work|info|biz|club|win)/gi, name: 'fake_payment_domain', severity: 10, weight: 40, description: 'Payment-related domain on suspicious TLD — high-confidence fraud indicator' },
  { pattern: /https?:\/\/[^\s]*(?:pay|payment|checkout|billing)[^\s]*(?:secure|verify|confirm|update|account)[^\s]*/gi, name: 'payment_phishing_combo', severity: 9, weight: 35, description: 'Payment keywords combined with phishing action words' },
];

// Email threat patterns
const EMAIL_THREAT_PATTERNS: ThreatPattern[] = [
  { pattern: /urgent|immediate|act now|don't delay|limited time/gi, name: 'urgency_tactics', severity: 7, weight: 15, description: 'Uses urgency to pressure action' },
  { pattern: /verify your (?:account|identity|email)/gi, name: 'verification_scam', severity: 8, weight: 20, description: 'Requests verification - common phishing' },
  { pattern: /dear (?:customer|user|member|valued)/gi, name: 'generic_greeting', severity: 5, weight: 8, description: 'Impersonal greeting suggests mass phishing' },
  { pattern: /click.{1,30}link|click.{1,30}here/gi, name: 'clickbait', severity: 6, weight: 12, description: 'Prompts clicking links repeatedly' },
  { pattern: /suspend|blocked|locked|restricted/gi, name: 'fear_tactics', severity: 7, weight: 18, description: 'Uses fear to manipulate behavior' },
  { pattern: /prize|lottery|winner|congratulations/gi, name: 'lottery_scam', severity: 9, weight: 25, description: 'Classic lottery/prize scam' },
  { pattern: /inheritance|transfer|assist|beneficiary/gi, name: 'inheritance_scam', severity: 9, weight: 25, description: 'Nigerian prince / inheritance scam' },
  { pattern: /password.*expir|security alert|unusual activity/gi, name: 'security_fraud', severity: 8, weight: 20, description: 'Fake security alert' },
];

// Document threat patterns
const DOCUMENT_THREAT_PATTERNS: ThreatPattern[] = [
  { pattern: /invoice\s*#?\d+/gi, name: 'invoice_header', severity: 3, weight: 5, description: 'Invoice detected' },
  { pattern: /payment\s*(?:due|immediate|urgent)/gi, name: 'urgency_payment', severity: 6, weight: 15, description: 'Urgent payment request' },
  { pattern: /wire\s*transfer|bank\s*transfer/gi, name: 'wire_request', severity: 7, weight: 20, description: 'Wire transfer request - BEC fraud' },
  { pattern: /updated?\s*(?:bank|payment|account)\s*(?:details?|info)/gi, name: 'bank_update', severity: 9, weight: 25, description: 'Bank detail update request' },
  { pattern: /(?:due\s*to|because\s*of).{1,30}(?:audit|compliance|error)/gi, name: 'compliance_trick', severity: 6, weight: 12, description: 'Compliance-related manipulation' },
];

// Social engineering patterns
const SOCIAL_ENGINEERING_PATTERNS: ThreatPattern[] = [
  { pattern: /(?:CEO|President|Director|Manager|HR).{1,50}(?:request|need|asking)/gi, name: 'authority_impersonation', severity: 8, weight: 22, description: 'Authority figure impersonation (BEC)' },
  { pattern: /(?:IT|Support|Helpdesk|Admin).{1,30}(?:password|credential|access)/gi, name: 'tech_support_scam', severity: 8, weight: 20, description: 'Fake tech support scam' },
  { pattern: /IRS|Income.?Tax|Tax.?Department|GST.?Department/gi, name: 'tax_authority', severity: 7, weight: 18, description: 'Tax authority impersonation' },
  { pattern: /police|court|legal|arrest|warrant/gi, name: 'legal_threat', severity: 8, weight: 20, description: 'Legal threat intimidation' },
];

// Malware indicators
const MALWARE_PATTERNS: ThreatPattern[] = [
  { pattern: /\.exe\s*$|\.scr\s*$|\.bat\s*$|\.cmd\s*$/gi, name: 'executable_attachment', severity: 9, weight: 28, description: 'Malicious executable file' },
  { pattern: /enable\s*macros|enable\s*content/gi, name: 'macro_malware', severity: 9, weight: 25, description: 'Macro malware activation request' },
  { pattern: /\.zip.{1,20}\.(?:exe|scr|js|vbs)/gi, name: 'double_extension', severity: 9, weight: 28, description: 'Double extension trick' },
];

// Brand database with risk tier classification
interface BrandInfo {
  domains: string[];
  keywords: string[];
  riskTier: 'critical' | 'high' | 'standard';
  category: string;
}

const BRAND_DATABASE: Record<string, BrandInfo> = {
  // Financial brands — critical risk tier (stronger scoring when impersonated)
  paypal: { domains: ['paypal.com', 'paypal.me'], keywords: ['paypal'], riskTier: 'critical', category: 'Financial' },
  sbi: { domains: ['sbi.co.in', 'onlinesbi.com'], keywords: ['sbi', 'state bank'], riskTier: 'critical', category: 'Financial' },
  hdfc: { domains: ['hdfcbank.com', 'hdfc.com'], keywords: ['hdfc'], riskTier: 'critical', category: 'Financial' },
  icici: { domains: ['icicibank.com'], keywords: ['icici'], riskTier: 'critical', category: 'Financial' },
  phonepe: { domains: ['phonepe.com'], keywords: ['phonepe'], riskTier: 'critical', category: 'Financial' },
  paytm: { domains: ['paytm.com'], keywords: ['paytm'], riskTier: 'critical', category: 'Financial' },
  // Tech brands — high risk tier
  google: { domains: ['google.com', 'google.co.in', 'googleapis.com'], keywords: ['google', 'gmail', 'gdrive'], riskTier: 'high', category: 'Technology' },
  microsoft: { domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com'], keywords: ['microsoft', 'office365', 'onenote', 'teams'], riskTier: 'high', category: 'Technology' },
  apple: { domains: ['apple.com', 'icloud.com'], keywords: ['apple', 'icloud', 'appstore'], riskTier: 'high', category: 'Technology' },
  amazon: { domains: ['amazon.com', 'amazon.in', 'aws.amazon.com'], keywords: ['amazon', 'prime', 'aws'], riskTier: 'high', category: 'Technology' },
  openai: { domains: ['openai.com', 'chatgpt.com'], keywords: ['openai', 'chatgpt', 'chat gpt'], riskTier: 'high', category: 'Technology' },
  // Standard risk tier
  facebook: { domains: ['facebook.com', 'fb.com', 'fbcdn.net'], keywords: ['facebook', 'fb', 'messenger'], riskTier: 'standard', category: 'Social' },
  instagram: { domains: ['instagram.com'], keywords: ['instagram', 'insta'], riskTier: 'standard', category: 'Social' },
  whatsapp: { domains: ['whatsapp.com', 'whatsapp.net'], keywords: ['whatsapp'], riskTier: 'standard', category: 'Social' },
  linkedin: { domains: ['linkedin.com'], keywords: ['linkedin'], riskTier: 'standard', category: 'Social' },
  netflix: { domains: ['netflix.com'], keywords: ['netflix'], riskTier: 'standard', category: 'Entertainment' },
  flipkart: { domains: ['flipkart.com'], keywords: ['flipkart'], riskTier: 'standard', category: 'Shopping' },
  irctc: { domains: ['irctc.co.in'], keywords: ['irctc'], riskTier: 'high', category: 'Government' },
};

// Known legitimate TLDs
const SAFE_TLDS = ['.com', '.org', '.net', '.edu', '.gov', '.in', '.co.in', '.co.uk', '.io'];
const SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.top', '.click', '.link', '.work', '.info', '.biz', '.club', '.win'];

export interface ThreatDetectionResult {
  tier: number;
  threatsDetected: number;
  threatMatches: Array<{
    type: string;
    severity: number;
    description: string;
    matchedText: string;
    weight: number;
    scoreContribution: number;
  }>;
  riskScore: number;
  confidence: number;
  requiresTier2: boolean;
  threatCategories: string[];
  riskBreakdown: Array<{
    indicator: string;
    weight: number;
    description: string;
  }>;
  brandImpersonation: Array<{
    brand: string;
    confidence: number;
    reason: string;
  }>;
}

export function analyzeThreats(
  content: string,
  contentType: string,
  metadata: Record<string, any> = {}
): ThreatDetectionResult {
  const threats: ThreatMatch[] = [];
  const contentLower = content.toLowerCase();

  // Run appropriate pattern sets
  if (contentType === 'url' || contentType === 'link') {
    threats.push(...scanPatterns(content, URL_PHISHING_PATTERNS, 'URL'));
  }
  if (contentType === 'email') {
    threats.push(...scanPatterns(contentLower, EMAIL_THREAT_PATTERNS, 'Email'));
    threats.push(...scanPatterns(contentLower, SOCIAL_ENGINEERING_PATTERNS, 'Email'));
  }
  if (contentType === 'document') {
    threats.push(...scanPatterns(contentLower, DOCUMENT_THREAT_PATTERNS, 'Document'));
    threats.push(...scanPatterns(contentLower, MALWARE_PATTERNS, 'Document'));
  }
  if (contentType === 'apk') {
    threats.push(...scanPatterns(contentLower, MALWARE_PATTERNS, 'APK'));
  }

  // Brand impersonation check
  const brandThreats = detectBrandImpersonation(contentLower, contentType, metadata);
  threats.push(...brandThreats);

  // Typosquatting detection — add as explicit threats for URL content
  if (contentType === 'url' || contentType === 'link') {
    const typosquatThreats = detectTyposquatting(content, metadata);
    threats.push(...typosquatThreats);
  }

  // Build risk breakdown — include ALL threats, not just first 15
  const riskBreakdown = threats.map(t => ({
    indicator: t.patternType,
    weight: t.weight,
    description: `${t.description} (+${t.scoreContribution})`,
  }));

  const brandImpersonation = brandThreats.map(t => ({
    brand: t.matchedText,
    confidence: Math.min(1, t.severity / 10),
    reason: t.description,
  }));

  const riskScore = calculateRiskScore(threats);
  const confidence = calculateConfidence(threats, content);

  return {
    tier: 1,
    threatsDetected: threats.length,
    threatMatches: threats.slice(0, 20).map(t => ({
      type: t.patternType,
      severity: t.severity,
      description: t.description,
      matchedText: t.matchedText.substring(0, 60),
      weight: t.weight,
      scoreContribution: t.scoreContribution,
    })),
    riskScore,
    confidence,
    requiresTier2: confidence < 0.85 || riskScore > 40,
    threatCategories: [...new Set(threats.map(t => t.patternType))],
    riskBreakdown,
    brandImpersonation,
  };
}

function scanPatterns(content: string, patterns: ThreatPattern[], location: string): ThreatMatch[] {
  const matches: ThreatMatch[] = [];
  for (const { pattern, name, severity, weight, description } of patterns) {
    const regex = new RegExp(pattern.source, pattern.flags);
    const found = content.match(regex);
    if (found) {
      for (const match of found.slice(0, 5)) {
        const scoreContribution = Math.round(weight * (severity / 10));
        matches.push({
          patternType: name,
          matchedText: match || '',
          severity,
          description,
          location,
          weight,
          scoreContribution,
        });
      }
    }
  }
  return matches;
}

function detectBrandImpersonation(content: string, contentType: string, metadata: Record<string, any>): ThreatMatch[] {
  const matches: ThreatMatch[] = [];
  const urlStr = metadata.url || content;

  for (const [brand, info] of Object.entries(BRAND_DATABASE)) {
    for (const keyword of info.keywords) {
      const brandRegex = new RegExp(`\\b${keyword}\\b`, 'gi');
      if (!brandRegex.test(content)) continue;

      let isImpersonating = false;
      let reason = '';

      if (contentType === 'url' || contentType === 'link') {
        try {
          const urlObj = new URL(urlStr);
          const domain = urlObj.hostname;
          const isLegitDomain = info.domains.some(d => domain === d || domain.endsWith('.' + d));
          if (!isLegitDomain) {
            isImpersonating = true;
            reason = `Brand "${brand}" (${info.category}) mentioned but domain "${domain}" is not a legitimate ${brand} domain`;
          }
        } catch {
          if (/verify|update|confirm|suspend|locked|secure|account|payment|password/i.test(content)) {
            isImpersonating = true;
            reason = `Brand "${brand}" (${info.category}) mentioned alongside suspicious action words`;
          }
        }
      } else {
        if (/verify|update|confirm|suspend|locked|secure|account|payment|password|login/i.test(content)) {
          isImpersonating = true;
          reason = `Brand "${brand}" (${info.category}) mentioned alongside suspicious action words`;
        }
      }

      if (isImpersonating) {
        // Risk-tier-aware scoring: financial brand impersonation is far more dangerous
        const tierWeights = {
          critical: { weight: 40, severity: 10, scoreContribution: 40 },  // Financial/gov — max score
          high: { weight: 32, severity: 9, scoreContribution: 29 },       // Major tech — strong signal
          standard: { weight: 22, severity: 8, scoreContribution: 18 },   // Social/entertainment
        };
        const tier = tierWeights[info.riskTier];

        matches.push({
          patternType: 'brand_impersonation',
          matchedText: brand,
          severity: tier.severity,
          description: reason,
          location: contentType,
          weight: tier.weight,
          scoreContribution: tier.scoreContribution,
        });
        break; // One match per brand
      }
    }
  }
  return matches;
}

// Dedicated typosquatting detection that feeds back into threat system
function detectTyposquatting(url: string, metadata: Record<string, any>): ThreatMatch[] {
  const matches: ThreatMatch[] = [];
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    return matches;
  }

  const domain = parsedUrl.hostname;

  for (const [brand, info] of Object.entries(BRAND_DATABASE)) {
    for (const legitDomain of info.domains) {
      const baseDomain = legitDomain.split('.')[0];
      if (domain !== legitDomain && levenshtein(domain.replace(/\..*/, ''), baseDomain) <= 2 && domain.includes(baseDomain.substring(0, 3))) {
        const similarity = 1 - (levenshtein(domain.replace(/\..*/, ''), baseDomain) / Math.max(domain.length, baseDomain.length));
        if (similarity > 0.7 && domain !== legitDomain) {
          // Risk-tier-aware scoring for typosquatting
          const tierScores = {
            critical: { weight: 38, severity: 10, scoreContribution: 38 },  // Financial brand typosquat = devastating
            high: { weight: 30, severity: 9, scoreContribution: 27 },
            standard: { weight: 24, severity: 8, scoreContribution: 19 },
          };
          const tier = tierScores[info.riskTier];

          matches.push({
            patternType: 'typosquatting',
            matchedText: `${domain} (impersonating ${brand})`,
            severity: tier.severity,
            description: `Typosquatting: domain "${domain}" mimics ${brand}'s legitimate domain "${legitDomain}" (${(similarity * 100).toFixed(0)}% similar, ${info.category} brand)`,
            location: 'URL',
            weight: tier.weight,
            scoreContribution: tier.scoreContribution,
          });
          break;
        }
      }
    }
  }
  return matches;
}

function calculateRiskScore(threats: ThreatMatch[]): number {
  if (threats.length === 0) return 5;
  const totalContribution = threats.reduce((sum, t) => sum + t.scoreContribution, 0);
  return Math.min(100, Math.max(5, totalContribution));
}

function calculateConfidence(threats: ThreatMatch[], content: string): number {
  if (threats.length === 0) return 0.5;
  const threatFactor = Math.min(1.0, threats.length / 5);
  const highSeverity = threats.filter(t => t.severity >= 7).length;
  const severityFactor = Math.min(1.0, highSeverity / 3);
  const lengthFactor = Math.min(1.0, content.length / 500);
  return Math.min(0.99, Math.max(0.3, threatFactor * 0.4 + severityFactor * 0.4 + lengthFactor * 0.2));
}

// URL Reputation Engine
export interface URLReputationResult {
  domain: string;
  tld: string;
  isHttps: boolean;
  hasSuspiciousTld: boolean;
  isIpAddress: boolean;
  hasCredentials: boolean;
  isShortened: boolean;
  hasRedirect: boolean;
  typosquattingChecks: Array<{ brand: string; similarity: number; isTyposquat: boolean }>;
  suspiciousKeywords: string[];
  reputationScore: number;
  riskFactors: string[];
}

export function analyzeURLReputation(url: string): URLReputationResult {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    return {
      domain: 'invalid', tld: '', isHttps: false, hasSuspiciousTld: false,
      isIpAddress: false, hasCredentials: false, isShortened: false, hasRedirect: false,
      typosquattingChecks: [], suspiciousKeywords: [], reputationScore: 50, riskFactors: ['Invalid URL'],
    };
  }

  const domain = parsedUrl.hostname;
  const tld = '.' + domain.split('.').pop();
  const isHttps = parsedUrl.protocol === 'https:';
  const hasSuspiciousTld = SUSPICIOUS_TLDS.includes(tld);
  const isIpAddress = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(domain);
  const hasCredentials = !!(parsedUrl.username || parsedUrl.password);
  const isShortened = /bit\.ly|tinyurl|goo\.gl|t\.co|is\.gd|ow\.ly|rb\.gy/i.test(domain);
  const hasRedirect = /redirect|redir|next|continue|target|url=/i.test(parsedUrl.search);

  // Typosquatting detection for reputation result
  const typosquattingChecks = [];
  for (const [brand, info] of Object.entries(BRAND_DATABASE)) {
    for (const legitDomain of info.domains) {
      const baseDomain = legitDomain.split('.')[0];
      if (domain !== legitDomain && levenshtein(domain.replace(/\..*/, ''), baseDomain) <= 2 && domain.includes(baseDomain.substring(0, 3))) {
        const similarity = 1 - (levenshtein(domain.replace(/\..*/, ''), baseDomain) / Math.max(domain.length, baseDomain.length));
        typosquattingChecks.push({
          brand,
          similarity,
          isTyposquat: similarity > 0.7 && domain !== legitDomain,
        });
      }
    }
  }

  // Suspicious keyword detection
  const suspiciousKeywords: string[] = [];
  const keywordPatterns = [/login/i, /signin/i, /verify/i, /secure/i, /account/i, /update/i, /confirm/i, /password/i, /banking/i, /free/i, /win/i, /prize/i, /pay/i, /checkout/i, /invoice/i];
  const fullPath = `${parsedUrl.pathname} ${parsedUrl.search}`;
  for (const pat of keywordPatterns) {
    const match = fullPath.match(pat);
    if (match) suspiciousKeywords.push(match[0]);
  }

  // Calculate reputation score
  let reputationScore = 100;
  const riskFactors: string[] = [];

  if (!isHttps) { reputationScore -= 15; riskFactors.push('No HTTPS encryption'); }
  if (hasSuspiciousTld) { reputationScore -= 30; riskFactors.push(`Suspicious TLD: ${tld}`); }
  if (isIpAddress) { reputationScore -= 25; riskFactors.push('Uses IP address instead of domain'); }
  if (hasCredentials) { reputationScore -= 30; riskFactors.push('URL contains credentials'); }
  if (isShortened) { reputationScore -= 20; riskFactors.push('Shortened URL - destination hidden'); }
  if (hasRedirect) { reputationScore -= 10; riskFactors.push('Contains redirect parameters'); }
  if (suspiciousKeywords.length > 0) { reputationScore -= suspiciousKeywords.length * 5; riskFactors.push(`Suspicious keywords: ${suspiciousKeywords.join(', ')}`); }
  const typosquats = typosquattingChecks.filter(t => t.isTyposquat);
  // Stronger deduction for financial brand typosquatting
  if (typosquats.length > 0) {
    const hasCriticalTyposquat = typosquats.some(ts => {
      const brandInfo = BRAND_DATABASE[ts.brand];
      return brandInfo?.riskTier === 'critical';
    });
    if (hasCriticalTyposquat) {
      reputationScore -= 50;
      riskFactors.push(`CRITICAL: Typosquatting of financial brand: ${typosquats.map(t => t.brand).join(', ')}`);
    } else {
      reputationScore -= 35;
      riskFactors.push(`Possible typosquatting of: ${typosquats.map(t => t.brand).join(', ')}`);
    }
  }

  return {
    domain, tld, isHttps, hasSuspiciousTld, isIpAddress, hasCredentials,
    isShortened, hasRedirect, typosquattingChecks, suspiciousKeywords,
    reputationScore: Math.max(0, reputationScore),
    riskFactors,
  };
}

function levenshtein(a: string, b: string): number {
  const matrix: number[][] = [];
  for (let i = 0; i <= b.length; i++) matrix[i] = [i];
  for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      matrix[i][j] = b[i - 1] === a[j - 1]
        ? matrix[i - 1][j - 1]
        : Math.min(matrix[i - 1][j - 1] + 1, matrix[i][j - 1] + 1, matrix[i - 1][j] + 1);
    }
  }
  return matrix[b.length][a.length];
}

// APK Permission Analysis
export interface APKPermissionResult {
  permissions: Array<{
    name: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    category: string;
    description: string;
    riskExplanation: string;
  }>;
  behaviorIndicators: string[];
  privacyRiskScore: number;
  dataCollectionRisk: string;
  networkBehaviorRisk: string;
  credentialTheftRisk: string;
  overallVerdict: string;
}

const DANGEROUS_PERMISSIONS: Record<string, { severity: 'medium' | 'high' | 'critical'; category: string; description: string; riskExplanation: string }> = {
  'READ_SMS': { severity: 'critical', category: 'Messaging', description: 'Read SMS messages', riskExplanation: 'Can read OTPs and verification codes for 2FA bypass' },
  'SEND_SMS': { severity: 'critical', category: 'Messaging', description: 'Send SMS messages', riskExplanation: 'Can send premium SMS without user knowledge' },
  'RECEIVE_SMS': { severity: 'high', category: 'Messaging', description: 'Receive SMS messages', riskExplanation: 'Can intercept incoming SMS including OTPs' },
  'READ_CONTACTS': { severity: 'high', category: 'Contacts', description: 'Read contact list', riskExplanation: 'Can exfiltrate entire contact database' },
  'WRITE_CONTACTS': { severity: 'medium', category: 'Contacts', description: 'Modify contacts', riskExplanation: 'Can add or modify contacts for social engineering' },
  'READ_CALL_LOG': { severity: 'high', category: 'Calls', description: 'Read call history', riskExplanation: 'Can track who you communicate with' },
  'PROCESS_OUTGOING_CALLS': { severity: 'high', category: 'Calls', description: 'Intercept outgoing calls', riskExplanation: 'Can redirect or intercept phone calls' },
  'RECORD_AUDIO': { severity: 'critical', category: 'Microphone', description: 'Record audio', riskExplanation: 'Can record conversations without consent' },
  'CAMERA': { severity: 'high', category: 'Camera', description: 'Access camera', riskExplanation: 'Can take photos/videos without user knowledge' },
  'ACCESS_FINE_LOCATION': { severity: 'high', category: 'Location', description: 'GPS location access', riskExplanation: 'Can track precise physical location' },
  'ACCESS_COARSE_LOCATION': { severity: 'medium', category: 'Location', description: 'Approximate location', riskExplanation: 'Can track approximate location' },
  'READ_EXTERNAL_STORAGE': { severity: 'medium', category: 'Storage', description: 'Read files', riskExplanation: 'Can access photos, documents, and personal files' },
  'WRITE_EXTERNAL_STORAGE': { severity: 'medium', category: 'Storage', description: 'Write files', riskExplanation: 'Can modify or create files' },
  'READ_PHONE_STATE': { severity: 'high', category: 'Device', description: 'Read phone state', riskExplanation: 'Can access device ID, network info, call state' },
  'GET_ACCOUNTS': { severity: 'high', category: 'Accounts', description: 'List accounts on device', riskExplanation: 'Can discover all accounts (Google, social, etc.)' },
  'SYSTEM_ALERT_WINDOW': { severity: 'high', category: 'Overlay', description: 'Draw over other apps', riskExplanation: 'Can create phishing overlays on legitimate apps' },
  'REQUEST_INSTALL_PACKAGES': { severity: 'critical', category: 'Installation', description: 'Install other apps', riskExplanation: 'Can install malware without user consent' },
  'BIND_VPN_SERVICE': { severity: 'critical', category: 'Network', description: 'VPN service', riskExplanation: 'Can intercept all network traffic' },
  'READ_CALENDAR': { severity: 'medium', category: 'Calendar', description: 'Read calendar events', riskExplanation: 'Can track your schedule and activities' },
  'BODY_SENSORS': { severity: 'high', category: 'Health', description: 'Access body sensors', riskExplanation: 'Can access health data from wearables' },
};

export function analyzeAPKPermissions(detectedApis: string[], metadata: Record<string, any> = {}): APKPermissionResult {
  const permissions = [];
  let privacyRiskScore = 0;

  for (const api of detectedApis) {
    const perm = DANGEROUS_PERMISSIONS[api];
    if (perm) {
      permissions.push({
        name: api,
        severity: perm.severity,
        category: perm.category,
        description: perm.description,
        riskExplanation: perm.riskExplanation,
      });
      privacyRiskScore += perm.severity === 'critical' ? 30 : perm.severity === 'high' ? 15 : 5;
    }
  }

  // Behavior indicators
  const behaviorIndicators: string[] = [];
  if (permissions.some(p => p.category === 'Messaging')) behaviorIndicators.push('SMS interception capability');
  if (permissions.some(p => p.category === 'Microphone')) behaviorIndicators.push('Audio surveillance capability');
  if (permissions.some(p => p.category === 'Camera')) behaviorIndicators.push('Visual surveillance capability');
  if (permissions.some(p => p.category === 'Location')) behaviorIndicators.push('Location tracking capability');
  if (permissions.some(p => p.category === 'Overlay')) behaviorIndicators.push('Can create phishing overlays');
  if (permissions.some(p => p.category === 'Accounts')) behaviorIndicators.push('Can enumerate user accounts');
  if (permissions.some(p => p.category === 'Network')) behaviorIndicators.push('Can intercept network traffic');

  // Risk assessments
  const criticalCount = permissions.filter(p => p.severity === 'critical').length;
  const highCount = permissions.filter(p => p.severity === 'high').length;

  const dataCollectionRisk = criticalCount > 2 ? 'CRITICAL - Extensive data collection capabilities'
    : highCount > 3 ? 'HIGH - Significant data collection possible'
    : highCount > 0 ? 'MEDIUM - Some data collection capability'
    : 'LOW - Minimal data collection';

  const networkBehaviorRisk = behaviorIndicators.some(b => b.includes('network'))
    ? 'CRITICAL - Can intercept all network traffic'
    : 'LOW - No unusual network behavior detected';

  const credentialTheftRisk = permissions.some(p => p.name === 'READ_SMS' || p.name === 'SYSTEM_ALERT_WINDOW')
    ? 'HIGH - Capable of intercepting OTPs or creating phishing overlays'
    : permissions.some(p => p.category === 'Messaging' || p.category === 'Accounts')
    ? 'MEDIUM - Some credential access possible'
    : 'LOW - No credential theft indicators';

  const overallVerdict = privacyRiskScore > 60 ? 'CRITICAL - This app has dangerous permission combinations that pose significant privacy and security risks'
    : privacyRiskScore > 30 ? 'HIGH - This app requests permissions that could be misused for data collection or surveillance'
    : privacyRiskScore > 10 ? 'MEDIUM - Some permissions warrant caution'
    : 'LOW - Permission profile appears normal';

  return {
    permissions,
    behaviorIndicators,
    privacyRiskScore: Math.min(100, privacyRiskScore),
    dataCollectionRisk,
    networkBehaviorRisk,
    credentialTheftRisk,
    overallVerdict,
  };
}
