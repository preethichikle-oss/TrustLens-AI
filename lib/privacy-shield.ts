/**
 * TrustLens AI - Enhanced Privacy Shield
 * Detects and masks PII before any analysis or server transmission
 */

const PII_PATTERNS = {
  aadhaar: {
    pattern: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
    description: 'Aadhaar Number',
    mask: 'XXXX-XXXX-XXXX',
    severity: 'high' as const,
  },
  pan: {
    pattern: /\b[A-Z]{5}\d{4}[A-Z]\b/gi,
    description: 'PAN Card Number',
    mask: 'XXXXX####X',
    severity: 'high' as const,
  },
  phone: {
    pattern: /(?:\+91[-.\s]?|0)?[6-9]\d{9}\b/g,
    description: 'Phone Number',
    mask: 'XXXXXXXXXX',
    severity: 'medium' as const,
  },
  creditCard: {
    pattern: /\b(?:\d{4}[\s-]?){3}\d{1,4}\b/g,
    description: 'Credit/Debit Card Number',
    mask: 'XXXX-XXXX-XXXX-XXXX',
    severity: 'critical' as const,
  },
  email: {
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    description: 'Email Address',
    mask: 'xxxx@xxxx.xxx',
    severity: 'medium' as const,
  },
  passport: {
    pattern: /\b[A-Z]\d{7}\b/gi,
    description: 'Passport Number',
    mask: 'X#######',
    severity: 'high' as const,
  },
  drivingLicense: {
    pattern: /\b[A-Z]{2}[-\s]?\d{2}[-\s]?\d{4}[-\s]?\d{7}\b/gi,
    description: 'Driving License',
    mask: 'XX-XX-####-#######',
    severity: 'high' as const,
  },
  cvv: {
    pattern: /\b(?:cvv|cvv2|cvc)[\s:]*\d{3,4}\b/gi,
    description: 'CVV',
    mask: 'CVV: XXX',
    severity: 'critical' as const,
  },
  dob: {
    pattern: /\b(?:dob|date\s*of\s*birth|birth\s*date)[\s:]*\d{1,2}[-\/]\d{1,2}[-\/]\d{2,4}\b/gi,
    description: 'Date of Birth',
    mask: 'DOB: XX-XX-XXXX',
    severity: 'medium' as const,
  },
  ssn: {
    pattern: /\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/g,
    description: 'SSN or Similar ID',
    mask: 'XXX-XX-XXXX',
    severity: 'high' as const,
  },
  bankAccount: {
    pattern: /\b(?:account|a\/c|acc)[\s:.]*(?:no\.?\s*)?\d{8,18}\b/gi,
    description: 'Bank Account Number',
    mask: 'Account: XXXXXXXXXX',
    severity: 'critical' as const,
  },
  ifsc: {
    pattern: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g,
    description: 'IFSC Code',
    mask: 'XXXX0000000',
    severity: 'high' as const,
  },
};

export interface PIIDetection {
  type: string;
  description: string;
  original: string;
  masked: string;
  count: number;
  severity: 'low' | 'medium' | 'high' | 'critical';
  locations: number[];
}

export interface PrivacyShieldResult {
  originalLength: number;
  sanitizedLength: number;
  piiDetected: PIIDetection[];
  sanitizedText: string;
  wasSanitized: boolean;
  summary: {
    totalItems: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    categories: string[];
  };
}

export function applyPrivacyShield(text: string): PrivacyShieldResult {
  const piiDetected: PIIDetection[] = [];
  let sanitizedText = text;

  for (const [type, config] of Object.entries(PII_PATTERNS)) {
    const matches = [...text.matchAll(config.pattern)];

    if (matches.length > 0) {
      const uniqueMatches = Array.from(new Set(matches.map(m => m[0])));
      const locations = matches.map(m => m.index ?? 0);

      piiDetected.push({
        type,
        description: config.description,
        original: uniqueMatches.length > 2
          ? `${uniqueMatches[0].substring(0, 8)}... (+${uniqueMatches.length - 1} more)`
          : uniqueMatches.join(', '),
        masked: config.mask,
        count: matches.length,
        severity: config.severity,
        locations,
      });

      const regex = new RegExp(config.pattern.source, config.pattern.flags);
      sanitizedText = sanitizedText.replace(regex, config.mask);
    }
  }

  const totalItems = piiDetected.reduce((sum, d) => sum + d.count, 0);

  return {
    originalLength: text.length,
    sanitizedLength: sanitizedText.length,
    piiDetected,
    sanitizedText,
    wasSanitized: piiDetected.length > 0,
    summary: {
      totalItems,
      criticalCount: piiDetected.filter(d => d.severity === 'critical').reduce((s, d) => s + d.count, 0),
      highCount: piiDetected.filter(d => d.severity === 'high').reduce((s, d) => s + d.count, 0),
      mediumCount: piiDetected.filter(d => d.severity === 'medium').reduce((s, d) => s + d.count, 0),
      categories: piiDetected.map(d => d.description),
    },
  };
}

export async function sanitizeFileContent(
  textContent: string,
  options: { preserveStructure?: boolean; alertUser?: boolean } = {}
): Promise<PrivacyShieldResult> {
  const result = applyPrivacyShield(textContent);
  if (options.alertUser && result.wasSanitized) {
    console.info(`[Privacy Shield] Sanitized ${result.summary.totalItems} PII items from content`);
  }
  return result;
}

export function hasPII(text: string): boolean {
  for (const config of Object.values(PII_PATTERNS)) {
    if (config.pattern.test(text)) return true;
  }
  return false;
}

export function getPIITypes(text: string): string[] {
  const types: string[] = [];
  for (const [type, config] of Object.entries(PII_PATTERNS)) {
    if (config.pattern.test(text)) types.push(config.description);
  }
  return types;
}

export function sanitizeURL(url: string): string {
  try {
    const urlObj = new URL(url);
    const sensitiveParams = ['token', 'api_key', 'key', 'password', 'secret', 'auth', 'session'];
    for (const [key] of Array.from(urlObj.searchParams.entries())) {
      if (sensitiveParams.some(p => key.toLowerCase().includes(p))) {
        urlObj.searchParams.set(key, 'REDACTED');
      }
    }
    return urlObj.toString();
  } catch {
    return url;
  }
}

export default { applyPrivacyShield, sanitizeFileContent, hasPII, getPIITypes, sanitizeURL };
