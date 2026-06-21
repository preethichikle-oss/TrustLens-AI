/**
 * TrustLens AI - Frontend API Utilities
 * Handles communication with Next.js API routes
 */

export interface AnalysisResponse {
  scanId: string;
  contentType: string;
  filename: string;
  timestamp: string;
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
    riskBreakdown?: Array<{ indicator: string; weight: number; description: string }>;
    reasoningPanel?: string;
    confidenceExplanation?: string;
  };
  tier1Result?: any;
  tier2Result?: any;
  processingTimeMs?: number;
  urlReputation?: any;
  apkAnalysis?: any;
  qrPreview?: any;
  error?: string;
}

export interface HistoryResponse {
  id: string;
  user_id: string;
  content_type: string;
  filename?: string;
  risk_score: number;
  risk_level: string;
  verdict: string;
  created_at: string;
  suspect_elements?: any[];
  recommendations?: any[];
}

/**
 * Safely parse JSON from a response, handling HTML error pages gracefully
 */
async function safeJsonParse<T>(response: Response): Promise<T> {
  const contentType = response.headers.get('content-type') || '';

  // Check if response is JSON
  if (!contentType.includes('application/json')) {
    // Try to read as text to see what we got
    const text = await response.text().catch(() => 'Unable to read response');
    throw new Error(`Server returned non-JSON response (${contentType}). This may indicate a server configuration issue.`);
  }

  try {
    return await response.json() as T;
  } catch (e) {
    throw new Error('Failed to parse server response. The response was not valid JSON.');
  }
}

async function parseApiError(response: Response): Promise<string> {
  try {
    const data = await safeJsonParse<{ error?: string }>(response);
    return data.error || `Request failed with status ${response.status}`;
  } catch (e: any) {
    return e.message || `Request failed with status ${response.status}. The server may be unavailable.`;
  }
}

/**
 * Analyze text content
 */
export async function analyzeText(content: string, contentType: string = 'text'): Promise<AnalysisResponse> {
  const response = await fetch('/api/analysis/text', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, content_type: contentType }),
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze a URL
 */
export async function analyzeURL(url: string): Promise<AnalysisResponse> {
  const response = await fetch('/api/analysis/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze email content
 */
export async function analyzeEmail(emailContent: string, rawHeaders?: string): Promise<AnalysisResponse> {
  const response = await fetch('/api/analysis/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email_content: emailContent, raw_headers: rawHeaders }),
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze a document (PDF, image)
 */
export async function analyzeDocument(file: File, textPreview?: string): Promise<AnalysisResponse> {
  const formData = new FormData();
  formData.append('file', file);
  if (textPreview) {
    formData.append('text_preview', textPreview);
  }

  const response = await fetch('/api/analysis/document', {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze an APK file
 */
export async function analyzeAPK(file: File): Promise<AnalysisResponse> {
  const formData = new FormData();
  formData.append('file', file);

  const response = await fetch('/api/analysis/apk', {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze a QR code
 */
export async function analyzeQR(file: File): Promise<AnalysisResponse> {
  const formData = new FormData();
  formData.append('file', file);

  const response = await fetch('/api/analysis/qr', {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Analyze a screenshot
 */
export async function analyzeScreenshot(file: File): Promise<AnalysisResponse> {
  const formData = new FormData();
  formData.append('file', file);

  const response = await fetch('/api/analysis/screenshot', {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    throw new Error(await parseApiError(response));
  }

  return safeJsonParse<AnalysisResponse>(response);
}

/**
 * Get scan history for a user
 */
export async function getHistory(userId: string, limit: number = 50): Promise<{ history: HistoryResponse[] }> {
  const response = await fetch(`/api/history?user_id=${userId}&limit=${limit}`);

  if (!response.ok) {
    throw new Error('Failed to fetch history');
  }

  return safeJsonParse<{ history: HistoryResponse[] }>(response);
}

/**
 * Save a scan result to history
 */
export async function saveScanToHistory(
  userId: string,
  result: AnalysisResponse
): Promise<{ success: boolean; saved_id?: string }> {
  const response = await fetch('/api/history', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      user_id: userId,
      scan_id: result.scanId,
      content_type: result.contentType,
      filename: result.filename,
      risk_score: result.finalVerdict?.riskScore || 0,
      risk_level: result.finalVerdict?.riskLevel || 'UNKNOWN',
      verdict: result.finalVerdict?.verdict || '',
      suspect_elements: result.finalVerdict?.suspectElements || [],
      recommendations: result.finalVerdict?.recommendations || [],
      full_result: result
    }),
  });

  if (!response.ok) {
    throw new Error('Failed to save scan');
  }

  return safeJsonParse<{ success: boolean; saved_id?: string }>(response);
}
