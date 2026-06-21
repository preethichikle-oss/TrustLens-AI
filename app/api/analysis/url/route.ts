import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';
import { analyzeURLReputation } from '@/lib/services/threat-detector';

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { url } = body;

    if (!url) {
      return NextResponse.json({ error: 'URL is required' }, { status: 400 });
    }

    // Validate URL
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
    } catch {
      return NextResponse.json({ error: 'Invalid URL format' }, { status: 400 });
    }

    // Run URL reputation check
    const urlReputation = analyzeURLReputation(url);

    // Run full analysis pipeline
    const result = await runAnalysisPipeline('url', url, {
      inputType: 'url',
      hostname: parsedUrl.hostname,
      protocol: parsedUrl.protocol,
      urlReputation,
    });

    return NextResponse.json({
      ...result,
      urlAnalysis: {
        hostname: parsedUrl.hostname,
        protocol: parsedUrl.protocol,
        path: parsedUrl.pathname,
        urlReputation,
      },
    });
  } catch (error: any) {
    console.error('URL analysis error:', error);
    return NextResponse.json({ error: error.message || 'URL analysis failed' }, { status: 500 });
  }
}
