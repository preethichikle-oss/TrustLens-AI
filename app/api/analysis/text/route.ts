import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { content, content_type = 'text' } = body;

    if (!content) {
      return NextResponse.json({ error: 'Content is required' }, { status: 400 });
    }

    const result = await runAnalysisPipeline(content_type, content, {
      inputType: 'text',
    });

    return NextResponse.json(result);
  } catch (error: any) {
    console.error('Text analysis error:', error);
    return NextResponse.json({ error: error.message || 'Analysis failed' }, { status: 500 });
  }
}
