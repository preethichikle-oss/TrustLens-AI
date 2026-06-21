import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { email_content, raw_headers } = body;

    if (!email_content) {
      return NextResponse.json({ error: 'Email content is required' }, { status: 400 });
    }

    // Extract email metadata
    const emailMetadata = {
      inputType: 'email',
      hasHeaders: !!raw_headers,
      senderDomain: extractSenderDomain(email_content),
      hasLinks: /https?:\/\//i.test(email_content),
      hasAttachments: /attachment|attached|enclosed/i.test(email_content),
    };

    const result = await runAnalysisPipeline('email', email_content, emailMetadata);

    return NextResponse.json({
      ...result,
      emailMetadata,
    });
  } catch (error: any) {
    console.error('Email analysis error:', error);
    return NextResponse.json({ error: error.message || 'Email analysis failed' }, { status: 500 });
  }
}

function extractSenderDomain(content: string): string | null {
  const fromMatch = content.match(/From:.*?@([^\s>]+)/i);
  return fromMatch ? fromMatch[1] : null;
}
