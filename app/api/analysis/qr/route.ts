import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';
import { analyzeURLReputation } from '@/lib/services/threat-detector';
import jsQR from 'jsqr';

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const file = formData.get('file') as File;

    if (!file) {
      return NextResponse.json({ error: 'QR code image is required' }, { status: 400 });
    }

    const buffer = await file.arrayBuffer();
    const uint8Array = new Uint8Array(buffer);

    // Decode QR code
    let decodedContent: string | null = null;
    let qrFormat = 'text';

    try {
      const sharp = (await import('sharp')).default;
      const { data, info } = await sharp(Buffer.from(uint8Array))
        .raw()
        .toBuffer({ resolveWithObject: true });

      const imageData = {
        data: new Uint8ClampedArray(data),
        width: info.width,
        height: info.height,
      };

      const decoded = jsQR(imageData.data, imageData.width, imageData.height);
      decodedContent = decoded?.data || null;
    } catch (decodeError) {
      console.warn('QR decode error:', decodeError);
    }

    // Determine QR content type
    if (decodedContent) {
      if (/^https?:\/\//i.test(decodedContent)) qrFormat = 'url';
      else if (/^WIFI:/i.test(decodedContent)) qrFormat = 'wifi_config';
      else if (/^mailto:/i.test(decodedContent)) qrFormat = 'email';
      else if (/^tel:/i.test(decodedContent)) qrFormat = 'phone';
      else if (/^BEGIN:VCARD/i.test(decodedContent)) qrFormat = 'vcard';
    }

    // QR destination preview
    let qrPreview: any = {
      qrDetected: !!decodedContent,
      contentType: qrFormat,
      content: decodedContent,
      isUrl: qrFormat === 'url',
      isSuspicious: false,
      suspiciousFlags: [],
      destinationPreview: null,
      urlReputation: null,
    };

    if (decodedContent && qrFormat === 'url') {
      // Run URL reputation on QR destination
      const urlReputation = analyzeURLReputation(decodedContent);
      qrPreview.urlReputation = urlReputation;
      qrPreview.destinationPreview = {
        url: decodedContent,
        domain: urlReputation.domain,
        isHttps: urlReputation.isHttps,
        reputationScore: urlReputation.reputationScore,
        riskFactors: urlReputation.riskFactors,
      };
      qrPreview.isSuspicious = urlReputation.riskFactors.length > 0;
      qrPreview.suspiciousFlags = urlReputation.riskFactors;
    }

    // Check for non-URL suspicious patterns
    if (decodedContent) {
      if (/javascript:/i.test(decodedContent)) {
        qrPreview.suspiciousFlags.push('Contains JavaScript code');
        qrPreview.isSuspicious = true;
      }
      if (/data:/i.test(decodedContent)) {
        qrPreview.suspiciousFlags.push('Contains data URI');
        qrPreview.isSuspicious = true;
      }
    }

    const contentForAnalysis = decodedContent || `QR code image: ${file.name}`;

    const result = await runAnalysisPipeline('qr_code', contentForAnalysis, {
      inputType: 'qr',
      filename: file.name,
      qrPreview,
    });

    return NextResponse.json({
      ...result,
      qrPreview,
    });
  } catch (error: any) {
    console.error('QR analysis error:', error);
    return NextResponse.json({ error: error.message || 'QR analysis failed' }, { status: 500 });
  }
}
