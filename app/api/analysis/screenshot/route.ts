import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const file = formData.get('file') as File;

    if (!file) {
      return NextResponse.json({ error: 'Screenshot image is required' }, { status: 400 });
    }

    // Read image file
    const buffer = await file.arrayBuffer();
    const uint8Array = new Uint8Array(buffer);

    // Use sharp for image analysis
    let imageAnalysis: any = {};

    try {
      const sharp = (await import('sharp')).default;
      const image = sharp(Buffer.from(uint8Array));
      const metadata = await image.metadata();

      imageAnalysis = {
        width: metadata.width,
        height: metadata.height,
        format: metadata.format,
        hasAlpha: metadata.hasAlpha,
        isLarge: (metadata.width && metadata.width > 2000) || (metadata.height && metadata.height > 2000),
      };

      // Try to extract any text if Tesseract is loaded
      // For now, we'll analyze based on image properties
    } catch (e) {
      console.warn('Image analysis error:', e);
    }

    // Basic visual analysis flags
    const visualChecks = {
      isImage: true,
      hasValidFormat: ['jpeg', 'png', 'gif', 'webp', 'bmp'].includes(imageAnalysis.format),
      isScreenshot: file.name.toLowerCase().includes('screenshot') ||
                    file.name.toLowerCase().includes('screen'),
    };

    // Build content for security analysis
    const contentForAnalysis = `Image analysis for: ${file.name}. ` +
      `Dimensions: ${imageAnalysis.width || 'unknown'}x${imageAnalysis.height || 'unknown'}. ` +
      `Format: ${imageAnalysis.format || 'unknown'}.`;

    const result = await runAnalysisPipeline('image', contentForAnalysis, {
      inputType: 'image',
      filename: file.name,
      fileSize: file.size,
      imageAnalysis,
      visualChecks,
    });

    return NextResponse.json({
      ...result,
      imageAnalysis,
    });
  } catch (error: any) {
    console.error('Screenshot analysis error:', error);
    return NextResponse.json({ error: error.message || 'Screenshot analysis failed' }, { status: 500 });
  }
}
