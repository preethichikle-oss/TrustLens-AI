import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';

export const runtime = 'nodejs';

/**
 * Extract readable text strings from a binary buffer.
 * Scans for ASCII and basic UTF-8 sequences — sufficient for threat
 * pattern matching on PDF streams and other binary documents.
 */
function extractTextFromBuffer(buffer: Uint8Array): string {
  const MIN_LEN = 4;
  const strings: string[] = [];
  let current = '';

  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i];
    if (byte >= 32 && byte < 127) {
      current += String.fromCharCode(byte);
    } else if (byte >= 0xC0 && byte < 0xE0 && i + 1 < buffer.length && buffer[i + 1] >= 0x80) {
      const char = ((byte & 0x1F) << 6) | (buffer[i + 1] & 0x3F);
      current += String.fromCharCode(char);
      i++;
    } else {
      if (current.length >= MIN_LEN) strings.push(current.trim());
      current = '';
    }
  }
  if (current.length >= MIN_LEN) strings.push(current.trim());

  // Filter to strings that contain at least 3 consecutive letters (real words)
  return strings.filter(s => /[a-zA-Z]{3,}/.test(s)).join('\n');
}

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const file = formData.get('file') as File;
    const textPreview = formData.get('text_preview') as string | null;

    if (!file) {
      return NextResponse.json({ error: 'File is required' }, { status: 400 });
    }

    const arrayBuffer = await file.arrayBuffer();
    const uint8Array = new Uint8Array(arrayBuffer);

    // Verify file type via magic bytes
    const isPdf = uint8Array[0] === 0x25 && uint8Array[1] === 0x50 &&
                  uint8Array[2] === 0x44 && uint8Array[3] === 0x46; // %PDF

    const isZipDocx = uint8Array[0] === 0x50 && uint8Array[1] === 0x4B &&
                      uint8Array[2] === 0x03 && uint8Array[3] === 0x04; // PK

    // Suspicious file characteristic checks
    const fileChecks = {
      isPdf,
      isZipDocx,
      hasExecutable: isExecutableFile(file.name),
      isLarge: file.size > 10 * 1024 * 1024,
      hasHiddenExtension: /\.(exe|scr|bat|cmd|js|vbs)$/i.test(file.name),
      hasDoubleExtension: /\.\w+\.\w+$/i.test(file.name),
    };

    // Extract text content
    let extractedText = textPreview || '';

    if (!extractedText) {
      if (file.type.startsWith('text/') || file.name.endsWith('.txt') || file.name.endsWith('.csv')) {
        // Plain text files — decode directly
        try {
          extractedText = new TextDecoder('utf-8', { fatal: false }).decode(arrayBuffer);
        } catch {
          extractedText = extractTextFromBuffer(uint8Array);
        }
      } else {
        // PDF, DOCX, and other binary formats — extract text strings from binary
        extractedText = extractTextFromBuffer(uint8Array);
      }
    }

    // Build content for analysis — include metadata alongside extracted text
    const analysisContent = [
      `Document filename: ${file.name}`,
      `Type: ${isPdf ? 'PDF' : isZipDocx ? 'DOCX/ZIP' : file.type || 'Unknown'}`,
      `Size: ${file.size} bytes`,
      fileChecks.hasExecutable ? 'WARNING: Executable file extension detected' : '',
      fileChecks.hasDoubleExtension ? 'WARNING: Double file extension detected (possible malware trick)' : '',
      fileChecks.isLarge ? 'Note: Large file size' : '',
      '',
      extractedText ? '--- EXTRACTED CONTENT ---' : '--- NO TEXT COULD BE EXTRACTED ---',
      extractedText.substring(0, 8000),
    ].filter(Boolean).join('\n');

    const result = await runAnalysisPipeline('document', analysisContent, {
      inputType: 'document',
      filename: file.name,
      fileSize: file.size,
      mimeType: file.type,
      fileChecks,
    });

    return NextResponse.json({
      ...result,
      documentMetadata: {
        filename: file.name,
        size: file.size,
        type: file.type,
        isPdf,
        isZipDocx,
        textExtracted: extractedText.length > 0,
        textLength: extractedText.length,
      },
    });
  } catch (error: any) {
    console.error('Document analysis error:', error);
    return NextResponse.json(
      { error: error.message || 'Document analysis failed' },
      { status: 500 }
    );
  }
}

function isExecutableFile(filename: string): boolean {
  return /\.(exe|scr|bat|cmd|com|pif|vbs|js|jar)$/i.test(filename);
}
