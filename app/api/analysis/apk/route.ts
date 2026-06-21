import { NextRequest, NextResponse } from 'next/server';
import { runAnalysisPipeline } from '@/lib/services/analysis-pipeline';
import { analyzeAPKFull } from '@/lib/services/apk-analyzer';

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const file = formData.get('file') as File;

    if (!file) {
      return NextResponse.json({ error: 'APK file is required' }, { status: 400 });
    }

    if (!file.name.toLowerCase().endsWith('.apk')) {
      return NextResponse.json({ error: 'File must be an APK' }, { status: 400 });
    }

    const buffer = await file.arrayBuffer();
    const uint8Array = new Uint8Array(buffer);

    // Binary structure analysis
    const structure = analyzeApkStructure(uint8Array, file.name, file.size);

    // Run full APK analysis using the dedicated analyzer
    const apkAnalysis = analyzeAPKFull(
      structure.suspiciousApis,
      structure.binaryPatterns,
      {
        hasValidSignature: structure.hasValidSignature,
        hasManifest: structure.hasManifest,
        hasDex: structure.hasDex,
        hasNativeLibs: structure.hasNativeLibs,
        isUnusuallyLarge: structure.isUnusuallyLarge,
        isTooSmall: structure.isTooSmall,
        fileSize: file.size,
        filename: file.name,
      }
    );

    // Build content for LLM analysis
    const contentForAnalysis = buildApkReportText(structure, apkAnalysis);

    // Run through the main analysis pipeline for LLM insights
    const pipelineResult = await runAnalysisPipeline('apk', contentForAnalysis, {
      inputType: 'apk',
      filename: file.name,
      fileSize: file.size,
      apkAnalysis,
    });

    return NextResponse.json({
      ...pipelineResult,
      apkAnalysis: {
        ...structure,
        fullAnalysis: apkAnalysis,
      },
    });
  } catch (error: any) {
    console.error('APK analysis error:', error);
    return NextResponse.json({ error: error.message || 'APK analysis failed' }, { status: 500 });
  }
}

function analyzeApkStructure(data: Uint8Array, filename: string, size: number) {
  // Check APK signature (PK zip header)
  const hasValidSignature = data[0] === 0x50 && data[1] === 0x4B && data[2] === 0x03 && data[3] === 0x04;

  // Scan first 10000 bytes for manifest and common strings
  const headerStr = Array.from(data.slice(0, 10000)).map(b => String.fromCharCode(b)).join('');
  const hasManifest = headerStr.includes('AndroidManifest.xml');

  // Check for DEX files (Dalvik bytecode)
  const hasDex = Array.from(data).some((b, i) =>
    i < data.length - 3 &&
    data[i] === 0x64 && data[i + 1] === 0x65 &&
    data[i + 2] === 0x78 && data[i + 3] === 0x0a
  );

  // Check for native libraries
  const hasNativeLibs = headerStr.includes('.so');

  // Scan larger portion for API strings and binary patterns
  const scanSize = Math.min(data.length, 80000);
  const fullContent = Array.from(data.slice(0, scanSize)).map(b => String.fromCharCode(b)).join('');

  // Detect permissions / API strings
  const suspiciousApis: string[] = [];
  const permissionStrings = [
    'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS', 'RECEIVE_MMS',
    'READ_CONTACTS', 'WRITE_CONTACTS', 'GET_ACCOUNTS',
    'READ_CALL_LOG', 'PROCESS_OUTGOING_CALLS', 'CALL_PHONE',
    'RECORD_AUDIO', 'CAMERA',
    'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
    'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE',
    'READ_PHONE_STATE', 'SYSTEM_ALERT_WINDOW',
    'REQUEST_INSTALL_PACKAGES', 'BIND_VPN_SERVICE',
    'DEVICE_ADMIN', 'WRITE_SETTINGS', 'NFC',
    'BLUETOOTH_CONNECT', 'BODY_SENSORS', 'READ_CALENDAR',
    'USE_BIOMETRIC', 'READ_INPUT_STATE',
    'REQUEST_IGNORE_BATTERY_OPTIMIZATIONS', 'FOREGROUND_SERVICE',
    'REBOOT', 'MOUNT_UNMOUNT_FILESYSTEMS',
    'ACCESS_WIFI_STATE', 'CHANGE_WIFI_STATE', 'INTERNET',
    'ADD_VOICEMAIL', 'READ_SMS_WAP',
  ];
  for (const api of permissionStrings) {
    if (fullContent.includes(api)) suspiciousApis.push(api);
  }

  // Extract binary patterns for malware behavior detection
  const binaryPatterns: string[] = [];
  const malwarePatterns = [
    // Ransomware
    'Cipher', 'SecretKey', 'KeyGenerator', 'AES', 'ENCRYPT', 'DECRYPT', '.locked', '.encrypted',
    // Spyware
    'AccessibilityService', 'NotificationListenerService', 'onAccessibilityEvent',
    // C2 / Botnet
    'Socket', 'DataOutputStream', 'ScheduledExecutorService', 'FirebaseMessaging',
    // Data exfiltration
    'HttpURLConnection', 'OkHttpClient', 'Retrofit', 'MultipartBody', 'ContentResolver', 'MediaStore',
    // Overlay / Phishing
    'TYPE_APPLICATION_OVERLAY', 'WindowManager', 'TYPE_SYSTEM_ALERT', 'addView',
    // Root
    'Superuser', 'RootTools', 'libsu', 'chmod 777', 'Runtime.exec',
    // Anti-analysis
    'isEmulator', 'Build.FINGERPRINT', 'ro.debuggable', 'SafetyNet', 'PlayIntegrity',
    // Dynamic loading
    'DexClassLoader', 'PathClassLoader', 'loadClass',
    // Native
    'System.loadLibrary', 'JNI', 'native',
    // Credential
    'AccountManager', 'getPassword', 'getAuthToken', 'KeyChain', 'PrivateKey',
    // Clipboard
    'ClipboardManager', 'OnPrimaryClipChangedListener', 'getPrimaryClip',
    // Tracking
    'Settings.Secure', 'ANDROID_ID', 'getDeviceId', 'getSubscriberId',
    // Network frameworks
    'ssl', 'tls', 'https', 'websocket', 'dns', 'firebase',
    // Misc
    'SharedPreferences', 'SQLite', 'sqlite', 'database', 'ProGuard', 'obfuscate',
    'getInstalledPackages', 'UsageStatsManager', 'checksum', 'signature',
    'Method.invoke', 'Proxy', 'reflection',
  ];

  for (const pattern of malwarePatterns) {
    if (fullContent.includes(pattern)) binaryPatterns.push(pattern);
  }

  return {
    hasValidSignature,
    hasManifest,
    hasDex,
    hasNativeLibs,
    isUnusuallyLarge: size > 50 * 1024 * 1024,
    isTooSmall: size < 100 * 1024,
    suspiciousApis,
    binaryPatterns,
    scannedBytes: scanSize,
    totalBytes: data.length,
  };
}

function buildApkReportText(structure: any, apkAnalysis: any): string {
  const parts = ['APK Deep Analysis Report\n'];

  parts.push(`Filename: ${structure.filename || 'unknown'}`);
  parts.push(`File size: ${structure.totalBytes} bytes`);
  parts.push(`Signature valid: ${structure.hasValidSignature}`);
  parts.push(`Manifest present: ${structure.hasManifest}`);

  if (structure.suspiciousApis.length > 0) {
    parts.push(`\nDetected permissions (${structure.suspiciousApis.length}): ${structure.suspiciousApis.join(', ')}`);
  }

  if (apkAnalysis.behaviorIndicators?.length > 0) {
    parts.push(`\nBehavior indicators: ${apkAnalysis.behaviorIndicators.join('; ')}`);
  }

  if (apkAnalysis.malwareIndicators?.length > 0) {
    parts.push(`\nMalware indicators:`);
    for (const mi of apkAnalysis.malwareIndicators) {
      parts.push(`  - ${mi.name} [${mi.severity}]: ${mi.description} (matched: ${mi.matchedPatterns.join(', ')})`);
    }
  }

  if (apkAnalysis.dangerousCombos?.length > 0) {
    parts.push(`\nDangerous permission combinations:`);
    for (const combo of apkAnalysis.dangerousCombos) {
      parts.push(`  - ${combo.permissions.join(' + ')} [${combo.risk}]: ${combo.description}`);
    }
  }

  if (apkAnalysis.sandboxSimulation) {
    const sb = apkAnalysis.sandboxSimulation;
    parts.push(`\nSandbox simulation:`);
    parts.push(`  Network: ${sb.networkBehavior.level} (score: ${sb.networkBehavior.score})`);
    parts.push(`  Data collection: ${sb.dataCollection.level} (score: ${sb.dataCollection.score})`);
    parts.push(`  Credential theft: ${sb.credentialTheft.level} (score: ${sb.credentialTheft.score})`);
    parts.push(`  Privacy risk: ${sb.privacyRisk.level} (score: ${sb.privacyRisk.score})`);
    if (sb.evasionDetected.details !== 'No evasion techniques detected') {
      parts.push(`  Evasion: ${sb.evasionDetected.details}`);
    }
  }

  parts.push(`\nOverall verdict: ${apkAnalysis.overallVerdict}`);
  parts.push(`Privacy risk score: ${apkAnalysis.privacyRiskScore}/100`);
  parts.push(`Combined risk score: ${apkAnalysis.combinedRiskScore}/100`);

  return parts.join('\n');
}
