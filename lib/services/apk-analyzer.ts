/**
 * TrustLens AI - APK Malware Scanning & Sandboxing Engine
 * Deep APK analysis with permission profiling, malware behavior detection,
 * sandbox simulation, and privacy risk assessment
 */

// ─── Permission Database ────────────────────────────────────────────────────

export interface PermissionInfo {
  name: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  category: string;
  description: string;
  riskExplanation: string;
  userAction: string;
  abusePotential: string;
  combinedRiskWith?: string[];
  userExplanation?: string;
}

const PERMISSION_DATABASE: Record<string, PermissionInfo> = {
  // Messaging
  'READ_SMS': {
    name: 'READ_SMS', severity: 'critical', category: 'Messaging',
    description: 'Read SMS messages',
    riskExplanation: 'Can read OTPs, verification codes, and banking SMS for 2FA bypass',
    userAction: 'Never grant this to non-messaging apps',
    abusePotential: 'Steal 2FA codes, read private conversations, intercept transaction alerts',
    combinedRiskWith: ['RECEIVE_SMS', 'SYSTEM_ALERT_WINDOW'],
  },
  'SEND_SMS': {
    name: 'SEND_SMS', severity: 'critical', category: 'Messaging',
    description: 'Send SMS messages',
    riskExplanation: 'Can send premium-rate SMS or spam contacts without user knowledge',
    userAction: 'Be extremely cautious — legitimate apps rarely need this',
    abusePotential: 'Send premium SMS, subscribe to paid services, spam contacts',
    combinedRiskWith: ['READ_CONTACTS'],
  },
  'RECEIVE_SMS': {
    name: 'RECEIVE_SMS', severity: 'high', category: 'Messaging',
    description: 'Receive/intercept SMS messages',
    riskExplanation: 'Can intercept incoming SMS including OTPs and verification codes',
    userAction: 'Only messaging apps should need this',
    abusePotential: 'Intercept OTPs, read bank verification codes silently',
    combinedRiskWith: ['READ_SMS'],
  },
  'RECEIVE_MMS': {
    name: 'RECEIVE_MMS', severity: 'medium', category: 'Messaging',
    description: 'Receive MMS messages',
    riskExplanation: 'Can intercept multimedia messages',
    userAction: 'Verify the app truly needs MMS access',
    abusePotential: 'Intercept media attachments in messages',
  },
  'READ_SMS_WAP': {
    name: 'READ_SMS_WAP', severity: 'high', category: 'Messaging',
    description: 'Read WAP push SMS',
    riskExplanation: 'Can intercept WAP push messages used for service configuration',
    userAction: 'Extremely rare for legitimate apps',
    abusePotential: 'Intercept carrier configuration messages, exploit WAP vulnerabilities',
  },

  // Contacts
  'READ_CONTACTS': {
    name: 'READ_CONTACTS', severity: 'high', category: 'Contacts',
    description: 'Read entire contact list',
    riskExplanation: 'Can exfiltrate your entire contact database including phone numbers and emails',
    userAction: 'Only grant to communication/social apps you trust',
    abusePotential: 'Harvest contact data for spam, social engineering, or sale',
    combinedRiskWith: ['SEND_SMS', 'READ_PHONE_STATE'],
  },
  'WRITE_CONTACTS': {
    name: 'WRITE_CONTACTS', severity: 'medium', category: 'Contacts',
    description: 'Modify contacts',
    riskExplanation: 'Can add, modify, or delete contacts — enables social engineering',
    userAction: 'Very few apps legitimately need this',
    abusePotential: 'Inject fake contacts, modify existing entries for impersonation',
  },
  'GET_ACCOUNTS': {
    name: 'GET_ACCOUNTS', severity: 'high', category: 'Accounts',
    description: 'List all accounts on device',
    riskExplanation: 'Can discover every account (Google, social, email) registered on device',
    userAction: 'Be cautious — this reveals your digital identity',
    abusePotential: 'Enumerate accounts for targeted phishing, identify high-value targets',
    combinedRiskWith: ['READ_CONTACTS'],
  },

  // Calls
  'READ_CALL_LOG': {
    name: 'READ_CALL_LOG', severity: 'high', category: 'Calls',
    description: 'Read call history',
    riskExplanation: 'Can track who you call, when, and for how long',
    userAction: 'Only dialer/communication apps need this',
    abusePotential: 'Profile calling patterns, identify relationships for social engineering',
  },
  'PROCESS_OUTGOING_CALLS': {
    name: 'PROCESS_OUTGOING_CALLS', severity: 'high', category: 'Calls',
    description: 'Intercept outgoing calls',
    riskExplanation: 'Can redirect or intercept phone calls before they connect',
    userAction: 'Extremely dangerous — only dialer apps should have this',
    abusePotential: 'Redirect calls to scam numbers, intercept voice communications',
    combinedRiskWith: ['READ_CALL_LOG', 'RECORD_AUDIO'],
  },
  'CALL_PHONE': {
    name: 'CALL_PHONE', severity: 'medium', category: 'Calls',
    description: 'Initiate phone calls',
    riskExplanation: 'Can make calls without user interaction, including premium-rate numbers',
    userAction: 'Verify the app genuinely needs calling capability',
    abusePotential: 'Call premium-rate numbers, generate revenue through phone fraud',
  },
  'ADD_VOICEMAIL': {
    name: 'ADD_VOICEMAIL', severity: 'medium', category: 'Calls',
    description: 'Add voicemail messages',
    riskExplanation: 'Can inject fake voicemail messages',
    userAction: 'Rare for legitimate apps to need this',
    abusePotential: 'Inject deceptive voicemails for social engineering',
  },

  // Microphone & Camera
  'RECORD_AUDIO': {
    name: 'RECORD_AUDIO', severity: 'critical', category: 'Microphone',
    description: 'Record audio/microphone',
    riskExplanation: 'Can record conversations, ambient audio, and voice without consent',
    userAction: 'Only grant to voice recorder/communication apps',
    abusePotential: 'Eavesdrop on conversations, record phone calls, capture voice passwords',
    combinedRiskWith: ['PROCESS_OUTGOING_CALLS', 'CAMERA'],
  },
  'CAMERA': {
    name: 'CAMERA', severity: 'high', category: 'Camera',
    description: 'Access camera(s)',
    riskExplanation: 'Can take photos/videos without user awareness or consent',
    userAction: 'Only grant to camera/video communication apps',
    abusePotential: 'Capture photos/videos silently, record video of surroundings',
    combinedRiskWith: ['RECORD_AUDIO', 'ACCESS_FINE_LOCATION'],
  },

  // Location
  'ACCESS_FINE_LOCATION': {
    name: 'ACCESS_FINE_LOCATION', severity: 'high', category: 'Location',
    description: 'Precise GPS location',
    riskExplanation: 'Can track your exact physical location in real-time',
    userAction: 'Only grant to navigation/delivery apps when in use',
    abusePotential: 'Continuous location tracking, identify home/work locations, stalking',
    combinedRiskWith: ['CAMERA', 'RECORD_AUDIO'],
  },
  'ACCESS_COARSE_LOCATION': {
    name: 'ACCESS_COARSE_LOCATION', severity: 'medium', category: 'Location',
    description: 'Approximate location (cell/Wi-Fi)',
    riskExplanation: 'Can track approximate location based on network towers',
    userAction: 'Less risky than GPS but still reveals general location',
    abusePotential: 'Track city-level movements, identify travel patterns',
  },
  'ACCESS_BACKGROUND_LOCATION': {
    name: 'ACCESS_BACKGROUND_LOCATION', severity: 'critical', category: 'Location',
    description: 'Location access in background',
    riskExplanation: 'Can track your location even when the app is not in use',
    userAction: 'Extremely invasive — deny unless absolutely necessary',
    abusePotential: '24/7 location surveillance, pattern-of-life analysis',
    combinedRiskWith: ['ACCESS_FINE_LOCATION'],
  },

  // Storage
  'READ_EXTERNAL_STORAGE': {
    name: 'READ_EXTERNAL_STORAGE', severity: 'medium', category: 'Storage',
    description: 'Read all files on storage',
    riskExplanation: 'Can access photos, documents, downloads, and personal files',
    userAction: 'Only grant to file manager/photo apps',
    abusePotential: 'Exfiltrate personal photos, documents, and saved credentials',
  },
  'WRITE_EXTERNAL_STORAGE': {
    name: 'WRITE_EXTERNAL_STORAGE', severity: 'medium', category: 'Storage',
    description: 'Write/modify files on storage',
    riskExplanation: 'Can create, modify, or encrypt files including ransomware behavior',
    userAction: 'Only grant to apps that legitimately save files',
    abusePotential: 'Encrypt files (ransomware), drop malware payloads, plant evidence',
    combinedRiskWith: ['READ_EXTERNAL_STORAGE'],
  },
  'MANAGE_EXTERNAL_STORAGE': {
    name: 'MANAGE_EXTERNAL_STORAGE', severity: 'critical', category: 'Storage',
    description: 'Full storage management access',
    riskExplanation: 'Can read, write, and delete any file on the device',
    userAction: 'Extremely dangerous — only file managers should have this',
    abusePotential: 'Full file system access for data theft, ransomware, or payload delivery',
    combinedRiskWith: ['REQUEST_INSTALL_PACKAGES'],
  },

  // Device & System
  'READ_PHONE_STATE': {
    name: 'READ_PHONE_STATE', severity: 'high', category: 'Device',
    description: 'Read phone state and identity',
    riskExplanation: 'Can access device ID (IMEI), network info, call state, and SIM details',
    userAction: 'Be cautious — reveals device fingerprint',
    abusePotential: 'Device fingerprinting for tracking, identify SIM changes, detect emulators',
    combinedRiskWith: ['GET_ACCOUNTS'],
  },
  'SYSTEM_ALERT_WINDOW': {
    name: 'SYSTEM_ALERT_WINDOW', severity: 'high', category: 'Overlay',
    description: 'Draw over other apps',
    riskExplanation: 'Can create invisible overlays on top of legitimate apps to capture input',
    userAction: 'Extremely dangerous for non-utility apps — enables tapjacking',
    abusePotential: 'Create phishing overlays, capture credentials, fake login screens',
    combinedRiskWith: ['RECORD_AUDIO', 'CAMERA', 'READ_SMS'],
  },
  'REQUEST_INSTALL_PACKAGES': {
    name: 'REQUEST_INSTALL_PACKAGES', severity: 'critical', category: 'Installation',
    description: 'Install other applications',
    riskExplanation: 'Can silently install additional APKs including malware',
    userAction: 'Never grant to apps that are not app stores',
    abusePotential: 'Install malware, ransomware, spyware, or backdoor packages',
    combinedRiskWith: ['MANAGE_EXTERNAL_STORAGE', 'BIND_VPN_SERVICE'],
  },
  'BIND_VPN_SERVICE': {
    name: 'BIND_VPN_SERVICE', severity: 'critical', category: 'Network',
    description: 'Create VPN service (intercept all traffic)',
    riskExplanation: 'Can route ALL network traffic through the app — MITM position',
    userAction: 'Only grant to trusted VPN providers',
    abusePotential: 'Intercept all HTTP/HTTPS traffic, capture credentials, modify responses',
    combinedRiskWith: ['REQUEST_INSTALL_PACKAGES', 'GET_ACCOUNTS'],
  },
  'DEVICE_ADMIN': {
    name: 'DEVICE_ADMIN', severity: 'critical', category: 'Admin',
    description: 'Device administrator privileges',
    riskExplanation: 'Can lock device, wipe data, set password policies, and prevent uninstall',
    userExplanation: 'Device admin apps cannot be uninstalled without revoking admin first',
    userAction: 'Never grant to unknown apps — can lock you out of your device',
    abusePotential: 'Ransomware lock, prevent uninstall, enforce password policies, wipe device',
    combinedRiskWith: ['REQUEST_INSTALL_PACKAGES', 'BIND_VPN_SERVICE'],
  },
  'WRITE_SETTINGS': {
    name: 'WRITE_SETTINGS', severity: 'high', category: 'System',
    description: 'Modify system settings',
    riskExplanation: 'Can change system configuration including security settings',
    userAction: 'Only system utilities should need this',
    abusePotential: 'Disable security features, change network settings, enable unknown sources',
  },
  'ACCESS_WIFI_STATE': {
    name: 'ACCESS_WIFI_STATE', severity: 'low', category: 'Network',
    description: 'View Wi-Fi connection info',
    riskExplanation: 'Can see which Wi-Fi network is connected (not passwords)',
    userAction: 'Low risk — many apps request this',
    abusePotential: 'Determine if target is on mobile data or Wi-Fi for timing attacks',
  },
  'CHANGE_WIFI_STATE': {
    name: 'CHANGE_WIFI_STATE', severity: 'medium', category: 'Network',
    description: 'Change Wi-Fi state',
    riskExplanation: 'Can enable/disable Wi-Fi and connect to specific networks',
    userAction: 'Only Wi-Fi management apps need this',
    abusePotential: 'Force connection to rogue access points for MITM attacks',
  },
  'INTERNET': {
    name: 'INTERNET', severity: 'low', category: 'Network',
    description: 'Full internet access',
    riskExplanation: 'Standard permission — nearly all apps need this',
    userAction: 'Expected for most apps',
    abusePotential: 'Exfiltrate data, communicate with C2 servers',
  },
  'NFC': {
    name: 'NFC', severity: 'medium', category: 'NFC',
    description: 'Access NFC hardware',
    riskExplanation: 'Can read/write NFC tags and communicate with NFC payment terminals',
    userAction: 'Only payment/tag apps need this',
    abusePotential: 'Read NFC card data, relay payment transactions',
  },
  'BLUETOOTH_CONNECT': {
    name: 'BLUETOOTH_CONNECT', severity: 'medium', category: 'Bluetooth',
    description: 'Connect to Bluetooth devices',
    riskExplanation: 'Can pair with and communicate with Bluetooth devices',
    userAction: 'Only apps needing Bluetooth accessories should have this',
    abusePotential: 'Pair with malicious devices, relay attacks on BLE proximity',
  },
  'BODY_SENSORS': {
    name: 'BODY_SENSORS', severity: 'high', category: 'Health',
    description: 'Access body sensors (heart rate, etc.)',
    riskExplanation: 'Can access health data from wearables and body sensors',
    userAction: 'Only health/fitness apps should have this',
    abusePotential: 'Harvest health data for insurance profiling or identity theft',
  },
  'READ_CALENDAR': {
    name: 'READ_CALENDAR', severity: 'medium', category: 'Calendar',
    description: 'Read calendar events',
    riskExplanation: 'Can track your schedule, meetings, and activities',
    userAction: 'Only calendar/scheduling apps need this',
    abusePotential: 'Profile daily patterns, identify travel plans, target when away from home',
  },
  'USE_BIOMETRIC': {
    name: 'USE_BIOMETRIC', severity: 'medium', category: 'Biometric',
    description: 'Use biometric hardware',
    riskExplanation: 'Can request biometric authentication (fingerprint/face)',
    userAction: 'Common for banking/security apps',
    abusePotential: 'Trick user into authenticating for unauthorized actions',
  },
  'READ_INPUT_STATE': {
    name: 'READ_INPUT_STATE', severity: 'high', category: 'Input',
    description: 'Monitor input events (keylogging)',
    riskExplanation: 'Can monitor what keys the user presses — keylogging capability',
    userAction: 'Extremely dangerous — almost no legitimate app needs this',
    abusePotential: 'Keylogging: capture passwords, credit card numbers, messages',
    combinedRiskWith: ['SYSTEM_ALERT_WINDOW', 'BIND_VPN_SERVICE'],
  },
  'REQUEST_IGNORE_BATTERY_OPTIMIZATIONS': {
    name: 'REQUEST_IGNORE_BATTERY_OPTIMIZATIONS', severity: 'medium', category: 'Power',
    description: 'Request to ignore battery optimization',
    riskExplanation: 'Can run continuously in background without being killed by the system',
    userAction: 'Persistent background apps consume battery and may monitor you',
    abusePotential: 'Ensure persistent surveillance — app cannot be stopped by system',
    combinedRiskWith: ['ACCESS_BACKGROUND_LOCATION', 'RECORD_AUDIO'],
  },
  'FOREGROUND_SERVICE': {
    name: 'FOREGROUND_SERVICE', severity: 'low', category: 'Service',
    description: 'Run foreground service',
    riskExplanation: 'Can run a persistent background service with notification',
    userAction: 'Common for music/communication apps',
    abusePotential: 'Maintain persistent background operation for data collection',
  },
  'REBOOT': {
    name: 'REBOOT', severity: 'critical', category: 'System',
    description: 'Force reboot the device',
    riskExplanation: 'Can reboot device without user consent',
    userAction: 'No legitimate app needs this',
    abusePotential: 'Disrupt security software, force device restart to exploit boot vulnerabilities',
  },
  'MOUNT_UNMOUNT_FILESYSTEMS': {
    name: 'MOUNT_UNMOUNT_FILESYSTEMS', severity: 'high', category: 'Storage',
    description: 'Mount/unmount filesystems',
    riskExplanation: 'Can mount or unmount storage volumes',
    userAction: 'No regular app needs this',
    abusePotential: 'Unmount storage to prevent data access, mount malicious volumes',
  },
};

// ─── Malware Behavior Indicators ───────────────────────────────────────────

interface MalwareBehaviorIndicator {
  name: string;
  patterns: string[];
  severity: 'medium' | 'high' | 'critical';
  description: string;
  category: string;
}

const MALWARE_BEHAVIOR_INDICATORS: MalwareBehaviorIndicator[] = [
  {
    name: 'Ransomware Behavior',
    patterns: ['Cipher', 'SecretKey', 'KeyGenerator', 'AES', 'DECRYPT', 'ENCRYPT', '.locked', '.encrypted', '.crypt'],
    severity: 'critical',
    description: 'Encryption capabilities detected — potential ransomware behavior',
    category: 'Ransomware',
  },
  {
    name: 'Spyware / Stalkerware',
    patterns: ['KeyLogger', 'AccessibilityService', 'NotificationListenerService', 'getInstalledPackages', 'UsageStatsManager', 'onAccessibilityEvent'],
    severity: 'critical',
    description: 'Accessibility/service hooks detected — potential spyware or stalkerware',
    category: 'Spyware',
  },
  {
    name: 'Botnet / C2 Communication',
    patterns: ['Socket', 'DataOutputStream', 'DataInputStream', 'Timer', 'ScheduledExecutorService', 'GCM', 'FirebaseMessaging', 'C2', 'CommandAndControl'],
    severity: 'critical',
    description: 'Network communication patterns suggest C2/botnet capability',
    category: 'Botnet',
  },
  {
    name: 'Data Exfiltration',
    patterns: ['URL', 'HttpURLConnection', 'OkHttpClient', 'Retrofit', 'MultipartBody', 'upload', 'POST', 'ContentResolver', 'MediaStore'],
    severity: 'high',
    description: 'Network upload capabilities detected — potential data exfiltration',
    category: 'Exfiltration',
  },
  {
    name: 'Premium SMS Fraud',
    patterns: ['SEND_SMS', 'SmsManager', 'sendTextMessage', 'premium', 'shortcode'],
    severity: 'critical',
    description: 'SMS sending capability with short code patterns — premium SMS fraud risk',
    category: 'Fraud',
  },
  {
    name: 'Overlay / Phishing Attack',
    patterns: ['SYSTEM_ALERT_WINDOW', 'TYPE_APPLICATION_OVERLAY', 'WindowManager', 'TYPE_SYSTEM_ALERT', 'addView', 'setAlpha'],
    severity: 'high',
    description: 'Overlay window capability — can create phishing screens over legitimate apps',
    category: 'Phishing',
  },
  {
    name: 'Root / Privilege Escalation',
    patterns: ['su', 'Superuser', 'RootTools', 'libsu', '/system/app', 'mount -o', 'chmod 777', 'dalvikvm', 'Runtime.exec'],
    severity: 'critical',
    description: 'Root access or privilege escalation patterns detected',
    category: 'Root',
  },
  {
    name: 'Anti-Analysis / Evasion',
    patterns: ['isEmulator', 'Build.FINGERPRINT', 'Build.MODEL', 'ro.debuggable', 'tamper', 'checksum', 'signature', 'SafetyNet', 'PlayIntegrity'],
    severity: 'high',
    description: 'Anti-analysis checks detected — app tries to detect emulators or tampering',
    category: 'Evasion',
  },
  {
    name: 'Dynamic Code Loading',
    patterns: ['DexClassLoader', 'PathClassLoader', 'loadClass', 'ClassLoader', 'invoke', 'Proxy', 'reflection', 'Method.invoke'],
    severity: 'high',
    description: 'Dynamic code loading — can download and execute code at runtime',
    category: 'Dynamic',
  },
  {
    name: 'Native Code Execution',
    patterns: ['JNI', 'native', 'System.loadLibrary', 'libc.so', '.so', 'android_get_device_api_level'],
    severity: 'medium',
    description: 'Native (C/C++) code execution — harder to analyze, potential for hidden behavior',
    category: 'Native',
  },
  {
    name: 'Credential Harvesting',
    patterns: ['AccountManager', 'getPassword', 'getAuthToken', 'KEYSTORE', 'KeyChain', 'PrivateKey', 'Certificate'],
    severity: 'critical',
    description: 'Credential/account access patterns — can harvest stored passwords and tokens',
    category: 'Credential',
  },
  {
    name: 'Clipboard Monitoring',
    patterns: ['ClipboardManager', 'OnPrimaryClipChangedListener', 'getPrimaryClip', 'ClipData'],
    severity: 'medium',
    description: 'Clipboard monitoring — can intercept copied passwords, crypto addresses, etc.',
    category: 'Clipboard',
  },
  {
    name: 'Device Fingerprinting',
    patterns: ['Settings.Secure', 'ANDROID_ID', 'getDeviceId', 'getSubscriberId', 'getSimSerialNumber', 'Build.SERIAL', 'WiFiInfo'],
    severity: 'medium',
    description: 'Device fingerprinting — creates unique device identifier for tracking',
    category: 'Tracking',
  },
];

// ─── APK Sandbox Simulation ─────────────────────────────────────────────────

export interface SandboxSimulationResult {
  networkBehavior: {
    score: number;
    level: string;
    indicators: string[];
    endpoints: string[];
    canInterceptTraffic: boolean;
    canExfiltrateData: boolean;
    usesEncryption: boolean;
    details: string;
  };
  dataCollection: {
    score: number;
    level: string;
    indicators: string[];
    canAccessContacts: boolean;
    canAccessMessages: boolean;
    canAccessLocation: boolean;
    canAccessMedia: boolean;
    canAccessHealth: boolean;
    details: string;
  };
  credentialTheft: {
    score: number;
    level: string;
    indicators: string[];
    canInterceptOTPs: boolean;
    canCreateOverlays: boolean;
    canHarvestPasswords: boolean;
    canAccessKeyStore: boolean;
    details: string;
  };
  privacyRisk: {
    score: number;
    level: string;
    canTrackLocation: boolean;
    canRecordAudio: boolean;
    canAccessCamera: boolean;
    canReadClipboard: boolean;
    canRunInBackground: boolean;
    canAccessAccounts: boolean;
    details: string;
  };
  evasionDetected: {
    antiEmulation: boolean;
    antiDebug: boolean;
    antiTamper: boolean;
    codeObfuscation: boolean;
    dynamicLoading: boolean;
    details: string;
  };
  overallSandboxVerdict: string;
}

// ─── Main Analysis Export ───────────────────────────────────────────────────

export interface APKAnalysisResult {
  permissions: PermissionInfo[];
  behaviorIndicators: string[];
  malwareIndicators: Array<{
    name: string;
    category: string;
    severity: string;
    description: string;
    matchedPatterns: string[];
  }>;
  sandboxSimulation: SandboxSimulationResult;
  privacyRiskScore: number;
  combinedRiskScore: number;
  dataCollectionRisk: string;
  networkBehaviorRisk: string;
  credentialTheftRisk: string;
  privacyRiskLevel: string;
  overallVerdict: string;
  dangerousCombos: Array<{
    permissions: string[];
    risk: string;
    description: string;
  }>;
  securityRecommendations: string[];
}

export function analyzeAPKFull(
  detectedApis: string[],
  binaryPatterns: string[],
  apkMetadata: {
    hasValidSignature: boolean;
    hasManifest: boolean;
    hasDex: boolean;
    hasNativeLibs: boolean;
    isUnusuallyLarge: boolean;
    isTooSmall: boolean;
    fileSize: number;
    filename: string;
  }
): APKAnalysisResult {
  // ── Permission Analysis ──
  const permissions: PermissionInfo[] = [];
  let privacyRiskScore = 0;

  for (const api of detectedApis) {
    const perm = PERMISSION_DATABASE[api];
    if (perm) {
      permissions.push(perm);
      privacyRiskScore += perm.severity === 'critical' ? 30 : perm.severity === 'high' ? 15 : perm.severity === 'medium' ? 5 : 1;
    }
  }

  // ── Behavior Indicators ──
  const behaviorIndicators: string[] = [];
  const permCategories = new Set(permissions.map(p => p.category));

  if (permCategories.has('Messaging')) behaviorIndicators.push('SMS interception capability');
  if (permCategories.has('Microphone')) behaviorIndicators.push('Audio surveillance capability');
  if (permCategories.has('Camera')) behaviorIndicators.push('Visual surveillance capability');
  if (permCategories.has('Location')) behaviorIndicators.push('Location tracking capability');
  if (permCategories.has('Overlay')) behaviorIndicators.push('Can create phishing overlays (tapjacking)');
  if (permCategories.has('Accounts')) behaviorIndicators.push('Can enumerate user accounts');
  if (permCategories.has('Network')) behaviorIndicators.push('Can intercept all network traffic (VPN)');
  if (permCategories.has('Admin')) behaviorIndicators.push('Device administrator — cannot be uninstalled easily');
  if (permCategories.has('Installation')) behaviorIndicators.push('Can install additional packages');
  if (permCategories.has('Input')) behaviorIndicators.push('Keylogging capability');
  if (permCategories.has('Health')) behaviorIndicators.push('Health data access');
  if (permCategories.has('Storage') && permissions.some(p => p.name === 'MANAGE_EXTERNAL_STORAGE'))
    behaviorIndicators.push('Full file system access (ransomware-capable)');

  // ── Malware Behavior Detection ──
  const malwareIndicators: APKAnalysisResult['malwareIndicators'] = [];
  const allSearchableText = [...detectedApis, ...binaryPatterns].join(' ').toLowerCase();

  for (const indicator of MALWARE_BEHAVIOR_INDICATORS) {
    const matchedPatterns: string[] = [];
    for (const pattern of indicator.patterns) {
      if (allSearchableText.includes(pattern.toLowerCase())) {
        matchedPatterns.push(pattern);
      }
    }
    if (matchedPatterns.length >= 2 || (matchedPatterns.length === 1 && indicator.severity === 'critical')) {
      malwareIndicators.push({
        name: indicator.name,
        category: indicator.category,
        severity: indicator.severity,
        description: indicator.description,
        matchedPatterns,
      });
      privacyRiskScore += indicator.severity === 'critical' ? 25 : indicator.severity === 'high' ? 12 : 5;
    }
  }

  // ── Dangerous Permission Combinations ──
  const permNames = new Set(permissions.map(p => p.name));
  const dangerousCombos: APKAnalysisResult['dangerousCombos'] = [];

  if (permNames.has('READ_SMS') && permNames.has('SYSTEM_ALERT_WINDOW')) {
    dangerousCombos.push({
      permissions: ['READ_SMS', 'SYSTEM_ALERT_WINDOW'],
      risk: 'CRITICAL',
      description: 'Can intercept OTPs via SMS and overlay phishing screens — enables full account takeover',
    });
  }
  if (permNames.has('RECORD_AUDIO') && permNames.has('ACCESS_FINE_LOCATION')) {
    dangerousCombos.push({
      permissions: ['RECORD_AUDIO', 'ACCESS_FINE_LOCATION'],
      risk: 'HIGH',
      description: 'Audio surveillance combined with location tracking — stalking/surveillance ware',
    });
  }
  if (permNames.has('BIND_VPN_SERVICE') && permNames.has('GET_ACCOUNTS')) {
    dangerousCombos.push({
      permissions: ['BIND_VPN_SERVICE', 'GET_ACCOUNTS'],
      risk: 'CRITICAL',
      description: 'VPN interception plus account enumeration — can intercept and target specific accounts',
    });
  }
  if (permNames.has('REQUEST_INSTALL_PACKAGES') && permNames.has('MANAGE_EXTERNAL_STORAGE')) {
    dangerousCombos.push({
      permissions: ['REQUEST_INSTALL_PACKAGES', 'MANAGE_EXTERNAL_STORAGE'],
      risk: 'CRITICAL',
      description: 'Can download, store, and install additional malware packages',
    });
  }
  if (permNames.has('CAMERA') && permNames.has('ACCESS_BACKGROUND_LOCATION')) {
    dangerousCombos.push({
      permissions: ['CAMERA', 'ACCESS_BACKGROUND_LOCATION'],
      risk: 'CRITICAL',
      description: 'Background location + camera access — covert surveillance while tracking movements',
    });
  }
  if (permNames.has('DEVICE_ADMIN') && permNames.has('REQUEST_INSTALL_PACKAGES')) {
    dangerousCombos.push({
      permissions: ['DEVICE_ADMIN', 'REQUEST_INSTALL_PACKAGES'],
      risk: 'CRITICAL',
      description: 'Device admin with install capability — cannot be removed and can install more malware',
    });
  }
  if (permNames.has('READ_INPUT_STATE') && permNames.has('SYSTEM_ALERT_WINDOW')) {
    dangerousCombos.push({
      permissions: ['READ_INPUT_STATE', 'SYSTEM_ALERT_WINDOW'],
      risk: 'CRITICAL',
      description: 'Keylogging + overlay — can capture everything typed and overlay fake input fields',
    });
  }

  // Add combo risk to score
  for (const combo of dangerousCombos) {
    if (combo.risk === 'CRITICAL') privacyRiskScore += 20;
    else if (combo.risk === 'HIGH') privacyRiskScore += 10;
  }

  // ── Sandbox Simulation ──
  const sandbox = simulateSandbox(permissions, malwareIndicators, binaryPatterns);

  // ── Structural Risk ──
  if (!apkMetadata.hasValidSignature) privacyRiskScore += 15;
  if (!apkMetadata.hasManifest) privacyRiskScore += 10;
  if (apkMetadata.isTooSmall) privacyRiskScore += 8;

  // Cap at 100
  privacyRiskScore = Math.min(100, privacyRiskScore);

  // Combined risk: weight privacy + malware + sandbox
  const combinedRiskScore = Math.min(100, Math.round(
    privacyRiskScore * 0.4 +
    (sandbox.networkBehavior.score + sandbox.credentialTheft.score + sandbox.privacyRisk.score) / 3 * 0.3 +
    malwareIndicators.length * 8 * 0.3
  ));

  // ── Risk Level Strings ──
  const criticalCount = permissions.filter(p => p.severity === 'critical').length;
  const highCount = permissions.filter(p => p.severity === 'high').length;

  const dataCollectionRisk = criticalCount > 2 || malwareIndicators.some(m => m.category === 'Exfiltration')
    ? 'CRITICAL - Extensive data collection and exfiltration capabilities detected'
    : highCount > 3 ? 'HIGH - Significant data collection possible through multiple permission vectors'
    : highCount > 0 ? 'MEDIUM - Some data collection capability present'
    : 'LOW - Minimal data collection risk';

  const networkBehaviorRisk = sandbox.networkBehavior.canInterceptTraffic
    ? 'CRITICAL - Can intercept all network traffic through VPN service'
    : sandbox.networkBehavior.canExfiltrateData
    ? 'HIGH - Network exfiltration capability detected'
    : sandbox.networkBehavior.indicators.length > 0
    ? 'MEDIUM - Some network communication detected'
    : 'LOW - No unusual network behavior';

  const credentialTheftRisk = sandbox.credentialTheft.canInterceptOTPs && sandbox.credentialTheft.canCreateOverlays
    ? 'CRITICAL - Can intercept OTPs AND create phishing overlays — full account takeover possible'
    : sandbox.credentialTheft.canHarvestPasswords
    ? 'HIGH - Credential harvesting capability detected'
    : sandbox.credentialTheft.canInterceptOTPs || sandbox.credentialTheft.canCreateOverlays
    ? 'MEDIUM - Partial credential theft capability'
    : 'LOW - No credential theft indicators';

  const privacyRiskLevel = privacyRiskScore > 60 ? 'CRITICAL'
    : privacyRiskScore > 35 ? 'HIGH'
    : privacyRiskScore > 15 ? 'MEDIUM'
    : 'LOW';

  const overallVerdict = dangerousCombos.length > 0 || malwareIndicators.some(m => m.severity === 'critical')
    ? 'CRITICAL - This APK exhibits dangerous behavior patterns and permission combinations indicative of malware. DO NOT INSTALL.'
    : privacyRiskScore > 60
    ? 'CRITICAL - Dangerous permission combinations pose severe privacy and security risks'
    : privacyRiskScore > 35
    ? 'HIGH - This app requests permissions that could be misused for data collection or surveillance'
    : privacyRiskScore > 15
    ? 'MEDIUM - Some permissions and behavior warrant caution'
    : 'LOW - Permission profile and behavior appear normal';

  // ── Security Recommendations ──
  const securityRecommendations: string[] = [];

  if (privacyRiskLevel === 'CRITICAL' || privacyRiskLevel === 'HIGH') {
    securityRecommendations.push('Do NOT install this APK on any device');
    securityRecommendations.push('Download apps only from the official Google Play Store');
    securityRecommendations.push('Run a full device scan with a reputable mobile antivirus if already installed');
  }
  if (dangerousCombos.length > 0) {
    securityRecommendations.push('This app has dangerous permission combinations that enable coordinated attacks');
  }
  if (sandbox.credentialTheft.canInterceptOTPs) {
    securityRecommendations.push('This app can intercept SMS OTPs — change passwords for all accounts using SMS 2FA');
  }
  if (sandbox.credentialTheft.canCreateOverlays) {
    securityRecommendations.push('This app can create overlays — enable "Block overlays" in Android security settings');
  }
  if (sandbox.evasionDetected.antiEmulation || sandbox.evasionDetected.antiDebug) {
    securityRecommendations.push('This app uses anti-analysis techniques — this is a strong malware indicator');
  }
  if (sandbox.networkBehavior.canInterceptTraffic) {
    securityRecommendations.push('This app can intercept all network traffic — avoid using banking or payment apps if installed');
  }
  if (malwareIndicators.some(m => m.category === 'Root')) {
    securityRecommendations.push('Root access patterns detected — this app may attempt to gain system-level privileges');
  }
  if (malwareIndicators.some(m => m.category === 'Ransomware')) {
    securityRecommendations.push('Encryption patterns detected — backup all important data immediately');
  }
  if (!apkMetadata.hasValidSignature) {
    securityRecommendations.push('APK signature is invalid — this file may be corrupted or tampered with');
  }
  if (apkMetadata.hasNativeLibs) {
    securityRecommendations.push('Contains native code — behavior is harder to analyze, exercise extra caution');
  }
  if (privacyRiskLevel === 'MEDIUM') {
    securityRecommendations.push('Review permissions before installing and monitor app behavior');
    securityRecommendations.push('Consider using a permission manager to restrict access');
  }
  if (privacyRiskLevel === 'LOW') {
    securityRecommendations.push('Permission profile appears safe');
    securityRecommendations.push('Always keep apps updated from trusted sources');
  }

  return {
    permissions,
    behaviorIndicators,
    malwareIndicators,
    sandboxSimulation: sandbox,
    privacyRiskScore,
    combinedRiskScore,
    dataCollectionRisk,
    networkBehaviorRisk,
    credentialTheftRisk,
    privacyRiskLevel,
    overallVerdict,
    dangerousCombos,
    securityRecommendations,
  };
}

// ─── Sandbox Simulation Engine ──────────────────────────────────────────────

function simulateSandbox(
  permissions: PermissionInfo[],
  malwareIndicators: APKAnalysisResult['malwareIndicators'],
  binaryPatterns: string[]
): SandboxSimulationResult {
  const permNames = new Set(permissions.map(p => p.name));
  const permCategories = new Set(permissions.map(p => p.category));
  const patternLower = binaryPatterns.join(' ').toLowerCase();

  // Network behavior
  const networkIndicators: string[] = [];
  let canInterceptTraffic = false;
  let canExfiltrateData = false;
  let usesEncryption = false;
  const endpoints: string[] = [];

  if (permNames.has('BIND_VPN_SERVICE')) {
    canInterceptTraffic = true;
    networkIndicators.push('VPN service can intercept all network traffic');
  }
  if (permNames.has('INTERNET') || patternLower.includes('httpurlconnection') || patternLower.includes('okhttp')) {
    canExfiltrateData = true;
    networkIndicators.push('HTTP client detected — can upload data');
  }
  if (patternLower.includes('retrofit') || patternLower.includes('volley')) {
    networkIndicators.push('Network framework detected (Retrofit/Volley)');
    canExfiltrateData = true;
  }
  if (patternLower.includes('ssl') || patternLower.includes('tls') || patternLower.includes('https')) {
    usesEncryption = true;
  }
  if (patternLower.includes('websocket')) {
    networkIndicators.push('WebSocket communication capability');
  }
  if (patternLower.includes('dns') || patternLower.includes('resolvedns')) {
    networkIndicators.push('DNS resolution — possible DNS tunneling');
  }
  if (patternLower.includes('.onion') || patternLower.includes('tor')) {
    networkIndicators.push('Tor/dark web communication detected');
    endpoints.push('Tor network');
  }
  if (patternLower.includes('firebase') || patternLower.includes('gcm')) {
    networkIndicators.push('Firebase Cloud Messaging — push notification C2 channel');
    endpoints.push('Firebase');
  }

  const networkScore = Math.min(100, (canInterceptTraffic ? 40 : 0) + (canExfiltrateData ? 25 : 0) + networkIndicators.length * 8);

  // Data collection
  const dataIndicators: string[] = [];
  const canAccessContacts = permCategories.has('Contacts') || permNames.has('GET_ACCOUNTS');
  const canAccessMessages = permCategories.has('Messaging');
  const canAccessLocation = permCategories.has('Location');
  const canAccessMedia = permNames.has('READ_EXTERNAL_STORAGE') || permNames.has('MANAGE_EXTERNAL_STORAGE');
  const canAccessHealth = permCategories.has('Health');

  if (canAccessContacts) dataIndicators.push('Contact database access');
  if (canAccessMessages) dataIndicators.push('SMS/MMS message access');
  if (canAccessLocation) dataIndicators.push('Location data access');
  if (canAccessMedia) dataIndicators.push('Media/file access');
  if (canAccessHealth) dataIndicators.push('Health/sensor data access');
  if (patternLower.includes('sharedpreferences')) dataIndicators.push('SharedPreferences — local data storage');
  if (patternLower.includes('sqlite') || patternLower.includes('database')) dataIndicators.push('SQLite database — structured data collection');
  if (patternLower.includes('contentresolver')) dataIndicators.push('Content provider access — cross-app data access');
  if (patternLower.includes('getdeviceid') || patternLower.includes('android_id')) dataIndicators.push('Device fingerprinting');

  const dataScore = Math.min(100, dataIndicators.length * 12 + (canAccessContacts ? 15 : 0) + (canAccessMessages ? 20 : 0) + (canAccessLocation ? 10 : 0));

  // Credential theft
  const credIndicators: string[] = [];
  const canInterceptOTPs = permNames.has('READ_SMS') || permNames.has('RECEIVE_SMS');
  const canCreateOverlays = permNames.has('SYSTEM_ALERT_WINDOW');
  const canHarvestPasswords = patternLower.includes('accountmanager') || patternLower.includes('getpassword') || patternLower.includes('getauthtoken');
  const canAccessKeyStore = patternLower.includes('keystore') || patternLower.includes('keychain');

  if (canInterceptOTPs) credIndicators.push('SMS interception — can capture OTP codes');
  if (canCreateOverlays) credIndicators.push('Overlay capability — can create phishing screens');
  if (canHarvestPasswords) credIndicators.push('Account manager access — can harvest stored credentials');
  if (canAccessKeyStore) credIndicators.push('KeyStore access — can access cryptographic keys');
  if (patternLower.includes('clipboardmanager')) credIndicators.push('Clipboard monitoring — can capture copied passwords');

  const credScore = Math.min(100, (canInterceptOTPs ? 30 : 0) + (canCreateOverlays ? 25 : 0) + (canHarvestPasswords ? 25 : 0) + (canAccessKeyStore ? 20 : 0));

  // Privacy risk
  const canTrackLocation = permCategories.has('Location');
  const canRecordAudio = permCategories.has('Microphone');
  const canAccessCamera = permCategories.has('Camera');
  const canReadClipboard = patternLower.includes('clipboardmanager');
  const canRunInBackground = permNames.has('FOREGROUND_SERVICE') || permNames.has('REQUEST_IGNORE_BATTERY_OPTIMIZATIONS');
  const canAccessAccounts = permNames.has('GET_ACCOUNTS');

  const privacyScore = Math.min(100,
    (canTrackLocation ? 20 : 0) + (canRecordAudio ? 25 : 0) + (canAccessCamera ? 20 : 0) +
    (canReadClipboard ? 10 : 0) + (canRunInBackground ? 10 : 0) + (canAccessAccounts ? 15 : 0)
  );

  // Evasion detection
  const antiEmulation = patternLower.includes('isemulator') || patternLower.includes('build.fingerprint') || patternLower.includes('ro.debuggable');
  const antiDebug = patternLower.includes('debugger') || patternLower.includes('isDebuggerConnected');
  const antiTamper = patternLower.includes('checksum') || patternLower.includes('signature') || patternLower.includes('safetynet') || patternLower.includes('playintegrity');
  const codeObfuscation = patternLower.includes('proguard') || patternLower.includes('obfuscate') || patternLower.includes('dexguard');
  const dynamicLoading = patternLower.includes('dexclassloader') || patternLower.includes('pathclassloader') || patternLower.includes('loadclass');

  const evasionDetails: string[] = [];
  if (antiEmulation) evasionDetails.push('Emulator detection');
  if (antiDebug) evasionDetails.push('Debugger detection');
  if (antiTamper) evasionDetails.push('Tamper/integrity checks');
  if (codeObfuscation) evasionDetails.push('Code obfuscation detected');
  if (dynamicLoading) evasionDetails.push('Dynamic code loading');

  const getLevel = (s: number) => s >= 60 ? 'CRITICAL' : s >= 35 ? 'HIGH' : s >= 15 ? 'MEDIUM' : 'LOW';

  const overallSandboxVerdict = [networkScore, dataScore, credScore, privacyScore].some(s => s >= 60) || evasionDetails.length >= 2
    ? 'CRITICAL - Sandbox simulation reveals dangerous behavior patterns. This app exhibits characteristics consistent with malware.'
    : [networkScore, dataScore, credScore, privacyScore].some(s => s >= 35)
    ? 'HIGH - Sandbox simulation shows significant risk indicators. Exercise extreme caution.'
    : [networkScore, dataScore, credScore, privacyScore].some(s => s >= 15)
    ? 'MEDIUM - Some risk indicators detected. Review carefully before installing.'
    : 'LOW - No significant risk indicators detected in sandbox simulation.';

  return {
    networkBehavior: {
      score: networkScore,
      level: getLevel(networkScore),
      indicators: networkIndicators,
      endpoints,
      canInterceptTraffic,
      canExfiltrateData,
      usesEncryption,
      details: networkIndicators.length > 0 ? networkIndicators.join('; ') : 'No unusual network behavior detected',
    },
    dataCollection: {
      score: dataScore,
      level: getLevel(dataScore),
      indicators: dataIndicators,
      canAccessContacts,
      canAccessMessages,
      canAccessLocation,
      canAccessMedia,
      canAccessHealth,
      details: dataIndicators.length > 0 ? `Can access: ${dataIndicators.join(', ')}` : 'No significant data collection capability detected',
    },
    credentialTheft: {
      score: credScore,
      level: getLevel(credScore),
      indicators: credIndicators,
      canInterceptOTPs,
      canCreateOverlays,
      canHarvestPasswords,
      canAccessKeyStore,
      details: credIndicators.length > 0 ? credIndicators.join('; ') : 'No credential theft indicators detected',
    },
    privacyRisk: {
      score: privacyScore,
      level: getLevel(privacyScore),
      canTrackLocation,
      canRecordAudio,
      canAccessCamera,
      canReadClipboard,
      canRunInBackground,
      canAccessAccounts,
      details: [
        canTrackLocation && 'location tracking',
        canRecordAudio && 'audio recording',
        canAccessCamera && 'camera access',
        canReadClipboard && 'clipboard monitoring',
        canRunInBackground && 'background operation',
        canAccessAccounts && 'account enumeration',
      ].filter(Boolean).join(', ') || 'No significant privacy risks',
    },
    evasionDetected: {
      antiEmulation,
      antiDebug,
      antiTamper,
      codeObfuscation,
      dynamicLoading,
      details: evasionDetails.length > 0 ? `Anti-analysis techniques: ${evasionDetails.join(', ')}` : 'No evasion techniques detected',
    },
    overallSandboxVerdict,
  };
}
