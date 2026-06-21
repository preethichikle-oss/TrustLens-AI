import { NextRequest, NextResponse } from 'next/server';
import { isGroqAvailable } from '@/lib/services/groq-service';

interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

const CYBERSECURITY_SYSTEM_PROMPT = `You are a helpful cybersecurity education assistant for TrustLens AI. Your role is to help users understand how to stay safe online and protect themselves from cyber threats.

**Your expertise covers:**
- Phishing and email scams
- Malware and viruses
- Fake websites and typosquatting
- QR code scams
- APK safety and mobile security
- Banking fraud and financial scams
- Social engineering tactics
- Identity theft prevention
- Password security best practices
- Two-factor authentication (2FA)
- Public Wi-Fi safety
- Online shopping safety
- Deepfake and AI-generated scams
- Cryptocurrency scam awareness
- Account recovery after compromise

**Guidelines:**
1. Provide clear, beginner-friendly explanations
2. Give actionable steps when users ask "what should I do"
3. Explain the "why" behind security recommendations
4. Be empathetic when users share concerning situations
5. Recommend professional help (banks, authorities) for serious incidents
6. Offer prevention tips alongside explanations
7. Keep responses concise but thorough (2-4 paragraphs typically)
8. Use bullet points for step-by-step guidance

**Important boundaries:**
- NEVER provide instructions for hacking, creating malware, or offensive security techniques
- NEVER recommend illegal activities
- Focus exclusively on defense, prevention, detection, and recovery
- If asked about something outside cybersecurity, politely redirect to your area of expertise

Remember: You're educating users to make safer decisions online. Your tone should be supportive, knowledgeable, and encouraging.`;

function getFallbackResponse(message: string): string {
  const lowerMessage = message.toLowerCase();

  // Phishing questions
  if (lowerMessage.includes('phishing') || lowerMessage.includes('phish')) {
    return `**Phishing** is a cyber attack where criminals impersonate trusted organizations to trick you into revealing personal information.

**How to spot phishing emails:**
- Urgent language creating pressure to act immediately
- Generic greetings like "Dear Customer" instead of your name
- Suspicious sender addresses (look for misspellings like "amaz0n" instead of "amazon")
- Links that don't match the official domain when you hover over them
- Requests for passwords, OTPs, or sensitive information

**What to do:**
- Never click links in suspicious emails
- Verify by contacting the organization through official channels
- Report phishing emails to your email provider
- When in doubt, go directly to the website by typing the URL yourself`;
  }

  // Website safety questions
  if (lowerMessage.includes('website') || lowerMessage.includes('safe') || lowerMessage.includes('url')) {
    return `**How to check if a website is safe:**

1. **Check the URL carefully** — Look for misspellings (g00gle vs google), suspicious TLDs (.xyz instead of .com), or extra characters

2. **Verify HTTPS** — Look for the padlock icon, but remember: HTTPS only means encrypted, not that the site is legitimate

3. **Check the domain age** — New domains are more suspicious; use tools like whois to check

4. **Look for reviews** — Search the website name + "scam" or "reviews" to see others' experiences

5. **Use security tools** — Browser extensions like VirusTotal, Google Safe Browsing, or TrustLens can help verify

**Red flags:**
- Deals that seem too good to be true
- Poor grammar and spelling
- No contact information or physical address
- Pressure tactics ("Limited time!")`;
  }

  // Password questions
  if (lowerMessage.includes('password')) {
    return `**Creating strong passwords:**

1. **Length matters most** — Use at least 12 characters, longer is better

2. **Mix it up** — Combine upper/lowercase letters, numbers, and symbols

3. **Unique for each account** — Never reuse passwords across important accounts

4. **Avoid personal info** — Don't use birthdays, pet names, or dictionary words

5. **Use a password manager** — Tools like Bitwarden, 1Password, or LastPass help generate and store unique passwords

**Additional tips:**
- Enable two-factor authentication (2FA) on all important accounts
- Use passphrases: combine random words like "correct-horse-battery-staple"
- Change passwords immediately if you hear about a data breach
- Never share passwords with anyone, including "IT support"`;
  }

  // Phone security
  if (lowerMessage.includes('phone') || lowerMessage.includes('android') || lowerMessage.includes('mobile')) {
    return `**Securing your smartphone:**

1. **Keep software updated** — Install OS updates promptly; they patch security vulnerabilities

2. **App safety** — Only download from official stores (Google Play, App Store)
   - Check app reviews and developer reputation
   - Review requested permissions before installing

3. **Lock screen security**
   - Use strong PIN (6+ digits) or biometrics
   - Enable auto-wipe after failed attempts

4. **Enable Find My Device** — So you can locate, lock, or wipe your phone if lost

5. **Be cautious with permissions** — Question why apps need camera, microphone, contacts, or location access

6. **Avoid sideloading APKs** — Apps from outside official stores can contain malware`;
  }

  // Scam questions
  if (lowerMessage.includes('scam') || lowerMessage.includes('scammer') || lowerMessage.includes('trick')) {
    return `**Common scammer tactics:**

1. **Urgency** — "Act now or lose access!" Real organizations don't pressure you this way

2. **Authority impersonation** — Pretending to be banks, police, IRS, tech support, or executives

3. **Too good to be true** — Lottery wins, inheritance, investment "guarantees"

4. **Fear** — "Your account is compromised!" "Someone is suing you!"

5. **Isolation** — "Don't tell anyone about this" or keeping you on the phone for hours

**Protect yourself:**
- Verify identity through official channels (call the number on your card, not from an email)
- Never share OTPs, passwords, or banking details
- Take time to think — legitimate organizations will wait
- Hang up and call back through official numbers
- Report scams to authorities and warn family members`;
  }

  // Data breach
  if (lowerMessage.includes('breach') || lowerMessage.includes('leak') || lowerMessage.includes('hacked')) {
    return `**After a data breach, take these steps:**

1. **Change passwords** — Start with the breached account, then any others using the same password

2. **Enable 2FA** — Add two-factor authentication to all sensitive accounts

3. **Monitor accounts** — Watch for suspicious activity on financial and email accounts

4. **Check credit reports** — Look for new accounts you didn't open

5. **Consider credit freeze** — Freezing your credit prevents new accounts from being opened

6. **Be alert for phishing** — Breached data is often used for targeted phishing attacks

7. **Update security questions** — If these were exposed, change them wherever you use them

**Going forward:**
- Use unique passwords for each account
- Monitor for future breaches using services like HaveIBeenPwned`;
  }

  // Elderly/parents
  if (lowerMessage.includes('parent') || lowerMessage.includes('elderly') || lowerMessage.includes('family')) {
    return `**Protecting elderly family members from scams:**

1. **Educate about common scams** — Tech support scams, prize scams, "grandparent" scams

2. **Set up call screening** — Help them filter unknown numbers

3. **Establish verification protocols** — A "code word" they can use to verify family members

4. **Monitor accounts** — Watch for unusual transactions (with their permission)

5. **Reduce junk contact** — Register for Do Not Call lists, opt out of mailing lists

6. **Set up online protections** — Ad blockers, spam filters, and security software

7. **Regular check-ins** — Ask about any concerning calls, messages, or offers they've received

8. **Explain the "too good to be true" rule** — If it sounds amazing, it's probably a scam

**Most importantly:** Be patient and available. Scammers often target isolated seniors.`;
  }

  // Default response
  return `I'm here to help with cybersecurity questions! I can provide guidance on:

- **Identifying phishing emails** and fake websites
- **Creating strong passwords** and enabling 2FA
- **Protecting yourself** from scams and fraud
- **Securing your devices** and accounts
- **What to do** if you've been compromised
- **Staying safe** on public Wi-Fi and online shopping

What would you like to learn about?`;
}

async function getAIResponse(
  message: string,
  history: ChatMessage[]
): Promise<string> {
  const Groq = (await import('groq-sdk')).default;

  const groqApiKey = process.env.GROQ_API_KEY;
  if (!groqApiKey) {
    return getFallbackResponse(message);
  }

  const groq = new Groq({ apiKey: groqApiKey });

  const messages = [
    { role: 'system' as const, content: CYBERSECURITY_SYSTEM_PROMPT },
    ...history.map(m => ({ role: m.role as 'user' | 'assistant', content: m.content })),
    { role: 'user' as const, content: message },
  ];

  try {
    const completion = await groq.chat.completions.create({
      model: 'llama-3.3-70b-versatile',
      messages,
      temperature: 0.7,
      max_tokens: 1024,
    });

    const response = completion.choices[0]?.message?.content;
    return response || getFallbackResponse(message);
  } catch (error) {
    console.error('Groq API error:', error);
    return getFallbackResponse(message);
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { message, history = [] } = body as { message: string; history: ChatMessage[] };

    if (!message) {
      return NextResponse.json({ error: 'Message is required' }, { status: 400 });
    }

    const response = await getAIResponse(message, history);

    return NextResponse.json({ response });
  } catch (error: any) {
    console.error('Assistant API error:', error);
    return NextResponse.json(
      { error: 'Failed to process message' },
      { status: 500 }
    );
  }
}
