"use client";

import React, { useState, useRef, useEffect } from 'react';
import {
  MessageCircle,
  Send,
  Bot,
  User,
  AlertTriangle,
  Shield,
  Lock,
  Lightbulb,
  HelpCircle,
  ChevronRight,
  Sparkles,
  AlertCircle,
  BookOpen,
  Siren,
  Mail,
  Globe,
  Smartphone,
  QrCode,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: Date;
}

interface AIAssistantProps {
  collapsed?: boolean;
}

const SUGGESTED_QUESTIONS = [
  "How do I spot a phishing email?",
  "What makes a website suspicious?",
  "How do scammers trick people?",
  "How can I secure my phone?",
  "What should I do after a data breach?",
  "How do I protect elderly family members from scams?",
];

const KNOWLEDGE_TOPICS = [
  { icon: Mail, label: "Phishing & Email Scams", key: "phishing" },
  { icon: Globe, label: "Fake Websites", key: "fake_websites" },
  { icon: QrCode, label: "QR Code Scams", key: "qr_scams" },
  { icon: Smartphone, label: "APK Malware", key: "apk_malware" },
  { icon: Shield, label: "Banking Fraud", key: "banking_fraud" },
  { icon: User, label: "Social Engineering", key: "social_engineering" },
  { icon: Lock, label: "Password Security", key: "password_security" },
  { icon: Sparkles, label: "Deepfake & AI Scams", key: "deepfake_scams" },
];

const SECURITY_TIPS = [
  "Never share OTPs with anyone, even if they claim to be from your bank.",
  "Enable two-factor authentication on all important accounts.",
  "Always verify URLs before clicking links in emails or messages.",
  "Download apps only from official Google Play Store or Apple App Store.",
  "Keep your software and apps updated to patch security vulnerabilities.",
  "Use unique passwords for every account — consider a password manager.",
  "Be wary of urgent messages creating pressure to act immediately.",
  "Verify caller identity through official channels before sharing information.",
];

const EMERGENCY_GUIDES = [
  { title: "I clicked a phishing link", key: "phishing_link" },
  { title: "I downloaded a suspicious APK", key: "suspicious_apk" },
  { title: "My email account was hacked", key: "hacked_email" },
  { title: "My bank details were exposed", key: "exposed_bank" },
  { title: "I scanned a suspicious QR code", key: "suspicious_qr" },
];

const KNOWLEDGE_CONTENT: Record<string, string> = {
  phishing: `**Phishing** is a cyber attack where criminals impersonate legitimate organizations to steal your personal information.

**Common Signs:**
- Urgent language ("Act now or lose access!")
- Generic greetings ("Dear Customer")
- Suspicious sender addresses (support@amaz0n-security.com)
- Links that don't match the official domain
- Requests for passwords, OTPs, or sensitive data

**Protection Tips:**
- Never click links in unsolicited emails
- Verify sender addresses carefully
- Use official apps instead of email links
- Report suspicious emails to your email provider`,

  fake_websites: `**Fake websites** are designed to look like legitimate sites to steal your credentials or payment information.

**Warning Signs:**
- Misspelled domain names (amaz0n.com, g00gle.com)
- Wrong TLDs (.xyz, .tk instead of .com)
- Poor grammar and design quality
- No HTTPS padlock in browser
- Deals that seem too good to be true

**Protection Tips:**
- Type URLs manually for important sites
- Check for HTTPS and valid certificates
- Look for reviews before unfamiliar sites
- Use browser phishing protection`,

  qr_scams: `**QR code scams** trick victims into scanning codes that lead to malicious websites or trigger unwanted actions.

**Common QR Scams:**
- Fake parking payment QR codes on meters
- QR codes in phishing emails
- Stickers placed over legitimate QR codes
- Social media "prize" QR codes

**Protection Tips:**
- Preview the URL before opening
- Don't scan random QR codes in public
- Use QR scanner apps that show URLs first
- Be suspicious of QR codes asking for payment`,

  apk_malware: `**APK malware** refers to malicious Android application packages designed to steal data, display ads, or damage your device.

**Warning Signs:**
- Apps requesting unnecessary permissions
- APKs downloaded from third-party sites
- Fake versions of popular apps
- Apps that ask for SMS or accessibility permissions

**Protection Tips:**
- Only download from Google Play Store
- Check app reviews and developer info
- Review permissions before installing
- Use mobile security software`,

  banking_fraud: `**Banking fraud** encompasses various attacks targeting your financial accounts.

**Common Methods:**
- Phishing emails pretending to be your bank
- Fake banking apps
- Vishing (voice phishing) calls
- SIM swap attacks

**Protection Tips:**
- Never share OTPs or CVV numbers
- Use your bank's official app
- Enable transaction alerts
- Check your accounts regularly
- Never call numbers from emails — use your card`,

  social_engineering: `**Social engineering** manipulates people into revealing confidential information or performing actions that compromise security.

**Common Tactics:**
- Authority impersonation (IT support, police)
- Urgency and fear ("Your account will be closed!")
- Reciprocity tricks ("I helped you, now help me")
- Pretexting (creating fake scenarios)

**Protection Tips:**
- Verify identity through official channels
- Don't be rushed into decisions
- Be skeptical of unsolicited contact
- Never share credentials with anyone`,

  password_security: `**Password security** is your first line of defense against unauthorized access.

**Strong Password Rules:**
- At least 12 characters long
- Mix upper/lowercase, numbers, symbols
- Different for each account
- Avoid personal info (birthdays, names)

**Best Practices:**
- Use a password manager
- Enable 2FA everywhere possible
- Change passwords after breaches
- Never share passwords`,

  deepfake_scams: `**Deepfake and AI scams** use artificial intelligence to create convincing fake videos, voices, or texts.

**Common Examples:**
- Fake videos of executives requesting transfers
- Voice cloning for phone scams
- AI-generated phishing emails
- Fake video calls with altered appearance

**Protection Tips:**
- Verify requests through known channels
- Be suspicious of unusual requests
- Establish code words with family for emergencies
- Question if something feels "off"`,

  wifi_security: `**Public Wi-Fi risks** include data interception, man-in-the-middle attacks, and malicious hotspots.

**Dangers:**
- Unencrypted connections can be intercepted
- Fake Wi-Fi networks ("Free Starbucks WiFi")
- Session hijacking on unsecured networks

**Protection Tips:**
- Use VPN on public networks
- Avoid accessing sensitive accounts
- Turn off auto-connect settings
- Use mobile data for banking`,
};

const EMERGENCY_CONTENT: Record<string, string> = {
  phishing_link: `**If you clicked a phishing link, act quickly:**

1. **Don't enter any information** — close the page immediately if you haven't submitted anything

2. **If you entered credentials:**
   - Change your password for that account NOW
   - Enable 2FA if not already active
   - Check for unauthorized access or transactions

3. **If you entered payment info:**
   - Contact your bank immediately
   - Monitor for fraudulent charges
   - Consider freezing your credit

4. **Scan your device** for malware using antivirus software

5. **Report the phishing** to your email provider and relevant authorities`,

  suspicious_apk: `**If you downloaded a suspicious APK:**

1. **Don't install it** — delete the file immediately if not installed

2. **If already installed:**
   - Go to Settings → Apps → Find the app
   - Uninstall it immediately
   - Clear cache and data

3. **Check permissions:**
   - Review what the app accessed
   - Revoke any dangerous permissions

4. **Change passwords** for any accounts that may be compromised

5. **Run a security scan** with mobile antivirus

6. **Monitor for unusual behavior** — battery drain, data usage, pop-ups`,

  hacked_email: `**If your email account was hacked:**

1. **Try to regain access:**
   - Use password recovery options
   - Contact the email provider's support

2. **Once access is restored:**
   - Change password immediately
   - Enable 2FA
   - Check for forwarding rules set by attacker
   - Review sent folder for suspicious emails

3. **Check connected accounts:**
   - Update passwords for linked services
   - Revoke third-party app access you don't recognize

4. **Notify contacts** that your account was compromised (beware of ongoing spam)

5. **Report the hack** to the email provider`,

  exposed_bank: `**If your bank details were exposed:**

1. **Contact your bank IMMEDIATELY**
   - Call the number on your card (not from an email)
   - Report potential fraud
   - Request to freeze or replace your card

2. **Monitor transactions:**
   - Set up instant alerts for all transactions
   - Check statements daily for a while
   - Report unauthorized charges immediately

3. **Change online banking credentials**
   - New password
   - New security questions
   - Enable 2FA

4. **Place a fraud alert** with credit bureaus

5. **Document everything** for potential disputes`,

  suspicious_qr: `**If you scanned a suspicious QR code:**

1. **Don't enter any information** if a page opened

2. **If you entered credentials:**
   - Change the password for that service
   - Enable 2FA
   - Check for unauthorized activity

3. **If you downloaded a file:**
   - Don't open or install it
   - Delete it immediately
   - Scan with antivirus software

4. **If you made a payment:**
   - Contact your bank immediately
   - Request to stop the transaction
   - Dispute the charge

5. **Clear browser history and cache**`,
};

async function sendMessageToAI(message: string, conversationHistory: Message[]): Promise<string> {
  try {
    const response = await fetch('/api/assistant', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message,
        history: conversationHistory.slice(-10).map(m => ({ role: m.role, content: m.content })),
      }),
    });

    if (!response.ok) {
      throw new Error('Failed to get response');
    }

    const data = await response.json();
    return data.response || "I'm sorry, I couldn't process your question. Please try again.";
  } catch (error) {
    console.error('AI Assistant error:', error);
    return "I'm currently having trouble responding. Please check your connection and try again, or explore the knowledge topics below.";
  }
}

export function AIAssistant({ collapsed = false }: AIAssistantProps) {
  const [messages, setMessages] = useState<Message[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content: "Hello! I'm your AI Security Assistant. I can help you understand cybersecurity threats, learn how to protect yourself online, and provide guidance if you've encountered a suspicious situation. Ask me anything about online safety!",
      timestamp: new Date(),
    },
  ]);
  const [inputValue, setInputValue] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [showKnowledge, setShowKnowledge] = useState(false);
  const [showEmergency, setShowEmergency] = useState(false);
  const [currentTipIndex, setCurrentTipIndex] = useState(0);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  // Rotate security tips
  useEffect(() => {
    const interval = setInterval(() => {
      setCurrentTipIndex((prev) => (prev + 1) % SECURITY_TIPS.length);
    }, 8000);
    return () => clearInterval(interval);
  }, []);

  // Auto-scroll to bottom
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const handleSend = async () => {
    if (!inputValue.trim() || isLoading) return;

    const userMessage: Message = {
      id: Date.now().toString(),
      role: 'user',
      content: inputValue.trim(),
      timestamp: new Date(),
    };

    setMessages((prev) => [...prev, userMessage]);
    setInputValue('');
    setIsLoading(true);

    const response = await sendMessageToAI(userMessage.content, messages);

    const assistantMessage: Message = {
      id: (Date.now() + 1).toString(),
      role: 'assistant',
      content: response,
      timestamp: new Date(),
    };

    setMessages((prev) => [...prev, assistantMessage]);
    setIsLoading(false);
  };

  const handleSuggestedQuestion = (question: string) => {
    setInputValue(question);
  };

  const handleKnowledgeTopic = (key: string) => {
    const content = KNOWLEDGE_CONTENT[key];
    if (content) {
      const topicLabel = KNOWLEDGE_TOPICS.find(t => t.key === key)?.label || key;
      const message: Message = {
        id: Date.now().toString(),
        role: 'assistant',
        content: `### ${topicLabel}\n\n${content}`,
        timestamp: new Date(),
      };
      setMessages((prev) => [...prev, message]);
      setShowKnowledge(false);
    }
  };

  const handleEmergencyGuide = (key: string) => {
    const content = EMERGENCY_CONTENT[key];
    if (content) {
      const guideTitle = EMERGENCY_GUIDES.find(g => g.key === key)?.title || key;
      const message: Message = {
        id: Date.now().toString(),
        role: 'assistant',
        content: `### Emergency Guide: ${guideTitle}\n\n${content}`,
        timestamp: new Date(),
      };
      setMessages((prev) => [...prev, message]);
      setShowEmergency(false);
    }
  };

  const renderMessageContent = (content: string) => {
    // Simple markdown-like rendering for headers and bold
    const lines = content.split('\n');
    return lines.map((line, i) => {
      if (line.startsWith('### ')) {
        return <h3 key={i} className="text-base font-bold text-foreground mb-2 mt-3">{line.slice(4)}</h3>;
      }
      if (line.startsWith('**') && line.endsWith('**')) {
        return <p key={i} className="font-semibold text-foreground mb-1">{line.slice(2, -2)}</p>;
      }
      if (line.startsWith('- ')) {
        return <li key={i} className="ml-4 text-muted-foreground">{line.slice(2)}</li>;
      }
      if (line.match(/^\d+\.\s/)) {
        return <li key={i} className="ml-4 text-muted-foreground list-decimal">{line.replace(/^\d+\.\s/, '')}</li>;
      }
      if (line.trim() === '') {
        return <br key={i} />;
      }
      // Handle inline bold
      const boldParts = line.split(/\*\*(.*?)\*\*/);
      return (
        <p key={i} className="text-muted-foreground">
          {boldParts.map((part, j) =>
            j % 2 === 1 ? <strong key={j} className="text-foreground">{part}</strong> : part
          )}
        </p>
      );
    });
  };

  if (collapsed) {
    return (
      <div className="flex items-center justify-center h-full">
        <Bot className="w-8 h-8 text-primary animate-pulse" />
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="p-4 border-b border-border/30 bg-card/30">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-full bg-gradient-to-br from-primary to-cyber-purple flex items-center justify-center">
            <Bot className="w-5 h-5 text-background" />
          </div>
          <div>
            <h2 className="font-semibold text-foreground">AI Security Assistant</h2>
            <p className="text-xs text-muted-foreground">Your cybersecurity guide</p>
          </div>
        </div>
      </div>

      {/* Security Tip Banner */}
      <div className="px-4 py-2 bg-primary/10 border-b border-primary/20">
        <div className="flex items-start gap-2">
          <Lightbulb className="w-4 h-4 text-primary flex-shrink-0 mt-0.5" />
          <p className="text-xs text-muted-foreground leading-relaxed">
            <span className="text-primary font-medium">Tip: </span>
            {SECURITY_TIPS[currentTipIndex]}
          </p>
        </div>
      </div>

      {/* Main Content Area */}
      <div className="flex-1 overflow-hidden flex">
        {/* Chat Area */}
        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Messages */}
          <div className="flex-1 overflow-y-auto p-4 space-y-4">
            {messages.map((message) => (
              <div
                key={message.id}
                className={cn(
                  "flex gap-3",
                  message.role === 'user' ? "flex-row-reverse" : ""
                )}
              >
                <div className={cn(
                  "w-8 h-8 rounded-full flex items-center justify-center flex-shrink-0",
                  message.role === 'user'
                    ? "bg-secondary"
                    : "bg-gradient-to-br from-primary to-cyber-purple"
                )}>
                  {message.role === 'user' ? (
                    <User className="w-4 h-4 text-secondary-foreground" />
                  ) : (
                    <Bot className="w-4 h-4 text-background" />
                  )}
                </div>
                <div className={cn(
                  "max-w-[80%] rounded-2xl p-3",
                  message.role === 'user'
                    ? "bg-secondary text-secondary-foreground"
                    : "bg-card/50 border border-border/40"
                )}>
                  <div className="text-sm leading-relaxed">
                    {renderMessageContent(message.content)}
                  </div>
                </div>
              </div>
            ))}
            {isLoading && (
              <div className="flex gap-3">
                <div className="w-8 h-8 rounded-full bg-gradient-to-br from-primary to-cyber-purple flex items-center justify-center flex-shrink-0">
                  <Bot className="w-4 h-4 text-background" />
                </div>
                <div className="bg-card/50 border border-border/40 rounded-2xl p-3">
                  <div className="flex items-center gap-2">
                    <div className="w-2 h-2 rounded-full bg-primary animate-bounce" style={{ animationDelay: '0ms' }} />
                    <div className="w-2 h-2 rounded-full bg-primary animate-bounce" style={{ animationDelay: '150ms' }} />
                    <div className="w-2 h-2 rounded-full bg-primary animate-bounce" style={{ animationDelay: '300ms' }} />
                  </div>
                </div>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {/* Suggested Questions */}
          {messages.length === 1 && (
            <div className="px-4 pb-2">
              <p className="text-xs text-muted-foreground mb-2">Try asking:</p>
              <div className="flex flex-wrap gap-2">
                {SUGGESTED_QUESTIONS.slice(0, 4).map((question) => (
                  <button
                    key={question}
                    onClick={() => handleSuggestedQuestion(question)}
                    className="px-3 py-1.5 text-xs rounded-full bg-card/50 border border-border/40 hover:border-primary/50 hover:bg-card/80 transition-all text-muted-foreground hover:text-foreground"
                  >
                    {question}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Input Area */}
          <div className="p-4 border-t border-border/30 bg-card/20">
            <div className="flex gap-2">
              <input
                type="text"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSend()}
                placeholder="Ask about cybersecurity..."
                className="flex-1 px-4 py-2.5 rounded-xl bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-sm text-foreground placeholder:text-muted-foreground"
                disabled={isLoading}
              />
              <Button
                onClick={handleSend}
                disabled={!inputValue.trim() || isLoading}
                size="icon"
                className="rounded-xl bg-gradient-to-r from-primary to-cyber-purple hover:shadow-lg hover:shadow-primary/25"
              >
                <Send className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </div>

        {/* Right Sidebar - Knowledge & Emergency */}
        <div className="w-56 border-l border-border/30 bg-card/20 flex flex-col overflow-hidden">
          {/* Knowledge Base Toggle */}
          <div className="p-3 border-b border-border/30">
            <button
              onClick={() => setShowKnowledge(!showKnowledge)}
              className="w-full flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-card/50 transition-colors"
            >
              <BookOpen className="w-4 h-4 text-primary" />
              <span className="text-sm font-medium text-foreground">Knowledge Base</span>
              <ChevronRight className={cn("w-4 h-4 ml-auto text-muted-foreground transition-transform", showKnowledge && "rotate-90")} />
            </button>
            {showKnowledge && (
              <div className="mt-2 space-y-1">
                {KNOWLEDGE_TOPICS.map((topic) => (
                  <button
                    key={topic.key}
                    onClick={() => handleKnowledgeTopic(topic.key)}
                    className="w-full flex items-center gap-2 px-3 py-1.5 text-xs rounded-lg hover:bg-card/50 transition-colors text-left"
                  >
                    <topic.icon className="w-3.5 h-3.5 text-muted-foreground" />
                    <span className="text-muted-foreground hover:text-foreground">{topic.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Emergency Guides Toggle */}
          <div className="p-3 border-b border-border/30">
            <button
              onClick={() => setShowEmergency(!showEmergency)}
              className="w-full flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-card/50 transition-colors"
            >
              <Siren className="w-4 h-4 text-red-400" />
              <span className="text-sm font-medium text-foreground">Emergency Guides</span>
              <ChevronRight className={cn("w-4 h-4 ml-auto text-muted-foreground transition-transform", showEmergency && "rotate-90")} />
            </button>
            {showEmergency && (
              <div className="mt-2 space-y-1">
                {EMERGENCY_GUIDES.map((guide) => (
                  <button
                    key={guide.key}
                    onClick={() => handleEmergencyGuide(guide.key)}
                    className="w-full flex items-center gap-2 px-3 py-1.5 text-xs rounded-lg hover:bg-red-500/10 transition-colors text-left group"
                  >
                    <AlertCircle className="w-3.5 h-3.5 text-red-400" />
                    <span className="text-red-400 group-hover:text-red-300">{guide.title}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* More Questions */}
          <div className="flex-1 p-3 overflow-y-auto">
            <p className="text-xs font-medium text-muted-foreground mb-2">Suggested Questions</p>
            <div className="space-y-1">
              {SUGGESTED_QUESTIONS.map((question) => (
                <button
                  key={question}
                  onClick={() => handleSuggestedQuestion(question)}
                  className="w-full text-left px-2 py-1.5 text-xs text-muted-foreground hover:text-foreground hover:bg-card/50 rounded transition-colors line-clamp-2"
                >
                  {question}
                </button>
              ))}
            </div>
          </div>

          {/* Disclaimer */}
          <div className="p-3 border-t border-border/30">
            <p className="text-[10px] text-muted-foreground/60 text-center">
              This assistant provides educational guidance only. For serious security incidents, contact relevant authorities.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
