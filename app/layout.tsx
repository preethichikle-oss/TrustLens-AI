import './globals.css';
import type { Metadata } from 'next';
import { Inter, JetBrains_Mono } from 'next/font/google';
import { Toaster } from '@/components/ui/sonner';

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-inter',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-jetbrains',
});

export const metadata: Metadata = {
  title: 'TrustLens AI - Multi-Modal Security Scanner',
  description: 'Enterprise-grade AI-powered security scanner for documents, URLs, APKs, emails, and QR codes. Privacy-first threat detection.',
  keywords: ['security', 'phishing', 'malware', 'fraud detection', 'AI', 'document scanner', 'URL scanner'],
  authors: [{ name: 'Preethi Chikle' }, { name: 'Gudiga Akshara' }],
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className={`${inter.variable} ${jetbrainsMono.variable} font-sans antialiased`}>
        {children}
        <Toaster position="bottom-right" />
      </body>
    </html>
  );
}
