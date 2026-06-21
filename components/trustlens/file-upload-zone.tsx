"use client";

import React, { useCallback, useState } from 'react';
import { Upload, FileText, Link, Smartphone, QrCode, Mail, Image, X, Check } from 'lucide-react';
import { cn } from '@/lib/utils';

export type InputType = 'document' | 'url' | 'apk' | 'qr' | 'email' | 'image';

interface FileUploadZoneProps {
  onFileSelect: (file: File, type: InputType) => void;
  onUrlSubmit: (url: string) => void;
  onEmailSubmit: (email: string) => void;
  onTextSubmit: (text: string, type: InputType) => void;
  isProcessing: boolean;
}

export function FileUploadZone({
  onFileSelect,
  onUrlSubmit,
  onEmailSubmit,
  onTextSubmit,
  isProcessing
}: FileUploadZoneProps) {
  const [activeTab, setActiveTab] = useState<InputType>('document');
  const [dragActive, setDragActive] = useState(false);
  const [inputValue, setInputValue] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  const inputTypes = [
    { id: 'document' as InputType, label: 'Document', icon: FileText, accept: '.pdf,.doc,.docx,.txt' },
    { id: 'url' as InputType, label: 'URL', icon: Link, placeholder: 'https://example.com' },
    { id: 'apk' as InputType, label: 'APK', icon: Smartphone, accept: '.apk' },
    { id: 'qr' as InputType, label: 'QR Code', icon: QrCode, accept: '.png,.jpg,.jpeg,.gif' },
    { id: 'email' as InputType, label: 'Email', icon: Mail, placeholder: 'Paste email content here...' },
    { id: 'image' as InputType, label: 'Screenshot', icon: Image, accept: '.png,.jpg,.jpeg,.gif,.bmp' },
  ];

  const currentInput = inputTypes.find(t => t.id === activeTab)!;

  const handleDrag = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      setSelectedFile(file);
      onFileSelect(file, activeTab);
    }
  }, [activeTab, onFileSelect]);

  const handleFileInput = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      setSelectedFile(file);
      onFileSelect(file, activeTab);
    }
  }, [activeTab, onFileSelect]);

  const handleSubmit = useCallback(() => {
    if (activeTab === 'url' && inputValue) {
      onUrlSubmit(inputValue);
    } else if (activeTab === 'email' && inputValue) {
      onEmailSubmit(inputValue);
    } else if (inputValue && (activeTab === 'document' || activeTab === 'image')) {
      onTextSubmit(inputValue, activeTab);
    }
  }, [activeTab, inputValue, onUrlSubmit, onEmailSubmit, onTextSubmit]);

  const clearInput = useCallback(() => {
    setInputValue('');
    setSelectedFile(null);
  }, []);

  return (
    <div className="w-full max-w-4xl mx-auto">
      {/* Input Type Tabs */}
      <div className="flex flex-wrap justify-center gap-2 mb-6">
        {inputTypes.map((type) => (
          <button
            key={type.id}
            onClick={() => {
              setActiveTab(type.id);
              clearInput();
            }}
            disabled={isProcessing}
            className={cn(
              "flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-all duration-300",
              "border border-border/50 hover:border-primary/50",
              activeTab === type.id
                ? "bg-primary/20 text-primary border-primary glow-cyan"
                : "bg-card/50 text-muted-foreground hover:text-foreground"
            )}
          >
            <type.icon className="w-4 h-4" />
            <span className="hidden sm:inline">{type.label}</span>
          </button>
        ))}
      </div>

      {/* Upload/Input Area */}
      <div
        className={cn(
          "relative rounded-2xl border-2 border-dashed transition-all duration-300",
          dragActive
            ? "border-primary bg-primary/10"
            : "border-border hover:border-primary/50 bg-card/30",
          "min-h-[300px] flex flex-col items-center justify-center p-8"
        )}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        {/* Scan line animation */}
        <div className="absolute inset-0 overflow-hidden rounded-2xl pointer-events-none">
          <div className="absolute w-full h-1 bg-gradient-to-r from-transparent via-primary to-transparent animate-scan-line" />
        </div>

        {['document', 'apk', 'qr', 'image'].includes(activeTab) ? (
          // File Upload UI
          <div className="text-center">
            <div className="relative inline-block mb-4">
              <div className="w-24 h-24 rounded-full bg-primary/10 flex items-center justify-center">
                <Upload className={cn(
                  "w-10 h-10 text-primary transition-transform duration-300",
                  dragActive && "scale-110",
                  selectedFile && "text-success"
                )} />
              </div>
              {selectedFile && (
                <div className="absolute -top-1 -right-1 w-6 h-6 bg-success rounded-full flex items-center justify-center">
                  <Check className="w-4 h-4 text-background" />
                </div>
              )}
            </div>

            <input
              type="file"
              id="file-upload"
              className="hidden"
              accept={currentInput.accept}
              onChange={handleFileInput}
              disabled={isProcessing}
            />

            <label
              htmlFor="file-upload"
              className={cn(
                "cursor-pointer inline-flex items-center gap-2 px-6 py-3 rounded-lg font-semibold",
                "bg-gradient-to-r from-primary to-cyber-purple text-background",
                "hover:shadow-lg hover:shadow-primary/25 transition-all duration-300",
                isProcessing && "opacity-50 cursor-not-allowed"
              )}
            >
              {isProcessing ? 'Analyzing...' : 'Select File'}
            </label>

            <p className="mt-4 text-sm text-muted-foreground">
              or drag and drop your {currentInput.label.toLowerCase()} here
            </p>

            {selectedFile && (
              <div className="mt-4 p-3 rounded-lg bg-secondary/20 border border-secondary/30">
                <div className="flex items-center justify-between gap-4">
                  <span className="text-sm text-foreground truncate max-w-xs">
                    {selectedFile.name}
                  </span>
                  <button
                    onClick={clearInput}
                    className="text-muted-foreground hover:text-foreground transition-colors"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>
            )}

            <div className="mt-4 text-xs text-muted-foreground">
              Accepted formats: {(currentInput.accept || '').split(',').join(' ')}
            </div>
          </div>
        ) : activeTab === 'url' ? (
          // URL Input UI
          <div className="w-full max-w-lg mx-auto">
            <div className="flex items-center gap-2 mb-4">
              <Link className="w-8 h-8 text-primary" />
              <span className="text-lg font-semibold">Enter URL to Analyze</span>
            </div>
            <div className="flex gap-2">
              <input
                type="url"
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                placeholder="https://example.com"
                className="flex-1 px-4 py-3 rounded-lg bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-foreground placeholder:text-muted-foreground"
                disabled={isProcessing}
              />
              <button
                onClick={handleSubmit}
                disabled={!inputValue || isProcessing}
                className={cn(
                  "px-6 py-3 rounded-lg font-semibold transition-all duration-300",
                  "bg-gradient-to-r from-primary to-cyber-purple text-background",
                  "hover:shadow-lg hover:shadow-primary/25",
                  "disabled:opacity-50 disabled:cursor-not-allowed"
                )}
              >
                {isProcessing ? 'Scanning...' : 'Scan'}
              </button>
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              The URL will be analyzed in a secure sandbox environment
            </p>
          </div>
        ) : (
          // Email/Text Input UI
          <div className="w-full max-w-lg mx-auto">
            <div className="flex items-center gap-2 mb-4">
              <Mail className="w-8 h-8 text-primary" />
              <span className="text-lg font-semibold">Paste Email Content</span>
            </div>
            <textarea
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              placeholder={currentInput.placeholder}
              rows={8}
              className="w-full px-4 py-3 rounded-lg bg-input border border-border focus:border-primary focus:ring-1 focus:ring-primary outline-none transition-all text-foreground placeholder:text-muted-foreground resize-none font-mono text-sm"
              disabled={isProcessing}
            />
            <div className="flex justify-end mt-3">
              <button
                onClick={handleSubmit}
                disabled={!inputValue || isProcessing}
                className={cn(
                  "px-6 py-3 rounded-lg font-semibold transition-all duration-300",
                  "bg-gradient-to-r from-primary to-cyber-purple text-background",
                  "hover:shadow-lg hover:shadow-primary/25",
                  "disabled:opacity-50 disabled:cursor-not-allowed"
                )}
              >
                {isProcessing ? 'Analyzing...' : 'Analyze Email'}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Info Block */}
      <div className="mt-6 p-4 rounded-lg bg-card/50 border border-border/50">
        <h4 className="font-semibold text-primary mb-2">Supported Formats</h4>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-sm text-muted-foreground">
          <div className="flex items-center gap-2">
            <FileText className="w-4 h-4 text-secondary" />
            <span>PDF, DOC, DOCX, TXT</span>
          </div>
          <div className="flex items-center gap-2">
            <Image className="w-4 h-4 text-secondary" />
            <span>PNG, JPG, GIF, BMP</span>
          </div>
          <div className="flex items-center gap-2">
            <Smartphone className="w-4 h-4 text-secondary" />
            <span>Android APK files</span>
          </div>
          <div className="flex items-center gap-2">
            <QrCode className="w-4 h-4 text-secondary" />
            <span>QR Code images</span>
          </div>
          <div className="flex items-center gap-2">
            <Link className="w-4 h-4 text-secondary" />
            <span>Any HTTP/HTTPS URL</span>
          </div>
          <div className="flex items-center gap-2">
            <Mail className="w-4 h-4 text-secondary" />
            <span>Raw email content</span>
          </div>
        </div>
      </div>
    </div>
  );
}
