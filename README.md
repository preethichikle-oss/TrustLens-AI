# TrustLens AI

**Multi-Modal AI Security Scanner**

Developed by: **Preethi Chikle** 

---

## Overview

TrustLens AI is an advanced, privacy-first security scanner that analyzes Documents (PDFs/Invoices), URLs, APKs, Emails, Screenshots, and QR codes to determine if they are malicious or safe. Powered by Groq LLMs for ultra-fast AI analysis.

## Features

### 1. Client-Side Privacy Shield
- Zero-knowledge ingestion with automatic PII masking
- Detects and masks Aadhaar, PAN, phone numbers, emails, credit cards, passport numbers, and more
- Only anonymized text is sent to the backend

### 2. Multi-Modal Analysis
- **Documents**: PDF analysis, invoice fraud detection, embedded threat scanning
- **URLs**: Sandboxed analysis, SSL verification, redirect chain tracking
- **APKs**: Permission analysis, dangerous API detection, malware signatures
- **Emails**: Phishing detection, BEC fraud indicators, sender spoofing analysis
- **QR Codes**: URL extraction, destination safety verification
- **Images/Screenshots**: Logo spoofing detection, visual manipulation analysis

### 3. Logo Spoofing Detector
- OpenCV-powered visual feature comparison
- Authenticity percentage scoring
- Brand impersonation detection

### 4. Tiered Processing Pipeline
- **Tier 1**: Fast local heuristic/regex pattern matching
- **Tier 2**: Groq LLM deep analysis for ambiguous content

### 5. Explainable AI (XAI) Reports
- **Non-Technical Tab**: Plain-language explanations for regular users
- **Technical Tab**: Detailed metadata, feature importance, raw analysis data

### 6. Analytics History
- Persistent scan history storage (Supabase + localStorage)
- Quick access to past analysis results

---
## Screenshots

### Home Dashboard
[<img width="1918" height="1035" alt="image" src="https://github.com/user-attachments/assets/785f98ef-ba1d-40d4-bfc8-6de3f6c5a397" />
]

### URL Analysis
[<img width="1631" height="975" alt="image" src="https://github.com/user-attachments/assets/bbace1c8-a080-4263-8c7e-5e031a37cbb2" />
]

### QR Code Analysis
[<img width="1632" height="972" alt="image" src="https://github.com/user-attachments/assets/c2a1b785-61c8-444c-b3af-1411221b4fbd" />
]

### Document Analysis
[<img width="1637" height="981" alt="image" src="https://github.com/user-attachments/assets/f38f9188-a6ba-49a4-ae5e-de412774795c" />
]

### AI Assistant Chat
[<img width="1661" height="972" alt="image" src="https://github.com/user-attachments/assets/06cce623-d6fc-4581-85de-5cb0514cd155" />
]

### Analysis report
[<img width="547" height="923" alt="image" src="https://github.com/user-attachments/assets/b258cdd3-a6a0-45fe-b7bb-16a3b83fc333" />
]

## Project Structure

```
project/
├── app/                          # Next.js App Router
│   ├── page.tsx                   # Main application page
│   ├── layout.tsx                 # Root layout
│   ├── globals.css                # Cyberpunk theme styles
│   └── api/                       # API route handlers
│       └── analysis/
│           ├── text/route.ts
│           ├── url/route.ts
│           ├── email/route.ts
│           ├── document/route.ts
│           ├── apk/route.ts
│           ├── qr/route.ts
│           └── screenshot/route.ts
│
├── components/
│   ├── ui/                        # Shadcn UI components
│   └── trustlens/                 # TrustLens custom components
│       ├── file-upload-zone.tsx
│       ├── risk-gauge.tsx
│       ├── results-dashboard.tsx
│       ├── history-sidebar.tsx
│       └── footer.tsx
│
├── lib/
│   ├── api.ts                     # API client utilities
│   ├── privacy-shield.ts          # Client-side PII masking
│   └── utils.ts                   # Utility functions
│
└── backend/                       # Python FastAPI backend
    ├── app/
    │   ├── main.py                 # FastAPI application
    │   ├── core/
    │   │   ├── config.py           # Environment configuration
    │   │   └── database.py         # Supabase integration
    │   ├── services/
    │   │   ├── groq_service.py     # Groq LLM integration
    │   │   ├── threat_detector.py  # Tier 1 pattern matching
    │   │   ├── logo_detector.py    # OpenCV logo analysis
    │   │   ├── url_sandbox.py      # URL safety sandbox
    │   │   ├── document_analyzer.py
    │   │   ├── apk_analyzer.py
    │   │   ├── qr_analyzer.py
    │   │   ├── email_analyzer.py
    │   │   └── analysis_pipeline.py # Main orchestration
    │   └── api/routes/
    │       ├── analysis.py
    │       ├── history.py
    │       └── sandbox.py
    ├── requirements.txt
    └── .env.example
```

---

## Tech Stack

### Frontend
- **Next.js 13** (App Router)
- **Tailwind CSS** (Custom cyberpunk theme)
- **Shadcn/ui** components
- **Lucide React** icons
- **Recharts** for visualizations

### Backend
- **FastAPI** (Python)
- **Groq** (llama-3.3-70b-versatile / llama3-8b-8192)
- **OpenCV** for image analysis
- **Supabase** for data persistence

### Key Libraries
- PyPDF2 for PDF parsing
- pyzbar for QR decoding
- cv2 for computer vision
- httpx for async HTTP

---

## Environment Setup

### Frontend (.env)
```
BACKEND_URL=http://localhost:8000
```

### Backend (.env)
```
GROQ_API_KEY=your_groq_api_key_here
SUPABASE_URL=your_supabase_url
SUPABASE_ANON_KEY=your_supabase_anon_key
DATABASE_URL=your_database_url
```

---

## Running the Application

### Start Frontend
```bash
npm install
npm run dev
```

### Start Backend
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

---

## API Endpoints

### Analysis
- `POST /api/analysis/text` - Analyze text content
- `POST /api/analysis/url` - Analyze a URL
- `POST /api/analysis/email` - Analyze email content
- `POST /api/analysis/document` - Analyze a document file
- `POST /api/analysis/apk` - Analyze an APK file
- `POST /api/analysis/qr` - Analyze a QR code image
- `POST /api/analysis/screenshot` - Analyze a screenshot

### History
- `GET /api/history/{user_id}` - Get scan history
- `POST /api/history/save` - Save scan to history

### Sandbox
- `POST /api/sandbox/screenshot` - Generate sandbox preview

---

## Supported File Types

| Type | Formats |
|------|---------|
| Documents | PDF, DOC, DOCX, TXT |
| Images | PNG, JPG, JPEG, GIF, BMP |
| APK | .apk (Android packages) |
| QR Codes | PNG, JPG images containing QR codes |
| URLs | HTTP/HTTPS links |
| Emails | Raw email text content |

---

## Security Features

- **Zero-knowledge processing**: PII is masked before server transmission
- **Sandboxed URL analysis**: Simulated secure browsing environment
- **Multi-layer detection**: Tier 1 heuristics + Tier 2 AI deep analysis
- **Logo authenticity scoring**: Visual brand verification

---

## License

Academic project developed for learning and research purposes.

---

**Developed with care by Preethi Chikle**
