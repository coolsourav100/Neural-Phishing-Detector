# ShieldSMS 🛡️ — AI-Powered SMS Phishing Detection Engine

ShieldSMS is a hybrid, high-performance SMS phishing detection engine. It combines real-time rule-based **heuristic analysis**, **on-device transformer-based neural classification**, and **live sandboxed URL verification** to calculate a composite **Trust Score (0-100)** for incoming messages.

The system is designed with a modern, glassmorphic web dashboard to test various SMS presets, inspect detailed penalty breakdowns, view security alerts ("Security Bites"), and run sandboxed scans of links using a headless Playwright instance.

---

## 🏗️ Architecture Overview

ShieldSMS uses a multi-layered analysis pipeline to classify messages:

```mermaid
flowchart TD
    A[SMS Message Input] --> B[Trust Score Engine]
    
    subgraph Analysis Pipeline
        B --> C[Heuristic Analyzer]
        B --> D[Sender Analyzer]
        B --> E[URL Analyzer]
        B --> F[Neural Classifier]
        B --> G[Real-Time URL Verifier]
    end

    C -->|Regex, Patterns| H[Flag & Penalty Aggregator]
    D -->|Verified/Short-Code DB| H
    E -->|Domain & Protocol Check| H
    F -->|DistilBERT INT8 On-device| H
    G -->|Safe Browsing, RDAP, GeoIP, URLhaus| H
    
    H --> I[Blended Trust Score 0-100]
    
    subgraph Playwright Sandboxed Scanner
        G -->|API Scan Request| J[NodeJS Express Server]
        J -->|Playwright Headless Browser| K[Disposable Chromium Sandbox]
        K -->|Analyze Forms, Redirects, Downloads| L[Visual Screenshot & Phishing Report]
        L -->|JSON Response| G
    end

    I --> M[Result Categories]
    M -->|Score >= 80| N[🟢 Safe]
    M -->|Score 40-79| O[🟡 Suspicious]
    M -->|Score < 40| P[🔴 Fraud]
```

---

## ✨ Key Features

### 1. 🧠 On-Device Neural Classifier
*   Powered by a **DistilBERT** model (`Xenova/distilbert-base-uncased-mnli`) using `Transformers.js`.
*   Runs **entirely client-side** inside the browser or server-side locally—no message content is sent to third-party AI APIs.
*   Uses **INT8 Quantization** to compress the model weights from **440MB to 67MB** for fast load times and minimal memory footprint without losing accuracy.
*   Implements **Knowledge Distillation** (6 transformer layers instead of BERT's 12) and **Pruning** (reduced attention heads).

### 2. 🔍 Real-Time URL Verification
*   **Google Safe Browsing API**: Automatically queries Google's threat database (optional API key).
*   **WHOIS / RDAP Registration Age**: Flags brand-new domains (less than 30 days old) which are highly indicative of disposable phishing sites.
*   **IP Geolocation**: Translates domains to physical host countries and checks for brand-location mismatches (e.g. an Indian bank website hosted in a suspicious/unexpected country).
*   **URLhaus Integration**: Checks links against a live database of active malware distribution URLs.

### 3. 🕸️ Sandboxed Playwright URL Scanner (Backend)
*   Dispatches a headless, disposable **Chromium** browser to safely visit suspicious URLs.
*   Inspects the DOM for **credential harvesting elements** (OTP, PIN, passwords, CVV inputs).
*   Catches **auto-download attempts** (malware drive-by downloads).
*   Traces **redirect chains** (shorteners/intermediary servers masking the final landing site).
*   Captures and displays **visual screenshots** of the page inside the dashboard.

### 4. 📊 Heuristics & Trust Scores
*   Scans message text for urgency keywords, threat triggers, Cyrillic homograph script attacks, and mixed-character sets.
*   Cross-checks Sender IDs against a verified short-code database (e.g., genuine banks vs. suspicious regular mobile numbers).
*   Generates interactive educational **"Security Bites"** (explainers) showing the user exactly *why* a message was flagged and how to stay safe.

---

## 📁 Repository Structure

```text
Neural-Phishing-Detector/
├── client/                     # Reserved for frontend bundle output
├── engine/                     # Core analysis logic
│   ├── heuristicAnalyzer.js    # Rule-based regex pattern matching
│   ├── neuralClassifier.js     # Transformers.js loader & inference
│   ├── senderAnalyzer.js       # Short-code and Sender ID validator
│   ├── trustScoreEngine.js     # Compiles all penalties and boosts
│   ├── urlAnalyzer.js          # Pre-parsing and basic URL safety check
│   └── urlVerifier.js          # API clients (RDAP, GeoIP, URLhaus)
├── server/                     # Backend URL Scanner Server
│   ├── screenshots/            # Directory where live scan screenshots are saved
│   ├── package.json            # Server-specific dependencies (Playwright, Express)
│   ├── server.js               # Express application entry point
│   └── neuralEngine.js         # Wrapper for server-side model execution
├── index.html                  # Dashboard HTML Structure
├── main.js                     # Frontend event handlers & UI rendering
├── styles.css                  # UI styling (dark mode, glassmorphism)
├── package.json                # Root package.json (frontend serve & test runner)
├── test-engine.js              # Standard test suite
└── test-realworld.js          # High-fidelity real-world SMS test suite
```

---

## 🚀 Installation & Setup

### Prerequisites
Make sure you have [Node.js](https://nodejs.org/) (v18+) installed on your machine.

### Step 1: Install Dependencies
Install dependencies for both the root project and the backend scanner server:

```bash
# Install root dependencies (for client server & test suites)
npm install

# Install backend scanner dependencies
cd server
npm install
```

### Step 2: Install Playwright Browsers
Install the headless Chromium browser required by the scanner server:
```bash
npx playwright install chromium
```

---

## 🖥️ Running the Application

For a full experience (including live URL verification & visual page scanning), you should run both the frontend dev server and the backend Playwright server.

### 1. Start the Backend URL Scanner Server
Run this from the root directory:
```bash
npm run server
```
*The server will start on **http://localhost:4000**.*

### 2. Start the Web Frontend Client
Run this from the root directory in a separate terminal:
```bash
npm run serve
```
*The frontend interface will start on **http://localhost:3000**.*

Open your browser and navigate to **http://localhost:3000** to use the application.

---

## 🧪 Running the Test Suites

ShieldSMS includes two CLI test suites to validate engine accuracy:

### 1. Standard Engine Tests
Tests the basic heuristics engine classification matching:
```bash
npm test
```

### 2. Real-World SMS Validation Tests
Runs a suite of 31 actual message templates collected from real financial and delivery alerts, including edge cases:
```bash
node test-realworld.js
```

---

## ⚙️ Configuration & Google Safe Browsing Key

By default, **domain age (RDAP)**, **IP geolocation**, and **URLhaus** live checks work immediately without any API keys.

To enable **Google Safe Browsing** checks (10,000 free lookups per day):
1. Get a free API Key from the [Google Cloud Console](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com).
2. Enter the key in the **Real-Time URL Verification** panel directly on the ShieldSMS web dashboard.
3. Click **Save Key**. The key will persist in your browser's `localStorage` for future visits.

---

## 🔌 API Documentation (Scanner Server)

The backend server exposes the following HTTP endpoints for scanning URLs:

### 1. Scan a Single URL
*   **URL**: `POST /api/scan`
*   **Content-Type**: `application/json`
*   **Request Body**:
    ```json
    {
      "url": "http://sbi-secure-verify.tk/login?id=38291",
      "screenshot": true
    }
    ```
*   **Sample Response**:
    ```json
    {
      "url": "http://sbi-secure-verify.tk/login?id=38291",
      "finalUrl": "http://sbi-secure-verify.tk/login?id=38291",
      "scanned": true,
      "timestamp": "2026-07-28T11:28:37.000Z",
      "scanTimeMs": 2840,
      "verdict": "dangerous",
      "riskLevel": "high",
      "riskScore": 78,
      "ssl": { "valid": false, "protocol": "HTTP" },
      "formAnalysis": {
        "formCount": 1,
        "inputCount": 3,
        "passwordInputs": 1,
        "hiddenInputs": 0,
        "indicators": [
          { "pattern": "input[type=\"password\"]", "weight": 15, "description": "Password input field detected" },
          { "pattern": "input[name*=\"otp\" i]", "weight": 20, "description": "OTP input field detected" }
        ]
      },
      "brandImpersonation": [
        {
          "brand": "sbi",
          "actualDomain": "sbi-secure-verify.tk",
          "description": "Page mentions \"sbi\" but is NOT on official domain — possible impersonation",
          "weight": 25
        }
      ],
      "downloadAttempted": false,
      "screenshot": "/screenshots/scan_1722212356_abc123.png"
    }
    ```

### 2. Batch Scan Multiple URLs
*   **URL**: `POST /api/scan-batch`
*   **Content-Type**: `application/json`
*   **Request Body**:
    ```json
    {
      "urls": ["http://url1.com", "http://url2.net"],
      "screenshot": true
    }
    ```

### 3. Server Health Status
*   **URL**: `GET /api/health`
*   **Response**:
    ```json
    {
      "status": "ok",
      "service": "ShieldSMS Playwright Scanner",
      "uptime": 234.5
    }
    ```
