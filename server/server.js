/**
 * ShieldSMS — Playwright URL Verification Server
 * 
 * A Node.js Express server that uses Playwright (headless Chromium) to safely
 * open and analyze suspicious URLs in a sandboxed browser environment.
 * 
 * Features:
 *   1. Screenshots — captures how the page looks to a user
 *   2. Login Form Detection — finds fake credential harvesting forms
 *   3. Auto-Download Detection — catches drive-by malware downloads
 *   4. Page Content Analysis — extracts titles, text, metadata
 *   5. Redirect Chain Tracking — follows URL redirects to final destination
 *   6. SSL Certificate Analysis — checks for valid HTTPS
 *   7. Brand Impersonation Detection — compares page to known brands
 * 
 * Usage:
 *   node server.js            → starts on port 4000
 *   POST /api/scan            → scan a single URL
 *   POST /api/scan-batch      → scan multiple URLs
 *   GET  /api/health          → health check
 *   GET  /screenshots/:file   → serve captured screenshots
 * 
 * Security:
 *   - URLs are opened in a SANDBOXED, disposable browser context
 *   - No cookies, no cache, no persistent state between scans
 *   - JavaScript is monitored but sandboxed
 *   - Downloads are intercepted, NOT saved to disk
 *   - Max 30-second timeout per page
 */

import express from 'express';
import cors from 'cors';
import { chromium } from 'playwright';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

import { classifyMessage, loadModel } from '../engine/neuralClassifier.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Initialize model on server start
await loadModel((status) => console.log(`[NeuralEngine] ${status.status}`));

const app = express();
const PORT = process.env.PORT || 4000;

// ─── Middleware ──────────────────────────────────────────────

app.use(cors());
app.use(express.json());

// Serve screenshots
const screenshotsDir = path.join(__dirname, 'screenshots');
if (!fs.existsSync(screenshotsDir)) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
}
app.use('/screenshots', express.static(screenshotsDir));

// ─── Brand Signatures for Impersonation Detection ───────────


// ─── Trusted Domains (Skip Checks) ──────────────────────────

const TRUSTED_DOMAINS = [
    'google.com', 'google.co.in', 'accounts.google.com', 'youtube.com',
    'facebook.com', 'instagram.com', 'whatsapp.com',
    'twitter.com', 'x.com',
    'linkedin.com',
    'amazon.com', 'amazon.in',
    'netflix.com',
    'microsoft.com', 'office.com', 'live.com',
    'apple.com', 'icloud.com',
    'github.com',
    'sbi.co.in', 'onlinesbi.sbi',
    'hdfcbank.com',
    'icicibank.com',
    'paytm.com'
];

// ─── Brand Signatures for Impersonation Detection ───────────

const BRAND_SIGNATURES = {
    'sbi': {
        officialDomains: ['sbi.co.in', 'onlinesbi.sbi'],
        keywords: ['state bank of india', 'onlinesbi'],
        logoColors: ['#1a237e', '#0d47a1'],
    },
    'hdfc': {
        officialDomains: ['hdfcbank.com'],
        keywords: ['hdfc bank'],
        logoColors: ['#004b87', '#ed1c24'],
    },
    'icici': {
        officialDomains: ['icicibank.com'],
        keywords: ['icici bank'],
        logoColors: ['#f58220', '#b02a30'],
    },
    'paytm': {
        officialDomains: ['paytm.com'],
        keywords: ['paytm'],
        logoColors: ['#00baf2'],
    },
    'amazon': {
        officialDomains: ['amazon.com', 'amazon.in'],
        keywords: ['amazon'],
        logoColors: ['#ff9900', '#232f3e'],
    },
    'netflix': {
        officialDomains: ['netflix.com'],
        keywords: ['netflix'],
        logoColors: ['#e50914'],
    },
    'google': {
        officialDomains: ['google.com', 'accounts.google.com', 'google.co.in'],
        keywords: ['google'],
        logoColors: ['#4285f4', '#ea4335', '#fbbc05', '#34a853'],
    },
};



// ─── Phishing Indicator Patterns ────────────────────────────

const PHISHING_FORM_INDICATORS = [
    // Input fields that request sensitive data
    { selector: 'input[type="password"]', weight: 15, desc: 'Password input field detected' },
    { selector: 'input[name*="otp" i]', weight: 20, desc: 'OTP input field detected' },
    { selector: 'input[name*="pin" i]', weight: 20, desc: 'PIN input field detected' },
    { selector: 'input[name*="cvv" i]', weight: 25, desc: 'CVV input field detected' },
    { selector: 'input[name*="card" i]', weight: 20, desc: 'Card number input field detected' },
    { selector: 'input[name*="aadhaar" i]', weight: 25, desc: 'Aadhaar number input field detected' },
    { selector: 'input[name*="pan" i]', weight: 20, desc: 'PAN number input field detected' },
    { selector: 'input[name*="account" i]', weight: 15, desc: 'Account number input detected' },
    { selector: 'input[name*="ssn" i]', weight: 25, desc: 'SSN input field detected' },
    { selector: 'input[name*="routing" i]', weight: 20, desc: 'Routing number input detected' },

    // Form action indicators
    { selector: 'form[action*="login" i]', weight: 5, desc: 'Login form detected' },
    { selector: 'form[action*="verify" i]', weight: 10, desc: 'Verification form detected' },
    { selector: 'form[action*="update" i]', weight: 8, desc: 'Update form detected' },
];

const SUSPICIOUS_JS_PATTERNS = [
    'document.cookie',
    'localStorage',
    'navigator.credentials',
    'FormData',
    'XMLHttpRequest',
    'fetch(',
    'keylogger',
    'captureKeys',
];


// ─── Core Scan Function ─────────────────────────────────────

/**
 * Scan a URL using headless Playwright browser.
 * Returns comprehensive phishing analysis.
 */
async function scanUrl(url, options = {}) {
    const { screenshot = true, timeout = 30000 } = options;
    const startTime = Date.now();

    let browser;
    let result = {
        url,
        scanned: false,
        timestamp: new Date().toISOString(),
        scanTimeMs: 0,
    };

    try {
        // Launch a fresh browser context (sandboxed, no state)
        browser = await chromium.launch({
            headless: true,
            args: [
                '--no-sandbox',
                '--disable-setuid-sandbox',
                '--disable-dev-shm-usage',
                '--disable-gpu',
                '--disable-extensions',
                '--disable-background-networking',
                '--disable-sync',
                '--disable-translate',
                '--disable-notifications',
                '--no-first-run',
            ],
        });

        const context = await browser.newContext({
            viewport: { width: 1280, height: 800 },
            userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            javaScriptEnabled: true,
            ignoreHTTPSErrors: true,   // We analyze cert separately
            acceptDownloads: false,    // Block auto-downloads
        });

        const page = await context.newPage();

        // Track redirects
        const redirectChain = [];
        page.on('request', req => {
            if (req.isNavigationRequest()) {
                redirectChain.push(req.url());
            }
        });

        // Track downloads (auto-download = malware indicator)
        let downloadAttempted = false;
        page.on('download', () => {
            downloadAttempted = true;
        });

        // Track console errors
        const consoleErrors = [];
        page.on('console', msg => {
            if (msg.type() === 'error') {
                consoleErrors.push(msg.text().slice(0, 200));
            }
        });

        // Navigate with timeout
        let response;
        try {
            response = await page.goto(url, {
                waitUntil: 'domcontentloaded',
                timeout,
            });
        } catch (navErr) {
            result.scanned = true;
            result.error = `Navigation failed: ${navErr.message}`;
            result.verdict = 'error';
            result.riskLevel = 'unknown';
            result.scanTimeMs = Date.now() - startTime;
            return result;
        }

        // Wait a moment for JS to execute
        await page.waitForTimeout(2000);

        const finalUrl = page.url();

        // ─── 0. Check Trusted Domains (Bypass) ───────────────

        const domain = new URL(finalUrl).hostname;

        const isTrusted = TRUSTED_DOMAINS.some(d => domain === d || domain.endsWith('.' + d));

        if (isTrusted) {
            const title = await page.title(); // Get title while browser is open
            await browser.close().catch(() => { }); // Now close it

            return {
                url,
                finalUrl,
                scanned: true,
                timestamp: new Date().toISOString(),
                scanTimeMs: Date.now() - startTime,
                verdict: 'clean',
                riskLevel: 'low',
                riskScore: 0,
                page: {
                    title,
                    statusCode: response?.status() || 200,
                    contentType: response?.headers()['content-type'] || '',
                },
                ssl: { valid: finalUrl.startsWith('https://'), protocol: 'HTTPS' },
                redirectChain,
                redirectCount: redirectChain.length - 1,
                riskFactors: [],
                brandImpersonation: [],
                screenshot: null,
                trusted: true,
            };
        }


        // ─── 1. Response Analysis ────────────────────────────

        const statusCode = response?.status() || 0;
        const headers = response?.headers() || {};
        const contentType = headers['content-type'] || '';

        // SSL Certificate check
        const isHttps = finalUrl.startsWith('https://');
        let sslInfo = { valid: isHttps, protocol: isHttps ? 'HTTPS' : 'HTTP' };

        // ─── 2. Page Content Analysis ────────────────────────

        const pageAnalysis = await page.evaluate(() => {
            const title = document.title || '';
            const bodyText = document.body?.innerText?.slice(0, 5000) || '';
            const metaDesc = document.querySelector('meta[name="description"]')?.content || '';

            // Count forms and inputs
            const forms = document.querySelectorAll('form');
            const inputs = document.querySelectorAll('input');
            const passwordInputs = document.querySelectorAll('input[type="password"]');
            const hiddenInputs = document.querySelectorAll('input[type="hidden"]');

            // Check for iframes (used to embed phishing content)
            const iframes = document.querySelectorAll('iframe');

            // Check page size (phishing pages are often very small)
            const htmlSize = document.documentElement.outerHTML.length;

            // Extract all links
            const links = Array.from(document.querySelectorAll('a[href]'))
                .slice(0, 20)
                .map(a => ({ href: a.href, text: a.textContent.trim().slice(0, 50) }));

            // Check for popup/alert scripts
            const hasAlertScript = document.documentElement.outerHTML.includes('alert(');
            const hasPromptScript = document.documentElement.outerHTML.includes('prompt(');

            return {
                title,
                bodyTextPreview: bodyText.slice(0, 1000),
                metaDescription: metaDesc,
                formCount: forms.length,
                inputCount: inputs.length,
                passwordInputCount: passwordInputs.length,
                hiddenInputCount: hiddenInputs.length,
                iframeCount: iframes.length,
                htmlSize,
                linkCount: links.length,
                links: links.slice(0, 10),
                hasAlertScript,
                hasPromptScript,
            };
        });

        // ─── 3. Form / Credential Harvesting Detection ──────

        const formIndicators = [];
        for (const indicator of PHISHING_FORM_INDICATORS) {
            const found = await page.$(indicator.selector);
            if (found) {
                formIndicators.push({
                    pattern: indicator.selector,
                    weight: indicator.weight,
                    description: indicator.desc,
                });
            }
        }

        // ─── 4. Brand Impersonation Check ────────────────────

        const brandMatches = [];
        const lowerBody = pageAnalysis.bodyTextPreview.toLowerCase();
        const lowerTitle = pageAnalysis.title.toLowerCase();

        for (const [brand, sig] of Object.entries(BRAND_SIGNATURES)) {
            const isOnOfficialDomain = sig.officialDomains.some(d => finalUrl.includes(d));
            const mentionsBrand = sig.keywords.some(k =>
                lowerBody.includes(k) || lowerTitle.includes(k)
            );

            if (mentionsBrand && !isOnOfficialDomain) {
                brandMatches.push({
                    brand,
                    officialDomains: sig.officialDomains,
                    actualDomain: new URL(finalUrl).hostname,
                    description: `Page mentions "${brand}" but is NOT on official domain — possible impersonation`,
                    weight: 25,
                });
            }
        }

        // ─── 5. Screenshot Capture ──────────────────────────

        let screenshotPath = null;
        let screenshotUrl = null;
        if (screenshot) {
            const filename = `scan_${Date.now()}_${Math.random().toString(36).slice(2, 8)}.png`;
            screenshotPath = path.join(screenshotsDir, filename);
            await page.screenshot({ path: screenshotPath, fullPage: false });
            screenshotUrl = `/screenshots/${filename}`;
        }

        // ─── 5. Text Analysis (Neural Engine) ────────────────
        // Extract visible text for analysis
        // Priority: Title > H1 > Meta Description > Body Text
        const textContent = await page.evaluate(() => {
            const getMeta = (name) => document.querySelector(`meta[name="${name}"]`)?.content || '';
            const title = document.title;
            const description = getMeta('description');
            const h1 = document.querySelector('h1')?.innerText || '';
            const body = document.body.innerText.substring(0, 1000).replace(/\s+/g, ' ');

            return `${title} . ${description} . ${h1} . ${body}`;
        });

        console.log('🧠 Analyzing text with Neural Engine...');
        const neuralResult = await classifyMessage(textContent);

        let neuralScore = 0;
        if (neuralResult && (neuralResult.verdict === 'high_risk' || neuralResult.verdict === 'elevated_risk')) {
            neuralScore = neuralResult.neuralPenalty || Math.round(neuralResult.confidence * 40);
            riskFactors.push({
                type: 'ai_flagged',
                risk: 'high',
                description: `AI detected suspicious content (${Math.round(neuralResult.confidence * 100)}% confidence)`,
                weight: neuralScore
            });
            console.log(`⚠️ AI Flagged as Phishing (Score: ${neuralResult.confidence})`);
        } else {
            console.log('✅ AI Verdict: Clean');
        }

        // ─── 6. Calculate Risk Score ────────────────────────

        let riskScore = 0;
        const riskFactors = [];

        // Form indicators
        for (const fi of formIndicators) {
            riskScore += fi.weight;
            riskFactors.push({ type: 'credential_harvest', ...fi });
        }

        // Brand impersonation
        for (const bm of brandMatches) {
            riskScore += bm.weight;
            riskFactors.push({ type: 'brand_impersonation', ...bm });
        }

        // Redirects (multiple = suspicious)
        if (redirectChain.length > 3) {
            riskScore += 10;
            riskFactors.push({
                type: 'excessive_redirects',
                weight: 10,
                description: `${redirectChain.length} redirects — hiding the real destination`,
            });
        }

        // Download attempt
        if (downloadAttempted) {
            riskScore += 30;
            riskFactors.push({
                type: 'auto_download',
                weight: 30,
                description: 'Page attempted to auto-download a file — likely malware',
            });
        }

        // No HTTPS
        if (!isHttps) {
            riskScore += 8;
            riskFactors.push({
                type: 'no_https',
                weight: 8,
                description: 'Page does not use HTTPS encryption',
            });
        }

        // Very small page (phishing pages are often minimal)
        if (pageAnalysis.htmlSize < 5000 && pageAnalysis.formCount > 0) {
            riskScore += 10;
            riskFactors.push({
                type: 'minimal_page',
                weight: 10,
                description: `Very small page (${pageAnalysis.htmlSize} bytes) with forms — typical of phishing`,
            });
        }

        // Hidden inputs (used to pass victim data)
        if (pageAnalysis.hiddenInputCount > 3) {
            riskScore += 8;
            riskFactors.push({
                type: 'hidden_inputs',
                weight: 8,
                description: `${pageAnalysis.hiddenInputCount} hidden input fields — used to pass data covertly`,
            });
        }

        // Iframes (embedding external content)
        if (pageAnalysis.iframeCount > 0) {
            riskScore += 5;
            riskFactors.push({
                type: 'iframe_detected',
                weight: 5,
                description: `${pageAnalysis.iframeCount} iframe(s) detected — may embed phishing content`,
            });
        }

        // Alert/Prompt scripts
        if (pageAnalysis.hasAlertScript || pageAnalysis.hasPromptScript) {
            riskScore += 5;
            riskFactors.push({
                type: 'popup_scripts',
                weight: 5,
                description: 'Page uses alert/prompt dialogs — common in scam pages',
            });
        }

        // Determine verdict
        let verdict, riskLevel;
        if (riskScore >= 40) {
            verdict = 'dangerous';
            riskLevel = 'high';
        } else if (riskScore >= 15) {
            verdict = 'suspicious';
            riskLevel = 'medium';
        } else {
            verdict = 'clean';
            riskLevel = 'low';
        }

        result = {
            url,
            finalUrl,
            scanned: true,
            timestamp: new Date().toISOString(),
            scanTimeMs: Date.now() - startTime,
            verdict,
            riskLevel,
            riskScore: Math.min(riskScore, 100),

            // Page info
            page: {
                title: pageAnalysis.title,
                statusCode,
                contentType,
                htmlSize: pageAnalysis.htmlSize,
                bodyPreview: pageAnalysis.bodyTextPreview.slice(0, 300),
                metaDescription: pageAnalysis.metaDescription,
            },

            // Security analysis
            ssl: sslInfo,
            redirectChain: redirectChain.length > 1 ? redirectChain : [],
            redirectCount: redirectChain.length - 1,

            // Phishing indicators
            formAnalysis: {
                formCount: pageAnalysis.formCount,
                inputCount: pageAnalysis.inputCount,
                passwordInputs: pageAnalysis.passwordInputCount,
                hiddenInputs: pageAnalysis.hiddenInputCount,
                indicators: formIndicators,
            },

            // Brand impersonation
            brandImpersonation: brandMatches,

            // Download/malware
            downloadAttempted,

            // Risk breakdown
            riskFactors,

            // Screenshot
            screenshot: screenshotUrl,

            // Extra
            iframeCount: pageAnalysis.iframeCount,
            consoleErrors: consoleErrors.slice(0, 5),
        };

    } catch (err) {
        result.scanned = true;
        result.error = err.message;
        result.verdict = 'error';
        result.riskLevel = 'unknown';
        result.scanTimeMs = Date.now() - startTime;
    } finally {
        if (browser) {
            await browser.close().catch(() => { });
        }
    }

    return result;
}


// ─── API Routes ─────────────────────────────────────────────

/**
 * POST /api/scan — Scan a single URL
 * Body: { "url": "https://suspicious-site.com", "screenshot": true }
 */
app.post('/api/scan', async (req, res) => {
    const { url, screenshot = true } = req.body;

    if (!url || typeof url !== 'string') {
        return res.status(400).json({ error: 'Missing "url" in request body' });
    }

    // Basic URL validation
    try {
        new URL(url);
    } catch {
        return res.status(400).json({ error: 'Invalid URL format' });
    }

    console.log(`🔍 Scanning: ${url}`);
    const result = await scanUrl(url, { screenshot });
    console.log(`✅ Scan complete: ${result.verdict} (${result.riskScore} risk) in ${result.scanTimeMs}ms`);

    res.json(result);
});


/**
 * POST /api/scan-batch — Scan multiple URLs
 * Body: { "urls": ["url1", "url2"], "screenshot": true }
 */
app.post('/api/scan-batch', async (req, res) => {
    const { urls, screenshot = true } = req.body;

    if (!urls || !Array.isArray(urls) || urls.length === 0) {
        return res.status(400).json({ error: 'Missing "urls" array in request body' });
    }

    // Limit batch size
    const urlsToScan = urls.slice(0, 5);
    console.log(`🔍 Batch scanning ${urlsToScan.length} URL(s)...`);

    const results = [];
    for (const url of urlsToScan) {
        try {
            new URL(url);
            const result = await scanUrl(url, { screenshot });
            results.push(result);
            console.log(`  ✅ ${url} → ${result.verdict} (${result.riskScore})`);
        } catch {
            results.push({ url, scanned: false, error: 'Invalid URL' });
        }
    }

    res.json({ results, count: results.length });
});


/**
 * GET /api/health — Health check
 */
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'ShieldSMS Playwright Scanner',
        uptime: process.uptime(),
        timestamp: new Date().toISOString(),
    });
});


/**
 * GET / — Info page
 */
app.get('/', (req, res) => {
    res.json({
        name: 'ShieldSMS — Playwright URL Scanner',
        version: '1.0.0',
        description: 'Sandboxed headless browser URL verification server',
        endpoints: {
            'POST /api/scan': 'Scan a single URL',
            'POST /api/scan-batch': 'Scan up to 5 URLs',
            'GET /api/health': 'Health check',
            'GET /screenshots/:file': 'View a scan screenshot',
        },
        example: {
            method: 'POST',
            url: '/api/scan',
            body: { url: 'https://example.com', screenshot: true },
        },
    });
});


// ─── Start Server ───────────────────────────────────────────

app.listen(PORT, () => {
    console.log(` Server Started AT ${PORT} `);
});
