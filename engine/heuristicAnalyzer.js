/**
 * ShieldSMS — Heuristic Analyzer
 * Pure-function, zero-network-call SMS text analysis engine.
 * Detects common smishing patterns using NLP heuristics.
 */

// ─── Pattern Databases ──────────────────────────────────────────

const URGENCY_PHRASES = [
    'act now', 'act immediately', 'immediate action', 'urgent', 'urgently',
    'expires today', 'expires soon', 'last chance', 'final warning', 'final notice',
    'limited time', 'don\'t delay', 'do not delay', 'time sensitive', 'time-sensitive',
    'within 24 hours', 'within 24hrs', 'within 48 hours', 'account suspended',
    'account will be closed', 'account will be blocked', 'account has been locked',
    'account has been compromised', 'unauthorized activity', 'unauthorized transaction',
    'suspicious activity', 'verify immediately', 'verify now', 'confirm immediately',
    'respond immediately', 'action required', 'required immediately', 'asap',
    'your account is at risk', 'security alert', 'security warning',
    'will be terminated', 'will be deactivated', 'will be suspended',
    'failure to respond', 'if you do not respond', 'consequences',
    'before it\'s too late', 'running out of time', 'deadline',
];

const BRAND_NAMES = [
    'amazon', 'paypal', 'apple', 'google', 'microsoft', 'netflix', 'facebook',
    'instagram', 'whatsapp', 'telegram', 'uber', 'flipkart', 'paytm', 'phonepe',
    'gpay', 'bhim', 'sbi', 'hdfc', 'icici', 'axis', 'kotak', 'pnb',
    'bank of baroda', 'canara bank', 'union bank', 'indusind', 'yes bank',
    'fedex', 'dhl', 'usps', 'royal mail', 'walmart', 'costco', 'target',
    'chase', 'wells fargo', 'citibank', 'bank of america', 'hsbc', 'barclays',
    'visa', 'mastercard', 'american express', 'amex',
];

const LEET_SUBSTITUTIONS = {
    'a': ['@', '4', 'à', 'á', 'â', 'ã', 'ä'],
    'e': ['3', 'è', 'é', 'ê', 'ë', '€'],
    'i': ['1', '!', 'í', 'ì', 'î', 'ï', '|'],
    'o': ['0', 'ò', 'ó', 'ô', 'õ', 'ö'],
    'l': ['1', '|', 'ℓ'],
    's': ['$', '5', 'ś'],
    't': ['7', '+'],
    'g': ['9', '6'],
};

const FINANCIAL_LURE_PHRASES = [
    'you have won', 'you\'ve won', 'congratulations', 'congrats',
    'prize', 'lottery', 'jackpot', 'winner', 'winning', 'claim your',
    'free gift', 'gift card', 'reward', 'rewards', 'bonus', 'cashback',
    'cash back', 'refund of', 'tax refund', 'compensation',
    'credit of', 'credited to',
    'earn money', 'make money', 'investment opportunity', 'guaranteed return',
    'double your money', 'easy money', 'free money',
    'loan approved', 'pre-approved', 'instant loan', 'instant credit',
];

const PII_REQUEST_PHRASES = [
    'enter your otp', 'share otp', 'send otp',
    'enter your pin', 'share your pin', 'atm pin', 'enter pin',
    'enter your password', 'share your password', 'update your password',
    'confirm your password', 'reset your password',
    'social security', 'ssn',
    'credit card number', 'debit card number', 'card number', 'cvv', 'cvc',
    'expiry date', 'expiration date', 'card details', 'bank details',
    'account number', 'account details', 'routing number', 'ifsc',
    'verify your identity', 'confirm your identity', 'identity verification',
    'upload your id', 'send your id', 'kyc', 'know your customer',
    'date of birth', 'mother\'s maiden name',
];

// Context-aware PII patterns — only flag when a REQUEST verb is present
const CONTEXT_PII_PHRASES = [
    { keyword: 'aadhaar', contextRequired: true },
    { keyword: 'aadhar', contextRequired: true },
    { keyword: 'pan card', contextRequired: true },
    { keyword: 'pan number', contextRequired: true },
];

const PII_ACTION_VERBS = [
    'enter', 'share', 'send', 'submit', 'provide', 'update', 'link',
    'verify', 'confirm', 'upload', 'register', 'fill',
];

const THREAT_PHRASES = [
    'legal action', 'lawsuit', 'court', 'arrest', 'arrested',
    'police', 'complaint filed', 'criminal case',
    'penalty', 'fine of', 'charged with', 'prosecution',
    'your account will be', 'permanent ban', 'permanently block',
    'access revoked', 'service terminated', 'account closure',
    'we will report', 'reported to authorities', 'investigation',
    'illegal activity', 'fraud detected on your', 'breach detected',
    'your data has been', 'compromised', 'hacked',
    'disconnected', 'will be disconnected', 'disconnection',
    'will be deleted', 'your account will be deleted',
];

// Word-boundary threat patterns (to avoid matching substrings like "conFIRm")
const THREAT_WORD_PATTERNS = [
    /\bfir\b/i,   // FIR (First Information Report) — not "confirm" or "first"
];

// Scam patterns that need their own detectors
const COURIER_SCAM_PHRASES = [
    'parcel', 'package', 'customs', 'customs fee', 'held at customs',
    'delivery fee', 'shipping fee', 'pay to release', 'parcel will be returned',
    'courier charge', 'customs clearance', 'import duty',
];

const JOB_SCAM_PHRASES = [
    'work from home', 'work-from-home', 'earn daily', 'earn per day',
    'no investment', 'part time job', 'part-time job', 'typing job',
    'daily income', 'daily payment', 'easy income', 'earn rs',
    'earn ₹', 'join telegram', 'join whatsapp', 'limited seats',
    'selected for', 'you are selected',
];

const CALL_TO_ACTION_PHRASES = [
    'click here', 'click the link', 'click below', 'tap here', 'tap the link',
    'open this link', 'visit this link', 'follow this link',
    'call this number', 'call us at', 'call immediately', 'call back',
    'reply with', 'reply yes', 'reply stop', 'send sms to',
    'download now', 'install now', 'update now',
    'fill out the form', 'complete the form', 'fill in your details',
    'log in here', 'login here', 'sign in here',
];


// ─── Detector Functions ──────────────────────────────────────────

/**
 * Detect urgency language patterns
 */
function detectUrgency(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const phrase of URGENCY_PHRASES) {
        if (lower.includes(phrase)) {
            flags.push({
                type: 'urgency',
                severity: 'high',
                weight: 15,
                matched: phrase,
                description: `Creates a false sense of urgency: "${phrase}"`,
            });
        }
    }

    // Excessive exclamation/caps urgency
    const exclamationCount = (text.match(/!/g) || []).length;
    if (exclamationCount >= 3) {
        flags.push({
            type: 'urgency',
            severity: 'medium',
            weight: 8,
            matched: `${exclamationCount} exclamation marks`,
            description: 'Excessive exclamation marks indicate urgency manipulation',
        });
    }

    // ALL CAPS words (more than 3 consecutive caps words)
    const capsWords = text.match(/\b[A-Z]{2,}\b/g) || [];
    if (capsWords.length >= 3) {
        flags.push({
            type: 'urgency',
            severity: 'low',
            weight: 5,
            matched: capsWords.slice(0, 5).join(', '),
            description: 'Excessive use of CAPITAL LETTERS to create urgency',
        });
    }

    return flags;
}

/**
 * Detect brand impersonation via leet-speak / homoglyphs
 */
function detectBrandImpersonation(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const brand of BRAND_NAMES) {
        // Direct mention is not suspicious by itself, but leet-speak variants are
        const leetVariants = generateLeetVariants(brand);
        for (const variant of leetVariants) {
            if (lower.includes(variant) && !lower.includes(brand)) {
                flags.push({
                    type: 'brand_impersonation',
                    severity: 'critical',
                    weight: 25,
                    matched: variant,
                    description: `Possible impersonation of "${brand}" using lookalike characters: "${variant}"`,
                });
                break; // One match per brand is enough
            }
        }
    }

    // Check for brand name + "team" / "support" / "helpdesk" (common impersonation)
    for (const brand of BRAND_NAMES) {
        const impersonationSuffixes = ['-support', '-team', '-helpdesk', '-security', '-alert', '-verify'];
        for (const suffix of impersonationSuffixes) {
            if (lower.includes(brand + suffix)) {
                flags.push({
                    type: 'brand_impersonation',
                    severity: 'medium',
                    weight: 10,
                    matched: brand + suffix,
                    description: `Suspicious sender name pattern: "${brand + suffix}" — legitimate companies rarely use this format`,
                });
            }
        }
    }

    return flags;
}

/**
 * Generate a limited set of leet-speak variants for a brand name
 */
function generateLeetVariants(brand) {
    const variants = new Set();
    const chars = brand.split('');

    // Generate single-character substitutions
    for (let i = 0; i < chars.length; i++) {
        const ch = chars[i].toLowerCase();
        if (LEET_SUBSTITUTIONS[ch]) {
            for (const sub of LEET_SUBSTITUTIONS[ch]) {
                const variant = chars.slice(0, i).join('') + sub + chars.slice(i + 1).join('');
                variants.add(variant.toLowerCase());
            }
        }
    }

    return [...variants];
}

/**
 * Detect suspicious syntax and formatting
 */
function detectSuspiciousSyntax(text) {
    const flags = [];

    // Mixed scripts (Latin + Cyrillic / Greek for homograph attacks)
    const hasCyrillic = /[\u0400-\u04FF]/.test(text);
    const hasLatin = /[a-zA-Z]/.test(text);
    if (hasCyrillic && hasLatin) {
        flags.push({
            type: 'suspicious_syntax',
            severity: 'critical',
            weight: 20,
            matched: 'Mixed Latin + Cyrillic characters',
            description: 'Message uses mixed character scripts — a technique used to bypass spam filters',
        });
    }

    // Unusual Unicode characters (zero-width, RTL override, etc.)
    const invisibleChars = text.match(/[\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFEFF]/g) || [];
    if (invisibleChars.length > 0) {
        flags.push({
            type: 'suspicious_syntax',
            severity: 'high',
            weight: 15,
            matched: `${invisibleChars.length} invisible Unicode characters`,
            description: 'Hidden characters detected — used to obfuscate message content',
        });
    }

    // Excessive special characters
    const specialCharRatio = (text.match(/[^a-zA-Z0-9\s.,!?'"()-]/g) || []).length / Math.max(text.length, 1);
    if (specialCharRatio > 0.15 && text.length > 20) {
        flags.push({
            type: 'suspicious_syntax',
            severity: 'medium',
            weight: 8,
            matched: `${Math.round(specialCharRatio * 100)}% special characters`,
            description: 'Unusually high ratio of special characters in message',
        });
    }

    // Poor grammar indicators (multiple spaces, no proper punctuation in long messages)
    const doubleSpaces = (text.match(/  +/g) || []).length;
    if (doubleSpaces >= 3) {
        flags.push({
            type: 'suspicious_syntax',
            severity: 'low',
            weight: 3,
            matched: `${doubleSpaces} double-space sequences`,
            description: 'Unusual spacing patterns suggest auto-generated or template-based message',
        });
    }

    return flags;
}

/**
 * Detect financial lure patterns
 */
function detectFinancialLure(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const phrase of FINANCIAL_LURE_PHRASES) {
        if (lower.includes(phrase)) {
            flags.push({
                type: 'financial_lure',
                severity: 'high',
                weight: 12,
                matched: phrase,
                description: `Financial lure detected: "${phrase}" — commonly used in fraud messages`,
            });
        }
    }

    // Detect monetary amounts with currency symbols (common in phishing)
    const moneyPattern = /(?:rs\.?|₹|\$|£|€|usd|inr)\s*[\d,]+(?:\.\d{2})?/gi;
    const moneyMatches = text.match(moneyPattern);
    if (moneyMatches && moneyMatches.length > 0) {
        // Only flag if combined with other suspicious patterns
        const hasLure = FINANCIAL_LURE_PHRASES.some(p => lower.includes(p));
        const hasUrgency = URGENCY_PHRASES.some(p => lower.includes(p));
        if (hasLure || hasUrgency) {
            flags.push({
                type: 'financial_lure',
                severity: 'medium',
                weight: 8,
                matched: moneyMatches[0],
                description: `Monetary amount "${moneyMatches[0]}" combined with pressure tactics`,
            });
        }
    }

    return flags;
}

/**
 * Detect requests for personal/sensitive information
 */
function detectPiiRequest(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const phrase of PII_REQUEST_PHRASES) {
        if (lower.includes(phrase)) {
            flags.push({
                type: 'pii_request',
                severity: 'critical',
                weight: 20,
                matched: phrase,
                description: `Requests sensitive information: "${phrase}" — legitimate companies never ask for this via SMS`,
            });
        }
    }

    // Context-aware PII detection (e.g., "aadhaar" only flagged if combined with action verbs)
    for (const { keyword } of CONTEXT_PII_PHRASES) {
        if (lower.includes(keyword)) {
            const hasActionVerb = PII_ACTION_VERBS.some(verb => lower.includes(verb));
            if (hasActionVerb) {
                flags.push({
                    type: 'pii_request',
                    severity: 'critical',
                    weight: 20,
                    matched: keyword,
                    description: `Requests sensitive information: "${keyword}" — legitimate companies never ask for this via SMS`,
                });
            }
        }
    }

    // Detect numeric patterns that look like they're asking to share codes
    const otpPattern = /\b\d{4,8}\b/g;
    const otpMatches = text.match(otpPattern);
    if (otpMatches && lower.includes('share') || lower.includes('send') || lower.includes('reply')) {
        // Check if the message mentions sharing a code
        const sharingCode = /(?:share|send|reply|forward)\s+(?:this|the|your)?\s*(?:code|otp|pin|number)/i.test(text);
        if (sharingCode) {
            flags.push({
                type: 'pii_request',
                severity: 'critical',
                weight: 22,
                matched: 'Request to share a code/OTP',
                description: 'Asks you to share a verification code — this is always a scam',
            });
        }
    }

    return flags;
}

/**
 * Detect threatening language
 */
function detectThreats(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const phrase of THREAT_PHRASES) {
        if (lower.includes(phrase)) {
            flags.push({
                type: 'threat',
                severity: 'high',
                weight: 14,
                matched: phrase,
                description: `Uses intimidation: "${phrase}" — designed to scare you into acting hastily`,
            });
        }
    }

    // Word-boundary threat patterns (avoids matching substrings)
    for (const pattern of THREAT_WORD_PATTERNS) {
        if (pattern.test(text)) {
            const matched = text.match(pattern)?.[0] || 'FIR';
            flags.push({
                type: 'threat',
                severity: 'high',
                weight: 14,
                matched: matched,
                description: `Uses intimidation: "${matched}" — designed to scare you into acting hastily`,
            });
        }
    }

    return flags;
}

/**
 * Detect courier/customs scam patterns
 */
function detectCourierScam(text) {
    const lower = text.toLowerCase();
    const flags = [];
    let matches = 0;

    for (const phrase of COURIER_SCAM_PHRASES) {
        if (lower.includes(phrase)) matches++;
    }

    // Need at least 2 courier-related phrases + a URL to flag as scam
    const hasUrl = /https?:\/\/[^\s]+/i.test(text);
    if (matches >= 2 && hasUrl) {
        flags.push({
            type: 'courier_scam',
            severity: 'high',
            weight: 18,
            matched: `${matches} courier scam indicators + URL`,
            description: 'Fake courier/customs fee scam — legitimate courier companies never ask for payment via SMS links',
        });
    } else if (matches >= 2) {
        flags.push({
            type: 'courier_scam',
            severity: 'medium',
            weight: 10,
            matched: `${matches} courier scam indicators`,
            description: 'Message uses courier/customs language common in delivery scams',
        });
    }

    return flags;
}

/**
 * Detect job scam patterns
 */
function detectJobScam(text) {
    const lower = text.toLowerCase();
    const flags = [];
    let matches = 0;

    for (const phrase of JOB_SCAM_PHRASES) {
        if (lower.includes(phrase)) matches++;
    }

    if (matches >= 2) {
        flags.push({
            type: 'job_scam',
            severity: 'high',
            weight: 20,
            matched: `${matches} job scam indicators`,
            description: 'Fake job/income scam — legitimate employers never recruit via SMS with unrealistic pay promises',
        });
    } else if (matches === 1) {
        flags.push({
            type: 'job_scam',
            severity: 'medium',
            weight: 8,
            matched: `job scam indicator`,
            description: 'Suspicious job-related language — be cautious of unrealistic job offers',
        });
    }

    return flags;
}

/**
 * Detect suspicious call-to-action patterns
 */
function detectCallToAction(text) {
    const lower = text.toLowerCase();
    const flags = [];

    for (const phrase of CALL_TO_ACTION_PHRASES) {
        if (lower.includes(phrase)) {
            flags.push({
                type: 'call_to_action',
                severity: 'medium',
                weight: 6,
                matched: phrase,
                description: `Directive call to action: "${phrase}"`,
            });
        }
    }

    return flags;
}

/**
 * Detect message shortness combined with a link (common smishing pattern)
 */
function detectShortMessageWithLink(text) {
    const flags = [];
    const urlPattern = /https?:\/\/[^\s]+/gi;
    const urls = text.match(urlPattern);
    const wordCount = text.split(/\s+/).length;

    if (urls && urls.length > 0 && wordCount < 15) {
        flags.push({
            type: 'suspicious_format',
            severity: 'medium',
            weight: 7,
            matched: `${wordCount} words + link`,
            description: 'Very short message containing a link — a common smishing pattern',
        });
    }

    // Multiple links in a single SMS
    if (urls && urls.length > 1) {
        flags.push({
            type: 'suspicious_format',
            severity: 'medium',
            weight: 8,
            matched: `${urls.length} links`,
            description: 'Multiple links in a single SMS — unusual for legitimate messages',
        });
    }

    return flags;
}


// ─── Main Export ──────────────────────────────────────────────

/**
 * Analyze an SMS message body using all heuristic detectors.
 * @param {string} messageBody - The raw SMS text
 * @returns {{ flags: Array, totalPenalty: number, detectorResults: Object }}
 */
export function analyzeMessage(messageBody) {
    if (!messageBody || typeof messageBody !== 'string') {
        return { flags: [], totalPenalty: 0, detectorResults: {} };
    }

    const text = messageBody.trim();

    const detectorResults = {
        urgency: detectUrgency(text),
        brandImpersonation: detectBrandImpersonation(text),
        suspiciousSyntax: detectSuspiciousSyntax(text),
        financialLure: detectFinancialLure(text),
        piiRequest: detectPiiRequest(text),
        threats: detectThreats(text),
        callToAction: detectCallToAction(text),
        suspiciousFormat: detectShortMessageWithLink(text),
        courierScam: detectCourierScam(text),
        jobScam: detectJobScam(text),
    };

    const allFlags = Object.values(detectorResults).flat();

    // Cap individual detector contribution to avoid a single category dominating
    const categoryPenalties = {};
    for (const flag of allFlags) {
        if (!categoryPenalties[flag.type]) categoryPenalties[flag.type] = 0;
        categoryPenalties[flag.type] += flag.weight;
    }

    // Cap each category at max 30 points
    let totalPenalty = 0;
    for (const [category, penalty] of Object.entries(categoryPenalties)) {
        totalPenalty += Math.min(penalty, 30);
    }

    return {
        flags: allFlags,
        totalPenalty: Math.min(totalPenalty, 100),
        detectorResults,
    };
}

export { BRAND_NAMES, URGENCY_PHRASES, FINANCIAL_LURE_PHRASES, PII_REQUEST_PHRASES, THREAT_PHRASES };
