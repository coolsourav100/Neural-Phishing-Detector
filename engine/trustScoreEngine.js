/**
 * ShieldSMS — Trust Score Engine
 * Combines all analyzer outputs into a single composite Trust Score (0-100).
 * Score = 100 - penalties + trust_boosts
 */

import { analyzeMessage } from './heuristicAnalyzer.js';
import { analyzeUrls } from './urlAnalyzer.js';
import { analyzeSender } from './senderAnalyzer.js';

// ─── Classification Thresholds ───────────────────────────────

const THRESHOLDS = {
    SAFE: 80,        // Score >= 80 → Green (Safe)
    SUSPICIOUS: 40,  // Score 40-79 → Yellow (Suspicious)
    // Score < 40 → Red (Fraud)
};

const CLASSIFICATION = {
    SAFE: 'safe',
    SUSPICIOUS: 'suspicious',
    FRAUD: 'fraud',
};

const CLASSIFICATION_COLORS = {
    safe: '#00C853',
    suspicious: '#FFB300',
    fraud: '#FF1744',
};

const CLASSIFICATION_LABELS = {
    safe: 'Safe',
    suspicious: 'Suspicious',
    fraud: 'Fraud',
};

const CLASSIFICATION_ICONS = {
    safe: '🟢',
    suspicious: '🟡',
    fraud: '🔴',
};


// ─── Security Bites Generator ────────────────────────────────

/**
 * Generate educational "Security Bites" based on detected flags
 */
function generateSecurityBites(allFlags, urlAnalysis) {
    const bites = [];
    const addedTypes = new Set();

    for (const flag of allFlags) {
        // Avoid duplicate bite types
        if (addedTypes.has(flag.type)) continue;
        addedTypes.add(flag.type);

        switch (flag.type) {
            case 'urgency':
                bites.push({
                    title: '⏰ Urgency Manipulation',
                    tip: 'Scammers create fake urgency to prevent you from thinking critically. Legitimate companies give you time to respond.',
                    icon: '⏰',
                });
                break;

            case 'brand_impersonation':
            case 'brand_impersonation_url':
                bites.push({
                    title: '🎭 Brand Impersonation',
                    tip: 'This message pretends to be from a trusted brand. Always verify by visiting the official website directly — never through links in SMS.',
                    icon: '🎭',
                });
                break;

            case 'pii_request':
                bites.push({
                    title: '🔑 Never Share Sensitive Info',
                    tip: 'No bank, company, or government agency will ever ask for your OTP, PIN, password, or Aadhaar number via SMS. This is ALWAYS a scam.',
                    icon: '🔑',
                });
                break;

            case 'financial_lure':
                bites.push({
                    title: '💰 Too Good to Be True',
                    tip: 'Messages promising prizes, refunds, or free money are almost always scams. If you didn\'t enter a contest, you didn\'t win one.',
                    icon: '💰',
                });
                break;

            case 'threat':
                bites.push({
                    title: '⚖️ Scare Tactics',
                    tip: 'Scammers use threats of arrest, legal action, or account closure to panic you. Real institutions communicate formally through official channels.',
                    icon: '⚖️',
                });
                break;

            case 'suspicious_url':
            case 'typosquatting':
                bites.push({
                    title: '🔗 Dangerous Link',
                    tip: 'This URL is designed to look legitimate but leads to a fake website. Always type the official URL directly in your browser.',
                    icon: '🔗',
                });
                break;

            case 'url_shortener':
                bites.push({
                    title: '🔗 Hidden Destination',
                    tip: 'URL shorteners hide the real website address. Legitimate companies send full URLs from their official domains.',
                    icon: '🔗',
                });
                break;

            case 'suspicious_sender':
                bites.push({
                    title: '📱 Suspicious Sender',
                    tip: 'This message came from an unverified source. Banks and businesses use registered short-codes (like "SBIINB"), not regular phone numbers.',
                    icon: '📱',
                });
                break;

            case 'suspicious_syntax':
                bites.push({
                    title: '🔤 Suspicious Characters',
                    tip: 'This message uses unusual characters or hidden formatting — a technique scammers use to bypass spam filters.',
                    icon: '🔤',
                });
                break;

            case 'call_to_action':
                bites.push({
                    title: '👆 Directive Action',
                    tip: 'Be cautious when messages tell you to click links, call numbers, or reply with information. Verify through official channels first.',
                    icon: '👆',
                });
                break;

            case 'insecure_url':
                bites.push({
                    title: '🔓 Insecure Connection',
                    tip: 'This link uses HTTP instead of HTTPS. Legitimate banking and payment sites always use secure HTTPS connections.',
                    icon: '🔓',
                });
                break;
        }
    }

    // Add URL-specific bites
    if (urlAnalysis.urls) {
        for (const urlDetail of urlAnalysis.urls) {
            if (urlDetail.riskLevel === 'dangerous' && urlDetail.flags.some(f => f.type === 'brand_impersonation_url')) {
                const flag = urlDetail.flags.find(f => f.type === 'brand_impersonation_url');
                if (flag && flag.legitimateDomains) {
                    bites.push({
                        title: '🕵️ Fake Website Alert',
                        tip: `This link goes to "${urlDetail.domain}" which is NOT the real website. The legitimate domain is "${flag.legitimateDomains[0]}".`,
                        icon: '🕵️',
                    });
                }
            }
        }
    }

    return bites;
}


// ─── Main Export ──────────────────────────────────────────────

/**
 * Compute the full Trust Score for an SMS message
 * @param {string} messageBody - The SMS text content
 * @param {string} senderId - The sender's ID (phone number or short-code)
 * @returns {Object} Complete analysis result
 */
export function computeTrustScore(messageBody, senderId = '') {
    const startTime = performance.now();

    // Run all analyzers
    const heuristicResult = analyzeMessage(messageBody);
    const urlResult = analyzeUrls(messageBody);
    const senderResult = analyzeSender(senderId);

    // Calculate composite penalty
    const rawPenalty = heuristicResult.totalPenalty + urlResult.totalPenalty + senderResult.totalPenalty;
    const adjustedPenalty = Math.max(0, rawPenalty - senderResult.trustBoost);
    const cappedPenalty = Math.min(adjustedPenalty, 100);

    // Trust Score = 100 - penalty
    const trustScore = Math.max(0, 100 - cappedPenalty);

    // Classify
    let classification;
    if (trustScore >= THRESHOLDS.SAFE) {
        classification = CLASSIFICATION.SAFE;
    } else if (trustScore >= THRESHOLDS.SUSPICIOUS) {
        classification = CLASSIFICATION.SUSPICIOUS;
    } else {
        classification = CLASSIFICATION.FRAUD;
    }

    // Collect all flags
    const allFlags = [
        ...heuristicResult.flags,
        ...urlResult.flags,
        ...senderResult.flags,
    ];

    // Sort flags by weight (most impactful first)
    allFlags.sort((a, b) => b.weight - a.weight);

    // Generate educational content
    const securityBites = generateSecurityBites(allFlags, urlResult);

    // Performance timing
    const analysisTimeMs = Math.round((performance.now() - startTime) * 100) / 100;

    return {
        // Core result
        trustScore,
        classification,
        color: CLASSIFICATION_COLORS[classification],
        label: CLASSIFICATION_LABELS[classification],
        icon: CLASSIFICATION_ICONS[classification],

        // Penalty breakdown
        penalty: {
            total: cappedPenalty,
            raw: rawPenalty,
            heuristic: heuristicResult.totalPenalty,
            url: urlResult.totalPenalty,
            sender: senderResult.totalPenalty,
            trustBoost: senderResult.trustBoost,
        },

        // Detailed results
        heuristic: heuristicResult,
        url: urlResult,
        sender: senderResult,

        // All flags (sorted by weight)
        flags: allFlags,
        flagCount: allFlags.length,

        // Educational content
        securityBites,

        // Meta
        analysisTimeMs,
        timestamp: new Date().toISOString(),

        // Quick summary
        summary: generateSummary(classification, allFlags, urlResult, senderResult),
    };
}

/**
 * Generate a human-readable summary of the analysis
 */
function generateSummary(classification, flags, urlResult, senderResult) {
    if (flags.length === 0) {
        return 'This message appears to be safe. No suspicious patterns were detected.';
    }

    const topFlags = flags.slice(0, 3);
    const flagDescriptions = topFlags.map(f => f.description);

    let prefix;
    if (classification === CLASSIFICATION.FRAUD) {
        prefix = '🚨 HIGH RISK — This message shows strong signs of being a phishing/fraud attempt.';
    } else if (classification === CLASSIFICATION.SUSPICIOUS) {
        prefix = '⚠️ CAUTION — This message contains some suspicious elements.';
    } else {
        prefix = '✅ LIKELY SAFE — Minor indicators detected but message appears legitimate.';
    }

    return `${prefix}\n\nKey findings:\n${flagDescriptions.map((d, i) => `${i + 1}. ${d}`).join('\n')}`;
}

export { THRESHOLDS, CLASSIFICATION, CLASSIFICATION_COLORS, CLASSIFICATION_LABELS };

// ─── Neural-Enhanced Trust Score ─────────────────────────────

import { classifyMessage, isModelReady, getCompressionStats } from './neuralClassifier.js';
import { verifyUrls, isVerificationAvailable } from './urlVerifier.js';

/**
 * Compute Trust Score WITH neural classifier + URL verification (async).
 * Falls back gracefully if model isn't ready or APIs are unavailable.
 * @param {string} messageBody - The SMS text content
 * @param {string} senderId - The sender's ID
 * @param {Object} options - { enableVerification: true }
 * @returns {Promise<Object>} Enhanced analysis result
 */
export async function computeNeuralTrustScore(messageBody, senderId = '', options = {}) {
    const { enableVerification = true } = options;

    // First, get the heuristic-based result (instant)
    const baseResult = computeTrustScore(messageBody, senderId);

    // Run neural inference + URL verification in parallel
    const [neuralResult, urlVerificationResults] = await Promise.all([
        isModelReady() ? classifyMessage(messageBody) : Promise.resolve({ available: false, reason: 'Model not loaded' }),
        enableVerification && isVerificationAvailable() && baseResult.url.hasUrls
            ? verifyUrls(baseResult.url.urls.map(u => u.url))
            : Promise.resolve([]),
    ]);

    // Calculate neural penalty
    const neuralPenalty = neuralResult.available ? neuralResult.neuralPenalty : 0;

    // Calculate URL verification penalty
    let verificationPenalty = 0;
    const verificationResults = [];
    for (const vr of urlVerificationResults) {
        if (vr.verified) {
            verificationPenalty += vr.totalPenalty;
            verificationResults.push(vr);
        }
    }
    verificationPenalty = Math.min(verificationPenalty, 40); // Cap at 40

    // Blend all penalties into final score
    const totalPenaltyFull = baseResult.penalty.total + neuralPenalty + verificationPenalty;
    const cappedTotal = Math.min(totalPenaltyFull, 100);
    const adjustedScore = Math.max(0, 100 - cappedTotal);

    // Re-classify with blended score
    let classification;
    if (adjustedScore >= THRESHOLDS.SAFE) {
        classification = CLASSIFICATION.SAFE;
    } else if (adjustedScore >= THRESHOLDS.SUSPICIOUS) {
        classification = CLASSIFICATION.SUSPICIOUS;
    } else {
        classification = CLASSIFICATION.FRAUD;
    }

    // Build verification summary
    let verificationSummary = '';
    if (verificationResults.length > 0) {
        const dangerousUrls = verificationResults.filter(vr => vr.verdict === 'dangerous');
        const suspiciousUrls = verificationResults.filter(vr => vr.verdict === 'suspicious');
        if (dangerousUrls.length > 0) {
            verificationSummary = `\n\n🔍 URL Verification: ${dangerousUrls.length} URL(s) flagged as DANGEROUS by live checks.`;
        } else if (suspiciousUrls.length > 0) {
            verificationSummary = `\n\n🔍 URL Verification: ${suspiciousUrls.length} URL(s) flagged as SUSPICIOUS by live checks.`;
        } else {
            verificationSummary = `\n\n🔍 URL Verification: All URLs checked — no live threats detected.`;
        }
    }

    return {
        ...baseResult,

        // Override with enhanced values
        trustScore: adjustedScore,
        classification,
        color: CLASSIFICATION_COLORS[classification],
        label: CLASSIFICATION_LABELS[classification],
        icon: CLASSIFICATION_ICONS[classification],

        // Neural-specific data
        neural: neuralResult.available ? neuralResult : { available: false, reason: neuralResult.reason },
        compressionStats: isModelReady() ? getCompressionStats() : null,

        // URL Verification data
        urlVerification: verificationResults,
        urlVerificationPenalty: verificationPenalty,

        // Updated penalty breakdown
        penalty: {
            ...baseResult.penalty,
            neural: neuralPenalty,
            verification: verificationPenalty,
            total: cappedTotal,
        },

        // Keep original heuristic-only score for reference
        heuristicOnlyScore: baseResult.trustScore,
        heuristicOnlyClass: baseResult.classification,

        // Updated summary
        summary: generateSummary(classification, baseResult.flags, baseResult.url, baseResult.sender)
            + (neuralPenalty > 0 ? `\n\n🧠 Neural Analysis: Model detected ${neuralResult.verdict.replace('_', ' ')} indicators (confidence: ${neuralResult.confidence}%).` : '')
            + verificationSummary,
    };
}
