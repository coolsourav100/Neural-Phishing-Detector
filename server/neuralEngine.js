
import { pipeline, env } from '@xenova/transformers';

// Configure for Node.js execution
env.allowLocalModels = false;
env.useBrowserCache = false;

let classifier = null;
let modelLoadPromise = null;

const MODEL_ID = 'coolsourav100/sms_fraud_model';

/**
 * Enhanced Neural Phishing Detector (Node.js version)
 * Reuses the same DistilBERT model from the client-side engine.
 */
export async function loadNeuralEngine() {
    if (classifier) return classifier;
    if (modelLoadPromise) return modelLoadPromise;

    console.log('🧠 Loading Neural Engine (DistilBERT)...');

    modelLoadPromise = (async () => {
        try {
            classifier = await pipeline('text-classification', MODEL_ID, {
                quantized: true, // Use INT8 quantization for speed
            });
            console.log('✅ Neural Engine loaded successfully.');
            return classifier;
        } catch (err) {
            console.error('❌ Failed to load Neural Engine:', err);
            throw err;
        }
    })();

    return modelLoadPromise;
}

/**
 * Classify text using the neural model
 * @param {string} text - Text to analyze (e.g., page title + description)
 * @returns {Promise<Object>} Classification result
 */
export async function classifyText(text) {
    if (!text || text.trim().length === 0) return null;

    try {
        const pipe = await loadNeuralEngine();

        // Truncate text to avoid token limits (512 tokens max for DistilBERT)
        // ~2000 chars is a safe upper bound
        const truncatedText = text.substring(0, 2000);

        const result = await pipe(truncatedText);
        // Result format: [{ label: 'LABEL_1', score: 0.99 }]
        // As per client config: LABEL_1 = Fraud, LABEL_0 = Legitimate

        const prediction = result[0];
        const isFraud = prediction.label === 'LABEL_1' || prediction.label === 'spam';
        const score = prediction.score;

        return {
            verdict: isFraud ? 'phishing' : 'clean',
            confidence: score,
            riskScore: isFraud ? Math.round(score * 100) : 0,
            label: prediction.label
        };
    } catch (err) {
        console.error('Neural inference failed:', err);
        return null;
    }
}
