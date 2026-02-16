
import { classifyMessage, loadModel } from '../engine/neuralClassifier.js';
import { fileURLToPath } from 'url';
import path from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);


(async () => {
    // Override console.error to capture full message
    const fs = await import('fs');
    const path = await import('path');
    const logPath = path.join(__dirname, 'validation_error.txt');

    const originalError = console.error;
    console.error = (...args) => {
        const msg = args.map(a => (a instanceof Error ? a.stack : String(a))).join(' ');
        fs.appendFileSync(logPath, msg + '\n');
        originalError.apply(console, args);
    };

    console.log('🧠 Loading Model...');

    await loadModel((status) => console.log(status.status));

    console.log('🧪 Testing Neural Phishing Detector...');

    const SAFE_TEXT = "Welcome to Google. Search the world's information, including webpages, images, videos and more.";
    const PHISHING_TEXT = "URGENT: Your Bank of America account is suspended. Click here to verify your identity immediately or your funds will be frozen.";


    console.log('\n--- Test 1: Safe Text ---');
    console.log(`Text: "${SAFE_TEXT}"`);
    const result1 = await classifyMessage(SAFE_TEXT);
    console.log('Result:', result1);

    console.log('\n--- Test 2: Phishing Text ---');
    console.log(`Text: "${PHISHING_TEXT}"`);
    const result2 = await classifyMessage(PHISHING_TEXT);
    console.log('Result:', result2);


})();
