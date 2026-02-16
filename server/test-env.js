
import { pipeline, env } from '@huggingface/transformers';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

(async () => {
    // Override console.error to catch internal failures
    const logPath = path.join(__dirname, 'env_validation_error.txt');
    const originalError = console.error;
    console.error = (...args) => {
        const msg = args.map(a => (a instanceof Error ? a.stack : String(a))).join(' ');
        fs.appendFileSync(logPath, msg + '\n');
        originalError.apply(console, args);
    };

    console.log('🧪 Testing standard model (Xenova/distilbert-base-uncased-finetuned-sst-2-english)...');

    // Environment config
    env.allowLocalModels = false;
    env.useBrowserCache = false;

    try {
        const pipe = await pipeline('text-classification', 'Xenova/distilbert-base-uncased-finetuned-sst-2-english', {
            dtype: 'q8', // Try quantized first
        });

        console.log('✅ Pipeline created successfully.');
        const result = await pipe("I love coding!");
        console.log('prediction:', result);
    } catch (err) {
        console.log('❌ Failed:', err.message);
    }
})();
