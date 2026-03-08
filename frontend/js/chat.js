// ════════════════════════════════════════════
//   AI ASSISTANT
// ════════════════════════════════════════════
let chatOpen = false;

function toggleChat() {
    chatOpen = !chatOpen;
    const w = document.getElementById('chat-window');
    if (chatOpen) w.classList.add('open');
    else w.classList.remove('open');
}

const SECURITY_KB = {
    ransomware: 'Ransomware is malware that encrypts your files and demands payment. It typically spreads via phishing emails or exploit kits. Key indicators: high entropy (7+), mass file I/O operations, shadow copy deletion. Prevention: regular backups, endpoint protection.',
    entropy: 'Entropy measures randomness in a file (0-8 scale). Normal executables score 4-6. Values above 7 suggest packing or encryption — common in malware to evade signature detection. Compressed/packed malware scores 7.5+.',
    forgetting: 'Catastrophic forgetting occurs when a neural network forgets previously learned patterns while training on new data. In malware detection, a model trained sequentially on new threats loses 63% accuracy (78%→14.9%). GAN replay solves this by generating synthetic past-class samples.',
    gan: 'A GAN (Generative Adversarial Network) has two parts: a Generator that creates synthetic data, and a Discriminator that distinguishes real from fake. In SENTINEL-CL, the GAN generates synthetic malware feature vectors of old classes for replay.',
    trojan: 'Trojans disguise as legitimate software. Indicators: suspicious import tables, unusual API calls (CreateRemoteThread, VirtualAlloc), network connections to unknown IPs. Named after the Trojan Horse — they appear harmless to gain access.',
    api: 'API calls reveal what a program does. High-risk APIs include CreateProcess, VirtualAlloc, WriteProcessMemory (memory injection), RegSetValue (persistence), WSAConnect (network). Malware uses these to perform malicious actions.',
};

async function sendChat() {
    const input = document.getElementById('chat-input');
    const msg = input.value.trim();
    if (!msg) return;
    addChatMsg(msg, 'user');
    input.value = '';
    addTyping();
    await sleep(800 + Math.random() * 600);
    removeTyping();

    const lower = msg.toLowerCase();
    let reply = '';

    if (lower.includes('ransomware')) reply = SECURITY_KB.ransomware;
    else if (lower.includes('entropy')) reply = SECURITY_KB.entropy;
    else if (lower.includes('forget') || lower.includes('continual')) reply = SECURITY_KB.forgetting;
    else if (lower.includes('gan') || lower.includes('replay')) reply = SECURITY_KB.gan;
    else if (lower.includes('trojan')) reply = SECURITY_KB.trojan;
    else if (lower.includes('api')) reply = SECURITY_KB.api;
    else {
        // Try backend chat endpoint first
        try {
            const resp = await fetch('/api/chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: msg })
            });
            if (!resp.ok) throw new Error('Backend error');
            const data = await resp.json();
            reply = data.response || data.reply || 'I can answer questions about malware, entropy, GAN replay, and continual learning.';
        } catch {
            // Fallback to direct Claude API call
            try {
                const resp = await fetch('https://api.anthropic.com/v1/messages', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        model: 'claude-sonnet-4-20250514', max_tokens: 300,
                        system: 'You are an AI malware security analyst for SENTINEL-CL, a continual learning malware classification platform. Answer questions about malware, cybersecurity, entropy, GAN replay, and machine learning. Be concise (2-3 sentences). Use plain text.',
                        messages: [{ role: 'user', content: msg }]
                    })
                });
                const data = await resp.json();
                reply = data.content?.[0]?.text || 'I can answer questions about malware types, entropy, GAN replay, continual learning, and how SENTINEL-CL works. Try asking about ransomware, entropy, or catastrophic forgetting!';
            } catch {
                reply = 'I can help with questions about malware, entropy, GAN replay, continual learning, and cybersecurity. What would you like to know?';
            }
        }
    }

    addChatMsg(reply, 'bot');
}

function sendSuggestion(el) {
    document.getElementById('chat-input').value = el.textContent;
    sendChat();
}

function addChatMsg(text, type) {
    const msgs = document.getElementById('chat-messages');
    const div = document.createElement('div');
    div.className = 'chat-msg ' + type;
    div.textContent = text;
    msgs.appendChild(div);
    msgs.scrollTop = msgs.scrollHeight;
}

function addTyping() {
    const msgs = document.getElementById('chat-messages');
    const div = document.createElement('div');
    div.className = 'chat-msg bot';
    div.id = 'typing-indicator';
    div.innerHTML = '<div class="chat-typing"><span></span><span></span><span></span></div>';
    msgs.appendChild(div);
    msgs.scrollTop = msgs.scrollHeight;
}

function removeTyping() {
    const t = document.getElementById('typing-indicator');
    if (t) t.remove();
}
