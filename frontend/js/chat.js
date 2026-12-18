// Context-aware AI Security Assistant drawer (all calls routed through /api/chat).

window.chatConversationId = null;
window.chatAttachedScanId = null;

function toggleChat() {
    document.getElementById('chat-window').classList.toggle('open');
}

function toggleAttachCurrentScan() {
    if (window.chatAttachedScanId) {
        window.chatAttachedScanId = null;
        document.getElementById('chat-context-label').textContent = 'No scan attached';
        document.getElementById('chat-attach-btn').textContent = 'Attach Scan';
    } else if (window.currentScanId) {
        window.chatAttachedScanId = window.currentScanId;
        document.getElementById('chat-context-label').textContent = `Attached: Scan #${window.currentScanId}`;
        document.getElementById('chat-attach-btn').textContent = 'Detach Scan';
    } else {
        alert('Analyze or select a scan first to attach its stored evidence.');
    }
}

function appendChatMessage(text, role, metaText = '') {
    const box = document.getElementById('chat-messages');
    const div = document.createElement('div');
    div.className = 'chat-msg ' + role;
    div.textContent = text;
    if (metaText) {
        const meta = document.createElement('div');
        meta.className = 'mono';
        meta.style.fontSize = '0.62rem';
        meta.style.opacity = '0.7';
        meta.style.marginTop = '4px';
        meta.textContent = metaText;
        div.appendChild(meta);
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
}

async function sendChat() {
    const inp = document.getElementById('chat-input');
    const msg = inp.value.trim();
    if (!msg) return;
    inp.value = '';
    appendChatMessage(msg, 'user');

    try {
        const res = await SentinelAPI.request('/api/chat', {
            method: 'POST',
            body: JSON.stringify({
                message: msg,
                conversation_id: window.chatConversationId,
                scan_id: window.chatAttachedScanId,
            }),
        });
        window.chatConversationId = res.conversation_id;
        appendChatMessage(res.response, 'bot', `provider: ${res.provider}`);
    } catch (err) {
        appendChatMessage(`Error: ${err.message}`, 'bot');
    }
}
