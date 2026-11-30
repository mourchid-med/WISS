// 1. Variable globale pour stocker l'historique des échanges
let chatHistory = [];

function toggleAssistant() {
    document.getElementById('assistant-panel').classList.toggle('open');
}

function escapeHtml(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function sendQuestion() {
    const input = document.getElementById('chat-input');
    const question = input.value.trim();
    if (!question) return;

    const chatBox = document.getElementById('chat-box');
    chatBox.innerHTML += `<div class="chat-msg user">${escapeHtml(question)}</div>`;
    input.value = '';
    chatBox.scrollTop = chatBox.scrollHeight;

    // 2. Envoi de la question ET de l'historique au serveur
    fetch('/api/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
            question: question,
            history: chatHistory // Transmission de l'historique
        })
    })
    .then(r => r.json())
    .then(data => {
        // Compatibilité avec les différentes clés possibles du backend
        const botReply = data.answer || data.reply || data.response || data.message || "Pas de réponse.";
        
        chatBox.innerHTML += `<div class="chat-msg bot">${escapeHtml(botReply)}</div>`;
        chatBox.scrollTop = chatBox.scrollHeight;

        // 3. Mise à jour de l'historique local
        chatHistory.push({ role: 'user', content: question });
        chatHistory.push({ role: 'assistant', content: botReply });

        // Garder uniquement les 6 derniers messages (3 allers-retours) pour ne pas alourdir le prompt
        if (chatHistory.length > 6) {
            chatHistory = chatHistory.slice(-6);
        }
    })
    .catch(() => {
        chatBox.innerHTML += `<div class="chat-msg error-msg">Erreur lors de la communication avec le serveur.</div>`;
        chatBox.scrollTop = chatBox.scrollHeight;
    });
}