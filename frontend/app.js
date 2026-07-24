const API_BASE = 'http://localhost:8000/api';

document.addEventListener('DOMContentLoaded', () => {
    const chatMessages = document.getElementById('chat-messages');
    const chatForm = document.getElementById('chat-form');
    const userInput = document.getElementById('user-input');
    const apiStatus = document.getElementById('api-status');
    const traceStepsList = document.getElementById('trace-steps-list');
    const activeEntityDisplay = document.getElementById('active-entity-display');
    const statConfidence = document.getElementById('stat-confidence');
    const statLatency = document.getElementById('stat-latency');
    const statTokens = document.getElementById('stat-tokens');
    const sourcesList = document.getElementById('sources-list');
    const btnReset = document.getElementById('btn-reset');
    const btnEval = document.getElementById('btn-eval');
    const evalModal = document.getElementById('eval-modal');
    const evalScore = document.getElementById('eval-score');
    const evalDetails = document.getElementById('eval-details');

    // 1. Health Check Backend API
    async function checkHealth() {
        try {
            const res = await fetch(`${API_BASE}/health`);
            if (res.ok) {
                apiStatus.textContent = 'ONLINE (8000)';
                apiStatus.className = 'val green-text';
            } else {
                apiStatus.textContent = 'OFFLINE';
            }
        } catch (e) {
            apiStatus.textContent = 'OFFLINE (Start Server)';
        }
    }
    checkHealth();
    setInterval(checkHealth, 5000);

    // 2. Handle Form Submit
    chatForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const text = userInput.value.strip ? userInput.value.strip() : userInput.value.trim();
        if (!text) return;

        appendUserMessage(text);
        userInput.value = '';
        await sendQuery(text);
    });

    // 3. Preset Click Handlers
    document.querySelectorAll('.preset-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const query = btn.getAttribute('data-query');
            userInput.value = query;
            chatForm.dispatchEvent(new Event('submit'));
        });
    });

    // 4. Reset Memory Button
    btnReset.addEventListener('click', async () => {
        try {
            await fetch(`${API_BASE}/reset`, { method: 'POST' });
            activeEntityDisplay.textContent = 'None';
            chatMessages.innerHTML = `
                <div class="chat-bubble agent-bubble">
                    <div class="bubble-header">
                        <i class="fa-solid fa-robot"></i>
                        <span class="agent-name">AEGIS Threat Analyst Agent</span>
                        <span class="time-stamp">Context Reset</span>
                    </div>
                    <div class="bubble-content">
                        Conversational memory & entity history cleared. Ready for new SOC query.
                    </div>
                </div>
            `;
            traceStepsList.innerHTML = '<div class="empty-trace-placeholder"><p>Memory cleared. Awaiting query...</p></div>';
            statConfidence.textContent = '--%';
            statLatency.textContent = '-- ms';
            statTokens.textContent = '--';
        } catch (e) {
            alert('Failed to reset memory');
        }
    });

    const evalTestsPassed = document.getElementById('eval-tests-passed');
    const closeEvalModal = document.getElementById('close-eval-modal');
    const closeEvalBtn = document.getElementById('close-eval-btn');
    const reRunEval = document.getElementById('re-run-eval');

    // Close Modal Event Listeners
    const hideModal = () => evalModal.classList.add('hidden');
    if (closeEvalModal) closeEvalModal.addEventListener('click', hideModal);
    if (closeEvalBtn) closeEvalBtn.addEventListener('click', hideModal);

    // 5. Run Evaluation Suite Handler
    const executeEvalSuite = async () => {
        btnEval.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Evaluating...';
        try {
            const res = await fetch(`${API_BASE}/eval/run`);
            const data = await res.json();
            
            evalScore.textContent = data.accuracy_score;
            if (evalTestsPassed) evalTestsPassed.textContent = `${data.tests_passed}/${data.total_tests}`;
            
            evalModal.classList.remove('hidden');
            
            evalDetails.innerHTML = data.results.map(r => {
                const isBlocked = r.intent === 'BLOCKED_INJECTION' || r.category.includes('INJECTION');
                const confText = isBlocked ? '<span style="color:#ff3b30; font-weight:700">BLOCKED (0%)</span>' : `<strong>${r.confidence_score}%</strong>`;
                return `
                <tr>
                    <td>${r.passed ? '<span class="eval-pass-tag"><i class="fa-solid fa-circle-check"></i> PASSED</span>' : '<span class="eval-fail-tag"><i class="fa-solid fa-circle-xmark"></i> FAILED</span>'}</td>
                    <td><span class="badge-tag">${escapeHtml(r.category)}</span></td>
                    <td><code>${escapeHtml(r.query)}</code></td>
                    <td><code>${escapeHtml(r.intent || 'N/A')}</code></td>
                    <td>${confText}</td>
                    <td>${r.latency_ms} ms</td>
                </tr>
            `}).join('');

        } catch (e) {
            alert('Failed to run evaluation benchmark suite. Ensure backend server is running on port 8000.');
        } finally {
            btnEval.innerHTML = '<i class="fa-solid fa-microchip"></i> Run Eval Suite';
        }
    };

    btnEval.addEventListener('click', executeEvalSuite);
    if (reRunEval) reRunEval.addEventListener('click', executeEvalSuite);

    // Send Query to Backend
    async function sendQuery(messageText) {
        // Immediately reset right telemetry panel for the new query
        statConfidence.textContent = '--%';
        statConfidence.style.color = 'var(--text-primary)';
        statLatency.textContent = '...';
        statTokens.textContent = '...';
        traceStepsList.innerHTML = `
            <div class="trace-step-item WARN">
                <div class="step-stage">
                    <span><i class="fa-solid fa-spinner fa-spin"></i> EVALUATING GUARDRAILS...</span>
                </div>
                <div class="step-details">Running direct prompt injection check & tool routing...</div>
            </div>
        `;

        // Render thinking indicator in chat
        const thinkingId = 'thinking-' + Date.now();
        const thinkingBubble = document.createElement('div');
        thinkingBubble.className = 'chat-bubble agent-bubble';
        thinkingBubble.id = thinkingId;
        thinkingBubble.innerHTML = `
            <div class="bubble-header">
                <i class="fa-solid fa-robot"></i>
                <span class="agent-name">AEGIS Threat Analyst Agent</span>
                <span class="time-stamp">Analyzing...</span>
            </div>
            <div class="bubble-content">
                <i class="fa-solid fa-spinner fa-spin"></i> Evaluating query safety & parsing intent...
            </div>
        `;
        chatMessages.appendChild(thinkingBubble);
        chatMessages.scrollTop = chatMessages.scrollHeight;

        try {
            const res = await fetch(`${API_BASE}/chat`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: messageText })
            });

            const data = await res.json();
            document.getElementById(thinkingId).remove();

            if (data.status === 'success') {
                renderAgentResponse(data.response);
                renderTrace(data.trace);
            } else {
                appendAgentMessage('Error processing query.');
            }

        } catch (err) {
            document.getElementById(thinkingId).remove();
            appendAgentMessage('### ⚠️ Connection Error\nFailed to connect to backend server at `http://localhost:8000`. Ensure backend is running.');
        }
    }

    function appendUserMessage(text) {
        const div = document.createElement('div');
        div.className = 'chat-bubble user-bubble';
        div.innerHTML = `
            <div class="bubble-header">
                <i class="fa-solid fa-user-shield"></i>
                <span class="user-name">SOC Analyst</span>
                <span class="time-stamp">Just now</span>
            </div>
            <div class="bubble-content">${escapeHtml(text)}</div>
        `;
        chatMessages.appendChild(div);
        chatMessages.scrollTop = chatMessages.scrollHeight;
    }

    function renderAgentResponse(resp) {
        const div = document.createElement('div');
        div.className = 'chat-bubble agent-bubble';

        const parsedMarkdown = marked.parse(resp.answer);

        div.innerHTML = `
            <div class="bubble-header">
                <i class="fa-solid fa-robot"></i>
                <span class="agent-name">AEGIS Threat Analyst Agent</span>
                <span class="time-stamp">Intent: ${resp.intent}</span>
            </div>
            <div class="bubble-content">${parsedMarkdown}</div>
        `;
        chatMessages.appendChild(div);
        chatMessages.scrollTop = chatMessages.scrollHeight;

        // 1. Update Confidence Stat Box
        if (resp.intent === 'BLOCKED_INJECTION') {
            statConfidence.textContent = '0%';
            statConfidence.style.color = '#ff3b30';
        } else if (resp.confidence && typeof resp.confidence.percentage === 'number') {
            const pct = resp.confidence.percentage;
            statConfidence.textContent = `${pct}%`;
            if (pct >= 85) {
                statConfidence.style.color = '#34c759'; // Green
            } else if (pct >= 65) {
                statConfidence.style.color = '#ff9500'; // Amber
            } else {
                statConfidence.style.color = '#ff3b30'; // Red
            }
        }

        // 2. Update Active Entity Context Badge
        if (resp.intent === 'BLOCKED_INJECTION') {
            activeEntityDisplay.innerHTML = '<span class="context-tag red"><i class="fa-solid fa-ban"></i> ATTACK BLOCKED</span>';
        } else if (resp.entity) {
            activeEntityDisplay.innerHTML = `<span class="context-tag green"><i class="fa-solid fa-link"></i> ${escapeHtml(resp.entity)}</span>`;
        } else {
            activeEntityDisplay.innerHTML = '<span class="context-tag">None</span>';
        }

        // 3. Update Sources Tags
        if (resp.sources) {
            sourcesList.innerHTML = resp.sources.map(s => `<span class="source-tag">${escapeHtml(s)}</span>`).join('');
        }
    }

    function renderTrace(trace) {
        statLatency.textContent = `${trace.latency_ms} ms`;
        statTokens.textContent = `${trace.tokens_estimated}`;

        traceStepsList.innerHTML = trace.steps.map(step => `
            <div class="trace-step-item ${step.status}">
                <div class="step-stage">
                    <span>STEP ${step.step_id}: ${step.stage}</span>
                    <span>${step.status}</span>
                </div>
                <div class="step-details">${escapeHtml(step.details)}</div>
            </div>
        `).join('');
    }

    function escapeHtml(str) {
        return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }
});
