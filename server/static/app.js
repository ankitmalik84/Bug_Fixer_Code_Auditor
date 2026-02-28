/* Bug Fixer & Code Auditor - Frontend Logic */

let currentTab = 'github';
let isRunning = false;
let stepCount = 0;

/* ── Tab switching ── */

document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        tab.classList.add('active');
        currentTab = tab.dataset.tab;
        document.getElementById(`tab-${currentTab}`).classList.add('active');
    });
});

document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        filterFindings(btn.dataset.filter);
    });
});

function filterFindings(filter) {
    document.querySelectorAll('.finding-card').forEach(card => {
        if (filter === 'all') { card.style.display = 'block'; return; }
        const sev = card.dataset.severity;
        const cat = card.dataset.category;
        card.style.display = (sev === filter || cat === filter) ? 'block' : 'none';
    });
}

function getSource() {
    switch (currentTab) {
        case 'github': return document.getElementById('githubUrl').value.trim();
        case 'folder': return document.getElementById('folderPath').value.trim();
        case 'code':   return document.getElementById('codePaste').value.trim();
        default: return '';
    }
}

function setStatus(text, className) {
    const badge = document.getElementById('statusBadge');
    badge.textContent = text;
    badge.className = 'badge status-badge';
    if (className) badge.classList.add(className);
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function getTimestamp() {
    return new Date().toLocaleTimeString('en-US', { hour12: false });
}

/* ═══════════════════════════════════════════
   BATCH PROGRESS TRACKER (Phase 1)
   ═══════════════════════════════════════════ */

function handleBatchProgress(data) {
    const tracker = document.getElementById('batchTracker');
    tracker.style.display = 'block';

    const current = data.current || 0;
    const total = data.total || 1;
    const pct = Math.round((current / total) * 100);
    const filename = data.file || '';
    const shortFile = filename.length > 60 ? '...' + filename.slice(-57) : filename;

    document.getElementById('batchProgressText').textContent = `Scanning ${current} / ${total} files`;
    document.getElementById('batchProgressFill').style.width = `${pct}%`;
    document.getElementById('batchCurrentFile').textContent = shortFile;
}

function completeBatchTracker(data) {
    const tracker = document.getElementById('batchTracker');
    const totalFiles = data.total_files || '?';
    document.getElementById('batchProgressText').textContent = `Batch scan complete — ${totalFiles} files analyzed`;
    document.getElementById('batchProgressFill').style.width = '100%';
    document.getElementById('batchCurrentFile').textContent = 'Starting LLM deep review...';

    const indicator = document.getElementById('batchIndicator');
    if (indicator) indicator.classList.add('done');
}

/* ═══════════════════════════════════════════
   PLAN TRACKER (Phase 2 — LLM)
   ═══════════════════════════════════════════ */

function updatePlanTracker(todos) {
    const tracker = document.getElementById('planTracker');
    tracker.style.display = 'block';

    const completed = todos.filter(t => t.status === 'completed').length;
    const total = todos.length;
    const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
    const allDone = completed === total && total > 0;

    document.getElementById('planProgressText').textContent = `${completed} / ${total} completed`;
    document.getElementById('planProgressFill').style.width = `${pct}%`;

    const indicator = document.getElementById('planIndicator');
    indicator.className = 'plan-indicator';
    if (allDone) indicator.classList.add('done');
    else indicator.classList.add('active');

    const stepsEl = document.getElementById('planSteps');
    stepsEl.innerHTML = '';

    todos.forEach(t => {
        const status = t.status || 'pending';
        const icons = { completed: '\u2705', in_progress: '\u{1F504}', pending: '\u2B1C' };
        const labels = { completed: 'Done', in_progress: 'Running', pending: 'Pending' };

        const step = document.createElement('div');
        step.className = `plan-step ${status}`;
        step.innerHTML = `
            <div class="plan-step-icon">${icons[status] || '\u2B1C'}</div>
            <div class="plan-step-content">
                <div class="plan-step-label">${escapeHtml(t.content || '')}</div>
                <span class="plan-step-status">${labels[status] || status}</span>
            </div>
        `;
        stepsEl.appendChild(step);
    });
}

function completePlanTracker() {
    const indicator = document.getElementById('planIndicator');
    if (indicator) indicator.className = 'plan-indicator done';
    
    // Artificially mark all remaining steps as completed
    const steps = document.querySelectorAll('#planSteps .plan-step');
    let total = steps.length;
    
    steps.forEach(step => {
        step.className = 'plan-step completed';
        const icon = step.querySelector('.plan-step-icon');
        if (icon) icon.textContent = '\u2705';
        const status = step.querySelector('.plan-step-status');
        if (status) status.textContent = 'Done';
    });
    
    const textEl = document.getElementById('planProgressText');
    if (textEl && total > 0) {
        textEl.textContent = `${total} / ${total} completed`;
    }
    
    const fillEl = document.getElementById('planProgressFill');
    if (fillEl) {
        fillEl.style.width = '100%';
    }
}

/* ═══════════════════════════════════════════
   ACTIVITY LOG (separate section)
   ═══════════════════════════════════════════ */

function addLog(type, html, detail) {
    const log = document.getElementById('logEntries');
    const empty = log.querySelector('.log-empty');
    if (empty) empty.remove();

    const entry = document.createElement('div');
    entry.className = 'log-entry';

    const icons = {
        tool_call: '\u{1F527}', tool_result: '\u{1F4CB}', agent_message: '\u{1F916}',
        error: '\u{274C}', status: '\u{2139}\uFE0F', progress: '\u{25B6}\uFE0F',
        report: '\u{1F4CA}', file_read: '\u{1F4C4}', scan: '\u{1F50D}',
        subagent: '\u{1F9E0}', complete: '\u{2705}',
    };
    const classMap = {
        tool_call: 'log-tool-call', tool_result: 'log-tool-result',
        agent_message: 'log-agent-msg', error: 'log-error', status: 'log-status',
        progress: 'log-progress', report: 'log-report', file_read: 'log-tool-result',
        scan: 'log-tool-result', subagent: 'log-tool-call', complete: 'log-report',
    };

    const icon = icons[type] || '';
    const cls = classMap[type] || 'log-status';
    const time = getTimestamp();

    let inner = `<div class="log-entry-header">
        <span class="log-timestamp">${time}</span>
        <span class="log-icon">${icon}</span>
        <span class="log-content ${cls}">${html}</span>
    </div>`;
    if (detail) inner += detail;

    entry.innerHTML = inner;
    log.appendChild(entry);
    log.scrollTop = log.scrollHeight;
    stepCount++;
}

function addCollapsibleLog(type, summary, fullContent) {
    const id = `d-${Date.now()}-${Math.random().toString(36).slice(2,6)}`;
    const detail = `<div class="log-detail" id="${id}" style="display:none;">${escapeHtml(fullContent)}</div>`;
    const toggle = ` <button class="log-toggle" onclick="toggleDetail('${id}', this)">Show details</button>`;
    addLog(type, escapeHtml(summary) + toggle, detail);
}

function toggleDetail(id, btn) {
    const el = document.getElementById(id);
    if (!el) return;
    const hidden = el.style.display === 'none';
    el.style.display = hidden ? 'block' : 'none';
    btn.textContent = hidden ? 'Hide details' : 'Show details';
}

/* ═══════════════════════════════════════════
   EVENT HANDLERS
   ═══════════════════════════════════════════ */

function handleToolCall(data) {
    const tool = data.tool;
    const args = data.args || {};

    if (tool === 'write_todos') {
        let todos = [];
        try {
            const raw = typeof args.todos === 'string' ? JSON.parse(args.todos) : args.todos;
            if (Array.isArray(raw)) todos = raw;
        } catch {}
        if (todos.length > 0) {
            updatePlanTracker(todos);
        }
        return;
    }

    if (tool === 'read_source_file') {
        const path = args.file_path || '';
        const shortPath = path.split('/').slice(-3).join('/');
        addLog('file_read', `Reading: <strong>${escapeHtml(shortPath)}</strong>`);
        return;
    }

    if (tool === 'load_repo') {
        addLog('tool_call', 'Scanning project structure...');
        return;
    }

    if (tool === 'analyze_ast') {
        addLog('scan', `AST analysis: <strong>${escapeHtml(args.filename || 'code')}</strong>`);
        return;
    }

    if (tool === 'scan_patterns') {
        const lang = args.language ? ` (${args.language})` : '';
        addLog('scan', `Pattern scan: <strong>${escapeHtml(args.filename || 'code')}</strong>${lang}`);
        return;
    }

    if (tool === 'run_linter') {
        const linter = args.linter || 'flake8';
        const label = linter === 'bandit' ? 'Bandit security scan' : `${linter} lint`;
        addLog('scan', `${label}: <strong>${escapeHtml(args.filename || 'code')}</strong>`);
        return;
    }

    if (tool === 'scan_dependencies') {
        addLog('scan', 'Scanning dependencies for known CVEs...');
        return;
    }

    if (tool === 'analyze_imports') {
        addLog('scan', 'Analyzing cross-file imports...');
        return;
    }

    if (tool === 'analyze_concurrency') {
        addLog('scan', `Concurrency analysis: <strong>${escapeHtml(args.filename || 'code')}</strong>`);
        return;
    }

    if (tool === 'get_findings_summary') {
        addLog('scan', 'Reviewing batch analysis summary...');
        return;
    }

    if (tool === 'read_findings') {
        const sev = args.severity ? ` (severity=${args.severity})` : '';
        const cat = args.category ? ` (category=${args.category})` : '';
        const f = args.file ? ` (file=${args.file})` : '';
        addLog('scan', `Querying pre-analyzed findings${sev}${cat}${f}`);
        return;
    }

    if (tool === 'get_critical_files') {
        addLog('scan', 'Identifying files with Critical/High findings...');
        return;
    }

    if (tool === 'task') {
        const desc = args.description || args.name || 'specialist analysis';
        const shortDesc = desc.length > 120 ? desc.substring(0, 120) + '...' : desc;
        addLog('subagent', `Delegating: <strong>${escapeHtml(shortDesc)}</strong>`);
        return;
    }

    addLog('tool_call', `Calling <strong>${escapeHtml(tool)}</strong>`);
}

function handleToolResult(data) {
    const content = data.content || '';
    if (!content) return;

    if (content.startsWith('Updated todo list')) return;

    if (content.startsWith('Project scanned:')) {
        const lines = content.split('\n');
        const files = lines.find(l => l.startsWith('Total files:'))?.trim() || '';
        const loc = lines.find(l => l.startsWith('Total lines:'))?.trim() || '';
        addCollapsibleLog('tool_result', `Project loaded \u2014 ${files}, ${loc}`, content);
        return;
    }

    if (content.startsWith('Dependency scan')) {
        const match = content.match(/(\d+) finding/);
        const n = match ? parseInt(match[1]) : 0;
        addCollapsibleLog('scan', n > 0 ? `Dependency scan: ${n} issues found` : 'Dependencies: clean', content);
        return;
    }

    if (content.startsWith('AST analysis')) {
        const noIssues = content.includes('No issues');
        const match = content.match(/(\d+) issue/);
        addCollapsibleLog('scan', noIssues ? 'AST: clean' : `AST: ${match?.[1] || '?'} issues`, content);
        return;
    }

    if (content.startsWith('Pattern scan')) {
        const noIssues = content.includes('No issues');
        const match = content.match(/(\d+) issue/);
        addCollapsibleLog('scan', noIssues ? 'Patterns: clean' : `Patterns: ${match?.[1] || '?'} issues`, content);
        return;
    }

    if (content.startsWith('Bandit security') || content.startsWith('Linter (')) {
        const noIssues = content.includes('No issues') || content.includes('looks clean');
        const match = content.match(/(\d+) issue/);
        addCollapsibleLog('scan', noIssues ? 'Linter: clean' : `Linter: ${match?.[1] || '?'} issues`, content);
        return;
    }

    if (content.startsWith('Import analysis')) {
        const noIssues = content.includes('No cross-file issues');
        const match = content.match(/(\d+) issue/);
        addCollapsibleLog('scan', noIssues ? 'Imports: clean' : `Imports: ${match?.[1] || '?'} issues`, content);
        return;
    }

    if (content.startsWith('Project:') && content.includes('Severity breakdown')) {
        const match = content.match(/Total code findings:\s*(\d+)/);
        const n = match ? match[1] : '?';
        addCollapsibleLog('scan', `Findings summary: ${n} total findings`, content);
        return;
    }

    if (content.startsWith('Findings (')) {
        const match = content.match(/Findings \((\d+) matching\)/);
        const n = match ? match[1] : '?';
        addCollapsibleLog('scan', `Queried findings: ${n} matching`, content);
        return;
    }

    if (content.startsWith('Files ranked by severity')) {
        const match = content.match(/\((\d+) files/);
        const n = match ? match[1] : '?';
        addCollapsibleLog('scan', `Critical files: ${n} files with Critical/High`, content);
        return;
    }

    if (content.startsWith('No findings match') || content.startsWith('No batch analysis')) {
        addLog('scan', escapeHtml(content));
        return;
    }

    if (content.startsWith('File:')) {
        const firstLine = content.split('\n')[0];
        addLog('file_read', escapeHtml(firstLine));
        return;
    }

    if (content.length > 200) {
        addCollapsibleLog('tool_result', content.substring(0, 150) + '...', content);
    } else {
        addLog('tool_result', escapeHtml(content));
    }
}

/* ═══════════════════════════════════════════
   REPORT RENDERING
   ═══════════════════════════════════════════ */

function renderReport(report) {
    if (!report || !report.summary) {
        addLog('error', 'Report received but missing summary data');
        return;
    }

    const s = report.summary;

    document.getElementById('summaryCards').style.display = 'grid';
    document.getElementById('healthValue').textContent = s.overall_health || '--';
    document.getElementById('criticalCount').textContent = s.critical_count || 0;
    document.getElementById('highCount').textContent = s.high_count || 0;
    document.getElementById('mediumCount').textContent = s.medium_count || 0;
    document.getElementById('lowCount').textContent = s.low_count || 0;
    document.getElementById('infoCount').textContent = s.info_count || 0;

    const healthCard = document.getElementById('healthCard');
    healthCard.className = 'card card-health';
    if (s.overall_health === 'Critical') healthCard.classList.add('critical-health');
    else if (s.overall_health === 'At Risk') healthCard.classList.add('at-risk');

    if (s.executive_summary) {
        document.getElementById('execSummary').style.display = 'block';
        document.getElementById('execSummaryText').textContent = s.executive_summary;
    }

    if (report.top_recommendations && report.top_recommendations.length > 0) {
        const recDiv = document.getElementById('topRecommendations');
        recDiv.innerHTML = '<h4>Top Recommendations</h4>';
        report.top_recommendations.forEach((rec, i) => {
            const el = document.createElement('div');
            el.className = 'recommendation';
            el.textContent = `${i + 1}. ${rec}`;
            recDiv.appendChild(el);
        });
    }

    if (report.findings && report.findings.length > 0) {
        const section = document.getElementById('findingsSection');
        section.style.display = 'block';
        document.getElementById('findingsCount').textContent = `(${report.findings.length})`;

        const list = document.getElementById('findingsList');
        list.innerHTML = '';

        report.findings.forEach(f => {
            const card = document.createElement('div');
            const sev = (f.severity || 'info').toLowerCase();
            const cat = (f.category || 'quality').toLowerCase();
            card.className = `finding-card severity-${sev}`;
            card.dataset.severity = sev;
            card.dataset.category = cat;

            let html = `
                <div class="finding-header">
                    <span class="severity-badge ${sev}">${f.severity}</span>
                    <span class="category-badge">${f.category}</span>
                    <span class="finding-title">${escapeHtml(f.title)}</span>
                </div>
                <div class="finding-location">${escapeHtml(f.file)}:${f.line}</div>
                <div class="finding-description">${escapeHtml(f.description)}</div>
            `;

            if (f.fix_suggestion) {
                html += `<div class="finding-fix-label">Suggested Fix</div>
                    <div class="finding-fix">${escapeHtml(f.fix_suggestion)}</div>`;
            }
            if (f.reference) {
                html += `<div class="finding-reference">${escapeHtml(f.reference)}</div>`;
            }

            card.innerHTML = html;
            list.appendChild(card);
        });

        addLog('report', `<strong>Report: ${report.findings.length} findings</strong> across ${s.total_files_scanned || '?'} files \u2014 Health: <strong>${s.overall_health}</strong>`);
    } else {
        addLog('report', '<strong>Report: No findings \u2014 code looks clean!</strong>');
    }
    
    if (report.pdf_url) {
        const btnHtml = `<button class="btn btn-secondary" onclick="window.open('${report.pdf_url}', '_blank')" style="margin-top: 15px;"><span class="btn-icon">&#128196;</span> Download Detailed PDF Report</button>`;
        const summaryCards = document.getElementById('summaryCards');
        if (summaryCards && !summaryCards.querySelector('.btn-pdf-report')) {
            const wrap = document.createElement('div');
            wrap.className = 'btn-pdf-report';
            wrap.style.marginTop = '15px';
            wrap.innerHTML = btnHtml;
            summaryCards.appendChild(wrap);
        }
    }
}

/* ═══════════════════════════════════════════
   UI RESET & AUDIT START
   ═══════════════════════════════════════════ */

function resetUI() {
    stepCount = 0;
    const summaryCards = document.getElementById('summaryCards');
    summaryCards.style.display = 'none';
    const pdfBtn = summaryCards.querySelector('.btn-pdf-report');
    if (pdfBtn) pdfBtn.remove();
    document.getElementById('execSummary').style.display = 'none';
    document.getElementById('findingsSection').style.display = 'none';
    document.getElementById('findingsList').innerHTML = '';
    document.getElementById('topRecommendations').innerHTML = '';
    document.getElementById('logEntries').innerHTML = '';
    document.getElementById('batchTracker').style.display = 'none';
    document.getElementById('batchProgressFill').style.width = '0%';
    document.getElementById('batchProgressText').textContent = '';
    document.getElementById('batchCurrentFile').textContent = '';
    document.getElementById('planTracker').style.display = 'none';
    document.getElementById('planSteps').innerHTML = '';
    document.getElementById('planProgressFill').style.width = '0%';
    document.getElementById('statsBar').style.display = 'none';
    document.getElementById('statApiCalls').textContent = '0';
    document.getElementById('statToolCalls').textContent = '0';
    document.getElementById('statElapsed').textContent = '0s';
}

async function startAudit() {
    const source = getSource();
    if (!source) {
        alert('Please provide a GitHub URL, folder path, or code to audit.');
        return;
    }

    if (isRunning) return;
    isRunning = true;

    resetUI();
    setStatus('Auditing...', 'running');
    document.getElementById('startAudit').disabled = true;

    addLog('status', `Starting audit: <strong>${escapeHtml(source.substring(0, 100))}</strong>`);

    try {
        const response = await fetch('/api/audit/stream', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ source, type: currentTab }),
        });

        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.error || 'Server error');
        }

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            buffer = lines.pop() || '';

            let eventType = '';
            let eventData = '';

            for (const line of lines) {
                if (line.startsWith('event: ')) {
                    eventType = line.slice(7).trim();
                } else if (line.startsWith('data: ')) {
                    eventData = line.slice(6);
                    if (eventType && eventData) {
                        try {
                            const data = JSON.parse(eventData);
                            handleSSEEvent(eventType, data);
                        } catch (e) {}
                    }
                    eventType = '';
                    eventData = '';
                }
            }
        }

    } catch (error) {
        addLog('error', `Error: ${escapeHtml(error.message)}`);
        setStatus('Error', 'error');
    } finally {
        isRunning = false;
        document.getElementById('startAudit').disabled = false;
        if (document.getElementById('statusBadge').textContent === 'Auditing...') {
            setStatus('Complete', '');
        }
    }
}

/* ═══════════════════════════════════════════
   SSE EVENT ROUTER
   ═══════════════════════════════════════════ */

function updateStats(data) {
    const bar = document.getElementById('statsBar');
    bar.style.display = 'flex';
    document.getElementById('statApiCalls').textContent = data.api_calls || 0;
    document.getElementById('statToolCalls').textContent = data.tool_calls || 0;
    const secs = data.elapsed_seconds || 0;
    document.getElementById('statElapsed').textContent = secs >= 60
        ? `${Math.floor(secs / 60)}m ${Math.round(secs % 60)}s`
        : `${Math.round(secs)}s`;
}

function handleSSEEvent(type, data) {
    switch (type) {
        case 'status':
            addLog('status', escapeHtml(data.message || data.phase));
            break;

        case 'batch_progress':
            handleBatchProgress(data);
            break;

        case 'batch_complete':
            completeBatchTracker(data);
            addLog('status', escapeHtml(data.message || 'Batch analysis complete'));
            break;

        case 'progress':
            break;

        case 'stats':
            updateStats(data);
            break;

        case 'tool_call':
            handleToolCall(data);
            break;

        case 'tool_result':
            handleToolResult(data);
            break;

        case 'agent_message':
            if (data.content && data.content.length > 10) {
                if (data.content.length > 300) {
                    addCollapsibleLog('agent_message', data.content.substring(0, 200) + '...', data.content);
                } else {
                    addLog('agent_message', escapeHtml(data.content));
                }
            }
            break;

        case 'report':
            addLog('status', 'Audit report received \u2014 rendering...');
            renderReport(data);
            completePlanTracker();
            if (data.pdf_url) {
                addLog('status', `PDF Report generated: <a href="${data.pdf_url}" target="_blank" style="color:var(--primary);text-decoration:underline;">View / Download PDF</a>`);
                window.open(data.pdf_url, '_blank');
            }
            setStatus('Complete', '');
            break;

        case 'error':
            addLog('error', escapeHtml(data.error || 'Unknown error'));
            if (data.detail) {
                addCollapsibleLog('error', 'Error details', data.detail);
            }
            setStatus('Error', 'error');
            break;

        case 'complete':
            updateStats(data);
            if (!document.getElementById('findingsSection').style.display ||
                document.getElementById('findingsSection').style.display === 'none') {
                addLog('complete', 'Audit complete');
            }
            completePlanTracker();
            setStatus('Complete', '');
            break;
    }
}
