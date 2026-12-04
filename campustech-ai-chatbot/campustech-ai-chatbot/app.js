/* CampusTech AI Security Assistant
   Front-end prototype. Set API_URL to the endpoint supplied by your teammates.
   Expected request: { message, history, fileName?, fileContent? }
   Expected response: { reply: "..." }
*/
const API_URL = "http://localhost:3001/api/chat"; // Change to your team's backend URL.
const DEMO_MODE = true; // Set false when the Ollama-backed API is ready.

const messagesEl = document.getElementById('messages');
const welcomeBlock = document.getElementById('welcomeBlock');
const chatForm = document.getElementById('chatForm');
const messageInput = document.getElementById('messageInput');
const sendBtn = document.getElementById('sendBtn');
const fileInput = document.getElementById('fileInput');
const attachmentPreview = document.getElementById('attachmentPreview');
const toast = document.getElementById('toast');
let history = [];
let attachedFile = null;
let attachedText = '';
let busy = false;

function showToast(message) {
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('show'), 2600);
}
function escapeText(value) {
  return String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
function addMessage(role, text) {
  if (welcomeBlock) welcomeBlock.remove();
  const row = document.createElement('div');
  row.className = `message-row ${role}`;
  const avatar = role === 'assistant' ? '✧' : 'CT';
  const label = role === 'assistant' ? 'CampusTech Security AI' : 'You';
  row.innerHTML = `<div class="message-avatar">${avatar}</div><div><div class="message-meta">${label}</div><div class="message-bubble">${escapeText(text)}</div></div>`;
  messagesEl.appendChild(row);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}
function setBusy(value) {
  busy = value;
  sendBtn.disabled = value;
  sendBtn.textContent = value ? '…' : '↑';
}
function demoReply(question) {
  const q = question.toLowerCase();
  if (q.includes('risk') || q.includes('rating') || q.includes('severity')) {
    return 'A risk rating helps prioritise a finding by considering its likelihood and potential impact. For your report, record the affected component, evidence, possible impact, severity rationale and recommended fix. Treat any AI-generated rating as an initial assessment and validate it with your security tests.';
  }
  if (q.includes('location') || q.includes('code') || q.includes('finding')) {
    return 'To document a vulnerability location, identify the affected file, route, function or line range. Include a short code excerpt and explain why it is vulnerable. Then connect the evidence to the observed test result. I would need the relevant source code or scanner output to identify a specific location; this preview does not inspect your project.';
  }
  if (q.includes('retest')) {
    return 'A useful retesting checklist is: 1) repeat the original test case, 2) confirm the vulnerable behaviour is no longer present, 3) verify legitimate user workflows still work, 4) check that the fix does not introduce a new issue, and 5) record the date, test steps, result and supporting evidence.';
  }
  return 'For CampusTech, organise the review around Authentication and Access Control, Broken Access Control, SQL Injection and Cross-Site Scripting (XSS). For each finding, capture the evidence, affected file or route, risk rationale, impact and recommended remediation. This is a demonstration response from the interface preview; connect the Ollama-backed API to receive analysis from your team’s model.';
}
async function sendMessage(text) {
  const question = text.trim();
  if (!question || busy) return;
  addMessage('user', question + (attachedFile ? `\n[Attached: ${attachedFile.name}]` : ''));
  messageInput.value = '';
  messageInput.style.height = 'auto';
  setBusy(true);
  const typing = document.createElement('div');
  typing.className = 'typing';
  typing.textContent = 'Security Assistant is thinking…';
  messagesEl.appendChild(typing);
  messagesEl.scrollTop = messagesEl.scrollHeight;
  try {
    let reply;
    if (DEMO_MODE) {
      await new Promise(resolve => setTimeout(resolve, 650));
      reply = demoReply(question);
      if (attachedFile) reply += '\n\nNote: The attached file is selected in this UI preview but is not sent to an AI model until the backend is connected.';
    } else {
      const response = await fetch(API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: question,
          history,
          fileName: attachedFile?.name || null,
          fileContent: attachedText || null
        })
      });
      if (!response.ok) throw new Error(`API returned ${response.status}`);
      const data = await response.json();
      reply = data.reply || data.response || data.message;
      if (!reply) throw new Error('The API response did not contain reply, response or message.');
    }
    typing.remove();
    addMessage('assistant', reply);
    history.push({ role: 'user', content: question }, { role: 'assistant', content: reply });
    if (history.length > 20) history = history.slice(-20);
    addRecent(question);
    removeAttachment();
  } catch (error) {
    typing.remove();
    addMessage('assistant', `I couldn't reach the AI service. Please check that the backend is running and API_URL is correct.\n\nTechnical detail: ${error.message}`);
  } finally {
    setBusy(false);
    messageInput.focus();
  }
}
function addRecent(text) {
  const list = document.getElementById('recentList');
  const empty = list.querySelector('.recent-empty');
  if (empty) empty.remove();
  const entry = document.createElement('div');
  entry.className = 'recent-entry';
  entry.textContent = text;
  list.prepend(entry);
  while (list.children.length > 5) list.lastElementChild.remove();
}
function removeAttachment() {
  attachedFile = null;
  attachedText = '';
  fileInput.value = '';
  attachmentPreview.hidden = true;
}
document.getElementById('attachBtn').addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', async () => {
  const file = fileInput.files?.[0];
  if (!file) return;
  if (file.size > 300000) {
    showToast('Please choose a text/code file smaller than 300 KB.');
    removeAttachment();
    return;
  }
  attachedFile = file;
  attachedText = await file.text();
  document.getElementById('fileName').textContent = file.name;
  attachmentPreview.hidden = false;
});
document.getElementById('removeFile').addEventListener('click', removeAttachment);
chatForm.addEventListener('submit', event => {
  event.preventDefault();
  sendMessage(messageInput.value);
});
messageInput.addEventListener('keydown', event => {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    chatForm.requestSubmit();
  }
});
messageInput.addEventListener('input', () => {
  messageInput.style.height = 'auto';
  messageInput.style.height = `${Math.min(messageInput.scrollHeight, 130)}px`;
});
document.querySelectorAll('.suggestion').forEach(button => {
  button.addEventListener('click', () => sendMessage(button.dataset.prompt));
});
function resetChat() {
  history = [];
  messagesEl.innerHTML = '';
  const welcome = document.createElement('div');
  welcome.className = 'welcome-block';
  welcome.id = 'welcomeBlock';
  welcome.innerHTML = `<div class="welcome-orb">✧</div><div class="welcome-kicker">YOUR APPLICATION SECURITY COMPANION</div><h2>What would you like to<br/><span>investigate today?</span></h2><p>Ask about your CampusTech application, share a security finding or provide code for review.</p><div class="suggestion-grid">${[
    ['⌘','Explore security areas','Authentication, access control, SQL injection and XSS','Explain the four security areas in our CampusTech project.'],
    ['◷','Understand risk levels','Learn about severity, impact and priority','How should I understand and prioritise a vulnerability risk rating?'],
    ['⌕','Review a finding','Location, evidence, impact and remediation','What information should a useful vulnerability finding include?'],
    ['✓','Plan a retest','Check whether security fixes are effective','Suggest a safe retesting checklist after fixing a web vulnerability.']
  ].map((x,i)=>`<button class="suggestion" data-prompt="${x[3]}"><span class="suggestion-icon ${['violet','amber','blue','green'][i]}">${x[0]}</span><span><strong>${x[1]}</strong><small>${x[2]}</small></span><b>↗</b></button>`).join('')}</div>`;
  messagesEl.appendChild(welcome);
  welcome.querySelectorAll('.suggestion').forEach(button => button.addEventListener('click', () => sendMessage(button.dataset.prompt)));
  removeAttachment();
}
document.getElementById('newChatBtn').addEventListener('click', resetChat);
document.getElementById('clearBtn').addEventListener('click', resetChat);
document.getElementById('mobileMenu').addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));
document.getElementById('settingsBtn').addEventListener('click', () => showToast('Backend settings can be added once your team confirms its API endpoint.'));
document.getElementById('assessmentNav').addEventListener('click', () => showToast('Assessment overview can be connected to your team’s findings data.'));
if (!DEMO_MODE) document.getElementById('connectionLabel').textContent = 'Connected through configured API';
