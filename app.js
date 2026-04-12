// ─── Config ───────────────────────────────────────────────────────────────────
// Dynamically resolve the server origin so the app works on any computer
const API_BASE = window.location.origin + "/api";

// ─── Firebase Configuration ────────────────────────────────────────────────────
// Replace this object with your own Firebase config from the Firebase Console.
// 1. Go to console.firebase.google.com → your project → Project Settings → Your apps
// 2. Register a web app and copy the config object here
// 3. Enable Authentication → Email/Password AND Google providers
// 4. Add localhost to Authorized domains in Authentication → Settings
const firebaseConfig = {
    apiKey:            "AIzaSyBBtA8UZCSrGSf-vaV3E968IuWr0lnJ1n8",
    authDomain:        "traceguard-838d9.firebaseapp.com",
    projectId:         "traceguard-838d9",
    storageBucket:     "traceguard-838d9.firebasestorage.app",
    messagingSenderId: "506141412567",
    appId:             "1:506141412567:web:6b1b7593d12e396f83f492",
    measurementId:     "G-05BPPR9Z10"
};

// Initialize Firebase (guard against re-initialization if script is loaded twice)
if (!firebase.apps.length) {
    firebase.initializeApp(firebaseConfig);
}

const auth          = firebase.auth();
const db            = firebase.firestore();
const googleProvider = new firebase.auth.GoogleAuthProvider();

// Current User State for Privacy Filtering
let currentUser = null;

// ─── Auth State Observer ───────────────────────────────────────────────────────
// Firebase handles session persistence automatically via onAuthStateChanged.
// This replaces the old localStorage-based session check.
// ─── Set UI to Logged In state (must be in outer scope for onAuthStateChanged) ─
function performLoginUI(userName) {
    const rightNav = document.querySelector(".nav-right");
    if (!rightNav) return;  // DOM not ready yet — will be called again once ready
    const initChar = userName.charAt(0).toUpperCase();

    rightNav.innerHTML = `
        <div class="user-profile" id="user-profile-btn" style="display:flex; align-items:center; gap:0.8rem; cursor:pointer;" title="Click to log out">
            <div style="background:linear-gradient(135deg, #4a92ff, #7a68ff); color:#fff; width:34px; height:34px; border-radius:50%; display:flex; align-items:center; justify-content:center; font-weight:600; font-size:1rem; box-shadow:0 2px 8px rgba(74,146,255,0.3);">
                ${initChar}
            </div>
            <span style="color:var(--text-main); font-weight:500; font-size:0.95rem;">${userName}</span>
        </div>
    `;

    document.getElementById("user-profile-btn").addEventListener("click", async () => {
        if(confirm("Are you sure you want to log out?")) {
            try {
                await auth.signOut();
                location.reload();
            } catch(err) {
                showError("Failed to log out. Please try again.");
            }
        }
    });
}

auth.onAuthStateChanged(user => {
    currentUser = user;
    if (user) {
        const displayName = user.displayName || user.email.split("@")[0];
        performLoginUI(displayName);
    }
    // Refresh collections/history if we are on those pages
    if (document.getElementById("page-collection").style.display === "flex") {
        renderCollections();
    }
});

// ─── Detect input type ────────────────────────────────────────────────────────
function detectInputType(query) {
    const ipPattern   = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const hashPattern = /^[0-9a-fA-F]{32,64}$/;
    const urlPattern  = /^https?:\/\//i;

    if (urlPattern.test(query))   return "url";
    if (ipPattern.test(query))    return "ip";
    if (hashPattern.test(query))  return "hash";
    return "domain";
}

// ─── Toast Notifications ─────────────────────────────────────────────────────
function showSuccess(msg) {
    const toast = document.createElement("div");
    toast.className = "toast success";
    toast.innerHTML = `<i class="fa-solid fa-circle-check"></i> <span>${msg}</span>`;
    document.body.appendChild(toast);
    setTimeout(() => toast.classList.add("show"), 10);
    setTimeout(() => {
        toast.classList.remove("show");
        setTimeout(() => toast.remove(), 500);
    }, 3000);
}

function showError(msg) {
    const toast = document.createElement("div");
    toast.className = "toast error";
    toast.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i> <span>${msg}</span>`;
    document.body.appendChild(toast);
    setTimeout(() => toast.classList.add("show"), 10);
    setTimeout(() => {
        toast.classList.remove("show");
        setTimeout(() => toast.remove(), 500);
    }, 4000);
}

// ─── API Calls ────────────────────────────────────────────────────────────────
async function scanURL(url) {
    const res = await fetch(`${API_BASE}/scan/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, uid: currentUser ? currentUser.uid : null })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Unknown error" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

async function scanFile(file) {
    const isLarge = file.size > 4 * 1024 * 1024;
    
    if (!isLarge) {
        // Standard Proxy Flow for small files
        const formData = new FormData();
        formData.append("file", file);
        if (currentUser) formData.append("uid", currentUser.uid);
        const res = await fetch(`${API_BASE}/scan/file`, {
            method: "POST",
            body: formData
        });
        if (!res.ok) {
            const err = await res.json().catch(() => ({ error: "Unknown error" }));
            throw new Error(err.error || `HTTP ${res.status}`);
        }
        return res.json();
    } else {
        // Large File Flow: Direct to VirusTotal to bypass Vercel 4.5MB limit
        tickOverlay(20, 0, 72);
        document.getElementById("scan-status-text").textContent = "Requesting large-file upload slot...";
        
        // 1. Get special upload URL from VT via our server
        const urlRes = await fetch(`${API_BASE}/get-upload-url`);
        const urlData = await urlRes.json();
        if (urlData.error || !urlData.upload_url) throw new Error(urlData.error || "Failed to get upload URL");
        
        // 2. Upload directly from Browser to VirusTotal
        document.getElementById("scan-status-text").textContent = "Uploading directly to VirusTotal (0%)...";
        
        const analysisId = await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open("POST", urlData.upload_url);
            
            xhr.upload.onprogress = (e) => {
                if (e.lengthComputable) {
                    const percent = Math.round((e.loaded / e.total) * 100);
                    document.getElementById("scan-status-text").textContent = `Uploading directly to VirusTotal (${percent}%)...`;
                    // Smoothly fill progress bar during upload (from 20% to 80%)
                    const overlayProgress = 20 + (percent * 0.6);
                    document.getElementById("scan-progress-fill").style.width = `${overlayProgress}%`;
                }
            };
            
            xhr.onload = () => {
                if (xhr.status >= 200 && xhr.status < 300) {
                    try {
                        const resp = JSON.parse(xhr.responseText);
                        const id = resp.data?.id;
                        if (id) resolve(id);
                        else reject(new Error("VT upload succeeded but no ID returned"));
                    } catch (e) { reject(new Error("Failed to parse VT response")); }
                } else {
                    reject(new Error(`VT Upload failed with status ${xhr.status}`));
                }
            };
            
            xhr.onerror = () => reject(new Error("Network error during VT upload"));
            
            const formData = new FormData();
            formData.append("file", file);
            xhr.send(formData);
        });

        // 3. Poll for results via our server (to keep the API key safe on the server)
        document.getElementById("scan-status-text").textContent = "Upload complete. Waiting for engines...";
        document.getElementById("scan-progress-fill").style.width = `85%`;

        let attempts = 0;
        while (attempts < 10) {
            const pollRes = await fetch(`${API_BASE}/poll?id=${analysisId}`);
            const data = await pollRes.json();
            
            // If the scan is complete and has results, return them
            if (data.total > 0 && data.vendors?.length > 0 && data.status !== "queued" && data.status !== "in_progress") {
                return data;
            }
            
            attempts++;
            document.getElementById("scan-status-text").textContent = `Analyzing engines (Attempt ${attempts})...`;
            await new Promise(r => setTimeout(r, 2000)); // Wait 2s between polls
        }
        
        throw new Error("Scan is taking too long. You can find the results in your History in a few minutes.");
    }
}

async function scanSearch(query) {
    const res = await fetch(`${API_BASE}/search`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, uid: currentUser ? currentUser.uid : null })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Unknown error" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

// ─── Risk Colour Helpers ──────────────────────────────────────────────────────
function getGaugeColor(detections, total) {
    const ratio = total > 0 ? detections / total : 0;
    if (detections === 0)   return "#22d3a3";
    if (ratio <= 0.05)      return "#f5a623";
    if (ratio <= 0.20)      return "#f08450";
    return "#f04560";
}

function getVerdictLabel(detections, total) {
    if (detections === 0)
        return { text: "No security vendors flagged this as malicious", cls: "safe", icon: "fa-circle-check" };
    if (detections <= 3)
        return { text: `${detections} vendor(s) flagged this as suspicious`, cls: "warning", icon: "fa-triangle-exclamation" };
    if (detections <= Math.ceil(total * 0.25))
        return { text: `${detections} security vendors flagged this as malicious`, cls: "warning", icon: "fa-triangle-exclamation" };
    return { text: `${detections} security vendors flagged this as MALICIOUS`, cls: "danger", icon: "fa-circle-xmark" };
}

// ─── Gauge Animation ──────────────────────────────────────────────────────────
function animateGauge(detections, total) {
    const fill    = document.getElementById("gauge-fill");
    const scoreEl = document.getElementById("gauge-score");
    const totalEl = document.getElementById("gauge-total");

    // Null-safety: bail out clearly instead of crashing silently
    if (!fill || !scoreEl || !totalEl) {
        console.error("animateGauge: missing element(s)", { fill, scoreEl, totalEl });
        return;
    }

    const circumference = 314;
    const color         = getGaugeColor(detections, total);

    // Minimum visible arc — even 1 detection shows a clear arc
    let ratio = total > 0 ? detections / total : 0;
    if (detections > 0 && ratio < 0.04) ratio = 0.04;
    const offset = circumference - ratio * circumference;

    // Apply color + reset immediately
    totalEl.textContent         = `/ ${total}`;
    fill.style.stroke           = color;
    fill.style.strokeDashoffset = circumference;  // start empty
    scoreEl.style.color         = color;
    scoreEl.textContent         = "0";

    // Animate arc
    requestAnimationFrame(() => {
        setTimeout(() => { fill.style.strokeDashoffset = offset; }, 80);
    });

    if (detections === 0) return;

    // Animate number counter — adaptive speed so small numbers are clearly visible
    const DURATION  = 900;
    const STEPS     = Math.min(detections, 40);
    const stepSize  = detections / STEPS;
    const stepDelay = DURATION / STEPS;
    let   current   = 0;

    const interval = setInterval(() => {
        current = Math.min(current + stepSize, detections);
        scoreEl.textContent = Math.round(current);
        if (current >= detections) {
            scoreEl.textContent = detections;   // exact final value
            clearInterval(interval);
        }
    }, stepDelay);
}



// ─── AI Voice ─────────────────────────────────────────────────────────────────
let _voiceData     = null;
let _voiceUtter    = null;
let _voiceSpeaking = false;

// ─── Threat Type Explanations Dictionary ─────────────────────────────────────
// Maps common threat category keywords → plain English explanation for the user
const THREAT_EXPLANATIONS = {
    "phishing":       "Phishing means this site is pretending to be a legitimate website — like your bank or email — in order to trick you into entering your passwords or personal information.",
    "trojan":         "A Trojan is malicious software disguised as something harmless. Once installed, it gives attackers secret access to your device without you knowing.",
    "ransomware":     "Ransomware is a type of attack that locks all your files and demands a payment to get them back. It can make your computer completely unusable.",
    "spyware":        "Spyware secretly monitors everything you do on your device — recording your keystrokes, passwords, and browsing activity — and sends that data to criminals.",
    "adware":         "Adware bombards your device with unwanted advertisements. It can also track your browsing habits and slow down your system.",
    "malware":        "Malware is a general term for malicious software designed to damage your device, steal your data, or gain unauthorized access.",
    "virus":          "A computer virus is malicious code that attaches itself to your files and spreads through your system, corrupting or deleting data.",
    "worm":           "A worm is self-spreading malware that automatically replicates across networks and devices without any action from you.",
    "backdoor":       "A backdoor secretly opens a hidden entry point into your device, allowing attackers to access it remotely at any time.",
    "rootkit":        "A rootkit deeply embeds itself in your system to hide other malware and give attackers long-term undetected access to your device.",
    "keylogger":      "A keylogger records every key you press — including passwords, credit card numbers, and personal messages — and sends them to attackers.",
    "exploit":        "An exploit takes advantage of a software vulnerability or bug to gain unauthorized control of your device.",
    "dropper":        "A dropper is a type of malware that secretly downloads and installs other harmful programs onto your device.",
    "downloader":     "A downloader connects to the internet to pull in more malicious software onto your system without your permission.",
    "botnet":         "Botnet malware turns your device into a remote-controlled robot, which criminals use to attack other systems or send spam.",
    "miner":          "A crypto miner secretly uses your device's processing power to generate cryptocurrency for attackers, slowing your system down significantly.",
    "cryptominer":    "A crypto miner secretly uses your device's processing power to generate cryptocurrency for attackers, slowing your system down significantly.",
    "stealer":        "An information stealer harvests sensitive data like passwords, browser cookies, and credit card details stored on your device.",
    "banker":         "A banker trojan specifically targets online banking sessions, injecting fake forms to steal your banking credentials and account details.",
    "clickfraud":     "Click fraud malware secretly clicks on ads in the background, generating fake revenue for criminals while draining your internet data.",
    "riskware":       "Riskware is software that is not directly malicious but can be exploited by attackers to compromise your security.",
    "pua":            "A potentially unwanted application is software that you likely did not intend to install, which may slow your device or collect your data.",
    "grayware":       "Grayware refers to software that behaves in an unwanted or suspicious way, without being fully classified as malware.",
    "dialer":         "A dialer illegally connects your device to premium-rate phone numbers, racking up charges on your phone bill.",
    "flooders":       "Flooding malware overwhelms networks or servers with traffic, causing outages and denial of service.",
    "spam":           "Spam-related malware uses your device to send mass unsolicited emails, often spreading further infections.",
    "scareware":      "Scareware tricks you into thinking your computer is infected with fake alerts, pushing you to buy fake security software.",
    "man-in-middle":  "A man-in-the-middle attack intercepts your communications — like between you and your bank — allowing attackers to read or alter the data in transit.",
    "credential":     "Credential theft malware is designed to steal your usernames and passwords for websites, email, or banking accounts.",
    "injector":       "An injector inserts malicious code into legitimate running programs to hide itself and perform attacks from within trusted software.",
};

// Looks up an explanation for a threat type string (case-insensitive, partial-match)
function explainThreat(threatType) {
    if (!threatType) return null;
    const lower = threatType.toLowerCase();
    for (const [key, explanation] of Object.entries(THREAT_EXPLANATIONS)) {
        if (lower.includes(key)) return explanation;
    }
    return null;
}

// ─── Cryptographic Helpers ────────────────────────────────────────────────────
async function computeFileHash(file) {
    const buffer = await file.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

// Local rule-based narration — always works, no API needed
function localNarration(d) {
    const mal  = d.malicious  || 0;
    const sus  = d.suspicious || 0;
    const har  = d.harmless   || 0;
    const und  = d.undetected || 0;
    const det  = mal + sus;
    const tot  = mal + sus + har + und || 72;
    const kind = { url:"URL", file:"file", domain:"domain", ip:"IP address" }[d.kind] || "target";
    const subj = d.subject || "the scanned target";

    if (det === 0)
        return `TraceX has completed the scan of ${subj}. All ${tot} security engines returned a completely clean result. This ${kind} appears to be safe to use.`;

    // Build unique threat type list from flagged engine results
    const rawTypes = [...new Set(
        (d.flagged_engines || [])
            .map(v => v.result)
            .filter(r => r && r.length > 0 && !["malicious","suspicious","flagged"].includes(r.toLowerCase()))
            .map(r => r.split(/[.\/\\]/)[0].trim())
            .filter(r => r.length > 1 && r.length < 40)
    )].slice(0, 3);

    const engineNames = (d.flagged_engines || []).slice(0, 2).map(v => v.name).join(" and ");

    // Find the first threat type for which we have a plain-English explanation
    let definitionSentence = "";
    for (const t of rawTypes) {
        const explanation = explainThreat(t);
        if (explanation) {
            definitionSentence = ` ${explanation}`;
            break;
        }
    }

    // If no definition found, fall back to just naming the threat
    let threatNameStr = "";
    if (!definitionSentence && rawTypes.length > 0) {
        threatNameStr = ` The detected threats are: ${rawTypes.join(", ")}.`;
    }

    const engineStr = engineNames ? ` Flagged by engines including ${engineNames}.` : "";

    if (det <= 3)
        return `TraceX scanned ${subj}. ${det} out of ${tot} security engines flagged it as suspicious.${definitionSentence}${threatNameStr}${engineStr} The overall risk is low, but proceed with caution.`;
    if (det <= 15)
        return `Warning! TraceX found that ${det} out of ${tot} security engines flagged ${subj} as dangerous.${definitionSentence}${threatNameStr}${engineStr} This ${kind} carries a moderate risk — it is advisable to avoid it.`;
    return `High risk alert! TraceX detected that ${det} out of ${tot} security engines flagged ${subj} as malicious.${definitionSentence}${threatNameStr}${engineStr} Do NOT open, download, or interact with this ${kind}. It is very likely harmful.`;
}

function setVoiceBtn(state) {
    const btn = document.getElementById("btn-voice");
    if (!btn) return;
    if (state === "loading") {
        btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Thinking...';
        btn.disabled  = true;
    } else if (state === "speaking") {
        btn.innerHTML = '<i class="fa-solid fa-stop"></i> Stop';
        btn.disabled  = false;
    } else {
        btn.innerHTML = '<i class="fa-solid fa-volume-high"></i> AI Voice';
        btn.disabled  = false;
    }
}

function stopVoice() {
    window.speechSynthesis.cancel();
    _voiceSpeaking = false;
    setVoiceBtn("idle");
    const wave = document.getElementById("voice-wave");
    if (wave) wave.classList.remove("active");
}

function speakText(text) {
    window.speechSynthesis.cancel();
    const utter   = new SpeechSynthesisUtterance(text);
    utter.rate    = 0.95;
    utter.pitch   = 1.0;
    utter.volume  = 1.0;

    // Prefer a natural English voice
    const voices    = window.speechSynthesis.getVoices();
    const preferred = voices.find(v => /en[-_]?(GB|US|AU)/i.test(v.lang) && !v.name.includes("Google"))
                   || voices.find(v => /en/i.test(v.lang))
                   || voices[0];
    if (preferred) utter.voice = preferred;

    utter.onstart = () => {
        _voiceSpeaking = true;
        setVoiceBtn("speaking");
        const wave = document.getElementById("voice-wave");
        if (wave) wave.classList.add("active");
    };
    utter.onend = utter.onerror = () => {
        _voiceSpeaking = false;
        setVoiceBtn("idle");
        const wave = document.getElementById("voice-wave");
        if (wave) wave.classList.remove("active");
    };
    _voiceUtter = utter;
    setTimeout(() => window.speechSynthesis.speak(utter), 150);
    setVoiceBtn("speaking");
}

async function triggerVoice() {
    if (_voiceSpeaking) { stopVoice(); return; }
    if (!_voiceData)    return;

    setVoiceBtn("loading");
    const panel      = document.getElementById("voice-panel");
    const transcript = document.getElementById("voice-transcript");
    panel.style.display = "block";
    transcript.textContent = "Generating AI analysis...";

    let speechText = null;

    // Try to get Gemini narration from server
    try {
        const res  = await fetch(window.location.origin + "/api/voice-analysis", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({
                subject:    _voiceData.subject,
                kind:       _voiceData.kind       || "url",
                malicious:  _voiceData.malicious  || 0,
                suspicious: _voiceData.suspicious || 0,
                harmless:   _voiceData.harmless   || 0,
                undetected: _voiceData.undetected || 0,
                flagged_engines: _voiceData.flagged_engines || []
            })
        });
        const json = await res.json();
        // Use server text only if it came back clean (no error field)
        if (res.ok && json.speech && !json.error) {
            speechText = json.speech;
        }
    } catch (_) {
        // Network error — will fall through to local narration
    }

    // Always fall back to local narration if Gemini wasn't available
    if (!speechText) {
        speechText = localNarration(_voiceData);
    }

    transcript.textContent = speechText;
    speakText(speechText);
}


// ─── Render Results ──────────────────────────────────────────────────────────
function saveToHistory(data, input, isFile, filename) {
    const malicious  = data.malicious  || 0;
    const suspicious = data.suspicious || 0;
    const detections = malicious + suspicious;
    const total      = data.total || (malicious + suspicious + (data.harmless||0) + (data.undetected||0)) || 72;
    
    const entry = {
        id: Date.now(),
        uid: currentUser ? currentUser.uid : 'guest',
        subject: isFile ? (filename || input) : input,
        kind: data.kind || (isFile ? 'file' : detectInputType(input)),
        malicious,
        suspicious,
        detections,
        total,
        date: new Date().toISOString(),
        verdict: detections > 0 ? (detections > 3 ? 'danger' : 'warning') : 'safe'
    };

    const history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");
    history.unshift(entry);
    localStorage.setItem("tg_scan_history", JSON.stringify(history.slice(0, 200))); 
}

function showResults(data, inputValue, isFile, filename) {
    saveToHistory(data, inputValue, isFile, filename);

    // ── Robustly compute detections from raw counts (never trust data.detections alone)
    const malicious  = data.malicious  || 0;
    const suspicious = data.suspicious || 0;
    const harmless   = data.harmless   || 0;
    const undetected = data.undetected || 0;
    const detections = malicious + suspicious;           // real detection count
    const total      = data.total
        || (malicious + suspicious + harmless + undetected)
        || 72;
    const vendors    = data.vendors ?? [];
    const meta       = data.meta    ?? {};


    // Switch pages
    document.getElementById("page-home").style.display = "none";
    const pr = document.getElementById("page-reports");
    if (pr) pr.style.display = "none";
    const resultsPage = document.getElementById("page-results");
    
    // Clear inline styles that might be lingering from the 'goHome' exit animation
    resultsPage.style.opacity = "1";
    resultsPage.style.transform = "none";
    resultsPage.style.display = "flex";

    // Reset vendor grid expansion
    const vg = document.getElementById("vendor-grid");
    if (vg) vg.classList.remove("expanded");
    const vsm = document.getElementById("vendor-show-more");
    if (vsm) vsm.style.display = "flex";

    // ── Banner
    const verdict = getVerdictLabel(detections, total);
    const banner  = document.getElementById("result-banner");
    banner.className = "result-banner";
    if (verdict.cls !== "safe") banner.classList.add(verdict.cls);
    document.getElementById("banner-icon").className = `fa-solid ${verdict.icon} banner-icon`;
    document.getElementById("banner-text").textContent = verdict.text;

    // ── Meta block
    const displayLabel = isFile ? (filename || "uploaded_file") : inputValue;
    const domain = isFile
        ? (meta.name || filename)
        : (data.query || inputValue);

    document.getElementById("meta-url").textContent  = displayLabel;
    document.getElementById("meta-domain").textContent = domain;
    document.getElementById("ms-status").textContent  = isFile ? "Scanned" : "Analyzed";
    document.getElementById("ms-date").textContent    = "just now";

    // Content type / country / file type
    const contentTypes = {
        url:    "text/html",
        domain: meta.registrar ? `Registrar: ${meta.registrar}` : "domain",
        ip:     meta.country   ? `Country: ${meta.country}` : "IP address",
        file:   meta.type      || "file"
    };
    document.getElementById("ms-content").textContent =
        isFile ? (meta.type || "file") : (contentTypes[data.kind] || "text/html");

    // ── Tags
    const tagEl = document.getElementById("meta-tags");
    let tags = [];
    if (isFile)            tags = [meta.type || "file", ...(meta.tags || []).slice(0, 3)];
    else if (data.kind === "ip")     tags = [meta.country, meta.as_owner].filter(Boolean);
    else if (data.kind === "domain") tags = (meta.tags || []).slice(0, 4);
    else                   tags = ["text/html", "external-resources", "iframes"];
    tagEl.innerHTML = tags.map(t => `<span class="meta-tag">${t}</span>`).join("");

    // ── Gauge
    animateGauge(detections, total);
    document.getElementById("legend-label").textContent = detections > 0 ? "Detections" : "Community Score";
    document.getElementById("legend-num").textContent   = detections > 0 ? detections : "✓ Clean";

    // ── Background glow tint
    const bgGlow = document.getElementById("bg-glow");
    if (detections === 0)
        bgGlow.style.background = "radial-gradient(ellipse at center, rgba(34,211,163,0.06) 0%, transparent 70%)";
    else if (detections <= Math.ceil(total * 0.05))
        bgGlow.style.background = "radial-gradient(ellipse at center, rgba(245,166,35,0.06) 0%, transparent 70%)";
    else
        bgGlow.style.background = "radial-gradient(ellipse at center, rgba(240,69,96,0.06) 0%, transparent 70%)";

    // ── Vendor Filter Chips + Grid
    const malCount  = vendors.filter(v => v.status === "malicious").length;
    const susCount  = vendors.filter(v => v.status === "suspicious").length;
    const harmCount = vendors.filter(v => v.status === "harmless").length;
    const undetCount= vendors.filter(v => v.status === "undetected" || (v.status !== "malicious" && v.status !== "suspicious" && v.status !== "harmless")).length;
    const totalEng  = vendors.length;

    // Inject filter chips
    const filterBar = document.getElementById("vendor-filter-bar");
    filterBar.innerHTML = `
        <button class="vfilter active" data-filter="all">All <span>${totalEng}</span></button>
        <button class="vfilter" data-filter="malicious">Malicious <span>${malCount}</span></button>
        <button class="vfilter" data-filter="suspicious">Suspicious <span>${susCount}</span></button>
        <button class="vfilter" data-filter="harmless">Clean <span>${harmCount}</span></button>
        <button class="vfilter" data-filter="undetected">Undetected <span>${undetCount}</span></button>`;

    // Sort: malicious first → suspicious → harmless → undetected
    const order = { malicious:0, suspicious:1, harmless:2, undetected:3 };
    const sorted = [...vendors].sort((a, b) =>
        (order[a.status] ?? 3) - (order[b.status] ?? 3));

    function renderVendorGrid(filter) {
        const grid = document.getElementById("vendor-grid");
        grid.innerHTML = "";

        const list = filter === "all"
            ? sorted
            : sorted.filter(v => {
                if (filter === "undetected")
                    return v.status !== "malicious" && v.status !== "suspicious" && v.status !== "harmless";
                return v.status === filter;
            });

        if (list.length === 0) {
            grid.innerHTML = `<div style="grid-column:1/-1;padding:2rem;text-align:center;color:var(--text-muted);font-size:0.9rem;">No engines in this category</div>`;
            return;
        }

        // Render pairs: each .vendor-row-group holds 2 cells side-by-side
        for (let i = 0; i < list.length; i += 2) {
            const group = document.createElement("div");
            group.className = "vendor-row-group";

            [list[i], list[i + 1]].forEach(v => {
                if (!v) { group.appendChild(document.createElement("div")); return; }

                let icon, cls, label;
                switch (v.status) {
                    case "malicious":
                        icon  = '<i class="fa-solid fa-circle-xmark"></i>';
                        cls   = "malicious";
                        label = v.result || "Malicious";
                        break;
                    case "suspicious":
                        icon  = '<i class="fa-solid fa-triangle-exclamation"></i>';
                        cls   = "suspicious";
                        label = v.result || "Suspicious";
                        break;
                    case "harmless":
                        icon  = '<i class="fa-solid fa-circle-check"></i>';
                        cls   = "clean";
                        label = "Clean";
                        break;
                    default:
                        icon  = '<i class="fa-regular fa-circle"></i>';
                        cls   = "undetected";
                        label = "Undetected";
                }

                const cell = document.createElement("div");
                cell.className = "vendor-cell";
                cell.innerHTML = `
                    <span class="vendor-name">${v.name}</span>
                    <span class="vendor-status ${cls}">${icon} ${label}</span>`;
                group.appendChild(cell);
            });
            grid.appendChild(group);
        }
    }

    // Initial render — show all
    renderVendorGrid("all");

    // Filter chip click handlers
    filterBar.querySelectorAll(".vfilter").forEach(btn => {
        btn.addEventListener("click", () => {
            filterBar.querySelectorAll(".vfilter").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            renderVendorGrid(btn.getAttribute("data-filter"));
        });
    });



    // ── Details Tab
    const detailsEl = document.getElementById("details-table");
    detailsEl.innerHTML = "";
    const rows = buildDetailsRows(data, inputValue, isFile, filename, meta);
    rows.forEach(r => {
        const div = document.createElement("div");
        div.className = "detail-row";
        const valSpan = document.createElement("span");
        valSpan.className = "detail-val";
        valSpan.textContent = r.val;
        if (r.id) valSpan.id = r.id;
        const keySpan = document.createElement("span");
        keySpan.className = "detail-key";
        keySpan.textContent = r.key;
        div.appendChild(keySpan);
        div.appendChild(valSpan);
        detailsEl.appendChild(div);
    });

    // Async WHOIS enrichment for domains and URLs
    if (!isFile && (data.kind === "domain" || data.kind === "url")) {
        fetchAndDisplayWhois(data.query || inputValue);
    }

    // ── Location Tab
    const locEl = document.getElementById("location-content");
    if (locEl) {
        locEl.innerHTML = "";
        
        if (isFile) {
            locEl.innerHTML = `
                <div style="text-align:center;padding:4rem 2rem;color:var(--text-muted);">
                    <i class="fa-solid fa-file-shield" style="font-size:3rem;margin-bottom:1rem;opacity:0.3;"></i>
                    <p>Location data is not available for local files. Position data is only applicable to URLs, Domains, and IP addresses.</p>
                </div>`;
        } else if (data.geo && data.geo.status === "success") {
            const g = data.geo;
            const lat = g.lat;
            const lon = g.lon;
            
            locEl.innerHTML = `
                <div class="geo-cards">
                    <div class="geo-card">
                        <span class="gc-label">Country</span>
                        <span class="gc-value">${g.country} (${g.countryCode})</span>
                    </div>
                    <div class="geo-card">
                        <span class="gc-label">City / Region</span>
                        <span class="gc-value">${g.city}, ${g.regionName}</span>
                    </div>
                    <div class="geo-card">
                        <span class="gc-label">ISP / Organization</span>
                        <span class="gc-value">${g.isp || g.org}</span>
                    </div>
                    <div class="geo-card">
                        <span class="gc-label">IP Address</span>
                        <span class="gc-value">${g.query}</span>
                    </div>
                    <div class="geo-card">
                        <span class="gc-label">Timezone</span>
                        <span class="gc-value">${g.timezone}</span>
                    </div>
                    <div class="geo-card">
                        <span class="gc-label">Coordinates</span>
                        <span class="gc-value">${lat}, ${lon}</span>
                    </div>
                </div>
            `;
        } else {
            locEl.innerHTML = `
                <div style="text-align:center;padding:4rem 2rem;color:var(--text-muted);">
                    <i class="fa-solid fa-earth-americas" style="font-size:3rem;margin-bottom:1rem;opacity:0.3;"></i>
                    <p>Failed to retrieve geolocation for this target. It may be using a private network or the registration info is hidden.</p>
                </div>`;
        }
    }

    // ── Community Tab
    const totalCommunity = malicious + suspicious + harmless + undetected;
    document.getElementById("community-count").textContent = totalCommunity;
    const votesEl = document.getElementById("community-votes");
    votesEl.innerHTML = `
        <div class="community-card">
            <div class="cc-head">
                <span style="color:var(--text-main);font-size:1rem;font-weight:700;">Engine Analysis Summary</span>
            </div>
            <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:1rem;margin-top:1rem;">
                <div class="stat-box">
                    <div class="stat-num" style="color:#f04560;">${malicious}</div>
                    <div class="stat-lbl">Malicious</div>
                </div>
                <div class="stat-box">
                    <div class="stat-num" style="color:#f5a623;">${suspicious}</div>
                    <div class="stat-lbl">Suspicious</div>
                </div>
                <div class="stat-box">
                    <div class="stat-num" style="color:#22d3a3;">${harmless}</div>
                    <div class="stat-lbl">Harmless</div>
                </div>
                <div class="stat-box">
                    <div class="stat-num" style="color:#484f63;">${undetected}</div>
                    <div class="stat-lbl">Undetected</div>
                </div>
            </div>
        </div>`;

    resultsPage.scrollTop = 0;
    window.scrollTo(0, 0);

    // ── Store for AI Voice button
    stopVoice();
    document.getElementById("voice-panel").style.display     = "none";
    document.getElementById("voice-transcript").textContent  = "";
    setVoiceBtn("idle");

    _voiceData = {
        subject:    isFile ? (filename || "uploaded_file") : inputValue,
        kind:       isFile ? "file" : (data.kind || "url"),
        malicious,
        suspicious,
        harmless,
        undetected,
        // Capture ALL flagged engines with their specific threat result for rich narration
        flagged_engines: vendors
            .filter(v => v.status === "malicious" || v.status === "suspicious")
            .map(v => ({
                name:     v.name,
                result:   v.result   || (v.status === "malicious" ? "Malicious" : "Suspicious"),
                status:   v.status
            }))
    };
}

// ─── Root Domain Extractor ───────────────────────────────────────────────────
function getRootDomain(url) {
    try {
        // Add protocol if missing so URL can be parsed
        const full = url.startsWith("http") ? url : `https://${url}`;
        const host = new URL(full).hostname;
        const parts = host.split(".");
        // Return last two segments: e.g. web.whatsapp.com → whatsapp.com
        return parts.length >= 2 ? parts.slice(-2).join(".") : host;
    } catch(e) {
        // Fallback: strip protocol manually
        const host = url.replace(/https?:\/\//i, "").split("/")[0];
        const parts = host.split(".");
        return parts.length >= 2 ? parts.slice(-2).join(".") : host;
    }
}

function buildDetailsRows(data, input, isFile, filename, meta) {
    if (isFile) {
        return [
            { key: "File Name",      val: meta.name || filename || "uploaded_file" },
            { key: "File Type",      val: meta.type || "Unknown" },
            { key: "File Size",      val: meta.size ? formatBytes(meta.size) : "N/A" },
            { key: "MD5",            val: meta.md5   || "N/A" },
            { key: "SHA-1",          val: meta.sha1  || "N/A" },
            { key: "SHA-256",        val: meta.sha256 || "N/A" },
            { key: "Magic",          val: meta.magic || "N/A" },
            { key: "Tags",           val: (meta.tags || []).join(", ") || "None" },
            { key: "Analysis Date",  val: new Date().toLocaleString() },
        ];
    }
    if (data.kind === "ip") {
        return [
            { key: "IP Address",     val: data.query || input },
            { key: "Country",        val: meta.country || "N/A" },
            { key: "ASN",            val: meta.asn   || "N/A" },
            { key: "AS Owner",       val: meta.as_owner || "N/A" },
            { key: "Reputation",     val: meta.reputation ?? "N/A" },
            { key: "Analysis Date",  val: new Date().toLocaleString() },
        ];
    }
    // Domain or URL — use WHOIS placeholders that get filled async
    const rootDomain = getRootDomain(data.query || input);
    return [
        ...(data.kind === "url" ? [{ key: "Submitted URL", val: input }] : []),
        { key: "Domain Name",    val: rootDomain, id: "detail-domain-name" },
        { key: "Registrar Name", val: "Looking up...", id: "detail-registrar" },
        { key: "Creation Date",  val: "Looking up...", id: "detail-creation" },
        { key: "Domain Age",     val: "Looking up...", id: "detail-age" },
        { key: "Domain Status",  val: "Looking up...", id: "detail-status" },
        { key: "Analysis Date",  val: new Date().toLocaleString() },
    ];
}

// Fetch real WHOIS data and update the detail rows in-place
async function fetchAndDisplayWhois(urlOrDomain) {
    try {
        const res = await fetch(window.location.origin + "/api/whois", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ url: urlOrDomain })
        });
        const w = await res.json();

        const set = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };

        set("detail-domain-name", w.domain       || getRootDomain(urlOrDomain));
        set("detail-registrar",   w.registrar     || "Unknown");
        set("detail-creation",    w.creation_label || "Unknown");
        set("detail-age",         w.domain_age    || "Unknown");
        set("detail-status",      w.status        || "Unknown");
    } catch(e) {
        ["detail-registrar","detail-creation","detail-age","detail-status"].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.textContent = "Unavailable";
        });
    }
}

function calculateAge(timestamp) {
    if (!timestamp) return "N/A";
    try {
        const created = new Date(timestamp * 1000);
        const now = new Date();
        const diff = now - created;
        const years = Math.floor(diff / (1000 * 60 * 60 * 24 * 365.25));
        const months = Math.floor((diff % (1000 * 60 * 60 * 24 * 365.25)) / (1000 * 60 * 60 * 24 * 30.4375));
        if (years < 0) return "N/A";
        if (years > 0) return `${years} Years, ${months} Months`;
        return `${months} Months`;
    } catch(e) { return "N/A"; }
}

function formatBytes(bytes) {
    if (bytes < 1024)           return `${bytes} B`;
    if (bytes < 1024 * 1024)    return `${(bytes/1024).toFixed(1)} KB`;
    return `${(bytes/(1024*1024)).toFixed(2)} MB`;
}

// ─── Scanning Overlay ────────────────────────────────────────────────────────
const SCAN_MESSAGES = [
    "Initializing scan engines...",
    "Submitting to VirusTotal...",
    "Resolving reputation feeds...",
    "Running heuristic analysis...",
    "Querying threat intelligence...",
    "Waiting for engine results...",
    "Cross-referencing databases...",
    "Computing risk score...",
    "Finalizing analysis...",
];

function showOverlay() {
    document.getElementById("scanning-overlay").classList.add("active");
    document.getElementById("scan-progress-fill").style.width = "0%";
    document.getElementById("scan-status-text").textContent = SCAN_MESSAGES[0];
    document.getElementById("scan-count-text").textContent = "Connecting to VirusTotal...";
}

function hideOverlay() {
    document.getElementById("scanning-overlay").classList.remove("active");
}

function tickOverlay(progress, engines, total) {
    document.getElementById("scan-progress-fill").style.width = `${progress}%`;
    document.getElementById("scan-count-text").textContent = `${engines} / ${total} engines checked`;
    const idx = Math.min(Math.floor(progress / (100 / SCAN_MESSAGES.length)), SCAN_MESSAGES.length - 1);
    document.getElementById("scan-status-text").textContent = SCAN_MESSAGES[idx];
}

function startFakeProgress(getTotal) {
    let progress   = 0;
    let phase1Int  = null;
    let phase2Int  = null;

    // ── Phase 1: rush very quickly from 0 → 92% (every 60ms)
    phase1Int = setInterval(() => {
        const total = getTotal() || 72;
        progress += Math.random() * 8 + 5; // Much faster increment

        if (progress >= 92) {
            progress = 92;
            clearInterval(phase1Int);

            // ── Phase 2: tick remaining engines very fast
            let engineTick = Math.floor((progress / 100) * total);
            tickOverlay(progress, engineTick, total);

            phase2Int = setInterval(() => {
                const t = getTotal() || 72;
                if (engineTick < t - 1) engineTick += 2; // Incremental jump
                if (engineTick >= t) engineTick = t - 1;

                progress = Math.min(92 + (engineTick / t) * 7.5, 99.5);
                tickOverlay(progress, engineTick, t);
            }, 100);
        } else {
            const engines = Math.floor((progress / 100) * (getTotal() || 72));
            tickOverlay(progress, engines, getTotal() || 72);
        }
    }, 60);

    return {
        clear() {
            clearInterval(phase1Int);
            clearInterval(phase2Int);
        }
    };
}

function goHome() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
    const navHome = document.getElementById("nav-home");
    if (navHome) navHome.classList.add("active");

    const pages = {
        home:       document.getElementById("page-home"),
        results:    document.getElementById("page-results"),
        history:    document.getElementById("page-history"),
        reports:    document.getElementById("page-reports"),
        collection: document.getElementById("page-collection"),
        about:      document.getElementById("page-about")
    };

    // Reset results page state
    if (pages.results) {
        pages.results.style.opacity = '0';
        pages.results.style.transform = 'translateY(-20px)';
    }

    setTimeout(() => {
        Object.values(pages).forEach(p => { if(p) p.style.display = "none"; });

        if (pages.home) {
            pages.home.style.display = "flex";
            pages.home.style.opacity = '0';
            pages.home.style.transform = 'translateY(20px)';

            requestAnimationFrame(() => {
                pages.home.style.transition = 'opacity 0.4s ease, transform 0.4s cubic-bezier(0.34, 1.56, 0.64, 1)';
                pages.home.style.opacity = '1';
                pages.home.style.transform = 'translateY(0)';
            });
        }
    }, 200);

    const bgGlow = document.getElementById("bg-glow");
    if (bgGlow) bgGlow.style.background = "";
    selectedFile = null;
    const nameDisplay = document.getElementById("file-name-display");
    if (nameDisplay) nameDisplay.textContent = "";
    const scanFileBtn = document.getElementById("btn-scan-file");
    if (scanFileBtn) scanFileBtn.style.display = "none";
    const fi = document.getElementById("file-input");
    if (fi) fi.value = "";

    // Reset result tabs
    document.querySelectorAll(".res-tab").forEach(t => t.classList.remove("active"));
    const defaultTab = document.querySelector('.res-tab[data-rtab="detection"]');
    if (defaultTab) defaultTab.classList.add("active");
    document.querySelectorAll(".res-pane").forEach(p => p.classList.remove("active"));
    const defaultPane = document.getElementById("rtab-detection");
    if (defaultPane) defaultPane.classList.add("active");

    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ─── Error Toast ──────────────────────────────────────────────────────────────
function showError(message) {
    let toast = document.getElementById("error-toast");
    if (!toast) {
        toast = document.createElement("div");
        toast.id = "error-toast";
        toast.style.cssText = `
            position:fixed; bottom:2rem; left:50%; transform:translateX(-50%);
            background:#1e1014; border:1px solid rgba(240,69,96,0.4);
            color:#f04560; padding:1rem 2rem; border-radius:10px;
            font-size:0.9rem; font-weight:500; z-index:1000;
            box-shadow:0 10px 30px rgba(0,0,0,0.4);
            display:flex; align-items:center; gap:0.7rem;`;
        document.body.appendChild(toast);
    }
    toast.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i> ${message}`;
    toast.style.display = "flex";
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => { toast.style.display = "none"; }, 6000);
}

// ─── Go Home ──────────────────────────────────────────────────────────────────
// Initialized in consolidated goHome above

// ─── Tab Switching ────────────────────────────────────────────────────────────
function initHomeTabs() {
    document.querySelectorAll(".tab-btn").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
            tab.classList.add("active");
            document.getElementById(`tab-${tab.getAttribute("data-tab")}`)?.classList.add("active");
        });
    });
}

function initResultTabs() {
    document.querySelectorAll(".res-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".res-tab").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".res-pane").forEach(p => p.classList.remove("active"));
            tab.classList.add("active");
            document.getElementById(`rtab-${tab.getAttribute("data-rtab")}`)?.classList.add("active");
        });
    });
}

// ─── Main ─────────────────────────────────────────────────────────────────────
let selectedFile  = null;
let lastScanInput = null;
let lastScanIsFile = false;
let knownTotal    = 72;

document.addEventListener("DOMContentLoaded", () => {
    // ── Scroll-based navbar effect
    const navbar = document.querySelector('.navbar');
    window.addEventListener('scroll', () => {
        if (window.scrollY > 50) {
            navbar.classList.add('scrolled');
        } else {
            navbar.classList.remove('scrolled');
        }
    });

    initHomeTabs();
    initResultTabs();

    // ── URL Scan
    async function doURLScan() {
        const url = document.getElementById("url-input").value.trim();
        if (!url) { document.getElementById("url-input").focus(); return; }
        lastScanInput  = url;
        lastScanIsFile = false;

        // ── Smart Routing: If it looks like a bare domain, use domain scan instead of URL scan
        const domainRegex = /^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}$/;
        const isBareDomain = domainRegex.test(url);

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);
        try {
            let data;
            if (isBareDomain) {
                // Route to Search/Domain API for richer metadata (like creation_date)
                const res = await fetch(window.location.origin + "/api/search", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ query: url })
                });
                if (!res.ok) throw new Error("Search failed");
                data = await res.json();
            } else {
                data = await scanURL(url);
            }
            
            knownTotal  = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Analysis complete!";
            setTimeout(() => { hideOverlay(); showResults(data, url, false, null); }, 400);
        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Scan failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-url").addEventListener("click", doURLScan);
    document.getElementById("url-input").addEventListener("keydown", e => { if (e.key === "Enter") doURLScan(); });

    // ── File Upload
    const fileInput       = document.getElementById("file-input");
    const dropZone        = document.getElementById("drop-zone");
    const fileNameDisplay = document.getElementById("file-name-display");
    const scanFileBtn     = document.getElementById("btn-scan-file");

    document.getElementById("btn-choose-file").addEventListener("click", () => fileInput.click());

    function handleFileSelect(file) {
        if (file.size > 150 * 1024 * 1024) {
            showError("File too large. Maximum allowed size is 150 MB.");
            fileInput.value = "";
            return;
        }
        selectedFile = file;
        fileNameDisplay.textContent = `📄 ${file.name}`;
        scanFileBtn.style.display   = "flex";
        fileInput.value = ""; // Reset to allow selecting the same file again
    }

    dropZone.addEventListener("click", (e) => {
        // Prevent double triggers if they explicitly clicked the choose file button or input
        if (e.target.id !== "btn-choose-file" && e.target.id !== "file-input") {
            fileInput.click();
        }
    });

    fileInput.addEventListener("change", e => { if (e.target.files[0]) handleFileSelect(e.target.files[0]); });
    dropZone.addEventListener("dragover", e => { e.preventDefault(); dropZone.classList.add("drag-over"); });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
    dropZone.addEventListener("drop", e => {
        e.preventDefault();
        dropZone.classList.remove("drag-over");
        if (e.dataTransfer.files[0]) handleFileSelect(e.dataTransfer.files[0]);
    });

    async function doFileScan() {
        if (!selectedFile) return;
        lastScanInput  = selectedFile.name;
        lastScanIsFile = true;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);
        
        try {
            // ── FAST PATH: Compute hash locally and check if VT already knows this file
            // This avoids uploading the entire file if it's already been scanned before.
            tickOverlay(10, 0, knownTotal);
            document.getElementById("scan-status-text").textContent = "Computing file signature...";
            
            const fileHash = await computeFileHash(selectedFile);
            
            document.getElementById("scan-status-text").textContent = "Checking global cache...";
            const cacheRes = await fetch(`${API_BASE}/search`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: fileHash, uid: currentUser ? currentUser.uid : null })
            });

            if (cacheRes.ok) {
                const data = await cacheRes.json();
                knownTotal = data.total || 72;
                prog.clear();
                tickOverlay(100, knownTotal, knownTotal);
                document.getElementById("scan-status-text").textContent = "Found in cache! Loading results...";
                setTimeout(() => { hideOverlay(); showResults(data, selectedFile.name, true, selectedFile.name); }, 400);
                return;
            }

            // ── SLOW PATH: Upload the file if not in cache
            document.getElementById("scan-status-text").textContent = "File unknown. Uploading for analysis...";
            const data = await scanFile(selectedFile);
            
            knownTotal  = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Analysis complete!";
            setTimeout(() => { hideOverlay(); showResults(data, selectedFile.name, true, selectedFile.name); }, 400);
        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Scan failed: ${err.message}`);
        }
    }

    scanFileBtn.addEventListener("click", doFileScan);

    // ── Search
    async function doSearch() {
        const query = document.getElementById("search-input").value.trim();
        if (!query) { document.getElementById("search-input").focus(); return; }
        lastScanInput  = query;
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);
        try {
            const data = await scanSearch(query);
            knownTotal  = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Analysis complete!";
            setTimeout(() => { hideOverlay(); showResults(data, query, false, null); }, 400);
        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Search failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-search").addEventListener("click", doSearch);
    document.getElementById("search-input").addEventListener("keydown", e => { if (e.key === "Enter") doSearch(); });

    // ── Global Top Search
    async function doGlobalSearch() {
        const input = document.getElementById("global-search-input");
        if (!input) return;
        const query = input.value.trim();
        if (!query) { input.focus(); return; }
        
        // Context-aware search: If on Collection page, filter instead of scan
        const colPage = document.getElementById("page-collection");
        if (colPage && colPage.style.display !== "none") {
            const colSearch = document.getElementById("collection-search-input");
            if (colSearch) colSearch.value = query;
            renderCollections(query);
            return;
        }
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);
        try {
            // Auto-detect if it's a URL to scan or a Search query
            const type = detectInputType(query);
            let data;
            if (type === "url") {
                data = await scanURL(query);
            } else {
                data = await scanSearch(query);
            }
            
            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Analysis complete!";
            setTimeout(() => { hideOverlay(); showResults(data, query, false, null); }, 400);
        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Analysis failed: ${err.message}`);
        }
    }

    const globalBtn = document.getElementById("btn-global-search");
    const globalInput = document.getElementById("global-search-input");
    if (globalBtn) globalBtn.addEventListener("click", doGlobalSearch);
    if (globalInput) {
        globalInput.addEventListener("keydown", e => { if (e.key === "Enter") doGlobalSearch(); });
        // Real-time filtering when on collection page
        globalInput.addEventListener("input", (e) => {
            const colPage = document.getElementById("page-collection");
            if (colPage && colPage.style.display !== "none") {
                const query = e.target.value.trim();
                const colSearch = document.getElementById("collection-search-input");
                if (colSearch) colSearch.value = query;
                renderCollections(query);
            }
        });
    }

    // ── Reanalyze
    document.getElementById("btn-reanalyze").addEventListener("click", async () => {
        if (!lastScanInput) return;
        if (lastScanIsFile && selectedFile) {
            await doFileScan();
        } else if (lastScanInput.startsWith("http")) {
            document.getElementById("url-input").value = lastScanInput;
            await doURLScan();
        } else {
            document.getElementById("search-input").value = lastScanInput;
            await doSearch();
        }
    });

    // ── Navigation (Home & Reports)
    document.getElementById("logo-home").addEventListener("click", goHome);
    document.getElementById("btn-newsearch").addEventListener("click", goHome);
    document.getElementById("nav-home").addEventListener("click", e => { e.preventDefault(); goHome(); });

    const navReports = document.getElementById("nav-reports");
    const reportsPage = document.getElementById("page-reports");
    if (navReports && reportsPage) {
        navReports.addEventListener("click", e => {
            e.preventDefault();
            document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
            navReports.classList.add("active");

            document.getElementById("page-home").style.display = "none";
            document.getElementById("page-results").style.display = "none";
            reportsPage.style.display = "flex";
        });
    }

    const navAbout = document.getElementById("nav-about");
    if (navAbout) {
        navAbout.addEventListener("click", e => {
            e.preventDefault();
            showAboutPage();
        });
    }

    const reportsForm = document.getElementById("reports-form");
    if (reportsForm) {
        reportsForm.addEventListener("submit", async e => {
            e.preventDefault();

            const btn = reportsForm.querySelector("button");
            const oldHtml = btn.innerHTML;

            // Auto-fill name & email from Firebase account if fields are empty and user is logged in
            const nameField  = document.getElementById("report-name");
            const emailField = document.getElementById("report-email");
            if (currentUser) {
                if (!nameField.value.trim()) {
                    nameField.value = currentUser.displayName || currentUser.email.split("@")[0];
                }
                if (!emailField.value.trim()) {
                    emailField.value = currentUser.email || "";
                }
            }

            const name    = nameField.value.trim();
            const email   = emailField.value.trim();
            const content = document.getElementById("report-content").value.trim();
            
            btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Sending securely...`;
            btn.disabled = true;

            try {
                const res = await fetch("https://formsubmit.co/ajax/tracexsupport@gmail.com", {
                    method: "POST",
                    headers: {
                        'Content-Type': 'application/json',
                        'Accept': 'application/json'
                    },
                    body: JSON.stringify({
                        name: name,
                        email: email,
                        message: content,
                        _replyto: email,
                        _subject: "New Threat Report - TraceX",
                        _captcha: "false",
                        _template: "table"
                    })
                });

                const data = await res.json().catch(() => ({}));

                if (res.ok && data.success === "true") {
                    btn.innerHTML = `<i class="fa-solid fa-check"></i> Report Sent Successfully!`;
                    btn.style.background = "linear-gradient(135deg, #22d3a3, #15a880)";
                    reportsForm.reset();
                    setTimeout(() => { 
                        btn.innerHTML = oldHtml; 
                        btn.style.background = "";
                        btn.disabled = false;
                        goHome(); 
                    }, 2500);
                } else {
                    throw new Error(data.message || "FormSubmit rejected the request");
                }
            } catch (err) {
                console.error("Report send error:", err);
                const isActivation = err.message && err.message.toLowerCase().includes("activat");
                btn.innerHTML = `<i class="fa-solid fa-xmark"></i> ${isActivation ? "Check inbox to activate FormSubmit" : "Failed to send. Try again."}`;
                btn.style.background = "#f04560";
                showError(isActivation
                    ? "FormSubmit needs activation — check tracexsupport@gmail.com for a confirmation email."
                    : `Report could not be sent: ${err.message}`
                );
                setTimeout(() => {
                    btn.innerHTML = oldHtml;
                    btn.style.background = "";
                    btn.disabled = false;
                }, 4000);
            }
        });
    }

    // ── AI Voice button
    document.getElementById("btn-voice").addEventListener("click", triggerVoice);

    // Preload speech voices
    window.speechSynthesis.getVoices();
    window.speechSynthesis.onvoiceschanged = () => window.speechSynthesis.getVoices();

});

// ─── Auth Modal Logic (Exposed Globally) ───
let isSignUp = false;

function openAuth(signUp = false) {
    const authModal = document.getElementById("auth-modal");
    isSignUp = signUp;
    updateAuthUI();
    if (authModal) authModal.classList.add("active");
}

function closeAuth() {
    const authModal = document.getElementById("auth-modal");
    const authForm = document.getElementById("auth-form");
    if (authModal) authModal.classList.remove("active");
    setTimeout(() => {
        if (authForm) authForm.reset();
        showMainAuthView();  // always reset to login view when closing
    }, 300);
}

function updateAuthUI() {
    const title      = document.getElementById("auth-title");
    const subtitle   = document.getElementById("auth-subtitle");
    const nameGroup  = document.getElementById("auth-name-group");
    const submitBtn  = document.getElementById("auth-submit-btn");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotLink = document.getElementById("forgot-password-link");

    if (!title || !submitBtn) return;

    if (isSignUp) {
        title.textContent = "Create an account";
        subtitle.textContent = "Join TraceX to automate your security";
        if (nameGroup) nameGroup.style.display = "flex";
        submitBtn.textContent = "Sign Up";
        if (toggleText) toggleText.innerHTML = `Already have an account? <span id="auth-toggle-btn">Sign In</span>`;
        if (forgotLink) forgotLink.style.display = "none";
        document.querySelectorAll(".auth-provider-text").forEach(el => {
            if (el.innerText.includes("Google")) el.innerText = "Sign up with Google";
            if (el.innerText.includes("GitHub")) el.innerText = "Sign up with GitHub";
        });
    } else {
        title.textContent = "Welcome back";
        subtitle.textContent = "Sign in to TraceX to continue";
        if (nameGroup) nameGroup.style.display = "none";
        submitBtn.textContent = "Sign In";
        if (toggleText) toggleText.innerHTML = `Don't have an account? <span id="auth-toggle-btn">Sign Up</span>`;
        if (forgotLink) forgotLink.style.display = "block";
        document.querySelectorAll(".auth-provider-text").forEach(el => {
            if (el.innerText.includes("Google")) el.innerText = "Sign in with Google";
            if (el.innerText.includes("GitHub")) el.innerText = "Sign in with GitHub";
        });
    }
}

// Show the forgot password view, hide the main auth form
function showForgotView() {
    const authForm = document.getElementById("auth-form");
    const forgotView = document.getElementById("forgot-password-view");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotBackText = document.getElementById("forgot-back-text");
    const forgotStatus = document.getElementById("forgot-status");

    if (authForm) authForm.style.display = "none";
    const authHeader = document.querySelector(".auth-header");
    if (authHeader) authHeader.style.display = "none";
    if (forgotView) forgotView.style.display = "block";
    if (toggleText) toggleText.parentElement.style.display = "none";
    if (forgotBackText) forgotBackText.style.display = "block";
    if (forgotStatus) {
        forgotStatus.textContent = "";
        forgotStatus.className = "forgot-status";
    }
    const currentEmail = document.getElementById("auth-email")?.value.trim();
    if (currentEmail) {
        const forgotEmailInput = document.getElementById("forgot-email");
        if (forgotEmailInput) forgotEmailInput.value = currentEmail;
    }
}

// Return to the main sign-in view
function showMainAuthView() {
    const authForm = document.getElementById("auth-form");
    const forgotView = document.getElementById("forgot-password-view");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotBackText = document.getElementById("forgot-back-text");
    const forgotStatus = document.getElementById("forgot-status");
    const forgotSubmitBtn = document.getElementById("forgot-submit-btn");

    if (authForm) authForm.style.display = "flex";
    const authHeader = document.querySelector(".auth-header");
    if (authHeader) authHeader.style.display = "block";
    if (forgotView) forgotView.style.display = "none";
    if (toggleText) toggleText.parentElement.style.display = "block";
    if (forgotBackText) forgotBackText.style.display = "none";
    if (forgotStatus) {
        forgotStatus.textContent = "";
        forgotStatus.className = "forgot-status";
    }
    if (forgotSubmitBtn) {
        forgotSubmitBtn.disabled = false;
        forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-paper-plane" style="margin-right:8px;"></i>Send Reset Link';
    }
}

document.addEventListener("DOMContentLoaded", () => {
    // ── Auth Modal Logic ──
    const authModal  = document.getElementById("auth-modal");
    const authClose  = document.getElementById("auth-close");
    const navSignIn  = document.getElementById("btn-signin-nav");
    const navSignUp  = document.getElementById("btn-signup-nav");
    const authForm   = document.getElementById("auth-form");
    const submitBtn  = document.getElementById("auth-submit-btn");

    const forgotLink      = document.getElementById("forgot-password-link");
    const forgotSubmitBtn = document.getElementById("forgot-submit-btn");

    // Toggle between Sign In and Sign Up — event delegation so it works after innerHTML swap
    document.querySelector(".auth-footer").addEventListener("click", (e) => {
        if (e.target.id === "auth-toggle-btn" || e.target.closest("#auth-toggle-btn")) {
            isSignUp = !isSignUp;
            showMainAuthView();
            updateAuthUI();
        }
        if (e.target.id === "forgot-back-btn" || e.target.closest("#forgot-back-btn")) {
            showMainAuthView();
        }
    });

    // "Forgot password?" link click
    if (forgotLink) {
        forgotLink.addEventListener("click", showForgotView);
    }

    // Send password reset email via Firebase
    if (forgotSubmitBtn) {
        forgotSubmitBtn.addEventListener("click", async () => {
            const email = document.getElementById("forgot-email").value.trim().toLowerCase();
            if (!email) {
                forgotStatus.textContent = "Please enter your email address.";
                forgotStatus.className = "forgot-status error";
                return;
            }

            forgotSubmitBtn.disabled = true;
            forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin" style="margin-right:8px;"></i>Sending...';
            forgotStatus.textContent = "";
            forgotStatus.className = "forgot-status";

            try {
                await auth.sendPasswordResetEmail(email);
                forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-check" style="margin-right:8px;"></i>Email Sent!';
                forgotSubmitBtn.style.background = "linear-gradient(135deg, #22d3a3, #15a880)";
                forgotStatus.textContent = `A password reset link has been sent to ${email}. Check your inbox (and spam folder).`;
                forgotStatus.className = "forgot-status success";

                setTimeout(() => {
                    forgotSubmitBtn.style.background = "";
                    forgotSubmitBtn.disabled = false;
                    forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-paper-plane" style="margin-right:8px;"></i>Send Reset Link';
                }, 4000);

            } catch (err) {
                forgotSubmitBtn.disabled = false;
                forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-paper-plane" style="margin-right:8px;"></i>Send Reset Link';

                let message;
                switch (err.code) {
                    case "auth/user-not-found":
                        message = "No account found with this email address.";
                        break;
                    case "auth/invalid-email":
                        message = "Please enter a valid email address.";
                        break;
                    case "auth/too-many-requests":
                        message = "Too many requests. Please wait a moment and try again.";
                        break;
                    default:
                        message = err.message || "Failed to send reset email. Try again.";
                }
                forgotStatus.textContent = message;
                forgotStatus.className = "forgot-status error";
            }
        });
    }

    // Form error display helper
    function showAuthError(msg) {
        let errEl = document.getElementById("auth-error-msg");
        if (!errEl) {
            errEl = document.createElement("div");
            errEl.id = "auth-error-msg";
            errEl.style.color = "#f04560";
            errEl.style.fontSize = "0.85rem";
            errEl.style.marginTop = "-0.5rem";
            errEl.style.marginBottom = "0.5rem";
            errEl.style.textAlign = "center";
            submitBtn.parentNode.insertBefore(errEl, submitBtn);
        }
        errEl.textContent = msg;
        setTimeout(() => errEl.textContent = "", 4000);
    }

    // Attach listeners
    if(navSignIn) navSignIn.addEventListener("click", () => openAuth(false));
    if(navSignUp) navSignUp.addEventListener("click", () => openAuth(true));
    if(authClose) authClose.addEventListener("click", closeAuth);

    // Close on backdrop click (outside the modal box)
    if(authModal) {
        authModal.addEventListener("mousedown", e => {
            if (e.target === authModal) closeAuth();
        });
    }

    // performLoginUI is now defined at module scope (top of file)

    // Handle Form Submit (Email/Password via Firebase)
    if(authForm) {
        authForm.addEventListener("submit", async e => {
            e.preventDefault();

            const emailInput = document.getElementById("auth-email").value.trim().toLowerCase();
            const passInput  = document.getElementById("auth-password").value;
            const nameInput  = document.getElementById("auth-name").value.trim();

            const action = isSignUp ? "Creating account" : "Signing in";
            submitBtn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${action}...`;
            submitBtn.disabled = true;

            try {
                let userCredential;

                if (isSignUp) {
                    userCredential = await auth.createUserWithEmailAndPassword(emailInput, passInput);
                    if (nameInput) {
                        await userCredential.user.updateProfile({ displayName: nameInput });
                    }
                } else {
                    const lockoutInfo = JSON.parse(localStorage.getItem(`lockout_${emailInput}`) || "null");
                    if (lockoutInfo && lockoutInfo.until > Date.now()) {
                        throw { code: "custom/locked-out" };
                    }

                    userCredential = await auth.signInWithEmailAndPassword(emailInput, passInput);
                    
                    localStorage.removeItem(`lockout_${emailInput}`);
                    localStorage.removeItem(`attempts_${emailInput}`);
                }

                const successAction = isSignUp ? "Account created" : "Signed in";
                submitBtn.innerHTML = `<i class="fa-solid fa-check"></i> ${successAction} successfully!`;
                submitBtn.style.background = "linear-gradient(135deg, #22d3a3, #15a880)";
                submitBtn.style.boxShadow = "none";

                setTimeout(() => {
                    closeAuth();
                    submitBtn.disabled = false;
                    submitBtn.style.background = "";
                    submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                    // onAuthStateChanged will also fire and call performLoginUI
                }, 1000);

            } catch (err) {
                if (submitBtn._timerInt) clearInterval(submitBtn._timerInt);

                if (!isSignUp) {
                    if (err.code === "auth/wrong-password" || err.code === "auth/user-not-found" || err.code === "auth/invalid-credential") {
                        let attempts = parseInt(localStorage.getItem(`attempts_${emailInput}`) || "0") + 1;
                        localStorage.setItem(`attempts_${emailInput}`, attempts.toString());
                        if (attempts >= 5) {
                            localStorage.setItem(`lockout_${emailInput}`, JSON.stringify({ until: Date.now() + 15 * 60000 }));
                            err.code = "custom/locked-out";
                        } else {
                            err.message = `Invalid email or password. You have ${5 - attempts} attempt(s) left.`;
                        }
                    } else if (err.code === "auth/too-many-requests") {
                        let lockout = JSON.parse(localStorage.getItem(`lockout_${emailInput}`) || "null");
                        if (!lockout || lockout.until <= Date.now()) {
                            localStorage.setItem(`lockout_${emailInput}`, JSON.stringify({ until: Date.now() + 15 * 60000 }));
                        }
                        err.code = "custom/locked-out";
                    }
                }

                if (err.code === "custom/locked-out") {
                    const lockoutInfo = JSON.parse(localStorage.getItem(`lockout_${emailInput}`) || "null");
                    if (lockoutInfo && lockoutInfo.until > Date.now()) {
                        submitBtn.disabled = true;
                        
                        let errEl = document.getElementById("auth-error-msg");
                        if (!errEl) {
                            errEl = document.createElement("div");
                            errEl.id = "auth-error-msg";
                            errEl.style.color = "#f04560";
                            errEl.style.fontSize = "0.85rem";
                            errEl.style.marginTop = "-0.5rem";
                            errEl.style.marginBottom = "0.5rem";
                            errEl.style.textAlign = "center";
                            submitBtn.parentNode.insertBefore(errEl, submitBtn);
                        }
                        
                        const updateTimer = () => {
                            const now = Date.now();
                            const remaining = lockoutInfo.until - now;
                            if (remaining <= 0) {
                                clearInterval(submitBtn._timerInt);
                                errEl.textContent = "";
                                submitBtn.disabled = false;
                                submitBtn.textContent = "Sign In";
                                localStorage.removeItem(`lockout_${emailInput}`);
                                localStorage.removeItem(`attempts_${emailInput}`);
                            } else {
                                const m = Math.floor(remaining / 60000);
                                const s = Math.floor((remaining % 60000) / 1000);
                                errEl.textContent = `Too many failed attempts. Please try again in ${m}:${s.toString().padStart(2, '0')}.`;
                                submitBtn.innerHTML = `<i class="fa-solid fa-lock"></i> Locked (${m}:${s.toString().padStart(2, '0')})`;
                            }
                        };
                        
                        updateTimer();
                        submitBtn._timerInt = setInterval(updateTimer, 1000);
                        return; 
                    }
                }

                submitBtn.disabled = false;
                submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";

                let message;
                switch (err.code) {
                    case "auth/email-already-in-use":
                        message = "An account with this email already exists.";
                        break;
                    case "auth/weak-password":
                        message = "Password should be at least 6 characters.";
                        break;
                    case "auth/user-not-found":
                    case "auth/wrong-password":
                    case "auth/invalid-credential":
                        message = err.message || "Invalid email or password.";
                        break;
                    case "auth/invalid-email":
                        message = "Please enter a valid email address.";
                        break;
                    case "auth/network-request-failed":
                        message = "Network error. Please check your connection.";
                        break;
                    default:
                        message = err.message || "Authentication failed. Please try again.";
                }
                showAuthError(message);
            }
        });
    }

    // ── Google Sign-In ──
    const googleBtn = document.getElementById("auth-google-btn");
    if (googleBtn) {
        googleBtn.addEventListener("click", async () => {
            submitBtn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Connecting...`;
            submitBtn.disabled = true;
            googleBtn.disabled = true;

            try {
                const result = await auth.signInWithPopup(googleProvider);

                submitBtn.innerHTML = `<i class="fa-solid fa-check"></i> Signed in successfully!`;
                submitBtn.style.background = "linear-gradient(135deg, #22d3a3, #15a880)";
                submitBtn.style.boxShadow = "none";

                setTimeout(() => {
                    closeAuth();
                    submitBtn.disabled = false;
                    submitBtn.style.background = "";
                    submitBtn.textContent = "Sign In";
                    googleBtn.disabled = false;
                }, 1000);

            } catch (err) {
                submitBtn.disabled = false;
                submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                googleBtn.disabled = false;

                if (err.code !== "auth/cancelled-popup-request") {
                    let message;
                    switch (err.code) {
                        case "auth/account-exists-with-different-credential":
                            message = "An account already exists with this email (different sign-in method).";
                            break;
                        case "auth/popup-blocked":
                            message = "Popup was blocked. Please allow popups for this site.";
                            break;
                        case "auth/popup-closed-by-user":
                            break; // User cancelled — silent, no error shown
                        case "auth/network-request-failed":
                            message = "Network error. Please check your connection.";
                            break;
                        default:
                            message = err.message || "Google sign-in failed. Please try again.";
                    }
                    if (message) showAuthError(message);
                }
            }
        });
    }

    // ── GitHub Sign-In ──
    const githubBtn = document.getElementById("auth-github-btn");
    const githubProvider = new firebase.auth.GithubAuthProvider();

    if (githubBtn) {
        githubBtn.addEventListener("click", async () => {
            submitBtn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Connecting...`;
            submitBtn.disabled = true;
            githubBtn.disabled = true;

            try {
                const result = await auth.signInWithPopup(githubProvider);

                submitBtn.innerHTML = `<i class="fa-solid fa-check"></i> Signed in successfully!`;
                submitBtn.style.background = "linear-gradient(135deg, #22d3a3, #15a880)";
                submitBtn.style.boxShadow = "none";

                setTimeout(() => {
                    closeAuth();
                    submitBtn.disabled = false;
                    submitBtn.style.background = "";
                    submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                    githubBtn.disabled = false;
                }, 1000);

            } catch (err) {
                submitBtn.disabled = false;
                submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                githubBtn.disabled = false;

                if (err.code !== "auth/cancelled-popup-request") {
                    let message;
                    switch (err.code) {
                        case "auth/account-exists-with-different-credential":
                            message = "An account already exists with this email (different sign-in method).";
                            break;
                        case "auth/popup-blocked":
                            message = "Popup was blocked. Please allow popups for this site.";
                            break;
                        case "auth/popup-closed-by-user":
                            break; // User cancelled — silent, no error shown
                        case "auth/network-request-failed":
                            message = "Network error. Please check your connection.";
                            break;
                        default:
                            message = err.message || "GitHub sign-in failed. Please try again.";
                    }
                    if (message) showAuthError(message);
                }
            }
        });
    }

});



async function showReportsPage() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
    document.getElementById("nav-reports").classList.add("active");

    const pages = {
        home:    document.getElementById("page-home"),
        results: document.getElementById("page-results"),
        history: document.getElementById("page-history"),
        reports: document.getElementById("page-reports"),
        collection: document.getElementById("page-collection"),
        about:   document.getElementById("page-about")
    };

    Object.values(pages).forEach(p => { if(p) p.style.display = "none"; });

    if (pages.reports) {
        pages.reports.style.display = "flex";
        pages.reports.style.opacity = "0";
        setTimeout(() => pages.reports.style.opacity = "1", 10);
    }
}

async function showHistoryPage() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
    const navHistory = document.getElementById("nav-history");
    if (navHistory) navHistory.classList.add("active");

    const pages = {
        home:    document.getElementById("page-home"),
        results: document.getElementById("page-results"),
        history: document.getElementById("page-history"),
        reports: document.getElementById("page-reports"),
        collection: document.getElementById("page-collection"),
        about:   document.getElementById("page-about")
    };

    Object.values(pages).forEach(p => { if(p) p.style.display = "none"; });

    if (pages.history) {
        pages.history.style.display = "flex";
        pages.history.style.opacity = "0";
        setTimeout(() => pages.history.style.opacity = "1", 10);
        renderHistory();
    }
}

async function renderHistory(filter = "all") {
    const grid = document.getElementById("history-grid");
    const empty = document.getElementById("history-empty");
    if (!grid || !empty) return;

    let history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");

    // Filter by user
    history = history.filter(h => {
        if (currentUser) return h.uid === currentUser.uid;
        return h.uid === 'guest';
    });

    // Stats
    const total = history.length;
    const maliciousCount = history.filter(h => h.detections > 0).length;
    const safeCount = total - maliciousCount;

    document.getElementById("hist-stat-total").textContent = total;
    document.getElementById("hist-stat-malicious").textContent = maliciousCount;
    document.getElementById("hist-stat-safe").textContent = safeCount;

    // Apply Tab Filter
    if (filter === "malicious") history = history.filter(h => h.detections > 0);
    else if (filter === "safe") history = history.filter(h => h.detections === 0);

    if (history.length === 0) {
        grid.style.display = "none";
        empty.style.display = "flex";
        return;
    }

    grid.style.display = "grid";
    empty.style.display = "none";
    grid.innerHTML = "";

    history.forEach(item => {
        const card = document.createElement("div");
        card.className = "history-card";
        const isSafe = item.detections === 0;
        const statusClass = item.verdict; // 'safe', 'warning', 'danger'
        const statusLabel = isSafe ? "Clean & Safe" : (item.detections > 3 ? "High Risk" : "Suspicious");
        const icon = { url: "fa-link", file: "fa-file-shield", domain: "fa-globe", ip: "fa-network-wired" }[item.kind] || "fa-shield-halved";

        card.innerHTML = `
            <div class="hc-top">
                <div class="hc-icon hc-${item.kind}" style="background:rgba(0,198,255,0.1); color:#00c6ff;"><i class="fa-solid ${icon}"></i></div>
                <div class="hc-status ${statusClass}" style="font-weight:700;">
                    ${isSafe ? '✓' : '!'} ${statusLabel}
                </div>
            </div>
            <div class="hc-query" style="color:var(--text-main); font-weight:700; font-size:1.1rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${item.subject}">${item.subject}</div>
            <div class="hc-meta" style="margin-top:1.2rem; display:flex; justify-content:space-between; align-items:center;">
                <div style="font-size:0.85rem; color:var(--text-muted);"><i class="fa-solid fa-bug" style="margin-right:4px;"></i> ${item.detections}/${item.total} Detections</div>
                <div style="font-size:0.85rem; color:var(--text-muted);"><i class="fa-regular fa-clock"></i> ${new Date(item.date).toLocaleDateString()}</div>
            </div>
        `;
        grid.appendChild(card);
    });
}

function clearHistory() {
    if (!confirm("Are you sure you want to permanently clear your scan history?")) return;
    localStorage.removeItem("tg_scan_history");
    renderHistory();
    showSuccess("Scan history cleared.");
}

// ─── Collection Logic ────────────────────────────────────────────────────────
async function showCollectionPage() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
    const navCol = document.getElementById("nav-collection");
    if (navCol) navCol.classList.add("active");

    const pages = {
        home:    document.getElementById("page-home"),
        results: document.getElementById("page-results"),
        history: document.getElementById("page-history"),
        reports: document.getElementById("page-reports"),
        collection: document.getElementById("page-collection"),
        about:   document.getElementById("page-about")
    };

    Object.values(pages).forEach(p => { if(p) p.style.display = "none"; });

    if (pages.collection) {
        pages.collection.style.display = "flex";
        pages.collection.style.opacity = "0";
        pages.collection.style.transform = "translateY(20px)";

        requestAnimationFrame(() => {
            pages.collection.style.transition = "opacity 0.4s ease, transform 0.4s ease";
            pages.collection.style.opacity = "1";
            pages.collection.style.transform = "translateY(0)";
        });
    }

    renderCollections();
}

async function showAboutPage() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
    const navAbout = document.getElementById("nav-about");
    if (navAbout) navAbout.classList.add("active");

    const pages = {
        home:    document.getElementById("page-home"),
        results: document.getElementById("page-results"),
        history: document.getElementById("page-history"),
        reports: document.getElementById("page-reports"),
        collection: document.getElementById("page-collection"),
        about:   document.getElementById("page-about")
    };

    Object.values(pages).forEach(p => { if(p) p.style.display = "none"; });

    if (pages.about) {
        pages.about.style.display = "flex";
        pages.about.style.opacity = "0";
        pages.about.style.transform = "translateY(20px)";

        requestAnimationFrame(() => {
            pages.about.style.transition = "opacity 0.4s ease, transform 0.4s ease";
            pages.about.style.opacity = "1";
            pages.about.style.transform = "translateY(0)";
        });
    }
}

// ─── Collection Management ──────────────────────────────────────────────────
function initCollectionLogic() {
    const modal = document.getElementById("modal-collection");
    const container = document.getElementById("col-items-container");
    const openBtn = document.getElementById("btn-open-col-modal");
    if (!modal || !container || !openBtn) return;
    
    openBtn.addEventListener("click", () => {
        modal.classList.add("active");
        modal.style.display = "flex";
        setTimeout(() => modal.style.opacity = "1", 10);
    });

    const closeBtn = document.getElementById("btn-close-col-modal");
    const cancelBtn = document.getElementById("btn-cancel-collection");
    const closeColModal = () => { 
        modal.classList.remove("active");
        modal.style.opacity = "0";
        setTimeout(() => modal.style.display = "none", 300);
    };
    
    if (closeBtn) closeBtn.addEventListener("click", closeColModal);
    if (cancelBtn) cancelBtn.addEventListener("click", closeColModal);

    // Visibility toggle functionality
    let selectedVis = "private";
    const visToggles = document.querySelectorAll(".visibility-toggle");
    visToggles.forEach(btn => {
        btn.addEventListener("click", () => {
            visToggles.forEach(t => t.classList.remove("active"));
            btn.classList.add("active");
            selectedVis = btn.dataset.vis;
        });
    });

    // ─── Search Filtering ───
    const searchInput = document.getElementById("collection-search-input");
    if (searchInput) {
        searchInput.addEventListener("input", (e) => {
            renderCollections(e.target.value.trim());
        });
    }

    // Add row
    const addBtn = document.getElementById("btn-add-col-item");
    if (addBtn) {
        addBtn.addEventListener("click", () => {
            const row = document.createElement("div");
            row.className = "col-item-row";
            row.style.cssText = "display:grid; grid-template-columns: 140px 1fr 40px; gap:0.8rem; align-items:center;";
            row.innerHTML = `
                <select class="col-item-type" style="background:rgba(255,255,255,0.05); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.9rem;">
                    <option value="hash">File Hash</option>
                    <option value="file">File (Auto Hash)</option>
                    <option value="url">URL</option>
                    <option value="domain">Domain</option>
                    <option value="ip">IP Address</option>
                </select>
                <input type="text" class="col-item-value" placeholder="Enter suspicious value..." style="background:rgba(255,255,255,0.05); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.9rem;">
                <button class="btn-remove-row" style="background:transparent; border:none; color:#f04560; cursor:pointer; font-size:1.1rem; opacity:0.6;"><i class="fa-solid fa-trash-can"></i></button>
            `;
            container.appendChild(row);
            
            setupRowListeners(row);
        });
    }

    function setupRowListeners(row) {
        const typeSelect = row.querySelector(".col-item-type");
        const valInput = row.querySelector(".col-item-value");
        const removeBtn = row.querySelector(".btn-remove-row");

        typeSelect.addEventListener("change", () => {
            if (typeSelect.value === "file") {
                valInput.placeholder = "Click to upload file for hashing...";
                valInput.readOnly = true;
                valInput.style.cursor = "pointer";
                valInput.style.borderColor = "var(--blue)";
            } else {
                valInput.placeholder = "Enter suspicious value...";
                valInput.readOnly = false;
                valInput.style.cursor = "text";
                valInput.style.borderColor = "";
            }
        });

        valInput.addEventListener("click", () => {
            if (typeSelect.value === "file") {
                const picker = document.createElement("input");
                picker.type = "file";
                picker.onchange = async (e) => {
                    const file = e.target.files[0];
                    if (!file) return;
                    valInput.value = "Calculating hash...";
                    try {
                        const hash = await computeFileHash(file);
                        valInput.value = hash;
                        // Automatically switch type to hash since we now have the hash
                        typeSelect.value = "hash";
                        valInput.readOnly = false;
                        valInput.style.cursor = "text";
                        valInput.style.borderColor = "";
                    } catch (err) {
                        showError("Failed to calculate hash.");
                        valInput.value = "";
                    }
                };
                picker.click();
            }
        });

        removeBtn.addEventListener("click", () => {
            if (container.children.length > 1) {
                row.remove();
            } else {
                showError("Collection must have at least one item.");
            }
        });
    }

    // Setup initial row
    const initialRow = container.querySelector(".col-item-row");
    if (initialRow) setupRowListeners(initialRow);

    // Save collection
    const saveBtn = document.getElementById("btn-save-collection");
    if (saveBtn) {
        saveBtn.addEventListener("click", async () => {
            const title = document.getElementById("col-title").value.trim();
            const desc = document.getElementById("col-description").value.trim();
            const rows = document.querySelectorAll(".col-item-row");
            
            if (!title) { showError("Please enter a collection name."); return; }
            
            const items = [];
            rows.forEach(r => {
                const type = r.querySelector(".col-item-type").value;
                const val = r.querySelector(".col-item-value").value.trim();
                if (val) items.push({ type, val });
            });

            if (items.length === 0) { showError("Please add at least one item."); return; }

            const newCol = {
                id: Date.now(),
                uid: currentUser ? currentUser.uid : 'guest',
                title,
                desc,
                visibility: selectedVis,
                items,
                date: new Date().toISOString()
            };

            // Sync to server (now handles both private/public)
            try {
                const apiRes = await fetch(`${API_BASE}/collections`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(newCol)
                });
                if (!apiRes.ok) throw new Error("Server sync failed");
                const resData = await apiRes.json();
                console.log("Sync success:", resData.message);
            } catch (err) {
                console.warn("Cloud sync failed, saving locally only.");
                // Fallback to local storage
                const collections = JSON.parse(localStorage.getItem("tg_collections") || "[]");
                collections.unshift(newCol);
                localStorage.setItem("tg_collections", JSON.stringify(collections));
            }
            
            // Clear form
            document.getElementById("col-title").value = "";
            document.getElementById("col-description").value = "";
            container.innerHTML = `
                <div class="col-item-row" style="display:grid; grid-template-columns: 140px 1fr 40px; gap:0.8rem; align-items:center;">
                    <select class="col-item-type" style="background:rgba(255,255,255,0.05); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.9rem;">
                        <option value="hash">File Hash</option>
                        <option value="file">File (Auto Hash)</option>
                        <option value="url">URL</option>
                        <option value="domain">Domain</option>
                        <option value="ip">IP Address</option>
                    </select>
                    <input type="text" class="col-item-value" placeholder="Enter suspicious value..." style="background:rgba(255,255,255,0.05); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.9rem;">
                    <button class="btn-remove-row" style="background:transparent; border:none; color:#f04560; cursor:pointer; font-size:1.1rem; opacity:0.6;"><i class="fa-solid fa-trash-can"></i></button>
                </div>`;
            const firstRow = container.querySelector(".col-item-row");
            if (firstRow) setupRowListeners(firstRow);

            closeColModal();
            renderCollections();
            showSuccess(`Collection "${title}" saved!`);
        });
    }
}

let currentLoadedCollections = [];

async function renderCollections(searchQuery = "") {
    const grid = document.getElementById("collection-grid");
    const empty = document.getElementById("collection-empty");
    if (!grid || !empty) return;

    // 1. Get local collections (fallback storage)
    let localCols = JSON.parse(localStorage.getItem("tg_collections") || "[]");
    
    // 2. Fetch cloud collections (handles both public and private via UID filtering)
    let cloudCols = [];
    try {
        const uidParam = currentUser ? `?uid=${currentUser.uid}` : "";
        const res = await fetch(`${API_BASE}/collections${uidParam}`);
        if (res.ok) cloudCols = await res.json();
    } catch (e) {
        console.error("Failed to fetch cloud collections:", e);
    }

    // 3. Merge: Local ones take precedence over cloud ones with same ID
    const allColsMap = new Map();
    cloudCols.forEach(c => allColsMap.set(c.id, c));
    localCols.forEach(c => {
        // Only show local private ones if UID matches (or guest)
        if (c.visibility === "private" && currentUser && c.uid !== currentUser.uid) return;
        if (c.visibility === "private" && !currentUser && c.uid !== "guest") return;
        allColsMap.set(c.id, c);
    });

    let collections = Array.from(allColsMap.values());

    // 4. Apply Search Filter
    if (searchQuery) {
        const q = searchQuery.toLowerCase();
        collections = collections.filter(c => {
            const inTitle = (c.title || "").toLowerCase().includes(q);
            const inDesc = (c.desc || "").toLowerCase().includes(q);
            const inItems = c.items && c.items.some(it => (it.val || "").toLowerCase().includes(q));
            return inTitle || inDesc || inItems;
        });
    }

    // 5. Sort newest first
    collections.sort((a, b) => b.id - a.id);
    currentLoadedCollections = collections;

    if (collections.length === 0) {
        grid.style.display = "none";
        empty.style.display = "flex";
        return;
    }

    grid.style.display = "grid";
    empty.style.display = "none";
    grid.innerHTML = "";

    collections.forEach(col => {
        // Guard against internal data errors
        if (!col) return;

        const card = document.createElement("div");
        card.className = "history-card"; 
        card.style.cursor = "default";
        card.style.animation = "fadeIn 0.4s ease backwards";
        const isPublic = col.visibility === "public";
        const statusClass = isPublic ? "safe" : "warning";
        const statusLabel = isPublic ? "Public Lab" : "Private Pack";
        const statusIcon = isPublic ? "fa-earth-americas" : "fa-lock";

        // Determine if this is "Mine" (Local) vs "Community" (Global)
        const isMine = (currentUser && col.uid === currentUser.uid) || (!currentUser && col.uid === 'guest');
        const sourceLabel = isMine ? '<span style="font-size:0.65rem; background:rgba(0,198,255,0.15); color:#00c6ff; padding:2px 6px; border-radius:4px; margin-left:6px; vertical-align:middle;">MINE</span>' : '';

        card.innerHTML = `
            <div class="hc-top">
                <div class="hc-icon hc-domain" style="background:rgba(0,198,255,0.1); color:#00c6ff;"><i class="fa-solid ${isPublic ? 'fa-building-shield' : 'fa-folder-closed'}"></i></div>
                <div class="hc-status ${statusClass}" style="border-color:${isPublic ? 'rgba(0,198,255,0.3)' : 'rgba(255,255,255,0.1)'}; color:${isPublic ? '#00c6ff' : 'var(--text-muted)'};">
                    <i class="fa-solid ${statusIcon}" style="font-size:0.7rem;"></i> ${statusLabel}
                </div>
            </div>
            <div class="hc-query" style="color:var(--text-main); font-weight:700; font-size:1.1rem; display:flex; align-items:center;">${col.title}${sourceLabel}</div>
            <div style="color:var(--text-muted); font-size:0.85rem; margin-top:0.4rem; line-height:1.4; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;">${col.desc || 'No description provided.'}</div>
            <div class="hc-meta" style="margin-top:1rem; border-top:1px solid rgba(255,255,255,0.05); padding-top:0.8rem;">
                <div class="hc-meta-item"><i class="fa-solid fa-layer-group"></i> ${col.items.length} Items</div>
                <div class="hc-meta-item"><i class="fa-regular fa-calendar"></i> ${new Date(col.date).toLocaleDateString()}</div>
            </div>
            <div style="margin-top:1rem; display:flex; gap:0.5rem;">
                <button class="btn-secondary" style="font-size:0.75rem; padding:0.4rem 0.8rem; flex:1;" onclick="viewCollection(${col.id})"><i class="fa-solid fa-eye" style="margin-right:4px;"></i> View Pack</button>
                ${isMine ? `<button class="btn-secondary" style="font-size:0.75rem; padding:0.4rem 0.8rem; color:#f04560!important; border-color:rgba(240,69,96,0.2);" onclick="deleteCollection(${col.id})"><i class="fa-solid fa-trash-can"></i></button>` : ''}
            </div>
        `;
        grid.appendChild(card);
    });
}

window.deleteCollection = async (id) => {
    if (!confirm("Are you sure you want to delete this collection? It will be removed from your local repository and the global registry.")) return;

    try {
        // Use string comparison for safety
        const uid = currentUser ? currentUser.uid : 'guest';
        const apiPath = `${window.location.origin}/api/collections/${id}?uid=${uid}`;
        const res = await fetch(apiPath, { method: "DELETE" });
        
        if (!res.ok) {
            if (res.status === 403) {
                showError("You do not have permission to delete this collection.");
            } else {
                showError("Server error during deletion.");
            }
            return;
        }

        // 2. Remove locally
        let collections = JSON.parse(localStorage.getItem("tg_collections") || "[]");
        // Compare as strings to be safe against different types
        collections = collections.filter(c => String(c.id) !== String(id));
        localStorage.setItem("tg_collections", JSON.stringify(collections));
        
        // 3. UI Update
        showSuccess("Collection deleted.");
        renderCollections();
    } catch (err) {
        console.error("TraceX: Delete failed:", err);
        showError("Failed to delete collection.");
    }
};

window.viewCollection = (id) => {
    const modal = document.getElementById("modal-view-collection");
    // Ensure id comparison is robust
    const col = currentLoadedCollections.find(c => String(c.id) === String(id));
    
    if (!col || !modal) {
        console.error("TraceX: Cannot view collection - not found or modal missing", id);
        return;
    }
    
    // UI Elements
    const titleText = document.getElementById("view-col-title");
    const descText = document.getElementById("view-col-desc");
    const container = document.getElementById("view-col-items");
    const shareBtn = document.getElementById("btn-share-collection");
    const closeBtn = document.getElementById("btn-close-view-col-modal");

    if(!titleText || !container) return;

    titleText.textContent = col.title;
    descText.textContent = col.desc || "No description provided for this collection.";
    container.innerHTML = "";

    const iconMap = {
        hash: "fa-hashtag",
        file: "fa-file-shield",
        url: "fa-link",
        domain: "fa-globe",
        ip: "fa-network-wired"
    };

    col.items.forEach(item => {
        const row = document.createElement("div");
        row.style.cssText = "display:flex; align-items:center; gap:1rem; background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.06); padding:0.8rem 1rem; border-radius:12px; transition: 0.2s;";
        row.innerHTML = `
            <div style="width:38px; height:38px; border-radius:8px; background:rgba(0,198,255,0.1); border: 1px solid rgba(0,198,255,0.2); display:flex; align-items:center; justify-content:center; color:#00c6ff; flex-shrink:0;">
                <i class="fa-solid ${iconMap[item.type] || 'fa-shield-halved'}"></i>
            </div>
            <div style="flex:1; min-width:0;">
                <div style="font-size:0.7rem; color:var(--text-muted); text-transform:uppercase; letter-spacing:1px; margin-bottom:0.2rem; font-weight:700;">${item.type}</div>
                <div style="font-size:0.9rem; color:var(--text-main); font-family:monospace; word-break:break-all; opacity:0.9;">${item.val}</div>
            </div>
            <button class="copy-item-btn" data-val="${item.val}" style="background:rgba(255,255,255,0.05); border:1px solid rgba(255,255,255,0.1); color:var(--text-muted); cursor:pointer; padding:0.5rem; border-radius:6px; width:34px; height:34px; display:flex; align-items:center; justify-content:center; transition:0.2s;">
                <i class="fa-solid fa-copy"></i>
            </button>
        `;
        container.appendChild(row);

        row.querySelector(".copy-item-btn").addEventListener("click", function() {
            navigator.clipboard.writeText(this.dataset.val);
            const icon = this.querySelector("i");
            const originalClass = icon.className;
            icon.className = "fa-solid fa-check";
            icon.style.color = "#00ff88";
            setTimeout(() => {
                icon.className = originalClass;
                icon.style.color = "";
            }, 1000);
        });
    });

    // Copy entire pack logic
    if (shareBtn) {
        shareBtn.onclick = () => {
            const packData = col.items.map(it => `${it.type}: ${it.val}`).join("\n");
            navigator.clipboard.writeText(`TraceX Security Pack: ${col.title}\n\n${packData}`);
            showSuccess("Intelligence pack copied to clipboard!");
        };
    }

    // Modal Display
    modal.style.display = "flex";
    modal.classList.add("active");
    setTimeout(() => modal.style.opacity = "1", 10);

    const closeHandler = () => {
        modal.style.opacity = "0";
        setTimeout(() => {
            modal.style.display = "none";
            modal.classList.remove("active");
        }, 300);
    };
    if (closeBtn) closeBtn.onclick = closeHandler;
};

// ─── Initialize Nav Handlers ──────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    const navReports = document.getElementById("nav-reports");
    const navCollection = document.getElementById("nav-collection");
    const navHome = document.getElementById("nav-home");
    const logoHome = document.getElementById("logo-home");

    if (navReports) navReports.addEventListener("click", (e) => { e.preventDefault(); showReportsPage(); });
    if (navCollection) navCollection.addEventListener("click", (e) => { e.preventDefault(); showCollectionPage(); });
    if (navHome) navHome.addEventListener("click", (e) => { e.preventDefault(); goHome(); });
    if (logoHome) logoHome.addEventListener("click", (e) => { goHome(); });

    initCollectionLogic();


    const btnToggleVendors = document.getElementById("btn-toggle-vendors");
    if (btnToggleVendors) {
        btnToggleVendors.addEventListener("click", () => {
            const grid = document.getElementById("vendor-grid");
            const isExpanded = grid.classList.toggle("expanded");
            
            const btnText = btnToggleVendors.childNodes[0];
            if (isExpanded) {
                btnText.textContent = "Show less results ";
            } else {
                btnText.textContent = "View all results ";
                // Scroll back to top of vendors if collapsing
                document.querySelector(".vendor-section-header").scrollIntoView({ behavior: 'smooth' });
            }
        });
    }


});

// Consistently managed by goHome and page show functions

// ─── Initialization ──────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    const navHistory = document.getElementById("nav-history");
    if (navHistory) navHistory.addEventListener("click", e => { e.preventDefault(); showHistoryPage(); });

    // History filter listeners
    document.querySelectorAll('[data-hfilter]').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const b = e.target.closest('[data-hfilter]');
            document.querySelectorAll('[data-hfilter]').forEach(b2 => b2.classList.remove('active'));
            b.classList.add('active');
            renderHistory(b.dataset.hfilter);
        });
    });

    const btnClearHistory = document.getElementById("btn-clear-history");
    if (btnClearHistory) btnClearHistory.addEventListener("click", clearHistory);

    initCollectionSearch();
});
