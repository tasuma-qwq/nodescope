/**
 * Clash IP Checker - Alpine.js Application
 */

function parseCandidateLine(line) {
    var parts = String(line || "").trim().split(/\s+/);
    if (!parts[0] || parts[0].indexOf("candidate:") !== 0) {
        return null;
    }
    var typIndex = parts.indexOf("typ");
    return {
        raw: line,
        foundation: parts[0].replace("candidate:", ""),
        component: parts[1] || "",
        protocol: parts[2] || "",
        priority: parts[3] || "",
        ip: parts[4] || "",
        port: parts[5] || "",
        type: typIndex >= 0 ? parts[typIndex + 1] : "unknown"
    };
}

function candidatesFromSdp(sdp) {
    var lines = String(sdp || "").split(/\r?\n/);
    var out = [];
    var i;
    for (i = 0; i < lines.length; i++) {
        if (lines[i].indexOf("a=candidate:") === 0) {
            var parsed = parseCandidateLine(lines[i].slice(2));
            if (parsed) {
                out.push(parsed);
            }
        }
    }
    return out;
}

function uniqueCandidates(list) {
    var seen = {};
    var out = [];
    var i;
    if (!list || !list.length) {
        return out;
    }
    for (i = 0; i < list.length; i++) {
        var c = list[i];
        if (!c || !c.ip) {
            continue;
        }
        var key = [c.ip, c.port, c.protocol, c.type].join("|");
        if (seen[key]) {
            continue;
        }
        seen[key] = true;
        out.push(c);
    }
    return out;
}

function gatherCandidates() {
    if (typeof window === "undefined" || !window.isSecureContext) {
        return Promise.reject(new Error("WebRTC 检测需要 HTTPS 或 localhost。"));
    }
    if (!("RTCPeerConnection" in window)) {
        return Promise.reject(new Error("RTCPeerConnection 不可用，WebRTC 可能被禁用。"));
    }

    var found = [];
    var pc = new RTCPeerConnection({
        iceServers: [
            { urls: "stun:stun.l.google.com:19302" },
            { urls: "stun:stun.twilio.com:3478" }
        ],
        iceCandidatePoolSize: 1
    });

    pc.createDataChannel("ip-leak-test");

    pc.onicecandidate = function (event) {
        if (event.candidate && event.candidate.candidate) {
            var parsed = parseCandidateLine(event.candidate.candidate);
            if (parsed) {
                found.push(parsed);
            }
        }
    };

    return pc.createOffer().then(function (offer) {
        return pc.setLocalDescription(offer);
    }).then(function () {
        if (pc.iceGatheringState === "complete") {
            return;
        }
        return new Promise(function (resolve) {
            var timeout = setTimeout(function () {
                resolve();
            }, 5500);
            pc.addEventListener("icegatheringstatechange", function () {
                if (pc.iceGatheringState === "complete") {
                    clearTimeout(timeout);
                    resolve();
                }
            });
        });
    }).then(function () {
        var sdp = pc.localDescription && pc.localDescription.sdp;
        var sdpCandidates = candidatesFromSdp(sdp);
        pc.close();
        return uniqueCandidates(found.concat(sdpCandidates));
    }).catch(function (err) {
        try {
            pc.close();
        } catch (e) {}
        return Promise.reject(err);
    });
}

async function readApiResponse(response) {
    try {
        return await response.json();
    } catch (error) {
        throw new Error(response.ok
            ? '服务返回了无法读取的数据，请刷新页面后重试。'
            : `服务返回错误（HTTP ${response.status}），请稍后重试。`);
    }
}

function app() {
    return {
        // State
        yamlContent: '',
        config: {
            // 核心配置
            fast_mode: true,
            clash_api_url: 'http://127.0.0.1:9097',
            clash_api_secret: '',
            // 可选配置
            source: 'ippure',
            fallback: true,
            output_suffix: '_checked',
            selector_name: 'GLOBAL',
            headless: true,
            // 跳过关键词 (逗号分隔字符串)
            skip_keywords_str: '剩余,重置,到期,有效期,官网,网址,更新,公告,建议',
            // 多源交叉验证
            enable_multi_source: true,
            abuseipdb_key: '',
            ip2location_key: '',
            ipqs_key: '',
            dnsbl_enabled: true,
            dnsbl_zones_str: 'zen.spamhaus.org,bl.spamcop.net,dnsbl.sorbs.net,dnsbl.dronebl.org,b.barracudacentral.org,bl.blocklist.de,tor.dnsbl.sectoor.de',
            dns_leak_enabled: true,
            // AI/流媒体解锁探针（display-only，不计分）
            unlock_enabled: false,
            // IPv6 出口探测（display-only）
            ipv6_enabled: false,
            // 检测模式：daily（日常宽松，不把普通机场标红）或 claude（附带 Claude 严选深度核验）
            test_mode: 'daily',
            claude_deep_enabled: false
        },
        subscriptionUrl: '',
        showSubscriptionUrl: false,
        viewTab: 'daily',
        dailyFilter: '',
        claudeFilter: 'all',
        claudeCandidateIp: '',
        claudeIpChecking: false,
        claudeIpResult: null,
        claudeIpError: '',
        myIpChecking: false,
        myIpResult: null,
        myIpError: '',
        myIpWebrtcRunning: false,
        myIpWebrtc: null,
        myIpWebrtcError: '',
        _webrtcPromise: null,
        _initPromise: null,
        _existingResultsPromise: null,
        initialBooting: false,
        ipCardCollapsed: false,
        claudeAuditing: false,
        claudeAuditMessage: '',
        isRunning: false,
        isStarting: false,
        isStopping: false,
        usingCurrentSubscription: false,
        currentSubscriptionCount: 0,
        currentSubscriptionMessage: '自动读取 Clash Verge 当前选中的订阅，无需粘贴配置。',
        showProgress: false,
        progress: 0,
        total: 0,
        currentNode: '',
        nodes: [],
        selected: [],
        sortByScore: null,
        screening: {region: '', type: '', maxPure: '', lowOnly: false, status: '', keyword: ''},
        detailNodeId: null,
        existingResultsLoaded: false,
        error: '',

        // Edit state
        editingId: null,
        editValue: '',

        // Export state
        exportedYaml: '',
        exportFilename: '',
        exportUrl: '',
        subscribeUrl: '',

        // CodeMirror editor instance
        editor: null,
        exportEditor: null,
        eventSource: null,  // SSE connection reference

        // Initialize workspace & auto-detect current egress IP in browser (ippure-style)
        init() {
            if (this._initPromise) return this._initPromise;
            const hasWindow = typeof window !== 'undefined';
            if (hasWindow) {
                this.initialBooting = true;
            }
            this.loadHistory();
            this.loadCurrentSubscription();
            this._initPromise = this.loadExistingResults().then(() => {
                if (hasWindow && !this.nodes.length && !this.isRunning && !this.isStarting && !this.isStopping && !this.myIpResult && !this.claudeIpResult) {
                    return this.checkMyIp({ auto: true });
                }
            }).finally(() => {
                this.initialBooting = false;
            });
            this.ensureManualEditor();

            // Cleanup SSE on page unload to prevent connection leaks
            if (hasWindow && typeof window.addEventListener === 'function') {
                window.addEventListener('beforeunload', () => {
                    if (this.eventSource) {
                        this.eventSource.close();
                        this.eventSource = null;
                    }
                });
            }
            return this._initPromise;
        },

        ensureManualEditor() {
            if (this.editor || typeof document === 'undefined' || typeof CodeMirror === 'undefined') return;
            const container = document.getElementById('yaml-editor');
            if (!container || container.querySelector('.CodeMirror')) return;

            this.editor = CodeMirror(container, {
                mode: 'yaml',
                theme: 'material-darker',
                lineNumbers: true,
                lineWrapping: false,
                placeholder: 'proxies:\n  - name: HK 01\n    type: ss\n    server: example.com\n    ...'
            });

            this.editor.on('change', (cm, change) => {
                this.yamlContent = this.editor.getValue();
                if (change.origin === 'paste' || change.origin === 'setValue') {
                    setTimeout(() => {
                        cm.scrollTo(0, 0);
                        cm.setCursor(0, 0);
                    }, 10);
                }
            });
        },

        openSettingsModal() {
            if (this.$refs && this.$refs.settingsModal && typeof this.$refs.settingsModal.showModal === 'function') {
                this.$refs.settingsModal.showModal();
                if (typeof this.$nextTick === 'function') {
                    this.$nextTick(() => {
                        this.ensureManualEditor();
                        if (this.editor) this.editor.refresh();
                    });
                }
            }
        },

        openHistoryModal() {
            this.loadHistory();
            if (this.$refs && this.$refs.historyModal && typeof this.$refs.historyModal.showModal === 'function') {
                this.$refs.historyModal.showModal();
            }
        },

        async startManualYamlFromModal() {
            await this.startCheck();
            if ((this.isRunning || this.showProgress) && this.$refs && this.$refs.settingsModal && this.$refs.settingsModal.open) {
                this.$refs.settingsModal.close();
            }
        },

        isRechecking: false,  // Exclusive lock for recheck
        webrtcRunning: false,
        webrtcMessage: '',
        webrtcError: '',

        historyItems: [],
        selectedHistory: null,
        historyLoading: false,
        historyError: '',

        trendOpen: false,
        trendNode: '',
        trendItems: [],
        trendLoading: false,
        trendError: '',

        // Methods
        loadExistingResults() {
            if (this._existingResultsPromise) return this._existingResultsPromise;
            this.existingResultsLoaded = true;
            this._existingResultsPromise = (async () => {
                try {
                    const response = await fetch('/api/nodes');
                    const data = await readApiResponse(response);
                    if (!response.ok || this.isStarting || this.isRunning || !Array.isArray(data.nodes)) return;
                    this.nodes = data.nodes;
                    this.selected = [];
                    if (data.is_running || data.is_stopping) {
                        this.total = data.nodes.length;
                        this.progress = data.nodes.filter(node => node.status !== 'pending').length;
                        this.isRunning = Boolean(data.is_running);
                        this.isStopping = Boolean(data.is_stopping);
                        if (data.is_stopping) {
                            this.currentNode = '正在停止并恢复配置…';
                        }
                        this.showProgress = true;
                        this.connectSSE();
                    }
                } catch (e) {
                    this.error = '暂时无法恢复上次结果，可点击检测当前订阅重新检测。';
                }
            })();
            return this._existingResultsPromise;
        },

        filteredNodes() {
            const base = NodeScreening.filter(this.sortedNodes(), this.screening);
            return this.dailyFilter
                ? base.filter(node => NodeScreening.dailyState(node) === this.dailyFilter)
                : base;
        },
        claudeVisibleNodes() {
            const base = NodeScreening.filter(this.sortedNodes(), this.screening);
            return NodeScreening.filterClaude(base, this.claudeFilter);
        },
        isBusy() {
            return Boolean(this.isStarting || this.isRunning || this.isStopping || this.isRechecking || this.claudeAuditing);
        },
        isBareIpv4(value) {
            const s = String(value || '').trim();
            if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(s)) return false;
            return s.split('.').every(part => {
                const n = Number(part);
                return Number.isInteger(n) && n >= 0 && n <= 255;
            });
        },
        omniboxButtonLabel() {
            if (this.isBareIpv4(this.subscriptionUrl)) {
                return this.claudeIpChecking ? '检测中…' : '检测 IP';
            }
            if (this.isStopping) return '停止中…';
            if (this.isStarting || this.isRunning) return '扫描中…';
            return '扫描';
        },
        lensRuleHint() {
            return this.viewTab === 'claude'
                ? 'Claude 严选：仅放行原生住宅 ISP，自动联查同 /24 邻居污染、跨库时区一致性、RDAP 套壳段与 Scamalytics < 15。'
                : '日常模式：验证连通延迟、污染度分值与 7 库黑名单，共享机场/机房节点只要干净可用均判顺畅，不会全片爆红。';
        },
        focusOmnibox() {
            if (typeof document === 'undefined') return;
            const input = document.getElementById('subscription-url-input');
            if (input && typeof input.focus === 'function') {
                input.focus();
                if (typeof input.select === 'function' && this.subscriptionUrl) {
                    input.select();
                }
            }
        },
        showIpSkeleton() {
            if (this.ipCheckCard()) return false;
            if (this.myIpChecking || this.claudeIpChecking) return true;
            return Boolean(this.initialBooting && !this.nodes.length && !this.showProgress);
        },
        closeIpCheckCard() {
            this.myIpResult = null;
            this.claudeIpResult = null;
            this.ipCardCollapsed = false;
            this.myIpError = '';
            this.claudeIpError = '';
            this.myIpWebrtc = null;
            this.myIpWebrtcError = '';
            this.myIpWebrtcRunning = false;
        },
        toggleIpCardCollapse() {
            this.ipCardCollapsed = !this.ipCardCollapsed;
        },
        async recheckIpCard() {
            this.ipCardCollapsed = false;
            if (this.myIpResult) {
                await this.checkMyIp();
                return;
            }
            if (this.claudeIpResult) {
                if (!this.claudeCandidateIp && this.claudeIpResult.ip) {
                    this.claudeCandidateIp = String(this.claudeIpResult.ip);
                }
                await this.checkSingleClaudeIp();
            }
        },
        purityLevelLabel(score) {
            const n = NodeScreening.number(score);
            if (n === null) return '待测';
            if (n <= 15) return '极净';
            if (n <= 35) return '纯净';
            if (n <= 65) return '一般';
            if (n <= 85) return '偏高';
            return '高危';
        },
        purityPercentNum(target) {
            if (target === null || target === undefined) return 0;
            let n = null;
            if (typeof target === 'number' || typeof target === 'string') {
                n = NodeScreening.number(target);
            } else if (typeof target === 'object') {
                if (target.scoreNum !== undefined) {
                    n = NodeScreening.number(target.scoreNum);
                } else {
                    n = this.purityNumber(target);
                }
            }
            if (n === null) return 0;
            return Math.max(0, Math.min(100, Math.round(n * 10) / 10));
        },
        radialArcMetrics(score, opts = {}) {
            const circumference = 289.0;
            const arcLength = 192.7;
            const trackDasharray = `${arcLength} ${circumference}`;
            const num = NodeScreening.number(score);
            if (num === null || opts.pending) {
                return {
                    scoreNum: null,
                    percentNum: 0,
                    levelText: '待测',
                    trackDasharray,
                    valueDasharray: `0 ${circumference}`,
                    strokeDashoffset: arcLength,
                    filledLength: 0,
                    arcLength,
                    circumference,
                    toneClass: 'gauge-muted',
                    strokeColor: 'rgba(255, 255, 255, 0.16)'
                };
            }
            const clamped = Math.max(0, Math.min(100, num));
            const visualPct = Math.max(3.5, clamped);
            const filledLength = Number(((visualPct / 100) * arcLength).toFixed(1));
            const strokeDashoffset = Number((arcLength - filledLength).toFixed(1));
            let toneClass = 'gauge-emerald';
            let strokeColor = '#10b981';
            if (opts.forceCoral || clamped >= 65) {
                toneClass = 'gauge-coral';
                strokeColor = '#ef4444';
            } else if (clamped >= (opts.strictAmber ? 15 : 21)) {
                toneClass = 'gauge-amber';
                strokeColor = '#f59e0b';
            }
            return {
                scoreNum: clamped,
                percentNum: Math.round(clamped * 10) / 10,
                levelText: this.purityLevelLabel(clamped),
                trackDasharray,
                valueDasharray: `${filledLength} ${circumference}`,
                strokeDashoffset,
                filledLength,
                arcLength,
                circumference,
                toneClass,
                strokeColor
            };
        },
        subnetHeatmap(target, cellCount = 32) {
            const count = Math.max(4, Number(cellCount) || 32);
            const audit = (target && target.claude_audit && typeof target.claude_audit === 'object')
                ? target.claude_audit
                : (target || {});
            const ns = (audit && audit.neighbor_summary && typeof audit.neighbor_summary === 'object')
                ? audit.neighbor_summary
                : {};
            let total = Number(ns.total ?? ns.total_count ?? 0);
            let proxy = Number(ns.proxy ?? ns.proxy_count ?? 0);
            let hosting = Number(ns.hosting ?? ns.hosting_count ?? 0);
            const rawText = String(ns.text || '');
            if ((!Number.isFinite(total) || total <= 0) && rawText) {
                const pm = rawText.match(/proxy\s+(\d+)\/(\d+)/i);
                if (pm) {
                    proxy = Number(pm[1]);
                    total = Math.max(total || 0, Number(pm[2]));
                }
                const hm = rawText.match(/hosting\s+(\d+)\/(\d+)/i);
                if (hm) {
                    hosting = Number(hm[1]);
                    total = Math.max(total || 0, Number(hm[2]));
                }
                const gm = rawText.match(/^(\d+)\/(\d+)\s*全绿/);
                if (gm) {
                    total = Math.max(total || 0, Number(gm[2]));
                }
            }
            if (!Number.isFinite(total) || total <= 0) {
                return {
                    sampled: false,
                    total: 0,
                    clean: 0,
                    hosting: 0,
                    proxy: 0,
                    cleanCells: 0,
                    hostingCells: 0,
                    proxyCells: 0,
                    cells: Array(count).fill('cell-muted'),
                    legend: '未抽检'
                };
            }
            const safeProxy = Math.max(0, Number.isFinite(proxy) ? proxy : 0);
            const safeHosting = Math.max(0, Number.isFinite(hosting) ? hosting : 0);
            const clampedProxy = Math.min(total, safeProxy);
            const remAfterProxy = Math.max(0, total - clampedProxy);
            const effHosting = Math.min(remAfterProxy, safeHosting);
            const clean = ns.clean !== undefined && Number.isFinite(Number(ns.clean))
                ? Math.max(0, Number(ns.clean))
                : Math.max(0, total - clampedProxy - effHosting);

            const proxyCells = clampedProxy > 0
                ? Math.min(count, Math.max(1, Math.round((clampedProxy / total) * count)))
                : 0;
            const hostingCells = effHosting > 0
                ? Math.min(count - proxyCells, Math.max(1, Math.round((effHosting / total) * count)))
                : 0;
            const cleanCells = Math.max(0, count - proxyCells - hostingCells);
            const cells = [
                ...Array(cleanCells).fill('cell-emerald'),
                ...Array(hostingCells).fill('cell-amber'),
                ...Array(proxyCells).fill('cell-coral')
            ];
            return {
                sampled: true,
                total,
                clean,
                hosting: safeHosting,
                proxy: safeProxy,
                cleanCells,
                hostingCells,
                proxyCells,
                cells,
                legend: `净 ${clean} · 机房 ${safeHosting} · 代理 ${safeProxy}`
            };
        },
        buildDnsblMatrix(raw) {
            const defs = [
                { key: 'spamhaus', label: 'Spamhaus', match: 'spamhaus' },
                { key: 'barracuda', label: 'Barracuda', match: 'barracuda' },
                { key: 'spamcop', label: 'SpamCop', match: 'spamcop' },
                { key: 'sorbs', label: 'SORBS', match: 'sorbs' },
                { key: 'dronebl', label: 'DroneBL', match: 'dronebl' },
                { key: 'blocklist', label: 'Blocklist', match: 'blocklist' },
                { key: 'tor', label: 'Tor', match: 'tor' }
            ];
            const hits = (Array.isArray(raw?.dnsbl_hits) ? raw.dnsbl_hits : []).map(s => String(s || '').toLowerCase());
            const checked = (Array.isArray(raw?.dnsbl_checked_zones) ? raw.dnsbl_checked_zones : []).map(s => String(s || '').toLowerCase());
            const isClear = raw?.dnsbl_status === 'clear';
            const hasNamedZones = checked.some(c => defs.some(d => c.includes(d.match)));

            const zones = defs.map((d, idx) => {
                const isHit = hits.some(h => h.includes(d.match)) || (d.key === 'tor' && raw?.is_tor === true);
                if (isHit) return { key: d.key, label: d.label, tone: 'zone-hit', state: 'hit' };
                const zoneChecked = hasNamedZones
                    ? checked.some(c => c.includes(d.match))
                    : (isClear && idx < (checked.length || 7));
                if (zoneChecked || (isClear && checked.length === 0)) {
                    return { key: d.key, label: d.label, tone: 'zone-clear', state: 'clear' };
                }
                return { key: d.key, label: d.label, tone: 'zone-muted', state: 'unknown' };
            });

            let summaryText = '未测定';
            let summaryTone = 'tone-muted';
            if (raw?.dnsbl_blacklisted === true || raw?.is_tor === true) {
                const hitCount = Math.max(1, zones.filter(z => z.state === 'hit').length, hits.length);
                summaryText = `${hitCount} 命中`;
                summaryTone = 'tone-veto';
            } else if (isClear || checked.length > 0) {
                summaryText = '0 命中';
                summaryTone = 'tone-pass';
            }
            return { zones, summaryText, summaryTone };
        },
        buildAlignmentPills(audit) {
            const a = audit || {};
            let tzLabel = '时区 未测定';
            let tzTone = 'pill-muted';
            const tzValues = Object.values(a.timezones || {}).filter(Boolean);
            const rawTzText = String(a.timezone_text || '').trim();
            const parenTz = rawTzText.match(/\(([^)]+)\)/)?.[1] || '';
            const primaryTz = tzValues[0] || parenTz;

            if (a.timezone_consistent === true || /^一致/.test(rawTzText)) {
                tzLabel = '时区 Δ0h 一致' + (primaryTz ? ` · ${primaryTz}` : '');
                tzTone = 'pill-pass';
            } else if (a.timezone_consistent === false || /分裂|差异/.test(rawTzText)) {
                const d = a.timezone_drift_hours != null ? `Δ${a.timezone_drift_hours}h ` : '';
                const severe = (a.timezone_drift_hours != null && a.timezone_drift_hours >= 2) || /严重分裂/.test(rawTzText);
                tzLabel = `时区 ${d}${severe ? '分裂' : '差异'}`;
                tzTone = severe ? 'pill-veto' : 'pill-warn';
            } else if (rawTzText && rawTzText !== '未测定') {
                tzLabel = `时区 ${rawTzText}`;
                tzTone = 'pill-warn';
            }

            const rdap = a.rdap_summary || {};
            const rdapMain = rdap.name || rdap.handle || '';
            const rdapSub = rdap.entities || rdap.range || '';
            const fallbackComp = String(a?.ipapi_is_summary?.company || '').trim();
            let rdapLabel = 'RDAP 未测定';
            let rdapTone = 'pill-muted';
            if (rdapMain || rdapSub) {
                rdapLabel = 'RDAP ' + [rdapMain, rdapSub].filter(Boolean).join(' · ');
                rdapTone = rdap.legacy_suspect ? 'pill-warn' : 'pill-pass';
            } else if (fallbackComp) {
                rdapLabel = `RDAP ${fallbackComp}`;
            }
            return { tzLabel, tzTone, rdapLabel, rdapTone };
        },
        buildQualityBars(raw, qualityRowsInput = null) {
            if (!raw || typeof raw !== 'object') return [];
            const audit = (raw.claude_audit && typeof raw.claude_audit === 'object') ? raw.claude_audit : raw;
            const rows = Array.isArray(qualityRowsInput)
                ? qualityRowsInput
                : (Array.isArray(raw.quality_sources) && raw.quality_sources.length
                    ? raw.quality_sources
                    : (Array.isArray(audit.quality_sources) ? audit.quality_sources : []));
            const cleanIp = String(raw.ip || audit.ip || '').trim();
            const titleMap = {
                ippure: 'IPPure 污染分',
                scamalytics: 'Scamalytics 欺诈分',
                ip2location: 'IP2Location 风险分',
                ipinfo: 'IPinfo 属性库',
                ipqs: 'IPQS 欺诈分',
                abuseipdb: 'AbuseIPDB 滥用分',
                netcoffee: 'Net.Coffee 信任分'
            };
            const bars = [];
            const seen = new Set();

            const pushRiskBar = (key, title, score, opts = {}) => {
                const n = Math.max(0, Math.min(100, Math.round(score)));
                let toneClass = 'bar-emerald';
                if (key === 'scamalytics') {
                    toneClass = n >= 15 ? 'bar-coral' : (n > 10 ? 'bar-amber' : 'bar-emerald');
                } else if (key === 'ippure') {
                    toneClass = n >= 25 ? 'bar-coral' : (n >= 15 ? 'bar-amber' : 'bar-emerald');
                } else {
                    toneClass = n >= 50 ? 'bar-coral' : (n >= 15 ? 'bar-amber' : 'bar-emerald');
                }
                bars.push({
                    key,
                    title,
                    kind: 'risk',
                    score: n,
                    barWidth: n,
                    valueText: `${n} / 100`,
                    toneClass,
                    showClaudeGate: opts.showClaudeGate !== false,
                    gateHighlight: key === 'scamalytics',
                    subText: opts.subText || '',
                    url: opts.url || '#'
                });
                seen.add(key);
            };

            // 1. Ensure IPPure bar comes first when available from quality_sources or primary pure_score
            const ippureRow = rows.find(r => r && String(r.source || '').toLowerCase() === 'ippure');
            const rawPure = NodeScreening.number(raw.pure_score !== undefined && raw.pure_score !== '' ? raw.pure_score : raw.risk);
            if (ippureRow && NodeScreening.number(ippureRow.risk_score) !== null) {
                pushRiskBar('ippure', titleMap.ippure, NodeScreening.number(ippureRow.risk_score), {
                    subText: [ippureRow.ip_type, ippureRow.asn_type].filter(Boolean).join(' · '),
                    url: ippureRow.url || 'https://ippure.com/'
                });
            } else if (rawPure !== null && (raw.source === 'ippure' || !rows.length)) {
                pushRiskBar('ippure', titleMap.ippure, rawPure, {
                    subText: [raw.type || raw.ip_attr, raw.native || raw.ip_src].filter(v => v && v !== '❓').join(' · '),
                    url: 'https://ippure.com/'
                });
            }

            // 2. Scamalytics second (highlighting < 15 Claude redline)
            const scamRow = rows.find(r => r && String(r.source || '').toLowerCase() === 'scamalytics');
            if (scamRow && NodeScreening.number(scamRow.risk_score) !== null) {
                const sr = NodeScreening.number(scamRow.risk_score);
                pushRiskBar('scamalytics', titleMap.scamalytics, sr, {
                    subText: sr < 15 ? 'Claude <15 达标' : '超出 <15 红线',
                    url: scamRow.url || (cleanIp ? `https://scamalytics.com/ip/${cleanIp}` : 'https://scamalytics.com/')
                });
            }

            // 3. Remaining quality_sources in order
            for (const item of rows) {
                if (!item || typeof item !== 'object') continue;
                const srcKey = String(item.source || item.title || '').toLowerCase();
                if (!srcKey || seen.has(srcKey)) continue;
                const r = NodeScreening.number(item.risk_score);
                const t = NodeScreening.number(item.trust_score);
                const label = titleMap[srcKey] || String(item.title || item.source || '');
                const sub = [item.ip_type, item.asn_type, item.reason].filter(Boolean).join(' · ');
                if (r !== null) {
                    pushRiskBar(srcKey, label, r, { subText: sub, url: item.url || '#' });
                } else if (t !== null) {
                    const tn = Math.max(0, Math.min(100, Math.round(t)));
                    bars.push({
                        key: srcKey,
                        title: label,
                        kind: 'trust',
                        score: tn,
                        barWidth: tn,
                        valueText: `信任 ${tn}`,
                        toneClass: tn >= 70 ? 'bar-emerald' : (tn >= 50 ? 'bar-amber' : 'bar-coral'),
                        showClaudeGate: false,
                        gateHighlight: false,
                        subText: sub,
                        url: item.url || '#'
                    });
                    seen.add(srcKey);
                } else if (item.ip_type) {
                    const typ = String(item.ip_type);
                    const isDc = /机房|数据中心|hosting/i.test(typ);
                    const isRes = /住宅|移动/.test(typ);
                    bars.push({
                        key: srcKey,
                        title: label,
                        kind: 'attr',
                        score: isDc ? 85 : (isRes ? 8 : 30),
                        barWidth: isDc ? 85 : (isRes ? 8 : 30),
                        valueText: typ,
                        toneClass: isDc ? 'bar-coral' : (isRes ? 'bar-emerald' : 'bar-amber'),
                        showClaudeGate: false,
                        gateHighlight: false,
                        subText: [item.asn_type, item.reason].filter(Boolean).join(' · '),
                        url: item.url || '#'
                    });
                    seen.add(srcKey);
                }
            }

            // 4. Optional keyed API scores (IPQS / AbuseIPDB) if present on node
            const ipqsScore = NodeScreening.number(raw.ipqs_fraud_score);
            if (ipqsScore !== null && !seen.has('ipqs')) {
                pushRiskBar('ipqs', titleMap.ipqs, ipqsScore, { url: 'https://www.ipqualityscore.com/' });
            }
            const abuseScore = NodeScreening.number(raw.abuse_score);
            if (abuseScore !== null && !seen.has('abuseipdb')) {
                pushRiskBar('abuseipdb', titleMap.abuseipdb, abuseScore, { url: cleanIp ? `https://www.abuseipdb.com/check/${cleanIp}` : 'https://www.abuseipdb.com/' });
            }
            return bars;
        },
        nodeQualityBars(node) {
            return this.buildQualityBars(node);
        },
        nodeRadialMetrics(node) {
            if (!node || node.status === 'pending') return this.radialArcMetrics(null, { pending: true });
            const p = this.purityNumber(node);
            const forceCoral = this.dailyState(node) === 'bad' || (this.claudeVerdict(node) === 'veto' && p !== null && p >= 25);
            return this.radialArcMetrics(p, { forceCoral, strictAmber: true });
        },
        nodeHeatmap(node) {
            return this.subnetHeatmap(node, 32);
        },
        nodeDnsbl(node) {
            return this.buildDnsblMatrix(node);
        },
        nodeAlignment(node) {
            return this.buildAlignmentPills(node?.claude_audit || {});
        },
        ipCheckCard() {
            const isCurrent = Boolean(this.myIpResult);
            const raw = this.myIpResult || this.claudeIpResult;
            if (!raw || typeof raw !== 'object') return null;

            const audit = (raw.claude_audit && typeof raw.claude_audit === 'object') ? raw.claude_audit : raw;
            const rawIp = String(raw.ip || audit.ip || '').trim();
            const validIp = Boolean(rawIp && !['❓', '...', 'N/A', 'Error'].includes(rawIp));
            const cleanIp = validIp ? rawIp : '';

            const qualityRows = Array.isArray(raw.quality_sources) && raw.quality_sources.length
                ? raw.quality_sources
                : (Array.isArray(audit.quality_sources) ? audit.quality_sources : []);

            let scoreNum = NodeScreening.number(
                raw.pure_score !== undefined && raw.pure_score !== '' ? raw.pure_score : raw.risk
            );
            if (scoreNum === null) {
                for (const key of ['scamalytics', 'ippure', 'ip2location']) {
                    const found = qualityRows.find(r => r && r.source === key && NodeScreening.number(r.risk_score) !== null);
                    if (found) {
                        scoreNum = NodeScreening.number(found.risk_score);
                        break;
                    }
                }
            }
            if (scoreNum === null) {
                const nc = qualityRows.find(r => r && r.source === 'netcoffee' && NodeScreening.number(r.trust_score) !== null);
                if (nc) {
                    scoreNum = Math.max(0, Math.min(100, 100 - NodeScreening.number(nc.trust_score)));
                }
            }

            let dailySt = (raw.daily_grade && raw.daily_grade.daily_status) ? raw.daily_grade.daily_status : '';
            if (!dailySt || dailySt === 'unknown') {
                if (isCurrent) {
                    dailySt = NodeScreening.dailyState(raw);
                } else if (raw.dnsbl_blacklisted === true || raw.is_tor === true || (scoreNum !== null && scoreNum > 85)) {
                    dailySt = 'bad';
                } else if (scoreNum !== null && scoreNum > 65) {
                    dailySt = 'usable';
                } else if (validIp) {
                    dailySt = 'good';
                } else {
                    dailySt = 'unknown';
                }
            }

            const cVerdict = (audit && ['pass', 'warn', 'veto', 'unknown'].includes(audit.verdict))
                ? audit.verdict
                : NodeScreening.claudeVerdict(raw);

            const forceCoral = dailySt === 'bad' || (cVerdict === 'veto' && scoreNum !== null && scoreNum >= 25);
            const radial = this.radialArcMetrics(scoreNum, { forceCoral, strictAmber: true });
            const ringTone = radial.toneClass;

            const nativeRaw = String(raw.native || raw.ip_src || raw.multi_native || '');
            const nativePill = nativeRaw.includes('原生') ? '原生 IP' : (nativeRaw.includes('广播') ? '广播 IP' : '');
            const nativeTone = nativePill === '原生 IP' ? 'pill-pass' : (nativePill === '广播 IP' ? 'pill-warn' : 'pill-muted');

            const kinds = NodeScreening.types({ ...raw, quality_sources: qualityRows });
            const asnHint = String(audit?.ipapi_is_summary?.asn || '') + ' ' + String(audit?.ipapi_is_summary?.company || '');
            let ispTypePill = '';
            let ispTypeTone = 'pill-muted';
            const nonResPrimary = /非住宅/.test(String(raw.ip_attr || raw.type || ''));
            const dchAsn = qualityRows.some(r => /数据中心|hosting/i.test(String(r?.asn_type || '')));
            if (kinds.includes('datacenter') || raw.is_datacenter === true || /\[hosting\]/i.test(asnHint)) {
                ispTypePill = '机房 IDC';
                ispTypeTone = 'pill-veto';
            } else if (kinds.includes('residential')) {
                if (nonResPrimary || dchAsn) {
                    ispTypePill = '固网 ISP (分歧)';
                    ispTypeTone = 'pill-warn';
                } else {
                    ispTypePill = '住宅 ISP';
                    ispTypeTone = 'pill-pass';
                }
            } else if (kinds.includes('mobile')) {
                ispTypePill = '移动 ISP';
                ispTypeTone = 'pill-pass';
            } else if (kinds.includes('isp') || /\[isp\]/i.test(asnHint)) {
                ispTypePill = cVerdict === 'pass' ? '住宅 ISP' : '固网 ISP';
                ispTypeTone = cVerdict === 'pass' ? 'pill-pass' : 'pill-muted';
            }

            const dailyTextMap = { good: '日常: 顺畅', usable: '日常: 可用', bad: '日常: 异常' };
            const dailyToneMap = { good: 'pill-pass', usable: 'pill-warn', bad: 'pill-veto' };
            const claudeTextMap = { pass: 'Claude: 初筛通过', warn: 'Claude: 待复核', veto: 'Claude: 一票否决' };
            const claudeToneMap = { pass: 'pill-pass', warn: 'pill-warn', veto: 'pill-veto' };

            const geoText = String(raw.geo || audit?.claude_endpoint?.trace_loc || '').trim();
            const ispAsnText = [
                raw.isp || audit?.ipapi_is_summary?.company,
                raw.asn || audit?.ipapi_is_summary?.asn
            ].map(v => String(v || '').trim()).filter(Boolean).join(' · ');
            const identitySubline = [geoText, ispAsnText].filter(Boolean).join(' · ');

            const rdapName = audit?.rdap_summary?.name || audit?.rdap_summary?.handle || '';
            const rdapExtra = audit?.rdap_summary?.entities || audit?.rdap_summary?.range || '';
            const rdapText = [rdapName, rdapExtra].filter(Boolean).join(' · ')
                || String(audit?.ipapi_is_summary?.company || '').trim()
                || '未测定';

            let dnsblText = '未测定';
            let dnsblTone = 'tone-muted';
            if (raw.dnsbl_blacklisted === true) {
                const hits = Array.isArray(raw.dnsbl_hits) && raw.dnsbl_hits.length ? raw.dnsbl_hits.slice(0, 2).join(', ') : '黑名单';
                dnsblText = `命中 (${hits})`;
                dnsblTone = 'tone-veto';
            } else if (raw.dnsbl_status === 'clear' || (Array.isArray(raw.dnsbl_checked_zones) && raw.dnsbl_checked_zones.length > 0)) {
                const zc = Array.isArray(raw.dnsbl_checked_zones) && raw.dnsbl_checked_zones.length ? raw.dnsbl_checked_zones.length : 7;
                dnsblText = `0 命中 (${zc} 库净)`;
                dnsblTone = 'tone-pass';
            } else if (raw.dnsbl_blacklisted === false && validIp && isCurrent) {
                dnsblText = '未见命中';
            }

            let dnsLeakText = isCurrent ? '未开启' : '仅本机出口适用';
            let dnsLeakTone = 'tone-muted';
            let pipeDns = { stage: 'DNS 解析', tag: 'DNS', text: isCurrent ? '未开启' : '单 IP 免测', dot: 'dot-muted' };
            if (isCurrent) {
                if (raw.dns_leak_state === 'leak' || raw.dns_leak === true) {
                    dnsLeakText = '疑似泄漏' + (raw.dns_ip ? ` (${raw.dns_ip})` : '');
                    dnsLeakTone = 'tone-warn';
                    pipeDns = { stage: 'DNS 解析', tag: 'DNS', text: '疑似泄漏', dot: 'dot-warn' };
                } else if (raw.dns_leak_state === 'safe' || raw.dns_leak === false) {
                    dnsLeakText = '无泄漏' + (raw.dns_ip ? ` · ${raw.dns_ip}` : '');
                    dnsLeakTone = 'tone-pass';
                    pipeDns = { stage: 'DNS 解析', tag: 'DNS', text: '无泄漏', dot: 'dot-pass' };
                }
            }

            let webrtcText = isCurrent ? '待浏览器探测' : '仅本机出口适用';
            let webrtcTone = 'tone-muted';
            let pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: isCurrent ? '待探测' : '单 IP 免测', dot: 'dot-muted' };
            if (isCurrent) {
                if (this.myIpWebrtcRunning) {
                    webrtcText = '探测中…';
                    pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '探测中…', dot: 'dot-warn' };
                } else if (this.myIpWebrtc) {
                    const st = this.myIpWebrtc.state || '';
                    const leaked = this.myIpWebrtc.leaked_public_ips || [];
                    const findings = this.myIpWebrtc.findings || [];
                    const noCand = this.myIpWebrtc.candidate_count === 0 || findings.some(f => f && f.id === 'webrtc_no_candidates');
                    if (st === 'public_ip_leak_detected') {
                        webrtcText = '暴露真实 IP' + (leaked.length ? ` (${leaked[0]})` : '');
                        webrtcTone = 'tone-veto';
                        pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '暴露真实 IP', dot: 'dot-veto' };
                    } else if (st === 'webrtc_public_ip_matches_http_ip') {
                        webrtcText = '无泄漏 (与出口一致)';
                        webrtcTone = 'tone-pass';
                        pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '无泄漏', dot: 'dot-pass' };
                    } else if (noCand) {
                        webrtcText = '无泄漏 (已阻断)';
                        webrtcTone = 'tone-pass';
                        pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '无泄漏', dot: 'dot-pass' };
                    } else {
                        webrtcText = '无泄漏';
                        webrtcTone = 'tone-pass';
                        pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '无泄漏', dot: 'dot-pass' };
                    }
                } else if (this.myIpWebrtcError) {
                    webrtcText = '浏览器未启用 WebRTC';
                    pipeWebrtc = { stage: '本机客户端', tag: 'WebRTC', text: '未启用', dot: 'dot-muted' };
                }
            }

            const unsupportedCc = ['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU'];
            const ep = audit?.claude_endpoint || {};
            const cc = String(ep.trace_loc || NodeScreening.country({ geo: geoText }) || '').trim().toUpperCase();
            const pipeEgress = {
                stage: 'HTTP 出口',
                tag: '出口路由',
                text: validIp ? (cleanIp + (cc ? ` · ${cc}` : '')) : '未连通',
                dot: !validIp || dailySt === 'bad' ? 'dot-veto' : 'dot-pass',
                mono: validIp
            };
            let pipeClaude = { stage: 'Claude 出口', tag: 'Claude Trace', text: '待核验', dot: 'dot-muted' };
            if (ep.ip_match === false || ep.unlock_status === 'no' || (cc && unsupportedCc.includes(cc))) {
                pipeClaude = { stage: 'Claude 出口', tag: 'Claude Trace', text: '受限区域或不一致', dot: 'dot-veto' };
            } else if (ep.ip_match === true || cVerdict === 'pass') {
                pipeClaude = { stage: 'Claude 出口', tag: 'Claude Trace', text: '区域支持 & 出口一致', dot: 'dot-pass' };
            } else if (cVerdict === 'veto') {
                pipeClaude = { stage: 'Claude 出口', tag: 'Claude Trace', text: (cc ? `${cc} 支持 · ` : '') + '风控拦截', dot: 'dot-veto' };
            } else if (cc) {
                pipeClaude = { stage: 'Claude 出口', tag: 'Claude Trace', text: `区域支持 (${cc})`, dot: 'dot-warn' };
            }

            const qualityBars = this.buildQualityBars(raw, qualityRows);
            const heatmap = this.subnetHeatmap(audit, 32);
            const dnsblMatrix = this.buildDnsblMatrix(raw);
            const alignment = this.buildAlignmentPills(audit);

            const sources = qualityBars.map(b => ({
                key: b.key,
                title: b.title,
                badge: b.valueText,
                tone: b.toneClass === 'bar-coral' ? 'chip-veto' : (b.toneClass === 'bar-amber' ? 'chip-warn' : 'chip-pass'),
                url: b.url
            }));

            const links = {
                ipinfo: audit?.review_links?.ipinfo || (cleanIp ? `https://ipinfo.io/${cleanIp}` : 'https://ipinfo.io/'),
                scamalytics: audit?.review_links?.scamalytics || (cleanIp ? `https://scamalytics.com/ip/${cleanIp}` : 'https://scamalytics.com/ip'),
                ip2location: audit?.review_links?.ip2location || (cleanIp ? `https://www.ip2location.com/${cleanIp}` : 'https://www.ip2location.com/'),
                ippure: audit?.review_links?.ippure || 'https://ippure.com/',
                netcoffee: audit?.review_links?.netcoffee_claude || 'https://ip.net.coffee/claude/'
            };

            return {
                mode: isCurrent ? 'my-ip' : 'single-ip',
                modeTag: isCurrent ? '当前本机出口' : '单 IP 验真',
                rechecking: Boolean(this.myIpChecking || this.claudeIpChecking),
                ip: cleanIp || (raw.error ? '检测失败' : '未检出公网 IPv4'),
                countryCode: cc,
                scoreNum,
                hasScore: scoreNum !== null,
                scoreText: scoreNum !== null ? `${Math.round(scoreNum)}%` : '—',
                levelText: radial.levelText,
                trackDasharray: radial.trackDasharray,
                arcDasharray: radial.valueDasharray,
                arcDashoffset: radial.strokeDashoffset,
                ringDasharray: radial.valueDasharray,
                ringTone,
                nativePill,
                nativeTone,
                ispTypePill,
                ispTypeTone,
                dailyBadgeText: dailyTextMap[dailySt] || '日常: 待测',
                dailyPillClass: dailyToneMap[dailySt] || 'pill-muted',
                claudeBadgeText: claudeTextMap[cVerdict] || 'Claude: 待复核',
                claudePillClass: claudeToneMap[cVerdict] || 'pill-muted',
                geoText,
                ispAsnText,
                identitySubline,
                pipeline: [pipeWebrtc, pipeEgress, pipeDns, pipeClaude],
                qualityBars,
                heatmapCells: heatmap.cells,
                heatmapLegend: heatmap.legend,
                heatmapSampled: heatmap.sampled,
                dnsblZones: dnsblMatrix.zones,
                dnsblSummary: dnsblMatrix.summaryText,
                dnsblSummaryTone: dnsblMatrix.summaryTone,
                tzPillText: alignment.tzLabel,
                tzPillTone: alignment.tzTone,
                rdapPillText: alignment.rdapLabel,
                rdapPillTone: alignment.rdapTone,
                neighborText: audit?.neighbor_summary?.text || '未抽检',
                timezoneText: audit?.timezone_text || '未测定',
                rdapText,
                dnsblText,
                dnsblTone,
                dnsLeakText,
                dnsLeakTone,
                webrtcText,
                webrtcTone,
                vetoReasons: Array.isArray(audit?.veto_reasons) && audit.veto_reasons.length
                    ? audit.veto_reasons
                    : (raw.error ? [String(raw.error)] : []),
                warnings: Array.isArray(audit?.warnings) ? audit.warnings : [],
                sources,
                links
            };
        },
        async submitOmnibox() {
            const val = String(this.subscriptionUrl || '').trim();
            if (!val) {
                this.error = '请先粘贴订阅链接或公网 IPv4。';
                return;
            }
            this.error = '';
            this.claudeIpError = '';
            if (this.isBareIpv4(val)) {
                this.claudeCandidateIp = val;
                await this.checkSingleClaudeIp();
                return;
            }
            await this.startUrlCheck();
        },
        claudeShortVerdict(verdict) {
            if (verdict === 'pass') return '通过';
            if (verdict === 'warn') return '待复核';
            if (verdict === 'veto') return '淘汰';
            return '待测';
        },
        lensPillText(node) {
            if (node?.status === 'pending') return '检测中';
            if (this.viewTab === 'claude') {
                return this.claudeShortVerdict(this.claudeVerdict(node));
            }
            const st = this.dailyState(node);
            if (st === 'good') return '顺畅';
            if (st === 'usable') return '可用';
            if (st === 'bad') return '异常';
            return '待测';
        },
        lensPillClass(node) {
            if (node?.status === 'pending') return 'pill-muted';
            if (this.viewTab === 'claude') {
                const v = this.claudeVerdict(node);
                if (v === 'pass') return 'pill-pass';
                if (v === 'warn') return 'pill-warn';
                if (v === 'veto') return 'pill-veto';
                return 'pill-muted';
            }
            const st = this.dailyState(node);
            if (st === 'good') return 'pill-pass';
            if (st === 'usable') return 'pill-warn';
            if (st === 'bad') return 'pill-veto';
            return 'pill-muted';
        },
        purityNumber(node) {
            if (!node || node.status === 'pending') return null;
            const raw = node.pure_score !== undefined && node.pure_score !== '' ? node.pure_score : node.risk;
            return NodeScreening.number(raw);
        },
        purityDisplay(node) {
            const p = this.purityNumber(node);
            return p !== null ? `${Math.round(p)}%` : '—';
        },
        gaugeDasharray(node) {
            const circumference = 113.1;
            const p = this.purityNumber(node);
            if (p === null) return `0 ${circumference}`;
            const clamped = Math.max(4, Math.min(100, p));
            const filled = ((clamped / 100) * circumference).toFixed(1);
            return `${filled} ${circumference}`;
        },
        gaugeToneClass(node) {
            const p = this.purityNumber(node);
            if (p === null || node?.status === 'pending') return 'gauge-muted';
            if (this.dailyState(node) === 'bad' || p >= 65) return 'gauge-coral';
            if (p > 20) return 'gauge-amber';
            return 'gauge-emerald';
        },
        displayNodeName(node) {
            if (!node) return '';
            const name = String(node.name || '').trim();
            const orig = String(node.original_name || '').trim();
            if (!name) return orig;
            if (!orig) return name;
            const stripped = name.replace(/\s*【[^】]*】\s*$/, '').trim();
            return stripped === orig ? orig : name;
        },
        nodeDisplayName(node) {
            return this.displayNodeName(node);
        },
        isNodeFocused(nodeOrId) {
            if (this.detailNodeId === null || this.detailNodeId === undefined) return false;
            const target = (nodeOrId && typeof nodeOrId === 'object') ? nodeOrId.id : nodeOrId;
            if (target === null || target === undefined) return false;
            return Number(this.detailNodeId) === Number(target);
        },
        isNodeEditing(nodeOrId) {
            if (this.editingId === null || this.editingId === undefined) return false;
            const target = (nodeOrId && typeof nodeOrId === 'object') ? nodeOrId.id : nodeOrId;
            if (target === null || target === undefined) return false;
            return Number(this.editingId) === Number(target);
        },
        hasDelay(node) {
            return typeof node?.delay_ms === 'number' && node.delay_ms > 0;
        },
        ispKindShort(node) {
            const kinds = NodeScreening.types(node || {});
            const map = { residential: '住宅', datacenter: '机房', mobile: '移动', isp: 'ISP', unspecified: '未细分' };
            if (!kinds.length) return '';
            if (kinds.length === 1) return map[kinds[0]] || '';
            return kinds.map(k => map[k] || k).join('/');
        },
        nativeShort(node) {
            const val = String(node?.native || node?.ip_src || node?.multi_native || '');
            if (val.includes('原生')) return '原生';
            if (val.includes('广播')) return '广播';
            return '';
        },
        nodeCountry(node) {
            return NodeScreening.country(node || {}) || '';
        },
        nodeAttrBadge(node) {
            if (!node || node.status === 'pending') return '待测定';
            const parts = [this.ispKindShort(node), this.nativeShort(node)].filter(Boolean);
            return parts.join(' · ') || (node.asn || '未知属性');
        },
        nodeAttrTone(node) {
            if (!node || node.status === 'pending') return 'pill-muted';
            const kinds = NodeScreening.types(node);
            const nat = this.nativeShort(node);
            if (kinds.includes('datacenter') || node.is_datacenter === true) return 'pill-veto';
            if ((kinds.includes('residential') || kinds.includes('mobile')) && nat !== '广播') return 'pill-pass';
            if (nat === '广播') return 'pill-warn';
            return 'pill-muted';
        },
        purityBarWidth(node) {
            const p = this.purityNumber(node);
            if (p === null) return 0;
            return Math.max(0, Math.min(100, Math.round(p)));
        },
        purityBarTone(node) {
            const p = this.purityNumber(node);
            if (p === null || node?.status === 'pending') return 'bar-muted';
            if (this.dailyState(node) === 'bad' || p >= 65 || (this.viewTab === 'claude' && p >= 25)) return 'bar-coral';
            if (p >= 15) return 'bar-amber';
            return 'bar-emerald';
        },
        delayBarWidth(node) {
            if (!this.hasDelay(node)) return 0;
            return Math.max(6, Math.min(100, Math.round((node.delay_ms / 400) * 100)));
        },
        delayBarTone(node) {
            if (!this.hasDelay(node)) return 'bar-muted';
            if (node.delay_ms < 150) return 'bar-emerald';
            if (node.delay_ms < 350) return 'bar-amber';
            return 'bar-coral';
        },
        nodeMiniHeatmap(node) {
            return this.subnetHeatmap(node, 10);
        },
        rowDiagnosticText(node) {
            if (!node) return '';
            if (this.viewTab === 'claude') {
                if (this.claudeVerdict(node) === 'pass') {
                    return '自动项全绿' + (node.claude_audit?.neighbor_summary?.text ? ' · /24 ' + node.claude_audit.neighbor_summary.text : '');
                }
                return this.cardDiagnosticText(node);
            }
            if (node.dnsbl_blacklisted) return this.cardDiagnosticText(node);
            if (node.status === 'pending') return '队列检测中…';
            if (this.dailyState(node) === 'bad') return node.error || '节点不可达';
            const shared = node.shared && !['N/A', '❓', ''].includes(String(node.shared)) ? `共享 ${node.shared}` : '';
            return [node.asn || node.isp, shared].filter(Boolean).join(' · ') || '连通正常';
        },
        fleetDistribution() {
            const list = this.nodes || [];
            const total = list.length;
            const pct = count => total > 0 ? Math.round((count / total) * 1000) / 10 : 0;
            const disp = count => total > 0 ? Math.round((count / total) * 100) : 0;
            if (this.viewTab === 'claude') {
                const c = this.claudeSummaryCounts();
                const segs = [
                    { key: 'pass', label: '通过', count: c.pass, pct: pct(c.pass), dispPct: disp(c.pass), tone: 'seg-emerald', dot: 'dot-pass', active: this.claudeFilter === 'pass' },
                    { key: 'warn', label: '待复核', count: c.warn, pct: pct(c.warn), dispPct: disp(c.warn), tone: 'seg-amber', dot: 'dot-warn', active: this.claudeFilter === 'warn' },
                    { key: 'veto', label: '淘汰', count: c.veto, pct: pct(c.veto), dispPct: disp(c.veto), tone: 'seg-coral', dot: 'dot-veto', active: this.claudeFilter === 'veto' }
                ];
                if (c.unknown > 0) {
                    segs.push({ key: 'unknown', label: '待测', count: c.unknown, pct: pct(c.unknown), dispPct: disp(c.unknown), tone: 'seg-muted', dot: 'dot-muted', active: false });
                }
                return { total, segments: segs };
            }
            const d = this.dailySummaryCounts();
            const rest = Math.max(0, total - d.good - d.usable - d.bad);
            const segs = [
                { key: 'good', label: '顺畅', count: d.good, pct: pct(d.good), dispPct: disp(d.good), tone: 'seg-emerald', dot: 'dot-pass', active: this.dailyFilter === 'good' },
                { key: 'usable', label: '可用', count: d.usable, pct: pct(d.usable), dispPct: disp(d.usable), tone: 'seg-amber', dot: 'dot-warn', active: this.dailyFilter === 'usable' },
                { key: 'bad', label: '异常', count: d.bad, pct: pct(d.bad), dispPct: disp(d.bad), tone: 'seg-coral', dot: 'dot-veto', active: this.dailyFilter === 'bad' }
            ];
            if (rest > 0) {
                segs.push({ key: 'pending', label: '检测中', count: rest, pct: pct(rest), dispPct: disp(rest), tone: 'seg-muted', dot: 'dot-muted', active: false });
            }
            return { total, segments: segs };
        },
        toggleHealthSegment(key) {
            if (this.viewTab === 'claude') {
                if (key === 'unknown') return;
                this.setClaudeFilter(this.claudeFilter === key ? 'all' : key);
                return;
            }
            if (key === 'pending') return;
            this.dailyFilter = this.dailyFilter === key ? '' : key;
            this.applyScreening();
        },
        fleetIspSplit() {
            const list = this.nodes || [];
            const measured = list.filter(n => n && n.status !== 'pending' && !['', '...', '❓', 'Error'].includes(String(n.ip || '')));
            const denom = measured.length;
            let nativeResCount = 0;
            for (const n of measured) {
                const kinds = NodeScreening.types(n);
                const nat = this.nativeShort(n);
                const isRes = (kinds.includes('residential') || kinds.includes('mobile')) && !kinds.includes('datacenter') && n.is_datacenter !== true;
                if (isRes && nat !== '广播') {
                    nativeResCount += 1;
                }
            }
            const dcBroadcastCount = Math.max(0, denom - nativeResCount);
            const nativeResPct = denom > 0 ? Math.round((nativeResCount / denom) * 100) : 0;
            const dcBroadcastPct = denom > 0 ? (100 - nativeResPct) : 0;
            return {
                measuredCount: denom,
                nativeResCount,
                dcBroadcastCount,
                nativeResPct,
                dcBroadcastPct
            };
        },
        fleetRegionStats() {
            const list = this.nodes || [];
            const counts = {};
            const delays = [];
            for (const n of list) {
                if (!n) continue;
                const cc = NodeScreening.country(n);
                if (cc) counts[cc] = (counts[cc] || 0) + 1;
                if (typeof n.delay_ms === 'number' && n.delay_ms > 0) delays.push(n.delay_ms);
            }
            const activeCode = String(this.screening.region || '').trim().toUpperCase();
            const regions = Object.keys(counts)
                .sort((a, b) => counts[b] - counts[a] || a.localeCompare(b))
                .slice(0, 6)
                .map(code => ({
                    code,
                    count: counts[code],
                    active: activeCode === code
                }));
            const avgDelayMs = delays.length
                ? Math.round(delays.reduce((sum, d) => sum + d, 0) / delays.length)
                : null;
            return {
                regions,
                avgDelayMs,
                avgDelayText: avgDelayMs !== null ? `${avgDelayMs}ms` : '—'
            };
        },
        toggleRegionFilter(code) {
            const c = String(code || '').trim().toUpperCase();
            if (!c) return;
            this.screening.region = String(this.screening.region || '').trim().toUpperCase() === c ? '' : c;
            this.applyScreening();
        },
        cardMetaLine(node) {
            if (node?.status === 'pending') return '等待检测…';
            const parts = [this.ispKindShort(node), this.nativeShort(node), node?.asn || node?.isp].filter(Boolean);
            return parts.join(' · ') || '待测定';
        },
        cardDiagnosticText(node) {
            if (!node) return '';
            if (this.viewTab !== 'claude' && node.dnsbl_blacklisted) {
                const hit = Array.isArray(node.dnsbl_hits) && node.dnsbl_hits.length ? ` · ${node.dnsbl_hits[0]}` : '';
                return `DNSBL 黑名单命中${hit}`;
            }
            const v = this.claudeVerdict(node);
            const vetoes = node.claude_audit?.veto_reasons || [];
            const warns = node.claude_audit?.warnings || [];
            if (vetoes.length) return vetoes[0];
            if (v === 'veto') {
                if (node.dnsbl_blacklisted) return 'DNSBL 黑名单命中';
                if (node.is_datacenter || this.ispKindShort(node) === '机房') return '机房或托管网段';
                const cc = NodeScreening.country(node);
                if (cc && ['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU'].includes(cc)) return `不支持地区 (${cc})`;
                return node.error || '未通过严选红线';
            }
            if (warns.length) return warns[0];
            if (node.status === 'pending') return '检测中…';
            return '待执行 /24 深度复核';
        },
        claudeDiagnosticTone(node) {
            if (this.viewTab !== 'claude' && node?.dnsbl_blacklisted) return 'diag-veto';
            const v = this.claudeVerdict(node);
            if (v === 'veto') return 'diag-veto';
            if (v === 'warn') return 'diag-warn';
            return 'diag-muted';
        },
        isNodeSelected(id) {
            if (id === null || id === undefined) return false;
            return (this.selected || []).filter(v => v !== null && v !== undefined).map(Number).includes(Number(id));
        },
        toggleSelectVisible() {
            if (this.allVisibleSelected()) {
                this.selectNone();
            } else {
                this.selectAll();
            }
        },
        sortShortLabel() {
            if (this.sortByScore === 'desc') return '排序 ↓';
            if (this.sortByScore === 'asc') return '排序 ↑';
            return '排序';
        },
        nodeTypeLabel(node) { return NodeScreening.typeLabel(node); },
        nodeStateLabel(node) { return NodeScreening.stateLabel(node); },
        dailyState(node) { return NodeScreening.dailyState(node); },
        dailyLabel(node) { return NodeScreening.dailyLabel(node); },
        dailyNote(node) { return NodeScreening.dailyNote(node); },
        dailyBadgeClass(node) {
            const st = NodeScreening.dailyState(node);
            if (st === 'good') return 'daily-badge daily-good';
            if (st === 'usable') return 'daily-badge daily-usable';
            if (st === 'bad') return 'daily-badge daily-bad';
            return 'daily-badge daily-muted';
        },
        dailySummaryCounts() {
            const counts = { good: 0, usable: 0, bad: 0, pending: 0 };
            for (const node of (this.nodes || [])) {
                const st = NodeScreening.dailyState(node);
                if (st in counts) counts[st] += 1;
            }
            return counts;
        },
        claudeVerdict(node) { return NodeScreening.claudeVerdict(node); },
        claudeLabel(node) { return NodeScreening.claudeLabel(node); },
        claudeBadgeClass(node) {
            const v = NodeScreening.claudeVerdict(node);
            if (v === 'pass') return 'claude-badge claude-pass';
            if (v === 'warn') return 'claude-badge claude-warn';
            if (v === 'veto') return 'claude-badge claude-veto';
            return 'claude-badge claude-unknown';
        },
        claudeSummaryCounts() {
            const counts = { pass: 0, warn: 0, veto: 0, unknown: 0 };
            for (const node of (this.nodes || [])) {
                const v = NodeScreening.claudeVerdict(node);
                if (v in counts) counts[v] += 1;
            }
            return counts;
        },
        switchTab(tab) {
            if (tab === 'daily' || tab === 'claude') {
                this.viewTab = tab;
                this.applyScreening();
            }
        },
        setClaudeFilter(mode) {
            this.claudeFilter = mode;
            this.applyScreening();
        },
        setTestMode(mode) {
            const normalized = mode === 'claude' ? 'claude' : 'daily';
            this.config.test_mode = normalized;
            this.config.claude_deep_enabled = normalized === 'claude';
            this.viewTab = normalized;
            this.applyScreening();
        },
        activeVisibleNodes() {
            return this.viewTab === 'claude' ? this.claudeVisibleNodes() : this.filteredNodes();
        },
        exportEligibleNodes() {
            if (this.viewTab === 'claude') {
                return this.claudeVisibleNodes().filter(
                    node => this.claudeVerdict(node) !== 'veto' && node.status !== 'pending'
                );
            }
            return this.filteredNodes();
        },
        selectedInActiveTab() {
            const ids = new Set(this.exportEligibleNodes().map(node => Number(node.id)));
            const seen = new Set();
            const out = [];
            for (const rawId of (this.selected || [])) {
                const numId = Number(rawId);
                if (ids.has(numId) && !seen.has(numId)) {
                    seen.add(numId);
                    out.push(numId);
                }
            }
            return out;
        },
        screeningError() {
            return this.screening.maxPure !== '' && NodeScreening.number(this.screening.maxPure) === null
                ? '污染度上限请输入 0 到 100 之间的数字。' : '';
        },
        focusedNode() {
            if (this.detailNodeId === null || this.detailNodeId === undefined) return null;
            return (this.nodes || []).find(node => node && node.id !== null && node.id !== undefined && Number(node.id) === Number(this.detailNodeId)) || null;
        },
        showNodeDetails(node) {
            if (!node || node.id === null || node.id === undefined) {
                this.detailNodeId = null;
                return;
            }
            this.detailNodeId = this.isNodeFocused(node.id) ? null : node.id;
        },
        applyScreening() {
            const ids = new Set(this.exportEligibleNodes().map(node => Number(node.id)));
            const seen = new Set();
            const nextSelected = [];
            for (const rawId of (this.selected || [])) {
                if (rawId === null || rawId === undefined || rawId === '') continue;
                const numId = Number(rawId);
                if (ids.has(numId) && !seen.has(numId)) {
                    seen.add(numId);
                    nextSelected.push(numId);
                }
            }
            this.selected = nextSelected;
            const visibleIds = new Set(this.activeVisibleNodes().map(node => Number(node.id)));
            if (this.detailNodeId !== null && this.detailNodeId !== undefined && !visibleIds.has(Number(this.detailNodeId))) {
                this.detailNodeId = null;
            }
        },
        resetScreening() {
            this.screening = {region: '', type: '', maxPure: '', lowOnly: false, status: '', keyword: ''};
            this.dailyFilter = '';
            this.detailNodeId = null;
        },
        allVisibleSelected() {
            const eligible = this.exportEligibleNodes();
            if (!eligible.length) return false;
            const selectedSet = new Set((this.selected || []).map(Number));
            return eligible.every(node => selectedSet.has(Number(node.id)));
        },

        refreshManualEditor(event) {
            if (event.target.open && this.editor) {
                this.$nextTick(() => this.editor.refresh());
            }
        },

        async loadCurrentSubscription() {
            try {
                const response = await fetch('/api/current-subscription');
                const data = await readApiResponse(response);
                this.currentSubscriptionCount = (response.ok && Number(data.node_count) > 0) ? Number(data.node_count) : 0;
                this.currentSubscriptionMessage = response.ok
                    ? `当前订阅有 ${data.node_count} 个可检测节点，点击即可开始。`
                    : (data.detail || '请先在 Clash Verge 选中并应用订阅。');
            } catch (e) {
                this.currentSubscriptionCount = 0;
                this.currentSubscriptionMessage = '暂时无法读取当前订阅，请确认本地服务和 Clash Verge 正在运行。';
            }
        },

        async startCurrentCheck() {
            return this.startDetection(true);
        },

        async startUrlCheck() {
            if (this.isStarting || this.isRunning || this.isStopping || this.isRechecking || this.claudeAuditing) return;
            const rawUrl = String(this.subscriptionUrl || '').trim();
            if (!rawUrl) {
                this.error = '请先粘贴订阅链接（https://...）。';
                return;
            }
            this.isStarting = true;
            this.error = '';
            this.progress = 0;
            try {
                const urlConfig = { ...this.config };
                delete urlConfig.clash_api_url;
                delete urlConfig.clash_api_secret;
                delete urlConfig.selector_name;
                const startRes = await fetch('/api/start-url', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ subscription_url: rawUrl, config: urlConfig })
                });
                if (!startRes.ok) {
                    const err = await readApiResponse(startRes);
                    this.error = typeof err.detail === 'string' ? err.detail : '订阅拉取或启动检测失败。';
                    return;
                }
                const startData = await readApiResponse(startRes);
                this.progress = 0;
                this.error = '';
                this.total = startData.total;
                this.usingCurrentSubscription = false;
                this.isRunning = true;
                this.isStopping = false;
                this.currentNode = '';
                this.showProgress = true;
                if (this.myIpResult || this.claudeIpResult) {
                    this.ipCardCollapsed = true;
                }
                this.viewTab = this.config.test_mode === 'claude' ? 'claude' : 'daily';

                try {
                    const nodesRes = await fetch('/api/nodes');
                    const nodesData = await readApiResponse(nodesRes);
                    this.nodes = nodesData.nodes || [];
                    this.detailNodeId = null;
                    this.selected = this.viewTab === 'claude'
                        ? []
                        : this.filteredNodes().map(n => Number(n.id));
                } catch (e) {
                    this.nodes = [];
                    this.selected = [];
                }
                this.connectSSE();
                this.loadHistory();
            } catch (e) {
                this.error = `请求失败: ${e.message}`;
            } finally {
                this.isStarting = false;
            }
        },

        async runWebrtcForIp(httpIp) {
            const cleanIp = String(httpIp || '').trim();
            if (!cleanIp || ['❓', '...', 'N/A', 'Error'].includes(cleanIp)) return null;
            this.myIpWebrtcRunning = true;
            this.myIpWebrtcError = '';
            try {
                const candidates = await gatherCandidates();
                const res = await fetch('/api/webrtc-report', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ candidates, http_ip: cleanIp })
                });
                if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                }
                const report = await res.json();
                this.myIpWebrtc = report;
                return report;
            } catch (e) {
                this.myIpWebrtc = null;
                this.myIpWebrtcError = (e && e.message) ? e.message : String(e);
                return null;
            } finally {
                this.myIpWebrtcRunning = false;
            }
        },

        async checkMyIp(opts = {}) {
            if (this.myIpChecking) return;
            this.myIpChecking = true;
            this.ipCardCollapsed = false;
            this.error = '';
            this.claudeIpError = '';
            this.myIpError = '';
            this.claudeIpResult = null;
            this.myIpWebrtc = null;
            this.myIpWebrtcError = '';
            try {
                const cfg = {
                    source: this.config.source || 'ippure',
                    fallback: Boolean(this.config.fallback),
                    enable_multi_source: true,
                    dnsbl_enabled: true,
                    dns_leak_enabled: true,
                    unlock_enabled: Boolean(this.config.unlock_enabled),
                    ipv6_enabled: Boolean(this.config.ipv6_enabled),
                    abuseipdb_key: this.config.abuseipdb_key || '',
                    ip2location_key: this.config.ip2location_key || '',
                    ipqs_key: this.config.ipqs_key || ''
                };
                const res = await fetch('/api/check-my-ip', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ config: cfg })
                });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    this.myIpError = typeof data.detail === 'string' ? data.detail : '当前出口 IP 检测失败，请检查网络连接。';
                    return;
                }
                this.myIpResult = data;
                if (opts && opts.auto && this.nodes.length > 0) {
                    this.ipCardCollapsed = true;
                }
                this.myIpChecking = false;
                if (data && data.ip && !['❓', '...', 'N/A', 'Error'].includes(String(data.ip))) {
                    this._webrtcPromise = this.runWebrtcForIp(String(data.ip));
                }
            } catch (e) {
                this.myIpError = `当前出口检测失败: ${e.message}`;
            } finally {
                this.myIpChecking = false;
            }
        },

        async checkSingleClaudeIp() {
            if (this.claudeIpChecking) return;
            const ip = String(this.claudeCandidateIp || '').trim();
            if (!ip) {
                this.claudeIpError = '请输入要初筛的公网 IPv4 地址。';
                return;
            }
            this.claudeIpChecking = true;
            this.ipCardCollapsed = false;
            this.claudeIpError = '';
            this.myIpError = '';
            this.myIpResult = null;
            this.myIpWebrtc = null;
            this.myIpWebrtcError = '';
            this.claudeIpResult = null;
            try {
                const res = await fetch('/api/claude/check-ip', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip })
                });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    this.claudeIpError = typeof data.detail === 'string' ? data.detail : 'IP 初筛失败，请检查格式。';
                    return;
                }
                this.claudeIpResult = data;
            } catch (e) {
                this.claudeIpError = `查询失败: ${e.message}`;
            } finally {
                this.claudeIpChecking = false;
            }
        },

        async runClaudeDeepAudit() {
            if (this.claudeAuditing || this.isRunning || this.isStopping || this.isStarting || this.isRechecking) return;
            if (!this.nodes || !this.nodes.length) {
                this.claudeAuditMessage = '请先运行一次订阅检测，再执行 Claude 深度复核。';
                return;
            }
            this.claudeAuditing = true;
            this.claudeAuditMessage = '正在对已测节点批量执行同 /24 邻居连坐、ipapi.is、RDAP 与跨库时区复核…';
            try {
                const res = await fetch('/api/claude/audit-nodes', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ node_ids: [] })
                });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    this.claudeAuditMessage = typeof data.detail === 'string' ? data.detail : 'Claude 深度复核失败。';
                    return;
                }
                if (Array.isArray(data.nodes)) {
                    this.nodes = data.nodes;
                    this.applyScreening();
                }
                const summary = this.claudeSummaryCounts();
                this.claudeAuditMessage = `Claude 深度复核完成：初筛通过 ${summary.pass} · 需复核 ${summary.warn} · 一票否决 ${summary.veto}。`;
            } catch (e) {
                this.claudeAuditMessage = `复核请求失败: ${e.message}`;
            } finally {
                this.claudeAuditing = false;
            }
        },

        async startCheck() {
            return this.startDetection(false);
        },

        async startDetection(useCurrent) {
            if (this.isStarting || this.isRunning || this.isStopping || this.isRechecking || this.claudeAuditing) return;
            this.isStarting = true;
            this.error = '';
            this.progress = 0;

            try {
                if (!useCurrent) {
                    const validateRes = await fetch('/api/validate', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ yaml_content: this.yamlContent })
                    });
                    const validateData = await readApiResponse(validateRes);
                    if (!validateData.valid) {
                        this.error = validateData.error;
                        return;
                    }
                }

                // Start check
                const currentConfig = { ...this.config };
                delete currentConfig.clash_api_url;
                delete currentConfig.clash_api_secret;
                delete currentConfig.selector_name;
                const payload = useCurrent
                    ? { config: currentConfig }
                    : { yaml_content: this.yamlContent, config: this.config };
                const startRes = await fetch(useCurrent ? '/api/start-current' : '/api/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });

                if (!startRes.ok) {
                    if (startRes.status === 409) {
                        // A stale active profile also returns 409. Reconnect
                        // only when a detection really is in progress.
                        const statusRes = await fetch('/api/nodes');
                        const status = await readApiResponse(statusRes);
                        if (statusRes.ok && (status.is_running || status.is_stopping)) {
                            this.isRunning = Boolean(status.is_running);
                            this.isStopping = Boolean(status.is_stopping);
                            this.showProgress = true;
                            this.connectSSE();
                            return;
                        }
                    }
                    const err = await readApiResponse(startRes);
                    this.error = typeof err.detail === 'string' ? err.detail : '检测未能启动，请检查订阅和检测设置。';
                    return;
                }

                const startData = await readApiResponse(startRes);

                // Reset State for new run
                this.progress = 0;
                this.error = null;
                this.total = startData.total;
                this.usingCurrentSubscription = useCurrent;
                if (useCurrent) {
                    this.currentSubscriptionMessage = `正在检测当前订阅的 ${startData.total} 个节点。`;
                }

                this.isRunning = true;
                this.isStopping = false;
                this.currentNode = '';
                this.showProgress = true;
                if (this.myIpResult || this.claudeIpResult) {
                    this.ipCardCollapsed = true;
                }
                this.viewTab = this.config.test_mode === 'claude' ? 'claude' : 'daily';

                // Fetch initial nodes (pending state) immediately
                try {
                    const nodesRes = await fetch('/api/nodes');
                    const nodesData = await readApiResponse(nodesRes);
                    this.nodes = nodesData.nodes || [];
                    this.detailNodeId = null;
                    this.selected = this.viewTab === 'claude'
                        ? []
                        : this.filteredNodes().map(n => Number(n.id));
                } catch (e) {
                    console.error("Initial nodes fetch failed", e);
                    this.nodes = [];
                    this.selected = [];
                }

                // Connect SSE
                this.connectSSE();
                this.loadHistory();

            } catch (e) {
                this.error = `请求失败: ${e.message}`;
            } finally {
                this.isStarting = false;
            }
        },

        connectSSE() {
            if (this.eventSource) {
                this.eventSource.close();
                this.eventSource = null;
            }
            if (typeof EventSource === 'undefined') return;

            this.eventSource = new EventSource('/api/progress');

            this.eventSource.onmessage = (event) => {
                const data = JSON.parse(event.data);

                if (data.type === 'progress') {
                    this.progress = data.progress;
                    this.currentNode = data.node?.original_name || '';
                    if (data.node) {
                        const idx = this.nodes.findIndex(n => Number(n.id) === Number(data.node.id));
                        if (idx !== -1) {
                            this.nodes[idx] = data.node;
                        } else {
                            this.nodes.push(data.node);
                            if (this.viewTab !== 'claude') {
                                this.selected.push(Number(data.node.id));
                            }
                        }
                        if (this.viewTab === 'claude' && this.claudeVerdict(data.node) === 'pass') {
                            const nid = Number(data.node.id);
                            if (!this.selected.map(Number).includes(nid)) {
                                this.selected.push(nid);
                            }
                        }
                        this.applyScreening();
                    }
                } else if (data.type === 'update') {
                    const idx = this.nodes.findIndex(n => Number(n.id) === Number(data.node.id));
                    if (idx !== -1) {
                        this.nodes.splice(idx, 1, data.node);
                        if (this.viewTab === 'claude' && this.claudeVerdict(data.node) === 'pass') {
                            const nid = Number(data.node.id);
                            if (!this.selected.map(Number).includes(nid)) {
                                this.selected.push(nid);
                            }
                        }
                        this.applyScreening();
                    }
                } else if (data.type === 'complete') {
                    this.isRunning = false;
                    this.isStopping = false;
                    this.currentNode = '';
                    if (this.usingCurrentSubscription) {
                        this.currentSubscriptionMessage = `本次已检测 ${this.progress} / ${this.total} 个节点，可在下方查看结果。`;
                    }
                    if (this.eventSource) {
                        this.eventSource.close();
                        this.eventSource = null;
                    }
                    this.loadHistory();
                } else if (data.type === 'stopped') {
                    this.isRunning = false;
                    this.isStopping = true;
                    this.currentNode = '正在停止并恢复配置…';
                } else if (data.type === 'error') {
                    this.error = data.error || '检测遇到问题，请检查 Clash Verge 状态。';
                    console.error('Node error:', data);
                }
            };

            this.eventSource.onerror = () => {
                if ((!this.isRunning || this.isStopping) && this.eventSource) {
                    this.isStopping = false;
                    this.isRunning = false;
                    if (this.currentNode === '正在停止并恢复配置…') {
                        this.currentNode = '';
                    }
                    this.eventSource.close();
                    this.eventSource = null;
                }
            };
        },

        async recheckNode(node) {
            if (!node || this.isRunning || this.isStopping || this.isStarting || this.isRechecking || this.claudeAuditing) return;

            this.isRechecking = true;
            const originalName = node.name;
            node.name = "⏳ 检测中...";

            try {
                const res = await fetch(`/api/nodes/${node.id}/recheck`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        config: this.config
                    })
                });
                const data = await readApiResponse(res);

                if (!res.ok) {
                    const errMsg = typeof data?.detail === 'object' ? JSON.stringify(data.detail) : (data?.detail || '重测失败');
                    this.error = errMsg;
                    if (typeof alert === 'function') alert(errMsg);
                    const idx = this.nodes.findIndex(n => Number(n.id) === Number(node.id));
                    if (idx !== -1) this.nodes[idx].name = originalName;
                    else node.name = originalName;
                } else if (data && data.node) {
                    const idx = this.nodes.findIndex(n => Number(n.id) === Number(data.node.id));
                    if (idx !== -1) {
                        this.nodes.splice(idx, 1, data.node);
                    }
                    this.applyScreening();
                }

            } catch (e) {
                const errMsg = `请求失败: ${e.message || e}`;
                this.error = errMsg;
                if (typeof alert === 'function') alert(errMsg);
                const idx = this.nodes.findIndex(n => Number(n.id) === Number(node.id));
                if (idx !== -1) this.nodes[idx].name = originalName;
                else node.name = originalName;
            } finally {
                this.isRechecking = false;
            }
        },

        async loadHistory() {
            this.historyError = '';
            this.historyLoading = true;
            try {
                const res = await fetch('/api/history');
                if (!res.ok) {
                    throw new Error('加载失败 ' + res.status);
                }
                const data = await res.json();
                this.historyItems = (data && data.items) ? data.items : [];
            } catch (e) {
                this.historyError = (e && e.message) ? e.message : String(e);
                this.historyItems = [];
            } finally {
                this.historyLoading = false;
            }
        },

        async openHistory(name) {
            this.historyError = '';
            try {
                const res = await fetch('/api/history/' + encodeURIComponent(name));
                if (!res.ok) {
                    this.historyError = res.status === 404 ? '快照不存在' : ('加载失败 ' + res.status);
                    this.selectedHistory = null;
                    return;
                }
                this.selectedHistory = await res.json();
            } catch (e) {
                this.historyError = (e && e.message) ? e.message : String(e);
                this.selectedHistory = null;
            }
        },

        closeHistory() {
            this.selectedHistory = null;
        },

        historySummaryText(summary) {
            if (!summary || typeof summary !== 'object') {
                return '';
            }
            const parts = [];
            if (summary.avg_pure !== undefined && summary.avg_pure !== null) {
                parts.push('均分 ' + summary.avg_pure);
            }
            if (summary.blacklisted) {
                parts.push('黑名单 ' + summary.blacklisted);
            }
            if (summary.dns_leak) {
                parts.push('DNS泄漏 ' + summary.dns_leak);
            }
            return parts.join(' · ');
        },

        histCell(value) {
            if (value === undefined || value === null || value === '') {
                return '—';
            }
            if (Array.isArray(value)) {
                return value.length ? value.join(', ') : '—';
            }
            if (typeof value === 'boolean') {
                return value ? '是' : '—';
            }
            return value;
        },

        histDnsbl(node) {
            if (!node || !node.dnsbl_blacklisted) {
                return '—';
            }
            if (Array.isArray(node.dnsbl_hits) && node.dnsbl_hits.length) {
                return node.dnsbl_hits.join(', ');
            }
            return '黑名单';
        },

        trendNodeOptions: function () {
            var nodes = this.nodes || [];
            var names = [];
            var i;
            for (i = 0; i < nodes.length; i++) {
                var n = nodes[i];
                var name = n && (n.original_name || n.name);
                if (!name) {
                    continue;
                }
                if (names.indexOf(name) === -1) {
                    names.push(name);
                }
            }
            return names;
        },

        loadTrend: async function () {
            this.trendOpen = true;
            this.trendError = '';
            var node = this.trendNode;
            if (!node) {
                var opts = this.trendNodeOptions();
                if (opts.length) {
                    node = opts[0];
                    this.trendNode = node;
                }
            }
            this.trendLoading = true;
            try {
                var res = await fetch('/api/history/trend?node=' + encodeURIComponent(node || ''));
                if (!res.ok) {
                    throw new Error('加载失败 ' + res.status);
                }
                var data = await res.json();
                this.trendItems = (data && data.items) ? data.items : [];
            } catch (e) {
                this.trendError = (e && e.message) ? e.message : String(e);
                this.trendItems = [];
            } finally {
                this.trendLoading = false;
            }
        },

        trendTimeLabel: function (t) {
            try {
                if (t === undefined || t === null) {
                    return '—';
                }
                var s = String(t);
                if (s.length >= 16) {
                    return s.slice(11, 16);
                }
                return s || '—';
            } catch (e) {
                return '—';
            }
        },

        trendCell: function (v) {
            if (v === undefined || v === null || v === '') {
                return '—';
            }
            return v;
        },

        trendChartPoints: function () {
            var items = this.trendItems || [];
            var pts = [];
            var i;
            for (i = 0; i < items.length; i++) {
                var item = items[i];
                if (!item) {
                    continue;
                }
                var score = item.risk_score;
                if (score === null || score === undefined || score === '') {
                    continue;
                }
                var num = Number(score);
                if (isNaN(num)) {
                    continue;
                }
                if (num < 0) {
                    num = 0;
                }
                if (num > 100) {
                    num = 100;
                }
                var ts = Date.parse(item.time);
                pts.push({
                    score: num,
                    t: isNaN(ts) ? null : ts,
                    label: this.trendTimeLabel(item.time)
                });
            }
            return pts;
        },

        trendMappedPoints: function () {
            var raw = this.trendChartPoints();
            var n = raw.length;
            var padX = 24;
            var padY = 16;
            var plotW = 600 - padX * 2;
            var plotH = 160 - padY * 2;
            var out = [];
            var i;
            var tmin = null;
            var tmax = null;
            for (i = 0; i < n; i++) {
                if (raw[i].t !== null) {
                    if (tmin === null || raw[i].t < tmin) {
                        tmin = raw[i].t;
                    }
                    if (tmax === null || raw[i].t > tmax) {
                        tmax = raw[i].t;
                    }
                }
            }
            var useTime = tmin !== null && tmax !== null && tmax > tmin;
            for (i = 0; i < n; i++) {
                var x;
                if (n === 1) {
                    x = padX + plotW / 2;
                } else if (useTime && raw[i].t !== null) {
                    x = padX + ((raw[i].t - tmin) / (tmax - tmin)) * plotW;
                } else {
                    x = padX + (i / (n - 1)) * plotW;
                }
                var y = padY + (1 - raw[i].score / 100) * plotH;
                out.push({
                    x: Math.round(x * 10) / 10,
                    y: Math.round(y * 10) / 10,
                    label: raw[i].label
                });
            }
            return out;
        },

        trendPolyline: function () {
            var pts = this.trendMappedPoints();
            if (pts.length < 2) {
                return '';
            }
            var parts = [];
            var i;
            for (i = 0; i < pts.length; i++) {
                parts.push(pts[i].x + ',' + pts[i].y);
            }
            return parts.join(' ');
        },

        trendCirclesHtml: function () {
            var pts = this.trendMappedPoints();
            var html = '';
            var i;
            for (i = 0; i < pts.length; i++) {
                html += '<circle cx="' + pts[i].x + '" cy="' + pts[i].y +
                    '" r="3.5" fill="#10b981"></circle>';
            }
            return html;
        },

        trendAxisHtml: function () {
            var pts = this.trendMappedPoints();
            if (pts.length < 2) {
                return '';
            }
            var html = '';
            var first = pts[0];
            var last = pts[pts.length - 1];
            html += '<text x="' + first.x + '" y="154" fill="#888888" font-size="11" text-anchor="start">' +
                this._trendEscape(first.label) + '</text>';
            if (last !== first) {
                html += '<text x="' + last.x + '" y="154" fill="#888888" font-size="11" text-anchor="end">' +
                    this._trendEscape(last.label) + '</text>';
            }
            return html;
        },

        _trendEscape: function (s) {
            return String(s == null ? '' : s)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;');
        },

        async stopCheck() {
            if (this.isStopping) return;
            this.isStopping = true;
            this.currentNode = '正在停止并恢复配置…';
            try {
                const res = await fetch('/api/stop', { method: 'POST' });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    this.isStopping = false;
                    this.isRunning = false;
                    this.currentNode = '';
                    return;
                }
                this.isRunning = false;
                if (!data.is_stopping || !this.eventSource) {
                    this.isStopping = false;
                    this.currentNode = '';
                }
            } catch (e) {
                console.error('Stop failed:', e);
                this.isStopping = false;
                this.isRunning = false;
                this.currentNode = '';
            }
        },

        // Selection
        selectAll() {
            this.selected = this.exportEligibleNodes().map(n => Number(n.id));
        },

        selectClaudePass() {
            this.selected = this.claudeVisibleNodes()
                .filter(n => this.claudeVerdict(n) === 'pass')
                .map(n => Number(n.id));
        },

        selectNone() {
            this.selected = [];
        },

        toggleAll(e) {
            if (e && e.target && e.target.checked) {
                this.selectAll();
            } else {
                this.selectNone();
            }
        },

        // Edit
        startEdit(node) {
            if (!node || node.id === null || node.id === undefined) return;
            this.editingId = node.id;
            this.editValue = node.name;
            if (typeof this.$nextTick === 'function') {
                this.$nextTick(() => {
                    if (typeof document !== 'undefined') {
                        const input = document.querySelector('.inline-edit');
                        if (input) input.focus();
                    }
                });
            }
        },

        async saveEdit(node) {
            if (!node || !this.isNodeEditing(node.id)) return;
            const nextName = String(this.editValue || '').trim();
            if (!nextName || nextName === node.name) {
                this.editingId = null;
                return;
            }
            try {
                const res = await fetch(`/api/nodes/${node.id}`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name: nextName })
                });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    const msg = typeof data?.detail === 'string' ? data.detail : '节点改名失败，请稍后重试。';
                    this.error = msg;
                    if (typeof alert === 'function') alert(msg);
                    this.editValue = node.name;
                    this.editingId = null;
                    return;
                }
                node.name = (data && data.node && data.node.name) ? data.node.name : nextName;
            } catch (e) {
                const msg = `改名失败: ${e.message || e}`;
                this.error = msg;
                if (typeof alert === 'function') alert(msg);
                this.editValue = node.name;
            }
            this.editingId = null;
        },

        cancelEdit() {
            this.editingId = null;
        },

        // Delete
        async deleteNode(node) {
            if (!node) return;
            if (typeof confirm === 'function' && !confirm(`确定删除节点 "${node.original_name || node.name}"?`)) return;

            try {
                const res = await fetch(`/api/nodes/${node.id}`, { method: 'DELETE' });
                const data = await readApiResponse(res);
                if (!res.ok) {
                    const msg = typeof data?.detail === 'string' ? data.detail : '删除节点失败，请稍后重试。';
                    this.error = msg;
                    if (typeof alert === 'function') alert(msg);
                    return;
                }
                const targetId = Number(node.id);
                this.nodes = this.nodes.filter(n => Number(n.id) !== targetId);
                this.selected = (this.selected || []).filter(v => v !== null && v !== undefined).map(Number).filter(id => id !== targetId);
                if (this.isNodeFocused(targetId)) {
                    this.detailNodeId = null;
                }
                if (this.isNodeEditing(targetId)) {
                    this.editingId = null;
                }
            } catch (e) {
                const msg = `删除失败: ${e.message || e}`;
                this.error = msg;
                if (typeof alert === 'function') alert(msg);
            }
        },

        latestCheckedIp() {
            var ip = '';
            var nodes = this.nodes || [];
            var i;
            for (i = 0; i < nodes.length; i++) {
                var n = nodes[i];
                if (!n || !n.ip) {
                    continue;
                }
                if (n.ip !== '❓' && n.ip !== '...' && n.ip !== 'N/A') {
                    ip = n.ip;
                }
            }
            return ip;
        },

        formatWebrtcResult(data) {
            var lines = [];
            if (!data) {
                return '';
            }
            var state = data.state || '';
            var leaked = data.leaked_public_ips || [];
            var priv = data.private_or_local || [];
            var mdns = data.mdns || [];
            var findings = data.findings || [];
            var i;
            var noCand = false;
            for (i = 0; i < findings.length; i++) {
                if (findings[i] && findings[i].id === 'webrtc_no_candidates') {
                    noCand = true;
                    break;
                }
            }
            if (state === 'public_ip_leak_detected') {
                lines.push('泄漏：浏览器暴露了与代理出口不同的公网 IP' + (leaked.length ? '（' + leaked.join(', ') + '）' : ''));
            } else if (state === 'webrtc_public_ip_matches_http_ip') {
                lines.push('无泄漏：WebRTC 出口与代理一致');
            }
            if (priv.length) {
                lines.push('私网 IP 暴露：' + priv.join(', '));
            }
            if (mdns.length) {
                lines.push('浏览器已启用 mDNS 遮蔽（' + mdns.join(', ') + '）');
            }
            if (noCand || data.candidate_count === 0) {
                lines.push('WebRTC 被禁用或阻断');
            }
            if (!lines.length) {
                lines.push('检测完成：' + (state || 'unknown'));
            }
            return lines.join('\n');
        },

        async runWebrtcCheck() {
            this.webrtcError = '';
            this.webrtcMessage = '';
            var httpIp = this.latestCheckedIp();
            if (!httpIp) {
                this.webrtcError = '请先检测节点';
                return;
            }
            this.webrtcRunning = true;
            this.webrtcMessage = '正在收集 ICE candidates...';
            try {
                var candidates = await gatherCandidates();
                var res = await fetch('/api/webrtc-report', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ candidates: candidates, http_ip: httpIp })
                });
                if (!res.ok) {
                    throw new Error('服务器返回 ' + res.status);
                }
                var data = await res.json();
                this.webrtcMessage = this.formatWebrtcResult(data);
            } catch (e) {
                this.webrtcMessage = '';
                this.webrtcError = (e && e.message) ? e.message : String(e);
            } finally {
                this.webrtcRunning = false;
            }
        },

        cycleSortByScore() {
            if (this.sortByScore === null) {
                this.sortByScore = 'desc';
            } else if (this.sortByScore === 'desc') {
                this.sortByScore = 'asc';
            } else {
                this.sortByScore = null;
            }
        },

        sortByScoreLabel() {
            if (this.sortByScore === 'desc') {
                return '综合分 ↓';
            }
            if (this.sortByScore === 'asc') {
                return '综合分 ↑';
            }
            return '按综合分排序';
        },

        sortedNodes() {
            var nodes = this.nodes || [];
            var mode = this.sortByScore;
            if (!mode) {
                return nodes;
            }
            var indexed = [];
            var i;
            for (i = 0; i < nodes.length; i++) {
                indexed.push({ node: nodes[i], idx: i });
            }
            indexed.sort(function (a, b) {
                var sa = a.node ? a.node.risk_score : null;
                var sb = b.node ? b.node.risk_score : null;
                var aValid = sa !== null && sa !== undefined && sa !== '';
                var bValid = sb !== null && sb !== undefined && sb !== '';
                if (aValid && !bValid) {
                    return -1;
                }
                if (!aValid && bValid) {
                    return 1;
                }
                if (!aValid && !bValid) {
                    return a.idx - b.idx;
                }
                var diff = Number(sa) - Number(sb);
                if (mode === 'desc') {
                    diff = -diff;
                }
                if (diff !== 0) {
                    return diff;
                }
                return a.idx - b.idx;
            });
            var out = [];
            for (i = 0; i < indexed.length; i++) {
                out.push(indexed[i].node);
            }
            return out;
        },

        riskScoreClass(level) {
            if (level === '低风险') {
                return 'risk-green';
            }
            if (level === '中风险') {
                return 'risk-yellow';
            }
            if (level === '高风险') {
                return 'risk-red';
            }
            return '';
        },

        formatRiskScore(node) {
            if (!node || node.risk_score === null || node.risk_score === undefined || node.risk_score === '') {
                return '—';
            }
            var level = node.risk_level || '';
            if (level && level !== '未知') {
                return node.risk_score + ' ' + level;
            }
            return String(node.risk_score);
        },

        getRiskMark(node) {
            if (!node) return { text: '—', cls: '' };
            if (node.dnsbl_blacklisted) {
                const zones = Array.isArray(node.dnsbl_hits) ? node.dnsbl_hits.join(', ') : '';
                return { text: `⛔ 黑名单: ${zones}`, cls: 'risk-black' };
            }
            if (node.ipqs_veto) {
                return { text: '🛑 高风控', cls: 'risk-red' };
            }
            return { text: '—', cls: '' };
        },

        // Risk color class based on percentage (Matches Python get_emoji logic)
        getRiskClass(risk) {
            if (!risk || risk === '❓' || risk === 'N/A') return '';
            const num = parseInt(risk);
            if (isNaN(num)) return '';

            if (num <= 10) return 'risk-white';
            if (num <= 30) return 'risk-green';
            if (num <= 50) return 'risk-yellow';
            if (num <= 70) return 'risk-orange';
            if (num <= 90) return 'risk-red';
            return 'risk-black';
        },

        // Shared users color class (Matches Python logic: <=10, <=100, <=1000, <=10000, >10000)
        // Latency from the Clash delay test (parallel path only)
        formatDelay(node) {
            const d = node && node.delay_ms;
            return (typeof d === 'number' && d > 0) ? `${d}ms` : '—';
        },

        delayClass(node) {
            const d = node && node.delay_ms;
            if (typeof d !== 'number' || d <= 0) return '';
            if (d < 150) return 'risk-green';
            if (d < 400) return 'shared-orange';
            return 'risk-red';
        },

        formatIPv6(node) {
            return node && node.ipv6 ? '✓ v6' : '—';
        },

        getSharedClass(shared) {
            if (!shared || shared === 'N/A' || shared === '❓') return '';

            // Extract numbers from string (e.g. "100-500" -> [100, 500])
            const nums = String(shared).match(/\d+/g);
            if (!nums || nums.length === 0) return '';

            // Use the upper bound (last number) logic
            let upper = parseInt(nums[nums.length - 1]);

            // If contains '+', increment to push to next category (e.g. 10000+ -> 10001 -> Black)
            if (String(shared).includes('+')) {
                upper += 1;
            }

            if (upper <= 10) return 'shared-green';
            if (upper <= 100) return 'shared-yellow';
            if (upper <= 1000) return 'shared-orange';
            if (upper <= 10000) return 'shared-red';
            return 'shared-black';
        },

        // Export
        async exportYaml() {
            if (this.isRunning || this.isStopping || this.isStarting || this.isRechecking || this.claudeAuditing) {
                const busyMsg = '检测或复核任务正在运行中，请等待完成后再导出';
                this.error = busyMsg;
                if (typeof alert === 'function') alert(busyMsg);
                return;
            }
            this.applyScreening();
            const exportIds = this.selectedInActiveTab();
            this.selected = exportIds;
            if (exportIds.length === 0) {
                if (typeof alert === 'function') alert('请先选择要导出的节点');
                return;
            }

            try {
                const res = await fetch('/api/export', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ node_ids: exportIds })
                });

                const data = await readApiResponse(res);
                if (!res.ok) {
                    const msg = typeof data?.detail === 'string' ? data.detail : '导出失败，请稍后重试。';
                    this.error = msg;
                    if (typeof alert === 'function') alert(msg);
                    return;
                }
                if (!data || typeof data.yaml !== 'string' || !data.filename) {
                    const msg = '导出响应数据不完整，请重试。';
                    this.error = msg;
                    if (typeof alert === 'function') alert(msg);
                    return;
                }

                this.exportedYaml = data.yaml;
                this.exportFilename = data.filename;
                this.exportUrl = data.url || '';
                this.subscribeUrl = data.subscribe_url || '';
                if (this.$refs && this.$refs.exportModal && typeof this.$refs.exportModal.showModal === 'function') {
                    this.$refs.exportModal.showModal();
                }

                if (typeof this.$nextTick === 'function') {
                    this.$nextTick(() => {
                        if (typeof document === 'undefined' || typeof CodeMirror === 'undefined') return;
                        const el = document.getElementById('export-editor');
                        if (!el) return;

                        el.innerHTML = '';
                        this.exportEditor = CodeMirror(el, {
                            mode: 'yaml',
                            theme: 'material-darker',
                            lineNumbers: true,
                            readOnly: true,
                            lineWrapping: true,
                            value: this.exportedYaml
                        });
                        setTimeout(() => this.exportEditor && this.exportEditor.refresh(), 50);
                    });
                }

            } catch (e) {
                const msg = `导出失败: ${e.message || e}`;
                this.error = msg;
                if (typeof alert === 'function') alert(msg);
            }
        },

        downloadYaml() {
            if (!this.exportedYaml || !this.exportFilename || typeof document === 'undefined') return;
            const blob = new Blob([this.exportedYaml], { type: 'application/x-yaml' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = this.exportFilename;
            a.click();
            URL.revokeObjectURL(url);
        },

        async copyYaml() {
            try {
                await navigator.clipboard.writeText(this.exportedYaml);
                if (typeof alert === 'function') alert('已复制到剪贴板');
            } catch (e) {
                if (typeof alert === 'function') alert('复制失败');
            }
        },

        absoluteSubscribeUrl() {
            if (!this.subscribeUrl || typeof window === 'undefined') return '';
            return `${window.location.protocol}//${window.location.host}${this.subscribeUrl}`;
        },

        async copySubscribeUrl() {
            try {
                await navigator.clipboard.writeText(this.absoluteSubscribeUrl());
                if (typeof alert === 'function') alert('已复制订阅更新链接');
            } catch (e) {
                if (typeof alert === 'function') alert('复制失败');
            }
        },

        importToClash() {
            const path = this.subscribeUrl || this.exportUrl;
            if (!path || typeof window === 'undefined') {
                if (typeof alert === 'function') alert('未找到导出链接');
                return;
            }
            const fullUrl = encodeURIComponent(`${window.location.protocol}//${window.location.host}${path}`);
            const baseName = String(this.exportFilename || '已检测订阅').replace(/\.ya?ml$/i, '');
            const name = encodeURIComponent(baseName);
            window.location.href = `clash://install-config?url=${fullUrl}&name=${name}`;
        }
    };
}
