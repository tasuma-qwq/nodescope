const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const screen = require('../static/js/screening.js');
const defaults = () => ({region:'', type:'', maxPure:'', lowOnly:false, keyword:'', status:''});
function node(id, extra={}) {
    return {id, name:'SG node '+id, original_name:'SG node '+id, geo:'Singapore, SG', ip:'8.8.8.8',
        source:'ippure', pure_score:'4%', risk_score:2, status:'✅', dnsbl_status:'clear',
        dnsbl_checked_zones:['one','two'], dnsbl_blacklisted:false, type:'住宅', ...extra};
}
test('country aliases use measured geography rather than names or substring codes', () => {
    const rows = [node(1),node(2,{geo:'Los Angeles, US',name:'新加坡伪标签'}),node(3,{geo:''})];
    for (const region of ['新加坡','Singapore','SG','🇸🇬']) {
        assert.deepEqual(screen.filter(rows,{...defaults(),region}).map(row=>row.id),[1]);
    }
    assert.equal(screen.region('AUS'),'AU');
    assert.notEqual(screen.region('AUS'),'US');
});
test('other ISO countries and localized names work without substring country matches',()=>{
    const rows=[node(1,{geo:'Zurich, CH'}),node(2,{geo:'Machida, JP'})];
    for (const region of ['CH','瑞士','Switzerland']) assert.deepEqual(screen.filter(rows,{...defaults(),region}).map(row=>row.id),[1]);
});
test('zero pollution is a real measurement; absent and invalid values do not become zero', () => {
    const rows=[node(1,{pure_score:0}),node(2,{pure_score:'❓'}),node(3,{pure_score:''}),node(4,{pure_score:true})];
    assert.deepEqual(screen.filter(rows,{...defaults(),maxPure:'0'}).map(row=>row.id),[1]);
    for (const maxPure of ['invalid',-1,101,NaN,true]) assert.equal(screen.filter(rows,{...defaults(),maxPure}).length,0);
});
test('a residential match excludes contradictory data and does not infer residential from ISP', () => {
    const rows=[node(1),node(2,{quality_sources:[{status:'ok',ip_type:'住宅'},{status:'ok',ip_type:'数据中心'}]}),
        node(3,{quality_sources:[{status:'ok',ip_type:'ISP 网络（未证实住宅）'}]})];
    assert.deepEqual(screen.filter(rows,{...defaults(),type:'residential'}).map(row=>row.id),[1]);
    assert.deepEqual(screen.filter(rows,{...defaults(),type:'conflict'}).map(row=>row.id),[2]);
    assert.equal(screen.typeLabel(rows[2]),'ISP（未证实住宅）');
});
test('low-risk requires positive DNSBL coverage and excludes any high fraud score', () => {
    const rows=[node(1),node(2,{dnsbl_status:'unknown'}),node(3,{dnsbl_checked_zones:['one','one']}),
        node(4,{quality_sources:[{risk_score:90}]}),node(5,{quality_sources:[{trust_score:90}]}),
        node(6,{dnsbl_blacklisted:true}),node(7,{risk_score:null}),node(8,{is_tor:true})];
    assert.deepEqual(screen.filter(rows,{...defaults(),lowOnly:true}).map(row=>row.id),[1,5]);
    assert.equal(screen.state(rows[1]),'unknown');
    assert.equal(screen.state(rows[3]),'high');
});
test('combined filters are AND conditions and never mutate source results', () => {
    const rows=[node(1,{name:'Premium SG'}),node(2,{name:'Standard SG'}),node(3,{name:'Premium JP',geo:'Tokyo, JP'})];
    const before=JSON.stringify(rows);
    assert.deepEqual(screen.filter(rows,{...defaults(),region:'新加坡',keyword:'premium',maxPure:20,type:'residential'}).map(row=>row.id),[1]);
    assert.equal(JSON.stringify(rows),before);
});
function model(fetch, extraGlobals={}) {
    const alerts=[];
    const context=vm.createContext({fetch,console,alert:msg=>{alerts.push(String(msg));},...extraGlobals});
    for (const file of ['screening.js','app.js']) vm.runInContext(fs.readFileSync(path.join(__dirname,'../static/js',file),'utf8'),context);
    const instance=context.app();
    instance.__alerts=alerts;
    return instance;
}
test('selection and export are scoped to visible results and guard non-ok responses',async()=>{
    const payloads=[];
    let modalOpened=0;
    let shouldSucceed=false;
    const app=model(async(url,options)=>{
        payloads.push(JSON.parse(options.body));
        if (!shouldSucceed) {
            return {ok:false,status:500,json:async()=>({detail:'导出服务异常'})};
        }
        return {ok:true,status:200,json:async()=>({yaml:'proxies: []\n',filename:'checked.yaml',url:'/exports/checked.yaml',subscribe_url:'/api/export/subscribe'})};
    });
    app.$refs={exportModal:{showModal(){modalOpened+=1;}}};
    app.nodes=[node(1),node(2,{geo:'Tokyo, JP'})];
    app.screening.region='SG';
    app.selectAll();
    assert.deepEqual(Array.from(app.selected),[1]);
    app.selected=[1,2];
    await app.exportYaml();
    assert.deepEqual(payloads[0].node_ids,[1]);
    assert.equal(modalOpened,0,'failed export must never open modal');
    assert.equal(app.exportedYaml,'');
    assert.match(app.__alerts[0],/导出服务异常/);

    shouldSucceed=true;
    await app.exportYaml();
    assert.equal(modalOpened,1,'successful export opens modal');
    assert.equal(app.exportFilename,'checked.yaml');

    app.screening.region='US';app.applyScreening();
    assert.equal(app.selected.length,0);
    assert.equal(app.allVisibleSelected(),false);
});
test('reset shows all results without silently selecting additional nodes',()=>{
    const app=model();app.nodes=[node(1),node(2)];app.selected=[1];app.screening.maxPure='0';
    assert.equal(app.filteredNodes().length,0);app.resetScreening();
    assert.equal(app.filteredNodes().length,2);assert.deepEqual(Array.from(app.selected),[1]);
});
test('refresh restores existing measurements without starting another detection',async()=>{
    const calls=[];const app=model(async url=>{calls.push(url);return{ok:true,json:async()=>({is_running:false,nodes:[node(1)]})};});
    await app.loadExistingResults();assert.deepEqual(calls,['/api/nodes']);assert.equal(app.nodes.length,1);assert.equal(app.selected.length,0);
    app.selected=[1];await app.loadExistingResults();assert.equal(calls.length,1);assert.deepEqual(Array.from(app.selected),[1]);
});
test('daily mode keeps shared airport datacenter nodes green while Claude tab flags them and dead nodes never pass', () => {
    const airport = node(10, {
        geo: 'Tokyo, JP',
        pure_score: '45%',
        type: '机房',
        is_datacenter: true,
        quality_sources: [{ source: 'scamalytics', risk_score: 65, ip_type: '数据中心' }]
    });
    assert.equal(screen.dailyState(airport), 'good');
    assert.match(screen.dailyLabel(airport), /日常顺畅/);
    assert.equal(screen.claudeVerdict(airport), 'veto');

    const dead = node(11, { source: 'failed', status: '❌ 失败', ip: '❓' });
    assert.equal(screen.dailyState(dead), 'bad');
    assert.equal(screen.claudeVerdict(dead), 'veto');

    const deadCorrupted = node(12, { source: 'failed', status: '❌ 切换失败', ip: '❓', claude_audit: { verdict: 'pass', label: '✅ 初筛通过' } });
    assert.equal(screen.claudeVerdict(deadCorrupted), 'veto');
    assert.doesNotMatch(screen.claudeLabel(deadCorrupted), /初筛通过/);

    const missingIp = node(13, { source: 'ippure', status: '⏳', ip: '...' });
    assert.equal(screen.claudeVerdict(missingIp), 'unknown');
});
test('subscription URL start and standalone Claude IP check update UI state cleanly', async () => {
    const calls = [];
    const app = model(async (url, options) => {
        calls.push({ url, body: options && options.body ? JSON.parse(options.body) : null });
        if (url === '/api/start-url') return { ok: true, status: 200, json: async () => ({ task_id: 'u1', total: 1 }) };
        if (url === '/api/nodes') return { ok: true, status: 200, json: async () => ({ nodes: [node(1)], is_running: true }) };
        if (url === '/api/claude/check-ip') return { ok: true, status: 200, json: async () => ({ ip: '8.8.4.4', verdict: 'pass', label: '✅ 初筛通过' }) };
        return { ok: true, status: 200, json: async () => ({ items: [] }) };
    });
    app.connectSSE = () => {};
    app.loadHistory = () => {};
    app.setTestMode('claude');
    assert.equal(app.viewTab, 'claude');
    assert.equal(app.config.claude_deep_enabled, true);

    app.subscriptionUrl = 'https://sub.example.com/get?token=abc';
    await app.startUrlCheck();
    assert.equal(calls[0].url, '/api/start-url');
    assert.equal(app.isRunning, true);

    app.claudeCandidateIp = '8.8.4.4';
    await app.checkSingleClaudeIp();
    assert.equal(app.claudeIpResult.verdict, 'pass');
});
test('Claude tab export never leaks vetoed nodes and blocks export while running', async () => {
    const payloads = [];
    const app = model(async (url, options) => {
        payloads.push(JSON.parse(options.body));
        return { ok: true, status: 200, json: async () => ({ yaml: 'proxies: []\n', filename: 'claude.yaml', url: '/exports/claude.yaml' }) };
    });
    const passNode = node(1, { geo: 'Los Angeles, US', claude_audit: { verdict: 'pass', label: '✅ 初筛通过' } });
    const warnNode = node(2, { geo: 'Seattle, US', claude_audit: { verdict: 'warn', label: '⚠️ 需人工复核' } });
    const vetoNode = node(3, { geo: 'Hong Kong, HK', claude_audit: { verdict: 'veto', label: '❌ 一票否决' } });
    app.nodes = [passNode, warnNode, vetoNode];
    app.selected = [1, 2, 3];

    // Even direct assignment of viewTab='claude' with claudeFilter='all' must strip vetoed nodes
    app.viewTab = 'claude';
    await app.exportYaml();
    assert.deepEqual(payloads[0].node_ids, [1, 2]);

    // Filtering to 'pass' or calling selectClaudePass exports only pass nodes
    app.selected = [1, 2, 3];
    app.setClaudeFilter('pass');
    assert.deepEqual(Array.from(app.selected), [1]);
    await app.exportYaml();
    assert.deepEqual(payloads[1].node_ids, [1]);

    // Export is blocked while running or stopping
    app.isRunning = true;
    await app.exportYaml();
    assert.equal(payloads.length, 2);
});
test('stop lifecycle keeps SSE open until complete and saveEdit/deleteNode rollback on error', async () => {
    let closedCount = 0;
    class FakeEventSource {
        constructor(url) { this.url = url; FakeEventSource.last = this; }
        close() { closedCount += 1; }
    }
    const app = model(async (url, options) => {
        if (url === '/api/stop') return { ok: true, status: 200, json: async () => ({ status: 'stopped', is_stopping: true }) };
        if (url === '/api/history') return { ok: true, status: 200, json: async () => ({ items: [] }) };
        if (options && options.method === 'PUT') return { ok: false, status: 409, json: async () => ({ detail: '任务正在运行' }) };
        if (options && options.method === 'DELETE' && url.endsWith('/1')) return { ok: false, status: 500, json: async () => ({ detail: '删除失败' }) };
        if (options && options.method === 'DELETE' && url.endsWith('/2')) return { ok: true, status: 200, json: async () => ({ status: 'deleted' }) };
        return { ok: true, status: 200, json: async () => ({}) };
    }, { EventSource: FakeEventSource, confirm: () => true });

    app.isRunning = true;
    app.connectSSE();
    await app.stopCheck();
    assert.equal(app.isRunning, false);
    assert.equal(app.isStopping, true);
    assert.equal(app.currentNode, '正在停止并恢复配置…');
    assert.equal(closedCount, 0, 'SSE stays open until backend emits complete');

    // Multi-tab stopped event also sets isRunning=false and waits for complete
    app.isRunning = true;
    FakeEventSource.last.onmessage({ data: JSON.stringify({ type: 'stopped' }) });
    assert.equal(app.isRunning, false);
    assert.equal(app.isStopping, true);

    FakeEventSource.last.onmessage({ data: JSON.stringify({ type: 'complete', total: 2 }) });
    assert.equal(app.isStopping, false);
    assert.equal(app.currentNode, '');
    assert.equal(closedCount, 1);

    // saveEdit rolls back on 409
    const n1 = node(1, { name: 'Orig-1' });
    const n2 = node(2, { name: 'Orig-2' });
    app.nodes = [n1, n2];
    app.selected = ['1', '2']; // string IDs from DOM checkboxes
    app.startEdit(n1);
    app.editValue = 'Renamed-1';
    await app.saveEdit(n1);
    assert.equal(n1.name, 'Orig-1', '409 must not mutate local node name');

    // deleteNode rolls back on 500, and removes string ID cleanly on 200
    await app.deleteNode(n1);
    assert.equal(app.nodes.length, 2);
    await app.deleteNode(n2);
    assert.deepEqual(app.nodes.map(n => n.id), [1]);
    assert.deepEqual(Array.from(app.selected), [1]);
});
test('unified omnibox dispatches bare IPv4 vs subscription URL and card helpers format cleanly', async () => {
    const calls = [];
    const app = model(async (url, options) => {
        calls.push({ url, body: options && options.body ? JSON.parse(options.body) : null });
        if (url === '/api/current-subscription') return { ok: true, status: 200, json: async () => ({ node_count: 106 }) };
        if (url === '/api/start-url') return { ok: true, status: 200, json: async () => ({ task_id: 'u2', total: 1 }) };
        if (url === '/api/nodes') return { ok: true, status: 200, json: async () => ({ nodes: [node(1)], is_running: true }) };
        if (url === '/api/claude/check-ip') return { ok: true, status: 200, json: async () => ({ ip: '203.0.113.8', verdict: 'pass' }) };
        return { ok: true, status: 200, json: async () => ({ items: [] }) };
    });
    app.connectSSE = () => {};
    app.loadHistory = () => {};

    await app.loadCurrentSubscription();
    assert.equal(app.currentSubscriptionCount, 106);

    assert.equal(app.isBareIpv4('203.0.113.8'), true);
    assert.equal(app.isBareIpv4(' 8.8.8.8 '), true);
    assert.equal(app.isBareIpv4('999.1.1.1'), false);
    assert.equal(app.isBareIpv4('https://8.8.8.8/sub'), false);

    app.subscriptionUrl = ' 203.0.113.8 ';
    assert.equal(app.omniboxButtonLabel(), '检测 IP');
    await app.submitOmnibox();
    assert.equal(app.claudeCandidateIp, '203.0.113.8');
    assert.equal(app.claudeIpResult.ip, '203.0.113.8');
    assert.equal(calls.some(c => c.url === '/api/claude/check-ip' && c.body.ip === '203.0.113.8'), true);

    app.subscriptionUrl = 'https://sub.example.com/api?token=demo';
    assert.equal(app.omniboxButtonLabel(), '扫描');
    await app.submitOmnibox();
    assert.equal(calls.some(c => c.url === '/api/start-url'), true);

    const sample = node(7, {
        name: '🇺🇸 US-LA 01 【6% 住宅|原生】',
        original_name: '🇺🇸 US-LA 01',
        pure_score: '6%',
        native: '原生',
        asn: 'AS7018',
        delay_ms: 142
    });
    assert.equal(app.displayNodeName(sample), '🇺🇸 US-LA 01');
    sample.name = 'Custom Renamed';
    assert.equal(app.displayNodeName(sample), 'Custom Renamed');
    assert.equal(app.purityDisplay(sample), '6%');
    assert.equal(app.gaugeToneClass(sample), 'gauge-emerald');
    assert.equal(app.cardMetaLine(sample), '住宅 · 原生 · AS7018');
    assert.equal(app.lensPillText(sample), '顺畅');

    // Regression: node.id === 0 must NEVER match detailNodeId === null or editingId === null (Number(null) === 0!)
    const zeroNode = node(0, { name: 'SG 00 【4% 住宅|原生】', original_name: 'SG 00' });
    app.nodes = [zeroNode, sample];
    app.detailNodeId = null;
    app.editingId = null;
    assert.equal(app.focusedNode(), null, 'detailNodeId=null must never match node.id=0');
    assert.equal(app.isNodeFocused(0), false);
    assert.equal(app.isNodeEditing(0), false);

    app.showNodeDetails(zeroNode);
    assert.equal(app.detailNodeId, 0);
    assert.equal(app.focusedNode().id, 0);
    assert.equal(app.isNodeFocused(0), true);
    assert.equal(app.nodeDisplayName(app.focusedNode()), 'SG 00');

    app.showNodeDetails(zeroNode);
    assert.equal(app.detailNodeId, null);
    assert.equal(app.focusedNode(), null);

    app.showNodeDetails(zeroNode);
    app.detailNodeId = null;
    assert.equal(app.focusedNode(), null);

    app.startEdit(zeroNode);
    assert.equal(app.isNodeEditing(0), true);
    app.cancelEdit();
    assert.equal(app.isNodeEditing(0), false);
});
test('auto-detect on init(), visual telemetry helpers, checkMyIp, WebRTC probe and ipCheckCard work end-to-end', async () => {
    const calls = [];
    let focusedCount = 0;
    class FakePeerConnection {
        constructor() { this.iceGatheringState = 'complete'; this.localDescription = { sdp: 'a=candidate:1 1 udp 2122260223 203.0.113.28 54321 typ srflx\r\n' }; }
        createDataChannel() {}
        createOffer() { return Promise.resolve({}); }
        setLocalDescription() { return Promise.resolve(); }
        addEventListener(ev, fn) { if (ev === 'icegatheringstatechange') fn(); }
        close() {}
    }
    const fakeDoc = {
        getElementById(id) {
            if (id === 'subscription-url-input') return { focus() { focusedCount += 1; }, select() {} };
            return null;
        }
    };
    const app = model(async (url, options) => {
        calls.push({ url, method: options?.method || 'GET', body: options && options.body ? JSON.parse(options.body) : null });
        if (url === '/api/nodes') {
            return { ok: true, status: 200, json: async () => ({ nodes: [], is_running: false }) };
        }
        if (url === '/api/current-subscription') {
            return { ok: true, status: 200, json: async () => ({ node_count: 12 }) };
        }
        if (url === '/api/history') {
            return { ok: true, status: 200, json: async () => ({ items: [] }) };
        }
        if (url === '/api/check-my-ip') {
            return {
                ok: true,
                status: 200,
                json: async () => ({
                    id: 0,
                    original_name: '当前本机出口',
                    name: '当前本机出口【6% 住宅|原生】',
                    ip: '203.0.113.28',
                    pure_score: '6%',
                    ip_attr: '住宅',
                    type: '住宅',
                    ip_src: '原生',
                    native: '原生',
                    geo: 'Los Angeles, US',
                    isp: 'AT&T Services',
                    asn: 'AS7018',
                    dnsbl_blacklisted: false,
                    dnsbl_status: 'clear',
                    dnsbl_checked_zones: ['z1', 'z2', 'z3', 'z4', 'z5', 'z6', 'z7'],
                    dns_leak: false,
                    dns_leak_state: 'safe',
                    dns_ip: '203.0.113.53',
                    daily_grade: { daily_status: 'good', daily_label: '日常顺畅' },
                    quality_sources: [
                        { source: 'ippure', title: 'IPPure', risk_score: 6, ip_type: '住宅', status: 'ok', url: 'https://ippure.com/' },
                        { source: 'scamalytics', title: 'Scamalytics', risk_score: 4, ip_type: '住宅', status: 'ok', url: 'https://scamalytics.com/ip/203.0.113.28' },
                        { source: 'netcoffee', title: 'Net.Coffee', trust_score: 92, ip_type: '住宅', status: 'ok', url: 'https://ip.net.coffee/claude/' }
                    ],
                    claude_audit: {
                        ip: '203.0.113.28',
                        verdict: 'pass',
                        label: '✅ 初筛通过',
                        deep_checked: true,
                        veto_reasons: [],
                        warnings: [],
                        neighbor_summary: { total: 96, proxy: 0, hosting: 0, text: '0/96 全绿' },
                        timezone_consistent: true,
                        timezones: { ipinfo: 'America/Los_Angeles', 'ip-api': 'America/Los_Angeles' },
                        timezone_text: '一致 (America/Los_Angeles)',
                        rdap_summary: { name: 'ATT-INTERNET4', entities: 'AT&T Services' },
                        claude_endpoint: { trace_ip: '203.0.113.28', trace_loc: 'US', ip_match: true },
                        review_links: { ipinfo: 'https://ipinfo.io/203.0.113.28' }
                    }
                })
            };
        }
        if (url === '/api/webrtc-report') {
            return {
                ok: true,
                status: 200,
                json: async () => ({ state: 'webrtc_public_ip_matches_http_ip', leaked_public_ips: [], candidate_count: 1 })
            };
        }
        if (url === '/api/claude/check-ip') {
            return {
                ok: true,
                status: 200,
                json: async () => ({
                    ip: '198.51.100.42',
                    verdict: 'veto',
                    pure_score: '68%',
                    ip_attr: '机房',
                    ip_src: '广播',
                    geo: 'Frankfurt, DE',
                    isp: 'Example Hosting',
                    asn: 'AS64500',
                    veto_reasons: ['Scamalytics 欺诈分 68 >= 15（Claude 红线要求 < 15）'],
                    warnings: [],
                    neighbor_summary: { text: 'proxy 5/7 · hosting 7/7' },
                    timezone_text: '一致 (Europe/Berlin)',
                    rdap_summary: { name: 'HOSTING-NET' },
                    quality_sources: [{ source: 'scamalytics', title: 'Scamalytics', risk_score: 68, ip_type: '数据中心', status: 'ok' }]
                })
            };
        }
        return { ok: true, status: 200, json: async () => ({}) };
    }, {
        document: fakeDoc,
        window: { isSecureContext: true, RTCPeerConnection: FakePeerConnection, addEventListener() {} },
        RTCPeerConnection: FakePeerConnection,
        setTimeout,
        clearTimeout
    });

    assert.match(app.lensRuleHint(), /日常模式.*不会全片爆红/);
    app.setTestMode('claude');
    assert.match(app.lensRuleHint(), /Claude 严选.*Scamalytics < 15/);

    app.focusOmnibox();
    assert.equal(focusedCount, 1);
    assert.equal(app.ipCheckCard(), null);

    // 1. Opening in browser (init() with window & empty /api/nodes) auto-detects current IP like ippure.com!
    const initPromise = app.init();
    assert.equal(app.showIpSkeleton(), true, 'skeleton analyzer appears immediately on open');
    await initPromise;
    if (app._webrtcPromise) await app._webrtcPromise;
    assert.equal(calls.some(c => c.url === '/api/check-my-ip' && c.method === 'POST'), true, 'POST /api/check-my-ip called automatically on init()');
    assert.equal(app.showIpSkeleton(), false);

    const myCard = app.ipCheckCard();
    assert.ok(myCard);
    assert.equal(myCard.mode, 'my-ip');
    assert.equal(myCard.modeTag, '当前本机出口');
    assert.equal(myCard.ip, '203.0.113.28');
    assert.equal(myCard.scoreText, '6%');
    assert.equal(myCard.levelText, '极净');
    assert.equal(app.purityPercentNum(myCard), 6);
    assert.equal(myCard.ringTone, 'gauge-emerald');
    assert.equal(myCard.trackDasharray, '192.7 289');
    assert.equal(myCard.arcDasharray, '11.6 289');
    assert.equal(myCard.arcDashoffset, 181.1);
    assert.equal(myCard.nativePill, '原生 IP');
    assert.equal(myCard.ispTypePill, '住宅 ISP');
    assert.equal(myCard.dailyBadgeText, '日常: 顺畅');
    assert.equal(myCard.claudeBadgeText, 'Claude: 初筛通过');
    assert.equal(myCard.pipeline.length, 4);
    assert.equal(myCard.pipeline[0].text, '无泄漏');
    assert.equal(myCard.pipeline[1].text, '203.0.113.28 · US');
    assert.equal(myCard.pipeline[2].text, '无泄漏');
    assert.equal(myCard.pipeline[3].text, '区域支持 & 出口一致');

    // Multi-source horizontal bar chart widths & thresholds
    assert.equal(myCard.qualityBars.length, 3);
    assert.deepEqual(JSON.parse(JSON.stringify(myCard.qualityBars.map(b => [b.key, b.barWidth, b.toneClass]))), [
        ['ippure', 6, 'bar-emerald'],
        ['scamalytics', 4, 'bar-emerald'],
        ['netcoffee', 92, 'bar-emerald']
    ]);
    assert.equal(myCard.qualityBars[0].showClaudeGate, true);
    assert.equal(myCard.qualityBars[2].showClaudeGate, false);

    // /24 32-cell heatmap + 7-zone DNSBL + alignment pills
    assert.equal(myCard.heatmapCells.length, 32);
    assert.equal(myCard.heatmapCells.every(c => c === 'cell-emerald'), true);
    assert.equal(myCard.heatmapLegend, '净 96 · 机房 0 · 代理 0');
    assert.equal(myCard.dnsblZones.length, 7);
    assert.equal(myCard.dnsblZones.every(z => z.tone === 'zone-clear'), true);
    assert.equal(myCard.dnsblSummary, '0 命中');
    assert.match(myCard.tzPillText, /时区 Δ0h 一致.*America\/Los_Angeles/);
    assert.match(myCard.rdapPillText, /RDAP ATT-INTERNET4/);

    // Switching to bare IPv4 in Omnibox replaces myIpResult cleanly with single-ip card
    app.subscriptionUrl = '198.51.100.42';
    await app.submitOmnibox();
    const singleCard = app.ipCheckCard();
    assert.equal(singleCard.mode, 'single-ip');
    assert.equal(singleCard.modeTag, '单 IP 验真');
    assert.equal(singleCard.scoreText, '68%');
    assert.equal(singleCard.levelText, '偏高');
    assert.equal(app.purityPercentNum(singleCard), 68);
    assert.equal(singleCard.ringTone, 'gauge-coral');
    assert.equal(singleCard.ispTypePill, '机房 IDC');
    assert.equal(singleCard.nativePill, '广播 IP');
    assert.equal(singleCard.claudeBadgeText, 'Claude: 一票否决');
    assert.equal(singleCard.dnsLeakText, '仅本机出口适用');
    // 5/7 proxy + remaining 2/7 hosting -> 0 clean, 9 amber, 23 coral = 32 cells
    assert.equal(singleCard.heatmapCells.length, 32);
    assert.equal(singleCard.heatmapCells.filter(c => c === 'cell-coral').length, 23);
    assert.equal(singleCard.heatmapCells.filter(c => c === 'cell-amber').length, 9);
    assert.equal(singleCard.heatmapLegend, '净 0 · 机房 7 · 代理 5');

    // Collapse & expand snapshot strip alongside batch nodes
    app.toggleIpCardCollapse();
    assert.equal(app.ipCardCollapsed, true);
    app.toggleIpCardCollapse();
    assert.equal(app.ipCardCollapsed, false);

    app.closeIpCheckCard();
    assert.equal(app.ipCheckCard(), null);

    // 2. When /api/nodes already has existing batch nodes, init() (even if invoked twice concurrently) does NOT auto-trigger check-my-ip
    const existingCalls = [];
    const appWithNodes = model(async url => {
        existingCalls.push(url);
        if (url === '/api/nodes') {
            await new Promise(resolve => setTimeout(resolve, 15));
            return { ok: true, status: 200, json: async () => ({ nodes: [node(1, { geo: 'Los Angeles, US', delay_ms: 80 }), node(2, { geo: 'Tokyo, JP', type: '机房', is_datacenter: true, pure_score: '70%', delay_ms: 160 })], is_running: false }) };
        }
        return { ok: true, status: 200, json: async () => ({ items: [], node_count: 2 }) };
    }, { window: { addEventListener() {} } });
    const p1 = appWithNodes.init();
    const p2 = appWithNodes.init();
    assert.equal(p1, p2, 'concurrent init() calls share the same boot promise');
    await Promise.all([p1, p2]);
    assert.equal(existingCalls.includes('/api/check-my-ip'), false, 'existing batch results skip auto IP probe even under double init');
    assert.equal(existingCalls.filter(u => u === '/api/nodes').length, 1, '/api/nodes fetched exactly once');
    assert.equal(existingCalls.filter(u => u === '/api/history').length, 1, '/api/history fetched exactly once');

    // Fleet distribution, ISP split, region toggle & inline bar widths
    const dist = appWithNodes.fleetDistribution();
    assert.equal(dist.total, 2);
    assert.deepEqual(JSON.parse(JSON.stringify(dist.segments.map(s => [s.key, s.dispPct]))), [['good', 50], ['usable', 50], ['bad', 0]]);
    const split = appWithNodes.fleetIspSplit();
    assert.equal(split.nativeResPct, 50);
    assert.equal(split.dcBroadcastPct, 50);
    const regStats = appWithNodes.fleetRegionStats();
    assert.equal(regStats.avgDelayText, '120ms');
    assert.deepEqual(JSON.parse(JSON.stringify(regStats.regions.map(r => [r.code, r.count]))), [['JP', 1], ['US', 1]]);
    appWithNodes.toggleRegionFilter('US');
    assert.equal(appWithNodes.screening.region, 'US');
    assert.equal(appWithNodes.activeVisibleNodes().length, 1);
    appWithNodes.toggleRegionFilter('US');
    assert.equal(appWithNodes.screening.region, '');
    assert.equal(appWithNodes.purityBarWidth(appWithNodes.nodes[1]), 70);
    assert.equal(appWithNodes.delayBarWidth(appWithNodes.nodes[0]), 20);
});
test('HTML template optional chaining, visual telemetry architecture and CSS craft invariants', () => {
    const html = fs.readFileSync(path.join(__dirname, '../templates/index.html'), 'utf8');
    const css = fs.readFileSync(path.join(__dirname, '../static/css/style.css'), 'utf8');

    // Clean visual dashboard & telemetry line budgets
    assert.ok(html.split(/\r?\n/).length <= 540, 'index.html stays <= 540 lines');
    assert.ok(css.split(/\r?\n/).length <= 580, 'style.css stays <= 580 lines');

    // Zero cold-start text tutorial cards, zero B-version boxy card grid, zero duplicate x-init="init()"
    assert.doesNotMatch(html, /guide-my-ip|guide-current-sub|guide-omnibox|guide-grid|card-grid|node-grid|data-node-card/);
    assert.doesNotMatch(html, /x-init="init\(\)"/);
    assert.doesNotMatch(html, /极净 0-15/);
    assert.match(html, /<div class="spectrum-scale"><span>极净<\/span><span>纯净<\/span><span>一般<\/span><span>偏高<\/span><span>高危<\/span><\/div>/);
    assert.doesNotMatch(css, /\.guide-grid|\.guide-card|\.card-grid|\.node-grid|\.node-card/);

    // Release & portable self-test contracts + visual telemetry elements
    assert.match(html, /NodeScope/);
    assert.match(html, /IP 纯净度与订阅节点筛查/);
    assert.match(html, /id="btn-check-my-ip-top"/);
    assert.match(html, /id="btn-scan-current"/);
    assert.match(html, /id="btn-omnibox-submit"/);
    assert.match(html, /id="subscription-url-input"/);
    assert.match(html, /id="lens-daily"/);
    assert.match(html, /id="lens-claude"[\s\S]{0,120}aria-label="Claude 严选专栏"/);
    assert.match(html, /href="\/api\/report"[^>]*download="nodescope-report\.json">匿名报告<\/a>/);
    assert.match(html, /正在检测当前出口 IP 纯净度/);
    assert.match(html, /本机当前出口快照/);
    assert.match(html, /class="heatmap-32"/);
    assert.match(html, /class="topology-pipeline"/);
    assert.match(html, /class="fleet-strip"/);
    assert.match(html, /data-node-row/);

    // Shared progress bar sits above workspace-tabs and uses :max="total || 1"
    const progressIdx = html.indexOf('class="shared-progress-bar"');
    const tabsIdx = html.indexOf('class="workspace-tabs"');
    assert.ok(progressIdx > 0 && progressIdx < tabsIdx, 'shared progress bar must appear above workspace-tabs');
    assert.match(html, /:max="total \|\| 1"/);

    // Inside <template x-if="ipCheckCard()">, every ipCheckCard() property access uses optional chaining
    const ipCardMatch = html.match(/<template x-if="ipCheckCard\(\)">([\s\S]*?)<\/article>\s*<\/template>/);
    assert.ok(ipCardMatch, 'ipCheckCard template block must exist');
    assert.equal(/ipCheckCard\(\)\./.test(ipCardMatch[1]), false, 'ipCheckCard() accesses must use optional chaining');

    // Inside <template x-if="focusedNode()">, no unguarded focusedNode().xxx and clean title used
    const focusedMatch = html.match(/<template x-if="focusedNode\(\)">([\s\S]*?)<\/section>\s*<\/div>\s*<\/template>/);
    assert.ok(focusedMatch, 'focusedNode template block must exist');
    assert.equal(/focusedNode\(\)\./.test(focusedMatch[1]), false, 'focusedNode() accesses must use optional chaining');
    assert.match(focusedMatch[1], /nodeDisplayName\(focusedNode\(\)\)/);
    assert.equal(/Number\(detailNodeId\)|Number\(editingId\)/.test(html), false, 'never coerce nullable IDs directly with Number()');

    // Green Claude pass text requires claudeVerdict(node) === 'pass'
    assert.match(html, /claudeVerdict\(node\)\s*===\s*'pass'[\s\S]{0,160}自动项全绿/);

    // All selected checkboxes use x-model.number="selected"
    assert.equal(/x-model="selected"/.test(html), false, 'checkboxes must use x-model.number="selected"');
    assert.match(html, /x-model\.number="selected"/);

    // CSS craft: no transition: all, physical press scale, hover media guard, reduced-motion, mobile <=720px, 32-cell heatmap, tabular-nums
    assert.equal(/transition\s*:\s*all\b/i.test(css), false, 'never use transition: all');
    assert.match(css, /cubic-bezier\(0\.23,\s*1,\s*0\.32,\s*1\)/);
    assert.match(css, /scale\(0\.97\)/);
    assert.match(css, /@media\s*\(hover:\s*hover\)\s*and\s*\(pointer:\s*fine\)/);
    assert.match(css, /@media\s*\(max-width:\s*720px\)/);
    assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
    assert.match(css, /font-variant-numeric:\s*tabular-nums/);
    assert.match(css, /repeat\(32,\s*1fr\)/);
    assert.match(css, /\.ip-snapshot-strip\s+\.inline-meter\s*\{\s*width:\s*auto/);
});
