// Exercise actual Alpine handlers with deterministic HTTP responses; no Clash.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const test = require('node:test');
const path = require('node:path');

function model(fetch) {
    const context = vm.createContext({ fetch, console });
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../static/js/screening.js'), 'utf8'), context);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../static/js/app.js'), 'utf8'), context);
    const app = context.app();
    app.connected = 0;
    app.connectSSE = function () { this.connected += 1; };
    app.loadHistory = function () {};
    return app;
}

function response(status, data) {
    return { ok: status >= 200 && status < 300, status, json: async () => data };
}

test('current subscription starts without YAML and loads visible pending rows', async () => {
    const calls = [];
    const app = model(async (url, options) => {
        calls.push({ url, options });
        return url === '/api/start-current'
            ? response(200, { task_id: 'test', total: 2 })
            : response(200, { nodes: [{ id: 0 }, { id: 1 }], is_running: true });
    });
    assert.equal(app.yamlContent, '');
    await app.startCurrentCheck();
    assert.deepEqual(calls.map(call => call.url), ['/api/start-current', '/api/nodes']);
    assert.equal(Object.hasOwn(JSON.parse(calls[0].options.body), 'yaml_content'), false);
    assert.equal(Object.hasOwn(JSON.parse(calls[0].options.body).config, 'clash_api_secret'), false);
    assert.equal(app.isRunning, true);
    assert.equal(app.isStarting, false);
    assert.equal(app.total, 2);
    assert.equal(app.nodes.length, 2);
    assert.equal(app.connected, 1);
});

test('manual paste still validates YAML and calls its original start route', async () => {
    const calls = [];
    const app = model(async (url, options) => {
        calls.push({ url, options });
        if (url === '/api/validate') return response(200, { valid: true });
        if (url === '/api/start') return response(200, { total: 1 });
        return response(200, { nodes: [{ id: 0 }] });
    });
    app.yamlContent = 'proxies: [{name: Demo}]';
    await app.startCheck();
    assert.deepEqual(calls.map(call => call.url), ['/api/validate', '/api/start', '/api/nodes']);
    assert.equal(JSON.parse(calls[1].options.body).yaml_content, app.yamlContent);
});

test('stale subscription conflict remains an error rather than pretending a task started', async () => {
    const app = model(async url => url === '/api/start-current'
        ? response(409, { detail: '订阅与运行配置不同步' })
        : response(200, { nodes: [], is_running: false }));
    await app.startCurrentCheck();
    assert.equal(app.isRunning, false);
    assert.equal(app.isStarting, false);
    assert.equal(app.error, '订阅与运行配置不同步');
    assert.equal(app.connected, 0);
});

test('an actually running task reconnects progress instead of creating a second task', async () => {
    const app = model(async url => url === '/api/start-current'
        ? response(409, { detail: '任务正在运行中' })
        : response(200, { nodes: [], is_running: true }));
    await app.startCurrentCheck();
    assert.equal(app.connected, 1);
    assert.equal(app.isRunning, true);
    assert.equal(app.isStarting, false);
});

test('double click and recheck are guarded while start is awaiting HTTP', async () => {
    let finish;
    let requests = 0;
    const app = model(async () => {
        requests += 1;
        return new Promise(resolve => { finish = resolve; });
    });
    const pending = app.startCurrentCheck();
    await app.startCurrentCheck();
    assert.equal(requests, 1);
    finish(response(400, { detail: 'Unavailable' }));
    await pending;
    app.isRechecking = true;
    await app.startCurrentCheck();
    assert.equal(requests, 1);
});

test('missing local subscription gives visible instructions and permits retry', async () => {
    const app = model(async () => response(400, { detail: '请先应用当前订阅' }));
    await app.loadCurrentSubscription();
    assert.equal(app.currentSubscriptionMessage, '请先应用当前订阅');
    await app.startCurrentCheck();
    assert.equal(app.error, '请先应用当前订阅');
    assert.equal(app.isStarting, false);
    assert.equal(app.isRunning, false);
});

test('plain-text internal server error gets a readable message and releases start state', async () => {
    const app = model(async () => ({
        status: 500, ok: false,
        json: async () => { throw new SyntaxError('Unexpected token I in Internal Server Error'); }
    }));
    await app.startCurrentCheck();
    assert.match(app.error, /HTTP 500/);
    assert.doesNotMatch(app.error, /Unexpected token|Internal Server Error/);
    assert.equal(app.isStarting, false);
    assert.equal(app.isRunning, false);
    assert.equal(app.connected, 0);
});

test('malformed success response also stays a visible error instead of fake progress', async () => {
    const app = model(async () => ({
        status: 200, ok: true,
        json: async () => { throw new SyntaxError('not JSON'); }
    }));
    await app.startCurrentCheck();
    assert.match(app.error, /无法读取的数据/);
    assert.equal(app.isStarting, false);
    assert.equal(app.connected, 0);
});

test('startCurrentCheck and startCheck sync viewTab to claude when test_mode is claude', async () => {
    const app = model(async url => {
        if (url === '/api/validate') return response(200, { valid: true });
        if (url === '/api/start-current' || url === '/api/start') return response(200, { task_id: 'c1', total: 1 });
        return response(200, { nodes: [{ id: 0, status: 'pending' }], is_running: true });
    });
    app.config.test_mode = 'claude';
    app.viewTab = 'daily';
    await app.startCurrentCheck();
    assert.equal(app.viewTab, 'claude');
    assert.deepEqual(Array.from(app.selected), []);

    app.isRunning = false;
    app.viewTab = 'daily';
    app.yamlContent = 'proxies: [{name: Demo}]';
    await app.startCheck();
    assert.equal(app.viewTab, 'claude');
});
