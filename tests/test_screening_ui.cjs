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
function model(fetch) {
    const context=vm.createContext({fetch,console,alert:()=>{}});
    for (const file of ['screening.js','app.js']) vm.runInContext(fs.readFileSync(path.join(__dirname,'../static/js',file),'utf8'),context);
    return context.app();
}
test('selection and export are scoped to visible results, including stale hidden selections',async()=>{
    const payloads=[];
    const app=model(async(url,options)=>{payloads.push(JSON.parse(options.body));return {ok:false,json:async()=>({detail:'test stops before modal'})};});
    app.nodes=[node(1),node(2,{geo:'Tokyo, JP'})];
    app.screening.region='SG';
    app.selectAll();
    assert.deepEqual(Array.from(app.selected),[1]);
    app.selected=[1,2];
    await app.exportYaml();
    assert.deepEqual(payloads[0].node_ids,[1]);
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
