/* Pure screening over measured results; unknown values never become zero. */
(function (root) {
    const regions = {
        SG: ['新加坡', 'singapore', 'sgp', '🇸🇬'], JP: ['日本', 'japan', 'jpn', '🇯🇵'],
        US: ['美国', '美國', 'united states', 'usa', '🇺🇸'], HK: ['香港', 'hong kong', 'hkg', '🇭🇰'],
        TW: ['台湾', '台灣', 'taiwan', 'twn', '🇹🇼'], KR: ['韩国', 'south korea', 'korea', 'kor', '🇰🇷'],
        GB: ['英国', 'united kingdom', 'uk', 'britain', '🇬🇧'], DE: ['德国', 'germany', 'deu', '🇩🇪'],
        FR: ['法国', 'france', 'fra', '🇫🇷'], CA: ['加拿大', 'canada', 'can', '🇨🇦'],
        AU: ['澳洲', '澳大利亚', 'australia', 'aus', '🇦🇺'], MY: ['马来西亚', 'malaysia', 'mys', '🇲🇾'],
        NL: ['荷兰', 'netherlands', 'nld', '🇳🇱'], TH: ['泰国', 'thailand', 'tha', '🇹🇭'],
        IN: ['印度', 'india', 'ind', '🇮🇳'], VN: ['越南', 'vietnam', 'vnm', '🇻🇳'],
        PH: ['菲律宾', 'philippines', 'phl', '🇵🇭'], TR: ['土耳其', 'turkey', 'turkiye', '🇹🇷'],
        AR: ['阿根廷', 'argentina', 'arg', '🇦🇷'], MO: ['澳门', '澳門', 'macau', 'macao', '🇲🇴'],
        RU: ['俄罗斯', 'russia', 'rus', '🇷🇺']
    };
    function number(value) {
        if (value === null || value === undefined || typeof value === 'boolean') return null;
        const text = String(value).trim().replace(/%$/, '').trim();
        if (!text || !/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(text)) return null;
        const n = Number(text);
        return Number.isFinite(n) && n >= 0 && n <= 100 ? n : null;
    }
    function region(query) {
        const value = String(query || '').trim().toLowerCase();
        return Object.keys(regions).find(code => code.toLowerCase() === value || regions[code].includes(value)) || (/^[a-z]{2}$/.test(value) ? value.toUpperCase() : null);
    }
    function country(node) {
        const tail = String(node.geo || '').split(/[,/|;]/).pop().trim().toUpperCase();
        return /^[A-Z]{2}$/.test(tail) ? tail : null;
    }
    const countryLabels = {};
    function matchesRegion(node, query, code) {
        const actual = country(node);
        if (code) return actual === code;
        if (actual && typeof Intl !== 'undefined' && Intl.DisplayNames) {
            if (!countryLabels[actual]) {
                countryLabels[actual] = ['zh-CN', 'en'].map(locale => new Intl.DisplayNames([locale], {type:'region'}).of(actual).toLowerCase());
            }
            if (countryLabels[actual].includes(query)) return true;
        }
        return String(node.geo || '').toLowerCase().includes(query);
    }
    function types(node) {
        const rows = Array.isArray(node.quality_sources) ? node.quality_sources : [];
        let values = rows.filter(row => row && row.status === 'ok' && row.ip_type).map(row => row.ip_type);
        if (!values.length) values = [node.ip_type, node.type].filter(Boolean);
        const categories = [];
        for (const value of values) {
            const text = String(value);
            let kind = null;
            if (/未证实|ISP/.test(text)) kind = 'isp';
            else if (/非住宅|未细分/.test(text)) kind = 'unspecified';
            else if (/机房|数据中心|[Hh]osting/.test(text)) kind = 'datacenter';
            else if (/移动/.test(text)) kind = 'mobile';
            else if (/住宅/.test(text)) kind = 'residential';
            if (kind && !categories.includes(kind)) categories.push(kind);
        }
        const concrete = categories.filter(kind => ['residential', 'datacenter', 'mobile'].includes(kind));
        return concrete.length ? concrete : categories;
    }
    const typeNames = { residential: '住宅', datacenter: '数据中心', mobile: '移动网络', isp: 'ISP（未证实住宅）', unspecified: '未细分' };
    function typeLabel(node) {
        const kinds = types(node);
        return kinds.length ? kinds.map(kind => typeNames[kind]).join(' / ') : '类型未知';
    }
    function measured(node) {
        return ['ping0', 'ippure'].includes(node.source) && !['', '...', '❓', 'Error'].includes(String(node.ip || '')) && !String(node.status || '').startsWith('❌');
    }
    function highRisk(node) {
        return node.dnsbl_blacklisted === true || node.ipqs_veto === true || node.is_tor === true ||
            [node.abuse_score, node.ipqs_fraud_score].some(value => number(value) !== null && number(value) >= 50) ||
            (Array.isArray(node.quality_sources) && node.quality_sources.some(row => row && number(row.risk_score) !== null && number(row.risk_score) >= 50)) ||
            (number(node.pure_score) !== null && number(node.pure_score) > 50) ||
            (number(node.risk_score) !== null && number(node.risk_score) > 60);
    }
    function lowRisk(node) {
        const zones = Array.isArray(node.dnsbl_checked_zones) ? [...new Set(node.dnsbl_checked_zones.filter(zone => typeof zone === 'string' && zone))] : [];
        const pure = number(node.pure_score), risk = number(node.risk_score);
        return measured(node) && pure !== null && pure <= 20 && risk !== null && risk <= 30 &&
            node.dnsbl_status === 'clear' && zones.length >= 2 && node.dnsbl_blacklisted === false && !highRisk(node);
    }
    function state(node) {
        if (node.status === 'pending') return 'pending';
        if (String(node.status || '').startsWith('❌') || ['failed', 'timeout', 'error'].includes(node.source)) return 'failed';
        if (highRisk(node)) return 'high';
        if (lowRisk(node)) return 'low';
        if (!measured(node) || number(node.pure_score) === null || number(node.risk_score) === null || node.dnsbl_status !== 'clear') return 'unknown';
        return 'other';
    }
    const stateNames = { pending: '检测中', failed: '检测失败', high: '风险偏高', low: '符合低风险', unknown: '证据不足', other: '未达低风险条件' };
    function filter(nodes, filters) {
        if (filters.maxPure !== '' && filters.maxPure !== null && number(filters.maxPure) === null) return [];
        const query = String(filters.region || '').trim().toLowerCase(), code = region(query);
        const limit = filters.maxPure === '' || filters.maxPure === null ? null : number(filters.maxPure);
        const keyword = String(filters.keyword || '').trim().toLowerCase();
        return nodes.filter(node => {
            if (query && !matchesRegion(node, query, code)) return false;
            const kinds = types(node);
            if (filters.type === 'conflict' && kinds.length < 2) return false;
            if (filters.type === 'unknown' && kinds.length) return false;
            if (filters.type && !['conflict', 'unknown'].includes(filters.type) && (kinds.length !== 1 || kinds[0] !== filters.type)) return false;
            const pure = number(node.pure_score);
            if (limit !== null && (pure === null || pure > limit)) return false;
            if (filters.lowOnly && !lowRisk(node)) return false;
            if (filters.status && state(node) !== filters.status) return false;
            if (keyword && ![node.name, node.original_name, node.ip, node.isp, node.asn].some(value => String(value || '').toLowerCase().includes(keyword))) return false;
            return true;
        });
    }
    const api = { number, region, country, types, typeLabel, measured, highRisk, lowRisk, state, filter, stateLabel: node => stateNames[state(node)] };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else root.NodeScreening = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
