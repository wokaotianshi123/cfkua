// _workerkuayuan.js

// 1. 定义需要从响应中移除的安全限制头 (解决 CSP, Frame 限制等)
const UNSAFE_RESPONSE_HEADERS = new Set([
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-xss-protection",
    "x-content-type-options"
]);

// 2. 定义需要从请求中移除的隐私/IP相关头 (IP  隐藏)
const STRIP_REQUEST_HEADERS = new Set([
    "cf-connecting-ip",
    "x-forwarded-for",
    "x-real-ip",
    "client-ip",
    "x-forwarded-proto",
    "via",
    "forwarded",
    "x-client-ip"
]);

// 3. 代理黑名单配置 (域名/IP 黑名单存储在 KV 中)
// - KV 绑定名优先使用 BLACKLIST_KV，未绑定则回退到 KV
// - KV 的 key 为 "blacklist"，内容支持每行/逗号分隔的规则，或 JSON 字符串数组
// - 支持 example.com、*.example.com、.example.com；example.com 同时匹配其子域名
// - 支持 IP：1.2.3.4、::1、[::1]，以及 CIDR 网段：10.0.0.0/8、2001:db8::/32
const BLACKLIST_KV_BINDING = "BLACKLIST_KV";
const BLACKLIST_FALLBACK_KV_BINDING = "KV";
const BLACKLIST_KEY = "blacklist";
// 来源 IP 黑名单 (阻止访客访问本代理)：同一 KV 命名空间下的 key
// 内容支持单个 IP 或 CIDR，如 74.7.243.130、10.0.0.0/8、2001:db8::/32
const CLIENT_BLACKLIST_KEY = "client_blacklist";
const BLACKLIST_CACHE_TTL = 60 * 1000; // 进程内缓存 60 秒，减少 KV 读取

// 缓存结构：{ domains:Set, ips:Set, ranges:Array, expires:number }
const blacklistCache = {
    domains: new Set(),
    ips: new Set(),
    ranges: [],
    expires: 0
};
const clientBlacklistCache = {
    domains: new Set(),
    ips: new Set(),
    ranges: [],
    expires: 0
};

export default {
    async fetch(request, env, ctx) {
        // 0. 来源 IP 黑名单检查 (防止特定 IP 访问本代理，包括首页/预检请求)
        const clientIp = getClientIp(request);
        if (clientIp) {
            const clientBlacklist = await getClientBlacklist(env);
            if (isClientIpBlacklisted(clientIp, clientBlacklist)) {
                return new Response("Forbidden: your IP is blocked", {
                    status: 403,
                    headers: {
                        "Content-Type": "text/plain; charset=utf-8",
                        "Access-Control-Allow-Origin": "*"
                    }
                });
            }
        }

        const url = new URL(request.url);

        // 1. 访问根目录，返回 UI
        if (url.pathname === "/") {
            return new Response(getRootHtml(), {
                headers: { "Content-Type": "text/html; charset=utf-8" }
            });
        }

        // 2. 解析目标 URL
        let path = url.pathname.slice(1);
        try { path = decodeURIComponent(path); } catch (e) {}

        let actualUrlStr = path + url.search + url.hash;

        // 补全协议
        if (actualUrlStr.startsWith("http") && !/^https?:\/\//.test(actualUrlStr)) {
            actualUrlStr = actualUrlStr.replace(/^(https?):\/+/, "$1://");
        }

        // 处理 Referer 修正 (用于相对路径资源加载)
        if (!actualUrlStr.startsWith("http")) {
            const referer = request.headers.get("Referer");
            if (referer) {
                try {
                    const refererObj = new URL(referer);
                    if (refererObj.origin === url.origin) {
                        let refererPath = refererObj.pathname.slice(1);
                        try { refererPath = decodeURIComponent(refererPath); } catch (e) {}
                        
                        // 修正 Referer 协议
                        if (/^https?:\/+/.test(refererPath)) {
                             refererPath = refererPath.replace(/^(https?):\/+/, "$1://");
                        }
                        
                        // 提取 Referer 的真实 Base URL
                        if (refererPath.startsWith("http")) {
                            const targetBase = new URL(refererPath + refererObj.search);
                            // 基于 Referer 的真实地址解析当前相对路径
                            actualUrlStr = new URL(url.pathname + url.search, targetBase).href;
                        }
                    }
                } catch (e) {}
            }
        }

        // 3. 处理 OPTIONS 预检请求 (CORS)
        if (request.method === "OPTIONS") {
            return new Response(null, {
                headers: {
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS, PATCH",
                    "Access-Control-Allow-Headers": "*"
                }
            });
        }

        // 4. 准备代理请求
        let targetUrl;
        try {
            targetUrl = new URL(actualUrlStr);
        } catch (e) {
            return new Response("Invalid URL: " + actualUrlStr, { status: 400 });
        }

        // 4.1 黑名单检查 (域名黑名单从 KV 读取)
        const blacklist = await getBlacklist(env);
        if (isHostBlacklisted(targetUrl.hostname, blacklist)) {
            return new Response("Forbidden: domain is blacklisted: " + targetUrl.hostname, {
                status: 403,
                headers: {
                    "Content-Type": "text/plain; charset=utf-8",
                    "Access-Control-Allow-Origin": "*"
                }
            });
        }

        // --- 集成豆瓣镜像缓存逻辑 ---
        if (targetUrl.hostname.endsWith('doubanio.com')) {
            const cache = caches.default;
            let cachedResponse = await cache.match(request);
            if (cachedResponse) return cachedResponse;

            const doubanHeaders = new Headers();
            doubanHeaders.set('Referer', 'https://movie.douban.com/');
            doubanHeaders.set('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36');

            const imageRes = await fetch(targetUrl.href, { headers: doubanHeaders });
            if (!imageRes.ok) return new Response('Failed to fetch from Douban', { status: imageRes.status });

            const newHeaders = new Headers(imageRes.headers);
            newHeaders.set('Access-Control-Allow-Origin', '*');
            newHeaders.set('Cache-Control', 'public, s-maxage=2592000, max-age=604800'); // 边缘 30 天，浏览器 7 天
            newHeaders.delete('Set-Cookie');

            const response = new Response(imageRes.body, { status: imageRes.status, headers: newHeaders });
            ctx.waitUntil(cache.put(request, response.clone()));
            return response;
        }

        // 构建请求头 (核心：过滤 IP 和隐私信息)
        const newHeaders = new Headers();
        for (const [key, value] of request.headers) {
            const lowerKey = key.toLowerCase();
            // 过滤 CF 内部头、隐私头、Cookie
            if (lowerKey.startsWith("cf-") || 
                lowerKey.startsWith("sec-") || 
                lowerKey === "cookie" ||
                STRIP_REQUEST_HEADERS.has(lowerKey)) {
                continue;
            }
            newHeaders.set(key, value);
        }

        // 补全必要头
        if (!newHeaders.has("User-Agent")) {
            newHeaders.set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36");
        }
        newHeaders.set("Host", targetUrl.host);

        // 智能 Referer 处理 (欺骗目标服务器)
        const clientReferer = request.headers.get("Referer");
        if (clientReferer && clientReferer.startsWith(url.origin)) {
            try {
                const realRefererPart = clientReferer.slice(url.origin.length + 1);
                let decodedReferer = decodeURIComponent(realRefererPart);
                if (/^https?:\/\//.test(decodedReferer)) {
                    newHeaders.set("Referer", decodedReferer);
                }
            } catch(e){}
        }

        // 5. 发起请求 (原通用代理)
        let response;
        try {
            response = await fetch(actualUrlStr, {
                method: request.method,
                headers: newHeaders,
                body: request.body,
                redirect: "manual"
            });
        } catch (e) {
            return new Response("Proxy Error: " + e.message, { status: 502 });
        }

        // 6. 处理响应头
        const responseHeaders = new Headers(response.headers);
        
        // 移除安全限制
        UNSAFE_RESPONSE_HEADERS.forEach(h => responseHeaders.delete(h));

        // 添加 CORS
        responseHeaders.set("Access-Control-Allow-Origin", "*");
        responseHeaders.set("Access-Control-Allow-Credentials", "true");
        responseHeaders.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");

        // 重写重定向 Location
        const location = responseHeaders.get("Location");
        if (location) {
            try {
                const absoluteLocation = new URL(location, targetUrl.href).href;
                responseHeaders.set("Location", url.origin + "/" + encodeURIComponent(absoluteLocation));
            } catch (e) {}
        }

        const contentType = responseHeaders.get("Content-Type") || "";

        // 7. 内容重写处理

        // A. M3U8 视频流处理
        if (contentType.includes("mpegurl") || actualUrlStr.endsWith(".m3u8")) {
            const text = await response.text();
            const baseUrl = actualUrlStr.substring(0, actualUrlStr.lastIndexOf("/") + 1);
            
            const newText = text.replace(/^(?!#)(?!\s)(.+)$/gm, (match) => {
                match = match.trim();
                if (!match) return match;
                try {
                    const absoluteUrl = match.startsWith("http") ? match : new URL(match, baseUrl).href;
                    return url.origin + "/" + absoluteUrl;
                } catch (e) {
                    return match;
                }
            });

            return new Response(newText, {
                status: response.status,
                statusText: response.statusText,
                headers: responseHeaders
            });
        }

        // B. HTML 内容处理
        if (contentType.includes("text/html")) {
            const injectScript = `(function(){const P=window.location.origin, B='${targetUrl.href}';function W(u){if(!u||u.startsWith(P)||u.match(/^(data|blob|javascript):/))return u;try{return P+'/'+new URL(u,B).href}catch(e){return u}}const H=history, pS=H.pushState, rS=H.replaceState;function wA(a){if(a.length>=3&&typeof a[2]==='string')a[2]=W(a[2]);return a}H.pushState=function(){return pS.apply(this,wA(arguments))};H.replaceState=function(){return rS.apply(this,wA(arguments))};const O=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u,...a){return O.call(this,m,W(u),...a)};const F=window.fetch;window.fetch=function(i,n){return F(typeof i==='string'?W(i):i,n)};[HTMLAnchorElement,HTMLImageElement,HTMLLinkElement,HTMLScriptElement,HTMLIFrameElement,HTMLSourceElement,HTMLVideoElement,HTMLAudioElement,HTMLFormElement].forEach(E=>{if(!E)return;const p=E.prototype, a=(E===HTMLAnchorElement||E===HTMLLinkElement||E===HTMLBaseElement)?'href':(E===HTMLFormElement?'action':'src');const d=Object.getOwnPropertyDescriptor(p,a);if(d&&d.set){Object.defineProperty(p,a,{set:function(v){d.set.call(this,W(v))},get:d.get,enumerable:true,configurable:true});}});if(navigator.serviceWorker){navigator.serviceWorker.register=()=>new Promise(()=>{});navigator.serviceWorker.getRegistrations().then(r=>r.forEach(s=>s.unregister()))}})();`;

            const rewriter = new HTMLRewriter()
                .on("head", { element(e) { e.append(`<script>${injectScript}</script>`, { html: true }); } })
                .on("a", new AttrRewriter("href", url.origin, targetUrl.href))
                .on("img", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("link", new AttrRewriter("href", url.origin, targetUrl.href))
                .on("script", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("form", new AttrRewriter("action", url.origin, targetUrl.href))
                .on("iframe", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("video", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("audio", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("source", new AttrRewriter("src", url.origin, targetUrl.href))
                .on("object", new AttrRewriter("data", url.origin, targetUrl.href))
                .on("base", new AttrRewriter("href", url.origin, targetUrl.href))
                .on("meta", new MetaRewriter(url.origin, targetUrl.href));

            return rewriter.transform(new Response(response.body, {
                status: response.status,
                statusText: response.statusText,
                headers: responseHeaders
            }));
        }

        return new Response(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers: responseHeaders
        });
    }
};

// --- 黑名单工具 ---

// 解析 IPv4 为标准 32 位整数；非法返回 null
function parseIPv4(str) {
    const parts = str.split(".");
    if (parts.length !== 4) return null;
    let value = 0n;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        if (part.length > 1 && part.startsWith("0")) return null;
        const n = Number(part);
        if (n > 255) return null;
        value = (value << 8n) | BigInt(n);
    }
    return value;
}

// 把 IPv6 字符串解析为 128 位整数 (需先经 URL 规范化或使用完整/压缩写法)
function parseIPv6Value(host) {
    let text = host;
    // 若尾部是内嵌 IPv4，先转换为两个十六进制分组
    if (text.includes(".")) {
        const idx = text.lastIndexOf(":");
        if (idx === -1) return null;
        const v4 = parseIPv4(text.slice(idx + 1));
        if (v4 === null) return null;
        text = text.slice(0, idx + 1) +
            ((v4 >> 16n) & 0xffffn).toString(16) + ":" +
            (v4 & 0xffffn).toString(16);
    }

    const halves = text.split("::");
    if (halves.length > 2) return null;

    let groups;
    if (halves.length === 2) {
        const left = halves[0] ? halves[0].split(":") : [];
        const right = halves[1] ? halves[1].split(":") : [];
        const missing = 8 - left.length - right.length;
        if (missing < 1) return null;
        groups = left.concat(Array(missing).fill("0"), right);
    } else {
        groups = text.split(":");
    }
    if (groups.length !== 8) return null;

    let value = 0n;
    for (const g of groups) {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
        value = (value << 16n) | BigInt(parseInt(g, 16));
    }
    return value;
}

// 解析 IP (v4/v6，不含 CIDR)，返回 { version, value, bits }；非法返回 null
function parseIp(str) {
    let s = String(str == null ? "" : str).trim().toLowerCase();
    if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
    if (!s) return null;

    // IPv4
    if (s.includes(".") && !s.includes(":")) {
        const v = parseIPv4(s);
        return v === null ? null : { version: 4, value: v, bits: 32 };
    }

    // IPv6：借助 URL 解析器规范化压缩写法与内嵌 IPv4
    if (!s.includes(":")) return null;
    try {
        let host = new URL("http://[" + s + "]/").hostname;
        if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
        const value = parseIPv6Value(host);
        if (value === null) return null;
        // IPv4-mapped IPv6 (::ffff:a.b.c.d) 归一化为 IPv4，避免绕过 IPv4 规则
        if ((value >> 32n) === 0xffffn) {
            return { version: 4, value: value & 0xffffffffn, bits: 32 };
        }
        return { version: 6, value, bits: 128 };
    } catch (e) {
        return null;
    }
}

// 将单条黑名单规则解析为内部结构；无法识别则返回 null
function normalizeBlacklistRule(raw) {
    let entry = String(raw == null ? "" : raw).trim().toLowerCase();
    if (!entry || entry.startsWith("#")) return null;

    // CIDR 网段，如 10.0.0.0/8、2001:db8::/32、[::1]/128
    const cidrMatch = entry.match(/^\[?([0-9a-f:.]+)\]?\/(\d{1,3})$/);
    if (cidrMatch) {
        const ip = parseIp(cidrMatch[1]);
        const prefix = Number(cidrMatch[2]);
        if (!ip || prefix > ip.bits) return null;
        const bits = BigInt(ip.bits);
        const mask = (((1n << bits) - 1n) >> (bits - BigInt(prefix))) << (bits - BigInt(prefix));
        return {
            type: "cidr",
            version: ip.version,
            base: ip.value & mask,
            mask
        };
    }

    // 完整 URL：提取主机名
    if (entry.includes("://")) {
        try {
            entry = new URL(entry).hostname.toLowerCase();
        } catch (e) {
            return null;
        }
    } else {
        // 去掉路径/查询/片段
        entry = entry.split(/[/?#]/)[0];
        // 去掉端口：IPv6 裸地址含多个冒号，不能按冒号切分
        if (entry.startsWith("[")) {
            const end = entry.indexOf("]");
            if (end !== -1) entry = entry.slice(1, end);
        } else {
            const colonCount = (entry.match(/:/g) || []).length;
            if (colonCount === 1) entry = entry.split(":")[0];
        }
    }

    if (entry.startsWith("[") && entry.endsWith("]")) entry = entry.slice(1, -1);

    // 单个 IP
    const ip = parseIp(entry);
    if (ip) {
        return { type: "ip", version: ip.version, value: ip.value };
    }

    // 域名：支持 *.example.com / .example.com 写法
    entry = entry.replace(/^\*\./, "").replace(/^\.+/, "").replace(/\.+$/, "");
    return entry ? { type: "domain", value: entry } : null;
}

// 解析 KV 中的黑名单文本，支持换行/逗号/空格/分号分隔，或 JSON 数组
function parseBlacklist(raw) {
    const blacklist = {
        domains: new Set(),
        ips: new Set(),
        ranges: []
    };
    if (!raw) return blacklist;

    const text = String(raw).trim();
    if (!text) return blacklist;

    let entries = null;
    if (text.startsWith("[")) {
        try {
            const arr = JSON.parse(text);
            if (Array.isArray(arr)) entries = arr.map(String);
        } catch (e) {}
    }

    if (!entries) {
        entries = text
            .split(/\r?\n/)
            .map(line => line.replace(/#.*$/, ""))
            .join("\n")
            .split(/[\s,;]+/);
    }

    for (const item of entries) {
        const rule = normalizeBlacklistRule(item);
        if (!rule) continue;
        if (rule.type === "domain") {
            blacklist.domains.add(rule.value);
        } else if (rule.type === "ip") {
            blacklist.ips.add(rule.version + ":" + rule.value.toString(16));
        } else if (rule.type === "cidr") {
            blacklist.ranges.push(rule);
        }
    }
    return blacklist;
}

// 从 KV 读取指定 key 的黑名单，写入对应缓存；KV 不可用时沿用旧缓存
async function loadBlacklistFromKv(env, key, cache) {
    const kv = env && (env[BLACKLIST_KV_BINDING] || env[BLACKLIST_FALLBACK_KV_BINDING]);
    if (!kv || typeof kv.get !== "function") {
        return cache;
    }

    const now = Date.now();
    if (now < cache.expires) {
        return cache;
    }

    try {
        const raw = await kv.get(key);
        const parsed = parseBlacklist(raw);
        cache.domains = parsed.domains;
        cache.ips = parsed.ips;
        cache.ranges = parsed.ranges;
        cache.expires = Date.now() + BLACKLIST_CACHE_TTL;
    } catch (e) {
        console.warn("Failed to load blacklist from KV (" + key + "):", e);
    }
    return cache;
}

// 目标黑名单 (KV key: blacklist)
function getBlacklist(env) {
    return loadBlacklistFromKv(env, BLACKLIST_KEY, blacklistCache);
}

// 来源 IP 黑名单 (KV key: client_blacklist)
function getClientBlacklist(env) {
    return loadBlacklistFromKv(env, CLIENT_BLACKLIST_KEY, clientBlacklistCache);
}

// 获取真实客户端 IP (Cloudflare 环境下 CF-Connecting-IP 最可靠)
function getClientIp(request) {
    const cfIp = request.headers.get("CF-Connecting-IP");
    if (cfIp) return cfIp.trim();

    const realIp = request.headers.get("X-Real-IP");
    if (realIp) return realIp.trim();

    const xff = request.headers.get("X-Forwarded-For");
    if (xff) return xff.split(",")[0].trim();

    return "";
}

// 判断已解析的 IP 是否命中黑名单中的单 IP 或 CIDR 网段
function matchIpInBlacklist(ip, blacklist) {
    if (!ip || !blacklist) return false;
    if (blacklist.ips && blacklist.ips.has(ip.version + ":" + ip.value.toString(16))) {
        return true;
    }
    for (const range of (blacklist.ranges || [])) {
        if (range.version !== ip.version) continue;
        if ((ip.value & range.mask) === range.base) return true;
    }
    return false;
}

// 判断来源 IP 是否被禁止访问 (client_blacklist 只取其中的 IP/CIDR 规则)
function isClientIpBlacklisted(ipText, blacklist) {
    const ip = parseIp(ipText);
    return ip ? matchIpInBlacklist(ip, blacklist) : false;
}

// 判断目标主机名/IP 是否命中黑名单
function isHostBlacklisted(hostname, blacklist) {
    if (!hostname || !blacklist) return false;
    let host = String(hostname).toLowerCase().replace(/\.+$/, "");
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
    if (!host) return false;

    // 目标是 IP 字面量：匹配单 IP 与 CIDR 网段
    const ip = parseIp(host);
    if (ip) {
        return matchIpInBlacklist(ip, blacklist);
    }

    // 目标是域名：匹配规则本身及其所有子域名
    if (!blacklist.domains || blacklist.domains.size === 0) return false;
    if (blacklist.domains.has(host)) return true;
    for (const domain of blacklist.domains) {
        if (host.endsWith("." + domain)) return true;
    }
    return false;
}

// --- 重写工具类 (保持不变) ---
class AttrRewriter {
    constructor(attr, proxy, target) { this.attr = attr; this.proxy = proxy; this.target = target; }
    element(el) {
        const val = el.getAttribute(this.attr);
        if (val && !val.match(/^(data|#|javascript):/)) {
            try { el.setAttribute(this.attr, this.proxy + "/" + new URL(val, this.target).href); } catch (e) {}
        }
        if (el.tagName === "img") {
            const srcset = el.getAttribute("srcset");
            if (srcset) {
                el.setAttribute("srcset", srcset.split(",").map(p => {
                    const parts = p.trim().split(/\s+/);
                    try { parts[0] = this.proxy + "/" + new URL(parts[0], this.target).href; return parts.join(" "); } catch(e) { return p; }
                }).join(", "));
            }
            const dSrc = el.getAttribute("data-src");
            if (dSrc) try { el.setAttribute("data-src", this.proxy + "/" + new URL(dSrc, this.target).href); } catch(e){}
        }
    }
}

class MetaRewriter {
    constructor(proxy, target) { this.proxy = proxy; this.target = target; }
    element(el) {
        const equiv = el.getAttribute("http-equiv");
        if (equiv && equiv.toLowerCase() === "refresh") {
            const content = el.getAttribute("content");
            if (content) {
                const match = content.match(/url\s*=\s*['"]?([^'";]+)['"]?/i);
                if (match && match[1]) {
                    try {
                        const abs = new URL(match[1], this.target).href;
                        el.setAttribute("content", content.replace(match[1], this.proxy + "/" + abs));
                    } catch(e) {}
                }
            }
        }
    }
}

function getRootHtml() {
    return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Secure Proxy</title><style>body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#f0f2f5;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}.card{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,0.1);width:100%;max-width:400px}.title{text-align:center;font-size:1.5rem;margin-bottom:1.5rem;color:#1a1a1a;font-weight:600}input{width:100%;padding:12px;margin-bottom:1rem;border:1px solid #ddd;border-radius:6px;box-sizing:border-box;outline:none;transition:border-color .2s}input:focus{border-color:#0070f3}button{width:100%;padding:12px;background:#0070f3;color:#fff;border:none;border-radius:6px;cursor:pointer;font-weight:600;transition:background .2s}button:hover{background:#0051a2}@media(prefers-color-scheme:dark){body{background:#121212}.card{background:#1e1e1e}input{background:#2c2c2c;border-color:#444;color:#fff}.title{color:#fff}}</style></head><body><div class="card"><div class="title">Proxy Everything</div><form onsubmit="event.preventDefault();const u=document.getElementById('u').value.trim();if(u)window.open(location.origin+'/'+encodeURIComponent(u),'_blank')"><input type="text" id="u" placeholder="输入目标网址 (e.g., https://google.com)" required><button type="submit">跳转</button></form></div></body></html>`;
}
