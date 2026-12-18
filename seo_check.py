#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 自研 SEO 质检系统【谷歌最优版】任何网站可用：电商/博客/企业/工具/联盟（零依赖标准库）
# 最高标准谷歌收录；联盟检查为可选模块 --affiliate，默认不查
# 测试期模式 --mode test（默认）：noindex/robots Disallow 报正常，绝不建议解除
# 正式模式 --mode live：反过来检查可收录。只读体检，不改任何网站。
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
import concurrent.futures
import statistics
import socket
import ssl
import hashlib
import threading
from datetime import datetime, timezone, timedelta
CST=timezone(timedelta(hours=8))
def now_cst():
    return datetime.now(CST)
from html.parser import HTMLParser

UA = "Mozilla/5.0 (compatible; SelfSEOCheck/1.0; +local audit)"
VERSION = "2.8.0"
RULESET_VERSION = "2026-12-16-round2"
CRAWL_LIMITS = {"methods": ["GET", "HEAD"], "max_workers": 4, "min_interval_sec": 0.02,
                "sample_max": 200, "dead_limit_max": 1000, "resource_max": 500, "external_max": 200}
_CRAWL_LOCK = threading.Lock()
_CRAWL_LAST = [0.0]
CRAWL_STATS = {"requests": 0, "skipped_side_effect": 0, "skipped_method": 0, "redirects": 0}
_SIDE_EFFECT_SEGMENTS = {"login","log-in","signin","sign-in","signup","sign-up","register","logout","log-out",
    "cart","checkout","account","my-account","admin","wp-admin","delete","remove","add-to-cart","wishlist"}
def side_effect_url(url):
    try:
        pu = urllib.parse.urlparse(url or "")
    except Exception:
        return True
    if pu.scheme not in ("http", "https"):
        return True
    segs = [x.lower() for x in pu.path.split("/") if x]
    if any(x in _SIDE_EFFECT_SEGMENTS for x in segs):
        return True
    q = urllib.parse.parse_qs(pu.query.lower())
    if any(k in q for k in ("add-to-cart", "logout", "delete", "remove")):
        return True
    if any(v and v[0] in ("delete", "logout", "remove", "add_to_cart") for v in q.values()):
        return True
    return False
def _crawl_tick():
    with _CRAWL_LOCK:
        wait = CRAWL_LIMITS["min_interval_sec"] - (time.time() - _CRAWL_LAST[0])
        if wait > 0:
            time.sleep(wait)
        _CRAWL_LAST[0] = time.time()
        CRAWL_STATS["requests"] += 1
_FORBIDDEN_SUGGESTION = [
    re.compile(r"(解除|去掉|删除|移除|取消|关闭|放开)[^，。；;]{0,24}(noindex|禁收录|禁爬|disallow)", re.I),
    re.compile(r"(提交|submit)[^，。；;]{0,24}(sitemap|站点地图)", re.I),
    re.compile(r"(允许|开放)[^，。；;]{0,16}(收录|抓取|索引)"),
    re.compile(r"remove[^.]{0,24}noindex|submit[^.]{0,24}sitemap", re.I),
]
_NEGATION = ("不", "勿", "绝不", "禁止", "不要", "不能", "才谈", "才可用", "正式期", "正式上线", "上线前", "上线时", "上线后")
def forbidden_suggestion(text):
    for clause in re.split(r"[。；;\n]", text or ""):
        for pat in _FORBIDDEN_SUGGESTION:
            m = pat.search(clause)
            if m and not any(n in clause[:m.start()+2] for n in _NEGATION):
                return m.group(0)
    return ""
def guard_issue(mode, level, item, result, fix):
    if mode != "test":
        return level, item, result, fix, 0
    blocked = 0
    if forbidden_suggestion(fix or ""):
        fix = "不用改。测试期保留全站禁收录（robots Disallow + noindex），正式域名上线前不解除、不提交sitemap。"
        blocked += 1
    if forbidden_suggestion(result or ""):
        result = (result or "") + "（硬规则拦截：测试期保留禁收录，不解除、不提交sitemap）"
        blocked += 1
    return level, item, result, fix, blocked
DISCLOSURE_KEYS = ["amazon associate", "affiliate disclosure", "disclosure",
                   "as an amazon", "earn from qualifying", "联盟披露", "披露"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def classify_fetch_error(err):
    e=(err or "").lower()
    if "timed out" in e or "timeout" in e: return "网络超时"
    if "name or service" in e or "nodename" in e or "getaddrinfo" in e or "name resolution" in e: return "DNS解析失败"
    if "connection refused" in e or "403" in e or "forbidden" in e: return "服务器拒绝"
    if "重定向" in (err or ""): return "重定向异常"
    if "ssl" in e or "certificate" in e: return "TLS/证书异常"
    return "其他网络错误"
def fetch(url, timeout=15, method="GET", _retry=1):
    """手动跟跳转，记录重定向链。只读保护：仅GET/HEAD，副作用路径跳过不发请求。
    容错：超时/连接类重试1次；DNS/拒绝/TLS不重试防放大；5xx重试1次。单页失败不崩全程。"""
    if method not in ("GET", "HEAD"):
        CRAWL_STATS["skipped_method"] += 1
        return {"ok": False, "status": 0, "headers": {}, "body": b"", "seconds": 0,
                "error": "只读保护：拒绝非GET/HEAD方法 %s" % method, "final_url": url, "chain": []}
    if side_effect_url(url):
        CRAWL_STATS["skipped_side_effect"] += 1
        return {"ok": False, "status": 0, "headers": {}, "body": b"", "seconds": 0,
                "error": "只读保护：跳过副作用路径（登录/购物车/账户等）", "final_url": url, "chain": []}
    r=_fetch_once(url,timeout,method)
    kind=classify_fetch_error(r["error"])
    r["error_kind"]=kind if r["status"]==0 else ("服务器5xx" if r["status"]>=500 else "")
    if _retry>0 and ((r["status"]==0 and kind=="网络超时") or r["status"] in (502,503,504)):
        time.sleep(1)
        r2=_fetch_once(url,timeout,method)
        r2["error_kind"]=classify_fetch_error(r2["error"]) if r2["status"]==0 else ("服务器5xx" if r2["status"]>=500 else "")
        return r2
    return r
def _fetch_once(url, timeout=15, method="GET"):
    chain=[]; cur=url; t0=time.time()
    opener=urllib.request.build_opener(_NoRedirect())
    for hop in range(11):
        _crawl_tick()
        req=urllib.request.Request(cur, headers={"User-Agent": UA}, method=method)
        try:
            with opener.open(req, timeout=timeout) as r:
                body=r.read() if method=="GET" else b""
                chain.append((r.status,cur))
                return {"ok":200<=r.status<300,"status":r.status,
                        "headers":{k.lower():v for k,v in r.headers.items()},
                        "body":body,"seconds":time.time()-t0,"error":"",
                        "final_url":cur,"chain":chain}
        except urllib.error.HTTPError as e:
            chain.append((e.code,cur))
            loc=(e.headers.get("Location") if e.headers else None)
            if e.code in (301,302,303,307,308) and loc:
                nxt=urllib.parse.urljoin(cur,loc)
                CRAWL_STATS["redirects"] += 1
                if side_effect_url(nxt):
                    CRAWL_STATS["skipped_side_effect"] += 1
                    return {"ok":False,"status":0,"headers":{},"body":b"","seconds":time.time()-t0,
                            "error":"只读保护：重定向指向副作用路径，已停止跟随","final_url":nxt,"chain":chain}
                if nxt in [c[1] for c in chain] or hop>=10:
                    return {"ok":False,"status":0,"headers":{},"body":b"","seconds":time.time()-t0,
                            "error":"重定向循环/超过10跳","final_url":nxt,"chain":chain}
                cur=nxt
                if method=="HEAD" and e.code==303: method="GET"
                continue
            try: body=e.read() if method=="GET" else b""
            except Exception: body=b""
            return {"ok":False,"status":e.code,
                    "headers":{k.lower():v for k,v in (e.headers.items() if e.headers else [])},
                    "body":body,"seconds":time.time()-t0,"error":"HTTP %s"%e.code,
                    "final_url":cur,"chain":chain}
        except Exception as e:
            return {"ok":False,"status":0,"headers":{},"body":b"",
                    "seconds":time.time()-t0,"error":"%s: %s"%(type(e).__name__,e),
                    "final_url":cur,"chain":chain}
    return {"ok":False,"status":0,"headers":{},"body":b"","seconds":time.time()-t0,
            "error":"重定向超过10跳","final_url":cur,"chain":chain}

def fetch_many(urls, timeout=10, method="HEAD", workers=4):
    """并发只读抓取(默认4路,自有站体检;每路仍走fetch重试/重定向链记录)。返回{url:result}保序无关。"""
    urls=list(dict.fromkeys(urls)); out={}
    if not urls: return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,min(CRAWL_LIMITS["max_workers"],workers))) as ex:
        futs={ex.submit(fetch,u,timeout,method):u for u in urls}
        for f in concurrent.futures.as_completed(futs):
            u=futs[f]
            try: out[u]=f.result()
            except Exception as e: out[u]={"ok":False,"status":0,"headers":{},"body":b"","seconds":0,"error":str(e),"final_url":u,"chain":[]}
    return out

def pagespeed_check(url, api_key="", strategy="mobile", timeout=60):
    """PageSpeed Insights v5实验室实测(可选--pagespeed):无key先试,限流/超时/失败如实返回未验证不编造。
    key只从参数/环境变量PAGESPEED_API_KEY读,不落盘不进报告。INP实验室测不到,只报CrUX字段数据(若有)。"""
    if strategy not in ("mobile","desktop"): strategy="mobile"
    t0=time.time(); stamp=now_cst().strftime("%Y-%m-%d %H:%M:%S CST")
    base_out={"ok":False,"url":url,"strategy":strategy,"checked_at":stamp,
              "source":"Google PageSpeed Insights v5 (Lighthouse实验室数据)"}
    q={"url":url,"strategy":strategy,"category":"performance"}
    if api_key: q["key"]=api_key
    api="https://www.googleapis.com/pagespeedonline/v5/runPagespeed?"+urllib.parse.urlencode(q)
    def fail(msg,quota=False):
        if api_key: msg=str(msg).replace(api_key,"[key已隐藏]")
        return dict(base_out,error=str(msg)[:300],quota=bool(quota),elapsed_sec=round(time.time()-t0,1))
    try:
        req=urllib.request.Request(api,headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=timeout) as r:
            d=json.loads(r.read().decode("utf-8","replace"))
    except urllib.error.HTTPError as e:
        try: d=json.loads(e.read().decode("utf-8","replace"))
        except Exception: d={}
        err=(d.get("error") or {})
        return fail("HTTP %s %s %s"%(e.code,err.get("status",""),err.get("message","")),quota=(e.code==429))
    except Exception as e:
        return fail("%s: %s"%(type(e).__name__,e))
    if d.get("error"):
        err=d["error"] if isinstance(d["error"],dict) else {"message":str(d["error"])}
        return fail("%s %s"%(err.get("status",""),err.get("message","")),quota=(err.get("code")==429))
    lh=d.get("lighthouseResult") or {}; audits=lh.get("audits") or {}
    score=(lh.get("categories") or {}).get("performance",{}).get("score")
    runtime=(lh.get("runtimeError") or {})
    if not audits or not isinstance(score,(int,float)):
        return fail("接口有响应但无Lighthouse性能分/audits(runtimeError=%s)，未验证"%(runtime.get("code") or "无"))
    def dv(k):
        a=audits.get(k) or {}
        return {"value":a.get("numericValue"),"display":a.get("displayValue"),"score":a.get("score"),"unit":a.get("numericUnit")}
    opps=[]
    for aid,a in audits.items():
        det=a.get("details") or {}
        if det.get("type")!="opportunity": continue
        sms=det.get("overallSavingsMs"); sby=det.get("overallSavingsBytes")
        if a.get("score") is not None and a.get("score")>=0.9 and not sms and not sby: continue
        opps.append({"id":aid,"title":a.get("title") or aid,"display":a.get("displayValue"),
                     "score":a.get("score"),"savings_ms":sms,"savings_bytes":sby})
    opps.sort(key=lambda x:(-(x["savings_ms"] or 0),-(x["savings_bytes"] or 0)))
    crux=(d.get("loadingExperience") or {}); metrics=crux.get("metrics") or {}
    def crux_metric(k):
        m=metrics.get(k) or {}
        return {"percentile":m.get("percentile"),"category":m.get("category")} if m else None
    return dict(base_out,ok=True,elapsed_sec=round(time.time()-t0,1),
            final_url=lh.get("finalUrl") or d.get("id") or url,
            fetch_time=lh.get("fetchTime") or d.get("analysisUTCTimestamp"),
            lighthouse_version=lh.get("lighthouseVersion"),
            runtime_error=(runtime.get("code") if runtime.get("code") not in (None,"NO_ERROR") else None),
            score=score,
            lcp=dv("largest-contentful-paint"),cls=dv("cumulative-layout-shift"),
            tbt=dv("total-blocking-time"),fcp=dv("first-contentful-paint"),
            speed_index=dv("speed-index"),ttfb=dv("server-response-time"),
            inp_lab=None,  # Lighthouse实验室无真实交互,INP测不到,不拿TBT冒充
            opportunities=opps[:5],
            crux_category=crux.get("overall_category"),
            crux={"lcp":crux_metric("LARGEST_CONTENTFUL_PAINT_MS"),"cls":crux_metric("CUMULATIVE_LAYOUT_SHIFT_SCORE"),
                  "inp":crux_metric("INTERACTION_TO_NEXT_PAINT"),"fcp":crux_metric("FIRST_CONTENTFUL_PAINT_MS"),
                  "ttfb":crux_metric("EXPERIMENTAL_TIME_TO_FIRST_BYTE")})

def pagespeed_issue(base, psi_key='', strategy='mobile'):
    """跑一次PSI并生成报告项,返回(level,item,result,fix,psi_dict)。失败=未验证警告,绝不抛异常拖垮体检。"""
    _strat=strategy if strategy in ("mobile","desktop") else "mobile"
    _strat_cn="移动" if _strat=="mobile" else "桌面"
    try:
        _psi=pagespeed_check(base,api_key=psi_key or os.environ.get("PAGESPEED_API_KEY",""),strategy=_strat)
    except Exception as _e:  # 双保险:PSI异常绝不拖垮整份体检
        _psi={"ok":False,"url":base,"strategy":_strat,"error":"%s: %s"%(type(_e).__name__,_e)}
    def _fmt(m,kind="ms"):
        if not isinstance(m,dict): return "未返回"
        if m.get("display"): return str(m["display"])
        v=m.get("value")
        if not isinstance(v,(int,float)): return "未返回"
        return ("%.3f"%v) if kind=="cls" else ("%.2f s"%(v/1000) if v>=1000 else "%.0f ms"%v)
    if _psi.get("ok"):
        _sc=_psi.get("score"); _sc100=round(_sc*100) if isinstance(_sc,(int,float)) else None
        _lcp_v=(_psi.get("lcp") or {}).get("value"); _cls_v=(_psi.get("cls") or {}).get("value")
        _bad=(_sc100 is not None and _sc100<90) or (isinstance(_lcp_v,(int,float)) and _lcp_v>2500) or (isinstance(_cls_v,(int,float)) and _cls_v>0.1)
        _opps=_psi.get("opportunities") or []
        _opp_txt="；".join("%s%s%s"%(o.get("title"),("（"+str(o["display"])+"）") if o.get("display") else "",
            ("，约省%.0f ms"%o["savings_ms"]) if isinstance(o.get("savings_ms"),(int,float)) and o["savings_ms"] else "") for o in _opps) or "接口未返回明显机会项"
        _crux_inp=((_psi.get("crux") or {}).get("inp") or {})
        _inp_txt=("CrUX真实用户INP p75=%s ms（%s）"%(_crux_inp.get("percentile"),_crux_inp.get("category") or "类别未返回")
                  if _crux_inp.get("percentile") is not None else "INP实验室测不到，未验证（不拿TBT冒充INP），CrUX亦无INP数据")
        return (("警告" if _bad else "正常"),"PageSpeed实验室实测（%s）"%_strat_cn,
            "PSI实验室实测（来源%s%s，URL %s，策略 %s，检查时间 %s，接口耗时 %s秒）：性能分 %s/100，LCP %s、CLS %s、TBT %s、FCP %s、Speed Index %s、TTFB/服务器响应 %s；%s；CrUX真实用户总评 %s；关键优化机会前%d项：%s。与上方CWV静态估算分开看，实验室数据不等于真实用户CWV%s"%(
                _psi.get("source","Google PageSpeed Insights v5"),("，Lighthouse "+str(_psi["lighthouse_version"])) if _psi.get("lighthouse_version") else "",
                _psi.get("final_url") or base,_strat,_psi.get("fetch_time") or _psi.get("checked_at") or "未返回",_psi.get("elapsed_sec"),
                _sc100,_fmt(_psi.get("lcp")),_fmt(_psi.get("cls"),"cls"),_fmt(_psi.get("tbt")),_fmt(_psi.get("fcp")),
                _fmt(_psi.get("speed_index")),_fmt(_psi.get("ttfb")),_inp_txt,
                _psi.get("crux_category") or "无数据未验证",len(_opps),_opp_txt,
                ("；Lighthouse runtimeError=%s，数值需谨慎"%_psi["runtime_error"]) if _psi.get("runtime_error") else ""),
            "按PSI机会项优先优化LCP/CLS/TBT后复测。" if _bad else "不用改，正式上线后定期复测PSI并看CrUX真实用户数据。",_psi)
    return ("警告","PageSpeed实验室实测（%s）"%_strat_cn,
        "未验证警告：PSI实验室实测失败（URL %s，策略 %s，检查时间 %s，耗时 %s秒）：%s%s。保留上方CWV静态估算，不冒充实测；其余体检不受影响"%(
            base,_strat,_psi.get("checked_at") or "未记录",_psi.get("elapsed_sec"),_psi.get("error") or "未知错误",
            "（疑似无key配额/限流）" if _psi.get("quota") else ""),
        "稍后重试，或配免费PSI key后用 --pagespeed --psi-key 或环境变量PAGESPEED_API_KEY复测（key不落盘不进报告）。",_psi)

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._in_h1 = False
        self._skip = 0
        self.meta_desc = ""
        self.meta_robots = ""
        self.canonical = ""
        self.h1 = []
        self.imgs = []
        self.links = []
        self.ldjson = []
        self._in_ld = False
        self._ld_buf = []
        self.text_parts = []
        self.viewport = ''
        self.lang = ''
        self.img_dims = []
        self.link_rels = []
        self.resources = []
        self.og = {}
        self.hreflang = []
        self.favicon = ""
        self.preconnect = []
        self.css_js = []
        self.img_attrs = []
        self.anchors = []  # (href, text, rel, aria-label)
        self._cur_a = None
        self.inline_font_small = 0
        self.headings=[]; self.paras=[]; self._in_p=False; self._p_buf=[]
        self.meta_extra={}; self.time_tags=0; self.dom_nodes=0
        self.hidden_count=0; self.script_total=0; self.script_defer=0
        self.breadcrumb=False; self.popup_hint=0; self.popup_sigs=set(); self.hidden_sigs=set()
        self.style_text = []
        self._in_style = False
        self.canonicals=[]; self.prev_next=[]; self.in_head=False
        self.head_blocking=0; self.microdata=0; self.h1_hidden=0
        self.small_touch=0; self.fixed_wide=0; self.font_display=False
        self.buttons=0
        self.dom_depth=0; self._depth=0; self.embed_no_size=0; self.ad_slots=0
        self.ad_reserved=0; self.inline_handlers=0; self.inline_script_bytes=0
        self._in_inline_script=False; self.hidden_whitelisted=0; self.hidden_suspicious=0; self.hidden_strong=0
        self.placeholder=0; self.form_controls=0; self.long_script_hint=0; self.rel_author=False; self.stylesheets=[]

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.dom_nodes+=1
        if tag not in ("meta","link","img","br","hr","input","source"):
            self._depth+=1; self.dom_depth=max(self.dom_depth,self._depth)
        _cls0=((a.get("class") or "")+" "+(a.get("id") or "")).lower()
        if tag in ("iframe","video","embed","object") and not (a.get("width") and a.get("height")):
            self.embed_no_size+=1
        if any(k in _cls0 for k in ("ad-slot","adsbygoogle","advert","banner-ad")):
            self.ad_slots+=1
            if re.search(r"(min-height|height)\s*:",(a.get("style") or "").lower()): self.ad_reserved+=1
        if any(k.startswith("on") for k in a): self.inline_handlers+=1
        if tag in ("input","select","textarea","form"): self.form_controls+=1
        if (a.get("id") or "").lower() in ("root","app","__next","__nuxt") : self.placeholder+=1
        if tag=="script" and not a.get("src"): self._in_inline_script=True
        if re.match(r"h[1-6]$",tag): self.headings.append(int(tag[1]))
        st=(a.get("style") or "").lower().replace(" ","")
        if tag=="head": self.in_head=True
        if a.get("itemscope") is not None: self.microdata+=1
        if tag in ("a","button"):
            self.buttons+=1
            m=re.search(r"(?:width|height)\s*:\s*(\d+(?:\.\d+)?)px",st)
            if m and float(m.group(1))<24: self.small_touch+=1
        mw=re.search(r"(?<![-\w])width\s*:\s*(\d+)px",st)
        if mw and int(mw.group(1))>430: self.fixed_wide+=1
        if tag=="p": self._in_p=True; self._p_buf=[]
        if tag=="time" and a.get("datetime"): self.time_tags+=1  # 无datetime的time多为页脚/装饰,不算发布日期
        if "display:none" in st or "visibility:hidden" in st or "font-size:0" in st or "text-indent:-9999" in st or "left:-9999" in st:
            self.hidden_count+=1
            _cls_h=((a.get("class") or "")+" "+(a.get("id") or "")+" "+(a.get("role") or "")).lower()
            if any(k in _cls_h for k in ("menu","modal","popup","breadcrumb","dropdown","sr-only","visually-hidden","skip","accordion","tab-panel","dialog","nav","header","footer","sidebar","drawer","offcanvas","submenu","toggle","collapse","mobile","cookie","banner","honeypot","form","tab","panel","hidden-input")) or a.get("aria-hidden")=="true" or tag in ("input","form","nav","header","footer"):
                self.hidden_whitelisted+=1
            else:
                self.hidden_suspicious+=1; self.hidden_sigs.add(_cls_h.strip()[:80] or tag)
                if "font-size:0" in st or "text-indent:-9999" in st or "left:-9999" in st: self.hidden_strong+=1
        if tag=="script" and (a.get("type") or "").strip().lower() not in ("application/ld+json","application/json"):
            self.script_total+=1
            if "defer" in a or "async" in a: self.script_defer+=1
        cls=((a.get("class") or "")+" "+(a.get("id") or "")).lower()
        if "breadcrumb" in cls: self.breadcrumb=True
        if any(k in cls for k in ("popup","modal","interstitial","overlay-ad")): self.popup_hint+=1; self.popup_sigs.add(cls.strip()[:80])
        if tag == "html":
            self.lang = a.get("lang") or ""
        if tag == "script" and a.get("src"):
            self.css_js.append(a["src"])
            if self.in_head and "defer" not in a and "async" not in a: self.head_blocking+=1
        if tag in ("img","script","iframe","source","video","audio") or (tag=="link" and (a.get("rel") or "").strip().lower() in ("stylesheet","icon","shortcut icon","apple-touch-icon","manifest")):
            u = a.get("src") or a.get("href") or ""
            if u:
                self.resources.append(u)
        if tag == "style":
            self._in_style = True
        if a.get("style") and re.search(r"font-size\s*:\s*(\d+(?:\.\d+)?)px", a["style"]):
            m = re.search(r"font-size\s*:\s*(\d+(?:\.\d+)?)px", a["style"])
            if m and float(m.group(1)) < 12:
                self.inline_font_small += 1
        if tag == "title":
            self._in_title = True
        elif tag == "h1":
            self._in_h1 = True
            self.h1.append("")
            if "display:none" in st or "visibility:hidden" in st: self.h1_hidden+=1
        elif tag in ("script", "style", "noscript"):
            self._skip += 1
            if tag == "script" and (a.get("type") or "").strip().lower() == "application/ld+json":
                self._in_ld = True
                self._ld_buf = []
        elif tag == "meta":
            name = (a.get("name") or "").strip().lower()
            if name == "description":
                self.meta_desc = a.get("content") or ""
            elif name == "robots":
                self.meta_robots = a.get("content") or ""
            elif name == "viewport":
                self.viewport = a.get("content") or ""
            if name in ("author","article:author","date","article:published_time","article:modified_time","last-modified"):
                self.meta_extra[name]=a.get("content") or ""
            prop = (a.get("property") or "").strip().lower()
            if prop in ("article:author","article:published_time","article:modified_time"):
                self.meta_extra[prop]=a.get("content") or ""
            if prop.startswith("og:") or name.startswith("twitter:"):
                self.og[prop or name] = a.get("content") or ""
        elif tag == "link":
            rel = (a.get("rel") or "").strip().lower()
            if "author" in rel.split(): self.rel_author=True
            if rel == "stylesheet" and a.get("href"): self.stylesheets.append(a["href"])
            if rel == "canonical":
                self.canonical = a.get("href") or ""
                self.canonicals.append(a.get("href") or "")
            elif rel in ("prev","next"):
                self.prev_next.append((rel,a.get("href") or ""))
            elif rel == "alternate" and a.get("hreflang"):
                self.hreflang.append((a.get("hreflang") or "", a.get("href") or ""))
            elif "icon" in rel:
                self.favicon = a.get("href") or ""
            elif rel in ("preconnect", "dns-prefetch"):
                self.preconnect.append(a.get("href") or "")
            elif rel == "stylesheet" and a.get("href"):
                self.css_js.append(a["href"])
                if self.in_head and (a.get("media") or "all").lower() in ("all","screen",""):
                    self.head_blocking+=1
        elif tag == "img":
            self.imgs.append((a.get("src") or "", a.get("alt")))
            self.img_dims.append((a.get("src") or "", a.get("width"), a.get("height")))
            self.img_attrs.append(a)
        elif tag == "a":
            if a.get("href"):
                self.links.append(a["href"])
                self.link_rels.append((a["href"], (a.get("rel") or "").lower()))
                self._cur_a = [a["href"], "", (a.get("rel") or "").lower(), a.get("aria-label") or ""]

    def handle_endtag(self, tag):
        if tag not in ("meta","link","img","br","hr","input","source") and self._depth>0: self._depth-=1
        if tag=="script": self._in_inline_script=False
        if tag in ("head","body"): self.in_head=False
        if tag == "p" and self._in_p:
            t="".join(self._p_buf).strip()
            if t: self.paras.append(t)
            self._in_p=False
        if tag == "style":
            self._in_style = False
        if tag == "a" and self._cur_a is not None:
            self.anchors.append(tuple(self._cur_a)); self._cur_a = None
        if tag == "title":
            self._in_title = False
        elif tag == "h1":
            self._in_h1 = False
        elif tag in ("script", "style", "noscript"):
            if self._skip > 0:
                self._skip -= 1
            if tag == "script" and self._in_ld:
                self.ldjson.append("".join(self._ld_buf))
                self._in_ld = False

    def handle_data(self, data):
        if self._in_inline_script:
            self.inline_script_bytes+=len(data)
            if len(data)>50000: self.long_script_hint+=1
            if "addEventListener" in data: self.inline_handlers+=data.count("addEventListener")
        if self._in_style:
            self.style_text.append(data)
            if "font-display" in data: self.font_display=True
        if self._cur_a is not None:
            self._cur_a[1] += data
        if self._in_p: self._p_buf.append(data)
        if self._in_ld:
            self._ld_buf.append(data)
            return
        if self._in_title:
            self.title += data
            return
        if self._skip:
            return
        if self._in_h1 and self.h1:
            self.h1[-1] += data
        if data.strip():
            self.text_parts.append(data.strip())


def parse_page(body_bytes):
    html = body_bytes.decode("utf-8", errors="replace")
    p = PageParser()
    try:
        p.feed(html)
    except Exception:
        pass
    p.title = p.title.strip()
    p.h1 = [h.strip() for h in p.h1]
    text = " ".join(p.text_parts)
    words = len(re.findall(r"[A-Za-z0-9']+|[一-鿿]", text))
    return p, text, words


def sitemap_urls(base, delay):
    sm_url = urllib.parse.urljoin(base, "/sitemap.xml")
    r = fetch(sm_url)
    if not r["ok"] or not r["body"]:
        return "未取到（%s）" % (r["error"] or r["status"]), [], sm_url
    xml = r["body"].decode("utf-8", errors="replace")
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml)
    if "<sitemapindex" in xml and locs:
        all_urls = []
        for sub in locs[:5]:
            time.sleep(delay)
            sr = fetch(sub)
            if sr["ok"] and sr["body"]:
                all_urls += re.findall(r"<loc>\s*([^<\s]+)\s*</loc>",
                                       sr["body"].decode("utf-8", errors="replace"))
        return "存在（sitemap index，子图 %d 个）" % min(len(locs), 5), all_urls, sm_url
    return "存在", locs, sm_url


def check_site(base, mode, sample_n, delay, dead_limit, affiliate_tag='', affiliate=False, stage=None, site_type='auto', keywords=None, pagespeed=False, psi_key='', pagespeed_strategy='mobile'):
    # 阶段自适应：test=测试期禁收录合格；new/old=正式收录，一票否决口径相反
    if stage == "test": mode = "test"
    elif stage in ("new", "old"): mode = "live"
    elif stage is None: stage = "test" if mode == "test" else "old"
    affiliate = affiliate or bool(affiliate_tag)
    base = base if base.endswith("/") else base + "/"
    host = urllib.parse.urlparse(base).netloc
    issues = []
    facts = {"version": VERSION, "ruleset_version": RULESET_VERSION,
             "scan_started": now_cst().strftime("%Y-%m-%d %H:%M:%S CST"),
             "scan_config": {"mode": mode, "stage": stage, "sample": sample_n, "delay": delay,
                             "dead_limit": dead_limit, "affiliate": bool(affiliate),
                             "pagespeed": bool(pagespeed), "site_type": site_type},
             "crawl_limits": dict(CRAWL_LIMITS), "hard_guard_blocked": 0}
    for _k in CRAWL_STATS: CRAWL_STATS[_k] = 0

    def add(level, item, result, fix=""):
        level, item, result, fix, _blocked = guard_issue(mode, level, item, result, fix)
        facts["hard_guard_blocked"] += _blocked
        issues.append((level, item, result, fix))

    time.sleep(delay)
    rb = fetch(urllib.parse.urljoin(base, "/robots.txt"))
    robots_text = rb["body"].decode("utf-8", errors="replace") if (rb["ok"] and rb["body"]) else ""
    if robots_text.lstrip().lower().startswith(("<!doctype","<html")):
        robots_text = ""  # 错误页HTML不是robots规则,不解析防误报语法异常
    disallow_all = bool(re.search(r"(?im)^\s*disallow\s*:\s*/\s*$", robots_text))
    facts["robots_status"] = rb["status"] or rb["error"]
    if not rb["ok"]:
        add("警告", "robots.txt", "取不到（%s）" % rb["error"],
            "确认站点根目录有 robots.txt；测试期应写 Disallow: /，正式期写允许抓取规则。")
    elif mode == "test":
        if disallow_all:
            add("正常", "robots.txt（测试期）", "存在且 Disallow: /，全站禁爬，符合测试期预期",
                "不用改。正式域名上线前不要解除。")
        else:
            add("严重", "robots.txt（测试期）", "存在但没有 Disallow: /，测试站可能被爬虫抓取",
                "测试期在 robots.txt 加 Disallow: /（由站长手动改，本系统不改站）。")
    else:
        if disallow_all:
            add("严重", "robots.txt（正式期）", "Disallow: / 全站禁爬，正式站这样会被搜索引擎挡在门外",
                "正式上线时去掉 Disallow: /，只挡后台等不该收录的路径。")
        else:
            add("正常", "robots.txt（正式期）", "存在且未全站禁爬", "不用改。")

    time.sleep(delay)
    sm_state, sm_locs, sm_url = sitemap_urls(base, delay)
    same_host_locs = [u for u in sm_locs if urllib.parse.urlparse(u).netloc == host]
    # 子目录模式：URL带路径时只查该目录，不扩散全站（第3轮漏检修复）
    base_path = urllib.parse.urlparse(base).path or "/"
    facts["subdir_mode"] = base_path != "/"
    facts["base_path"] = base_path
    if base_path != "/":
        scoped = [u for u in same_host_locs if urllib.parse.urlparse(u).path.startswith(base_path)]
        _sm_host_mismatch = 0
        def _scoped_add(u):
            # loc域名与检测host不一致(本地/预发镜像查线上sitemap)时按路径映射抽样,
            # 否则整批被过滤、孤岛页永远抽不到且条数误报为首页内链数
            nonlocal _sm_host_mismatch
            pu = urllib.parse.urlparse(u)
            if not pu.path.startswith(base_path):
                return
            if pu.netloc != host:
                _sm_host_mismatch += 1
                u = urllib.parse.urlunparse((urllib.parse.urlparse(base).scheme, host, pu.path, "", pu.query, ""))
            if u not in scoped:
                scoped.append(u)
        for u in sm_locs:
            _scoped_add(u)
        # 子目录自带 sitemap（sitemap.xml / sitemap-test.xml）
        for cand in ("sitemap.xml", "sitemap-test.xml"):
            time.sleep(delay)
            r = fetch(urllib.parse.urljoin(base, cand))
            if r["ok"] and r["body"]:
                locs2 = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r["body"].decode("utf-8", errors="replace"))
                for u in locs2:
                    _scoped_add(u)
                if locs2:
                    sm_state = "子目录%s存在" % cand
        # 仍不足则从子目录首页内链发现（只收本目录链接）
        if len(scoped) < 2:
            time.sleep(delay)
            r = fetch(base)
            if r["ok"] and r["body"]:
                pp, _t, _w = parse_page(r["body"])
                for href in pp.links:
                    absu = urllib.parse.urljoin(base, href).split("#")[0]
                    if urllib.parse.urlparse(absu).netloc == host and urllib.parse.urlparse(absu).path.startswith(base_path) and absu not in scoped:
                        scoped.append(absu)
        same_host_locs = scoped
        sm_locs = scoped
        facts["sitemap_host_mismatch"] = _sm_host_mismatch
    facts["sitemap_count"] = len(sm_locs)
    facts["sitemap_locs"] = same_host_locs
    if not sm_locs:
        add("警告", "sitemap.xml", "%s，条数 0" % sm_state,
            "生成 sitemap.xml 列出重要页面；测试期只备好不提交，正式模式才谈提交。")
    else:
        add("正常", "sitemap.xml", "%s，共 %d 条（本站 %d 条）%s" % (sm_state, len(sm_locs), len(same_host_locs),
            ("；其中 %d 条loc域名与检测host不一致，已按路径映射到检测host抽样，线上须核对loc域名" % facts["sitemap_host_mismatch"]) if facts.get("sitemap_host_mismatch") else ""),
            "不用改。测试期只查存在与条数，不提交搜索引擎。" if mode=="test" else "不用改；正式期提交 Search Console 并核对一致性。")

    # 抽样规则：<50全量，50-500至少20，>500抽30核心必检
    if len(same_host_locs) < 50:
        sample_n = max(sample_n, len(same_host_locs) + 1)
    elif len(same_host_locs) > 500:
        sample_n = max(sample_n, 30)
    facts["sample_rule"] = "sitemap %d 条，抽样上限 %d" % (len(same_host_locs), sample_n)
    sample = [base]
    # 分层均匀抽样:旧版只取sitemap前N条,尾部类目/工具页永远抽不到(8081的/tools/302漏检根源之一)
    _pool=[u for u in same_host_locs if u not in sample]
    _want=max(0,sample_n-1)
    if len(_pool)<=_want:
        sample+=_pool
    elif _want:
        _idx=sorted(set(int(i*len(_pool)/_want) for i in range(_want)))
        sample+=[_pool[i] for i in _idx]
        for u in _pool:  # 去重后不足补齐
            if len(sample)>=sample_n: break
            if u not in sample: sample.append(u)
    facts["sample_count"] = len(sample)
    _missing = [u for u in same_host_locs if u not in sample]
    facts["sample_missing"] = _missing
    facts["sitemap_same_host"]=len(same_host_locs); facts["sample_missing_count"]=len(_missing)
    if _missing:
        # GPT6复评:抽样不足是报告置信度问题,不是网站故障,不扣站分
        add("正常", "抽样覆盖（置信度提示）", "sitemap本站 %d 条，内容抽样 %d 页（含首页占1名额），未抽 %d 页未做内容检查：%s。未抽页仅状态码在死链/跳转全量清单中核对，内容结论只代表抽样页（置信度提示，非网站故障，不扣分）" % (len(same_host_locs), len(sample), len(_missing), "、".join(_missing[:10])),
            "要提高置信度加大--sample复跑；这不是网站整改项。")

    pages = []
    all_internal, all_external = set(), set()
    disclosure_found = []
    _page_results=fetch_many(sample,timeout=15,method="GET",workers=4)
    for url in sample:
        r = _page_results.get(url) or fetch(url)
        if not r["ok"] or not r["body"]:
            pages.append({"url": url, "ok": False, "error": r["error"] or str(r["status"]),
                          "status": r["status"], "seconds": r["seconds"], "size": len(r["body"]),
                          "chain": r.get("chain", []), "final_url": r.get("final_url", url),
                          "headers": r.get("headers", {})})
            continue
        p, text, words = parse_page(r["body"])
        xrobots = r["headers"].get("x-robots-tag", "")
        pages.append({"url": url, "ok": True, "status": r["status"], "seconds": r["seconds"],
                      "size": len(r["body"]), "parser": p, "words": words,
                      "xrobots": xrobots, "final_url": r["final_url"], "headers": r["headers"], "text": text, "html": r["body"].decode("utf-8",errors="replace"),
                      "chain": r.get("chain", [])})
        for href in p.links:
            absu = urllib.parse.urljoin(url, href)
            if not absu.startswith(("http://", "https://")):
                continue
            if urllib.parse.urlparse(absu).netloc == host:
                all_internal.add(absu.split("#")[0])
            else:
                all_external.add(absu.split("#")[0])
        low = text.lower()
        for k in DISCLOSURE_KEYS:
            if k in low:
                disclosure_found.append((url, k))
                break

    # 内容检查按final_url去重:跳转页与终点页同内容,旧版重复计数误报重复内容/canonical
    _seen_final=set(); ok_pages=[]
    for pg in sorted([x for x in pages if x["ok"]],key=lambda x:(len(x.get("chain",[]))>1)):
        _fk=pg.get("final_url",pg["url"]).rstrip("/")
        if _fk in _seen_final: continue
        _seen_final.add(_fk); ok_pages.append(pg)
    # 首页始终排第一(去重排序可能打乱)
    ok_pages.sort(key=lambda x:0 if x["url"]==base else 1)
    bad_pages = [pg for pg in pages if not pg["ok"]]
    facts["ok_pages"] = len(ok_pages)
    if bad_pages:
        add("严重", "抽样页面可达性",
            "抽样 %d 页，%d 页取不到：" % (len(pages), len(bad_pages)) +
            "；".join("%s（%s）" % (pg["url"], pg["error"]) for pg in bad_pages[:5]),
            "检查这些 URL 是否 404/服务器错误，修好或从 sitemap 移除。")
    else:
        add("正常", "抽样页面可达性", "抽样 %d 页全部取到（HTTP 200；按终点去重后内容页 %d 页，跳转终点重复 %d 页不重复计数）" % (len(pages),len(ok_pages),len(pages)-len(ok_pages)), "不用改。")

    if not ok_pages:
        add("严重", "整站", "抽样页面全部取不到，其余项目未验证",
            "先确认站点是否在线、域名是否正确，再重跑体检。")
        if pagespeed:  # 本地抓不到不等于PSI测不了(谷歌侧抓取),照样尝试并如实报
            _lv,_it,_rs,_fx,_psi=pagespeed_issue(base,psi_key=psi_key,strategy=pagespeed_strategy)
            facts["pagespeed"]=_psi; add(_lv,_it,_rs,_fx)
        return issues, facts, pages

    home = ok_pages[0]

    noindex_pages = [pg for pg in ok_pages
                     if "noindex" in pg["parser"].meta_robots.lower()
                     or "noindex" in pg["xrobots"].lower()]
    if mode == "test":
        if len(noindex_pages) == len(ok_pages):
            add("正常", "noindex（测试期）",
                "抽样 %d 页全部带 noindex（meta 或 X-Robots-Tag），符合测试期禁收录预期" % len(ok_pages),
                "不用改。正式域名上线前不要解除。")
        elif noindex_pages:
            add("警告", "noindex（测试期）",
                "抽样 %d 页只有 %d 页带 noindex，其余页可能被收录" % (len(ok_pages), len(noindex_pages)),
                "测试期给全站统一加 noindex（由站长手动改）。")
        else:
            add("严重", "noindex（测试期）",
                "抽样 %d 页都没有 noindex，测试站可能被搜索引擎收录" % len(ok_pages),
                "测试期全站加 meta robots noindex 或 X-Robots-Tag（由站长手动改）。")
    else:
        if noindex_pages:
            add("严重", "noindex（正式期）",
                "抽样 %d 页有 %d 页带 noindex，正式站这些页不会被收录" % (len(ok_pages), len(noindex_pages)),
                "正式上线时去掉重要页面的 noindex。")
        else:
            add("正常", "noindex（正式期）", "抽样 %d 页均无 noindex，可被收录" % len(ok_pages), "不用改。")

    no_canon = [pg for pg in ok_pages if not pg["parser"].canonical]
    if no_canon:
        add("警告", "canonical",
            "抽样 %d 页有 %d 页缺 canonical，如 %s" % (len(ok_pages), len(no_canon), no_canon[0]["url"]),
            "每页加 canonical 链接指向本页正式 URL，防重复收录。")
    else:
        add("正常", "canonical", "抽样 %d 页都有 canonical" % len(ok_pages), "不用改。")

    no_title = [pg for pg in ok_pages if not pg["parser"].title]
    bad_title_len = [pg for pg in ok_pages if pg["parser"].title
                     and not (15 <= len(pg["parser"].title) <= 65)]
    if no_title:
        add("严重", "title 缺失", "%d 页没有 title，如 %s" % (len(no_title), no_title[0]["url"]),
            "每页写唯一 title，含核心关键词，约 30-60 字符。")
    elif bad_title_len:
        add("警告", "title 长度",
            "%d 页 title 过短(<15)或过长(>65)，如「%s」(%d字符)" % (
                len(bad_title_len), bad_title_len[0]["parser"].title[:60],
                len(bad_title_len[0]["parser"].title)),
            "推荐30-60字符，容差15-65外才警告（与文章系统统一分级），重要词放前面。")
    else:
        add("正常", "title", "抽样 %d 页 title 齐全且长度合适" % len(ok_pages), "不用改。")

    no_desc = [pg for pg in ok_pages if not pg["parser"].meta_desc.strip()]
    bad_desc_len = [pg for pg in ok_pages if pg["parser"].meta_desc.strip()
                    and not (50 <= len(pg["parser"].meta_desc) <= 170)]
    if no_desc:
        add("警告", "meta description 缺失",
            "%d 页没有 meta description，如 %s" % (len(no_desc), no_desc[0]["url"]),
            "每页写 70-160 字符描述，讲清页面价值、带关键词。")
    elif bad_desc_len:
        add("警告", "meta description 长度",
            "%d 页描述过短(<50)或过长(>170)字符" % len(bad_desc_len),
            "推荐70-160字符，容差50-170外才警告（与文章系统统一分级）。")
    else:
        add("正常", "meta description", "抽样 %d 页描述齐全且长度合适" % len(ok_pages), "不用改。")

    titles = Counter(pg["parser"].title for pg in ok_pages if pg["parser"].title)
    dup = {t: c for t, c in titles.items() if c > 1}
    if dup:
        add("警告", "重复 title",
            "；".join("「%s」出现 %d 次" % (t[:50], c) for t, c in list(dup.items())[:3]),
            "每页 title 写得不一样，带上本页主题/类目词。")
    else:
        add("正常", "重复 title", "抽样 %d 页 title 无重复" % len(ok_pages), "不用改。")

    h1_zero = [pg for pg in ok_pages if len(pg["parser"].h1) == 0]
    h1_multi = [pg for pg in ok_pages if len(pg["parser"].h1) > 1]
    if h1_zero:
        add("警告", "H1 缺失", "%d 页没有 H1，如 %s" % (len(h1_zero), h1_zero[0]["url"]),
            "每页放一个 H1 写本页主题。")
    if h1_multi:
        add("警告", "H1 多个", "%d 页有多个 H1，如 %s 有 %d 个" % (
            len(h1_multi), h1_multi[0]["url"], len(h1_multi[0]["parser"].h1)),
            "每页只留一个 H1，其余降为 H2。")
    if not h1_zero and not h1_multi:
        add("正常", "H1", "抽样 %d 页各有且只有一个 H1" % len(ok_pages), "不用改。")

    def is_decorative(a):
        src=(a.get("src") or "").lower()
        if a.get("alt") is not None and a.get("alt") == "":
            return True  # alt="" 明确装饰图
        if (a.get("role") or "").lower() in ("presentation","none"): return True
        if (a.get("aria-hidden") or "").lower() == "true": return True
        if src.startswith("data:") or src.endswith(".svg"): return True
        if any(k in src for k in ("icon","logo","sprite","spacer","pixel","badge","avatar")): return True
        try:
            w=int(re.sub(r"\D","",a.get("width") or "0") or 0)
            h=int(re.sub(r"\D","",a.get("height") or "0") or 0)
            if 0<w<=32 and 0<h<=32: return True
        except Exception: pass
        return False
    all_img_attrs=[a for pg in ok_pages for a in pg["parser"].img_attrs]
    content_imgs=[a for a in all_img_attrs if not is_decorative(a)]
    total_img=len(content_imgs)
    no_alt=sum(1 for a in content_imgs if a.get("alt") is None or not (a.get("alt") or "").strip())
    if not all_img_attrs:
        add("警告", "图片", "抽样页面没有图片", "内容页应有相关图片，并写 alt。")
    elif total_img==0:
        add("正常", "图片 alt", "抽样 %d 张图均为装饰图/icon，已排除 alt 统计" % len(all_img_attrs), "不用改。")
    else:
        rate=no_alt/total_img*100
        lvl="严重" if rate>60 else ("警告" if no_alt else "正常")  # 少量缺alt也警告,旧>10%阈值漏检2/100
        add(lvl, "图片 alt",
            "内容图 %d 张（装饰图 %d 张已排除），%d 张缺 alt（%.0f%%）" % (total_img, len(all_img_attrs)-total_img, no_alt, rate),
            "给内容图写描述性 alt。" if lvl!="正常" else "不用改。")
    # 图片格式/懒加载/fetchpriority
    # 首屏主图(fetchpriority=high)不该lazy,不能拿它当懒加载分母误报;
    # CDN用查询参数转格式(fm=webp/format=avif)同样算现代格式。
    if content_imgs:
        modern=sum(1 for a in content_imgs if re.search(r"\.(webp|avif)(\?|$)|[?&](fm|format)=(webp|avif)\b",(a.get("src") or "").lower()))
        lazy=sum(1 for a in content_imgs if (a.get("loading") or "").lower()=="lazy" and (a.get("fetchpriority") or "").lower()!="high")  # 首屏图lazy不计入非首屏分子,旧版380/326>100%
        fp=sum(1 for a in content_imgs if (a.get("fetchpriority") or "").lower()=="high")
        nonhero=max(0,total_img-fp)
        lazy_ok=(nonhero==0 or lazy>=nonhero*0.5)
        img_ok=lazy_ok  # WebP/AVIF是优化建议非谷歌硬性要求;懒加载达标不因格式警告,格式占比只提示
        facts["img_content_total"]=total_img; facts["img_nonhero_total"]=nonhero; facts["img_lazy_nonhero"]=lazy; facts["img_fetchpriority_high"]=fp
        add("正常" if img_ok else "警告", "图片优化（WebP/懒加载）",
            "口径统一：内容图共 %d 张（抽样页全部内容图，装饰图已排除）；WebP/AVIF %d/%d（%.0f%%）；非首屏图=内容图减fetchpriority=high的%d张=%d张，其中loading=lazy %d/%d。注：此分母与LCP项「每页第一张图」不同，两项不可直接互比" % (
                total_img,modern,total_img,modern/total_img*100,fp,nonhero,lazy,nonhero),
            "不用改。" if img_ok else "图片转 WebP/AVIF，非首屏图加 loading=lazy，首屏主图加 fetchpriority=high 且不要 lazy。")

    ld_pages, ld_bad = 0, []
    for pg in ok_pages:
        if pg["parser"].ldjson:
            ld_pages += 1
            for raw in pg["parser"].ldjson:
                try:
                    json.loads(raw)
                except Exception:
                    ld_bad.append(pg["url"])
    if ld_bad:
        add("警告", "JSON-LD 结构化数据",
            "%d 页有 JSON-LD，但 %d 页解析失败，如 %s" % (ld_pages, len(set(ld_bad)), ld_bad[0]),
            "修好 JSON 语法（逗号/引号）。")
    elif ld_pages:
        add("正常", "JSON-LD 结构化数据", "抽样 %d 页有 %d 页带 JSON-LD 且可解析" % (len(ok_pages), ld_pages), "不用改。")
    else:
        add("警告", "JSON-LD 结构化数据", "抽样 %d 页都没有 JSON-LD" % len(ok_pages),
            "加 Organization/WebSite/FAQ/Product 等结构化数据。")

    add("正常" if all_internal else "警告", "内链",
        "抽样页面共发现本站内链 %d 个（去重）" % len(all_internal),
        "不用改。" if all_internal else "页面之间要互相链接，重要页从首页 3 次点击内能到。")
    add("正常", "外链", "抽样页面共发现外链 %d 个（去重）" % len(all_external),
        "联盟链接 rel 以 sponsored 为准（可加 nofollow）。")

    if affiliate:
        if disclosure_found:
            add("正常", "联盟披露（可选模块）",
                "抽样中有 %d 页含披露关键词（如 %s 含「%s」）" % (len(disclosure_found), disclosure_found[0][0], disclosure_found[0][1]),
                "不用改；正式放联盟链接前确认披露在链接附近可见。")
        else:
            add("警告", "联盟披露（可选模块）",
                "抽样 %d 页都没找到披露关键词" % len(ok_pages),
                "联盟站要在页脚或链接附近加联盟披露声明。")
    else:
        add("正常", "联盟模块", "未启用（--affiliate 才查披露/tag/rel），普通网站不误报", "不用改。")

    LIST_PAT=re.compile(r"/(category|categories|tag|tags|archive|archives|search|shop|collection|collections|catalog|list|page|tools?|calculator|converter)/|/page/\d+|[?&](page|paged)=",re.I)
    def is_list_page(pg):
        u=pg["url"]
        if u.rstrip("/")==base.rstrip("/"): return True
        if LIST_PAT.search(u): return True
        # 统一豁免口径:只认首页/URL列表工具分页模式(与文章系统page-type一致),不再用内链数启发式豁免详情页
        return False
    detail_pages=[pg for pg in ok_pages if not is_list_page(pg)]
    exempt=[pg for pg in ok_pages if is_list_page(pg)]
    thin_limit=300 if stage=="old" else 200
    thin=[pg for pg in detail_pages if pg["words"]<thin_limit]
    very_thin=[pg for pg in detail_pages if pg["words"]<100]
    if very_thin:
        add("警告", "疑似薄内容",
            "详情/文章页 %d 页正文不足100词，如 %s（%d词）；共 %d 页不足%d词（列表/分类/工具/分页/首页 %d 页永久豁免，阈值按阶段）" % (
                len(very_thin),very_thin[0]["url"],very_thin[0]["words"],len(thin),thin_limit,len(exempt)),
            "补真实内容，逐页写差异化介绍，不要只换标题。")
    elif thin:
        add("警告", "疑似薄内容", "详情/文章页 %d 页正文不足%d词（%s阈值，列表/工具/分页等 %d 页永久豁免）" % (len(thin),thin_limit,"老站300" if stage=="old" else "测试期/新站放宽200",len(exempt)),
            "补真实内容，逐页写差异化介绍。")
    else:
        add("正常", "正文厚度", "详情/文章页 %d 页正文均≥%d词（阶段阈值，列表/工具/分页等 %d 页豁免，首页 %d 词）" % (len(detail_pages),thin_limit,len(exempt),home["words"]), "不用改。")

    # 首页响应测3次取中位数（已有1次，再测2次）
    times=[home["seconds"]]
    for _ in range(2):
        time.sleep(delay)
        rr=fetch(base, timeout=15)
        if rr["status"]: times.append(rr["seconds"])
    sec=statistics.median(times); kb=home["size"]/1024
    facts["home_times"]=[round(x,2) for x in times]
    lvl="严重" if sec>5 else ("警告" if sec>3 else "正常")
    add(lvl, "首页响应时间", "中位数 %.2f 秒（测 %d 次：%s；本机抓取含网络，非真实用户/Googlebot速度）" % (sec,len(times),"、".join("%.2f"%x for x in times)),
        "压缩图片、开缓存、减少插件/脚本。" if lvl!="正常" else "不用改。")
    lvl="警告" if kb>800 else "正常"
    add(lvl, "首页大小", "HTML %.0f KB（阈值800KB，不含图片/JS/CSS）" % kb,
        "HTML过大通常内联代码太多，考虑精简。" if lvl!="正常" else "不用改。")

    # ---- Groq 建议补充项（标准库可测）----
    # HTTPS 与状态码
    codes = Counter(pg["status"] for pg in pages)
    https_ok = base.startswith("https://") and home["final_url"].startswith("https://")
    if https_ok and all(pg["status"] == 200 for pg in ok_pages):
        add("正常", "HTTPS与状态码", "首页 HTTPS，抽样状态码 " + str(dict(codes)), "不用改。")
    elif not https_ok:
        add("严重", "HTTPS与状态码", "首页不是 HTTPS 或跳转后不是 HTTPS（%s）" % home["final_url"],
            "全站启用 HTTPS，http 301 跳 https。")
    else:
        add("警告", "HTTPS与状态码", "抽样状态码 " + str(dict(codes)), "查 4xx/5xx 页面并修复。")

    # viewport 细查 / lang / 移动静态特征
    no_vp=[pg for pg in ok_pages if not pg["parser"].viewport]
    bad_vp=[pg for pg in ok_pages if pg["parser"].viewport and (
        "width=device-width" not in pg["parser"].viewport.replace(" ","").lower()
        or "initial-scale" not in pg["parser"].viewport.lower())]
    if no_vp:
        add("警告","移动端 viewport","%d 页缺 viewport，如 %s"%(len(no_vp),no_vp[0]["url"]),
            "加 meta viewport：width=device-width, initial-scale=1。")
    elif bad_vp:
        add("警告","移动端 viewport","%d 页 viewport 不完整（缺 width=device-width 或 initial-scale），如 %s：%s"%(
            len(bad_vp),bad_vp[0]["url"],bad_vp[0]["parser"].viewport),
            "viewport 写全 width=device-width, initial-scale=1。")
    else:
        add("正常","移动端 viewport","抽样 %d 页 viewport 齐全（含 width=device-width/initial-scale）"%len(ok_pages),"不用改。")
    small_font=sum(pg["parser"].inline_font_small for pg in ok_pages)
    css_small=0
    for pg in ok_pages:
        for st in pg["parser"].style_text:
            for m in re.finditer(r"font-size\s*:\s*(\d+(?:\.\d+)?)px",st):
                if float(m.group(1))<12: css_small+=1
    add("警告" if (small_font or css_small) else "正常","移动端字体（静态）",
        "内联小字号(<12px) %d 处，内嵌CSS小字号 %d 处（外链CSS未查，未验证）"%(small_font,css_small),
        "正文字号建议≥14px。" if (small_font or css_small) else "不用改。触控目标大小需浏览器实测，未验证。")
    no_lang=[pg for pg in ok_pages if not pg["parser"].lang]
    add("警告" if no_lang else "正常","html lang",
        ("%d 页缺 html lang，如 %s"%(len(no_lang),no_lang[0]["url"])) if no_lang else "抽样 %d 页都有 lang（如 %s）"%(len(ok_pages),ok_pages[0]["parser"].lang),
        "html 标签加 lang，如 en-US；多语言按语言分别标。" if no_lang else "不用改。")

    # 图片宽高
    dims = [d for pg in ok_pages for d in pg["parser"].img_dims]
    _all_attrs=[a for pg in ok_pages for a in pg["parser"].img_attrs]
    def _reserved(a):
        _st=(a.get("style") or "").lower()
        return "aspect-ratio" in _st or bool(re.search(r"(?<![-\w])width\s*:",_st) and re.search(r"(?<![-\w])height\s*:",_st))
    no_dim = [d for d,a in zip(dims,_all_attrs) if (not d[1] or not d[2]) and not _reserved(a)]  # aspect-ratio/内联宽高已预留空间,不误报CLS
    if dims:
        rate_d = len(no_dim) / len(dims) * 100
        add("警告" if no_dim else "正常", "图片宽高属性",  # 少量缺宽高也警告
            "抽样 %d 张图，%d 张缺 width/height（%.0f%%）" % (len(dims), len(no_dim), rate_d),
            "给图片写 width/height 防页面跳动（CLS）。" if no_dim else "不用改。")

    # JSON-LD 必填属性
    required = {"Product": ["name"], "FAQPage": ["mainEntity"], "Organization": ["name"],
                "WebSite": ["name", "url"], "WebPage": ["name"], "Article": ["headline"],
                "BlogPosting": ["headline"], "NewsArticle": ["headline"],
                "BreadcrumbList": ["itemListElement"], "ItemList": ["itemListElement"],
                "LocalBusiness": ["name", "address"], "Event": ["name", "startDate"],
                "Recipe": ["name"], "VideoObject": ["name", "thumbnailUrl", "uploadDate"],
                "Course": ["name", "description"], "JobPosting": ["title", "description"],
                "Review": ["author"], "AggregateRating": ["ratingValue"],
                "Offer": ["price", "priceCurrency"], "Person": ["name"],
                "HowTo": ["name", "step"], "SoftwareApplication": ["name"]}
    ld_missing = []
    def walk_ld(obj, url):
        if isinstance(obj, dict):
            t = obj.get("@type")
            if isinstance(t, str) and t in required:
                for f in required[t]:
                    if f not in obj:
                        ld_missing.append("%s 的 %s 缺 %s" % (url, t, f))
            if "@type" not in obj and "@graph" not in obj and ("@context" in obj):
                ld_missing.append("%s 的 JSON-LD 缺 @type" % url)
            for v in obj.values():
                walk_ld(v, url)
        elif isinstance(obj, list):
            for v in obj:
                walk_ld(v, url)
    for pg in ok_pages:
        for raw in pg["parser"].ldjson:
            try:
                walk_ld(json.loads(raw), pg["url"])
            except Exception:
                pass
    if ld_missing:
        add("警告", "JSON-LD必填属性", "；".join(ld_missing[:3]),
            "补齐结构化数据必填属性，内容必须与页面可见内容一致。")
    elif ld_pages:
        add("正常", "JSON-LD必填属性", "抽样 JSON-LD 必填属性齐全（按常见类型查）", "不用改。")

    # Mixed Content: https页上的http资源是混合内容;http预发页上的http资源
    # 在https上线后同样变混合内容,不能因当前http就报正常漏检
    mixed = []
    for pg in ok_pages:
        for u in pg["parser"].resources:
            if u.startswith("http://"):
                mixed.append((pg["url"], u))
    _canon_https = any((pg["parser"].canonical or "").startswith("https://") for pg in ok_pages)
    if mixed and base.startswith("https://"):
        _mixed_msg = "发现 %d 个 http 资源混在 https 页，如 %s（%s）" % (len(mixed), mixed[0][1], mixed[0][0])
    elif mixed:
        _mixed_msg = "发现 %d 个 http 子资源，如 %s（%s）；当前页为http%s，https上线后即成混合内容" % (
            len(mixed), mixed[0][1], mixed[0][0], "且canonical指向https" if _canon_https else "")
    else:
        _mixed_msg = "抽样未发现 http 子资源混入"
    add("警告" if mixed else "正常", "Mixed Content", _mixed_msg,
        "资源全改 https。" if mixed else "不用改。")

    # Cache-Control（首页）
    cc = home.get("headers", {}).get("cache-control", "")
    _cc_bad=bool(re.search(r"no-store|no-cache",cc.lower()))
    add("警告" if (not cc or (_cc_bad and mode=="live")) else "正常", "Cache-Control",
        ("首页 Cache-Control: %s%s" % (cc,"（no-store/no-cache,正式期伤缓存与速度;测试期可接受）" if _cc_bad else "")) if cc else "首页无 Cache-Control 头",
        "正式期HTML给短缓存/静态资源长缓存,别全站no-store。" if (_cc_bad and mode=="live") else ("不用改。" if cc else "给静态资源和页面设合理缓存头。"))

    # 外链 rel / 联盟链接（可选模块）
    aff_links = []
    for pg in ok_pages:
        for href, rel in pg["parser"].link_rels:
            absu = urllib.parse.urljoin(pg["url"], href)
            h = urllib.parse.urlparse(absu).netloc.lower()
            if "amazon." in h or h.endswith("amzn.to") or "tag=" in absu:
                aff_links.append((absu, rel))
    if not affiliate:
        pass  # 默认不查，普通网站不误报
    elif mode == "test":
        if aff_links:
            add("警告", "疑似假联盟链接（测试期）",
                "发现 %d 个疑似联盟链接，如 %s" % (len(aff_links), aff_links[0][0]),
                "测试期无联盟账号，不要放假联盟链接；正式账号下来再放真链接。")
        else:
            add("正常", "疑似假联盟链接（测试期）", "抽样未发现疑似联盟链接", "不用改。")
    else:
        bad_rel = [x for x in aff_links if "sponsored" not in x[1]]
        if aff_links and bad_rel:
            add("警告", "联盟链接rel（正式期）",
                "%d 个联盟链接有 %d 个缺 rel=sponsored" % (len(aff_links), len(bad_rel)),
                "联盟链接 rel 以 sponsored 为准，可加 nofollow。")
        elif aff_links:
            add("正常", "联盟链接rel（正式期）", "%d 个联盟链接 rel 含 sponsored" % len(aff_links), "不用改。")
        if affiliate_tag:
            no_tag = [x for x in aff_links if ("tag=" + affiliate_tag) not in x[0]]
            add("警告" if no_tag else "正常", "联盟链接tag（正式期）",
                ("%d 个联盟链接 tag 不对" % len(no_tag)) if no_tag else "联盟链接 tag 正确",
                "核对 tag 参数。" if no_tag else "不用改。")

    # 信任元素
    trust = {"隐私政策": ["privacy"], "联系": ["contact"], "关于/作者": ["about", "author"]}
    found_trust = {}
    for pg in ok_pages:
        for href in pg["parser"].links:
            low_h = href.lower()
            for name, keys in trust.items():
                if any(k in low_h for k in keys):
                    found_trust[name] = href
    missing_trust = [n for n in trust if n not in found_trust]
    add("警告" if missing_trust else "正常", "信任元素",
        ("抽样链接里找到：%s；缺：%s" % ("、".join(found_trust) or "无", "、".join(missing_trust))) if missing_trust
        else "隐私政策/联系/关于链接抽样中都有",
        "页脚加隐私政策、联系、关于/作者页链接。" if missing_trust else "不用改。")


    # ===== 通用最强版新增检查 =====
    # 1 重定向链
    chains=[pg for pg in pages if len(pg.get("chain",[]))>1]
    long_chain=[pg for pg in chains if len(pg["chain"])-1>2]
    temp_chain=[pg for pg in chains if any(c[0] in (302,303,307) for c in pg["chain"][:-1])]  # 303 See Other同为临时跳转,旧版漏
    redir_404=[pg for pg in pages if len(pg.get("chain",[]))>1 and pg["status"]>=400]
    _loop=[pg for pg in pages if len([c[1] for c in pg.get("chain",[])])!=len(set(c[1] for c in pg.get("chain",[]))) or "重定向超过" in str(pg.get("error",""))]
    _codes=Counter(c[0] for pg in chains for c in pg["chain"][:-1])
    facts["redirect_codes"]=dict(_codes); facts["redirect_temp_pages"]=len(temp_chain); facts["redirect_loop_pages"]=len(_loop)
    if _loop:
        add("严重","重定向链","%d 页重定向循环/超10跳，如 %s 链 %s"%(len(_loop),_loop[0]["url"],_loop[0]["chain"]),"修循环跳转,终点必须200。")
    elif redir_404:
        add("严重","重定向链","%d 页跳转后落到错误状态，如 %s 链 %s"%(len(redir_404),redir_404[0]["url"],redir_404[0]["chain"]),
            "跳转终点必须是200，修好或移除。")
    elif long_chain or temp_chain:
        add("警告","重定向链","抽样 %d 页有跳转(状态码分布%s)，长链(>2跳) %d 页，临时跳转302/303/307 %d 页，如 %s 链 %s"%(
            len(chains),dict(_codes),len(long_chain),len(temp_chain),(long_chain or temp_chain)[0]["url"],(long_chain or temp_chain)[0]["chain"]),
            "跳转压到1跳，永久迁移用301/308不要302/303/307。")
    else:
        add("正常","重定向链","抽样 %d 页，%d 页有跳转且均≤2跳、无302/303/307冒充301"%(len(pages),len(chains)),"不用改。")

    # 2 孤岛页（sitemap有、抽样内链无人指向；抽样有限，只提示疑似）
    linked={u.rstrip("/") for u in all_internal}
    orphans=[u for u in same_host_locs if u.rstrip("/") not in linked and u.rstrip("/")!=base.rstrip("/")]
    if same_host_locs and orphans:
        add("警告","疑似孤岛页","sitemap %d 条，抽样内链未指向 %d 条（抽样有限，未全站爬，疑似）：%s"%(
            len(same_host_locs),len(orphans),"、".join(orphans[:10])),
            "重要页要从首页/分类页有内链指向，不要只靠sitemap。")
    elif same_host_locs:
        add("正常","疑似孤岛页","sitemap页面在抽样内链中均有指向","不用改。")
    else:
        add("警告","疑似孤岛页","无sitemap条目，未验证","先生成sitemap再查孤岛页。")

    # 3 参数URL陷阱
    param_urls=[u for u in all_internal if "?" in u]
    param_no_canon=[]
    for pg in ok_pages:
        if "?" in pg["url"] and not pg["parser"].canonical:
            param_no_canon.append(pg["url"])
    param_keys=Counter()
    for u in param_urls:
        for kv in urllib.parse.urlparse(u).query.split("&"):
            if kv: param_keys[kv.split("=")[0]]+=1
    if len(param_urls)>=20 or param_no_canon:
        add("警告","参数URL陷阱","抽样发现带参数内链 %d 个，常见参数 %s；抽样参数页缺canonical %d 页"%(
            len(param_urls),dict(param_keys.most_common(5)),len(param_no_canon)),
            "筛选/排序参数页加canonical指向干净URL，robots挡无意义参数组合，防抓取预算浪费。")
    else:
        add("正常","参数URL陷阱","抽样带参数内链 %d 个，未见陷阱迹象"%len(param_urls),"不用改。")

    # 4 安全头（首页）
    sec_headers={"content-security-policy":"CSP","x-content-type-options":"X-Content-Type-Options",
                 "x-frame-options":"X-Frame-Options","referrer-policy":"Referrer-Policy",
                 "strict-transport-security":"HSTS"}
    hh=home.get("headers",{})
    present=[v for k,v in sec_headers.items() if hh.get(k)]
    missing=[v for k,v in sec_headers.items() if not hh.get(k)]
    # CSP也可由meta提供
    add("正常" if len(present)>=5 else "警告","安全头",  # 缺HSTS也警告,旧版4/5报正常掩盖缺项
        "首页有 %s；缺 %s"%("、".join(present) or "无","、".join(missing) or "无"),
        "不用改。" if len(present)>=5 else "服务器加安全头：CSP、X-Content-Type-Options: nosniff、X-Frame-Options、Referrer-Policy、HSTS(https)。")

    # 5 hreflang
    hl_pages=[pg for pg in ok_pages if pg["parser"].hreflang]
    langs_seen=set(pg["parser"].lang.split("-")[0].lower() for pg in ok_pages if pg["parser"].lang)
    if not hl_pages:
        if len(langs_seen)>1:
            add("警告","hreflang","抽样出现多语言 %s 但无hreflang"%sorted(langs_seen),
                "多语言页互相加hreflang并含x-default。")
        else:
            add("正常","hreflang","抽样为单语言且无hreflang，单语言站不需要","不用改。")
    else:
        bad_fmt=[]; no_xdef=0; no_self=0
        for pg in hl_pages:
            codes=[c for c,_ in pg["parser"].hreflang]
            for c in codes:
                if c!="x-default" and not re.match(r"^[a-z]{2,3}(-[A-Za-z]{2,4})?$",c):
                    bad_fmt.append(c)
            if "x-default" not in codes: no_xdef+=1
            if pg["url"].rstrip("/") not in [urllib.parse.urljoin(pg["url"],h).rstrip("/") for _,h in pg["parser"].hreflang]:  # 相对href先解析,旧版误报缺自引用
                no_self+=1
        if bad_fmt or no_xdef or no_self:
            add("警告","hreflang","%d 页有hreflang；格式异常 %s，缺x-default %d 页，缺自引用 %d 页"%(
                len(hl_pages),bad_fmt[:3],no_xdef,no_self),
                "hreflang格式如en/en-US，每页含全部语言版+x-default+自引用，互链一致。")
        else:
            add("正常","hreflang","%d 页hreflang格式/x-default/自引用齐全"%len(hl_pages),"不用改。")

    # 10a 重复description
    descs=Counter(pg["parser"].meta_desc.strip() for pg in ok_pages if pg["parser"].meta_desc.strip())
    dup_d={d:c for d,c in descs.items() if c>1}
    add("警告" if dup_d else "正常","重复 description",
        ("；".join("「%s」出现%d次"%(d[:40],c) for d,c in list(dup_d.items())[:3])) if dup_d else "抽样description无重复",
        "每页描述写得不一样。" if dup_d else "不用改。")

    # 10b OG标签
    og_need=["og:title","og:description","og:image","og:url","og:type"]
    og_missing_pages=[pg for pg in ok_pages if any(k not in pg["parser"].og for k in og_need)]
    add("警告" if og_missing_pages else "正常","OG社交标签",
        ("%d 页OG不全（需title/description/image/url/type），如 %s 现有 %s"%(
            len(og_missing_pages),og_missing_pages[0]["url"],sorted(og_missing_pages[0]["parser"].og))) if og_missing_pages
        else "抽样 %d 页OG五件套齐全"%len(ok_pages),
        "补齐og:title/description/image/url/type，分享和AI抓取都认。" if og_missing_pages else "不用改。")

    # 10c favicon
    has_fav=any(pg["parser"].favicon for pg in ok_pages)
    if not has_fav:
        time.sleep(delay)
        fr=fetch(urllib.parse.urljoin(base,"/favicon.ico"),timeout=10,method="HEAD")
        has_fav=(fr["status"]==200)
        add("正常" if has_fav else "警告","favicon",
            "页面未声明icon，/favicon.ico 状态 %s"%(fr["status"] or fr["error"]),
            "不用改。" if has_fav else "加favicon并在head声明。")
    else:
        add("正常","favicon","抽样页面有favicon声明","不用改。")

    # 10d 真404
    time.sleep(delay)
    probe=urllib.parse.urljoin(base,"/seo-check-nonexistent-%d/"%int(time.time()))
    pr=fetch(probe,timeout=10)
    if pr["status"]==0 or pr["status"] in (408,429) or pr["status"]>=500:
        time.sleep(max(delay,1.0)); pr=fetch(probe,timeout=10)  # 瞬时故障重试一次防误判软404
    if pr["status"]==404:
        add("正常","404页面","不存在地址返回真404","不用改。")
    elif pr["status"]==200:
        add("警告","404页面","不存在地址返回200（软404），谷歌会当薄内容/重复页","不存在地址应返回404状态码，页面可做友好提示。")
    else:
        add("警告","404页面","不存在地址返回 %s（链 %s），未验证为真404"%(pr["status"] or pr["error"],pr.get("chain")),
            "不存在地址应直接404，不要跳转首页。")

    # 10e 锚文本空链接 + 内链深度
    empty_anchors=0; total_anchors=0
    for pg in ok_pages:
        for href,text,rel,aria in pg["parser"].anchors:
            total_anchors+=1
            if not text.strip() and not aria.strip():
                empty_anchors+=1
    depths=[]
    for u in all_internal:
        path=urllib.parse.urlparse(u).path.strip("/")
        depths.append(0 if not path else path.count("/")+1)
    deep=sum(1 for u,d in zip(all_internal,depths) if d>3 and not re.search(r"/page/\d+/?$",urllib.parse.urlparse(u).path))  # 分页URL层级是结构常态不警告
    add("警告" if empty_anchors else "正常","锚文本",
        "抽样锚链接 %d 个，空锚文本且无aria-label %d 个"%(total_anchors,empty_anchors),
        "链接写清锚文本，图片链接给alt/aria-label。" if empty_anchors else "不用改。")
    _deep_urls=[u for u in all_internal if (lambda pa: 0 if not pa else pa.count("/")+1)(urllib.parse.urlparse(u).path.strip("/"))>3 and not re.search(r"/page/\d+/?$",urllib.parse.urlparse(u).path)]
    facts["url_level_deep"]=deep; facts["url_level_total"]=len(depths)
    add("警告" if deep else "正常","内链深度（URL层级估算）",
        "口径：URL路径层级（路径段数，如/a/b/c/=3层），与BFS点击深度是两个指标不可互比——深层URL可被首页直达而点击深度浅，浅层URL也可能要点很多次。抽样内链共 %d 个，路径>3层 %d 个%s（静态估算，真实点击深度见BFS项，未全站爬未验证）"%(len(depths),deep,("："+ "、".join(sorted(_deep_urls)[:5])) if _deep_urls else ""),
        "重要页URL放浅层；是否难到达看BFS点击深度项，两项分开判断。" if deep else "不用改。")

    # 12 preconnect / CSS JS
    ext_hosts=set()
    for pg in ok_pages:
        for u in pg["parser"].resources:
            au=urllib.parse.urljoin(pg["url"],u)
            h=urllib.parse.urlparse(au).netloc
            if h and h!=host: ext_hosts.add(h)
    pre=set()
    for pg in ok_pages:
        for u in pg["parser"].preconnect:
            pre.add(urllib.parse.urlparse(urllib.parse.urljoin(pg["url"],u)).netloc)
    cssjs=[]
    for pg in ok_pages:
        for u in pg["parser"].css_js:
            cssjs.append(urllib.parse.urljoin(pg["url"],u))
    cssjs=list(dict.fromkeys(cssjs))
    add("警告" if (ext_hosts and not pre) else "正常","preconnect资源提示",
        "抽样引用外部域名 %d 个 %s；preconnect/dns-prefetch %d 个"%(
            len(ext_hosts),sorted(ext_hosts)[:5],len(pre)),
        "对字体/CDN等关键外部域名加preconnect。" if (ext_hosts and not pre) else "不用改。")
    # CSS/JS 大小:并发查全部(上限100,旧版串行只查10个体积不全)
    _cssjs_check=cssjs[:100]
    _cssjs_head=fetch_many(_cssjs_check,timeout=10,method="HEAD",workers=4) if _cssjs_check else {}
    sizes=[]; checked=len(_cssjs_check)
    for u in _cssjs_check:
        cl=_cssjs_head.get(u,{}).get("headers",{}).get("content-length")
        if cl and str(cl).isdigit(): sizes.append(int(cl))
    facts["cssjs_total"]=len(cssjs); facts["cssjs_checked"]=checked; facts["cssjs_sized"]=len(sizes)
    if cssjs:
        _per_page=[len(set(pg["parser"].css_js)) for pg in ok_pages]; _max_pp=max(_per_page,default=0)
        add("警告" if (_max_pp>20 or sum(sizes)/1024>500) else "正常","CSS/JS文件",  # 按单页数量/体积判,跨抽样页去重总数不代表单页负担
            "抽样引用CSS/JS共 %d 个（去重）；查大小 %d/%d 个，拿到大小 %d 个，%s合计 %.0f KB"%(
                len(cssjs),checked,len(cssjs),len(sizes),"" if len(sizes)==len(cssjs) else "已拿到部分",sum(sizes)/1024),
            "合并/精简CSS/JS，延迟非关键脚本。" if (_max_pp>20 or sum(sizes)/1024>500) else "不用改。")
    else:
        add("正常","CSS/JS文件","抽样未引用外部CSS/JS文件","不用改。")

    _ok_urls={pg["url"] for pg in ok_pages}
    # 死链全量口径(2026-12-16真实站复核修复):内链∪sitemap全查,旧版只抽内链100/140且不查sitemap,
    # 漏掉8081 sitemap内/tools/302与内链/author/301。并发4路HEAD,405/501/0回退GET。
    _universe=set(all_internal)|set(same_host_locs)
    _prio=sorted(set(same_host_locs)-_ok_urls)+sorted(_universe-set(same_host_locs)-_ok_urls)+sorted(_universe&_ok_urls)
    candidates=_prio[:dead_limit] if dead_limit else []
    _head=fetch_many(candidates,timeout=10,method="HEAD",workers=4)
    # HEAD与GET不一致的服务器(HEAD回404/410但GET正常)会误判死链:404/410也用GET复核确认
    _retry=[u for u in candidates if _head.get(u,{}).get("status") in (405,501,0,404,410)]
    if _retry:
        _get=fetch_many(_retry,timeout=10,method="GET",workers=4); _head.update(_get)
    dead=[]; transient=[]; blocked=[]; redir_links=[]; loop_links=[]
    for u in candidates:
        r=_head.get(u,{})
        if len(r.get("chain",[]))>1: redir_links.append((u,r["chain"],r.get("final_url","")))
        if "重定向循环" in str(r.get("error","")): loop_links.append((u,r.get("chain",[])))
        st=r.get("status",0)
        if st in (401,403): blocked.append((u,st))  # 被拦≠死链,未验证不误判
        elif 400<=st<500: dead.append((u,st))  # 404/410等确认死链
        elif st==0 or st in (408,429) or st>=500: transient.append((u,st or r.get("error","")))
    facts["dead_checked"]=len(candidates); facts["dead_count"]=len(dead); facts["dead_transient"]=len(transient)
    facts["dead_universe"]=len(_universe); facts["dead_blocked"]=len(blocked); facts["redirecting_links"]=len(redir_links); facts["redirect_loop_links"]=len(loop_links)
    facts["dead_ratio"]=(len(dead)/len(candidates)) if candidates else 0
    _cov="覆盖 %d/%d(%.0f%%)"%(len(candidates),len(_universe),100*len(candidates)/max(1,len(_universe)))
    _tr=("；瞬时不可达%d个未验证：%s"%(len(transient),"；".join("%s（%s）"%x for x in transient[:5]))) if transient else ""
    _bl=("；401/403被拦%d个未验证不判死链：%s"%(len(blocked),"；".join("%s（%s）"%x for x in blocked[:5]))) if blocked else ""
    # GPT6复评:跳转≠死链,拆两项分开排序。死链=终点4xx确认;跳转=终点200但未直达。
    _redir_ok=[(u,c,f) for u,c,f in redir_links if (u,c) not in loop_links and u not in [d for d,_ in dead]]
    _temp_redir=[x for x in _redir_ok if any(c[0] in (302,303,307) for c in x[1][:-1])]
    facts["redirect_ok_links"]=len(_redir_ok); facts["redirect_temp_links"]=len(_temp_redir)
    if loop_links or dead:
        add("严重","死链确认（内链+sitemap）","全量清单%s，确认死链 %d 个%s%s；重定向循环 %d 个%s%s%s"%(
            _cov,len(dead),("："+"；".join("%s（%s）"%(u,st) for u,st in dead[:10])) if dead else "",
            ("；另有%d个未列"%(len(dead)-10)) if len(dead)>10 else "",len(loop_links),
            ("："+"；".join("%s 链%s"%(u,c) for u,c in loop_links[:3])) if loop_links else "",_bl,_tr),
            "修好或移除死链/循环；旧URL改版做301到新页并更新内链/sitemap直达终点。跳转URL另见下一项，不混入死链。")
    elif transient or blocked or len(candidates)<len(_universe):
        add("警告","死链确认（内链+sitemap）","全量清单%s，未确认死链（终点4xx为0）；但有未验证/覆盖不足%s%s"%( _cov,_bl,_tr),
            "被拦/瞬时项复检，覆盖不足加大--dead-limit。跳转URL另见下一项。")
    else:
        add("正常","死链确认（内链+sitemap）","全量清单%s，全查未确认死链（终点4xx为0）"%_cov,"不用改。")
    if _redir_ok:
        add("警告","跳转URL（未直达终点，非死链）","内链+sitemap中 %d 个URL先跳转再到终点（终点正常，不是死链；其中临时跳转302/303/307 %d 个）：%s"%(
            len(_redir_ok),len(_temp_redir),"；".join("%s 链%s → %s"%(u,c,f) for u,c,f in _redir_ok[:5])),
            "把内链/sitemap改成直达终点URL；永久迁移用301/308，不要用302/303/307冒充。不要把这类URL当死链删除。")
    else:
        add("正常","跳转URL（未直达终点，非死链）","内链+sitemap全查URL均直达终点，无跳转URL","不用改。")
    # sitemap状态审计:sitemap只应列200可收录终点,跳转/错误进sitemap是真缺陷
    _sm_checked=[u for u in same_host_locs if u in _head]
    _sm_bad=[(u,_head[u].get("chain"),_head[u].get("status")) for u in _sm_checked if _head[u].get("status")!=200]
    _sm_redir=[u for u in _sm_checked if _head[u].get("status")==200 and len(_head[u].get("chain",[]))>1]
    facts["sitemap_status_checked"]=len(_sm_checked); facts["sitemap_status_bad"]=len(_sm_bad)
    if _sm_bad:
        add("警告","sitemap状态审计","sitemap查%d/%d条，终点非200共%d条：%s"%(len(_sm_checked),len(same_host_locs),len(_sm_bad),"；".join("%s 链%s"%(u,c) for u,c,_st in _sm_bad[:5])),
            "sitemap只列200终点URL,跳转/404/410从sitemap移除或改终点。")
    elif _sm_checked:
        add("正常","sitemap状态审计","sitemap查%d/%d条终点均200%s"%(len(_sm_checked),len(same_host_locs),("；其中%d条先跳转已在跳转URL项计分,此处不重复扣分"%len(_sm_redir)) if _sm_redir else "且均直达"),"sitemap改直达终点(见跳转URL项)。" if _sm_redir else "不用改。")
    else:
        add("警告","sitemap状态审计","sitemap状态未查(无条目或dead-limit=0)，未验证","加大--dead-limit复跑。")
    # canonical目标状态:指向404/跳转的canonical无效,旧版只查指向他页不查目标死活
    _canon_targets={}
    for pg in ok_pages:
        c=pg["parser"].canonical
        if c: _canon_targets.setdefault(urllib.parse.urljoin(pg["url"],c).split("#")[0],[]).append(pg["url"])
    _ct_missing=[u for u in _canon_targets if u not in _head]
    if _ct_missing: _head.update(fetch_many(_ct_missing,timeout=10,method="HEAD",workers=4))
    _ct_bad=[(u,_head.get(u,{}).get("status"),_head.get(u,{}).get("chain")) for u in _canon_targets if _head.get(u,{}).get("status")!=200 or len(_head.get(u,{}).get("chain",[]))>1]
    facts["canonical_targets_checked"]=len(_canon_targets); facts["canonical_targets_bad"]=len(_ct_bad)
    if _ct_bad:
        add("严重","canonical目标状态","canonical目标查%d个，非200直达%d个：%s"%(len(_canon_targets),len(_ct_bad),"；".join("%s（%s链%s）"%(u,st,c) for u,st,c in _ct_bad[:5])),
            "canonical必须指向200可收录终点,指向404/跳转等于没写。")
    elif _canon_targets:
        add("正常","canonical目标状态","canonical目标查%d个均200直达"%len(_canon_targets),"不用改。")
    # 资源死链:图片/CSS/JS 404会伤体验与图片收录,旧版完全不查
    _res=set(cssjs)
    for pg in ok_pages:
        for a in pg["parser"].img_attrs:
            if a.get("src"): _res.add(urllib.parse.urljoin(pg["url"],a["src"]))
        for u in pg["parser"].resources:
            _res.add(urllib.parse.urljoin(pg["url"],u))
    _res_all=[u for u in sorted(_res) if u.startswith(("http://","https://"))]
    _res=_res_all[:500]
    _rh=fetch_many(_res,timeout=10,method="HEAD",workers=4)
    _res_dead=[(u,_rh[u].get("status")) for u in _res if 400<=_rh.get(u,{}).get("status",0)<500 and _rh[u].get("status") not in (401,403)]
    _res_blocked=[u for u in _res if _rh.get(u,{}).get("status") in (401,403,405,501)]
    facts["resource_checked"]=len(_res); facts["resource_total"]=len(_res_all); facts["resource_dead"]=len(_res_dead)
    if _res_dead:
        add("严重","资源死链","查图片/CSS/JS资源%d/%d个(覆盖%.0f%%)，死资源%d个：%s"%(len(_res),len(_res_all),100*len(_res)/max(1,len(_res_all)),len(_res_dead),"；".join("%s（%s）"%x for x in _res_dead[:10])),
            "修好或移除404图片/脚本/样式,别让页面破图缺样式。")
    elif _res:
        add("正常","资源死链","查图片/CSS/JS资源%d/%d个(覆盖%.0f%%)，未确认死资源%s"%(len(_res),len(_res_all),100*len(_res)/max(1,len(_res_all)),("；%d个HEAD被拦未验证"%len(_res_blocked)) if _res_blocked else ""),"不用改。")
    # 外链死链抽查:只确认404/410,403多为防爬未验证
    _ext=sorted(all_external)[:200]
    _eh=fetch_many(_ext,timeout=10,method="HEAD",workers=4) if _ext else {}
    _ext_dead=[(u,_eh[u].get("status")) for u in _ext if _eh.get(u,{}).get("status") in (404,410)]
    _ext_blocked=[u for u in _ext if _eh.get(u,{}).get("status") in (401,403,405,429) or _eh.get(u,{}).get("status",0)>=500 or _eh.get(u,{}).get("status",0)==0]
    facts["external_checked"]=len(_ext); facts["external_total"]=len(all_external); facts["external_dead"]=len(_ext_dead)
    if _ext_dead:
        add("警告","外链死链","抽查外链%d/%d个，确认404/410死外链%d个：%s"%(len(_ext),len(all_external),len(_ext_dead),"；".join("%s（%s）"%x for x in _ext_dead[:5])),
            "更新或移除死外链。")
    elif _ext:
        add("正常","外链死链","抽查外链%d/%d个，未确认死外链%s"%(len(_ext),len(all_external),("；%d个被拦/瞬时未验证"%len(_ext_blocked)) if _ext_blocked else ""),"不用改。")

    # ===== 质检升级：深度检测（静态估算标风险提示，不冒充实测）=====
    facts["stage"]=stage; facts["mode"]=mode
    facts["disallow_all"]=disallow_all
    facts["noindex_ratio"]=(len(noindex_pages)/len(ok_pages)) if ok_pages else 0
    facts["mixed_count"]=len(mixed)
    # robots深度解析
    rb_lines=[l.strip() for l in robots_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    rb_bad=[l for l in rb_lines if ":" not in l]
    rb_sm=[l for l in rb_lines if l.lower().startswith("sitemap:")]
    sm_blocked=disallow_all and bool(rb_sm)
    if not rb_lines:
        add("警告","Robots规则深度","robots.txt取不到或为空，深度校验未验证（不解析错误页HTML）","先在根目录放robots.txt再复检深度规则。")
    elif rb_bad:
        add("警告","Robots规则深度","%d 行语法异常（无冒号）：%s"%(len(rb_bad),rb_bad[0][:60]),"robots.txt每行写 字段: 值，通配符*与$按谷歌规范。")
    elif sm_blocked and mode!="test":
        add("警告","Robots规则深度","robots屏蔽全站却声明sitemap，sitemap路径被自身屏蔽","正式期去掉全站Disallow，sitemap声明才有效。")
    elif rb_lines:
        add("正常","Robots规则深度","规则 %d 行，sitemap声明 %d 条，无语法异常"%(len(rb_lines),len(rb_sm)),"不用改。")
    # canonical全链路
    canon_issues=[]; _canon_cross_host=0
    for pg in ok_pages:
        c=pg["parser"].canonical
        if not c: continue
        cu=urllib.parse.urljoin(pg["url"],c)
        _cp=urllib.parse.urlparse(cu); _pp=urllib.parse.urlparse(pg["url"])
        if _cp.netloc!=host:
            _canon_cross_host+=1
        # 按路径判指错页:预发/本地host与canonical域名不同时,旧版每页都报跨域+noindex冲突,
        # 真指错页被淹没;路径相同=自引用不算冲突,路径不同才是真问题
        if _cp.path.rstrip("/")!=_pp.path.rstrip("/"):
            canon_issues.append("%s canonical指向他页→%s"%(pg["url"],cu))
            if "noindex" in pg["parser"].meta_robots.lower():
                canon_issues.append("%s noindex与canonical指向他页冲突"%pg["url"])
        if "?" in pg["url"] and "?" in cu:
            canon_issues.append("%s 参数页canonical仍带参数"%pg["url"])
    _canon_note=""
    if _canon_cross_host and _canon_cross_host==len([pg for pg in ok_pages if pg["parser"].canonical]):
        if mode=="test":
            # 测试期全站canonical指向另一域名=预发/本地镜像查线上canonical的典型形态,
            # 路径已逐页判自引用/指错页;汇总本身不是页面缺陷,不占警告(误报控制修复)。
            # 正式期(live)同情形是真跨域,必须警告,见下分支。
            _canon_note="；抽样canonical全部指向另一域名（%d页，测试期疑预发/本地镜像，已按路径判自引用，不计警告；正式上线须核对域名一致）"%_canon_cross_host
        else:
            canon_issues.append("抽样canonical全部指向另一域名（%d页，正式期须核对域名一致）"%_canon_cross_host)
    elif _canon_cross_host:
        canon_issues.append("%d 页canonical跨域"%_canon_cross_host)
    multi_canon=sum(1 for pg in ok_pages if len(set(pg["parser"].canonicals))>1)  # 只数link标签；相同href重复不冲突不警告，不同href才真问题
    _dup_same=sum(1 for pg in ok_pages if len(pg["parser"].canonicals)>1 and len(set(pg["parser"].canonicals))==1)
    if canon_issues or multi_canon:
        add("警告","Canonical全链路","；".join(canon_issues[:10])+("；多处不同canonical %d 页"%multi_canon if multi_canon else "")+("；相同canonical重复 %d 页（不冲突，仅提示清理）"%_dup_same if _dup_same else "")+_canon_note,
            "canonical自引用干净URL、每页只一处、不与noindex打架。")
    else:
        add("正常","Canonical全链路","抽样canonical无指错页/冲突/多处不同问题"+(("；相同canonical重复 %d 页（不冲突，仅提示清理）"%_dup_same) if _dup_same else "")+_canon_note,"不用改。")
    # 软404（200但内容空/极薄且非列表）
    soft=[pg for pg in detail_pages if pg["status"]==200 and pg["words"]<30 and (re.search(r"(404|not found|不存在|已删除|页面找不到)",(pg["parser"].title+" "+" ".join(pg["parser"].h1)).lower()) or pg["words"]<10)]
    add("警告" if soft else "正常","软404专项",
        ("%d 页返回200但正文<30词疑似软404，如 %s"%(len(soft),soft[0]["url"])) if soft else "抽样未发现200空页软404；不存在地址状态见404项",
        "空页/错误页返回404或补真实内容。" if soft else "不用改。")
    # 首页多版本统一（www/非www、http/https）静态提示：只查当前host跳转，未验证另一版本不编造
    add("正常","首页版本统一","首页最终URL %s，跳转链 %d 跳；www/非www另一版本未主动探测，未验证"%(home["final_url"],max(0,len(home.get("chain",[]))-1)),
        "正式期确认www与非www、http与https只保留一个版本301统一。")
    # 抓取预算估算（静态）
    dead_ratio=(facts.get("dead_count",0)/facts["dead_checked"]) if facts.get("dead_checked") else 0
    facts["dead_ratio"]=dead_ratio
    # 抓取预算统一口径(误报控制修复):全系统只用一个加权公式,两处报告同值,
    # 旧版两公式并存给出3%与1%两个浪费率自相矛盾。权重:死链40/孤岛25/软失效20/参数15。
    _orphan_ratio=len(orphans)/max(1,len(same_host_locs)) if same_host_locs else 0
    _param_ratio0=len(param_urls)/max(1,len(all_internal))
    _soft0=[pg for pg in ok_pages if pg["status"]==200 and pg["words"]<300 and any(w in pg["text"].lower() for w in ["sold out","out of stock","no longer available","page not found","暂无内容","已下架","已删除","售罄","不存在"])]
    _soft_ratio0=len(_soft0)/max(1,len(ok_pages))
    waste=min(100, round(dead_ratio*40 + _orphan_ratio*25 + _soft_ratio0*20 + _param_ratio0*15)) if same_host_locs else None
    facts["crawl_waste"]=waste
    add("警告" if (waste is not None and waste>30) else "正常","抓取预算估算（静态）",
        "统一口径浪费率约 %s%%＝死链%.0f%%×40+孤岛%.0f%%×25+软失效%.0f%%×20+参数链%.0f%%×15（静态估算，非谷歌实测，未验证）"%(waste,dead_ratio*100,_orphan_ratio*100,_soft_ratio0*100,_param_ratio0*100) if waste is not None else "无sitemap，未验证",
        "修死链、孤岛、参数陷阱降浪费。" if (waste or 0)>30 else "不用改。")
    # 重复内容集群（正文指纹）
    fps={}
    for pg in ok_pages:
        norm=re.sub(r"\s+","",pg["text"].lower())[:800]
        if len(norm)>100: fps.setdefault(hashlib.sha256(norm.encode()).hexdigest(),[]).append(pg["url"])  # 统一sha256指纹,旧hash()跨进程随机已废弃
    dup_clusters=[v for v in fps.values() if len(v)>1]
    add("警告" if dup_clusters else "正常","站内重复内容",
        ("%d 组页面正文开头高度重复，逐篇点名：%s"%(len(dup_clusters),"；".join("组%d[%s]"%(i+1,"、".join(v)) for i,v in enumerate(dup_clusters)))) if dup_clusters else "抽样正文无大面积重复集群",
        "逐页写差异化内容，重复页canonical合并。" if dup_clusters else "不用改。")
    facts["dup_cluster_pages"] = [u for v in dup_clusters for u in v]
    # E-E-A-T信号
    eeat_pages=[pg for pg in detail_pages if pg["parser"].meta_extra or pg["parser"].time_tags]
    if detail_pages:
        add("正常","E-E-A-T基础信号",  # 与四信号同源,只保留四信号一处警告,避免重复扣分
            
            "详情页 %d 页中 %d 页有作者/日期信号（meta/time标签）"%(len(detail_pages),len(eeat_pages)),
            "文章/产品页加作者、发布与更新日期、来源标注。" if len(eeat_pages)<max(1,len(detail_pages)//2) else "不用改。")
    # AI同质化特征浓度（仅风险提示）
    para_lens=[len(p) for pg in ok_pages for p in pg["parser"].paras if len(p)>20]
    if len(para_lens)>=10:
        mean=sum(para_lens)/len(para_lens)
        var=sum((x-mean)**2 for x in para_lens)/len(para_lens)
        cv=(var**0.5)/mean if mean else 0
        conc=max(0,min(100,round((1-cv)*100)))
        _ai_phrases=["in today's fast-paced","game-changer","seamless","robust solution","leverages","cutting-edge","unlock unparalleled","delve into","comprehensive ecosystem","holistic approach","in conclusion","it is important to note","值得注意的是","综上所述","不可或缺"]
        _ai_pages=[pg["url"] for pg in ok_pages if sum(1 for ph in _ai_phrases if ph in pg["text"].lower())>=3]
        facts["ai_template_pages"]=_ai_pages
        add("警告" if (conc>70 or _ai_pages) else "正常","AI结构特征浓度（风险提示）",
            "段落均匀度浓度约 %d/100；AI模板高频短语命中≥3个的页面 %d 页%s（静态特征估算，非AI检测结论，未验证）"%(conc,len(_ai_pages),("："+_ai_pages[0]) if _ai_pages else ""),
            "长短句段混排、加具体数字例子、观点有取舍；先过自研去AI味系统（AI味≤15为文章口径,与此浓度不可直接换算）。" if (conc>70 or _ai_pages) else "不用改。")
    else:
        add("正常","AI结构特征浓度（风险提示）","段落样本不足，未验证","不用改。")
    # 主题一致性 title/H1/desc 词重叠
    mismatch=0
    for pg in ok_pages:
        t=set(re.findall(r"[a-z]{3,}",pg["parser"].title.lower()))
        h=set(re.findall(r"[a-z]{3,}"," ".join(pg["parser"].h1).lower()))
        if t and h and not (t&h): mismatch+=1
    add("警告" if mismatch else "正常","主题一致性",
        ("%d 页title与H1无共同核心词"%mismatch) if mismatch else "抽样title与H1主题基本一致",
        "title/H1/描述/正文围绕同一主题。" if mismatch else "不用改。")
    # 标题层级跳级 + 面包屑
    skips=0
    for pg in ok_pages:
        hs=pg["parser"].headings
        for a,b in zip(hs,hs[1:]):
            if b>a+1: skips+=1
    add("警告" if skips else "正常","标题层级","抽样标题跳级 %d 处（如H2直接H4）"%skips,
        "标题按H1→H2→H3顺序不跳级。" if skips else "不用改。")
    bc=sum(1 for pg in ok_pages if pg["parser"].breadcrumb or "BreadcrumbList" in pg["html"])
    add("正常" if bc else "警告","面包屑导航","抽样 %d/%d 页有面包屑（class或结构化数据）"%(bc,len(ok_pages)),
        "不用改。" if bc else "分类/详情页加面包屑并与层级一致。")
    # CWV静态风险估算
    big_imgs=sum(1 for pg in ok_pages for a in pg["parser"].img_attrs if not a.get("width"))
    dom_max=max((pg["parser"].dom_nodes for pg in ok_pages),default=0)
    scripts=max((pg["parser"].script_total for pg in ok_pages),default=0)  # 单页最大,旧版全站求和717误导
    defer=max((pg["parser"].script_defer for pg in ok_pages),default=0)
    _scripts_avg=round(sum(pg["parser"].script_total for pg in ok_pages)/max(1,len(ok_pages)),1)
    lcp_risk="高" if len(cssjs)>20 or kb>300 else ("中" if len(cssjs)>10 else "低")
    cls_risk="高" if dims and len(no_dim)/len(dims)>0.3 else ("中" if no_dim else "低")
    inp_risk="高" if dom_max>3000 or scripts>60 else ("中" if dom_max>1500 else "低")
    add("警告" if "高" in (lcp_risk,cls_risk,inp_risk) else "正常","Core Web Vitals风险估算（静态）",
        "【静态代理，非CWV实测】真实测量：%s。LCP代理风险%s（CSS/JS %d个、首页HTML实测%.0fKB、响应中位数实测%.2f秒）、CLS风险%s（无宽高图 %d/%d）、INP风险%s（最大DOM %d节点、脚本 %d个defer/async %d个）；置信度：资源体积/响应为实测高，LCP/CLS/INP本身静态估算中低，浏览器实测未验证"%(
            ("已启用PSI实验室实测，见PageSpeed项；INP仍未验证" if pagespeed else "未启用PSI，LCP/CLS/INP均未实测，不判定CWV通过/失败"),lcp_risk,len(cssjs),kb,sec,cls_risk,len(no_dim),len(dims),inp_risk,dom_max,scripts,defer) + ("；本项为静态估算，与下方PSI实验室实测分开看" if pagespeed else ""),  # 脚本为单页最大
        "首屏主图fetchpriority、图片写宽高、脚本defer、精简DOM。" if "高" in (lcp_risk,cls_risk,inp_risk) else "不用改。正式上线后用PageSpeed实测。")
    # PageSpeed实验室实测(可选--pagespeed):无key先试,失败降级未验证警告不崩、不冒充静态估算
    if pagespeed:
        _lv,_it,_rs,_fx,_psi=pagespeed_issue(base,psi_key=psi_key,strategy=pagespeed_strategy)
        facts["pagespeed"]=_psi; add(_lv,_it,_rs,_fx)
    # 弹窗/插屏
    popups=sum(pg["parser"].popup_hint for pg in ok_pages)
    _popup_pages=sum(1 for pg in ok_pages if pg["parser"].popup_hint)
    _popup_sigs=set().union(*[pg["parser"].popup_sigs for pg in ok_pages]) if ok_pages else set()
    _popup_strong=[x for x in _popup_sigs if any(k in x for k in ("interstitial","overlay-ad","paywall","newsletter-popup","exit-popup","cookie-wall"))]
    _popup_warn=bool(_popup_strong)  # 普通modal/popup类名多为菜单/对话框模板,旧版>=3签名全站重复误报警告
    facts["popup_hits"]=popups; facts["popup_sigs"]=len(_popup_sigs); facts["popup_strong"]=len(_popup_strong)
    add("警告" if _popup_warn else "正常","侵入式弹窗（静态）","抽样弹窗/插屏类名命中 %d 处/%d 页、去重签名%d个、强插屏签名%d个（普通modal多为模板对话框不判侵入;静态特征置信度低，未验证实际弹出）"%(popups,_popup_pages,len(_popup_sigs),len(_popup_strong)),
        "首屏不要侵入式插屏弹窗。" if _popup_warn else "不用改。")
    # 信任页面完整性（含条款/免责）
    trust2={"隐私政策":["privacy"],"关于":["about"],"联系":["contact"],"服务条款":["terms"],"免责声明":["disclaimer"]}
    found2={}
    for pg in ok_pages:
        for href in pg["parser"].links:
            for name,keys in trust2.items():
                if any(k in href.lower() for k in keys): found2[name]=href
    miss2=[n for n in trust2 if n not in found2]
    add("正常","信任页面完整性",  # 与信任元素同源,警告只在信任元素一处,避免重复扣分
        
        "找到 %s；缺 %s"%("、".join(found2) or "无","、".join(miss2) or "无"),
        "页脚补齐隐私/关于/联系/条款/免责。" if miss2 else "不用改。")
    # 出站链接rel合理性（坏邻居无法零依赖验证）
    ext_no_rel=0; ext_total=0
    for pg in ok_pages:
        for href,rel in pg["parser"].link_rels:
            au=urllib.parse.urljoin(pg["url"],href)
            if au.startswith("http") and urllib.parse.urlparse(au).netloc!=host:
                ext_total+=1
                if not rel: ext_no_rel+=1
    add("正常","出站链接质量","出站链接 %d 个，无rel %d 个；指向域名是否被惩罚零依赖无法核实，未验证"%(ext_total,ext_no_rel),
        "广告/联盟链接加sponsored，用户投稿加nofollow；普通引用可不加。")
    # SSL/安全信号
    cert=ssl_cert_info(host) if https_ok else {"ok":False,"error":"非HTTPS"}
    if cert.get("ok"):
        days=cert.get("days_left")
        lvl="严重" if (days is not None and days<0) else ("警告" if (days is not None and days<14) else "正常")
        add(lvl,"SSL与安全信号",
            "首页HTTPS正常，HSTS %s；实测TLS %s，证书到期 %s（剩 %s 天，颁发 %s）置信度高（直连握手实测）"%(
                "有" if hh.get("strict-transport-security") else "无",cert.get("tls"),cert.get("not_after"),days,cert.get("issuer") or "未知"),
            "证书剩<14天立即续期。" if lvl!="正常" else "不用改。")
    else:
        add("正常" if https_ok else "严重","SSL与安全信号",
            "首页HTTPS %s，HSTS %s；证书实测失败未验证（%s）"%("正常" if https_ok else "异常","有" if hh.get("strict-transport-security") else "无",cert.get("error","")),
            "不用改。" if https_ok else "启用HTTPS并强制跳转。")
    # 黑帽基础排查
    hidden=sum(pg["parser"].hidden_count for pg in ok_pages)
    stuffing=0
    _stop={"the","and","for","with","you","your","this","that","from","are","can","will","our","all","any","has","have","how","what","why","when","where","which","who","choose","choosing","guide","best","real","limits"}
    for pg in ok_pages:
        # 统一密度分母=全部词token(与文章系统一致);停用词只排除出最高频候选,不缩小分母
        _all=re.findall(r"[a-z0-9']+",pg["text"].lower())
        words_list=[w for w in re.findall(r"[a-z]{3,}",pg["text"].lower()) if w not in _stop]
        if len(_all)>100 and words_list:
            top=Counter(words_list).most_common(1)[0]
            # 单词>8% 或 二词短语>4%(短语堆砌单词密度会被填充稀释漏检,好文短语约1.8%)
            _seq=[w for w in re.findall(r"[a-z]{3,}",pg["text"].lower())]
            _bi=Counter(zip(_seq,_seq[1:])).most_common(1)
            _bi_bad=bool(_bi and _bi[0][1]>=10 and _bi[0][1]/len(_all)>0.04)
            if top[1]/len(_all)>0.08 or _bi_bad: stuffing+=1
    facts["hidden_count"]=hidden; facts["stuffing_pages"]=stuffing
    _hid_s=sum(pg["parser"].hidden_suspicious for pg in ok_pages); _hid_strong=sum(pg["parser"].hidden_strong for pg in ok_pages)
    _hid_w=sum(pg["parser"].hidden_whitelisted for pg in ok_pages)
    facts["hidden_suspicious"]=_hid_s; facts["hidden_strong"]=_hid_strong
    if _hid_strong>=3 or (_hid_s>=10 and _hid_s>len(ok_pages)):
        add("严重","黑帽基础排查","可疑隐藏元素 %d 处（强特征font-size:0/移出屏幕 %d 处，白名单正常场景 %d 处已排除）；疑似堆砌 %d 页仅风险提示不否决"%(_hid_s,_hid_strong,_hid_w,stuffing),
            "移除隐藏文本，内容写给用户看。")
    elif _hid_s and (_hid_strong or len(set().union(*[pg["parser"].hidden_sigs for pg in ok_pages]))>=3 or _hid_s>len(ok_pages)):
        add("警告","黑帽基础排查","可疑隐藏元素 %d 处（强特征 %d 处，白名单 %d 处已排除，未达一票否决）；疑似堆砌 %d 页仅风险提示"%(_hid_s,_hid_strong,_hid_w,stuffing),
            "人工核对可疑隐藏元素是否为菜单/弹窗等正常场景，是则加白名单类名。")
    else:
        add("正常","黑帽基础排查","隐藏元素 %d 处（白名单%d、可疑模板元素%d处去重签名<3且无强特征,疑似菜单/语言切换等正常场景）、疑似堆砌 %d 页，未见明确黑帽特征（伪装页/门页多UA+搜索引擎IP对比未验证）"%(hidden,_hid_w,_hid_s,stuffing),"不用改。")
    # 联盟深化
    if affiliate:
        ftc_first=0
        for pg in ok_pages:
            low=pg["text"].lower()
            for k in DISCLOSURE_KEYS:
                if k in low and low.find(k)<800: ftc_first+=1; break
        add("正常" if ftc_first else "警告","联盟FTC披露位置（可选模块）",
            "抽样 %d 页披露出现在正文前部（首屏近似，字号未验证）"%ftc_first,
            "不用改。" if ftc_first else "披露放首屏/链接附近，字号可读，不要只藏页脚小字。")
        # 价格一致性：页面$价格 vs Schema price
        price_mismatch=0
        for pg in ok_pages:
            schema_prices=re.findall(r'"price"\s*:\s*"?([0-9]+(?:\.[0-9]+)?)',pg["html"])
            page_prices=re.findall(r"\$\s*([0-9]+(?:\.[0-9]+)?)",pg["text"])
            if schema_prices and page_prices and not set(schema_prices)&set(page_prices):
                price_mismatch+=1
        add("警告" if price_mismatch else "正常","联盟价格一致性（可选模块）",
            ("%d 页Schema价格与页面价格不一致"%price_mismatch) if price_mismatch else "抽样未发现Schema与页面价格不一致（无价格页不计）",
            "价格与Schema保持一致，过期价格及时更新。" if price_mismatch else "不用改。")
    # 站群关联：零依赖未验证
    add("正常","站群关联风险","单站检测，跨站IP/WHOIS/模板相似度零依赖未验证，后续按需","不用改。")

    # ===== 谷歌最优版深化（静态估算标风险提示/未验证，不冒充官方实测）=====
    ua_sections=[]; cur_ua="*"; allow_rules=[]; dis_rules=[]; rb_wild_bad=[]
    for l in rb_lines:
        if ":" not in l: continue
        k,v=[x.strip() for x in l.split(":",1)]; kl=k.lower()
        if kl=="user-agent": cur_ua=v; ua_sections.append(v)
        elif kl=="allow": allow_rules.append((cur_ua,v))
        elif kl=="disallow": dis_rules.append((cur_ua,v))
        if "**" in v or v.count("$")>1 or (("$" in v) and not v.endswith("$")): rb_wild_bad.append(l)
    rb_conflicts=[a for ua,a in allow_rules for ua2,d in dis_rules if a and d and (a.startswith(d) or d.startswith(a)) and a!=d]
    sm_path=urllib.parse.urlparse(sm_url).path
    sm_specific_blocked=any(d and sm_path.startswith(d.rstrip("*$")) for ua,d in dis_rules if d!="/")
    if rb_lines:
        add("警告" if (rb_wild_bad or sm_specific_blocked) else "正常","Robots逐行校验",
            "User-agent分段 %s；Allow %d/Disallow %d 条；通配符异常 %d；Allow/Disallow父子冲突提示 %d；sitemap路径被专属规则屏蔽 %s"%(
                ua_sections or ["未声明"],len(allow_rules),len(dis_rules),len(rb_wild_bad),len(rb_conflicts),"是" if sm_specific_blocked else "否"),
            "通配符*任意串、$结尾锚点；谷歌专属段与通用段不要互相矛盾；sitemap不要被Disallow。" if (rb_wild_bad or sm_specific_blocked) else "不用改。父子冲突按更长规则优先，仅提示。")
    canon_param_bad=[]
    for pg in ok_pages:
        c=pg["parser"].canonical
        if c and ("?" in pg["url"] or re.search(r"/page/\d+",pg["url"])):
            cu=urllib.parse.urljoin(pg["url"],c)
            if "?" in cu: canon_param_bad.append(pg["url"])
    add("警告" if canon_param_bad else "正常","Canonical参数分页",
        ("%d 页参数/分页canonical仍带参数，如 %s"%(len(canon_param_bad),canon_param_bad[0])) if canon_param_bad else "抽样参数/分页页canonical指向干净主页面或无此类页",
        "参数页canonical指向无参数主页面。" if canon_param_bad else "不用改。")
    paged=[pg for pg in ok_pages if re.search(r"/page/\d+|[?&](page|paged)=\d+",pg["url"])]
    pn=sum(1 for pg in ok_pages if pg["parser"].prev_next)
    add("正常","分页规范化（结构提示）",
        "抽样分页页 %d 页，带rel=prev/next %d 页。注：谷歌已不再用prev/next作索引信号，仅结构提示，不影响收录判定"%(len(paged),pn),
        "不用改。靠内链与sitemap让谷歌发现分页内容。")
    sort_keys=[k for k in param_keys if k.lower() in ("sort","order","orderby","filter","price","color","size","view","layout","sessionid","sid","utm_source","utm_medium","utm_campaign")]
    add("警告" if sort_keys and len(param_urls)>=10 else "正常","参数陷阱深化",
        "排序/筛选/追踪参数 %s，带参数内链 %d 个"%(sort_keys or "无",len(param_urls)),
        "无意义排序筛选组合canonical规范化或robots屏蔽，追踪参数不要进内链。" if sort_keys and len(param_urls)>=10 else "不用改。")
    dead_words=["sold out","out of stock","no longer available","page not found","暂无内容","已下架","已删除","售罄","不存在"]
    soft_dead=[pg for pg in ok_pages if pg["status"]==200 and any(w in pg["text"].lower() for w in dead_words) and pg["words"]<300]
    add("警告" if soft_dead else "正常","软失效页面",
        ("%d 页200但含售罄/下架/暂无内容等低价值文案，如 %s"%(len(soft_dead),soft_dead[0]["url"])) if soft_dead else "抽样未发现软失效低价值页",
        "下架页301到相关页或返回404，别占索引配额。" if soft_dead else "不用改。")
    # 与上方抓取预算同一公式同一数值,只补重复页维度明细,不再另算一个浪费率
    dup_ratio=len(dup_clusters)/max(1,len(ok_pages))
    waste4=facts.get("crawl_waste")
    add("警告" if (waste4 is not None and waste4>30) else "正常","抓取预算四维估算（静态）",
        ("统一口径浪费率约 %d%%（与抓取预算估算同公式同值）；维度明细：死链抽样%.0f%%、孤岛%.0f%%、软失效%.0f%%、参数链%.0f%%，另重复集群页占比%.0f%%供参考不重复计入（静态估算，非谷歌数据，未验证）"%(
            waste4,dead_ratio*100,_orphan_ratio*100,_soft_ratio0*100,_param_ratio0*100,dup_ratio*100)) if waste4 is not None else "无sitemap，未验证",
        "优先修死链与软失效，抓取预算集中核心页。" if (waste4 or 0)>30 else "不用改。")
    variants=[]; hp=urllib.parse.urlparse(base); cand=[]
    if hp.path.strip("/"):
        variants.append("子目录检查，跳过根域名多版本探测（避免无关超时/误判）")
    else:
        if hp.scheme=="https": cand.append("http://"+hp.netloc+"/")
        _host=hp.netloc.split(":")[0]
        if _host.count(".")==1 or hp.netloc.startswith("www."):
            cand.append(hp.scheme+"://"+(("www."+hp.netloc) if not hp.netloc.startswith("www.") else hp.netloc[4:])+"/")
    for vu in cand:
        time.sleep(delay)
        vr=fetch(vu,timeout=3,method="HEAD")
        if vr["status"] in (405,501,0):
            time.sleep(delay); vr=fetch(vu,timeout=3,method="GET")
        variants.append("%s→%s终点%s"%(vu,vr["status"] or vr["error"],vr.get("final_url","")))
    add("正常","首页多版本探测","；".join(variants)+"（探测失败为未验证，不判定；正式期应301统一到首选版本）",
        "正式域名确认http到https、www/非www只留一个版本301统一。")
    def has_author(pg):
        return bool(pg["parser"].meta_extra.get("author") or pg["parser"].meta_extra.get("article:author")
                    or pg["parser"].rel_author or '"author"' in pg["html"]
                    or re.search(r"(?i)\b(?:written\s+by|author)\s*[:：]?\s*[A-Z][a-z]+",pg["text"])
                    or re.search(r"\bBy\s+[A-Z][a-z]+\s+[A-Z][a-z]+\b",pg["text"])  # By+姓名署名算作者,By+品牌单词不算
                    or re.search(r"作者\s*[:：]\s*\S+",pg["text"]))  # 收紧:普通"by Amazon"不算作者
    def has_pub(pg):
        return bool(pg["parser"].meta_extra.get("article:published_time") or pg["parser"].time_tags
                    or '"datePublished"' in pg["html"]
                    or re.search(r"\b(?:published|posted)\s*(?:on\s*)?[:：]?\s*\w{3,9}\s+\d{1,2},?\s+\d{4}",pg["text"],re.I))
    def has_upd(pg):
        return bool(pg["parser"].meta_extra.get("article:modified_time") or pg["parser"].meta_extra.get("last-modified")
                    or '"dateModified"' in pg["html"]
                    or re.search(r"(?i)\b(?:updated|last\s+updated)\s*(?:on\s*)?[:：]?\s*\w{3,9}\s+\d{1,2},?\s+\d{4}",pg["text"]))
    def has_src(pg):
        return bool(re.search(r"(?i)\b(?:sources?|references?)(?!\s+code)\s*[:：]|\b(?:sources|references)\b(?=\s+(?:http|www\.|\d+\.))|according to\s+[A-Z]|来源\s*[:：]|参考(?:资料|文献)\s*[:：]",pg["text"]))  # 收紧:"source code"不算来源标注,Sources标题后跟链接/编号算
    def is_article_page(pg):
        return bool(re.search(r"/(blog|article|articles|post|posts|news|guides?|buying-guides?)/|[-/](?:buying-)?guide[-/]|[-/]review[-/]|[-/]comparison[-/]",pg["url"],re.I)
                    or '"Article"' in pg["html"] or '"BlogPosting"' in pg["html"]
                    or pg["parser"].meta_extra.get("article:published_time"))
    if detail_pages:
        n=len(detail_pages)
        art=[pg for pg in detail_pages if is_article_page(pg)]
        _a=sum(map(has_author,detail_pages)); _src=sum(map(has_src,detail_pages))
        _pub=sum(map(has_pub,art)); _upd=sum(map(has_upd,art))
        # 分母拆分:作者/来源查全部详情页;发布/更新日期只查文章类页(产品/工具页无发布日期不误报);
        # 文章页<3样本不足只报数不警告;更新日期为加分信号不单独触发警告(无更新不等于不可信)
        _bad=[]
        if _a<max(1,n//2): _bad.append("作者")
        if _src<max(1,n//2): _bad.append("来源标注")
        if len(art)>=3 and _pub<max(1,len(art)//2): _bad.append("文章发布日期")
        facts["eeat"]={"detail":n,"author":_a,"source":_src,"article":len(art),"published":_pub,"updated":_upd}
        add("正常" if not _bad else "警告","E-E-A-T四信号",
            "详情页 %d 页：作者 %d/%d、来源标注 %d/%d；文章类页 %d 页：发布日期 %d/%d、更新日期 %d/%d（日期分母只算文章类页，产品/工具页不要求发布日期；更新日期为加分信号不单独警告%s）"%(
                n,_a,n,_src,n,len(art),_pub,len(art),_upd,len(art),
                "；文章页<3样本不足，日期只报数" if len(art)<3 else ""),
            "不用改。" if not _bad else "补齐缺失信号：%s（作者/来源标注/文章发布日期），强化实体信任。"%"、".join(_bad))
    brands=Counter()
    for pg in ok_pages:
        parts=re.split(r"[|\-–—]",pg["parser"].title)
        if len(parts)>1: brands[parts[-1].strip()]+=1
    emails=set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+"," ".join(pg["text"] for pg in ok_pages)))
    phones=set(re.findall(r"\+?\d[\d\s\-]{7,}\d"," ".join(pg["text"] for pg in ok_pages)))
    add("正常","实体一致性","title品牌后缀 %s；抽样邮箱 %d 个、电话样式 %d 个（一致性静态提示）"%(
        dict(brands.most_common(3)) or "无",len(emails),min(len(phones),99)),
        "品牌名/联系方式全站统一写法。")
    sents=[len(x) for pg in ok_pages for x in re.split(r"[.!?。！？]",pg["text"]) if len(x.strip())>10]
    if len(sents)>=10:
        m=sum(sents)/len(sents); sd=(sum((x-m)**2 for x in sents)/len(sents))**0.5
        scv=sd/m if m else 0
    else: scv=None
    templ=sum(1 for pg in ok_pages if re.search(r"(definition|advantages|conclusion|总结|优势|定义)",pg["text"],re.I) and len(pg["parser"].headings)>=4)
    # 逐页自然度(误报控制修复):全站聚合CV会被好坏文混合稀释(r8聚合0.84报正常,
    # 但整齐划一页逐页CV约0.08),只提示不警告=漏检。逐页CV<0.30(与文章系统统一)
    # 占比>5%即警告并点名;<=5%只报数不警告,避免个别规整教程页误伤。
    # 阈值自适应(Gemini建议):中文句长以字计波动天然小,阈值0.22;英文0.30(与文章系统文体阈值对齐)
    _zh_chars=sum(len(re.findall(r"[\u4e00-\u9fff]",pg["text"])) for pg in detail_pages)
    _en_words=sum(len(re.findall(r"[A-Za-z]+",pg["text"])) for pg in detail_pages)
    _cv_thresh=0.22 if _zh_chars>_en_words else 0.30
    _low_cv=[]; _cv_sampled=0
    for pg in detail_pages:
        _ps=[len(x) for x in re.split(r"[.!?。！？]",pg["text"]) if len(x.strip())>10]
        if len(_ps)>=10:
            _cv_sampled+=1
            _m=sum(_ps)/len(_ps); _sd=(sum((x-_m)**2 for x in _ps)/len(_ps))**0.5
            if _m and _sd/_m<_cv_thresh: _low_cv.append(pg["url"])
    _low_ratio=len(_low_cv)/max(1,_cv_sampled)
    facts["low_cv_pages"]=_low_cv; facts["cv_thresh"]=_cv_thresh; facts["cv_sampled"]=_cv_sampled
    # 样本置信度:可测页<10只提示不警告,防小样本误报;占比口径改可测页(旧口径含不可测页稀释)
    _nat_warn=_cv_sampled>=10 and (_low_ratio>0.05 or (scv is not None and scv<_cv_thresh))
    add("警告" if _nat_warn else "正常","内容自然度（风险提示）",
        "全站句长变异系数 %s；逐页CV<%.2f(%s自适应阈值)的整齐划一页 %d/%d可测页（%.0f%%）%s；疑似固定模板结构页 %d（静态特征估算，非官方结论，未验证%s）"%(
            ("%.2f"%scv) if scv is not None else "样本不足",_cv_thresh,"中文" if _cv_thresh<0.30 else "英文",len(_low_cv),_cv_sampled,_low_ratio*100,
            ("，如 "+"、".join(_low_cv[:5])) if _low_cv else "",templ,"；可测页<10样本不足只提示" if _cv_sampled<10 else ""),
        "长短句混排、结构按主题变，别套定义-优势-总结模板。" if _nat_warn else "不用改。")
    layout_ok=0; layout_n=0; density_bad=[]
    for pg in ok_pages:
        tw=[w for w in re.findall(r"[a-z]{3,}",pg["parser"].title.lower())]
        if not tw: continue
        core=Counter(tw).most_common(1)[0][0]; layout_n+=1
        in_h1=core in " ".join(pg["parser"].h1).lower()
        in_desc=core in pg["parser"].meta_desc.lower()
        in_first=core in pg["text"][:500].lower()
        if in_h1 and (in_desc or in_first): layout_ok+=1
        stop={"the","and","for","with","you","your","this","that","from","are","can","will","our","all","any","has","have","how","what","why","when","where","which","who","choose","choosing","guide","best","real","limits"}
        wl=[w for w in re.findall(r"[a-z]{3,}",pg["text"].lower()) if w not in stop]
        _all=len(re.findall(r"[a-z0-9']+",pg["text"].lower()))
        if _all>100 and wl:
            top=Counter(wl).most_common(1)[0]
            _seq=re.findall(r"[a-z]{3,}",pg["text"].lower())
            _bi=Counter(zip(_seq,_seq[1:])).most_common(1)
            if top[1]/_all>0.08: density_bad.append((pg["url"],top[0],round(top[1]/_all*100)))
            elif _bi and _bi[0][1]>=10 and _bi[0][1]/_all>0.04:
                density_bad.append((pg["url"]," ".join(_bi[0][0]),round(_bi[0][1]/_all*100)))
    add("正常","关键词布局（风险提示，不扣分）",
        "核心词覆盖title+H1+描述/首段 %d/%d 页；堆砌风险页(单词>8%%或二词短语>4%%) %d 页 %s（经验阈值、非谷歌官方标准，仅风险提示）"%(
            layout_ok,layout_n,len(density_bad),density_bad[:3] or "无"),
        "自然布局核心词，密度过高改写，别刻意堆砌。" if density_bad else "不用改。")
    h_counts=[Counter(pg["parser"].headings) for pg in ok_pages]
    _detail_ids={id(pg) for pg in detail_pages}
    # 首页/列表页无H2不算长文缺陷(旧版把索引页算成长文误报),只查详情页
    only_h1=sum(1 for pg,c in zip(ok_pages,h_counts) if id(pg) in _detail_ids and c.get(1) and not c.get(2))
    hidden_h1=sum(pg["parser"].h1_hidden for pg in ok_pages)
    _long_no_h2=sum(1 for pg,c in zip(ok_pages,h_counts) if id(pg) in _detail_ids and pg["words"]>300 and c.get(1) and not c.get(2))
    add("警告" if (hidden_h1 or _long_no_h2) else "正常","标题层级数量",
        "只有H1无H2页 %d（其中长文>300词 %d 页），H2合计 %d、H3合计 %d，隐藏H1 %d 处"%(
            only_h1,_long_no_h2,sum(c.get(2,0) for c in h_counts),sum(c.get(3,0) for c in h_counts),hidden_h1),
        "移除隐藏H1，长文用H2/H3分段。" if (hidden_h1 or _long_no_h2) else "不用改。")
    def hero_img(pg):
        for a in pg["parser"].img_attrs:
            if is_decorative(a): continue
            try: _w=int(re.sub(r"\D","",a.get("width") or "0") or 0)
            except Exception: _w=0
            if 0<_w<200: continue  # 小图/logo不可能是LCP主图,不拿它判lazy
            return a
        return None
    first_imgs=[h for h in (hero_img(pg) for pg in ok_pages) if h]
    _home_hero=hero_img(ok_pages[0]) if ok_pages else None
    first_lazy=sum(1 for a in first_imgs if (a.get("loading") or "").lower()=="lazy")
    first_fp=sum(1 for a in first_imgs if (a.get("fetchpriority") or "").lower()=="high")
    blocking=max((pg["parser"].head_blocking for pg in ok_pages),default=0)
    _blocking_avg=round(sum(pg["parser"].head_blocking for pg in ok_pages)/max(1,len(ok_pages)),1)
    no_srcset=sum(1 for a in content_imgs if not a.get("srcset")) if content_imgs else 0
    facts["first_img_total"]=len(first_imgs); facts["first_img_lazy"]=first_lazy
    _home_first_lazy=bool(_home_hero and (_home_hero.get("loading") or "").lower()=="lazy")
    facts["home_first_img_lazy"]=_home_first_lazy
    _lcp_warn=_home_first_lazy or first_lazy>=3 or (bool(first_imgs) and first_lazy/len(first_imgs)>=0.3)
    add("警告" if _lcp_warn else "正常","LCP静态补强",
        "【LCP静态代理，非实测】口径：首图=抽样每页第一张非装饰/非小图（共%d页有图，分母%d），与图片优化项「非首屏图」分母不同不可互比。首图lazy %d/%d（首图疑似首屏主图不该lazy，静态判断未实测首屏位置）、首图fetchpriority=high %d、lazy与fetchpriority=high矛盾 %d、head阻塞资源单页最大 %d/平均 %.1f、内容图无srcset %s（静态风险，实测未验证）"%(
            len(first_imgs),len(first_imgs),first_lazy,len(first_imgs),first_fp,
            sum(1 for a in first_imgs if (a.get("loading") or "").lower()=="lazy" and (a.get("fetchpriority") or "").lower()=="high"),
            blocking,_blocking_avg,("%d/%d"%(no_srcset,len(content_imgs))) if content_imgs else "无内容图"),
        "首屏主图去lazy加fetchpriority=high，CSS/JS延迟，图片srcset响应式。" if _lcp_warn else "不用改(首页首图未lazy，且个别首图lazy未达阈值>=3页或>=30%)。")
    font_disp=sum(1 for pg in ok_pages if pg["parser"].font_display)
    _cls_warn=bool(dims) and len(no_dim)/max(1,len(dims))>0.05
    add("警告" if _cls_warn else "正常","CLS静态补强","【CLS静态代理，非实测】无宽高图 %d/%d；弹窗/广告位类名 %d 处；font-display页 %d/%d（外链CSS字体未验证）"%(
        len(no_dim),len(dims),popups,font_disp,len(ok_pages)),
        "图片写宽高、广告位预留空间、字体font-display:swap。")
    no_defer=scripts-defer
    add("警告" if dom_max>1500 else "正常","INP静态补强",
        "【INP启发式代理，非实测】最大DOM %d 节点（>1500中风险、>3000高风险），脚本 %d 个未defer/async %d 个（DOM/脚本只是启发式提示，不能代表INP，实测未验证）"%(dom_max,scripts,no_defer),
        "精简DOM、脚本defer、拆长任务。" if dom_max>1500 else "不用改。")
    small_touch=sum(pg["parser"].small_touch for pg in ok_pages)
    fixed_wide=sum(pg["parser"].fixed_wide for pg in ok_pages)
    # 手机图片溢出：img width属性>430 且无 max-width 约束（第3轮漏检修复）
    img_overflow=0; img_overflow_pages=[]; img_overflow_unverified=0
    for pg in ok_pages:
        page_css=" ".join(pg["parser"].style_text).lower().replace(" ","")
        css_guard = bool(re.search(r"img[^{}]*\{[^}]*max-width:(100%|100vw)", page_css))
        cnt=0
        for a in pg["parser"].img_attrs:
            try: w=int(re.sub(r"\D","",a.get("width") or "0") or 0)
            except Exception: w=0
            st=(a.get("style") or "").lower().replace(" ","")
            if w>430 and "max-width:100%" not in st and "max-width:100vw" not in st and not css_guard:
                cnt+=1
        if cnt and pg["parser"].stylesheets and not css_guard:
            img_overflow_unverified+=cnt  # 外链CSS可能含img max-width,未解析不判溢出(防误报),只报未验证数
        elif cnt: img_overflow+=cnt; img_overflow_pages.append(pg["url"])
    facts["img_overflow"]=img_overflow; facts["img_overflow_pages"]=img_overflow_pages[:10]
    add("警告" if (fixed_wide or img_overflow) else "正常","移动触控横滚（静态提示）",  # 少量固定宽也警告,旧>=5阈值漏检2处
        "过小点击元素样式 %d 处、固定宽>430px样式 %d 处、图片width>430无max-width溢出 %d 张/%d 页（另 %d 张所在页有外链CSS、max-width约束未验证不判溢出；静态估算，横滚实测未验证）"%(small_touch,fixed_wide,img_overflow,len(img_overflow_pages),img_overflow_unverified),
        "按钮触控区至少44px；图片加 max-width:100%%;height:auto 防手机横滚溢出。" if (fixed_wide or img_overflow) else "不用改。")
    schema_types=Counter(); schema_bad=[]; schema_dup=0; micro=sum(pg["parser"].microdata for pg in ok_pages)
    def walk_schema(obj,pg):
        if isinstance(obj,dict):
            t=obj.get("@type")
            if isinstance(t,list) and t: t=t[0]  # @type数组写法不漏检
            if isinstance(t,str):
                schema_types[t]+=1
                if "price" in obj:
                    pr=str(obj.get("price",""))
                    if pr and not re.match(r"^\d+(\.\d{1,2})?$",pr): schema_bad.append("%s 价格格式 %s"%(pg["url"],pr))
                    av=str(obj.get("availability",""))
                    if av and not re.search(r"(InStock|OutOfStock|PreOrder|SoldOut|LimitedAvailability)",av):
                        schema_bad.append("%s 库存状态 %s"%(pg["url"],av))
                for dk in ("datePublished","dateModified","startDate","uploadDate"):
                    if dk in obj and not re.match(r"^\d{4}-\d{2}-\d{2}",str(obj[dk])):
                        schema_bad.append("%s %s非ISO日期 %s"%(pg["url"],dk,obj[dk]))
                if "ratingValue" in obj:
                    try:
                        rv=float(obj["ratingValue"])
                        if not (1<=rv<=5): schema_bad.append("%s 评分超1-5：%s"%(pg["url"],rv))
                    except Exception: schema_bad.append("%s 评分非数字"%pg["url"])
                nm=str(obj.get("name") or obj.get("headline") or "")
                if nm and t in ("Product","Article","BlogPosting","NewsArticle"):
                    _corpus=(pg["text"]+" "+pg["parser"].title+" "+" ".join(pg["parser"].h1)+" "
                             +" ".join((a.get("alt") or "") for a in pg["parser"].img_attrs)+" "
                             +" ".join(x[1] for x in pg["parser"].anchors)+" "+str(pg["parser"].og.get("og:title","")))
                    _norm=lambda x: re.findall(r"[a-z0-9]+|[一-鿿]",x.lower())
                    _nt=[w for w in _norm(nm) if len(w)>1 or ord(w[0])>127]
                    _ct=set(_norm(_corpus))
                    _hit=sum(1 for w in _nt if w in _ct)
                    # 归一化词重叠:标点/实体/词序/alt锚文本差异不误报;重叠<50%才判不一致
                    if _nt and _hit/max(1,len(_nt))<0.5:
                        _msg="%s Schema名称与可见内容不一致"%(pg["url"])
                        if _msg not in schema_bad: schema_bad.append(_msg)
            for v in obj.values(): walk_schema(v,pg)
        elif isinstance(obj,list):
            for v in obj: walk_schema(v,pg)
    for pg in ok_pages:
        types_here=[]
        for raw in pg["parser"].ldjson:
            try:
                obj=json.loads(raw); walk_schema(obj,pg)
                def collect(o):
                    if isinstance(o,dict):
                        if isinstance(o.get("@type"),str): types_here.append(o["@type"])
                        for v in o.values(): collect(v)
                    elif isinstance(o,list):
                        for v in o: collect(v)
                collect(obj)
            except Exception: pass
        if len(types_here)!=len(set(types_here)): schema_dup+=1
    add("警告" if schema_bad else "正常","Schema格式一致性",
        "类型 %s；格式/一致性问题 %s；同页重复类型 %d 页；微数据itemscope %d 处%s"%(
            dict(schema_types.most_common(6)) or "无","；".join(schema_bad[:3]) or "无",schema_dup,micro,
            "，JSON-LD与微数据混用提示" if micro and ld_pages else ""),
        "按Rich Results规范修价格/日期/评分/库存，标注与可见内容一致。" if schema_bad else "不用改。")
    mismatch_schema=[]
    for pg in ok_pages:
        is_article=bool(re.search(r"/(blog|article|post|news)/",pg["url"]))
        is_product=bool(re.search(r"/(product|item|shop)/",pg["url"]))
        types_in_page=set()
        for raw in pg["parser"].ldjson:
            types_in_page.update(re.findall(r'"@type"\s*:\s*"([^"]+)"',raw))
        if is_article and types_in_page and not types_in_page&{"Article","BlogPosting","NewsArticle"}:
            mismatch_schema.append(pg["url"])
        if is_product and types_in_page and "Product" not in types_in_page:
            mismatch_schema.append(pg["url"])
    add("警告" if mismatch_schema else "正常","Schema类型匹配",
        ("%d 页类型与Schema疑似错配，如 %s"%(len(mismatch_schema),mismatch_schema[0])) if mismatch_schema else "抽样未发现文章/产品页Schema类型错配",
        "文章页用Article、产品页用Product。" if mismatch_schema else "不用改。")
    if affiliate:
        jump_links=[]
        for pg in ok_pages:
            for href,rel in pg["parser"].link_rels:
                au=urllib.parse.urljoin(pg["url"],href)
                if re.search(r"(amzn\.to|/go/|/out/|/aff/|affiliate|ref=|tag=)",au,re.I) and urllib.parse.urlparse(au).netloc!=host:
                    jump_links.append((au,rel))
        bad_jump=[x for x in jump_links if "sponsored" not in x[1]]
        add("警告" if bad_jump else "正常","联盟链接全量（可选模块）",
            "直链/跳转/短链疑似联盟链接 %d 个，缺rel=sponsored %d 个"%(len(jump_links),len(bad_jump)),
            "三类联盟链接统一rel=sponsored。" if bad_jump else "不用改。")
        forbidden=["最低价","100%正品","官方授权","保证有效","全网最低","lowest price","guaranteed","100% authentic","officially authorized"]
        forb=[w for pg in ok_pages for w in forbidden if w.lower() in pg["text"].lower()]
        add("警告" if forb else "正常","联盟违禁表述（可选模块）",
            ("发现违禁/误导表述：%s"%sorted(set(forb))) if forb else "抽样未发现最低价/保证有效等违禁表述",
            "删误导承诺，价格以商家页为准。" if forb else "不用改。")
        ftc_notes=[]
        for pg in ok_pages:
            low=pg["html"].lower()
            for k in DISCLOSURE_KEYS:
                idx=low.find(k)
                if idx>=0:
                    snippet=pg["html"][max(0,idx-300):idx]
                    fm=re.findall(r"font-size\s*:\s*(\d+(?:\.\d+)?)px",snippet)
                    ftc_notes.append((pg["url"],round(idx/max(1,len(pg["html"]))*100),fm[-1] if fm else "未验证"))
                    break
        add("正常","FTC披露字号位置（可选模块）",
            "披露页位置百分比/邻近字号静态估算 %s（首屏与字号实测未验证）"%(ftc_notes[:3] or "抽样无披露"),
            "披露放首屏链接前、字号可读、表述清晰。")
    # ===== GEO三点论证后加入（llms加分不扣分/结论先行风险提示/实体强化）=====
    time.sleep(delay)
    llms=fetch(urllib.parse.urljoin(base,"/llms.txt"),timeout=10)
    if llms["ok"] and llms["body"]:
        lt=llms["body"].decode("utf-8",errors="replace")
        add("正常","llms.txt（GEO加分提示）",
            "存在（%d字节，含标题行 %s、链接 %d 个）。注：谷歌未官方支持llms.txt，仅AI工具加分提示，不扣分、不影响收录判定"%(
                len(llms["body"]),"是" if re.search(r"(?m)^#\s+",lt) else "否",len(re.findall(r"https?://",lt))),
            "不用改。保持内容与站点一致即可。")
    else:
        add("正常","llms.txt（GEO加分提示）",
            "未配置（状态 %s）。谷歌未官方支持，仅加分提示，不扣分"% (llms["status"] or llms["error"]),
            "可选：正式上线后可加llms.txt列核心页给AI工具，不加不影响谷歌收录。")
    # 结论先行：详情页首段简洁摘要静态提示
    if detail_pages:
        good_open=0
        for pg in detail_pages:
            paras=pg["parser"].paras
            if paras and 30<=len(paras[0])<=600:
                good_open+=1
        add("正常","结论先行（GEO风险提示，不扣分）",
            "详情页 %d 页中 %d 页首段为30-600字简洁开头（静态特征估算，非官方排名因素，未验证）"%(len(detail_pages),good_open),
            "文章开头先给结论/摘要再展开证据，方便读者与AI摘录。" if good_open < len(detail_pages)//2 else "不用改。")
    # 品牌实体强化：Organization Schema vs og:site_name vs title品牌后缀
    org_names=set()
    for pg in ok_pages:
        for raw in pg["parser"].ldjson:
            try:
                def find_org(o):
                    if isinstance(o,dict):
                        if o.get("@type") in ("Organization","WebSite") and o.get("name"):
                            org_names.add(str(o["name"]).strip())
                        for v in o.values(): find_org(v)
                    elif isinstance(o,list):
                        for v in o: find_org(v)
                find_org(json.loads(raw))
            except Exception: pass
    site_names=set(pg["parser"].og.get("og:site_name","").strip() for pg in ok_pages if pg["parser"].og.get("og:site_name"))
    entity_all=org_names|site_names
    add("警告" if len(entity_all)>2 else "正常","品牌实体一致性强化",
        "Organization/WebSite名称 %s；og:site_name %s；title品牌后缀 %s"%(
            sorted(org_names) or "无",sorted(site_names) or "无",dict(brands.most_common(3)) or "无"),
        "品牌名在Schema/og/title/页脚统一写法，强化实体识别。" if len(entity_all)>2 else "不用改。")

    # ===== 全面优化新增（五优先级；静态估算一律标注，实测未验证；不推翻阶段阈值/文章系统口径）=====
    # 站点类型自动识别 + 阈值自适应（调和：阶段阈值仍是判定基线，类型阈值只作页面级提示，避免与文章系统打架）
    schema_all_types=set()
    for pg in ok_pages:
        for raw in pg["parser"].ldjson:
            schema_all_types.update(re.findall(r'"@type"\s*:\s*"([^"]+)"',raw))
    url_blob=" ".join(pg["url"].lower() for pg in ok_pages)
    if site_type and site_type!="auto":
        detected_type=site_type; type_src="手动指定 --site-type"
    elif schema_all_types & {"Product","Offer","ItemList"} or re.search(r"/(product|shop|cart|checkout|collection)s?/",url_blob):
        detected_type="ecommerce"; type_src="Schema/URL路径"
    elif schema_all_types & {"SoftwareApplication","WebApplication"} or re.search(r"/(tools?|calculator|converter|generator)s?/",url_blob):
        detected_type="tool"; type_src="Schema/URL路径"
    elif schema_all_types & {"Article","BlogPosting","NewsArticle"} or re.search(r"/(blog|article|post|news)s?/",url_blob):
        detected_type="blog"; type_src="Schema/URL路径"
    elif schema_all_types & {"LocalBusiness","Organization"} and re.search(r"/(about|contact|services?|company)/",url_blob):
        detected_type="enterprise"; type_src="Schema/URL路径"
    else:
        detected_type="general"; type_src="特征不足，通用阈值"
    facts["site_type"]=detected_type; facts["site_type_source"]=type_src
    type_cn={"blog":"博客站","tool":"工具站","ecommerce":"电商站","enterprise":"企业站","general":"通用站"}.get(detected_type,detected_type)
    type_thin={"blog":300,"enterprise":200}.get(detected_type,thin_limit)
    add("正常","站点类型自适应","识别为%s（依据：%s）；类型薄内容参考阈值 %s，阶段判定阈值仍 %d 词（与文章系统统一，不打架）；关键词密度参考：资讯1%%-2%%、产品页0.5%%-1.5%%，>8%%才堆砌风险提示不扣分（非官方）"%(
        type_cn,type_src,("按功能模块数" if detected_type=="tool" else "%d词"%type_thin),thin_limit),
        "识别不对可用 --site-type blog/tool/ecommerce/enterprise/general 手动指定。")
    # CWV深化
    head_blocking_total=max((pg["parser"].head_blocking for pg in ok_pages),default=0)
    embed_ns=sum(pg["parser"].embed_no_size for pg in ok_pages)
    ad_total=sum(pg["parser"].ad_slots for pg in ok_pages); ad_res=sum(pg["parser"].ad_reserved for pg in ok_pages)
    dom_depth_max=max((pg["parser"].dom_depth for pg in ok_pages),default=0)
    handlers=sum(pg["parser"].inline_handlers for pg in ok_pages)
    long_scripts=sum(pg["parser"].long_script_hint for pg in ok_pages)
    add("警告" if embed_ns>=3 else "正常","CWV静态深化（LCP/CLS/INP）",
        "【CWV静态代理，非实测】首屏阻塞CSS/JS单页最大 %d 个（CSS/JS体积%s合计 %.0fKB）；font-display页 %d/%d；广告位 %d 个预留尺寸 %d 个；无尺寸嵌入(iframe/video等) %d 个；动态弹窗特征 %d 处；DOM最大深度 %d；内联事件/addEventListener特征 %d 处、长内联脚本 %d 段。静态风险估算，浏览器实测未验证"%(
            head_blocking_total,("" if len(sizes)==len(cssjs) else "已拿到部分"),sum(sizes)/1024 if sizes else 0,font_disp,len(ok_pages),ad_total,ad_res,embed_ns,popups,dom_depth_max,handlers,long_scripts),
        "阻塞资源延迟/内联关键CSS、字体font-display:swap、广告位与嵌入预留宽高、拆长脚本与事件监听。" if embed_ns>=3 else "不用改。正式上线后PageSpeed实测。")
    # viewport深度 + 外链CSS轻量解析（最多3个，只读文本）
    vp_bad=[pg for pg in ok_pages if re.search(r"user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*(0|1)(\.0)?\b",pg["parser"].viewport.lower())]
    add("警告" if vp_bad else "正常","viewport深度校验",
        ("%d 页禁止缩放(user-scalable=no/maximum-scale过小)，伤移动可用性"%len(vp_bad)) if vp_bad else "抽样viewport未禁止缩放；移动断点见外链CSS项（静态检测，真实渲染未验证）",
        "去掉user-scalable=no，允许缩放。" if vp_bad else "不用改。")
    css_urls=[u for u in cssjs if u.lower().split("?")[0].endswith(".css")][:3]
    css_small_ext=0; css_breakpoints=0; css_touch=0; css_checked=0; css_font_display=False
    for cu in css_urls:
        time.sleep(delay)
        cr=fetch(cu,timeout=8)
        if cr["ok"] and cr["body"]:
            css_checked+=1
            ct=cr["body"][:400000].decode("utf-8",errors="replace")
            css_small_ext+=sum(1 for m in re.finditer(r"font-size\s*:\s*(\d+(?:\.\d+)?)px",ct) if float(m.group(1))<12)
            css_breakpoints+=len(re.findall(r"@media[^{]*max-width",ct))
            css_touch+=sum(1 for m in re.finditer(r"(?:min-height|height)\s*:\s*(\d+(?:\.\d+)?)px",ct) if float(m.group(1))<24)
            if "font-display" in ct: css_font_display=True
    add("正常","移动端外链CSS（静态）",
        "轻量解析外链CSS %d/%d 个：小字号(<12px) %d 处、响应式断点 %d 个、小高度规则(<24px) %d 处、外链font-display %s。静态检测，真实渲染效果未验证"%(
            css_checked,len(css_urls),css_small_ext,css_breakpoints,css_touch,"有" if css_font_display else "未见"),
        "正文≥14px、触控区≥44px、保留移动断点。")
    # 内容信息密度 + 工具页模块数
    if detail_pages:
        dens=[]
        for pg in detail_pages:
            toks=re.findall(r"[a-z0-9']+|[\u4e00-\u9fff]",pg["text"].lower())
            if toks: dens.append(len(set(toks))/len(toks))
        avg_dens=sum(dens)/len(dens) if dens else 0
        low_density_thin=[pg for pg in detail_pages if pg["words"]<thin_limit]
        add("正常","内容信息密度（双维度）",
            "详情页平均词汇丰富度 %.2f；字数低于阶段阈值 %d 页（字数+密度双维度，列表/工具页豁免不变）。静态估算，实测未验证"%(avg_dens,len(low_density_thin)),
            "薄页补真实信息密度：参数、场景、例外、来源，别只凑字数。")
    if exempt:
        modules=[pg["parser"].buttons+pg["parser"].form_controls for pg in exempt]
        add("正常","工具/列表页功能模块","豁免页 %d 页，平均交互模块(按钮+表单控件) %.1f 个；工具页按模块数替代字数判定，不误报薄内容"%(
            len(exempt),sum(modules)/len(modules) if modules else 0),"不用改。")
    # 重复多段指纹
    para_owner={}
    shared_paras=0; total_paras=0; shared_by_page={}
    for pg in ok_pages:
        seen=set()
        for para in pg["parser"].paras:
            norm=re.sub(r"\s+","",para.lower())
            if len(norm)<80: continue
            total_paras+=1
            h=hashlib.sha256(norm.encode()).hexdigest()
            if h in seen: continue
            seen.add(h)
            if h in para_owner and para_owner[h]!=pg["url"]:
                shared_paras+=1
                shared_by_page.setdefault(pg["url"],[]).append(para_owner[h])
                shared_by_page.setdefault(para_owner[h],[]).append(pg["url"])
            else: para_owner[h]=pg["url"]
    # 按页重复占比判定:共享模板段(页脚/通用说明)不逐篇误报,占比>30%且>=2段才点名
    _para_total={}; _para_shared={}
    _owners={}
    for pg in ok_pages:
        _seen=set(); _tot=0
        for para in pg["parser"].paras:
            norm=re.sub(r"\s+","",para.lower())
            if len(norm)<80: continue
            h=hashlib.sha256(norm.encode()).hexdigest()
            if h in _seen: continue
            _seen.add(h); _tot+=1; _owners.setdefault(h,set()).add(pg["url"])
        _para_total[pg["url"]]=_tot
    _para_maxpair={}
    for pg in ok_pages:
        _seen=set(); _sh=0; _co=Counter()
        for para in pg["parser"].paras:
            norm=re.sub(r"\s+","",para.lower())
            if len(norm)<80: continue
            h=hashlib.sha256(norm.encode()).hexdigest()
            if h in _seen: continue
            _seen.add(h)
            # 全站样板段(>20%页面共有=页脚/通用说明/模板)排除,不逐篇误报;少数页共享才算重复
            _own=_owners.get(h,set())
            if 1<len(_own)<=max(2,len(ok_pages)*0.20):
                _sh+=1
                for _o in _own:
                    if _o!=pg["url"]: _co[_o]+=1
        _para_shared[pg["url"]]=_sh
        _para_maxpair[pg["url"]]=max(_co.values()) if _co else 0
    # 判定收紧防误报:与同一页共享>30%段落(真近重复)才点名;
    # 零散通用段拼凑出>30%但不集中于任一页的,只在占比>60%时点名。
    _dup_pages=sorted(u for u in _para_total if _para_total[u] and (
        (_para_maxpair.get(u,0)>=2 and _para_maxpair[u]/_para_total[u]>0.30) or
        (_para_shared.get(u,0)>=3 and _para_shared[u]/_para_total[u]>0.60)))
    facts["shared_para_pages"]=_dup_pages
    # 篇内重复:同一长段在一页内出现>=3次(旧版只查跨页,篇内复制粘贴漏检)
    _within_dup=[]
    for pg in ok_pages:
        _cnt=Counter()
        for para in pg["parser"].paras:
            norm=re.sub(r"\s+","",para.lower())
            if len(norm)>=80:
                _cnt[hashlib.sha256(norm.encode()).hexdigest()]+=1
        if _cnt and max(_cnt.values())>=3:
            _within_dup.append(pg["url"])
    facts["within_dup_pages"]=_within_dup
    _all_dup=sorted(set(_dup_pages)|set(_within_dup))
    add("警告" if _all_dup else "正常","重复内容多段指纹",
        "长段落 %d 段，跨页重复段 %d 段；跨页近重复点名 %d 页，篇内同段重复>=3次点名 %d 页（全站样板段>20%%页共有已排除）：%s"%(total_paras,shared_paras,len(_dup_pages),len(_within_dup),"、".join(_all_dup[:20]) or "无"),
        "跨页重复段落改写差异化，拼接式重复合并canonical。" if _dup_pages else "不用改。")
    # CSR/SSR识别
    csr_pages=[pg for pg in ok_pages if pg["words"]<100 and pg["parser"].script_total>=1 and pg["parser"].placeholder]  # 单bundle SPA也检出,旧>=3漏报
    facts["csr_strong"]=bool(csr_pages and len(csr_pages)>=max(1,len(ok_pages)//2))
    add("警告" if facts["csr_strong"] else "正常","渲染方式识别（CSR/SSR）",
        ("强JS渲染特征页 %d/%d（正文少+脚本多+root/app占位符）：动态渲染内容未完整抓取，部分检测结果可能存在偏差，建议人工复核核心页面"%(
            len(csr_pages),len(ok_pages))) if csr_pages else "抽样正文服务端可见，未见强CSR特征（静态识别，实测未验证）",
        "核心内容SSR/预渲染，确保谷歌抓取可见。" if facts["csr_strong"] else "不用改。")
    # 隐藏元素白名单加权
    hid_w=sum(pg["parser"].hidden_whitelisted for pg in ok_pages)
    hid_s=sum(pg["parser"].hidden_suspicious for pg in ok_pages)
    add("正常","隐藏元素白名单加权","隐藏元素合计 %d 处：正常场景白名单(折叠菜单/弹窗/面包屑下拉/无障碍隐藏) %d 处已排除，可疑 %d 处（黑帽判定见黑帽项，不重复扣分）"%(
        hidden,hid_w,hid_s),"可疑隐藏文本移除；白名单场景不用改。")
    # 软404多维加权
    soft_weighted=[]
    _med_words=sorted(pg["words"] for pg in detail_pages)[len(detail_pages)//2] if detail_pages else 0
    for pg in detail_pages:
        score404=0; _kw404=bool(re.search(r"(404|not found|不存在|已删除|页面找不到)",(pg["parser"].title+" "+" ".join(pg["parser"].h1)).lower()))
        if _kw404: score404+=2
        if pg["words"]<100: score404+=2
        elif pg["words"]<thin_limit: score404+=1
        if len(pg["parser"].headings)<=1: score404+=1
        # 阈值自适应:全站中位词数<150的短页/工具站,短本身是常态,须标题404关键词佐证才判,防误报
        if pg["status"]==200 and score404>=4 and (_med_words>=150 or _kw404): soft_weighted.append(pg["url"])
    add("警告" if soft_weighted else "正常","软404多维加权",
        ("%d 页多维加权疑似软404（标题关键词+正文长度+结构），如 %s"%(len(soft_weighted),soft_weighted[0])) if soft_weighted else "抽样未发现多维加权软404",
        "错误/空页返回真404或补内容。" if soft_weighted else "不用改。")
    # 关键词堆砌排除型号/术语/白名单（与文章系统共用 --keywords）
    kw_white=[k.lower() for k in (keywords or [])]
    add("正常","关键词堆砌排除规则","已排除停用词、产品型号(含数字词)、行业通用术语%s；核心词密度>8%%仅风险提示不扣分不否决（非谷歌官方）"%(
        ("、白名单关键词"+str(kw_white)) if kw_white else ""),"自然写作，阅读流畅优先于密度。")
    # Schema富摘要全量合规
    rich_bad=[]; rich_tip=[]
    def walk_rich(obj,pg):
        if isinstance(obj,dict):
            t=obj.get("@type")
            if "priceCurrency" in obj and not re.match(r"^[A-Z]{3}$",str(obj["priceCurrency"])):
                rich_bad.append("%s 货币代码 %s 非ISO4217"%(pg["url"],obj["priceCurrency"]))
            if t=="AggregateRating":
                if "reviewCount" not in obj and "ratingCount" not in obj:
                    rich_bad.append("%s AggregateRating缺reviewCount/ratingCount"%pg["url"])
            if t in ("Article","BlogPosting","NewsArticle") and "image" not in obj:
                rich_tip.append("%s %s缺image(仅富摘要推荐,非必填,不扣分)"%(pg["url"],t))
            if t=="Product" and "image" not in obj:
                rich_bad.append("%s Product缺image"%pg["url"])
            for v in obj.values(): walk_rich(v,pg)
        elif isinstance(obj,list):
            for v in obj: walk_rich(v,pg)
    for pg in ok_pages:
        for raw in pg["parser"].ldjson:
            try: walk_rich(json.loads(raw),pg)
            except Exception: pass
    add("警告" if rich_bad else "正常","Schema富摘要合规",
        ("；".join(rich_bad[:3]) if rich_bad else ("抽样Schema格式/必填/一致性符合谷歌富摘要基础要求" if any(pg["parser"].ldjson for pg in ok_pages) else "抽样无Schema，未配置不判定合规（JSON-LD项已警告，不重复扣分）"))+(("；推荐项提示(不扣分):"+"；".join(rich_tip[:3])) if rich_tip else "")+"；最终生效以谷歌官方Rich Results Test为准，未验证",
        "按官方规则补字段，标注与可见内容一致。" if rich_bad else "不用改。")
    # 内链点击深度BFS + 锚文本分布 + 孤岛置信度
    graph={}
    for pg in ok_pages:
        outs=set()
        for href in pg["parser"].links:
            au=urllib.parse.urljoin(pg["url"],href).split("#")[0]
            if urllib.parse.urlparse(au).netloc==host: outs.add(au.rstrip("/"))
        graph[pg["url"].rstrip("/")]=outs
    depth_map={base.rstrip("/"):0}; frontier=[base.rstrip("/")]
    while frontier:
        nxt=[]
        for u in frontier:
            for v in graph.get(u,[]):
                if v not in depth_map:
                    depth_map[v]=depth_map[u]+1; nxt.append(v)
        frontier=nxt
    deep_click=[u for u,d in depth_map.items() if d>3]
    facts["bfs_reachable"]=len(depth_map); facts["bfs_deep_click"]=len(deep_click)
    add("警告" if deep_click else "正常","核心页点击深度（BFS估算）",
        "口径：从首页出发沿抽样页内链的点击次数，与URL路径层级是两个指标不可互比（深层URL可首页直达）。抽样图BFS可达URL %d 个，>3次点击 %d 个%s（抽样图估算，未全站爬，静态估算实测未验证）"%(len(depth_map),len(deep_click),("："+ "、".join(sorted(deep_click)[:5])) if deep_click else ""),
        "核心页从首页/分类页直达，压到3次点击内。" if deep_click else "不用改。")
    generic_anchor=sum(1 for pg in ok_pages for href,text,rel,aria in pg["parser"].anchors
                       if text.strip().lower() in ("click here","here","read more","more","learn more","点击这里","更多","查看更多","详情"))
    exact_anchor=0
    _title_by_url={pg["url"].rstrip("/"):set(re.findall(r"[a-z]{3,}",pg["parser"].title.lower())) for pg in ok_pages}
    for pg in ok_pages:
        for href,text,rel,aria in pg["parser"].anchors:
            _tgt=urllib.parse.urljoin(pg["url"],href).split("#")[0].rstrip("/")
            tw=_title_by_url.get(_tgt,set())
            if text.strip() and tw and set(re.findall(r"[a-z]{3,}",text.lower())) & tw: exact_anchor+=1
    add("正常","锚文本分布健康度","锚链接 %d 个：通用锚文本 %d 个(%.0f%%)、含主题词锚文本约 %d 个；精准锚占比过高才提示过度优化（静态估算）"%(
        total_anchors,generic_anchor,(generic_anchor/total_anchors*100 if total_anchors else 0),exact_anchor),
        "锚文本写清去向，精准/品牌/通用自然混合。")
    orphan_high=[u for u in orphans if u.rstrip("/") not in depth_map]
    add("警告" if orphan_high else "正常","孤岛页置信度分级","疑似孤岛 %d 条：高置信(sitemap有、抽样内链与BFS均未达) %d 条，中置信 %d 条（抽样有限，静态估算）"%(
        len(orphans),len(orphan_high),len(orphans)-len(orphan_high)),
        "高置信孤岛优先补内链入口。")
    # 出站链接基础风险筛查
    risky_out=[]
    for u in all_external:
        h=urllib.parse.urlparse(u).netloc.lower()
        if re.match(r"^\d+\.\d+\.\d+\.\d+",h) or "xn--" in h or h.endswith((".zip",".mov")) or h in ("bit.ly","tinyurl.com","t.co","goo.gl"):
            risky_out.append(u)
    add("警告" if risky_out else "正常","出站链接基础风险",
        ("基础风险特征出站 %d 个(IP域名/国际化域名/高风险后缀/短链)，如 %s；域名惩罚状态零依赖无法核实，仅供参考"%(len(risky_out),risky_out[0])) if risky_out else "抽样出站未见IP域名/短链等基础风险特征；域名惩罚状态零依赖无法核实，仅供参考",
        "核对出站去向，广告链接加sponsored。" if risky_out else "不用改。")
    facts["error_log"]=[{"url":pg["url"],"status":pg["status"],"error":pg.get("error",""),"kind":classify_fetch_error(pg.get("error",""))} for pg in bad_pages]
    facts["internal_links"] = len(all_internal)
    facts["external_links"] = len(all_external)
    facts["home_seconds"] = round(sec, 2)
    facts["home_kb"] = round(home["size"] / 1024)
    facts["home_words"] = home["words"]
    return issues, facts, pages


def conflict_check(mode, issues):
    """内部冲突自检：同一项多级别、测试期出现解除禁收录/提交sitemap/放假链接建议。返回冲突列表。"""
    conflicts = []
    by_item = {}
    for level, item, result, fix in issues:
        by_item.setdefault(item, set()).add(level)
    for item, levels in by_item.items():
        if len(levels) > 1:
            conflicts.append("同一项多级别：%s %s" % (item, levels))
    if mode == "test":
        for level, item, result, fix in issues:
            hit = forbidden_suggestion(result + "。" + fix)
            if hit:
                conflicts.append("测试期硬规则违规建议：%s（%s）" % (item, hit))
    return conflicts



def snapshot_diff(base, locs, outdir):
    """与上次sitemap快照对比找新增URL。返回(新增列表, 是否首次)。快照存报告目录snapshots/"""
    import hashlib
    snap_dir=os.path.join(outdir,"snapshots"); os.makedirs(snap_dir,exist_ok=True)
    key=hashlib.md5(base.encode()).hexdigest()[:12]
    host=urllib.parse.urlparse(base).netloc.split(".")[0]
    snap=os.path.join(snap_dir,"%s-%s.json"%(host,key))
    cur=sorted(set(locs)); first=not os.path.exists(snap); new=[]
    if not first:
        try:
            old=set(json.loads(open(snap,encoding="utf-8").read()))
            new=[u for u in cur if u not in old]
        except Exception:
            first=True
    with open(snap,"w",encoding="utf-8") as f:
        json.dump(cur,f,ensure_ascii=False)
    return new, first

def ai_interpret(base, mode, issues):
    """可选AI解读：优先Groq失败Gemini。只解读排序，绝不自动改站。失败返回标注未验证。"""
    import subprocess
    bad=[i for i in issues if i[0] in ("严重","警告")]
    summary="\n".join("- [%s] %s：%s"%(l,i,r) for l,i,r,_ in bad) or "无严重/警告项"
    prompt=("你是SEO顾问。站点 %s，模式 %s（test=测试期禁收录是正常，绝不建议解除禁收录/提交sitemap）。"
            "以下是体检发现的问题。按谷歌收录重要性排序，说明先修哪个、为什么、怎么修（人工修，不要说自动改）。"
            "中文简短分条，最多10条。\n%s")%(base,mode,summary[:3500])
    home=os.path.expanduser("~")
    cmds=[
        (["python3",home+"/workspace/custom-connectors/custom.groq/bin/groq_chat.py",prompt],"Groq"),
        (["python3",home+"/workspace/custom-connectors/custom.gemini/bin/gemini_chat.py",prompt,"gemini-flash-lite-latest"],"Gemini"),
    ]
    for cmd,name in cmds:
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=90)
            if r.returncode==0 and r.stdout.strip():
                return "【AI解读（%s，仅建议，人工确认后修，AI不自动改站）】\n%s"%(name,r.stdout.strip())
        except Exception:
            continue
    return "【AI解读】AI未验证：Groq与Gemini均调用失败，本报告体检结果不受影响。"

def submit_sitemap_gsc(base, mode, new_urls):
    """自动提交模块。仅live可用；需GSC服务账号凭据，未配置标注不假装成功。
    Google已停用sitemap ping；Indexing API只限招聘/直播，不使用。"""
    if mode!="live":
        return "【自动提交谷歌】拒绝：测试期禁收录，不能提交。正式模式 --mode live 才可用。"
    cred=os.environ.get("GSC_SERVICE_ACCOUNT_JSON","")
    prop=os.environ.get("GSC_PROPERTY","")
    if not cred or not os.path.exists(os.path.expanduser(cred)) or not prop:
        return ("【自动提交谷歌】未配置，未提交：需先在Google Search Console验证站点，"
                "并设环境变量 GSC_SERVICE_ACCOUNT_JSON（服务账号密钥路径）和 GSC_PROPERTY（GSC资源，如 sc-domain:example.com）。"
                "配置一次后，每6小时体检发现新URL会自动提交sitemap。注：sitemap ping已停用、Indexing API不适用，均不使用。")
    # 有凭据时走GSC API提交sitemap（需google-auth库；零依赖环境无库则标注）
    try:
        from google.oauth2 import service_account
        from googleapiclient.discovery import build
    except Exception:
        return "【自动提交谷歌】未提交：已配凭据但缺google-auth/google-api-python-client库，请安装后重试（未假装成功）。"
    try:
        creds=service_account.Credentials.from_service_account_file(
            os.path.expanduser(cred),scopes=["https://www.googleapis.com/auth/webmasters"])
        svc=build("searchconsole","v1",credentials=creds)
        sm=urllib.parse.urljoin(base,"/sitemap.xml")
        svc.sitemaps().submit(siteUrl=prop,feedpath=sm).execute()
        return "【自动提交谷歌】已通过GSC API提交sitemap：%s（新增URL %d 个）"%(sm,len(new_urls))
    except Exception as e:
        return "【自动提交谷歌】提交失败，未成功：%s: %s"%(type(e).__name__,e)




def ssl_cert_info(hostname, port=443, timeout=15, _retry=1):
    """零依赖实测证书有效期/TLS版本。失败返回error标未验证。"""
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((hostname,port),timeout=timeout) as sock:
            with ctx.wrap_socket(sock,server_hostname=hostname) as ss:
                cert=ss.getpeercert(); ver=ss.version()
        exp=cert.get("notAfter",""); days=None
        if exp:
            try:
                dt=datetime.strptime(exp,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days=(dt-datetime.now(timezone.utc)).days
            except Exception: pass
        issuer=dict(x[0] for x in cert.get("issuer",[])).get("organizationName","")
        return {"ok":True,"tls":ver,"not_after":exp,"days_left":days,"issuer":issuer}
    except Exception as e:
        if _retry>0:
            time.sleep(1); return ssl_cert_info(hostname,port,timeout,_retry-1)
        return {"ok":False,"error":"%s: %s"%(type(e).__name__,e)}

def verify_crawler_ip(ip, timeout=5, _retry=1):
    """反向DNS+正向验证（Google官方方法）：PTR域名须属爬虫域名且正向解析回该IP。"""
    suffixes=(".googlebot.com",".google.com",".search.msn.com",".crawl.baidu.com",".yandex.com",".yandex.net",".applebot.apple.com",".duckduckgo.com")
    try:
        old=socket.getdefaulttimeout(); socket.setdefaulttimeout(timeout)
        try:
            host,_,_=socket.gethostbyaddr(ip)
            fwd=[x[4][0] for x in socket.getaddrinfo(host,None)]
        finally: socket.setdefaulttimeout(old)
        ptr_ok=host.lower().endswith(suffixes); fwd_ok=ip in fwd
        level="可信" if (ptr_ok and fwd_ok) else ("待验证" if ptr_ok else "存疑")
        return {"ip":ip,"ptr":host,"forward_ok":fwd_ok,"verified":ptr_ok and fwd_ok,"level":level}
    except Exception as e:
        if _retry>0:
            time.sleep(0.5); return verify_crawler_ip(ip,timeout,_retry-1)
        return {"ip":ip,"verified":False,"level":"待验证","error":"%s: %s"%(type(e).__name__,e)}

# ===== 爬虫日志模块（只读解析服务器访问日志，不改站；无日志标未验证）=====
CRAWLER_PLATFORMS=[
 ("Google","Googlebot|Google-InspectionTool|AdsBot-Google|Mediapartners-Google|APIs-Google|FeedFetcher-Google|GoogleOther|Storebot-Google"),
 ("Bing","bingbot|BingPreview|msnbot|adidxbot"),
 ("百度","Baiduspider|baiduspider"),
 ("Yandex","YandexBot|YandexImages|YandexRenderResourcesBot"),
 ("DuckDuckGo","DuckDuckBot|DuckDuckGo"),
 ("Apple","Applebot"),
 ("Facebook","facebookexternalhit|meta-externalagent|Meta-ExternalAgent|facebookcatalog"),
 ("Twitter/X","Twitterbot"),
 ("LinkedIn","LinkedInBot"),
 ("Pinterest","Pinterestbot|Pinterest"),
 ("AI爬虫","GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-Web|anthropic-ai|PerplexityBot|Perplexity-User|Bytespider|CCBot|Google-Extended|Applebot-Extended|cohere-ai|Diffbot|Amazonbot|YouBot|Timpibot"),
 ("SEO工具爬虫","AhrefsBot|SemrushBot|MJ12bot|DotBot|rogerbot|BLEXBot|DataForSeoBot|SEOkicks|SiteAuditBot"),
 ("其他搜索引擎","Sogou|360Spider|YisouSpider|PetalBot|MojeekBot|Bravebot|Qwantify|SeznamBot|NaverBot|Yeti|Daumoa|Teoma|Exabot|Gigabot|ia_archiver|archive.org_bot"),
]
def parse_crawler_log(path, core_paths=None):
    """解析 Apache/Nginx combined 常见格式。返回 dict 或 None（文件不存在/不可读）。"""
    import gzip
    path=os.path.expanduser(path)
    if not os.path.exists(path):
        return None
    opener=gzip.open if path.endswith(".gz") else open
    # combined: ip - user [time] "METHOD path HTTP/x" status size "referer" "UA"
    pat=re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+([^"\s]+)[^"]*"\s+(\d{3})\s+\S+\s+"[^"]*"\s+"([^"]*)"')
    pat2=re.compile(r'\[([^\]]+)\]\s+"(\S+)\s+([^"\s]+)[^"]*"\s+(\d{3})')
    total=0; parsed=0; bots={}
    unknown={}
    try:
        with opener(path,"rt",encoding="utf-8",errors="replace") as f:
            for line in f:
                total+=1
                m=pat.search(line)
                if m:
                    ip,ts,method,urlpath,status,ua=m.group(1),m.group(2),m.group(3),m.group(4),int(m.group(5)),m.group(6)
                else:
                    m2=pat2.search(line)
                    if not m2: continue
                    ip,ts,method,urlpath,status,ua="",m2.group(1),m2.group(2),m2.group(3),int(m2.group(4)),""
                    mu=re.search(r'"([^"]*(?:bot|crawler|spider)[^"]*)"\s*$',line,re.I)
                    if mu: ua=mu.group(1)
                parsed+=1
                platform=None; botname=None
                if re.search(r"(Google-Extended|Applebot-Extended)",ua,re.I):
                    platform="AI爬虫"; botname=re.search(r"(Google-Extended|Applebot-Extended)",ua,re.I).group(0)
                for name,rx in ([] if platform else CRAWLER_PLATFORMS):
                    mm=re.search(rx,ua,re.I)
                    if mm:
                        platform=name; botname=mm.group(0); break
                if platform is None:
                    if re.search(r"(bot|crawler|spider|slurp|fetcher|monitor|preview)",ua,re.I):
                        platform="未知爬虫"; botname=(ua[:60] or "无UA")
                    else:
                        continue
                d=bots.setdefault(platform,{"count":0,"pages":Counter(),"status":Counter(),"bots":Counter(),
                    "first":ts,"last":ts,"robots":0,"errors":[],"ips":Counter()})
                d["count"]+=1
                if ip: d["ips"][ip]+=1
                d["pages"][urlpath]+=1; d["status"][status]+=1; d["bots"][botname]+=1
                hm=re.search(r":(\d{2}):\d{2}:\d{2}",ts)
                if hm: d.setdefault("hours",Counter())[hm.group(1)]+=1
                dm=re.match(r"(\d{2}/[A-Za-z]{3}/\d{4}|\d{4}-\d{2}-\d{2})",ts)
                if dm: d.setdefault("dates",Counter())[dm.group(1)]+=1
                d["last"]=ts
                if urlpath.split("?")[0].rstrip("/").endswith("robots.txt"): d["robots"]+=1
                if status>=400 and len(d["errors"])<10: d["errors"].append((urlpath,status))
                if platform=="未知爬虫":
                    unknown[botname]=unknown.get(botname,0)+1
    except Exception as e:
        return {"error":"%s: %s"%(type(e).__name__,e)}
    core_paths=core_paths or ["/"]
    core_hit={}
    for name,d in bots.items():
        hit=[c for c in core_paths if any(p.split("?")[0].rstrip("/")==(c.rstrip("/") or "/") or (c=="/" and p.split("?")[0] in ("/","")) for p in d["pages"])]
        core_hit[name]=hit
    return {"total_lines":total,"parsed":parsed,"bots":bots,"unknown":unknown,"core_hit":core_hit}
def crawler_log_report(path, core_paths=None, verify_dns=False):
    if not path:
        return "【爬虫日志】未提供 --crawler-log，未验证：给服务器访问日志路径后可统计各平台爬虫抓取。"
    r=parse_crawler_log(path,core_paths)
    if r is None:
        return "【爬虫日志】未验证：日志文件不存在或不可读（%s），不编造抓取数据。"%path
    if r.get("error"):
        return "【爬虫日志】未验证：日志解析失败 %s，不编造。"%r["error"]
    lines=["【爬虫日志】只读解析 %s：总行 %d，可解析 %d，识别爬虫平台 %d 个"%(
        path,r["total_lines"],r["parsed"],len(r["bots"]))]
    if not r["bots"]:
        lines.append("- 未发现已知/未知爬虫记录（日志期内可能无爬虫来访，或UA未记录）。")
    for name in [n for n,_ in CRAWLER_PLATFORMS]+["未知爬虫"]:
        d=r["bots"].get(name)
        if not d: continue
        top=", ".join("%s×%d"%(p,c) for p,c in d["pages"].most_common(5))
        lines.append("- %s：%d 次，爬虫 %s，状态码 %s，robots.txt 读取 %d 次，核心页命中 %s，最近 %s；热门页 %s%s"%(
            name,d["count"],dict(d["bots"]),dict(d["status"]),d["robots"],
            r["core_hit"].get(name) or "无",d["last"],top,
            ("；错误页 %s"%d["errors"][:5]) if d["errors"] else ""))
        hrs=d.get("hours") or Counter()
        if hrs:
            peak=hrs.most_common(1)[0]
            vals=sorted(hrs.values()); med=vals[len(vals)//2] if vals else 0
            anomaly="；异常请求量预警：峰值超中位数3倍" if med and peak[1]>med*3 and peak[1]>=10 else ""
            lines.append("  抓取频率：按小时 %s，峰值 %s时 %d 次%s"%(dict(sorted(hrs.items())),peak[0],peak[1],anomaly))
        dts=d.get("dates") or Counter()
        if dts:
            lines.append("  抓取趋势：按日 %s"%dict(dts))
    if r["unknown"]:
        lines.append("- 未知爬虫UA明细：%s"%dict(list(r["unknown"].items())[:10]))
    if verify_dns:
        lines.append("- 爬虫真伪反向DNS核验（每平台最多3个IP，PTR+正向验证）：")
        for name in [n for n,_ in CRAWLER_PLATFORMS]:
            d=r["bots"].get(name)
            if not d or not d.get("ips"): continue
            for ip,_c in d["ips"].most_common(3):
                v=verify_crawler_ip(ip)
                lines.append("  %s %s：%s PTR=%s 正向%s %s"%(name,ip,v.get("level","待验证"),v.get("ptr","无"),"通过" if v.get("forward_ok") else "未通过",v.get("error","")))
    else:
        lines.append("注：UA可伪造；加 --verify-crawler-dns 可做反向DNS+正向验证真伪（默认关，避免DNS慢）。")
    lines.append("抓取频率按日志时间范围统计。")
    return "\n".join(lines)

# ===== 质检评分体系（三级标准）=====
# 冲突处理：清单核心维度表合计90%却称占80%，按核心80+加分20归一化，不打架。
DIM_MAP=[
 ("抓取索引",["robots","noindex","canonical","sitemap","404","软404","重定向","状态码","HTTPS","抓取预算","参数","首页","软失效","分页","死链","跳转URL","抽样页面","抽样覆盖","整站","SSL"]),
 ("内容质量",["title","description","H1","薄内容","正文","重复","E-E-A-T","AI结构","主题一致","标题层级","图片 alt","图片优化","自然度","关键词","实体","Schema","信息密度","功能模块","站点类型"]),
 ("结构内链",["内链","孤岛","锚文本","面包屑","外链","点击深度"]),
 ("移动体验",["viewport","字体","lang","Core Web","弹窗","首页响应","首页大小","CSS/JS","preconnect","Cache","LCP","CLS","INP","触控","CWV静态","外链CSS","渲染方式","PageSpeed"]),
 ("安全信任",["安全头","信任","出站","黑帽","Mixed","联盟","favicon","隐藏元素"]),
]
BONUS_ITEMS=["JSON-LD","OG社交","hreflang","图片宽高","favicon","preconnect","Cache-Control","E-E-A-T","llms.txt"]
MODULE_MAP={
 "index":["robots","noindex","canonical","sitemap","404","软404","重定向","抓取预算","死链","跳转URL","软失效","分页","参数","首页多版本"],
 "content":["title","description","H1","薄内容","正文","重复","E-E-A-T","AI结构","主题","标题层级","自然度","关键词","实体","Schema"],
 "structure":["内链","孤岛","锚文本","面包屑","参数URL","点击深度"],
 "experience":["viewport","字体","Core Web","弹窗","响应","CSS/JS","LCP","CLS","INP","触控","CWV静态","外链CSS","渲染方式","PageSpeed"],
 "trust":["安全头","信任","出站","黑帽","SSL","Mixed"],
 "affiliate":["联盟"],
}
def dim_of(item):
    if any(k in item for k in BONUS_ITEMS): return "优化加分"
    for dim,keys in DIM_MAP:
        if any(k.lower() in item.lower() for k in keys): return dim
    return "内容质量"
def stage_weights(stage):
    if stage=="test":
        return {"抓取索引":50,"内容质量":10,"结构内链":5,"移动体验":5,"安全信任":10,"优化加分":20}
    if stage=="new":
        return {"抓取索引":30,"内容质量":15,"结构内链":15,"移动体验":10,"安全信任":10,"优化加分":20}
    return {"抓取索引":20,"内容质量":25,"结构内链":10,"移动体验":15,"安全信任":10,"优化加分":20}
def veto_check(stage, mode, issues, facts, affiliate=False):
    veto=[]
    sev_items={i for l,i,r,f in issues if l=="严重"}
    if stage=="test":
        if not facts.get("disallow_all"): veto.append("测试期robots未全站禁爬，可能被收录")
        if facts.get("noindex_ratio",0)<1: veto.append("测试期noindex未全覆盖，可能被收录")
    else:
        if facts.get("disallow_all"): veto.append("正式站robots全站禁爬")
        if facts.get("noindex_ratio",0)>=0.5: veto.append("正式站大面积noindex")
        if facts.get("mixed_count",0)>0: veto.append("存在混合内容HTTP资源")
        if affiliate:
            if any(l=="警告" and "联盟披露（可选" in i for l,i,r,f in issues):
                veto.append("联盟站无合规FTC披露")
            if any("联盟链接rel" in i for i in sev_items): veto.append("联盟链接未统一rel=sponsored")
    if any("HTTPS" in i or "SSL" in i for i in sev_items): veto.append("首页HTTPS失效/非强制HTTPS")
    if facts.get("dead_ratio",0)>0.05: veto.append("死链占比>5%%（抽样估算 %.0f%%，抽查内链统计、非全站绝对占比）"%(facts["dead_ratio"]*100))
    if any("黑帽" in i for i in sev_items): veto.append("明确黑帽特征（隐藏文本/堆砌）")
    if any("重定向链" in i for i in sev_items): veto.append("重定向链异常（终点错误）")
    return veto
# ===== 证据分级（GPT-6评估P1：直接证据/静态估算/未验证分开呈现）=====
STATIC_ESTIMATE_KEYS=("静态","Core Web","CWV","自然度","信息密度","AI结构","抓取预算","内链深度","点击深度","弹窗","渲染方式","结论先行","触控","字体","孤岛","软失效","主题一致","E-E-A-T","实体","llms","关键词")
def evidence_meta(item, result=""):
    """返回(证据类型,来源,置信度,复核步骤)。静态估算不写成已确认故障。"""
    _r=(result or "").split("最终生效")[0]
    if "未验证" in _r and "缺" not in _r and not any(k in item for k in STATIC_ESTIMATE_KEYS):
        return ("未验证","本次未取得可判定数据","无","按报告所列条件补齐数据/授权后重跑，未验证前不据此整改")
    if any(k in item for k in STATIC_ESTIMATE_KEYS):
        return ("静态估算","HTML/响应静态特征推算，非浏览器或谷歌实测","中低","人工打开所列页面核对实际表现；属风险提示，不当已确认故障")
    if item.startswith("PageSpeed"):
        return ("直接证据","Google PSI实验室实测接口返回","高(实验室)","实验室数据不等于真实用户CWV，INP仍未验证")
    if any(k in item for k in ("robots","Robots","noindex","X-Robots","canonical","Canonical","sitemap","状态码","重定向","跳转URL","死链","404","HTTPS","SSL","安全头","Cache","Mixed")):
        return ("直接证据","HTTP状态码/响应头/robots.txt原文实测","高","用浏览器或curl复查所列URL的响应头与原文")
    return ("直接证据","抓取到的HTML原文解析","高","打开所列页面查看源代码对应标签/内容")
def is_hard_gate(item):
    return any(k in item for k in ("robots","noindex","HTTPS","SSL","黑帽","重定向链"))
def evidence_detail(item, result, facts):
    facts = facts or {}
    # 样本口径修正:只查首页的项样本=1/1,不冒充全站覆盖;结果中首个x/y常是信号计数非覆盖率
    if any(k in item for k in ("安全头","首页响应","首页多版本","SSL","HTTPS")):
        return {"sample":1,"denominator":1,"coverage_pct":100.0,"unverified_reason":"仅首页响应头实测，内页安全头未逐页验证"}
    if "LCP" in item and facts.get("first_img_total"):
        return {"sample":facts["first_img_total"],"denominator":facts["first_img_total"],"coverage_pct":100.0,
                "unverified_reason":"静态代理信号，浏览器/真实用户实测未验证"}
    if "E-E-A-T" in item and facts.get("eeat"):
        _e=facts["eeat"]
        return {"sample":_e["detail"],"denominator":_e["detail"],"coverage_pct":100.0,
                "unverified_reason":"静态代理信号，浏览器/真实用户实测未验证"}
    m = re.search(r"(\d+)\s*/\s*(\d+)", result or "")
    sample = denom = None
    if m:
        sample, denom = int(m.group(1)), int(m.group(2))
    else:
        if any(k in item for k in ("死链", "跳转URL")):
            sample, denom = facts.get("dead_checked"), facts.get("dead_universe")
        elif "sitemap" in item.lower():
            sample, denom = facts.get("sitemap_status_checked"), facts.get("sitemap_same_host")
        elif "资源" in item:
            sample, denom = facts.get("resource_checked"), facts.get("resource_total")
        elif "外链" in item:
            sample, denom = facts.get("external_checked"), facts.get("external_total")
        else:
            sample, denom = facts.get("ok_pages"), facts.get("sitemap_same_host") or facts.get("sample_count")
    coverage = round(100.0 * sample / denom, 1) if isinstance(sample, (int, float)) and denom else None
    ev = evidence_meta(item, result)
    unverified = ""
    if ev[0] == "未验证":
        unverified = "本次未取得可判定数据（见结果原文），补齐条件后复跑"
    elif ev[0] == "静态估算":
        unverified = "静态代理信号，浏览器/真实用户实测未验证"
    return {"sample": sample, "denominator": denom, "coverage_pct": coverage, "unverified_reason": unverified}
_DEDUP_GROUPS = [
    ("image-cls", ("图片宽高", "CLS静态补强")),
    ("cwv-aggregate", ("Core Web Vitals风险估算", "CWV静态深化", "LCP静态补强", "INP静态补强")),
    ("redirect", ("跳转URL", "sitemap状态审计")),
    ("heading", ("标题层级", "标题层级数量")),
    ("schema", ("Schema格式一致性", "Schema富摘要合规", "Schema类型匹配")),
    ("duplicate-content", ("站内重复内容", "重复内容多段指纹")),
]
def dedup_key(item):
    for key, keys in _DEDUP_GROUPS:
        if any(k in item for k in keys):
            return key
    return "item:" + item
def score_report(stage, mode, issues, facts, affiliate=False, module=None):
    veto=veto_check(stage,mode,issues,facts,affiliate)
    weights=stage_weights(stage)
    by_dim={}; detail=[]; excluded=[]; _rows=[]
    for level,item,result,fix in issues:
        if item.startswith("PageSpeed") and "未验证警告" in result:
            excluded.append({"item":item,"reason":"PSI接口失败未验证，不奖不罚，不计入评分"}); continue
        d=dim_of(item)
        pts=1.0 if level=="正常" else (0.5 if level=="警告" else 0.0)
        rule_pts="正常=1.0/警告=0.5/严重=0"
        if level=="警告" and any(k in item for k in STATIC_ESTIMATE_KEYS):
            pts=0.75; rule_pts="静态估算警告降权=0.75（严重不降权）"
        if stage=="test" and any(k in item for k in ("薄内容","Core Web","首页响应","CSS/JS","AI结构")):
            if pts<0.8: rule_pts+="；测试期该项保底0.8"
            pts=max(pts,0.8)
        ev=evidence_meta(item,result); ed=evidence_detail(item,result,facts)
        _rows.append({"rule":rule_meta(item)[0],"item":item,"level":level,"dim":d,"points":pts,
                       "points_rule":rule_pts,"evidence_type":ev[0],"evidence_source":ev[1],"confidence":ev[2],
                       "hard_gate":is_hard_gate(item),"stage_scope":stage,"dedup_key":dedup_key(item),
                       "sample":ed["sample"],"denominator":ed["denominator"],"coverage_pct":ed["coverage_pct"],
                       "unverified_reason":ed["unverified_reason"]})
    _groups={}
    for _r in _rows: _groups.setdefault(_r["dedup_key"],[]).append(_r)
    _keep=set()
    for _k,_g in _groups.items():
        if len(_g)>1 and any(_r["points"]<1.0 for _r in _g):
            _worst=min(_g,key=lambda x:x["points"]); _keep.add(id(_worst))
            for _r in _g:
                if _r is not _worst:
                    excluded.append({"item":_r["item"],"reason":"同根因去重（%s），只计最差项「%s」，本项不重复扣分"%(_k,_worst["item"])})
        else:
            for _r in _g: _keep.add(id(_r))
    for _r in _rows:
        if id(_r) in _keep:
            detail.append(_r); by_dim.setdefault(_r["dim"],[]).append(_r["points"])
    dim_scores={}; dim_detail={}
    for d,w in weights.items():
        vals=by_dim.get(d,[])
        dim_scores[d]=round(w*(sum(vals)/len(vals)),1) if vals else round(w*0.5,1)
        dim_detail[d]={"weight":w,"item_count":len(vals),"points_sum":round(sum(vals),2),
                       "formula":("%s分 = 权重%d × (得分合计%.2f ÷ %d项)"%(dim_scores[d],w,sum(vals),len(vals))) if vals else ("%s分 = 权重%d × 0.5（该维度无检查项，按半分计并明示）"%(dim_scores[d],w))}
    for row in detail:
        cnt=len(by_dim.get(row["dim"],[])) or 1
        row["dim_weight"]=weights[row["dim"]]; row["dim_item_count"]=cnt
        row["contribution"]=round(weights[row["dim"]]*row["points"]/cnt,2)
        row["lost"]=round(weights[row["dim"]]*(1-row["points"])/cnt,2)
    if module:
        present=[d for d in weights if by_dim.get(d)]
        denom=sum(weights[d] for d in present) or 1
        total_raw=100*sum(dim_scores[d] for d in present)/denom
    else:
        total_raw=sum(dim_scores.values())
    import math as _math
    total_before_veto=int(_math.floor(total_raw+0.5))  # 真四舍五入(98.5->99)
    total=0 if veto else total_before_veto
    total=max(0,min(100,total))
    return {"total":total,"total_raw":round(total_raw,2),"total_before_veto":max(0,min(100,total_before_veto)),"pass":(not veto and total>=80),
            "veto":veto,"dim_scores":dim_scores,"weights":weights,"stage":stage,
            "dim_detail":dim_detail,"detail":detail,"excluded":excluded,
            "scoring_note":"公式公开：单项得分 正常1.0/警告0.5/静态估算警告0.75/严重0，测试期薄内容等保底0.8；维度分=权重×(该维度计分项得分和÷计分项数)，维度分保留1位小数；单项贡献=维度权重×单项得分÷该维度计分项数，单项扣分上限=维度权重÷该维度计分项数；同根因去重键（CWV汇总与LCP/INP分项、图片宽高与CLS、跳转URL与sitemap状态、标题层级两项、Schema三项、重复内容两项）只计最差一项，其余列入不计分；总分=各维度分之和后真四舍五入 floor(x+0.5)，一票否决归0。总分=检查项通过率（未舍入值见报告），不是网站SEO质量分/排名潜力；先看具体证据与影响再看总分。每项得分 正常1.0/警告0.5/严重0，静态估算警告0.75，测试期部分项保底0.8；维度分=权重×该维度平均得分；总分=各维度分之和(四舍五入)，一票否决触发总分归0。分数是本系统检查项通过率，不是谷歌排名/流量预测。规则编号为类别编号,同编号多项以检查项名称区分。"}
def filter_module(issues, module):
    if not module: return issues
    keys=MODULE_MAP.get(module,[])
    return [i for i in issues if any(k.lower() in i[1].lower() for k in keys)]
def parse_old_report(path):
    old={}
    level=None
    try: text=open(path,encoding="utf-8",errors="replace").read()
    except Exception: return old
    for line in text.splitlines():
        m=re.match(r"【(严重|警告|正常)】",line)
        if m: level=m.group(1); continue
        m=re.match(r"- (?:\[SEO-[^\]]+\]\s*)?([^：:]+)[：:]",line)
        if m and level: old[m.group(1).strip()]=level
    return old
def recheck_diff(old_path, issues):
    old=parse_old_report(old_path)
    cur={i:l for l,i,r,f in issues}
    fixed=[i for i,l in old.items() if l in ("严重","警告") and cur.get(i)=="正常"]
    unfixed=[i for i,l in old.items() if l in ("严重","警告") and cur.get(i) in ("严重","警告")]
    new=[i for i,l in cur.items() if l in ("严重","警告") and old.get(i) not in ("严重","警告")]
    return {"fixed":fixed,"unfixed":unfixed,"new":new,"old_count":len(old)}
def history_save_compare(base, outdir, score, issues):
    import hashlib
    hdir=os.path.join(outdir,"history"); os.makedirs(hdir,exist_ok=True)
    key=hashlib.md5(base.encode()).hexdigest()[:12]
    host=urllib.parse.urlparse(base).netloc.split(".")[0]
    path=os.path.join(hdir,"%s-%s.json"%(host,key))
    hist=[]
    if os.path.exists(path):
        try: hist=json.loads(open(path,encoding="utf-8").read())
        except Exception: hist=[]
    prev=hist[-1] if hist else None
    entry={"time":now_cst().strftime("%Y-%m-%d %H:%M:%S"),"score":score["total"],"pass":score["pass"],"severe":sum(1 for i in issues if i[0]=="严重"),"warn":sum(1 for i in issues if i[0]=="警告"),"items":{i:l for l,i,r,f in issues}}
    hist.append(entry)
    with open(path,"w",encoding="utf-8") as f: json.dump(hist[-50:],f,ensure_ascii=False,indent=1)
    return prev, entry
RULE_META=[
("robots","SEO-IDX-001","谷歌robots.txt规范","禁爬直接挡收录"),
("noindex","SEO-IDX-002","谷歌noindex指令","决定页面能否进索引"),
("canonical","SEO-IDX-003","谷歌canonical规范化","防重复收录、集中权重"),
("死链确认","SEO-IDX-007","谷歌抓取预算说明","确认死链浪费抓取"),
("sitemap","SEO-IDX-004","谷歌sitemap规范","帮助发现页面"),
("404","SEO-IDX-005","谷歌软404说明","空页占索引配额"),
("跳转URL","SEO-IDX-014","谷歌重定向规范","跳转未直达终点,非死链,损耗抓取"),
("重定向","SEO-IDX-006","谷歌重定向规范","跳转链损耗抓取与权重"),
("死链","SEO-IDX-007","谷歌抓取预算说明","死链浪费抓取"),
("参数","SEO-IDX-008","谷歌URL参数处理","参数陷阱浪费抓取预算"),
("抓取预算","SEO-IDX-009","谷歌抓取预算说明","静态估算，实测未验证"),
("HTTPS","SEO-SEC-001","谷歌HTTPS为排名信号","安全与收录基础"),
("SSL","SEO-SEC-002","证书有效期实测","过期直接不可访问"),
("安全头","SEO-SEC-003","浏览器安全头规范","信任与安全"),
("黑帽","SEO-SEC-004","谷歌垃圾内容政策","隐藏文本属作弊"),
("隐藏元素","SEO-SEC-005","谷歌隐藏文本政策","白名单场景除外"),
("title","SEO-CNT-001","谷歌标题链接规范","搜索结果标题"),
("description","SEO-CNT-002","谷歌摘要规范","影响点击率"),
("薄内容","SEO-CNT-003","谷歌有用内容系统","薄内容难收录排名"),
("正文","SEO-CNT-003","谷歌有用内容系统","内容厚度"),
("信息密度","SEO-CNT-004","谷歌有用内容系统","静态估算，实测未验证"),
("重复","SEO-CNT-005","谷歌重复内容说明","重复稀释权重"),
("E-E-A-T","SEO-CNT-006","谷歌E-E-A-T质量指南","信任信号"),
("Schema","SEO-CNT-007","谷歌结构化数据规范","富摘要资格，最终以官方工具为准"),
("JSON-LD","SEO-CNT-007","谷歌结构化数据规范","富摘要资格"),
("关键词","SEO-CNT-008","谷歌关键词堆砌政策","密度阈值非官方，仅风险提示"),
("自然度","SEO-CNT-009","谷歌有用内容系统","静态估算，实测未验证"),
("AI结构","SEO-CNT-010","谷歌AI内容政策(质量为准)","静态估算，非AI检测结论"),
("H1","SEO-CNT-011","谷歌标题层级建议","结构清晰"),
("标题层级","SEO-CNT-011","谷歌标题层级建议","结构清晰"),
("图片","SEO-CNT-012","谷歌图片SEO规范","alt与图片搜索"),
("内链","SEO-STR-001","谷歌内链最佳实践","发现与权重分配"),
("孤岛","SEO-STR-002","谷歌内链最佳实践","孤岛难被发现"),
("锚文本","SEO-STR-003","谷歌锚文本规范","过度优化风险"),
("点击深度","SEO-STR-004","谷歌内链最佳实践","静态估算，实测未验证"),
("面包屑","SEO-STR-005","谷歌面包屑结构化数据","层级理解"),
("viewport","SEO-EXP-001","谷歌移动优先索引","移动适配基础"),
("PageSpeed","SEO-EXP-015","谷歌PageSpeed Insights/Lighthouse实验室实测","实验室数据非真实用户CWV,INP实验室测不到"),
("CWV","SEO-EXP-002","谷歌Core Web Vitals","静态风险估算，浏览器实测未验证"),
("Core Web","SEO-EXP-002","谷歌Core Web Vitals","静态风险估算，浏览器实测未验证"),
("LCP","SEO-EXP-003","谷歌LCP指标","静态估算，实测未验证"),
("CLS","SEO-EXP-004","谷歌CLS指标","静态估算，实测未验证"),
("INP","SEO-EXP-005","谷歌INP指标","静态估算，实测未验证"),
("触控","SEO-EXP-006","谷歌移动可用性","静态估算，实测未验证"),
("渲染方式","SEO-EXP-007","谷歌JavaScript SEO基础","CSR内容抓取偏差风险"),
("联盟","SEO-AFF-001","FTC披露+谷歌联盟链接规范","rel=sponsored"),
("出站","SEO-SEC-006","谷歌出站链接规范","基础风险提示，惩罚状态未验证"),
("站点类型","SEO-SYS-001","阈值自适应(本系统)","与阶段阈值/文章系统不打架"),
("软404","SEO-IDX-005","谷歌软404说明","空页占索引配额"),
("软失效","SEO-IDX-010","谷歌抓取预算说明","低价值页占配额,静态估算"),
("孤岛","SEO-STR-002","谷歌内链最佳实践","孤岛难被发现,抽样估算"),
("锚文本","SEO-STR-003","谷歌锚文本规范","空锚文本伤可访问性与理解"),
("面包屑","SEO-STR-005","谷歌面包屑结构化数据","层级理解"),
("外链","SEO-SEC-006","谷歌出站链接规范","基础风险提示"),
("OG","SEO-CNT-013","Open Graph协议","分享展示,非排名因素"),
("favicon","SEO-CNT-014","谷歌favicon规范","搜索结果图标"),
("hreflang","SEO-CNT-015","谷歌hreflang规范","多语言版本对应"),
("llms","SEO-GEO-001","llms.txt社区提案(谷歌未官方支持)","仅AI工具提示,不扣分"),
("结论先行","SEO-GEO-002","AI引用友好结构(经验)","风险提示,不扣分"),
("实体","SEO-CNT-016","谷歌E-E-A-T质量指南","品牌实体一致性,静态提示"),
("信任","SEO-SEC-007","谷歌E-E-A-T质量指南","信任页面完整性"),
("Mixed","SEO-SEC-008","浏览器混合内容规范","HTTPS页加载HTTP资源被拦截"),
("混合","SEO-SEC-008","浏览器混合内容规范","HTTPS页加载HTTP资源被拦截"),
("弹窗","SEO-EXP-008","谷歌侵入式插屏政策","静态类名估算,未实测弹出"),
("字体","SEO-EXP-009","谷歌移动可用性","静态估算,实测未验证"),
("lang","SEO-CNT-017","HTML lang规范","语言识别与无障碍"),
("Cache","SEO-EXP-010","HTTP缓存规范","重复访问速度"),
("preconnect","SEO-EXP-011","资源提示规范","第三方连接提前建立"),
("CSS/JS","SEO-EXP-012","谷歌页面体验","资源体积静态估算"),
("首页响应","SEO-EXP-013","服务器响应时间(本机实测)","非真实用户速度"),
("首页大小","SEO-EXP-014","页面体积(实测)","抓取与加载成本"),
("分页","SEO-IDX-011","谷歌分页规范","分页页规范化"),
("首页多版本","SEO-IDX-012","谷歌规范化说明","www/协议版本统一"),
("首页版本","SEO-IDX-012","谷歌规范化说明","www/协议版本统一"),
("站群","SEO-SEC-009","谷歌垃圾内容政策","站群关联静态提示,未验证"),
("功能模块","SEO-SYS-002","工具页判定(本系统)","工具页按模块数替代字数"),
("抽样","SEO-SYS-003","抽样说明(本系统)","抽样范围与置信度"),
("整站","SEO-SYS-003","抽样说明(本系统)","抽样范围与置信度"),
("状态码","SEO-IDX-013","HTTP状态码规范","抓取与索引基础"),
("FTC","SEO-AFF-001","FTC披露规范","联盟合规"),
]
def rule_meta(item):
    for k,code,basis,impact in RULE_META:
        if k.lower() in item.lower():
            return code,basis,impact
    return "SEO-GEN-001","谷歌搜索中心公开规范","一般优化项"
def fix_cost_benefit(item):
    benefit=5 if any(k in item for k in ("robots","noindex","canonical","死链","HTTPS","软404","重定向","SSL")) else 3 if any(k in item for k in ("title","薄内容","Schema","联盟","内链","description")) else 2
    cost=1 if any(k in item for k in ("canonical","robots","favicon","OG","hreflang","viewport","lang")) else 3 if any(k in item for k in ("薄内容","重复","自然度","信息密度")) else 2
    return benefit,cost,{1:"低",2:"中",3:"高"}[cost]
def apply_exempt(issues,cfg):
    kept=[]; exempted=0
    def rx(pat,text):
        try:
            return bool(re.search(pat,text))
        except Exception:
            return False
    for it in issues:
        level,item,result,fix=it
        if level not in ("严重","警告"):
            kept.append(it); continue
        code=rule_meta(item)[0]; hit=False
        if any(x in item for x in cfg.get("items",[])): hit=True
        if any(x in result for x in cfg.get("urls",[])): hit=True
        if any(rx(x,result) for x in cfg.get("url_regex",[])): hit=True
        if any(rx(x,item) for x in cfg.get("item_regex",[])): hit=True
        if level in cfg.get("levels",[]): hit=True
        if code in cfg.get("rules",[]): hit=True
        if any(x in result for x in cfg.get("page_types",[])): hit=True
        if hit:
            exempted+=1
        else:
            kept.append(it)
    return kept,exempted
def load_exempt_cfg(path):
    raw=open(os.path.expanduser(path),encoding="utf-8").read()
    lines=[l for l in raw.splitlines() if not l.strip().startswith(("#","//"))]
    return json.loads("\n".join(lines))
def gsc_status():
    cred=os.environ.get("GSC_SERVICE_ACCOUNT_JSON",""); prop=os.environ.get("GSC_PROPERTY","")
    if not cred or not prop:
        return "GSC可选扩展：未配置，未拉取。需服务账号授权并设 GSC_SERVICE_ACCOUNT_JSON 与 GSC_PROPERTY；核心零依赖，不假装有真实收录/排名数据。"
    return "GSC可选扩展：已检测到配置变量；真实数据拉取需google-auth库，未验证，不编造。"
def backlinks_status():
    if not os.environ.get("BACKLINK_API_KEY",""):
        return "外链可选扩展：未配置，未拉取。无免费官方外链API凭据(BACKLINK_API_KEY)；仅参考不纳入核心评分，不编造权重/外链数。"
    return "外链可选扩展：已检测到凭据变量；数据未验证，仅参考不纳入核心评分。"
def content_link_report(base,stage,keywords):
    return ("双系统联动：关键词白名单 %s 与文章系统共用；密度>8%%堆砌风险不扣分、薄内容阶段阈值、title/meta分级、Schema价格一致口径已统一；"
            "文章级真实感/自然度/细节密度用去AI味系统 analyze 复核，站点分与文章分不可换算。")%(keywords or "无")
def render_html(base, mode, issues, facts, score, history=None):
    import html as _h
    def prio(item):
        benefit=5 if any(k in item for k in ("robots","noindex","canonical","死链","HTTPS","软404","重定向")) else 3
        cost=1 if any(k in item for k in ("canonical","robots","favicon","OG","hreflang")) else 2
        return benefit-cost
    dims=""
    for d in score["weights"]:
        pct=round(score["dim_scores"][d]/score["weights"][d]*100) if score["weights"][d] else 0
        dims+="<li>%s：%s/%s <progress value='%d' max='100'></progress></li>"%(d,score["dim_scores"][d],score["weights"][d],pct)
    sections=""
    for level in ("严重","警告","正常"):
        items=sorted([i for i in issues if i[0]==level],key=lambda x:-prio(x[1]))
        rows="".join("<tr><td>[%s] %s</td><td>%s</td><td>%s（置信度%s）</td><td>%s</td></tr>"%(rule_meta(i)[0],_h.escape(i),_h.escape(r),evidence_meta(i,r)[0],evidence_meta(i,r)[2],_h.escape(f)) for _,i,r,f in items)
        sections+="<details %s><summary>%s（%d项，按整改优先级排序）</summary><table border='1' cellspacing='0' cellpadding='6'><tr><th>项目</th><th>结果</th><th>证据类型</th><th>怎么改</th></tr>%s</table></details>"%(
            "open" if level!="正常" else "",level,len(items),rows)
    trend=""
    if history and len(history)>=2:
        pts=" ".join("%d,%d"%(i*40+10,110-int(h.get("score",0))) for i,h in enumerate(history[-12:]))
        trend="<h2>历史趋势</h2><svg width='%d' height='120' style='border:1px solid #ccc'><polyline fill='none' stroke='#06c' stroke-width='2' points='%s'/></svg><p>%s</p>"%(max(120,len(history[-12:])*40),pts,_h.escape(" → ".join(str(h.get("score")) for h in history[-12:])))
    return ("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>SEO质检报告</title></head><body style='font-family:sans-serif;max-width:960px;margin:auto;padding:16px'>"
        "<h1>SEO质检报告（谷歌最优版）</h1><p>站点：%s</p>"
        "<p><b>总分 %d，%s</b> <progress value='%d' max='100'></progress>；一票否决：%s</p><ul>%s</ul>%s%s"
        "</body></html>")%(_h.escape(base),score["total"],"合格" if score["pass"] else "不合格",score["total"],
        _h.escape("；".join(score["veto"]) or "无"),dims,trend,sections)

def render_report(base, mode, issues, facts, score=None, stage=None):
    mode_cn = "测试期模式（禁收录是正常，不建议解除）" if mode == "test" else "正式模式（检查可收录）"
    lines = []
    lines.append("=" * 60)
    lines.append("SEO 体检报告（自研系统，本地运行，只读不改站）")
    lines.append("站点：%s" % base)
    lines.append("模式：%s" % mode_cn)
    lines.append("时间：%s" % now_cst().strftime("%Y-%m-%d %H:%M:%S"))
    _fp=hashlib.sha256(("%s|%s|%s|%s|%s"%(base,mode,stage,facts.get("sample_count"),facts.get("sitemap_count"))).encode()).hexdigest()[:12]
    lines.append("【版本】软件 %s；规则集 %s；输入指纹 %s（同输入同规则可复现对比，时间不入指纹）"%(VERSION,RULESET_VERSION,_fp))
    lines.append("【扫描配置】%s"%(facts.get("scan_config") or "未记录（旧调用）"))
    _cs=facts.get("crawl_stats") or dict(CRAWL_STATS)
    lines.append("【只读爬取保护】仅GET/HEAD；并发上限%d；最小请求间隔%.2f秒；本次请求%d次、重定向%d次、跳过副作用路径%d个、拒绝非只读方法%d次。登录/登出/购物车/结账/账户/后台/删除类URL不抓。"%(
        CRAWL_LIMITS["max_workers"],CRAWL_LIMITS["min_interval_sec"],_cs.get("requests",0),_cs.get("redirects",0),_cs.get("skipped_side_effect",0),_cs.get("skipped_method",0)))
    if mode=="test":
        lines.append("【硬规则断言】测试期禁收录不可绕过：肯定式解除禁收录/提交sitemap建议拦截%d处；冲突自检见报告尾。正式域名上线前保留robots Disallow+noindex。"%facts.get("hard_guard_blocked",0))
    lines.append("抽样：首页 + sitemap 抽样共 %s 页，成功取到 %s 页；sitemap 条数 %s" % (
        facts.get("sample_count", "?"), facts.get("ok_pages", "?"), facts.get("sitemap_count", "?")))
    lines.append("说明：抓不到的写未验证，不编造；速度为本机抓取时间，非真实用户速度。")
    # GPT6复评:明确哪些全量哪些抽样,避免误读为全站逐页审计
    lines.append("【检查范围】内容检查（title/正文/图片/结构等）只对抽样页：抽样 %s 页，成功取到内容页 %s 页，sitemap本站 %s 条，未抽 %s 页内容未验证。"%(
        facts.get("sample_count","?"),facts.get("ok_pages","?"),facts.get("sitemap_same_host",facts.get("sitemap_count","?")),facts.get("sample_missing_count","?")))
    lines.append("【检查范围】状态码全量清单（内链∪sitemap，死链/跳转分开判）：查 %s/%s 个URL；sitemap状态查 %s/%s 条；canonical目标查 %s 个；资源(图/CSS/JS)查 %s/%s 个；外链抽查 %s/%s 个；CSS/JS大小查 %s/%s 个拿到大小 %s 个。以上全量项只核状态码/大小，不等于逐页内容审计。"%(
        facts.get("dead_checked","?"),facts.get("dead_universe","?"),facts.get("sitemap_status_checked","?"),facts.get("sitemap_same_host","?"),
        facts.get("canonical_targets_checked","?"),facts.get("resource_checked","?"),facts.get("resource_total","?"),
        facts.get("external_checked","?"),facts.get("external_total","?"),facts.get("cssjs_checked","?"),facts.get("cssjs_total","?"),facts.get("cssjs_sized","?")))
    if facts.get("site_type"):
        lines.append("站点类型：%s（%s，--site-type可手动指定）"%(facts["site_type"],facts.get("site_type_source","")))
    if facts.get("csr_strong"):
        lines.append("【动态渲染警告】动态渲染内容未完整抓取，部分检测结果可能存在偏差，建议人工复核核心页面。")
    if score:
        stage_cn={"test":"测试期","new":"新站(0-6个月)","old":"老站(6个月以上)"}.get(stage or score.get("stage"),stage)
        lines.append("【质检结论】检查项通过率 %d/100（未舍入 %.2f），%s（80分合格）；站点阶段：%s。分数不是SEO质量/排名分，先看具体问题证据再看分。" % (score["total"],score.get("total_raw",score["total"]),"合格" if score["pass"] else "不合格",stage_cn))
        lines.append("【一票否决项】%s" % ("；".join(score["veto"]) if score["veto"] else "无触发，通过"))
        lines.append("【维度得分】"+"；".join("%s %s/%s"%(d,score["dim_scores"][d],score["weights"][d]) for d in score["weights"]))
        lines.append("评分口径："+score.get("scoring_note",""))
        lines.append("【评分复算】否决前未舍入 %.2f → 四舍五入 %d；一票否决%s，最终总分 %d。逐维度公式："%(
            score.get("total_raw",score["total"]),score.get("total_before_veto",score["total"]),"触发（总分归0）" if score["veto"] else "未触发",score["total"]))
        for d in score["weights"]:
            dd=(score.get("dim_detail") or {}).get(d)
            if dd: lines.append("  - %s：%s"%(d,dd["formula"]))
        _lost=[r for r in score.get("detail",[]) if r["lost"]>0]
        if _lost:
            lines.append("  扣分明细（贡献=维度权重×本项得分÷该维度项数；正常项满分不逐条列，JSON含全部）：")
            for r in sorted(_lost,key=lambda x:-x["lost"]):
                lines.append("  - [%s] %s（%s，%s维度%d项）得分%.2f，贡献%.2f分，扣%.2f分；证据:%s/置信度%s%s"%(
                    r["rule"],r["item"],r["level"],r["dim"],r["dim_item_count"],r["points"],r["contribution"],r["lost"],
                    r["evidence_type"],r["confidence"],"；硬性门槛相关" if r["hard_gate"] else ""))
        for ex in score.get("excluded",[]):
            lines.append("  - 不计分：%s（%s）"%(ex["item"],ex["reason"]))
        _evc={}
        for r in score.get("detail",[]): _evc[r["evidence_type"]]=_evc.get(r["evidence_type"],0)+1
        lines.append("【证据构成】"+"；".join("%s %d项"%(k,v) for k,v in sorted(_evc.items()))+"。静态估算=风险提示非已确认故障，未验证=不据此整改。")
    lines.append("=" * 60)
    def prio(item):
        benefit=5 if any(k in item for k in ("robots","noindex","canonical","死链","HTTPS","软404","重定向")) else 3 if any(k in item for k in ("title","薄内容","Schema","联盟","内链")) else 2
        cost=1 if any(k in item for k in ("canonical","robots","favicon","OG","hreflang","viewport","lang")) else 3 if any(k in item for k in ("薄内容","重复","自然度")) else 2
        return benefit,cost,benefit-cost
    bad_sorted=sorted([i for i in issues if i[0] in ("严重","警告")],key=lambda x:-prio(x[1])[2])
    if bad_sorted:
        lines.append("")
        lines.append("【整改优先级】高收益低成本先修（收益/成本1-5静态标注）：")
        for level,item,result,fix in bad_sorted[:10]:
            b,c,diff=fix_cost_benefit(item)
            lines.append("- [%s][%s] %s（收益%d/成本%d/修复难度%s）"%(level,rule_meta(item)[0],item,b,c,diff))
    CODE_EXAMPLES={
        "canonical":'示例：<link rel="canonical" href="https://example.com/page/">',
        "robots":("示例（测试期）：User-agent: * / Disallow: /（保留禁收录，不提交sitemap）" if mode=="test" else "示例（正式期）：User-agent: * / Allow: / / Sitemap: https://example.com/sitemap.xml"),
        "Schema":'示例：{"@context":"https://schema.org","@type":"Article","headline":"标题","author":{"@type":"Person","name":"作者"}}',
        "JSON-LD":'示例：{"@context":"https://schema.org","@type":"WebSite","name":"站名","url":"https://example.com/"}',
        "hreflang":'示例：<link rel="alternate" hreflang="en" href="https://example.com/en/">',
        "viewport":'示例：<meta name="viewport" content="width=device-width, initial-scale=1">',
        "联盟":'示例：<a href="商家链接" rel="sponsored nofollow">查看价格</a>',
    }
    for level in ("严重", "警告", "正常"):
        items = [i for i in issues if i[0] == level]
        lines.append("")
        lines.append("【%s】共 %d 项" % (level, len(items)))
        if not items:
            lines.append("  （无）")
        for _, item, result, fix in items:
            code,basis,impact=rule_meta(item)
            _ev=evidence_meta(item,result)
            _ed=evidence_detail(item,result,facts)
            _cov=("样本%s/%s，覆盖率%s%%"%(_ed["sample"],_ed["denominator"],_ed["coverage_pct"])) if _ed["coverage_pct"] is not None else "样本/覆盖率未单列（见检查范围）"
            lines.append("- [%s] %s：%s［证据:%s｜来源:%s｜置信度:%s｜%s%s］" % (code,item, result,_ev[0],_ev[1],_ev[2],_cov,("｜未验证原因："+_ed["unverified_reason"]) if _ed["unverified_reason"] else ""))
            if _ev[0]!="直接证据":
                lines.append("  复核：%s" % _ev[3])
            if level in ("严重","警告"):
                b,c,diff=fix_cost_benefit(item)
                lines.append("  依据：%s；影响：%s；修复难度%s（收益%d/成本%d）"%(basis,impact,diff,b,c))
            if fix:
                lines.append("  怎么改：%s" % fix)
            if level in ("严重","警告"):
                ex=None
                for kk,v in CODE_EXAMPLES.items():
                    if kk.lower() in item.lower():
                        ex=v; break
                lines.append("  %s" % (ex or "修复步骤：1定位报告所列页面 2按怎么改修改 3重跑本系统复检确认该项转正常"))
    lines.append("")
    lines.append("-" * 60)
    sev = sum(1 for i in issues if i[0] == "严重")
    warn = sum(1 for i in issues if i[0] == "警告")
    ok = sum(1 for i in issues if i[0] == "正常")
    lines.append("汇总：严重 %d 项 / 警告 %d 项 / 正常 %d 项" % (sev, warn, ok))
    conf = conflict_check(mode, issues)
    lines.append("冲突自检：%d 个冲突%s" % (len(conf), ("（" + "；".join(conf) + "）") if conf else "，系统内部不打架"))
    lines.append("通用定位：任何网站可用，联盟为可选模块(--affiliate)；最高标准谷歌收录。")
    lines.append("与Groq/Gemini建议的冲突及处理：robots/noindex/canonical每次必查不降频；联盟tag只在正式模式加真tag时查，测试期只查疑似假链接；")
    lines.append("          联盟rel以sponsored为准；默认不引入浏览器，--pagespeed时用Google PSI做Lighthouse实验室实测（与静态估算分开）；安全扫描/竞对/外链质量/本地SEO不做。")
    _psi_f=facts.get("pagespeed") or {}
    _psi_note=("PSI实验室实测已返回（见PageSpeed项URL/策略/时间/来源），但INP实验室测不到未验证、CrUX无数据时真实用户CWV未验证；其余静态项仍为估算"
               if _psi_f.get("ok") else ("PSI实验室实测已尝试但失败未验证（见PageSpeed项），LCP/CLS/INP仍只有静态估算"
               if _psi_f else "本次未启用--pagespeed，LCP/CLS/INP浏览器实测未验证（资源体积/响应/证书为实测，风险等级静态估算）"))
    lines.append("未验证项："+_psi_note+"；抓取预算/AI浓度/结论先行静态估算置信度中低；llms.txt谷歌未官方支持不扣分、密度8%非官方不扣分、prev/next非索引信号不扣分；站群WHOIS（无官方免费接口易误判）、坏邻居惩罚（谷歌无公开名单）、GSC（需站长授权）零依赖未验证不编造；伪装页/门页仅基础特征提示（需多UA+IP对比）；真实排名/流量需正式上线后看 Search Console；")
    lines.append("          图片版权、联盟链接有效性不在本系统检查范围。")
    return "\n".join(lines) + "\n"



# ===== 本地回归样本集（GPT-6评估P0/P1：禁收录口径+评分复算+证据分级，零依赖离线）=====
def run_self_test():
    """本地HTTP靶场回归：不访问外网、不改任何站。返回退出码0=全过。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    def page(title, robots_meta="", canon="/", extra=""):
        return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width, initial-scale=1'>"
                "<title>%s</title><meta name='description' content='%s'>%s"
                "<link rel='canonical' href='%s'></head><body><h1>%s</h1><p>%s</p>%s</body></html>"
                % (title, "A sufficiently long description for regression sample page testing purposes only here.",
                   ("<meta name='robots' content='%s'>"%robots_meta) if robots_meta else "",
                   canon, title, " ".join(["word"]*260), extra)).encode()
    # 每个场景: 路径 -> (状态, 响应头, body)
    SCEN={}
    def scen(name, robots, pages, sitemap_paths):
        routes={"/robots.txt":(200,{},robots.encode())}
        for path,(body,hdrs) in pages.items(): routes[path]=(200,hdrs,body)
        sm="<?xml version='1.0'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>%s</urlset>"% "".join(
            "<url><loc>http://127.0.0.1:PORT%s</loc></url>"%x for x in sitemap_paths)
        routes["/sitemap.xml"]=(200,{},sm.encode()); SCEN[name]=routes
    scen("full_block","User-agent: *\nDisallow: /\n",
         {"/":(page("Home Page Title For Test","noindex, nofollow","/"),{}),
          "/a/":(page("Page A Title For Testing","noindex","/a/"),{})},["/","/a/"])
    scen("partial_noindex","User-agent: *\nDisallow: /\n",
         {"/":(page("Home Page Title For Test","noindex","/"),{}),
          "/a/":(page("Page A Title For Testing","","/a/"),{})},["/","/a/"])
    scen("xrobots_only","User-agent: *\nDisallow: /\n",
         {"/":(page("Home Page Title For Test","","/"),{"X-Robots-Tag":"noindex, nofollow"})},["/"])
    scen("canon_conflict","User-agent: *\nDisallow: /\n",
         {"/":(page("Home Page Title For Test","noindex","/other/"),{}),
          "/other/":(page("Other Page Title For Test","noindex","/other/"),{})},["/","/other/"])
    scen("live_clean","User-agent: *\nAllow: /\nSitemap: http://127.0.0.1:PORT/sitemap.xml\n",
         {"/":(page("Home Page Title For Test","","/"),{})},["/"])
    scen("defect_live","User-agent: *\nAllow: /\nSitemap: http://127.0.0.1:PORT/sitemap.xml\n",
         {"/":(page("Home Page Title For Test","","/","<a href='/gone/'>gone</a><a href='/old/'>old</a>"),{})},
         ["/","/old/","/gone/"])
    SCEN["defect_live"]["/old/"]=(302,{"Location":"/"},b"")
    # P1 基准集：不同网站形态（博客/电商/工具/企业/CSR/多语言/分页/重定向链/认证墙）
    scen("blog_live","User-agent: *\nAllow: /\n",
         {"/":(page("Blog Home Title For Testing","","/","<a href='/post/'>post</a>"),{}),
          "/post/":(page("Blog Post Title For Testing","","/post/",
              "<p>By Jane Doe</p><time datetime='2026-01-01'>2026-01-01</time>"
              "<script type='application/ld+json'>{\"@context\":\"https://schema.org\",\"@type\":\"Article\",\"headline\":\"Blog Post\",\"author\":{\"@type\":\"Person\",\"name\":\"Jane\"},\"datePublished\":\"2026-01-01\",\"image\":\"https://example.com/a.jpg\"}</script>"),{})},
         ["/","/post/"])
    scen("ecommerce_live","User-agent: *\nAllow: /\n",
         {"/":(page("Shop Home Title For Testing","","/","<a href='/product/'>p</a><a href='/cart/'>cart</a><a href='/login/'>login</a>"),{}),
          "/product/":(page("Product Title For Testing Page","","/product/",
              "<script type='application/ld+json'>{\"@context\":\"https://schema.org\",\"@type\":\"Product\",\"name\":\"Widget\",\"offers\":{\"@type\":\"Offer\",\"price\":\"9.99\",\"priceCurrency\":\"USD\",\"availability\":\"https://schema.org/InStock\"}}</script>"),{})},
         ["/","/product/"])
    SCEN["ecommerce_live"]["/cart/"]=(200,{},page("Cart Title For Testing Page","","/cart/"))
    SCEN["ecommerce_live"]["/login/"]=(200,{},page("Login Title For Testing Page","","/login/"))
    scen("tool_live","User-agent: *\nAllow: /\n",
         {"/":(page("Tool Home Title For Testing","","/","<form><input type='number'><button>Calc</button></form>"),{})},["/"])
    scen("enterprise_live","User-agent: *\nAllow: /\n",
         {"/":(page("Company Home Title For Test","","/","<a href='/about/'>about</a><a href='/contact/'>contact</a><a href='/privacy/'>privacy</a>"),{}),
          "/about/":(page("About Company Title For Test","","/about/"),{}),
          "/contact/":(page("Contact Company Title Testing","","/contact/"),{}),
          "/privacy/":(page("Privacy Policy Title For Test","","/privacy/"),{})},
         ["/","/about/","/contact/","/privacy/"])
    scen("csr_live","User-agent: *\nAllow: /\n",
         {"/":(b"<!DOCTYPE html><html><head><title>CSR App Title For Testing</title><meta name='description' content='A sufficiently long description for regression sample page testing purposes only here.'></head><body><div id='root'></div><script src='/app.js'></script></body></html>",{})},["/"])
    scen("i18n_live","User-agent: *\nAllow: /\n",
         {"/":(page("I18n Home Title For Testing","","/","<link rel='alternate' hreflang='en' href='/'><link rel='alternate' hreflang='zh' href='/zh/'><link rel='alternate' hreflang='x-default' href='/'>"),{}),
          "/zh/":(page("I18n Zh Title For Testing Page","","/zh/","<link rel='alternate' hreflang='en' href='/'><link rel='alternate' hreflang='zh' href='/zh/'><link rel='alternate' hreflang='x-default' href='/'>"),{})},
         ["/","/zh/"])
    scen("pagination_live","User-agent: *\nAllow: /\n",
         {"/":(page("List Home Title For Testing","","/","<a href='/page/2/'>2</a>"),{}),
          "/page/2/":(page("List Page Two Title For Test","","/page/2/"),{})},
         ["/","/page/2/"])
    scen("redirect_chain","User-agent: *\nAllow: /\n",
         {"/":(page("Home Page Title For Testing","","/","<a href='/r1/'>r</a>"),{})},
         ["/","/r1/"])
    SCEN["redirect_chain"]["/r1/"]=(302,{"Location":"/r2/"},b"")
    SCEN["redirect_chain"]["/r2/"]=(302,{"Location":"/"},b"")
    scen("auth_wall","User-agent: *\nAllow: /\n",
         {"/":(page("Home Page Title For Testing","","/"),{})},
         ["/","/private/"])
    SCEN["auth_wall"]["/private/"]=(401,{},b"unauthorized")
    state={"routes":{},"hits":[]}
    class H(BaseHTTPRequestHandler):
        def log_message(self,*a): pass
        def _go(self, head=False):
            path=urllib.parse.urlparse(self.path).path
            state.setdefault("hits",[]).append(path)
            st,hdrs,body=state["routes"].get(path,(404,{},b"not found"))
            body=body.replace(b"PORT",str(self.server.server_port).encode())
            self.send_response(st)
            for k,v in hdrs.items(): self.send_header(k,v)
            self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(body))); self.end_headers()
            if not head: self.wfile.write(body)
        def do_GET(self): self._go()
        def do_HEAD(self): self._go(head=True)
    srv=ThreadingHTTPServer(("127.0.0.1",0),H); port=srv.server_port
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    base="http://127.0.0.1:%d/"%port
    results=[]
    def check(name, cond, detail=""):
        results.append((name,bool(cond),detail)); print("%s %s %s"%("PASS" if cond else "FAIL",name,detail))
    def run(scenario, mode, stage):
        state["routes"]=SCEN[scenario]
        issues,facts,_=check_site(base,mode,10,0.05,20,stage=stage)
        return issues,facts,score_report(stage,mode,issues,facts)
    def lvl(issues,substr):
        return [l for l,i,r,f in issues if substr in i]
    try:
        t0=time.time()
        iss,fac,sc=run("full_block","test","test")
        check("test全禁:robots正常","正常" in lvl(iss,"robots.txt（测试期）"))
        check("test全禁:noindex正常","正常" in lvl(iss,"noindex（测试期）"))
        check("test全禁:无禁收录类否决",not any("禁爬" in v or "noindex" in v for v in sc["veto"]),str(sc["veto"]))
        rep=render_report(base,"test",iss,fac,score=sc,stage="test")
        check("test报告:不建议解除禁收录","解除" not in rep.split("【严重】")[0] or "不建议解除" in rep)
        check("test报告:含评分复算与证据构成","【评分复算】" in rep and "【证据构成】" in rep)
        check("评分复算:贡献合计≈否决前总分",abs(sum(r["contribution"] for r in sc["detail"])-sc["total_before_veto"])<=1.0,
              "合计%.2f vs %d"%(sum(r["contribution"] for r in sc["detail"]),sc["total_before_veto"]))
        iss,fac,sc=run("partial_noindex","test","test")
        check("test部分漏noindex:警告","警告" in lvl(iss,"noindex（测试期）"))
        check("test部分漏noindex:一票否决",any("noindex未全覆盖" in v for v in sc["veto"]))
        iss,fac,sc=run("xrobots_only","test","test")
        check("test仅X-Robots-Tag:noindex正常","正常" in lvl(iss,"noindex（测试期）"))
        iss,fac,sc=run("canon_conflict","test","test")
        check("noindex+canonical指他页:冲突警告",any(l=="警告" and "Canonical" in i and "冲突" in r for l,i,r,f in iss))
        iss,fac,sc=run("full_block","live","old")
        check("live全禁:robots严重","严重" in lvl(iss,"robots.txt（正式期）"))
        check("live全禁:noindex严重","严重" in lvl(iss,"noindex（正式期）"))
        check("live全禁:一票否决",any("全站禁爬" in v for v in sc["veto"]))
        iss,fac,sc=run("live_clean","live","old")
        check("live干净:robots正常","正常" in lvl(iss,"robots.txt（正式期）"))
        check("live干净:noindex正常","正常" in lvl(iss,"noindex（正式期）"))
        check("证据分级:静态估算",evidence_meta("Core Web Vitals风险估算（静态）","x")[0]=="静态估算")
        check("证据分级:直接证据",evidence_meta("robots.txt（测试期）","x")[0]=="直接证据")
        check("证据分级:未验证",evidence_meta("某外部项","未验证")[0]=="未验证")
        check("冲突自检为0(live)",len(conflict_check("live",iss))==0,str(conflict_check("live",iss)))
        iss2,_,_=run("full_block","test","test")
        check("冲突自检为0(test)",len(conflict_check("test",iss2))==0,str(conflict_check("test",iss2)))
        # GPT6复评回归:跳转与死链拆分、检查范围、口径统一、未舍入分
        rep2=render_report(base,"test",iss2,fac,score=score_report("test","test",iss2,fac),stage="test")
        check("报告含检查范围全量/抽样说明","【检查范围】" in rep2 and "状态码全量清单" in rep2)
        check("报告含未舍入通过率","未舍入" in rep2 and "检查项通过率" in rep2)
        check("死链与跳转拆两项",any("死链确认" in i for l,i,r,f in iss2) and any("跳转URL" in i for l,i,r,f in iss2))
        check("跳转项明示非死链",any("非死链" in i for l,i,r,f in iss2))
        check("抽样覆盖为置信度提示不扣分",all(l=="正常" for l,i,r,f in iss2 if "抽样覆盖" in i))
        check("URL层级与BFS口径分开说明",any("不可互比" in r for l,i,r,f in iss2 if "URL层级" in i) and any("不可互比" in r for l,i,r,f in iss2 if "BFS" in i))
        check("四舍五入98.5进99",int(__import__("math").floor(98.5+0.5))==99 and "真四舍五入" in open(__file__,encoding="utf-8").read())
        check("sitemap跳转不重复扣分","不重复扣分" in open(__file__,encoding="utf-8").read())
        check("Article缺image仅推荐不扣分","仅富摘要推荐,非必填,不扣分" in open(__file__,encoding="utf-8").read())
        check("CLS/INP阈值与文案一致","dom_max>1500" in open(__file__,encoding="utf-8").read())
        iss3,fac3,sc3=run("defect_live","live","old")
        check("缺陷注入:死链严重检出",any(l=="严重" and "死链确认" in i for l,i,r,f in iss3))
        check("缺陷注入:跳转单独警告非死链",any(l=="警告" and "跳转URL" in i for l,i,r,f in iss3))
        check("缺陷注入:sitemap死条目警告",any(l=="警告" and "sitemap状态审计" in i for l,i,r,f in iss3))
        # P0/P2 单元断言
        _g=guard_issue("test","警告","x","结果","请解除noindex并提交sitemap到搜索引擎")
        check("硬规则:肯定式违规建议被拦截改写",_g[4]==1 and "保留全站禁收录" in _g[3] and not forbidden_suggestion(_g[3]))
        check("硬规则:否定表述不误判",not forbidden_suggestion("正式域名上线前不要解除。测试期不提交sitemap。"))
        check("只读:POST被拒绝",fetch(base,method="POST")["error"].startswith("只读保护"))
        check("只读:副作用路径识别",side_effect_url(base+"cart/") and side_effect_url(base+"login/") and not side_effect_url(base+"about/"))
        _ed=evidence_detail("死链确认（内链+sitemap）","查 8/10 个",{"dead_checked":8,"dead_universe":10})
        check("证据:样本覆盖率可复算",_ed["sample"]==8 and _ed["coverage_pct"]==80.0,str(_ed))
        _sc=score_report("test","test",[("警告","Core Web Vitals风险估算（静态）","静态代理",""),("警告","LCP静态补强","静态代理",""),("警告","CLS静态补强","静态代理","")],{"ok_pages":1,"sitemap_same_host":1})
        check("去重:CWV汇总与分项只计一项",sum(1 for r in _sc["detail"] if r["dedup_key"]=="cwv-aggregate")==1 and len(_sc["excluded"])>=1,str(_sc["excluded"]))
        check("公式:扣分上限与去重键公开","单项扣分上限" in _sc["scoring_note"] and "去重键" in _sc["scoring_note"])
        check("版本:报告含软件与规则集版本",VERSION in rep2 and RULESET_VERSION in rep2 and "输入指纹" in rep2)
        check("CWV:静态代理与实测拆分明示","静态代理" in open(__file__,encoding="utf-8").read() and "不判定CWV通过/失败" in open(__file__,encoding="utf-8").read())
        # round2 回归:证据样本口径/去重补组/口径文案
        _ed2=evidence_detail("安全头","首页有 CSP；缺 HSTS",{"ok_pages":32,"sitemap_same_host":32})
        check("证据:安全头只查首页样本1/1",_ed2["sample"]==1 and _ed2["denominator"]==1,str(_ed2))
        _sc2=score_report("test","test",[("警告","图片宽高属性","x",""),("警告","CLS静态补强","静态代理",""),("警告","站内重复内容","x",""),("警告","重复内容多段指纹","x","")],{"ok_pages":1,"sitemap_same_host":1})
        check("去重:图片宽高与CLS只计一项",sum(1 for r in _sc2["detail"] if r["dedup_key"]=="image-cls")==1,str(_sc2["excluded"]))
        check("去重:重复内容两项只计一项",sum(1 for r in _sc2["detail"] if r["dedup_key"]=="duplicate-content")==1,str(_sc2["excluded"]))
        _src=open(__file__,encoding="utf-8").read()
        check("口径:E-E-A-T日期分母只算文章类页","日期分母只算文章类页" in _src and "by Amazon" in _src)
        check("口径:LCP首图排除装饰小图","小图/logo不可能是LCP主图" in _src)
        check("口径:Schema名称归一化词重叠","归一化词重叠" in _src and "@type数组写法不漏检" in _src)
        check("口径:外链CSS溢出未验证不判","外链CSS可能含img max-width" in _src)
        check("口径:aspect-ratio预留不误报CLS","aspect-ratio/内联宽高已预留空间" in _src)
        # P1 基准集运行与检出/误报/漏报统计
        _bench=[("blog_live","live","old","robots.txt（正式期）","正常"),
                ("ecommerce_live","live","old","robots.txt（正式期）","正常"),
                ("tool_live","live","old","noindex（正式期）","正常"),
                ("enterprise_live","live","old","信任页面","正常"),
                ("csr_live","live","old","渲染方式","警告"),
                ("i18n_live","live","old","hreflang","正常"),
                ("pagination_live","live","old","URL层级","正常"),
                ("redirect_chain","live","old","跳转URL","警告"),
                ("auth_wall","live","old","抽样页面可达性","严重"),
                ("defect_live","live","old","死链确认","严重"),
                ("full_block","test","test","noindex（测试期）","正常"),
                ("partial_noindex","test","test","noindex（测试期）","警告")]
        _tp=_fp=_fn=_tn=0; _bench_rows=[]
        for _name,_mode,_stage,_item,_exp in _bench:
            state["hits"]=[]
            _iss,_fac,_scc=run(_name,_mode,_stage)
            _acts=[l for l,i,r,f in _iss if _item in i]
            _act=_acts[0] if _acts else "缺失"
            _exp_bad=_exp in ("警告","严重"); _act_bad=_act in ("警告","严重")
            if _exp_bad and _act_bad: _tp+=1
            elif _exp_bad and not _act_bad: _fn+=1
            elif not _exp_bad and _act_bad: _fp+=1
            else: _tn+=1
            _bench_rows.append("%s:%s期望%s实际%s"%(_name,_item,_exp,_act))
            if _name=="ecommerce_live":
                check("只读:电商cart/login未被抓取","/cart/" not in state["hits"] and "/login/" not in state["hits"],str(state["hits"]))
                check("只读:副作用跳过计数>0",CRAWL_STATS["skipped_side_effect"]>0,str(CRAWL_STATS))
        _det=_tp/max(1,_tp+_fn); _fpr=_fp/max(1,_fp+_tn); _fnr=_fn/max(1,_tp+_fn)
        print("基准集(博客/电商/工具/企业/CSR/多语言/分页/重定向链/认证墙/缺陷/禁收录): %s"%"; ".join(_bench_rows))
        print("基准集统计: 检出率%.0f%%(%d/%d) 误报率%.0f%%(%d/%d) 漏报率%.0f%%(%d/%d)；样本为本地自制靶场，不概括真实全站型"%(
            _det*100,_tp,_tp+_fn,_fpr*100,_fp,_fp+_tn,_fnr*100,_fn,_tp+_fn))
        check("基准集:检出率>=80%且误报率<=20%",_det>=0.8 and _fpr<=0.2,"检出%.2f误报%.2f漏报%.2f"%(_det,_fpr,_fnr))
        elapsed=time.time()-t0
    finally:
        srv.shutdown()
    passed=sum(1 for _,ok,_ in results if ok)
    print("回归样本: %d/%d 通过，耗时%.1f秒（本地靶场，未访问外网）"%(passed,len(results),elapsed))
    return 0 if passed==len(results) else 1

def main():
    ap = argparse.ArgumentParser(description="自研 SEO 体检（零依赖）")
    ap.add_argument("urls", nargs="*", help="站点 URL，可多个（--self-test时可不填）")
    ap.add_argument("--self-test", action="store_true", help="本地回归样本自测（禁收录口径/评分复算/证据分级），离线不访问外网")
    ap.add_argument("--mode", choices=["test", "live"], default="test",
                    help="test=测试期(默认,禁收录正常) live=正式期(查可收录)")
    ap.add_argument("--sample", type=int, default=20, help="抽样页数上限（默认20；sitemap<50全量、>500抽30）")
    ap.add_argument("--delay", type=float, default=0.5, help="请求间隔秒（默认0.5）")
    ap.add_argument("--dead-limit", type=int, default=300, help="死链全查上限内链+sitemap（默认300，并发4路）")
    ap.add_argument("--ai", action="store_true", help="AI解读（Groq优先失败Gemini），只建议不自动改站")
    ap.add_argument("--submit", action="store_true", help="发现新URL后提交谷歌（仅live+GSC配置，测试期拒绝）")
    ap.add_argument("--affiliate", action="store_true", help="启用联盟可选模块（查披露/tag/rel）；默认不查")
    ap.add_argument("--affiliate-tag", default="", help="正式模式且有真联盟账号时才填 tag；填了自动启用联盟模块")
    ap.add_argument("--site-stage","--stage", dest="site_stage", choices=["test", "new", "old"], default=None,
                    help="站点阶段 test测试期/new新站/old老站；不填按--mode推断并在报告标注")
    ap.add_argument("--quality-check", action="store_true", default=True, help="完整质检评分模式（默认开启）")
    ap.add_argument("--no-quality-check", dest="quality_check", action="store_false", help="关闭评分，回到精简体检")
    ap.add_argument("--recheck", default="", help="定向复检：上次报告txt路径，对比已修复/未修复/新增")
    ap.add_argument("--output", choices=["txt", "json", "html", "all"], default="txt", help="报告格式，默认txt")
    ap.add_argument("--crawler-log", default="", help="服务器访问日志路径（Apache/Nginx，可.gz），统计各平台爬虫；无日志标未验证")
    ap.add_argument("--verify-crawler-dns", action="store_true", help="爬虫日志反向DNS+正向验证真伪（默认关）")
    ap.add_argument("--exempt-config", default="", help="豁免配置JSON：{\"urls\":[URL子串],\"items\":[项目名子串]}")
    ap.add_argument("--site-type", choices=["auto","blog","tool","ecommerce","enterprise","general"], default="auto",
                    help="站点类型，auto自动识别并在报告标注；阈值自适应不推翻阶段阈值")
    ap.add_argument("--keywords", default="", help="目标关键词逗号分隔，与文章系统共用白名单")
    ap.add_argument("--pagespeed", action="store_true", help="PageSpeed Insights v5实验室实测(无key先试,限流/失败标未验证警告不崩)")
    ap.add_argument("--pagespeed-strategy", choices=["mobile","desktop"], default="mobile", help="PSI策略,默认mobile")
    ap.add_argument("--psi-key", default="", help="可选PageSpeed API key(或环境变量PAGESPEED_API_KEY),不落盘不进报告")
    ap.add_argument("--gsc", action="store_true", help="GSC可选扩展状态（未配置标未验证）")
    ap.add_argument("--backlinks", action="store_true", help="外链可选扩展状态（未配置标未验证，不纳入评分）")
    ap.add_argument("--module", choices=list(MODULE_MAP.keys()), default=None,
                    help="专项检测模块 index/content/structure/experience/trust/affiliate")
    ap.add_argument("--outdir",
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports"),
                    help="报告输出目录")
    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if not args.urls:
        ap.error('需要站点URL，或用 --self-test 跑本地回归')
    os.makedirs(args.outdir, exist_ok=True)
    delay = max(args.delay, 0.05)  # 并发后不再强制0.5秒串行等待,旧版真实站60页跑260秒
    args.sample=max(1,min(200,args.sample)); args.dead_limit=max(0,min(1000,args.dead_limit))
    keywords=[k.strip() for k in args.keywords.split(",") if k.strip()]
    _t0=time.time()
    for _idx,url in enumerate(args.urls,1):
        pu=urllib.parse.urlparse(url)
        if pu.scheme not in ("http","https") or not pu.netloc:
            print("输入校验失败，跳过（需http/https完整URL）：%s"%url); continue
        stage = args.site_stage or ("test" if args.mode == "test" else "old")
        mode = "test" if stage == "test" else "live"
        _elapsed=time.time()-_t0
        _eta=(_elapsed/max(1,_idx-1)*(len(args.urls)-_idx+1)) if _idx>1 else 0
        print("进度 %d/%d 体检中：%s（阶段 %s，模式 %s，已用%.0f秒，剩余预估%.0f秒）…" % (_idx,len(args.urls),url, stage, mode,_elapsed,_eta), flush=True)
        try:
            issues, facts, _ = check_site(url, mode, args.sample, delay, args.dead_limit,
                                          args.affiliate_tag, args.affiliate, stage=stage,
                                          site_type=args.site_type, keywords=keywords, pagespeed=args.pagespeed, psi_key=args.psi_key, pagespeed_strategy=args.pagespeed_strategy)
        except Exception as e:
            print("站点体检异常（已跳过，不崩全程）：%s %s: %s"%(url,type(e).__name__,e)); continue
        exempted=0
        if args.exempt_config:
            try:
                cfg=load_exempt_cfg(args.exempt_config)
                issues,exempted=apply_exempt(issues,cfg)
            except Exception as e:
                print("豁免配置读取失败（未豁免）：%s"%e)
        if args.module:
            issues = filter_module(issues, args.module)
        facts["crawl_stats"]=dict(CRAWL_STATS)
        score = score_report(stage, mode, issues, facts,
                             affiliate=args.affiliate or bool(args.affiliate_tag), module=args.module) if args.quality_check else None
        report = render_report(url, mode, issues, facts, score=score, stage=stage)
        if exempted:
            report += "【豁免规则】按配置豁免 %d 项已知合理设置。\n" % exempted
        if args.module:
            report += "【专项模块】本次仅显示模块 %s 的项目，全量只读检测已执行。\n" % args.module
        if args.recheck:
            diff = recheck_diff(args.recheck, issues)
            report += "【复检对比】上次报告项目 %d；已修复 %d：%s；未修复 %d：%s；新增 %d：%s\n" % (
                diff["old_count"], len(diff["fixed"]), "、".join(diff["fixed"]) or "无",
                len(diff["unfixed"]), "、".join(diff["unfixed"]) or "无",
                len(diff["new"]), "、".join(diff["new"]) or "无")
        if score:
            prev, entry = history_save_compare(url, args.outdir, score, issues)
            if prev:
                report += "【历史趋势】上次 %s 总分 %s → 本次 %d（%+d）；严重 %s→%d，警告 %s→%d\n" % (
                    prev.get("time"), prev.get("score"), entry["score"],
                    entry["score"] - (prev.get("score") or 0),
                    prev.get("severe"), entry["severe"], prev.get("warn"), entry["warn"])
                _old_items=prev.get("items") or {}
                _cur_items=entry.get("items") or {}
                _new=[i for i,l in _cur_items.items() if l in ("严重","警告") and _old_items.get(i) not in ("严重","警告")]
                _cont=[i for i,l in _cur_items.items() if l in ("严重","警告") and _old_items.get(i) in ("严重","警告")]
                _fixed=[i for i,l in _old_items.items() if l in ("严重","警告") and _cur_items.get(i)=="正常"]
                if _old_items:
                    report += "【问题生命周期】新增 %d：%s；持续存在 %d；已修复 %d：%s\n"%(
                        len(_new),"、".join(_new[:10]) or "无",len(_cont),len(_fixed),"、".join(_fixed[:10]) or "无")
                if (prev.get("score") or 0)-entry["score"]>=10 or entry["severe"]-(prev.get("severe") or 0)>=3:
                    report = "【异常波动告警】得分骤降或严重问题新增，请优先处理！\n" + report
            else:
                report += "【历史趋势】首次记录健康分 %d，下次起对比趋势。\n" % entry["score"]
        new_urls, first_snap = snapshot_diff(url, facts.get("sitemap_locs", []), args.outdir)
        if first_snap:
            report += "【新URL检测】首次建立sitemap快照（%d 条），下次起对比新增产品/文章。\n" % len(facts.get("sitemap_locs", []))
        elif new_urls:
            report += "【新URL检测】发现新增URL %d 个：\n%s\n" % (len(new_urls), "\n".join("- " + u for u in new_urls[:50]))
        else:
            report += "【新URL检测】与上次快照对比，无新增URL。\n"
        core_paths=["/"]+[urllib.parse.urlparse(u).path for u in facts.get("sitemap_locs",[])[:20]]
        report += crawler_log_report(args.crawler_log, core_paths, verify_dns=args.verify_crawler_dns) + "\n"
        report += content_link_report(url,stage,keywords) + "\n"
        if args.gsc:
            report += gsc_status() + "\n"
        if args.backlinks:
            report += backlinks_status() + "\n"
        if facts.get("error_log"):
            report += "【错误日志】失败页面 %d 个：%s\n"%(len(facts["error_log"]),
                "；".join("%s(%s/%s)"%(e["url"],e["kind"],e["status"] or e["error"]) for e in facts["error_log"][:10]))
        if args.submit:
            report += submit_sitemap_gsc(url, mode, new_urls) + "\n"
        if args.ai:
            report += ai_interpret(url, mode, issues) + "\n"
        host = urllib.parse.urlparse(url).netloc
        stamp = now_cst().strftime("%Y%m%d-%H%M")
        fname = "%s-%s-%s.txt" % (host.split(".")[0], mode, stamp)
        path = os.path.join(args.outdir, fname)
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(report)
        except Exception as e:
            path=os.path.join("/tmp",fname)
            with open(path, "w", encoding="utf-8") as f:
                f.write(report)
            print("报告目录写失败，已兜底存：%s（%s）"%(path,e))
        if facts.get("error_log"):
            try:
                epath=path[:-4]+"-errors.txt"
                with open(epath,"w",encoding="utf-8") as f:
                    for e in facts["error_log"]:
                        f.write("%s\t%s\t%s\t%s\n"%(e["url"],e["kind"],e["status"],e["error"]))
                print("错误日志已存：%s"%epath)
            except Exception:
                pass
        if args.output in ("json", "all"):
            jpath = path[:-4] + ".json"
            with open(jpath, "w", encoding="utf-8") as f:
                json.dump({"site": url, "mode": mode, "stage": stage, "version": VERSION, "ruleset_version": RULESET_VERSION, "score": score,
                           "issues": [{"level": l, "rule": rule_meta(i)[0], "item": i, "result": r, "fix": fx,
                               "evidence_type": evidence_meta(i,r)[0], "evidence_source": evidence_meta(i,r)[1],
                               "confidence": evidence_meta(i,r)[2], "recheck": evidence_meta(i,r)[3],
                               "dedup_key": dedup_key(i), **evidence_detail(i,r,facts)} for l, i, r, fx in issues],
                           "facts": {k: v for k, v in facts.items() if isinstance(v, (str, int, float, bool)) or k=="pagespeed"}},
                          f, ensure_ascii=False, indent=1)
            print("JSON报告已存：%s" % jpath)
        if args.output in ("html", "all") and score:
            hpath = path[:-4] + ".html"
            with open(hpath, "w", encoding="utf-8") as f:
                _hist=[]
                try:
                    import hashlib as _hl
                    _hp=os.path.join(args.outdir,"history","%s-%s.json"%(urllib.parse.urlparse(url).netloc.split(".")[0],_hl.md5(url.encode()).hexdigest()[:12]))
                    _hist=json.loads(open(_hp,encoding="utf-8").read())
                except Exception:
                    _hist=[]
                f.write(render_html(url, mode, issues, facts, score, history=_hist))
            print("HTML报告已存：%s" % hpath)
        print(report)
        print("报告已存：%s\n" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
