#!/usr/bin/env python3
import requests, sys, time, os
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from datetime import datetime
from bs4 import BeautifulSoup

RED="\033[91m";GREEN="\033[92m";YELLOW="\033[93m";CYAN="\033[96m";BOLD="\033[1m";DIM="\033[2m";RESET="\033[0m"

def load_payloads(filepath="payloads.txt"):
    try:
        with open(filepath,"r") as f:
            p=[l.strip() for l in f if l.strip() and not l.startswith("#")]
        if not p: print(f"{RED}[x]{RESET} Empty payloads."); sys.exit(1)
        print(f"{GREEN}[+]{RESET} Loaded {BOLD}{len(p)}{RESET} payloads from '{filepath}'")
        return p
    except FileNotFoundError:
        print(f"{RED}[x]{RESET} '{filepath}' not found!"); sys.exit(1)

XSS_PAYLOADS=load_payloads("payloads.txt")

def banner():
    print(f"""
{CYAN}{BOLD}
 ██╗  ██╗███████╗███████╗    ███████╗██╗███╗   ██╗██████╗ ███████╗██████╗
 ╚██╗██╔╝██╔════╝██╔════╝    ██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
  ╚███╔╝ ███████╗███████╗    █████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
  ██╔██╗ ╚════██║╚════██║    ██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
 ██╔╝ ██╗███████║███████║    ██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
 ╚═╝  ╚═╝╚══════╝╚══════╝    ╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝
{RESET}
{DIM}  Automated XSS Vulnerability Detection | Cyber Wolf Team{RESET}
{YELLOW}  Use only on systems you own or have explicit permission to test{RESET}
""")

def log_info(m): print(f"{CYAN}[*]{RESET} {m}")
def log_warn(m): print(f"{YELLOW}[!]{RESET} {m}")
def log_vuln(param,payload,url):
    print(f"\n{RED}{BOLD}╔══════════════════════════════════════╗\n║  XSS VULNERABILITY FOUND             ║\n╚══════════════════════════════════════╝{RESET}\n  {BOLD}Param  :{RESET} {YELLOW}{param}{RESET}\n  {BOLD}Payload:{RESET} {RED}{payload}{RESET}\n  {BOLD}URL    :{RESET} {url}\n")
def log_safe(p): print(f"{GREEN}  [safe]{RESET} '{p}' — no XSS detected")

def get_forms(url,session):
    try:
        r=session.get(url,timeout=8)
        return BeautifulSoup(r.content,"html.parser").find_all("form")
    except Exception as e:
        log_warn(f"Could not fetch forms: {e}"); return []

def get_form_details(form):
    inputs=[]
    for t in form.find_all(["input","textarea","select"]):
        n=t.attrs.get("name")
        if n: inputs.append({"name":n,"type":t.attrs.get("type","text"),"value":t.attrs.get("value","")})
    return {"action":form.attrs.get("action","").lower(),"method":form.attrs.get("method","get").lower(),"inputs":inputs}

def live_bar(idx,total,stats,payload):
    print(f"\r{CYAN}[{idx}/{total}]{RESET}  "
          f"{GREEN}Vuln:{stats['vulnerable']}{RESET}  "
          f"Safe:{stats['safe']}  "
          f"{YELLOW if stats['errors'] else ''}Err:{stats['errors']}{RESET}  "
          f"» {(payload[:38]+'...') if len(payload)>38 else payload:<41}",
          end="",flush=True)

def scan_url_params(url,session,results,stats):
    parsed=urlparse(url); params=parse_qs(parsed.query)
    if not params: log_warn("No GET parameters found."); return
    log_info(f"Found {len(params)} URL param(s): {list(params.keys())}"); print()
    total=len(XSS_PAYLOADS)
    for param in params:
        pv=ps=pe=0
        for idx,payload in enumerate(XSS_PAYLOADS,1):
            tp={k:v[0] for k,v in params.items()}; tp[param]=payload
            test_url=urlunparse(parsed._replace(query=urlencode(tp)))
            live_bar(idx,total,stats,payload)
            try:
                resp=session.get(test_url,timeout=8); stats["tested"]+=1
                if payload in resp.text:
                    print(); log_vuln(param,payload,test_url)
                    results.append({"type":"GET Param","param":param,"payload":payload,"url":test_url})
                    stats["vulnerable"]+=1; pv+=1
                else:
                    stats["safe"]+=1; ps+=1
            except Exception as e:
                print(); log_warn(f"Request failed: {e}"); stats["errors"]+=1; pe+=1
            time.sleep(0.10)
        print()
        if pv==0: log_safe(param)
        print(f"  {DIM}['{param}'] Tested:{pv+ps+pe}  {GREEN if pv else ''}Vuln:{pv}{RESET}  Safe:{ps}  {YELLOW if pe else ''}Err:{pe}{RESET}\n")

def scan_forms(base_url,session,results,stats):
    forms=get_forms(base_url,session)
    if not forms: log_warn("No HTML forms found."); return
    log_info(f"Found {len(forms)} form(s)."); print()
    total=len(XSS_PAYLOADS)
    for fidx,form in enumerate(forms,1):
        d=get_form_details(form); method=d["method"]; action=d["action"]
        target=(action if action.startswith("http") else (base_url.rstrip("/")+"/"+action.lstrip("/") if action else base_url))
        print(f"{DIM}  Form #{fidx} | {method.upper()} | {target}{RESET}")
        text_inputs=[i for i in d["inputs"] if i["type"] not in ("submit","hidden","button")]
        if not text_inputs: log_warn(f"  Form #{fidx} — no testable fields, skipping."); continue
        for field in text_inputs:
            fname=field["name"]; pv=ps=pe=0
            for idx,payload in enumerate(XSS_PAYLOADS,1):
                data={i["name"]:(payload if i["name"]==fname else i["value"]) for i in d["inputs"]}
                live_bar(idx,total,stats,payload)
                try:
                    resp=(session.post(target,data=data,timeout=8) if method=="post" else session.get(target,params=data,timeout=8))
                    stats["tested"]+=1
                    if payload in resp.text:
                        print(); log_vuln(fname,payload,target)
                        results.append({"type":f"Form #{fidx} ({method.upper()})","param":fname,"payload":payload,"url":target})
                        stats["vulnerable"]+=1; pv+=1
                    else:
                        stats["safe"]+=1; ps+=1
                except Exception as e:
                    print(); log_warn(f"Request error: {e}"); stats["errors"]+=1; pe+=1
                time.sleep(0.10)
            print()
            if pv==0: log_safe(fname)
            print(f"  {DIM}['{fname}'] Tested:{pv+ps+pe}  {GREEN if pv else ''}Vuln:{pv}{RESET}  Safe:{ps}  {YELLOW if pe else ''}Err:{pe}{RESET}\n")

def print_report(url,results,stats,start_time):
    e=round(time.time()-start_time,2)
    t=stats["tested"]; v=stats["vulnerable"]; s=stats["safe"]; er=stats["errors"]
    sk=len(XSS_PAYLOADS)-t
    sp=round(s/t*100,1) if t else 0; vp=round(v/t*100,1) if t else 0; ep=round(er/t*100,1) if t else 0
    print(f"""
{CYAN}{BOLD}{'='*60}
  SCAN REPORT
{'='*60}{RESET}
  Target    : {url}
  Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  Scan Time : {e}s

{BOLD}  Payload Execution Breakdown{RESET}
  {"─"*40}
  Total Loaded            : {BOLD}{len(XSS_PAYLOADS)}{RESET}
  Total Requests Sent     : {BOLD}{t}{RESET}

  {GREEN}{BOLD}  Executed & Safe        : {s}{RESET}  ({sp}%)
  {RED}{BOLD}  Executed & Vulnerable  : {v}{RESET}  ({vp}%)
  {YELLOW}{BOLD}  Errors (not processed) : {er}{RESET}  ({ep}%)
  {DIM}  Skipped (no endpoint)  : {sk}{RESET}
  {"─"*40}""")
    if not results:
        print(f"\n  {GREEN}{BOLD}[OK]  No XSS vulnerabilities detected.{RESET}")
    else:
        print(f"\n  {RED}{BOLD}[!!]  {len(results)} vulnerability/vulnerabilities confirmed!{RESET}\n")
        for i,r in enumerate(results,1):
            print(f"  #{i}  Type:{r['type']}  Param:{r['param']}\n      Payload: {r['payload']}\n      URL: {r['url']}\n")
    print(f"\n  {YELLOW}Remediation:{RESET} HTML-encode output | CSP headers | server-side validation\n{CYAN}{'='*60}{RESET}\n")

def generate_html_report(url,results,stats,start_time):
    e=round(time.time()-start_time,2)
    ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fname="xss_report_"+datetime.now().strftime("%Y%m%d_%H%M%S")+".html"

    total=stats["tested"]; v=stats["vulnerable"]; s=stats["safe"]; er=stats["errors"]
    sk=len(XSS_PAYLOADS)-total
    sp=round(s/total*100,1) if total else 0
    vp=round(v/total*100,1) if total else 0
    ep=round(er/total*100,1) if total else 0
    skp=round(sk/len(XSS_PAYLOADS)*100,1) if XSS_PAYLOADS else 0

    badge='<span class="badge vuln">VULNERABLE</span>' if results else '<span class="badge safe">CLEAN</span>'

    # Donut gradient
    vd=round(v/len(XSS_PAYLOADS)*360) if XSS_PAYLOADS else 0
    sd=round(s/len(XSS_PAYLOADS)*360) if XSS_PAYLOADS else 0
    ed=round(er/len(XSS_PAYLOADS)*360) if XSS_PAYLOADS else 0
    kd=360-vd-sd-ed
    donut=(f"conic-gradient(#EF4444 0deg {vd}deg,#22C55E {vd}deg {vd+sd}deg,"
           f"#EAB308 {vd+sd}deg {vd+sd+ed}deg,#2A1D4A {vd+sd+ed}deg 360deg)")

    # Vuln rows
    vrows=""
    if results:
        for i,r in enumerate(results,1):
            sp2=r["payload"].replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")
            su=r["url"].replace("&","&amp;")
            vrows+=f'<tr><td class="num">#{i}</td><td><span class="tag">{r["type"]}</span></td><td><code class="cp">{r["param"]}</code></td><td><code class="cy">{sp2}</code></td><td><a class="ul" href="{su}" target="_blank">View</a></td></tr>'
    else:
        vrows='<tr><td colspan="5" class="nv">No XSS vulnerabilities detected.</td></tr>'

    # Category rows
    cats=[
        ("Basic Script",  [p for p in XSS_PAYLOADS if "<script" in p.lower() and "svg" not in p.lower()]),
        ("Image Tag",     [p for p in XSS_PAYLOADS if "<img" in p.lower()]),
        ("SVG Vector",    [p for p in XSS_PAYLOADS if "<svg" in p.lower()]),
        ("Input/Form",    [p for p in XSS_PAYLOADS if any(t in p.lower() for t in ["<input","<select","<textarea","<button"])]),
        ("Body/HTML",     [p for p in XSS_PAYLOADS if any(t in p.lower() for t in ["<body","<div","<details","<marquee","<html"])]),
        ("Quote Breakout",[p for p in XSS_PAYLOADS if p[:2] in ('">','\'>',"</","\";" ) or p[:2] in ("'-","`-")]),
        ("JS URI",        [p for p in XSS_PAYLOADS if "javascript:" in p.lower()]),
        ("Encoded",       [p for p in XSS_PAYLOADS if p.startswith("%3C") or p.startswith("&#") or "atob(" in p or "fromCharCode" in p]),
        ("Filter Bypass", [p for p in XSS_PAYLOADS if "<ScR" in p or "<<" in p or "window[" in p or "<video" in p or "<audio" in p]),
    ]
    tp2=max(len(XSS_PAYLOADS),1)
    crows="".join(f'<tr><td>{c}</td><td class="num">{len(pl)}</td><td><div class="bw"><div class="b" style="width:{min(int(len(pl)/tp2*100),100)}%"></div></div></td></tr>' for c,pl in cats)

    remeds=[
        ("HTML-Encode Output","Escape &lt; &gt; &amp; &quot; before rendering. Use your framework's auto-escaping."),
        ("Content Security Policy","Add a strict CSP header to block inline scripts and limit trusted origins."),
        ("Server-Side Validation","Whitelist expected input. Reject or sanitize HTML/JS on the server."),
        ("Secure Cookie Flags","Set HttpOnly and Secure flags on session cookies to prevent theft via XSS."),
        ("Safe DOM APIs","Avoid innerHTML. Use textContent or createElement instead."),
        ("Regular Audits","Run scans at every deployment. Combine with code review and responsible disclosure."),
    ]
    rhtml="".join(f'<div class="ri"><div class="rt">{t}</div><div class="rd">{d}</div></div>' for t,d in remeds)

    html=f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>XSS Report — {ts}</title>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',Arial,sans-serif;background:#0B0818;color:#D0C8F0;padding-bottom:60px}}
a{{color:#A78BFA}}
.hdr{{background:linear-gradient(135deg,#1A0D2E,#0F172A);border-bottom:2px solid #6C3FC7;padding:32px 44px 24px;overflow:hidden;position:relative}}
.hdr::before{{content:'';position:absolute;inset:0;background:repeating-linear-gradient(90deg,transparent,transparent 60px,rgba(108,63,199,.04) 60px,rgba(108,63,199,.04) 61px)}}
.ht{{display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:14px;position:relative}}
.logo{{display:flex;align-items:center;gap:13px}}
.li{{width:50px;height:50px;background:linear-gradient(135deg,#6C3FC7,#A855F7);border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:24px;box-shadow:0 0 18px rgba(168,85,247,.4)}}
.lt h1{{font-size:21px;font-weight:700;color:#E9D5FF}}.lt p{{font-size:11px;color:#7C6A9E;margin-top:3px}}
.badge{{padding:6px 18px;border-radius:20px;font-size:12px;font-weight:700;letter-spacing:.5px;align-self:flex-start}}
.badge.vuln{{background:rgba(239,68,68,.15);color:#F87171;border:1px solid rgba(239,68,68,.35)}}
.badge.safe{{background:rgba(34,197,94,.12);color:#4ADE80;border:1px solid rgba(34,197,94,.3)}}
.hm{{display:flex;flex-wrap:wrap;gap:26px;margin-top:22px;position:relative}}
.mi{{display:flex;flex-direction:column;gap:3px}}
.ml{{font-size:10px;text-transform:uppercase;letter-spacing:1.2px;color:#6B5A8A;font-weight:600}}
.mv{{font-size:13px;color:#C4B5FD;font-family:'Courier New',monospace}}
.main{{max-width:1100px;margin:0 auto;padding:36px 22px 0}}
.wbar{{background:rgba(251,191,36,.07);border:1px solid rgba(251,191,36,.2);border-radius:10px;padding:12px 18px;margin-bottom:24px;font-size:12.5px;color:#FCD34D}}
/* Exec summary */
.es{{background:#120D22;border:1px solid #2A1D4A;border-radius:14px;margin-bottom:26px;overflow:hidden}}
.sh{{background:linear-gradient(90deg,#1E1040,#160E30);padding:15px 22px;border-bottom:1px solid #2A1D4A}}
.sh h2{{font-size:14px;font-weight:600;color:#E2D9FF}}
.eb{{display:flex;align-items:stretch;flex-wrap:wrap}}
/* Donut */
.dw{{padding:30px 36px;display:flex;flex-direction:column;align-items:center;gap:14px;border-right:1px solid #1E1535;min-width:210px}}
.dn{{width:124px;height:124px;border-radius:50%;background:{donut};position:relative}}
.dn::after{{content:'';position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:70px;height:70px;border-radius:50%;background:#120D22}}
.dl{{font-size:11px;color:#7C6A9E;text-align:center;line-height:1.8}}
/* Stat bars */
.sb{{flex:1;padding:26px 30px;display:flex;flex-direction:column;gap:16px;min-width:280px}}
.sr{{display:flex;flex-direction:column;gap:5px}}
.st{{display:flex;justify-content:space-between;align-items:baseline}}
.sl{{font-size:12px;font-weight:600}}
.sc{{font-size:20px;font-weight:700;font-family:'Courier New',monospace}}
.ss{{font-size:11px;color:#5C4A7A;margin-top:-2px}}
.sw{{background:#1A1030;border-radius:6px;height:9px;overflow:hidden}}
.sf{{height:100%;border-radius:6px;min-width:4px}}
.sv .sl,.sv .sc{{color:#F87171}} .sv .sf{{background:linear-gradient(90deg,#EF4444,#F87171)}}
.sk .sl,.sk .sc{{color:#4ADE80}} .sk .sf{{background:linear-gradient(90deg,#16A34A,#4ADE80)}}
.se .sl,.se .sc{{color:#FACC15}} .se .sf{{background:linear-gradient(90deg,#CA8A04,#FACC15)}}
.sq .sl,.sq .sc{{color:#7C6A9E}} .sq .sf{{background:linear-gradient(90deg,#3D2E5A,#6B5A8A)}}
/* Totals */
.tr{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));border-top:1px solid #1E1535}}
.tc{{padding:15px 20px;text-align:center;border-right:1px solid #1E1535}}
.tc:last-child{{border-right:none}}
.tc .v{{font-size:24px;font-weight:700;font-family:'Courier New',monospace;color:#C4B5FD}}
.tc .l{{font-size:10px;text-transform:uppercase;letter-spacing:1px;color:#5C4A7A;margin-top:3px}}
/* Sec */
.sec{{background:#120D22;border:1px solid #2A1D4A;border-radius:14px;margin-bottom:26px;overflow:hidden}}
table{{width:100%;border-collapse:collapse}}
th{{background:#1A1030;color:#9585BB;font-size:11px;text-transform:uppercase;letter-spacing:1px;padding:12px 18px;text-align:left;font-weight:600}}
td{{padding:13px 18px;border-top:1px solid #1E1535;vertical-align:middle;font-size:13px}}
tr:hover td{{background:rgba(108,63,199,.06)}}
.num{{color:#7C6A9E;font-family:monospace;text-align:center}}
.tag{{background:rgba(168,85,247,.15);color:#C084FC;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;white-space:nowrap}}
code.cp{{background:rgba(34,197,94,.1);color:#4ADE80;padding:3px 8px;border-radius:5px;font-size:12px}}
code.cy{{background:rgba(239,68,68,.1);color:#FCA5A5;padding:3px 8px;border-radius:5px;font-size:11.5px;word-break:break-all}}
.ul{{font-size:12px;padding:4px 11px;background:rgba(108,63,199,.2);border-radius:6px}}
.nv{{text-align:center;color:#4ADE80;padding:26px;font-size:14px}}
.bw{{background:#1A1030;border-radius:4px;height:8px;overflow:hidden}}
.b{{height:100%;background:linear-gradient(90deg,#6C3FC7,#A855F7);border-radius:4px;min-width:4px}}
/* Remed */
.rg{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}}
.ri{{padding:17px 21px;border-top:1px solid #1E1535}}
.ri:nth-child(odd){{border-right:1px solid #1E1535}}
.rt{{font-size:13px;font-weight:600;color:#E2D9FF;margin-bottom:4px}}
.rd{{font-size:12px;color:#7C6A9E;line-height:1.55}}
.footer{{margin-top:44px;text-align:center;font-size:11px;color:#3D2E5A;line-height:1.8}}
.footer span{{color:#5C4A7A}}
</style></head><body>

<div class="hdr">
<div class="ht">
<div class="logo"><div class="li">&#x1F43A;</div><div class="lt"><h1>XSS Finder &mdash; Scan Report</h1><p>Cyber Wolf Team &middot; Mini Project &middot; Authorized Testing Only</p></div></div>
{badge}
</div>
<div class="hm">
<div class="mi"><span class="ml">Target</span><span class="mv">{url}</span></div>
<div class="mi"><span class="ml">Timestamp</span><span class="mv">{ts}</span></div>
<div class="mi"><span class="ml">Duration</span><span class="mv">{e}s</span></div>
<div class="mi"><span class="ml">Payloads Loaded</span><span class="mv">{len(XSS_PAYLOADS)}</span></div>
</div>
</div>

<div class="main">
<div class="wbar">&#9888; This report is for <strong>authorized security testing only</strong>. Unauthorized testing is illegal.</div>

<div class="es">
<div class="sh"><h2>&#128202; Payload Execution Summary</h2></div>
<div class="eb">
  <div class="dw">
    <div class="dn"></div>
    <div class="dl"><span style="color:#F87171">&#9632;</span> Vulnerable &nbsp;<span style="color:#4ADE80">&#9632;</span> Safe<br><span style="color:#FACC15">&#9632;</span> Errors &nbsp;<span style="color:#3D2E5A">&#9632;</span> Skipped</div>
  </div>
  <div class="sb">
    <div class="sr sv">
      <div class="st"><span class="sl">&#128680; Executed &amp; Vulnerable</span><span class="sc">{v}</span></div>
      <div class="ss">Payload reflected in response &mdash; {vp}% of requests sent</div>
      <div class="sw"><div class="sf" style="width:{vp}%"></div></div>
    </div>
    <div class="sr sk">
      <div class="st"><span class="sl">&#10003; Executed &amp; Safe</span><span class="sc">{s}</span></div>
      <div class="ss">Sent &amp; processed, no reflection &mdash; {sp}% of requests sent</div>
      <div class="sw"><div class="sf" style="width:{sp}%"></div></div>
    </div>
    <div class="sr se">
      <div class="st"><span class="sl">&#9888; Errors — Not Processed</span><span class="sc">{er}</span></div>
      <div class="ss">Timeout / connection failure &mdash; {ep}% of requests sent</div>
      <div class="sw"><div class="sf" style="width:{ep}%"></div></div>
    </div>
    <div class="sr sq">
      <div class="st"><span class="sl">&#8212; Skipped</span><span class="sc">{sk}</span></div>
      <div class="ss">No injection point found &mdash; {skp}% of total payloads</div>
      <div class="sw"><div class="sf" style="width:{skp}%"></div></div>
    </div>
  </div>
</div>
<div class="tr">
<div class="tc"><div class="v">{len(XSS_PAYLOADS)}</div><div class="l">Loaded</div></div>
<div class="tc"><div class="v">{total}</div><div class="l">Sent</div></div>
<div class="tc"><div class="v" style="color:#F87171">{v}</div><div class="l">Vulnerable</div></div>
<div class="tc"><div class="v" style="color:#4ADE80">{s}</div><div class="l">Safe</div></div>
<div class="tc"><div class="v" style="color:#FACC15">{er}</div><div class="l">Errors</div></div>
<div class="tc"><div class="v">{sk}</div><div class="l">Skipped</div></div>
</div>
</div>

<div class="sec">
<div class="sh"><h2>&#128680; Vulnerability Findings &mdash; {len(results)} result{'s' if len(results)!=1 else ''}</h2></div>
<table><thead><tr><th style="width:48px">#</th><th>Type</th><th>Parameter</th><th>Payload</th><th style="width:80px">URL</th></tr></thead>
<tbody>{vrows}</tbody></table>
</div>

<div class="sec">
<div class="sh"><h2>&#128230; Payload Category Coverage</h2></div>
<table><thead><tr><th>Category</th><th style="width:70px">Count</th><th>Coverage</th></tr></thead>
<tbody>{crows}</tbody></table>
</div>

<div class="sec">
<div class="sh"><h2>&#128737; Remediation Recommendations</h2></div>
<div class="rg">{rhtml}</div>
</div>
</div>

<div class="footer">
<p>Generated by <span>XSS Finder v1.0</span> &middot; Cyber Wolf Team &middot; <span>{ts}</span></p>
<p>For authorized educational and security testing only.</p>
</div>
</body></html>"""

    try:
        with open(fname,"w",encoding="utf-8") as f: f.write(html)
        print(f"\n{GREEN}{BOLD}[+] HTML report saved:{RESET} {CYAN}{os.path.abspath(fname)}{RESET}")
        print(f"{DIM}    Open with: firefox {fname} &{RESET}\n")
    except Exception as ex:
        print(f"\n{YELLOW}[!]{RESET} Could not save report: {ex}")

def main():
    banner()
    url=(sys.argv[1] if len(sys.argv)>1 else input(f"{CYAN}[?]{RESET} Enter target URL: ").strip())
    if not url.startswith("http"): url="http://"+url
    print(f"\n{BOLD}  Target   : {YELLOW}{url}{RESET}\n  Payloads : {GREEN}{BOLD}{len(XSS_PAYLOADS)}{RESET} from payloads.txt\n")
    print(f"{DIM}{'─'*60}{RESET}\n")
    session=requests.Session()
    session.headers.update({"User-Agent":"XSSFinder/1.0 (Educational Security Scanner)"})
    stats={"tested":0,"vulnerable":0,"safe":0,"errors":0}
    results=[]; start_time=time.time()
    print(f"{BOLD}{CYAN}[ Phase 1 ] Scanning URL Parameters...{RESET}\n")
    scan_url_params(url,session,results,stats)
    print(f"\n{BOLD}{CYAN}[ Phase 2 ] Scanning HTML Forms...{RESET}\n")
    scan_forms(url,session,results,stats)
    print_report(url,results,stats,start_time)
    generate_html_report(url,results,stats,start_time)

if __name__=="__main__":
    main()
