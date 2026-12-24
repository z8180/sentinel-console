#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""سينتينل — لوحة إدارة التفويض والتقارير للفحص الأمني. بايثون stdlib فقط.
تعمل على Colab أو أي استضافة Python بدون مكتبات خارجية.
البوابة: أي أمر لازم توكن موقّع فيه اسم المنشأة + رقم ورقة التفويض + النطاق + تاريخ الانتهاء.
اللوحة ما بتنفّذش أي فحص بنفسها — بتتحقق من التفويض وبتسجّل وبتولّد التقارير؛ التنفيذ على عدّة الجهاز.
"""
import os, json, time, hmac, hashlib, base64, secrets, shutil, socket
import ipaddress, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.0"
BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("SENTINEL_DATA") or os.path.join(BASE, "data")
os.makedirs(DATA, exist_ok=True)
PORT = int(os.environ.get("PORT") or 8000)
ACCESS_PIN = os.environ.get("SENTINEL_PIN", "").strip()
LAB_ONLY = os.environ.get("SENTINEL_LAB_ONLY", "1").strip() not in ("0", "false", "False", "no")
LAB_NETS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "::1/128")]

# ------------------------------------------------------------------ storage
def _path(n): return os.path.join(DATA, n + ".json")

def load(name, default):
    try:
        with open(_path(name), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def save(name, obj):
    tmp = _path(name) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, _path(name))

def secret():
    p = os.path.join(DATA, "secret.key")
    if not os.path.exists(p):
        with open(p, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(32))
    return open(p, encoding="utf-8").read().strip()

def now(): return int(time.time())
def iso(t=None): return time.strftime("%Y-%m-%d %H:%M", time.localtime(t or now()))
def uid(p): return "%s-%s-%s" % (p, time.strftime("%Y%m%d"), secrets.token_hex(3).upper())
def esc(s):
    return (str(s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))

def log_event(kind, tool, target, status, detail="", auth_id=""):
    rows = load("log", [])
    rows.insert(0, {"ts": now(), "kind": kind, "tool": tool, "target": target,
                    "status": status, "detail": detail, "auth_id": auth_id})
    save("log", rows[:600])

# ------------------------------------------------------------------ auth
CATS = {"recon": "استطلاع", "scan": "مسح", "vuln": "ثغرات", "web": "ويب", "defaults": "باسوردات افتراضية"}
TOOLS = {
    "whois": {"cat": "recon", "name": "WHOIS"},
    "dns": {"cat": "recon", "name": "DNS"},
    "subdomain": {"cat": "recon", "name": "نطاقات فرعية"},
    "portscan": {"cat": "scan", "name": "مسح منافذ"},
    "fingerprint": {"cat": "scan", "name": "بصمة تقنية"},
    "nuclei": {"cat": "vuln", "name": "nuclei"},
    "ffuf": {"cat": "web", "name": "ffuf"},
    "sqlmap": {"cat": "web", "name": "sqlmap"},
    "defaults": {"cat": "defaults", "name": "باسوردات افتراضية"},
}

def sign(payload):
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode()).decode().rstrip("=")
    return body + "." + hmac.new(secret().encode(), body.encode(), hashlib.sha256).hexdigest()[:40]

def unsign(token):
    if not token or "." not in token:
        return None
    body, mac = token.rsplit(".", 1)
    want = hmac.new(secret().encode(), body.encode(), hashlib.sha256).hexdigest()[:40]
    if not hmac.compare_digest(mac, want):
        return None
    try:
        return json.loads(base64.urlsafe_b64decode((body + "=" * (-len(body) % 4)).encode()).decode())
    except Exception:
        return None

def target_host(t):
    t = (t or "").strip().split("//")[-1].split("/")[0].split("?")[0]
    if t.startswith("[") and "]" in t:
        return t[1:t.index("]")].lower()
    return t.split(":")[0].lower()

def is_private(host):
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in n for n in LAB_NETS)
    except ValueError:
        pass
    try:
        for info in socket.getaddrinfo(host, None):
            if any(ipaddress.ip_address(info[4][0]) in n for n in LAB_NETS):
                return True
    except Exception:
        return False
    return False

def in_scope(host, scope_list):
    for s in scope_list:
        s = (s or "").strip().lower()
        if not s:
            continue
        if s.startswith("*."):
            s = s[2:]
        if host == s or host.endswith("." + s):
            return True
        try:
            net = ipaddress.ip_network(s, strict=False)
            try:
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                for info in socket.getaddrinfo(host, None):
                    if ipaddress.ip_address(info[4][0]) in net:
                        return True
        except ValueError:
            pass
    return False

def create_auth(client, paper_no, scope, cats, signer, days, notes=""):
    exp = now() + max(1, int(days)) * 86400
    rec = {"id": uid("AUTH"), "client": client.strip(), "paper_no": paper_no.strip(),
           "scope": [s.strip() for s in scope if s.strip()], "cats": cats or ["recon"],
           "signer": signer.strip(), "notes": notes.strip(), "issued_at": now(),
           "expires_at": exp, "revoked": False}
    rec["token"] = sign({"id": rec["id"], "client": rec["client"], "paper_no": rec["paper_no"],
                         "scope": rec["scope"], "cats": rec["cats"], "exp": exp})
    rows = load("auth", [])
    rows.insert(0, rec)
    save("auth", rows[:300])
    log_event("auth", "-", ", ".join(rec["scope"]), "created",
              "ورقة %s — %s" % (rec["paper_no"], rec["client"]), rec["id"])
    return rec

def check_auth(tool, target, token):
    """البوابة. ترجع (ok:bool, code:int, msg:str, rec|None)."""
    if tool not in TOOLS:
        return False, 400, "أداة غير معروفة: %s" % tool, None
    if not token:
        log_event("gate", tool, target, "denied", "مفيش توكن تفويض")
        return False, 403, "مرفوض: مفيش تفويض موقّع لهذا الأمر.", None
    payload = unsign(token)
    if not payload:
        log_event("gate", tool, target, "denied", "توقيع غلط أو توكن متعدّل")
        return False, 403, "مرفوض: التفويض غير صالح (توقيع غلط).", None
    rec = next((r for r in load("auth", []) if r["id"] == payload.get("id")), None)
    if not rec:
        log_event("gate", tool, target, "denied", "تفويض مش مسجّل")
        return False, 403, "مرفوض: التفويض مش مسجّل على السيرفر.", None
    if rec.get("revoked"):
        log_event("gate", tool, target, "denied", "ملغي", rec["id"])
        return False, 403, "مرفوض: التفويض ملغي.", rec
    if not rec.get("paper_no") or not rec.get("client"):
        log_event("gate", tool, target, "denied", "ناقص اسم/رقم ورقة", rec["id"])
        return False, 403, "مرفوض: التفويض ناقص اسم المنشأة أو رقم الورقة.", rec
    if rec["expires_at"] < now() or payload.get("exp", 0) < now():
        log_event("gate", tool, target, "denied", "منتهي", rec["id"])
        return False, 403, "مرفوض: التفويض منتهي في %s." % iso(rec["expires_at"]), rec
    cats = rec.get("cats") or []
    if "all" not in cats and TOOLS[tool]["cat"] not in cats:
        log_event("gate", tool, target, "denied", "نوع مش داخل التفويض", rec["id"])
        return False, 403, "مرفوض: نوع الأمر (%s) مش داخل نطاق التفويض." % CATS[TOOLS[tool]["cat"]], rec
    host = target_host(target)
    if not host:
        return False, 400, "هدف غير صالح.", rec
    if not in_scope(host, rec.get("scope") or []):
        log_event("gate", tool, target, "denied", "بره النطاق", rec["id"])
        return False, 403, "مرفوض: %s بره النطاق المسموح (%s)." % (host, ", ".join(rec["scope"])), rec
    if LAB_ONLY and not is_private(host):
        log_event("gate", tool, target, "denied", "هدف حقيقي في وضع المختبر", rec["id"])
        return False, 403, "مرفوض: السيرفر في وضع المختبر — الأهداف الحقيقية متقفلة (%s)." % host, rec
    log_event("gate", tool, target, "allowed", "تفويض سليم", rec["id"])
    return True, 200, "مسموح: التفويض سليم.", rec

# ------------------------------------------------------------------ intake parsing
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلوماتية"}

def parse_output(text):
    """يحوّل ناتج الأداة لبنود بدرجات خطورة. تحليل نصّي فقط."""
    items = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or len(line) < 4:
            continue
        low = line.lower()
        sev = None
        title = line[:200]
        # nuclei: [id] [proto] [severity] url
        if low.startswith("[") and low.count("[") >= 3:
            parts = [p.strip() for p in line.replace("][", "]|[").split("|")]
            if len(parts) >= 4:
                sev = parts[2].strip("[] ").lower()
                title = "%s — %s" % (parts[0].strip("[]"), parts[3])
        if sev not in SEV_ORDER:
            sev = None
            for k, v in (("critical", "critical"), ("حرج", "critical"), ("high", "high"),
                         ("عالي", "high"), ("medium", "medium"), ("متوسط", "medium"),
                         ("low", "low"), ("منخفض", "low")):
                if k in low:
                    sev = v
                    break
        if sev is None:
            if " open " in " " + low + " " or low.startswith("open"):
                sev, title = "info", "منفذ مفتوح: " + line[:120]
            elif "vulnerab" in low or "cve-" in low or "ثغر" in line:
                sev = "high"
            else:
                continue
        items.append({"title": title, "severity": sev, "raw": line[:400]})
    # لو مفيش بنود اتعرفت، خزّن أول 20 سطر كمعلومات
    if not items and text and text.strip():
        for line in [l.strip() for l in text.strip().splitlines() if l.strip()][:20]:
            items.append({"title": line[:200], "severity": "info", "raw": line[:400]})
    return items[:200]

def add_findings(auth_id, tool, target, text):
    rows = load("findings", [])
    made = []
    for it in parse_output(text):
        f = {"id": uid("F"), "auth_id": auth_id, "tool": tool, "target": target,
             "title": it["title"], "severity": it["severity"], "raw": it["raw"], "ts": now()}
        rows.insert(0, f)
        made.append(f)
    save("findings", rows[:1000])
    if made:
        log_event("intake", tool, target, "parsed", "%d بند" % len(made), auth_id)
    return made

# ------------------------------------------------------------------ ui
CSS = """
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;background:#0b1020;color:#e8eefc;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,Arial,sans-serif;font-size:16px;line-height:1.65}
a{color:#7dd3fc;text-decoration:none}
header{background:#101731;border-bottom:1px solid #1f2b4d;padding:12px 14px;position:sticky;top:0;z-index:9}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px}
.dot{width:10px;height:10px;border-radius:50%;background:#22c55e;box-shadow:0 0 12px #22c55e}
nav{display:flex;gap:8px;overflow-x:auto;padding:10px 0 2px;scrollbar-width:none}
nav::-webkit-scrollbar{display:none}
nav a{flex:0 0 auto;padding:7px 12px;border-radius:999px;background:#17203c;border:1px solid #24304f;font-size:14px;color:#c7d2fe}
nav a.on{background:#2563eb;border-color:#3b82f6;color:#fff}
main{padding:14px;max-width:900px;margin:0 auto 60px}
.card{background:#111a33;border:1px solid #1f2b4d;border-radius:16px;padding:16px;margin:12px 0}
h1{font-size:22px;margin:6px 0 14px}
h2{font-size:17px;margin:18px 0 8px;color:#c7d2fe}
.kpis{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.kpi{background:#111a33;border:1px solid #1f2b4d;border-radius:14px;padding:14px}
.kpi b{display:block;font-size:26px;line-height:1.2}
.kpi span{font-size:13px;color:#93a4c8}
label{display:block;font-size:14px;color:#a9b8d8;margin:12px 0 5px}
input,select,textarea{width:100%;padding:12px;border-radius:11px;border:1px solid #2a3a63;background:#0d1529;color:#e8eefc;font-size:16px;font-family:inherit}
textarea{min-height:150px;direction:ltr;text-align:left;font-family:ui-monospace,Menlo,monospace;font-size:13px}
button{width:100%;padding:14px;margin-top:14px;border:0;border-radius:12px;background:#2563eb;color:#fff;font-size:16px;font-weight:700}
button.ghost{background:#1b2544;border:1px solid #2a3a63}
button.red{background:#b91c1c}
.row{display:flex;gap:8px;flex-wrap:wrap}
.row>*{flex:1 1 140px}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700}
.critical{background:#7f1d1d;color:#fecaca}.high{background:#9a3412;color:#fed7aa}
.medium{background:#854d0e;color:#fef08a}.low{background:#164e63;color:#a5f3fc}.info{background:#1e293b;color:#cbd5e1}
.ok{background:#14532d;color:#bbf7d0}.bad{background:#7f1d1d;color:#fecaca}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:right;padding:9px 6px;border-bottom:1px solid #1f2b4d;vertical-align:top}
th{color:#93a4c8;font-weight:600;font-size:13px}
code,pre{direction:ltr;text-align:left;font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
pre{background:#0a1024;border:1px solid #24304f;border-radius:12px;padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all;color:#93a4c8}
.note{font-size:13.5px;color:#93a4c8}
.warn{background:#2a1a0b;border:1px solid #7c4a12;color:#fde68a;border-radius:12px;padding:12px;font-size:14px}
.good{background:#0b2a1b;border:1px solid #14532d;color:#bbf7d0;border-radius:12px;padding:12px;font-size:14px}
.err{background:#2a0b0b;border:1px solid #7f1d1d;color:#fecaca;border-radius:12px;padding:12px;font-size:14px}
footer{position:fixed;bottom:0;left:0;right:0;background:#0a1024;border-top:1px solid #1f2b4d;padding:8px;text-align:center;font-size:12px;color:#5f7196}
@media print{body{background:#fff;color:#000}header,nav,footer,.noprint{display:none}.card{border:1px solid #999;background:#fff;color:#000}
h1,h2{color:#000}table,th,td{border-color:#999}pre{background:#f4f4f4;color:#000}}
"""

NAV = [("/", "الرئيسية"), ("/auth", "التفويضات"), ("/auth/new", "ورقة تفويض"),
       ("/intake", "استقبال نتيجة"), ("/findings", "النتائج"), ("/report", "التقرير"),
       ("/tools", "الأدوات"), ("/assets", "الأصول"), ("/log", "السجل"),
       ("/network", "الشبكة"), ("/settings", "الإعدادات"), ("/help", "المساعدة")]

def layout(title, body, active="", extra_head=""):
    nav = "".join('<a href="%s"%s>%s</a>' % (h, ' class="on"' if h == active else "", t)
                  for h, t in NAV)
    return ("<!doctype html><html lang=\"ar\" dir=\"rtl\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>%s — سينتينل</title><style>%s</style>%s</head><body>"
            "<header><div class=\"brand\"><span class=\"dot\"></span>سينتينل <span class=\"note\">v%s</span></div>"
            "<nav>%s</nav></header><main>%s</main>"
            "<footer>سينتينل — بوابة تفويض وتقارير · %s · %s</footer></body></html>"
            % (esc(title), CSS, extra_head, VERSION, nav, body, VERSION,
               "وضع المختبر" if LAB_ONLY else "وضع العميل"))

def stat_row():
    a = load("auth", []); f = load("findings", [])
    live = [x for x in a if not x.get("revoked") and x["expires_at"] > now()]
    crit = [x for x in f if x["severity"] in ("critical", "high")]
    return live, f, crit

# ------------------------------------------------------------------ pages
def kpi(n, label):
    return '<div class="kpi"><b>%s</b><span>%s</span></div>' % (n, label)

def page_home(base):
    live, f, crit = stat_row()
    rows = ""
    for a in load("auth", [])[:5]:
        st = ('<span class="pill bad">ملغي</span>' if a.get("revoked") else
              '<span class="pill ok">نشط</span>' if a["expires_at"] > now() else
              '<span class="pill info">منتهي</span>')
        rows += '<tr><td><a href="/auth/%s">%s</a><div class="note">%s</div></td><td>%s</td><td>%s</td></tr>' % (
            a["id"], esc(a["client"]), esc(a["paper_no"]), esc(", ".join(a["scope"])[:60]), st)
    if not rows:
        rows = '<tr><td colspan="3" class="note">مفيش تفويضات لسه. ابدأ بورقة تفويض.</td></tr>'
    top = ""
    for x in f[:6]:
        top += '<tr><td><span class="pill %s">%s</span></td><td>%s<div class="note">%s</div></td><td>%s</td></tr>' % (
            x["severity"], SEV_AR[x["severity"]], esc(x["title"])[:90], esc(x["target"]), esc(x["tool"]))
    if not top:
        top = '<tr><td colspan="3" class="note">مفيش نتايج مستلمة.</td></tr>'
    gate = '<div class="good">البوابة شغالة: أي أمر من غير توكن موقّع بيترفض على السيرفر، والتفويض لازم يكون فيه اسم المنشأة ورقم الورقة والنطاق وتاريخ انتهاء.</div>'
    warn = ('<div class="warn" style="margin:12px 0">وضع المختبر: الأهداف الحقيقية متقفلة على السيرفر. الهدف الحقيقي يتحوّل لعدّة الجهاز بتفويض.</div>'
            if LAB_ONLY else "")
    body = ("<h1>لوحة سينتينل</h1>%s%s"
            '<div class="kpis">%s%s%s%s</div>'
            '<div class="card"><h2>آخر التفويضات</h2><table>%s</table>'
            '<div class="row"><a href="/auth/new"><button>ورقة تفويض جديدة</button></a></div></div>'
            '<div class="card"><h2>آخر النتائج</h2><table>%s</table>'
            '<div class="row"><a href="/intake"><button class="ghost">استقبال نتيجة</button></a>'
            '<a href="/report"><button class="ghost">التقرير</button></a></div></div>'
            % (gate, warn, kpi(len(live), "تفويض نشط"), kpi(len(f), "بند في التقرير"),
               kpi(len(crit), "خطورة عالية/حرجة"), kpi(len(load("assets", [])), "أصل مسجّل"),
               rows, top))
    return layout("الرئيسية", body, "/")

def page_auth_list(base):
    rows = ""
    for a in load("auth", []):
        st = ('<span class="pill bad">ملغي</span>' if a.get("revoked") else
              '<span class="pill ok">نشط</span>' if a["expires_at"] > now() else
              '<span class="pill info">منتهي</span>')
        rows += ('<tr><td><a href="/auth/%s">%s</a><div class="note">%s · %s</div></td>'
                 '<td>%s<div class="note">%s</div></td><td>%s</td></tr>'
                 % (a["id"], esc(a["client"]), esc(a["id"]), esc(a["paper_no"]),
                    esc(", ".join(a["scope"])[:70]), esc(iso(a["expires_at"])), st))
    if not rows:
        rows = '<tr><td colspan="3" class="note">مفيش تفويضات.</td></tr>'
    body = ('<h1>التفويضات</h1><div class="card"><table>%s</table></div>'
            '<div class="row"><a href="/auth/new"><button>ورقة تفويض جديدة</button></a></div>' % rows)
    return layout("التفويضات", body, "/auth")

def page_auth_new(base):
    cats = "".join('<label style="display:flex;gap:8px;align-items:center;margin:6px 0">'
                   '<input type="checkbox" name="cats" value="%s" %s style="width:auto"> %s</label>'
                   % (k, "checked" if k in ("recon", "scan") else "", v) for k, v in CATS.items())
    body = ('<h1>ورقة تفويض جديدة</h1>'
            '<div class="warn">الورقة دي هي الأساس لكل أمر. من غير اسم المنشأة ورقم الورقة والنطاق وتاريخ الانتهاء، البوابة بترفض.</div>'
            '<div class="card"><form method="post" action="/api/auth-form">'
            '<label>اسم المنشأة / العميل</label><input name="client" required placeholder="مثال: عيادة النور — المهندسين">'
            '<label>رقم ورقة التفويض</label><input name="paper_no" required placeholder="مثال: 2026/117">'
            '<label>النطاق المسموح (سطر لكل نطاق — دومين أو IP أو CIDR)</label>'
            '<textarea name="scope" required placeholder="clinic.example.com&#10;192.168.1.0/24" style="min-height:90px"></textarea>'
            '<label>أنواع الفحص المسموحة</label><div>%s</div>'
            '<label>اسم الموقّع من جهة العميل</label><input name="signer" placeholder="م. أحمد — مدير">'
            '<label>مدة التفويض (أيام)</label><input name="days" type="number" value="7" min="1" max="90">'
            '<label>ملاحظات</label><input name="notes" placeholder="نطاق العمل، وقت الزيارة، إلخ">'
            '<button type="submit">إنشاء الورقة</button></form></div>' % cats)
    return layout("ورقة تفويض", body, "/auth/new")

def page_auth_detail(aid, base):
    a = next((x for x in load("auth", []) if x["id"] == aid), None)
    if not a:
        return layout("مش موجود", '<div class="card err">التفويض مش موجود.</div>', "/auth")
    scope = a["scope"][0] if a["scope"] else ""
    cmd = ("curl -s -X POST %s/api/check -H 'Content-Type: application/json' \\\n"
           "  -d '{\"tool\":\"nuclei\",\"target\":\"%s\",\"token\":\"%s\"}'") % (base, scope, a["token"])
    fnd = [x for x in load("findings", []) if x.get("auth_id") == a["id"]]
    logs = [x for x in load("log", []) if x.get("auth_id") == a["id"]][:12]
    frows = "".join('<tr><td><span class="pill %s">%s</span></td><td>%s</td></tr>'
                    % (x["severity"], SEV_AR[x["severity"]], esc(x["title"])[:110]) for x in fnd)
    lrows = "".join('<tr><td class="note">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                    % (iso(x["ts"]), esc(x["tool"]), esc(x["target"]), esc(x["status"])) for x in logs)
    st = ('<span class="pill bad">ملغي</span>' if a.get("revoked") else
          '<span class="pill ok">نشط</span>' if a["expires_at"] > now() else
          '<span class="pill info">منتهي</span>')
    paper = ('<div class="card" id="paper"><h1>ورقة تفويض فحص أمني</h1>'
             '<table><tr><th>رقم الورقة</th><td>%s</td></tr>'
             '<tr><th>المنشأة</th><td>%s</td></tr>'
             '<tr><th>النطاق المسموح</th><td>%s</td></tr>'
             '<tr><th>أنواع الفحص</th><td>%s</td></tr>'
             '<tr><th>تاريخ الإصدار</th><td>%s</td></tr>'
             '<tr><th>ينتهي في</th><td>%s</td></tr>'
             '<tr><th>الموقّع من العميل</th><td>%s</td></tr>'
             '<tr><th>ملاحظات</th><td>%s</td></tr></table>'
             '<p class="note">تقرّ المنشأة الموقّعة بأن الفحص يقتصر على النطاق المذكور أعلاه فقط، وبأنه لم يُصرّح بأي هدف خارجه. أي أمر خارج النطاق يُرفض تلقائيًا من البوابة ويُسجّل.</p>'
             '<table><tr><th style="width:50%%">توقيع العميل</th><th>التاريخ</th></tr>'
             '<tr><td style="height:70px"></td><td></td></tr></table></div>'
             '<button class="noprint ghost" onclick="window.print()">طباعة الورقة</button>'
             % (esc(a["paper_no"]), esc(a["client"]), esc(", ".join(a["scope"])),
                esc(", ".join(CATS.get(c, c) for c in a["cats"])), esc(iso(a["issued_at"])),
                esc(iso(a["expires_at"])), esc(a["signer"]), esc(a["notes"])))
    body = ('<h1>%s %s</h1>'
            '<div class="card"><table>'
            '<tr><th>المعرّف</th><td class="mono">%s</td></tr>'
            '<tr><th>رقم الورقة</th><td>%s</td></tr>'
            '<tr><th>النطاق</th><td>%s</td></tr>'
            '<tr><th>ينتهي</th><td>%s</td></tr></table></div>'
            '<div class="card"><h2>أمر التحقق (واحد، من تيرامكس)</h2>'
            '<div class="note">يتنفّذ قبل أي أداة. ممنوع أي هدف خارج: <b>%s</b> — السيرفر بيرفضه ويسجّله.</div>'
            '<pre id="cmd">%s</pre>'
            '<button class="ghost" onclick="navigator.clipboard.writeText(document.getElementById(\'cmd\').innerText);this.innerText=\'اتنسخ\'">انسخ الأمر</button></div>'
            '<div class="card"><h2>نتايج التفويض ده (%d)</h2><table>%s</table>'
            '<a href="/intake?auth=%s"><button class="ghost">استقبال نتيجة للورقة دي</button></a></div>'
            '<div class="card"><h2>سجل التفويض</h2><table>%s</table></div>'
            '<div class="card"><form method="post" action="/api/revoke-form"><input type="hidden" name="id" value="%s">'
            '<button class="red" type="submit">إلغاء التفويض</button></form></div>'
            '<h2 class="noprint">الورقة المطبوعة</h2>%s'
            % (esc(a["client"]), st, esc(a["id"]), esc(a["paper_no"]), esc(", ".join(a["scope"])),
               esc(iso(a["expires_at"])), esc(", ".join(a["scope"])), esc(cmd), len(fnd),
               frows or '<tr><td class="note">مفيش.</td></tr>', a["id"],
               lrows or '<tr><td class="note" colspan="4">مفيش.</td></tr>', a["id"], paper))
    return layout(a["client"], body, "/auth")

def page_intake(base, q):
    auths = [a for a in load("auth", []) if not a.get("revoked") and a["expires_at"] > now()]
    sel = q.get("auth", [""])[0]
    opts = "".join('<option value="%s"%s>%s — %s (%s)</option>'
                   % (a["id"], " selected" if a["id"] == sel else "", esc(a["client"]),
                      esc(a["paper_no"]), esc(", ".join(a["scope"])[:40])) for a in auths)
    if not opts:
        opts = '<option value="">مفيش تفويض نشط — اعمل ورقة الأول</option>'
    tools = "".join('<option value="%s">%s</option>' % (k, v["name"]) for k, v in TOOLS.items())
    body = ('<h1>استقبال نتيجة</h1>'
            '<div class="note">الصق ناتج الأمر من تيرامكس أو ارفع ملف، واللوحة تحوّله بنود بدرجات خطورة وتربطه بالورقة.</div>'
            '<div class="card"><form method="post" action="/api/intake-form">'
            '<label>ورقة التفويض</label><select name="auth_id">%s</select>'
            '<label>الأداة</label><select name="tool">%s</select>'
            '<label>الهدف</label><input name="target" placeholder="clinic.example.com" required>'
            '<label>الناتج (لصق)</label><textarea name="text" id="txt" placeholder="[CVE-2026-1234] [http] [high] https://..."></textarea>'
            '<label>أو ملف ناتج</label><input type="file" id="f" accept=".txt,.log,.json,.csv" onchange="'
            'var r=new FileReader();r.onload=function(){document.getElementById(\'txt\').value=r.result};'
            'r.readAsText(this.files[0])">'
            '<button type="submit">حوّل لتقرير</button></form></div>' % (opts, tools))
    return layout("استقبال نتيجة", body, "/intake")

def page_findings(base, q):
    f = load("findings", [])
    sev = q.get("sev", [""])[0]
    if sev:
        f = [x for x in f if x["severity"] == sev]
    rows = "".join('<tr><td><span class="pill %s">%s</span></td><td>%s<div class="note">%s · %s · %s</div></td></tr>'
                   % (x["severity"], SEV_AR[x["severity"]], esc(x["title"])[:140],
                      esc(x["tool"]), esc(x["target"]), esc(iso(x["ts"]))) for x in f[:200])
    filt = "".join('<a href="/findings?sev=%s"><span class="pill %s">%s</span></a> ' % (s, s, SEV_AR[s]) for s in SEV_ORDER)
    body = ('<h1>النتائج</h1><div class="card">%s</div>'
            '<div class="card"><table>%s</table></div>' % (filt, rows or '<tr><td class="note">مفيش بنود.</td></tr>'))
    return layout("النتائج", body, "/findings")

def page_report(base, q):
    aid = q.get("auth", [""])[0]
    auths = load("auth", [])
    if not aid:
        rows = "".join('<tr><td><a href="/report?auth=%s">%s</a></td><td>%s</td><td>%s</td></tr>'
                       % (a["id"], esc(a["client"]), esc(a["paper_no"]), esc(iso(a["issued_at"])))
                       for a in auths)
        body = ('<h1>التقرير</h1><div class="card"><table>%s</table></div>'
                % (rows or '<tr><td class="note">مفيش تفويضات.</td></tr>'))
        return layout("التقرير", body, "/report")
    a = next((x for x in auths if x["id"] == aid), None)
    if not a:
        return layout("التقرير", '<div class="card err">مفيش التفويض ده.</div>', "/report")
    fnd = [x for x in load("findings", []) if x.get("auth_id") == aid]
    counts = {s: len([x for x in fnd if x["severity"] == s]) for s in SEV_ORDER}
    sec = ""
    for s in SEV_ORDER:
        items = [x for x in fnd if x["severity"] == s]
        if not items:
            continue
        sec += '<h2>%s (%d)</h2><table>' % (SEV_AR[s], len(items))
        for x in items:
            sec += ('<tr><td>%s</td><td class="note">%s</td></tr>'
                    % (esc(x["title"])[:180], esc(x["tool"] + " · " + x["target"])))
        sec += '</table>'
    summary = ('<div class="card"><h1>تقرير فحص أمني — %s</h1>'
               '<table><tr><th>رقم ورقة التفويض</th><td>%s</td></tr>'
               '<tr><th>النطاق المفحوص</th><td>%s</td></tr>'
               '<tr><th>فترة التفويض</th><td>%s → %s</td></tr>'
               '<tr><th>عدد البنود</th><td>%d (حرجة %d، عالية %d، متوسطة %d، منخفضة %d، معلوماتية %d)</td></tr>'
               '</table><p class="note">البنود دي محصلة أوامر اتنفّذت من عدّة الجهاز بموجب ورقة التفويض دي، وكل أمر اتحقق منه على البوابة قبل التنفيذ.</p></div>'
               % (esc(a["client"]), esc(a["paper_no"]), esc(", ".join(a["scope"])),
                  esc(iso(a["issued_at"])), esc(iso(a["expires_at"])), len(fnd),
                  counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"]))
    body = ('<div class="row noprint"><a href="/report"><button class="ghost">تقرير تاني</button></a>'
            '<button class="ghost" onclick="window.print()">طباعة</button></div>'
            '%s%s%s' % (summary, sec or '<div class="card note">مفيش بنود مسجلة للتفويض ده.</div>',
                        '<div class="card"><table><tr><th style="width:50%%">إعداد</th><th>مراجعة العميل</th></tr>'
                        '<tr><td style="height:60px"></td><td></td></tr></table></div>'))
    return layout("تقرير " + a["client"], body, "/report")

def page_tools(base):
    rows = ""
    for k, v in TOOLS.items():
        path = shutil.which(k)
        if path:
            st = '<span class="pill ok">على السيرفر</span>'
            where = path
        else:
            st = '<span class="pill info">محتاجة جهاز (تيرامكس)</span>'
            where = "—"
        rows += ('<tr><td><b>%s</b><div class="note">%s</div></td><td>%s</td><td class="mono">%s</td></tr>'
                 % (esc(v["name"]), esc(CATS[v["cat"]]), st, esc(where)))
    body = ('<h1>الأدوات وحالتها</h1>'
            '<div class="note">اللوحة ما بتنفّذش الأدوات بنفسها. اللي على السيرفر متاح، واللي مش متاح بيتنفّذ من عدّة الجهاز بعد ما البوابة توافق على الورقة.</div>'
            '<div class="card"><table>%s</table></div>' % rows)
    return layout("الأدوات", body, "/tools")

def page_assets(base):
    rows = "".join('<tr><td>%s<div class="note">%s</div></td><td class="mono">%s</td></tr>'
                   % (esc(a["name"]), esc(a.get("kind", "")), esc(a["addr"])) for a in load("assets", []))
    body = ('<h1>الأصول</h1><div class="card"><table>%s</table></div>'
            '<div class="card"><form method="post" action="/api/asset-form">'
            '<label>الاسم</label><input name="name" required placeholder="كاميرا المدخل">'
            '<label>النوع</label><input name="kind" placeholder="DVR / راوتر / سيرفر / كاميرا">'
            '<label>العنوان</label><input name="addr" required placeholder="192.168.1.108">'
            '<button type="submit">إضافة</button></form></div>'
            % (rows or '<tr><td class="note">مفيش أصول مسجلة.</td></tr>'))
    return layout("الأصول", body, "/assets")

def page_log(base):
    rows = ""
    for x in load("log", [])[:200]:
        cls = "ok" if x["status"] in ("allowed", "created", "parsed") else "bad"
        rows += ('<tr><td class="note">%s</td><td>%s</td><td>%s</td><td>%s</td>'
                 '<td><span class="pill %s">%s</span></td></tr>'
                 % (iso(x["ts"]), esc(x["kind"]), esc(x["tool"]), esc(x["target"]),
                    cls, esc(x["status"])))
    body = ('<h1>السجل</h1><div class="note">كل محاولة أمر، مسموحة أو مرفوضة، بوقتها.</div>'
            '<div class="card"><table>%s</table></div>'
            % (rows or '<tr><td class="note">مفيش سجل.</td></tr>'))
    return layout("السجل", body, "/log")

def page_network(base):
    import platform
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except Exception:
        pass
    body = ('<h1>الشبكة</h1><div class="card"><table>'
            '<tr><th>الاستضافة</th><td class="mono">%s</td></tr>'
            '<tr><th>بايثون</th><td class="mono">%s</td></tr>'
            '<tr><th>اسم الجهاز</th><td class="mono">%s</td></tr>'
            '<tr><th>عناوين السيرفر</th><td class="mono">%s</td></tr>'
            '<tr><th>المنفذ</th><td class="mono">%s</td></tr></table>'
            '<p class="note">فحص شبكة العميل بيتم من عدّة الجهاز جوه نفس الشبكة، مش من السيرفر.</p></div>'
            % (esc(platform.platform()), esc(platform.python_version()),
               esc(socket.gethostname()), esc(", ".join(sorted(ips))[:300]), PORT))
    return layout("الشبكة", body, "/network")

def page_settings(base):
    body = ('<h1>الإعدادات</h1><div class="card"><table>'
            '<tr><th>الإصدار</th><td class="mono">%s</td></tr>'
            '<tr><th>وضع المختبر</th><td>%s</td></tr>'
            '<tr><th>رمز الدخول</th><td>%s</td></tr>'
            '<tr><th>مجلد البيانات</th><td class="mono">%s</td></tr>'
            '<tr><th>عدد التفويضات</th><td>%d</td></tr>'
            '<tr><th>عدد البنود</th><td>%d</td></tr></table>'
            '<p class="note">التغيير بمتغيّرات البيئة: SENTINEL_LAB_ONLY=0 لفتح الأهداف الحقيقية (بعد ورقة تفويض)، SENTINEL_PIN لرمز دخول، SENTINEL_DATA لمجلد البيانات.</p></div>'
            % (VERSION, "مفتوح" if LAB_ONLY else "مقفول",
               "مضبوط" if ACCESS_PIN else "مفيش", esc(DATA),
               len(load("auth", [])), len(load("findings", []))))
    body += ('<div class="card"><h2>مسح البيانات</h2>'
             '<div class="note">بيمسح التفويضات والنتايج والسجل والأصول من السيرفر. '
             'بيتنفّذ بعد ما تسلّم التقرير للعميل.</div>'
             '<form method="post" action="/api/wipe-form" onsubmit="return confirm(\'متأكد؟ المسح نهائي\')">'
             '<button class="red" type="submit">امسح كل البيانات</button></form></div>')
    return layout("الإعدادات", body, "/settings")

def page_help(base):
    body = ('<h1>المساعدة والمنهجية</h1>'
            '<div class="card"><h2>الدورة الكاملة</h2>'
            '<p>١. ورقة تفويض: اسم المنشأة، رقم الورقة، النطاق، المدة، توقيع العميل.</p>'
            '<p>٢. اللوحة تصدر توكن موقّع وأمر تحقق واحد مربوط بالنطاق.</p>'
            '<p>٣. الأمر يتحقق على البوابة من عدّة الجهاز (تيرامكس) قبل أي أداة؛ أي هدف بره النطاق بيترفض ويُسجّل.</p>'
            '<p>٤. الناتج يتلزق أو يترفع في صفحة الاستقبال، واللوحة تحوّله بنود بدرجات خطورة.</p>'
            '<p>٥. التقرير يطلع عربي جاهز للطباعة، مربوط بورقة التفويض.</p></div>'
            '<div class="card"><h2>قاعدة</h2><p>مفيش فحص على هدف من غير ورقة موقّعة. '
            'الأداة اللي مش على السيرفر تتنفّذ من عدّة الجهاز، والسجل بيحفظ كل محاولة.</p></div>')
    return layout("المساعدة", body, "/help")

def page_status(base):
    live, f, crit = stat_row()
    return layout("الحالة", '<div class="card"><h1>الحالة</h1><table>'
                  '<tr><th>الخدمة</th><td><span class="pill ok">شغالة</span></td></tr>'
                  '<tr><th>البوابة</th><td><span class="pill ok">نشطة</span></td></tr>'
                  '<tr><th>وضع المختبر</th><td>%s</td></tr>'
                  '<tr><th>تفويضات نشطة</th><td>%d</td></tr>'
                  '<tr><th>بنود</th><td>%d</td></tr></table></div>'
                  % ("مفتوح" if LAB_ONLY else "مقفول", len(live), len(f)), "/settings")

def page_login(base, msg=""):
    body = ('<div class="card"><h1>الدخول</h1>%s'
            '<form method="post" action="/login"><label>رمز الدخول</label>'
            '<input name="pin" type="password" autofocus><button type="submit">دخول</button></form></div>'
            % ('<div class="err">%s</div>' % esc(msg) if msg else ""))
    return layout("الدخول", body, "")

# ------------------------------------------------------------------ http
class Form(dict):
    def __init__(self, pairs):
        super().__init__({k: v[-1] for k, v in pairs.items()})
        self._m = pairs
    def getlist(self, k):
        return self._m.get(k, [])

class H(BaseHTTPRequestHandler):
    server_version = "Sentinel/" + VERSION
    def log_message(self, *a):
        pass

    # -- helpers
    def base_url(self):
        host = self.headers.get("Host") or ("localhost:%d" % PORT)
        proto = self.headers.get("X-Forwarded-Proto") or "http"
        return "%s://%s" % (proto, host)

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def json(self, code, obj, extra=None):
        self.send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", extra)

    def redirect(self, to, extra=None):
        self.send(303, "", extra=dict({"Location": to}, **(extra or {})))

    def read_form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if (self.headers.get("Content-Type") or "").startswith("application/json"):
            try:
                d = json.loads(raw or "{}")
            except Exception:
                d = {}
            return Form({k: (v if isinstance(v, list) else [str(v)]) for k, v in d.items()}), raw
        return Form(urllib.parse.parse_qs(raw)), raw

    def authed(self):
        if not ACCESS_PIN:
            return True
        want = hmac.new(secret().encode(), ACCESS_PIN.encode(), hashlib.sha256).hexdigest()[:24]
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sentinel_pin" and hmac.compare_digest(v, want):
                    return True
        return False

    # -- GET
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path, q = u.path, urllib.parse.parse_qs(u.query)
        if path == "/healthz":
            return self.json(200, {"ok": True, "version": VERSION, "lab_only": LAB_ONLY})
        if path == "/favicon.ico":
            return self.send(204, b"")
        if path == "/login":
            return self.send(200, page_login(self.base_url()))
        if not self.authed():
            return self.redirect("/login")
        base = self.base_url()
        if path == "/":
            return self.send(200, page_home(base))
        if path == "/auth":
            return self.send(200, page_auth_list(base))
        if path == "/auth/new":
            return self.send(200, page_auth_new(base))
        if path.startswith("/auth/"):
            return self.send(200, page_auth_detail(path[6:], base))
        if path == "/intake":
            return self.send(200, page_intake(base, q))
        if path == "/findings":
            return self.send(200, page_findings(base, q))
        if path == "/report":
            return self.send(200, page_report(base, q))
        if path == "/tools":
            return self.send(200, page_tools(base))
        if path == "/assets":
            return self.send(200, page_assets(base))
        if path == "/log":
            return self.send(200, page_log(base))
        if path == "/network":
            return self.send(200, page_network(base))
        if path == "/settings":
            return self.send(200, page_settings(base))
        if path == "/help":
            return self.send(200, page_help(base))
        if path == "/status":
            return self.send(200, page_status(base))
        return self.send(404, layout("مش موجود", '<div class="card err">الصفحة مش موجودة.</div>'))

    # -- POST
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        form, raw = self.read_form()
        if path == "/login":
            if form.get("pin") == ACCESS_PIN and ACCESS_PIN:
                log_event("login", "-", self.client_address[0], "allowed", "دخول ناجح")
                want = hmac.new(secret().encode(), ACCESS_PIN.encode(), hashlib.sha256).hexdigest()[:24]
                return self.redirect("/", {"Set-Cookie": "sentinel_pin=%s; Path=/; HttpOnly; SameSite=Lax" % want})
            log_event("login", "-", self.client_address[0], "denied", "رمز دخول غلط")
            return self.send(401, page_login(self.base_url(), "رمز غلط"))
        if path != "/api/check" and not self.authed():
            return self.json(401, {"ok": False, "error": "محتاج دخول"})

        if path == "/api/auth-form":
            cats = form.getlist("cats") or ["recon"]
            rec = create_auth(form.get("client", ""), form.get("paper_no", ""),
                              (form.get("scope", "") or "").splitlines(),
                              cats or ["recon"], form.get("signer", ""),
                              int(form.get("days") or 7), form.get("notes", ""))
            return self.redirect("/auth/" + rec["id"])

        if path == "/api/revoke-form":
            rows = load("auth", [])
            for r in rows:
                if r["id"] == form.get("id"):
                    r["revoked"] = True
                    log_event("auth", "-", ", ".join(r["scope"]), "revoked", "إلغاء يدوي", r["id"])
            save("auth", rows)
            return self.redirect("/auth")

        if path == "/api/intake-form":
            aid = form.get("auth_id", "")
            rec = next((x for x in load("auth", []) if x["id"] == aid), None)
            if not rec:
                return self.redirect("/intake")
            tool = form.get("tool", "")
            target = form.get("target", "")
            if tool not in TOOLS:
                return self.redirect("/intake")
            if target_host(target) not in [target_host(s) for s in rec["scope"]] and not in_scope(target_host(target), rec["scope"]):
                log_event("intake", tool, target, "denied", "نتيجة لهدف بره النطاق", aid)
                return self.send(403, layout("مرفوض", '<div class="card err">الهدف ده بره نطاق التفويض. النتيجة اترفضت.</div>', "/intake"))
            made = add_findings(aid, tool, target, form.get("text", ""))
            return self.redirect("/report?auth=" + aid)

        if path == "/api/asset-form":
            rows = load("assets", [])
            rows.insert(0, {"name": form.get("name", ""), "kind": form.get("kind", ""),
                            "addr": form.get("addr", ""), "ts": now()})
            save("assets", rows[:500])
            return self.redirect("/assets")

        if path == "/api/auth":
            rec = create_auth(form.get("client", ""), form.get("paper_no", ""),
                              (form.get("scope", "") or "").splitlines(),
                              form.get("cats") or ["recon"], form.get("signer", ""),
                              int(form.get("days") or 7), form.get("notes", ""))
            return self.json(200, rec)

        if path == "/api/check":
            tool = form.get("tool", "")
            target = form.get("target", "")
            ok, code, msg, rec = check_auth(tool, target, form.get("token", ""))
            return self.json(code, {"ok": ok, "message": msg, "tool": tool, "target": target,
                                    "auth_id": rec["id"] if rec else None,
                                    "client": rec["client"] if rec else None,
                                    "expires_at": iso(rec["expires_at"]) if rec else None,
                                    "lab_only": LAB_ONLY})

        if path == "/api/intake":
            ok, code, msg, rec = check_auth(form.get("tool", ""), form.get("target", ""), form.get("token", ""))
            if not ok:
                return self.json(code, {"ok": False, "message": msg})
            made = add_findings(rec["id"], form.get("tool", ""), form.get("target", ""), form.get("text", ""))
            return self.json(200, {"ok": True, "count": len(made), "auth_id": rec["id"]})

        if path == "/api/wipe-form":
            for name in ("auth", "findings", "log", "assets"):
                save(name, [])
            log_event("wipe", "-", "-", "created", "مسح كل البيانات بعد التسليم")
            return self.redirect("/settings")

        if path == "/api/revoke":
            rows = load("auth", [])
            for r in rows:
                if r["id"] == form.get("id"):
                    r["revoked"] = True
            save("auth", rows)
            return self.json(200, {"ok": True})

        return self.json(404, {"ok": False, "error": "مسار غير معروف"})

def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), H)
    print("سينتينل شغال على المنفذ %d — وضع المختبر: %s" % (PORT, "مفتوح" if LAB_ONLY else "مقفول"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
