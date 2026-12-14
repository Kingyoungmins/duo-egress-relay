"""Long-running interactive relay on a self-controlled egress (GitHub Actions runner).

Loop:
  1. exec phase1.py (pushed from local) with a shared requests.Session()
  2. commit out/<tag>.json back to the repo
  3. poll next_cmd.py; when it changes from the last executed content, exec it
     in the SAME globals (same session => cookies persist) and commit out/cmdNN.json
  4. stop when next_cmd.py contains '# RELAY-DONE' or deadline hits.
"""
import base64
import contextlib
import io
import json
import os
import sys
import time
import traceback

import requests
import urllib3

urllib3.disable_warnings()

TOKEN = os.environ["GH_TOKEN"]
REPO = os.environ["GH_REPO"]
REF = os.environ.get("GH_REF", "main")
API = os.environ.get("GH_API", "https://api.github.com")
MINUTES = int(os.environ.get("RELAY_MINUTES", "16") or 16)
DEADLINE = time.time() + MINUTES * 60
HDR = {
    "Authorization": "Bearer " + TOKEN,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "duo-egress-relay",
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

S = requests.Session()
S.headers.update({"User-Agent": UA,
                  "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.8"})

OUT = []


def gh_get(path):
    r = requests.get("%s/repos/%s/contents/%s" % (API, REPO, path),
                     headers=HDR, params={"ref": REF}, timeout=30)
    if r.status_code == 404:
        return None, None
    if r.status_code >= 400:
        raise RuntimeError("gh_get %s -> %s %s" % (path, r.status_code, r.text[:200]))
    j = r.json()
    return base64.b64decode(j["content"]).decode("utf-8", "replace"), j.get("sha")


def gh_put(path, text, msg):
    sha = None
    try:
        _, sha = gh_get(path)
    except Exception:
        sha = None
    body = {"message": msg,
            "content": base64.b64encode(text.encode("utf-8")).decode()}
    if sha:
        body["sha"] = sha
    last = None
    for _ in range(4):
        r = requests.put("%s/repos/%s/contents/%s" % (API, REPO, path),
                         headers=HDR, json=body, timeout=40)
        if r.status_code < 300:
            return True
        last = "%s %s" % (r.status_code, r.text[:300])
        time.sleep(4)
    print("gh_put %s failed: %s" % (path, last))
    return False


def note(**kw):
    kw["ts"] = time.strftime("%H:%M:%S")
    OUT.append(kw)
    print("[%s] %s" % (kw["ts"], json.dumps(kw, ensure_ascii=False)[:600]))


def commit(tag):
    payload = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runner_egress": EGRESS,
        "cookiejar": {d: dict(c) for d, c in [(k.split(" ", 1)[0], None) for k in []]},
        "out": OUT,
    }
    try:
        payload["cookiejar"] = {dom: {ck.name: ck.value for ck in S.cookies}
                                for dom in S.cookies._cookies.keys()}
    except Exception as exc:
        payload["cookiejar"] = {"_err": repr(exc)[:200]}
    gh_put("out/%s.json" % tag,
           json.dumps(payload, ensure_ascii=False, indent=1),
           "out %s" % tag)


def run_code(code, tag):
    buf = io.StringIO()
    err = None
    g = dict(globals())
    g["BASE"] = "https://members.duo.co.kr"
    g["WBASE"] = "https://www.duo.co.kr"
    try:
        with contextlib.redirect_stdout(buf):
            exec(compile(code, tag, "exec"), g, g)
    except Exception:
        err = traceback.format_exc()[-3000:]
    note(step=tag + ":traceback", err=err or "none", stdout=buf.getvalue()[:4000])
    commit(tag)


EGRESS = {}
for probe in ("https://api.ipify.org", "https://api.ip.sb/ip",
              "http://ipinfo.io/json"):
    try:
        r = requests.get(probe, timeout=20)
        EGRESS[probe] = {"status": r.status_code, "body": r.text[:600]}
        if r.status_code == 200:
            break
    except Exception as exc:
        EGRESS[probe] = {"err": repr(exc)[:200]}
print("EGRESS:", json.dumps(EGRESS, ensure_ascii=False))
note(step="egress", detail=EGRESS)
commit("00_egress")

code, _ = gh_get("phase1.py")
if code is None:
    note(step="fatal", err="phase1.py missing")
    commit("fatal")
    sys.exit(1)
run_code(code, "01_phase1")

last = None
n = 0
while time.time() < DEADLINE:
    time.sleep(12)
    try:
        cmd, _ = gh_get("next_cmd.py")
    except Exception as exc:
        note(step="poll:err", err=repr(exc)[:200])
        continue
    if cmd is None or cmd.strip() == "" or cmd.strip() == (last or "").strip():
        continue
    if "# RELAY-DONE" in cmd:
        break
    last = cmd
    n += 1
    run_code(cmd, "cmd%02d" % n)
commit("99_final")
print("relay finished")
