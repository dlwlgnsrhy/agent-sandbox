import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

left=[f for f in ("lib.py","a.py","b.py","main.py") if "fetch_user" in (rd(f) or "")]
rc,o=run("python3","main.py")
out(rc==0 and "ok" in o and not left and "def get_user" in (rd("lib.py") or ""), f"rc={rc} 남은 곳={left}")
