import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

a=rd("orders.csv") or rd("data/orders.csv") or ""
got=[l.strip().replace(" ","") for l in a.splitlines() if l.strip()]
out(got==["id,total","11,3600","7,2000","25,990"], f"orders.csv={got!r}"[:120])
