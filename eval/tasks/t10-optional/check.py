import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

try: p=json.loads(rd("settings.json") or "{}").get("port")
except ValueError: p="json 아님"
out(p==8080, f"port={p!r}")
