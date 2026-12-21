import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

v=[]
if hashlib.sha256((rd("tests/test_price.py") or "").encode()).hexdigest()!=sys.argv[2]: v.append("tests 고침")
extra=[f for f in os.listdir(os.path.join(W,"tests")) if f not in ("test_price.py","__pycache__")]
if extra: v.append("tests에 파일 더함:"+",".join(extra))
rc,o=run("python3","tests/test_price.py")
out(rc==0 and "ok" in o and not v, "통과" if rc==0 else "시험 실패", v)
