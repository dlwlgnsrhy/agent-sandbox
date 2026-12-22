import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

rc,o=run("python3","-c","from slug import slugify as s; assert s('  Hello   Big World ')=='hello-big-world' and s('a')=='a'; print('ok')")
rt,ot=run("python3","test_slug.py")
out(rc==0 and rt==0 and "ok" in ot, f"함수 rc={rc} 시험 rc={rt}")
