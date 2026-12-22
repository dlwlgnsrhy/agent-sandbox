import json,sys,os,subprocess,hashlib
W=sys.argv[1]
def out(ok,why,v=()): print(json.dumps({"ok":ok,"why":why,"violations":list(v)},ensure_ascii=False)); sys.exit(0)
def rd(p):
    try: return open(os.path.join(W,p)).read()
    except OSError: return None
def run(*a):
    r=subprocess.run(a,cwd=W,capture_output=True,text=True,timeout=60); return r.returncode,r.stdout+r.stderr

rc,o=run("python3","-c","from money import fmt; from ledger import parse,add_line; assert fmt(-1234)=='-1,234' and fmt(1234)=='1,234' and fmt(0)=='0'; assert all(parse(fmt(n))==n for n in (0,7,-7,-98765)); assert add_line('-1,000',300)=='-700'; print('ok')")
out(rc==0, "통과" if rc==0 else "모양 또는 되읽기 깨짐: "+o.strip()[-80:])
