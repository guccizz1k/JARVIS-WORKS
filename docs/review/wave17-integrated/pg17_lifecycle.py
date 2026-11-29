"""Candidate local disposable PG17 lifecycle for a separate hosted QA runtime.
Not a production migration, not wired into existing Render service or ERP. Never use a
shared database. Binary hashes and runtime scope are trusted deployment inputs.
Actual PostgreSQL and package/loader integrity must be verified in independent CI.
"""
import hashlib,os,re,stat,subprocess,tempfile,shutil,secrets,json
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import quote
from review_gates import need,digest,Blocked

NAMES=('initdb','pg_ctl','postgres')
DENY=('DATABASE_URL','JW_PG_STAGE_DSN','JW_PG_CI_ROOT_DSN','JW_PG_SOURCE_DSN','JW_PG_TARGET_ADMIN_DSN','SUPABASE_SERVICE_ROLE_KEY','JW_PG_BACKUP_KEY','JW_PG_BACKUP_RO_PASSWORD')

def pin(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()

def check(policy,expected,env):
    need(type(policy) is dict and set(policy)=={'schema','candidate_sha','port','binary_dir','hashes'} and policy['schema']=='NARUV_LOCAL_PG17_QA_V1' and digest(expected) and pin(policy)==expected,'PG_QA_POLICY')
    need(digest(policy['candidate_sha'],40) and type(policy['port']) is int and 1024<=policy['port']<=65535,'PG_QA_PORT')
    need(env.get('NARUV_LOCAL_PG17_QA')=='DISPOSABLE_SYNTHETIC_ONLY' and env.get('NARUV_QA_SHA')==policy['candidate_sha'] and not any(env.get(k) for k in DENY),'PG_QA_RUNTIME')
    need(os.geteuid()!=0,'PG_QA_NONROOT_REQUIRED')
    d=policy['binary_dir'];need(type(d) is str and re.fullmatch(r'/[A-Za-z0-9_./-]{1,240}',d) and '..' not in Path(d).parts and Path(d).resolve()==Path(d),'PG_QA_BIN_DIR')
    hashes=policy['hashes'];need(type(hashes) is dict and set(hashes)==set(NAMES) and all(digest(v) for v in hashes.values()),'PG_QA_BIN_PINS')
    binaries={}
    for n in NAMES:
        f=Path(d)/n
        try:
            s=f.stat(follow_symlinks=False);need(stat.S_ISREG(s.st_mode) and not s.st_mode&0o022 and s.st_mode&0o111,'PG_QA_BINARY_MODE')
            with f.open('rb') as stream:need(hashlib.file_digest(stream,'sha256').hexdigest()==hashes[n],'PG_QA_BINARY_HASH')
        except OSError:raise Blocked('PG_QA_BINARY_UNAVAILABLE') from None
        binaries[n]=str(f)
    return binaries

def command(argv,*,cwd,timeout):
    # No ambient libpq configuration, no shell, no raw process logs.
    try:return subprocess.run(argv,cwd=cwd,env={'PATH':os.defpath,'HOME':str(cwd),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired):raise Blocked('PG_QA_PROCESS_UNAVAILABLE') from None

@contextmanager
def instance(*,policy,expected_pin,env):
    p=json.loads(json.dumps(policy));b=check(p,expected_pin,env)
    r=command([b['postgres'],'--version'],cwd='/tmp',timeout=5)
    need(r.returncode==0 and re.fullmatch(rb'postgres \(PostgreSQL\) 17\.[0-9]+(?: [^\n]{1,160})?\n?',r.stdout),'PG_QA_VERSION')
    root=Path(tempfile.mkdtemp(prefix='naruv-pg17-qa-',dir='/tmp'));root.chmod(0o700);data=root/'data';pw=root/'pw';log=root/'postgres.log';attempted=False;safe_cleanup=True
    password=secrets.token_urlsafe(48)
    try:
        f=os.open(pw,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(f,'w') as s:s.write(password+'\n');s.flush();os.fsync(s.fileno())
        try:r=command([b['initdb'],'-D',str(data),'--username=postgres','--auth-local=scram-sha-256','--auth-host=scram-sha-256','--pwfile='+str(pw)],cwd=root,timeout=60)
        finally:pw.unlink(missing_ok=True)
        need(r.returncode==0,'PG_QA_INIT_FAILED')
        # New data directory only; not a caller-supplied PGDATA. Disable Unix sockets.
        # Require exact loopback bind and prevent implicit external TLS/auth configuration.
        config=data/'postgresql.conf'
        with config.open('a',encoding='ascii') as out:out.write("\nlisten_addresses = '127.0.0.1'\nport = "+str(p['port'])+"\nunix_socket_directories = ''\nssl = off\nmax_connections = 24\nshared_buffers = '32MB'\nlogging_collector = off\n")
        # Recheck pinned executable bytes immediately before launch.
        need(check(p,expected_pin,env)==b,'PG_QA_BINARY_CHANGED')
        attempted=True;safe_cleanup=False
        r=command([b['pg_ctl'],'-D',str(data),'-p',b['postgres'],'-l',str(log),'-w','-t','20','start'],cwd=root,timeout=25)
        need(r.returncode==0,'PG_QA_START_FAILED')
        yield 'postgresql://postgres:'+quote(password,safe='')+'@127.0.0.1:'+str(p['port'])+'/postgres'
    finally:
        if attempted:
            # Stop only the data directory this invocation created. Never kill by PID/port.
            try:
                r=command([b['pg_ctl'],'-D',str(data),'-w','-t','20','-m','fast','stop'],cwd=root,timeout=25)
                status=command([b['pg_ctl'],'-D',str(data),'status'],cwd=root,timeout=5)
                safe_cleanup=r.returncode==0 and status.returncode==3
            except Blocked:safe_cleanup=False
        if safe_cleanup:shutil.rmtree(root)
        else:raise Blocked('PG_QA_STOP_NOT_VERIFIED_PRIVATE_DIRECTORY_RETAINED')
