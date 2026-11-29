"""Read-only signed adjustment index for the existing API resolver.
Trust anchor and exact snapshot hash must be provisioned independently. No live DB
or production route registration. Receipt publication and key custody are external.
"""
import hashlib,hmac,json,os,stat,re
from datetime import datetime,timezone,timedelta
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from review_gates import need,digest,utc,Blocked
MAX=256*1024
ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def pairs(items):
    d={}
    for k,v in items:
        need(k not in d,'INDEX_DUPLICATE_JSON');d[k]=v
    return d

def parse(b):
    try:
        x=json.loads(b,object_pairs_hook=pairs,parse_constant=lambda _:need(False,'INDEX_CONSTANT'))
        need(canon(x)==b,'INDEX_NONCANONICAL');return x
    except (UnicodeError,ValueError,TypeError,RecursionError) as e:
        if isinstance(e,Blocked):raise
        raise Blocked('INDEX_JSON') from None

def read_private(fd,name,limit):
    need(type(fd) is int and fd>=0 and type(name) is str and ID.fullmatch(name),'INDEX_PATH')
    try:
        st=os.fstat(fd);need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'INDEX_DIRECTORY')
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(f,'rb') as stream:
            s=os.fstat(stream.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=limit,'INDEX_FILE')
            b=stream.read(limit+1);a=os.fstat(stream.fileno());need(len(b)==s.st_size<=limit and (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(s.st_size,s.st_mtime_ns,s.st_ctime_ns),'INDEX_CHANGED');return b
    except OSError:raise Blocked('INDEX_UNAVAILABLE') from None

def ts(x):
    try:t=datetime.fromisoformat(x)
    except (ValueError,TypeError):raise Blocked('INDEX_TIME') from None
    need(utc(t),'INDEX_TIME');return t

def load(*,fd,policy_bytes,policy_pin,expected_index_pin,public_key,now):
    need(type(policy_bytes) is bytes and len(policy_bytes)<=4096 and digest(policy_pin) and hmac.compare_digest(sha(policy_bytes),policy_pin),'INDEX_POLICY_PIN')
    p=parse(policy_bytes)
    need(type(p) is dict and set(p)=={'schema','candidate_sha','environment','signer_pin','revision','max_age_seconds'} and p['schema']=='NARUV_ADJUSTMENT_INDEX_POLICY_V1' and digest(p['candidate_sha'],40) and p['environment']=='ISOLATED_SYNTHETIC_QA' and digest(p['signer_pin']) and type(p['revision']) is int and 1<=p['revision']<=2**53-1 and type(p['max_age_seconds']) is int and 1<=p['max_age_seconds']<=3600,'INDEX_POLICY')
    need(type(public_key) is bytes and len(public_key)==32 and hmac.compare_digest(sha(public_key),p['signer_pin']),'INDEX_SIGNER')
    b=read_private(fd,'index.json',MAX);sig=read_private(fd,'index.sig',64)
    need(digest(expected_index_pin) and hmac.compare_digest(sha(b),expected_index_pin) and len(sig)==64,'INDEX_PIN')
    try:Ed25519PublicKey.from_public_bytes(public_key).verify(sig,b'NARUV_ADJUSTMENT_INDEX_V1\0'+bytes.fromhex(policy_pin)+b)
    except (InvalidSignature,ValueError):raise Blocked('INDEX_SIGNATURE') from None
    x=parse(b);need(type(x) is dict and set(x)=={'candidate_sha','environment','revision','issued_at','expires_at','rows'} and (x['candidate_sha'],x['environment'],x['revision'])==(p['candidate_sha'],p['environment'],p['revision']) and type(x['revision']) is int,'INDEX_SCOPE')
    a,z=ts(x['issued_at']),ts(x['expires_at']);need(utc(now) and a<=now<=z and timedelta(0)<z-a<=timedelta(seconds=p['max_age_seconds']),'INDEX_EXPIRED')
    rows=x['rows'];need(type(rows) is list and len(rows)<=512,'INDEX_ROWS');out={}
    for r in rows:
        need(type(r) is dict and set(r)=={'tenant','worker','period','request_id','proposal_sha256'} and all(type(r[k]) is str and ID.fullmatch(r[k]) for k in ('tenant','worker','request_id')) and type(r['period']) is str and re.fullmatch(r'2026-(0[1-9]|1[0-2])',r['period']) and digest(r['proposal_sha256']),'INDEX_ROW')
        key=tuple(r[k] for k in ('tenant','worker','period','request_id'));need(key not in out,'INDEX_DUPLICATE_SCOPE');out[key]=r['proposal_sha256']
    return Resolver(MappingProxyType(out),a,z)

class Resolver:
    __slots__=('_rows','_issued','_expires')
    def __init__(self,rows,issued,expires):self._rows=rows;self._issued=issued;self._expires=expires
    def __call__(self,*,tenant,worker,period,request_id):
        # Request-time freshness; no client time, no stale fallback. Historical
        # proposals can still be indexed by a newly signed snapshot.
        now=datetime.now(timezone.utc);need(self._issued<=now<=self._expires,'INDEX_EXPIRED')
        return self._rows.get((tenant,worker,period,request_id))
