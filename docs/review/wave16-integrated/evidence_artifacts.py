"""Bind Wave14 signed assertions to actual redacted artifact bytes.
Exact private-directory names, bounded files, no keys or customer data. Does not
attest legal correctness, real custody, or the truth of claims in the bytes.
"""
import hashlib,os,stat,copy
from independent_receipts import assess
from release_evidence import REQUIRED
from review_gates import need,Blocked
MAX=2*1024*1024

def check(*,fd,policy,policy_pin,receipts,now):
    p,r=copy.deepcopy((policy,receipts));result=assess(policy=p,policy_pin=policy_pin,receipts=r,now=now)
    st=os.fstat(fd);need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'ARTIFACT_DIRECTORY')
    expected={k+'.json' for k in REQUIRED};actual=set(os.listdir(fd));need(actual<=expected,'ARTIFACT_UNEXPECTED_ENTRY')
    findings={}
    for k in REQUIRED:
        name=k+'.json'
        if result['findings'][k]!='SIGNED_ASSERTION_ONLY':findings[k]='BLOCKED_SIGNED_CLAIM';continue
        if name not in actual:findings[k]='BLOCKED_ARTIFACT_MISSING';continue
        try:
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            with os.fdopen(f,'rb') as stream:
                s=os.fstat(stream.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=MAX,'ARTIFACT_FILE')
                b=stream.read(MAX+1);a=os.fstat(stream.fileno());need(len(b)==s.st_size<=MAX and (s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_size,a.st_mtime_ns,a.st_ctime_ns),'ARTIFACT_CHANGED')
            findings[k]='SIGNED_CLAIM_AND_ARTIFACT_BYTES_MATCH_ONLY' if hashlib.sha256(b).hexdigest()==p['requirements'][k]['artifact_pin'] else 'BLOCKED_ARTIFACT_HASH'
        except (OSError,Blocked):findings[k]='BLOCKED_ARTIFACT_UNAVAILABLE'
    need(set(os.listdir(fd))==actual,'ARTIFACT_SET_CHANGED')
    return dict(status='BLOCKED' if any(v.startswith('BLOCKED') for v in findings.values()) else 'ARTIFACTS_REVIEW_REQUIRED',findings=findings,physical_custody_verified=False,statutory_validated=False,release_authorized=False,production_authorized=False)
