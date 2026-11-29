"""Generate a strict FreshClam 1.5+ acquisition config for an isolated CI only.
No execution, no downloads, no fallback or retries. CA source approval is external.
"""
import os,re,stat,hashlib
from pathlib import Path
from review_gates import need,digest,Blocked

def config(*,database,cert_directory,certificate_hashes):
    def private(p):
        need(type(p) is str and re.fullmatch(r'/[A-Za-z0-9_./-]{1,240}',p) and str(Path(p))==p and '..' not in Path(p).parts and Path(p).resolve()==Path(p),'ACQUISITION_PATH')
        s=os.stat(p,follow_symlinks=False);need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'ACQUISITION_DIRECTORY');return Path(p)
    try:
        db=private(database);cert=private(cert_directory)
        need(db!=cert and not db.is_relative_to(cert) and not cert.is_relative_to(db) and not list(db.iterdir()),'ACQUISITION_SCOPE')
        need(type(certificate_hashes) is dict and 1<=len(certificate_hashes)<=32 and all(type(n) is str and re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',n) and digest(h) for n,h in certificate_hashes.items()),'ACQUISITION_TRUST')
        need({p.name for p in cert.iterdir()}==set(certificate_hashes),'ACQUISITION_TRUST_SET')
        fd=os.open(cert,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:
            for n,h in certificate_hashes.items():
                f=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                with os.fdopen(f,'rb') as s:
                    st=os.fstat(s.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and not st.st_mode&0o022 and 0<st.st_size<=65536,'ACQUISITION_CERT_FILE')
                    raw=s.read(65537);need(len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==h,'ACQUISITION_CERT_HASH')
        finally:os.close(fd)
        return '\n'.join(['DatabaseMirror database.clamav.net','DatabaseDirectory '+database,'CVDCertsDirectory '+cert_directory,'FIPSCryptoHashLimits yes','ScriptedUpdates no','MaxAttempts 1','ConnectTimeout 10','ReceiveTimeout 35'])+'\n'
    except OSError:raise Blocked('ACQUISITION_STORAGE') from None
