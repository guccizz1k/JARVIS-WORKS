"""Prepare only vendor-versioned CVD/sign pairs from a completed private acquisition.
No network, no trust assertion: pins generated here are lab observations only.
The original directory is never modified; only the exact verified-by-hash copies
enter a later strict vendor verification. No legacy or unversioned substitution.
"""
import hashlib,os,stat,tempfile
from contextlib import contextmanager
from pathlib import Path
from cvd_diagnostics import NAMES,parse_header
from cvd_versioned import inventory,names,check_manifest,pin
from review_gates import need,Blocked


def check_dir(fd):
    st=os.fstat(fd);need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'CVD_ACQUIRED_DIRECTORY')

@contextmanager
def opened(fd,name,minimum,maximum):
    try:
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(f,'rb') as s:
            st=os.fstat(s.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and not st.st_mode&0o022 and minimum<=st.st_size<=maximum,'CVD_ACQUIRED_FILE')
            yield s,st
            a=os.fstat(s.fileno());need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns),'CVD_ACQUIRED_CHANGED')
    except OSError:raise Blocked('CVD_ACQUIRED_UNAVAILABLE') from None


def observe(fd):
    check_dir(fd);actual=sorted(os.listdir(fd));versions={}
    for n in NAMES:
        with opened(fd,n,512,512*1024*1024) as (f,_):versions[n]=parse_header(f.read(512))['version']
    out=inventory(versions=versions,available=actual)
    return dict(out,versions=versions,independent_production_pin_verified=False)

@contextmanager
def prepare(fd):
    before=observe(fd);need(before['status']=='EXACT_FILENAMES_PRESENT_UNVERIFIED','CVD_ACQUIRED_MISSING_VERSIONED_FILES')
    with tempfile.TemporaryDirectory(prefix='naruv-versioned-acquisition-') as t:
        dest=Path(t);entries={}
        for n in before['expected']:
            sig=n.endswith('.sign');h=hashlib.sha256();total=0
            with opened(fd,n,1 if sig else 512,65536 if sig else 512*1024*1024) as (f,st), (dest/n).open('xb') as out:
                while True:
                    chunk=f.read(1024*1024)
                    if not chunk:break
                    total+=len(chunk);need(total<=st.st_size,'CVD_ACQUIRED_SIZE');h.update(chunk);out.write(chunk)
                need(total==st.st_size,'CVD_ACQUIRED_SIZE');out.flush();os.fsync(out.fileno())
            (dest/n).chmod(0o400);entries[n]=dict(sha256=h.hexdigest(),bytes=total)
            if not sig:
                with (dest/n).open('rb') as f:need(parse_header(f.read(512))['version']==before['versions'][n],'CVD_ACQUIRED_VERSION_CHANGED')
        # Repeat source inventory to reject additions/removals during copy. Exact
        # staged bytes are the later signature-verification target, not original paths.
        need(observe(fd)==before,'CVD_ACQUIRED_INVENTORY_CHANGED')
        m=dict(schema='NARUV_VERSIONED_CVD_V1',versions=before['versions'],files=entries);p=pin(m);check_manifest(m,p)
        yield dest,m,p
