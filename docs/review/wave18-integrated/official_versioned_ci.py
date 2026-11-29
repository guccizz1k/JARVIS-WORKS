"""One bounded official 1.5.5 acquisition and exact versioned signature verification.
Only the CI-installed GPG-verified vendor package and synthetic bytes are used.
Local observation pins are not independent production trust or authorization.
"""
import ctypes,ctypes.util,json,os,re,shutil,subprocess,tempfile
from datetime import datetime,timezone
from pathlib import Path
from cvd_diagnostics import NAMES,diagnose
from cvd_pair_snapshot import sha,pin
from strict_acquisition import config
from strict_scan_adapter import adapters
from acquired_cvd import observe,prepare
from cvd_versioned import review,names
from review_gates import Blocked

def report(tag,**data):
    print('WAVE18_'+tag+' '+json.dumps(data,sort_keys=True),flush=True)

def main(helper,scanner,freshclam,package):
    helper=Path(helper).resolve();scanner=Path(scanner).resolve();freshclam=Path(freshclam).resolve()
    version=subprocess.check_output([str(scanner),'--version'],text=True,timeout=10).strip()
    assert re.fullmatch(r'ClamAV 1\.5\.5(?:/[^\r\n]{1,200})?',version),version
    lib=ctypes.CDLL(ctypes.util.find_library('clamav'))
    lib.cl_retver.restype=ctypes.c_char_p
    assert lib.cl_retver().decode()=='1.5.5'
    lib.cl_retflevel.restype=ctypes.c_uint
    level=lib.cl_retflevel();assert level>0
    report('PATCHED_ENGINE_PASS',version=version,engine_sha256=sha(scanner),functionality_level=level)
    verify,run=adapters(helper=helper,helper_pin=sha(helper),scanner=scanner,scanner_pin=sha(scanner))
    with tempfile.TemporaryDirectory(prefix='wave18-official-') as d:
        root=Path(d);db=root/'download';db.mkdir(mode=0o700);cert=root/'cert';cert.mkdir(mode=0o700)
        # Only certificates installed by the exact GPG-verified release package.
        files=subprocess.check_output(['dpkg','-L',package],text=True).splitlines()
        for n in files:
            p=Path(n)
            if '/certs/' in n and p.suffix in ('.crt','.pem','.cer') and p.is_file() and not p.is_symlink() and 1<=p.stat().st_size<=65536:
                dst=cert/p.name
                if dst.exists() and sha(dst)!=sha(p):raise RuntimeError('CERT_NAME_COLLISION')
                if not dst.exists():shutil.copyfile(p,dst)
        if not list(cert.iterdir()):
            report('OFFICIAL_BLOCKED',reason='PACKAGE_CA_MISSING');return
        conf=root/'freshclam.conf'
        conf.write_text(config(database=str(db),cert_directory=str(cert),certificate_hashes={p.name:sha(p) for p in cert.iterdir()}));conf.chmod(0o600)
        try:
            cp=subprocess.run([str(freshclam),'--config-file='+str(conf),'--stdout'],capture_output=True,text=True,timeout=100,check=False)
        except (OSError,subprocess.TimeoutExpired):
            report('OFFICIAL_BLOCKED',reason='ACQUISITION_UNAVAILABLE');return
        for line in (cp.stdout+'\n'+cp.stderr).splitlines():
            if any(x in line.lower() for x in ('database available','updated','database test','signature','error','warning','403','429')):
                print(line[:350])
        report('ACTUAL_ACQUIRED_NAMES',files=sorted(p.name for p in db.iterdir()),freshclam_exit=cp.returncode)
        if cp.returncode!=0:
            report('OFFICIAL_BLOCKED',reason='STRICT_ACQUISITION_EXIT',exit=cp.returncode);return
        fd=os.open(db,os.O_DIRECTORY|os.O_RDONLY)
        cf=os.open(cert,os.O_DIRECTORY|os.O_RDONLY)
        try:
            try:inventory=observe(fd)
            except Blocked as e:report('OFFICIAL_BLOCKED',reason=str(e));return
            report('VERSIONED_INVENTORY',**inventory)
            if inventory['status']!='EXACT_FILENAMES_PRESENT_UNVERIFIED':
                report('OFFICIAL_BLOCKED',reason='MISSING_VERSIONED_SIGNATURES');return
            matched=re.findall(r'daily database available for download \(remote version: (\d+)\)',cp.stdout)
            advertised=int(matched[0]) if len(matched)==1 else None
            observed=datetime.now(timezone.utc)
            with (db/'daily.cvd').open('rb') as f:header=f.read(512)
            diagnostic=diagnose(header=header,now=observed,observed_at=observed,advertised_version=advertised,previous_verified_version=28195,engine_level=level)
            report('HEADER_DIAGNOSTIC',**diagnostic)
            with prepare(fd) as (staged,m,mp):
                # Strict modern helper must accept official pair AND reject a modified
                # signature; this distinguishes actual verification from name matching.
                checks={n:verify(staged/n,cert) for n in NAMES}
                report('ACTUAL_DETACHED_SIGNATURES',checks=checks)
                if not all(checks.values()):
                    report('OFFICIAL_BLOCKED',reason='SIGNATURE_VALIDATION');return
                n=names(m['versions'])['daily.cvd'];f=staged/n;original=f.read_bytes()
                f.chmod(0o600)
                try:
                    f.write_bytes(bytes([original[0]^1])+original[1:])
                    assert not verify(staged/'daily.cvd',cert),'modified detached signature accepted'
                finally:
                    f.write_bytes(original);f.chmod(0o400)
                assert sha(f)==m['files'][n]['sha256']
                report('DETACHED_SIGNATURE_TAMPER_REJECTED')
                if advertised is None or diagnostic['status']!='HEADER_MATCH_ONLY':
                    report('OFFICIAL_BLOCKED',reason='FRESHNESS_OR_VERSION_REFERENCE',details=diagnostic['reasons']);return
                certs={p.name:dict(sha256=sha(p),bytes=p.stat().st_size) for p in cert.iterdir()}
                sf=os.open(staged,os.O_DIRECTORY|os.O_RDONLY)
                try:
                    out=review(b'NARUV benign synthetic text only',db_fd=sf,cert_fd=cf,manifest=m,expected_pin=mp,certs=certs,expected_cert_pin=pin(certs),observed_at=observed,advertised_version=advertised,previous_verified_version=28195,engine_level=level,verify=verify,run=run)
                    assert out['status']=='NO_DETECTION_REVIEW_ONLY' and out['engine_exit']==0 and not out['production_authorized']
                    report('OFFICIAL_STRICT_VERSIONED_LAB_SCAN_PASS',**out)
                finally:os.close(sf)
        except Blocked as e:report('OFFICIAL_BLOCKED',reason=str(e))
        finally:os.close(fd);os.close(cf)
if __name__=='__main__':
    import sys
    main(*sys.argv[1:])
