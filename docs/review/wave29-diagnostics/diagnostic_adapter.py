"""Synthetic-only diagnostic adapter: identical strict engine flags and worker.
Record exit and bounded signature labels, not raw output, paths or document contents.
Never change a detection, signature verification or error into a clean result.
"""
import os,re,sys,signal,subprocess,tempfile,json
from pathlib import Path
from review_gates import need,Blocked
import strict_scan_adapter as strict

def execute(argv,phase):
    try:
        with tempfile.TemporaryDirectory(prefix='naruv-clam-diagnostic-') as t:
            root=Path(t)
            with (root/'stdout').open('xb') as out,(root/'stderr').open('xb') as err:
                p=subprocess.Popen([sys.executable,'-I',str(strict.ROOT/'strict_scan_worker.py'),*argv],cwd=t,env={'PATH':os.defpath,'LANG':'C','HOME':t},stdin=subprocess.DEVNULL,stdout=out,stderr=err,close_fds=True,start_new_session=True)
                try:rc=p.wait(timeout=100)
                except subprocess.TimeoutExpired:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    p.wait(timeout=5);raise Blocked('CVD_PROCESS_TIMEOUT') from None
            streams=[]
            for name in ('stdout','stderr'):
                f=root/name
                need(f.stat().st_size<=65536,'CVD_DIAGNOSTIC_OUTPUT_LIMIT')
                streams.append(f.read_bytes().decode('utf-8','replace'))
            body='\n'.join(streams)
            labels=sorted(set(re.findall(r': ([A-Za-z0-9_.-]{1,128}) FOUND(?:\r?$)',body,re.M)))
            errors={k:bool(re.search(v,body,re.I)) for k,v in {'memory':r'out of memory|cannot allocate memory|allocation failed','limits':r'limit exceeded|exceeds maximum|exceeded maximum','pdf':r'pdf.*(?:error|invalid|malformed)','database':r'(?:database|signature).*(?:failed|error|invalid)','permission':r'permission denied'}.items()}
            print('WAVE29_STRICT_SCAN_DIAGNOSTIC '+json.dumps(dict(phase=phase,exit=rc,signature_labels=labels,error_categories=[k for k,v in errors.items() if v]),sort_keys=True),flush=True)
            return rc
    except OSError:raise Blocked('CVD_PROCESS_UNAVAILABLE') from None

def adapters(*,helper,helper_pin,scanner,scanner_pin):
    def verify(db,cert):
        exe=strict.check_binary(helper,helper_pin)
        return execute([exe,str(db),str(cert)],'DETACHED_VERIFY')==0
    def run(db,cert,sample):
        exe=strict.check_binary(scanner,scanner_pin)
        return execute([exe,'--fips-limits','--official-db-only=yes','--cvdcertsdir='+str(cert),'--alert-encrypted=yes','--alert-exceeds-max=yes','--heuristic-alerts=yes','--max-filesize=2M','--max-scansize=32M','--database='+str(db),'--no-summary',str(sample)],'SCAN')
    return verify,run
