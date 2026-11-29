"""Synthetic-only diagnostic adapter: identical strict engine flags and worker.
Record exit and bounded signature labels; exact synthetic input allowlist only.
Never change a detection, signature verification or error into a clean result.
"""
import os,re,sys,signal,subprocess,tempfile,json,hashlib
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
            return rc,labels
    except OSError:raise Blocked('CVD_PROCESS_UNAVAILABLE') from None

def adapters(*,helper,helper_pin,scanner,scanner_pin):
    def verify(db,cert):
        exe=strict.check_binary(helper,helper_pin)
        return execute([exe,str(db),str(cert)],'DETACHED_VERIFY')[0]==0
    def run(db,cert,sample):
        exe=strict.check_binary(scanner,scanner_pin)
        # Raw ingress maximum remains 2 MiB. The original PDF is not rewritten,
        # split or sanitized. Only these exact lab fixtures can request 4 MiB
        # per expanded object; 32 MiB aggregate, heuristic/encrypted/limit alerts
        # and all existing engine resource limits remain in force.
        need(sample.is_file() and not sample.is_symlink() and 0<sample.stat().st_size<=2*1024*1024,'LIMIT_RAW_SCOPE')
        h=hashlib.sha256(sample.read_bytes()).hexdigest()
        positive={'ff53bf281360ade47cf798e3edd4ca20a69008d095ed0d5e3f29bd830fb97c13','d97f40fde72a0f21b7424b142800105e2c65f5e203ac0f7f7f6afe5fe7f49173'}
        negative='3206c8c5626d1e101a43feae0c1bc785bf9dd7533a0d08500b1fc98b863ef2f2'
        need(h in positive or h==negative,'LIMIT_EXACT_SYNTHETIC_SCOPE')
        print('WAVE29_SCOPED_LIMIT_POLICY '+json.dumps(dict(source_sha256=h,raw_max_bytes=2097152,expanded_object_max_bytes=4194304,total_scan_max_bytes=33554432,alert_exceeds_max=True,production_authorized=False)),flush=True)
        rc,labels=execute([exe,'--fips-limits','--official-db-only=yes','--cvdcertsdir='+str(cert),'--alert-encrypted=yes','--alert-exceeds-max=yes','--heuristic-alerts=yes','--max-filesize=4M','--max-scansize=32M','--database='+str(db),'--no-summary',str(sample)],'SCAN')
        if h==negative:need(rc==1 and 'Heuristics.Limits.Exceeded.MaxFileSize' in labels,'LIMIT_NEGATIVE_CONTROL_NOT_DETECTED')
        return rc
    return verify,run
