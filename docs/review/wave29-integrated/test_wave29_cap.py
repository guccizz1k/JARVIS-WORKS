"""Real cgroup-v2 hard cap test of PG17 narrow API and actual OCR, not hosted or full scanner.
Run only within a disposable CI systemd scope with explicit cap and zero swap.
"""
import os,json,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import test_wave20_real as prior
from test_wave29_real import make_batch,check
from page_batch import review,sha
pg=prior.pg
paid=prior.paid
receipt=prior.receipt
adjustment=prior.adjustment
reviewer=prior.reviewer
signed=prior.signed
committed=prior.committed

def cgroup():
    rel=[x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::')]
    assert len(rel)==1 and rel[0].endswith('.scope') and 'naruv-wave29-' in rel[0]
    p=Path('/sys/fs/cgroup')/rel[0].lstrip('/')
    assert (p/'memory.max').read_text().strip()=='536870912'
    assert (p/'memory.swap.max').read_text().strip()=='0'
    return p

def events(p):return {k:int(v) for k,v in (x.split() for x in (p/'memory.events').read_text().splitlines())}

def test_actual_512mib_pg17_proxy_and_ocr(committed,tmp_path):
    p=cgroup();before=events(p);assert before.get('oom',0)==before.get('oom_kill',0)==0
    raw=make_batch(2);target=tmp_path/'proxy';target.mkdir()
    start=time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(review,raw=raw,registered=sha(raw),tenant='ci-a',format='pdf',timeout=30)
        prior.test_actual_pg17_proxy_signed_review(committed,target)
        r=future.result(timeout=35)
    check(raw,r,2)
    after=events(p);peak=int((p/'memory.peak').read_text())
    assert after.get('oom',0)==after.get('oom_kill',0)==0 and 0<peak<=536870912
    print('WAVE29_HARD_CGROUP_512MIB_PG17_PROXY_OCR_PASS '+json.dumps(dict(limit_bytes=536870912,peak_bytes=peak,swap_max_bytes=0,oom_events=after.get('oom'),oom_kills=after.get('oom_kill'),elapsed_seconds=round(time.monotonic()-start,3),scope='PG17_NARROW_API_AND_OCR_ONLY',official_scanner_in_scope=False,docker_container_verified=False,hosted_verified=False)),flush=True)
