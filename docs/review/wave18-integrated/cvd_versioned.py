"""Versioned ClamAV detached CVD names. Review only, no download or fallback.
Header versions are selectors, not authenticated until vendor verification.
The exact manifest and certificate pins must come from independent trust inputs.
"""
import hashlib,hmac,json,os,re,stat,tempfile
from pathlib import Path
from datetime import datetime,timezone
from cvd_diagnostics import NAMES,parse_header,diagnose
from cvd_pair_snapshot import stage,unchanged,sha,pin
from review_gates import need,digest,Blocked


def names(versions):
    need(type(versions) is dict and set(versions)==set(NAMES) and all(type(v) is int and 0<v<=2**32-1 for v in versions.values()),'CVD_VERSION_SET')
    return {n:f'{n[:-4]}-{versions[n]}.cvd.sign' for n in NAMES}


def inventory(*,versions,available):
    pairs=names(versions); expected=set(pairs)|set(pairs.values())
    need(type(available) is list and all(type(n) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',n) for n in available) and len(set(available))==len(available),'CVD_INVENTORY')
    actual=set(available); missing=sorted(expected-actual)
    # An acquisition directory may also contain vendor state such as freshclam.dat.
    # Only the exact expected pairs enter the pinned staging manifest.
    extra=sorted(actual-expected)
    return dict(status='BLOCKED_MISSING_VERSIONED_FILES' if missing else 'EXACT_FILENAMES_PRESENT_UNVERIFIED',expected=sorted(expected),missing=missing,extra=extra,detached_signature_verified=False,scan_authorized=False,production_authorized=False)


def check_manifest(manifest,expected_pin):
    need(type(manifest) is dict and set(manifest)=={'schema','versions','files'} and manifest['schema']=='NARUV_VERSIONED_CVD_V1' and digest(expected_pin) and hmac.compare_digest(pin(manifest),expected_pin),'CVD_VERSIONED_PIN')
    pairs=names(manifest['versions']);entries=manifest['files']
    need(type(entries) is dict and set(entries)==set(pairs)|set(pairs.values()),'CVD_VERSIONED_FILE_SET')
    for n,m in entries.items():
        sig=n.endswith('.sign');need(type(m) is dict and set(m)=={'sha256','bytes'} and digest(m['sha256']) and type(m['bytes']) is int and (1 if sig else 512)<=m['bytes']<=(65536 if sig else 512*1024*1024),'CVD_VERSIONED_ENTRY')
    return entries


def review(raw,*,db_fd,cert_fd,manifest,expected_pin,certs,expected_cert_pin,observed_at,advertised_version,previous_verified_version,engine_level,verify,run):
    need(type(raw) is bytes and 0<len(raw)<=2*1024*1024,'CVD_INPUT')
    need(all(type(v) is int and 0<v<=2**32-1 for v in (advertised_version,previous_verified_version,engine_level)),'CVD_INDEPENDENT_REFERENCE_REQUIRED')
    m=json.loads(json.dumps(manifest,allow_nan=False));c=json.loads(json.dumps(certs,allow_nan=False));entries=check_manifest(m,expected_pin)
    need(type(c) is dict and 1<=len(c)<=32 and digest(expected_cert_pin) and pin(c)==expected_cert_pin,'CVD_CERT_PIN')
    for n,x in c.items():
        need(type(n) is str and re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}',n) and type(x) is dict and set(x)=={'sha256','bytes'} and digest(x['sha256']) and type(x['bytes']) is int and 1<=x['bytes']<=65536,'CVD_CERT_ENTRY')
    try:
        with tempfile.TemporaryDirectory(prefix='naruv-cvd-versioned-') as t:
            p=Path(t);db=p/'db';cert=p/'cert';db.mkdir(mode=0o700);cert.mkdir(mode=0o700)
            stage(db_fd,db,entries);stage(cert_fd,cert,c)
            headers={}
            for n in NAMES:
                with (db/n).open('rb') as f:headers[n]=f.read(512)
                h=parse_header(headers[n]);need(h['version']==m['versions'][n],'CVD_VERSIONED_HEADER_MISMATCH');need(h['functionality_level']<=engine_level,'CVD_ENGINE_LEVEL')
            def fresh():
                d=diagnose(header=headers['daily.cvd'],now=datetime.now(timezone.utc),observed_at=observed_at,advertised_version=advertised_version,previous_verified_version=previous_verified_version,engine_level=engine_level)
                need(d['status']=='HEADER_MATCH_ONLY','CVD_FRESHNESS:'+','.join(d['reasons']));return d
            fresh()
            # Keep vendor's exact versioned filenames. No renaming or legacy fallback.
            for n in NAMES:need(verify(db/n,cert) is True,'CVD_DETACHED_VERIFY_FAILED')
            unchanged(db,entries);unchanged(cert,c)
            sample=p/'sample';sample.write_bytes(raw);sample.chmod(0o400)
            rc=run(db,cert,sample);need(type(rc) is int and rc in (0,1),'CVD_ENGINE_ERROR')
            unchanged(db,entries);unchanged(cert,c);need(not sample.is_symlink() and sample.is_file() and sha(sample)==hashlib.sha256(raw).hexdigest(),'CVD_SAMPLE_CHANGED')
            d=fresh()
            return dict(status='NO_DETECTION_REVIEW_ONLY' if rc==0 else 'DETECTED_REVIEW_ONLY',version=d['version'],build_at=d['build_at'],input_sha256=hashlib.sha256(raw).hexdigest(),manifest_sha256=expected_pin,cert_manifest_sha256=expected_cert_pin,engine_exit=rc,adapter_independence_attested=False,production_authorized=False,malware_free_guaranteed=False)
    except OSError:raise Blocked('CVD_STORAGE_UNAVAILABLE') from None
