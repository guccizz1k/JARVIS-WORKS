"""Separate bounded monochrome synthetic cohort; retain original rejection.
Never rewrite a customer upload or relax the pinned strict scanner.
"""
import io
import json
import pytest
from PIL import Image
from pypdf import PdfReader, PdfWriter
import test_wave29_diagnostic as predecessor
import test_wave27_ubuntu as cohort
import official_pdf_diagnostic as official
from scan_bound import ScanBound, sha
from review_gates import Blocked
from queue_bridge import ACK

queue_db = predecessor.queue_db
LIMIT = 2 * 1024 * 1024

def image_stream(raw):
    page = PdfReader(io.BytesIO(raw)).pages[0]
    objects = page['/Resources']['/XObject'].get_object()
    images = [v.get_object() for v in objects.values() if v.get_object().get('/Subtype') == '/Image']
    assert len(images) == 1
    img = images[0]
    return page, img, img.get_data()

def bounded_batch(n, monkeypatch):
    assert n in (2, 3)
    parts = []
    raster = cohort.raster
    for mode in ('mixed', 'conflict'):
        original, _ = cohort.fixture(mode)
        def mono(*args, **kwargs):
            im = raster(*args, **kwargs)
            gray = im.convert('L')
            assert gray.convert('RGB').tobytes() == im.tobytes()
            return gray
        with monkeypatch.context() as mp:
            mp.setattr(cohort, 'raster', mono)
            raw, _ = cohort.fixture(mode)
        p, old, rgb = image_stream(original)
        q, new, gray = image_stream(raw)
        assert p.mediabox == q.mediabox
        assert p.extract_text() == q.extract_text()
        size = (int(old['/Width']), int(old['/Height']))
        assert size == (int(new['/Width']), int(new['/Height']))
        assert old['/ColorSpace'] == '/DeviceRGB' and new['/ColorSpace'] == '/DeviceGray'
        assert int(old['/BitsPerComponent']) == int(new['/BitsPerComponent']) == 8
        assert len(rgb) == size[0] * size[1] * 3
        assert len(gray) == size[0] * size[1] <= LIMIT
        assert Image.frombytes('L', size, gray).convert('RGB').tobytes() == rgb
        print('WAVE30_LOSSLESS_FIXTURE '+json.dumps(dict(mode=mode,old_stream_bytes=len(rgb),new_stream_bytes=len(gray),source_sha256=sha(raw),original_sha256=sha(original))),flush=True)
        parts.append(raw)
    w = PdfWriter()
    for raw in (parts if n == 2 else parts + parts[:1]):
        w.append(io.BytesIO(raw))
    f = io.BytesIO()
    w.write(f)
    w.close()
    out = f.getvalue()
    assert 0 < len(out) <= LIMIT
    reader = PdfReader(io.BytesIO(out))
    assert len(reader.pages) == n
    for page in reader.pages:
        for v in page['/Resources']['/XObject'].get_object().values():
            obj = v.get_object()
            if obj.get('/Subtype') == '/Image':
                assert obj['/ColorSpace'] == '/DeviceGray'
                assert len(obj.get_data()) <= LIMIT
    return out

def test_original_rejected_and_bounded_actual_queue(queue_db, tmp_path, monkeypatch):
    original = predecessor.make_batch(2)
    assert sha(original) == 'ff53bf281360ade47cf798e3edd4ca20a69008d095ed0d5e3f29bd830fb97c13'
    originals = PdfReader(io.BytesIO(original))
    oversized = [len(v.get_object().get_data()) for p in originals.pages for v in p['/Resources']['/XObject'].get_object().values() if v.get_object().get('/Subtype') == '/Image']
    assert max(oversized) > LIMIT
    actual = official.main
    seen = []
    def main(*args, consumer):
        def run(scan, mp, cp, version):
            receipt = scan(original)
            assert receipt['status'] == 'DETECTED_REVIEW_ONLY'
            assert receipt['engine_exit'] == 1 and receipt['input_sha256'] == sha(original)
            gate = ScanBound(scan=lambda _: receipt, parser=lambda **kw: pytest.fail('REJECTED_INPUT_MUST_NOT_PARSE'), manifest_pin=mp, cert_pin=cp, version=version, ack=ACK)
            with pytest.raises(Blocked, match='SCAN_BIND_REJECTED'):
                gate.scan(original)
            assert gate.state == 'FAILED'
            seen.append(True)
            print('WAVE30_ORIGINAL_STRICT_REJECTION_PRESERVED',flush=True)
            consumer(scan, mp, cp, version)
        return actual(*args, consumer=run)
    monkeypatch.setattr(official, 'main', main)
    monkeypatch.setattr(predecessor, 'make_batch', lambda n: bounded_batch(n, monkeypatch))
    predecessor.test_actual_official_page_batch_queue(queue_db, tmp_path)
    assert seen == [True]
    print('WAVE30_BOUNDED_MULTIPAGE_QUEUE_PASS',flush=True)
