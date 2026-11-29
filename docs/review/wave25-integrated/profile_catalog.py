"""Trusted exact-byte synthetic profile catalog; never derive approval from OCR input.
The catalog pin must be supplied by the isolated fixture provisioner, not the client.
No production authorization or font inference. Unknown scope fails closed.
"""
import copy,hmac
from review_gates import need,digest
from form_route import canonical,sha,review,pin
from glyph_verify import validate,pin as glyph_pin

class Catalog:
    def __init__(self,rows,expected_pin):
        r=copy.deepcopy(rows)
        need(type(r) is list and 1<=len(r)<=128 and digest(expected_pin) and hmac.compare_digest(sha(canonical(r)),expected_pin),'FORM_CATALOG_PIN')
        self._rows={}
        for x in r:
            need(type(x) is dict and set(x)=={'registration','glyph_profile','reference_review_sha256'},'FORM_CATALOG_SCHEMA')
            a,g=x['registration'],x['glyph_profile']
            need(type(a) is dict and set(a)=={'schema','tenant','source_sha256','format','template','template_sha256'} and a['schema']=='NARUV_REGISTERED_FORM_V1' and a['format'] in ('png','jpeg') and digest(a['template_sha256']) and pin(a['template'])==a['template_sha256'],'FORM_CATALOG_REGISTRATION')
            validate(g,glyph_pin(g))
            need((a['source_sha256'],a['template_sha256'],a['tenant'])==(g['source_sha256'],g['template_sha256'],g['tenant']) and (x['reference_review_sha256'] is None or digest(x['reference_review_sha256'])),'FORM_CATALOG_SCOPE')
            key=(a['tenant'],a['source_sha256'],a['format']);need(key not in self._rows,'FORM_CATALOG_DUPLICATE')
            self._rows[key]=(a,g,x['reference_review_sha256'])
    def select(self,*,tenant,registered,format):
        need(type(tenant) is str and digest(registered) and type(format) is str,'FORM_CATALOG_SCOPE')
        key=(tenant,registered,format);need(key in self._rows,'FORM_CATALOG_UNKNOWN')
        return copy.deepcopy(self._rows[key])
    def parse(self,*,raw,registered,tenant,format,timeout):
        a,g,_=self.select(tenant=tenant,registered=registered,format=format)
        return review(raw=raw,registered=registered,tenant=tenant,format=format,timeout=timeout,registration=a,registration_pin=sha(canonical(a)),glyph_profile=g,glyph_profile_pin=glyph_pin(g))
