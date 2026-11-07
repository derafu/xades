"""Signs a document with XAdES using signxml, an implementation that is not
derafu/xades: python3 sign.py key.pem certificate.pem output.xml.
"""
import sys
import warnings

warnings.filterwarnings('ignore')

from lxml import etree
from signxml import methods
from signxml.xades import XAdESDataObjectFormat, XAdESSigner

key = open(sys.argv[1]).read()
certificate = open(sys.argv[2]).read()

document = etree.fromstring('<Root><Doc Id="A"><V>1</V></Doc></Root>')
signer = XAdESSigner(
    signature_policy=None,
    claimed_roles=['Manager'],
    data_object_format=XAdESDataObjectFormat(MimeType='text/xml', Description='the document'),
    method=methods.enveloped,
)
signed = signer.sign(document, key=key, cert=certificate, reference_uri='#A')
open(sys.argv[3], 'wb').write(etree.tostring(signed))
print('OK')
