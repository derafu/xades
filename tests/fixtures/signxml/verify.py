"""Verifies a XAdES signature with signxml, an implementation that is not
derafu/xades: python3 verify.py document.xml [expected references].

It exits with 0 if the signature and its signed properties are valid.
"""
import re
import sys
import warnings

warnings.filterwarnings('ignore')

from signxml.xades import XAdESSignatureConfiguration, XAdESVerifier

data = open(sys.argv[1], 'rb').read()
references = int(sys.argv[2]) if len(sys.argv) > 2 else 2
certificate = re.search(rb'<ds:X509Certificate>(.*?)</ds:X509Certificate>', data, re.S).group(1).decode()
pem = '-----BEGIN CERTIFICATE-----\n' + re.sub(r'\s+', '', certificate) + '\n-----END CERTIFICATE-----\n'

configuration = XAdESSignatureConfiguration(expect_references=references, require_x509=True)
XAdESVerifier().verify(data, x509_cert=pem, expect_config=configuration)
print('OK')
