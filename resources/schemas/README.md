# Schemas of XAdES

The official schemas of the versions of XAdES that the package supports, and the one of XML
Signature that they import. The validator checks the `QualifyingProperties` of a signature
against them. They are as ETSI and W3C publish them, except for the `schemaLocation` of their
imports, that point to the files of this directory (so they are read without the network):

| File | Source |
|---|---|
| `XAdES.xsd` | https://uri.etsi.org/01903/v1.3.2/XAdES.xsd (XAdES 1.3.2, version `1.3.2`) |
| `XAdES01903v132-201601.xsd` | https://uri.etsi.org/01903/v1.3.2/XAdES01903v132-201601.xsd (EN 319 132-1, version `1.3.2-201601`) |
| `xmldsig-core-schema.xsd` | https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd |
