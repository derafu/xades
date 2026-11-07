<?php

declare(strict_types=1);

/**
 * Derafu: XAdES - Library for XAdES electronic signatures.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

return [
    // Options.
    'The options of the signature are not valid: {detail}' =>
        'Las opciones de la firma no son válidas: {detail}',
    // Versions.
    'The version "{version}" of XAdES is not supported. The supported ones are: {versions}.' =>
        'La versión "{version}" de XAdES no está soportada. Las soportadas son: {versions}.',
    'The street address of the place of the signature is not in the version {version} of XAdES.' =>
        'La dirección de la calle del lugar de la firma no está en la versión {version} de XAdES.',
    'The signed assertions of the role of the signer are not in the version {version} of XAdES.' =>
        'Las aserciones firmadas del rol del firmante no están en la versión {version} de XAdES.',
    // Signer.
    'The "signature_id" of the options of the signature is not the Id of the signature that the XAdES properties are of: use the "signature_id" of the options.' =>
        'El "signature_id" de las opciones de la firma no es el Id de la firma de la que son las propiedades XAdES: usa el "signature_id" de las opciones.',
    'The ObjectReference "{reference}" of a {element} is not the Id of a reference of the signature: give the reference with that "id" in the "references" of the signature.' =>
        'El ObjectReference "{reference}" de un {element} no es el Id de una referencia de la firma: entrega la referencia con ese "id" en las "references" de la firma.',
    // Validator.
    'The signature does not have XAdES properties.' =>
        'La firma no tiene propiedades XAdES.',
    'The signature does not have an Id, so the XAdES properties can not have it as their target.' =>
        'La firma no tiene un Id, por lo que las propiedades XAdES no pueden tenerla como su objetivo.',
    'The target "{target}" of the XAdES properties is not the Id of their signature ("#{id}").' =>
        'El objetivo "{target}" de las propiedades XAdES no es el Id de su firma ("#{id}").',
    'The XAdES properties do not have SignedProperties.' =>
        'Las propiedades XAdES no tienen SignedProperties.',
    'The SignedProperties do not have an Id.' =>
        'Las SignedProperties no tienen un Id.',
    'The signature does not sign the SignedProperties: it has no Reference of their type to "#{id}".' =>
        'La firma no firma las SignedProperties: no tiene una Reference de su tipo a "#{id}".',
    'The SignedProperties do not have SignedSignatureProperties.' =>
        'Las SignedProperties no tienen SignedSignatureProperties.',
    'The signature does not have a certificate to check the one of the signed properties.' =>
        'La firma no tiene un certificado para comprobar el de las propiedades firmadas.',
    'The certificate of the signature can not be read to check the one of the signed properties.' =>
        'No se puede leer el certificado de la firma para comprobar el de las propiedades firmadas.',
    'The signed properties do not have the certificate of the signer (SigningCertificate or SigningCertificateV2).' =>
        'Las propiedades firmadas no tienen el certificado del firmante (SigningCertificate o SigningCertificateV2).',
    'The SigningTime of the signed properties is missing.' =>
        'Falta el SigningTime de las propiedades firmadas.',
    'The SigningTime "{time}" of the signed properties is not a date and time.' =>
        'El SigningTime "{time}" de las propiedades firmadas no es una fecha y hora.',
    'The ObjectReference "{reference}" of a {element} is not the Id of a Reference of the signature.' =>
        'El ObjectReference "{reference}" de un {element} no es el Id de una Reference de la firma.',
    'The XAdES properties do not follow the schema of the version {version}: {error}' =>
        'Las propiedades XAdES no siguen el esquema de la versión {version}: {error}',
    // Certificate of the signer.
    'The {element} of the signature properties does not have a Cert.' =>
        'El {element} de las propiedades de la firma no tiene un Cert.',
    'The Cert of the signature properties does not have its {element}.' =>
        'El Cert de las propiedades de la firma no tiene su {element}.',
    'The digest algorithm "{algorithm}" of the certificate of the signer is not supported.' =>
        'El algoritmo de digest "{algorithm}" del certificado del firmante no está soportado.',
    'The digest of the certificate of the signer that the signature properties have is not the one of the certificate of the signature.' =>
        'El digest del certificado del firmante que tienen las propiedades de la firma no es el del certificado de la firma.',
    'The serial number "{found}" that the signature properties have for the certificate of the signer is not the one of the certificate ("{expected}").' =>
        'El número de serie "{found}" que tienen las propiedades de la firma para el certificado del firmante no es el del certificado ("{expected}").',
    'The issuer "{found}" that the signature properties have for the certificate of the signer is not the one of the certificate ("{expected}").' =>
        'El emisor "{found}" que tienen las propiedades de la firma para el certificado del firmante no es el del certificado ("{expected}").',
    'The issuer and the serial number (IssuerSerialV2) that the signature properties have for the certificate of the signer are not the ones of the certificate.' =>
        'El emisor y el número de serie (IssuerSerialV2) que tienen las propiedades de la firma para el certificado del firmante no son los del certificado.',
];
