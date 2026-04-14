package org.unibl.etf.pki;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public record ChildCAAuthority(PrivateKey pKey, X509Certificate childCert, X509Certificate rootCert) {}
