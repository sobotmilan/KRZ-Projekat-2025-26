package org.unibl.etf.pki;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;

public record RootCA (PrivateKey privKey, X509Certificate cert) {}
