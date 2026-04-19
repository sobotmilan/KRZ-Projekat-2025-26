package org.unibl.etf.dev.sobotmilan;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.unibl.etf.App.App;

import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;


public class Main {
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());

        App app = new App();
        app.displayEntryPoint();
    }
}