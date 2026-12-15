/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.openssl.panama;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.TesterSupport;

/*
 * The OpenSSL FFM implementation must not start if the configured certificate revocation list(s) cannot be loaded.
 * Previously the error was only logged and the connector started without the CRL(s) that had been configured.
 *
 * The FFM classes are only compiled with Java 22 or later so they are referenced by name only.
 */
public class TestOpenSSLContextCrl extends TomcatBaseTest {

    private static final String SSL_IMPLEMENTATION_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";
    private static final String OPENSSL_CONTEXT_CLASS_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLContext";


    /*
     * The file exists (so it passes the checks made before OpenSSL is called) but OpenSSL can't load a CRL from it.
     */
    @Test
    public void testCrlFileThatCannotBeLoadedPreventsStart() throws Exception {
        File crlFile = new File(getTemporaryDirectory(), "not-a-crl.pem");
        try (OutputStream os = new FileOutputStream(crlFile)) {
            os.write("This file does not contain a certificate revocation list\n".getBytes(StandardCharsets.US_ASCII));
        }
        addDeleteOnTearDown(crlFile);

        SSLHostConfig sslHostConfig = configureTls();
        sslHostConfig.setCertificateRevocationListFile(crlFile.getAbsolutePath());

        doTestStartFails();
    }


    /*
     * An empty CRL path is passed to OpenSSL as is and OpenSSL rejects it.
     */
    @Test
    public void testCrlPathThatCannotBeLoadedPreventsStart() throws Exception {
        SSLHostConfig sslHostConfig = configureTls();
        sslHostConfig.setCertificateRevocationListPath("");

        doTestStartFails();
    }


    /*
     * Control. A CRL that can be loaded must not prevent the connector from starting.
     */
    @Test
    public void testValidCrlFileStarts() throws Exception {
        SSLHostConfig sslHostConfig = configureTls();
        sslHostConfig.setCertificateRevocationListFile(new File(TesterSupport.EMPTY_CRL).getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
    }


    private void doTestStartFails() {
        try {
            getTomcatInstance().start();
            Assert.fail("The connector started even though the CRL could not be loaded");
        } catch (LifecycleException e) {
            // The failure must be the CRL that could not be loaded, not something else
            Throwable t = e;
            while (t != null) {
                if (t instanceof IllegalArgumentException && t.getStackTrace().length > 0 &&
                        OPENSSL_CONTEXT_CLASS_NAME.equals(t.getStackTrace()[0].getClassName())) {
                    return;
                }
                t = t.getCause();
            }
            throw new AssertionError("Start failed for a reason other than the CRL that could not be loaded", e);
        }
    }


    /*
     * The CRL is only loaded by OpenSSL when the server certificate is configured using PEM files and OpenSSL (rather
     * than JSSE) is used for trust.
     */
    private SSLHostConfig configureTls() {
        Tomcat tomcat = getTomcatInstance();
        // Skips the test if the connector is APR or if the FFM OpenSSL implementation is not available
        TesterSupport.configureSSLImplementation(tomcat, SSL_IMPLEMENTATION_NAME, true);

        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate =
                new SSLHostConfigCertificate(sslHostConfig, SSLHostConfigCertificate.Type.UNDEFINED);
        certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_RSA_CERT_PEM).getAbsolutePath());
        certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_RSA_KEY_PEM).getAbsolutePath());
        sslHostConfig.addCertificate(certificate);
        sslHostConfig.setCaCertificateFile(new File(TesterSupport.CA_CERT_PEM).getAbsolutePath());
        sslHostConfig.setCertificateVerification("optional");
        connector.addSslHostConfig(sslHostConfig);

        return sslHostConfig;
    }
}
