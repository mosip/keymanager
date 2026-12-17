package io.mosip.kernel.keymanager.hsm.util;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CRL;
import java.security.cert.CertPath;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateFactorySpi;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Security provider offering only <code>CertificateFactory.X.509</code>.
 *
 * <p>The JDK's default X.509 parser (SUN) cannot read certificates whose public key carries explicit EC
 * parameters instead of a named curve OID (typical for ICAO / ePassport DS and CSCA certificates). It fails with
 * "Only named ECParameters supported". SunPKCS11's KeyStore parses certificates with the default factory
 * internally, so such a certificate can neither be stored in nor loaded from an HSM, and one that was stored makes
 * the whole token fail to load.</p>
 *
 * <p>This factory first delegates to SUN, so behaviour is unchanged for every certificate SUN accepts, and only
 * falls back to BouncyCastle when SUN rejects the data. Registered ahead of SUN, it also covers the lookups made
 * inside SunPKCS11. It does not change any other algorithm lookup in the JVM.</p>
 */
public final class FallbackX509CertificateProvider extends Provider {

    private static final long serialVersionUID = 1L;

    public static final String PROVIDER_NAME = "MosipX509Fallback";
    private static final String X509 = "X.509";

    public FallbackX509CertificateProvider() {
        super(PROVIDER_NAME, "1.0", "X.509 CertificateFactory with BouncyCastle fallback for explicit EC parameters");
        putService(new Service(this, "CertificateFactory", X509, FallbackFactory.class.getName(), null, null));
    }

    /**
     * Registers the provider as the first one in the JVM. Safe to call repeatedly.
     */
    public static synchronized void register() {
        if (Security.getProvider(PROVIDER_NAME) == null) {
            Security.insertProviderAt(new FallbackX509CertificateProvider(), 1);
        }
    }

    public static final class FallbackFactory extends CertificateFactorySpi {

        private static final BouncyCastleProvider BC = new BouncyCastleProvider();

        private final CertificateFactory sun;
        private final CertificateFactory bc;

        public FallbackFactory() throws CertificateException {
            try {
                this.sun = CertificateFactory.getInstance(X509, "SUN");
            } catch (java.security.NoSuchProviderException e) {
                throw new CertificateException(e);
            }
            this.bc = CertificateFactory.getInstance(X509, BC);
        }

        @Override
        public Certificate engineGenerateCertificate(InputStream inStream) throws CertificateException {
            byte[] data = readFully(inStream);
            try {
                return sun.generateCertificate(new ByteArrayInputStream(data));
            } catch (CertificateException sunEx) {
                try {
                    return bc.generateCertificate(new ByteArrayInputStream(data));
                } catch (CertificateException bcEx) {
                    sunEx.addSuppressed(bcEx);
                    throw sunEx;
                }
            }
        }

        @Override
        public Collection<? extends Certificate> engineGenerateCertificates(InputStream inStream)
                throws CertificateException {
            byte[] data = readFully(inStream);
            try {
                return sun.generateCertificates(new ByteArrayInputStream(data));
            } catch (CertificateException sunEx) {
                try {
                    return bc.generateCertificates(new ByteArrayInputStream(data));
                } catch (CertificateException bcEx) {
                    sunEx.addSuppressed(bcEx);
                    throw sunEx;
                }
            }
        }

        @Override
        public CRL engineGenerateCRL(InputStream inStream) throws java.security.cert.CRLException {
            return sun.generateCRL(inStream);
        }

        @Override
        public Collection<? extends CRL> engineGenerateCRLs(InputStream inStream)
                throws java.security.cert.CRLException {
            return sun.generateCRLs(inStream);
        }

        @Override
        public CertPath engineGenerateCertPath(InputStream inStream) throws CertificateException {
            return sun.generateCertPath(inStream);
        }

        @Override
        public CertPath engineGenerateCertPath(InputStream inStream, String encoding) throws CertificateException {
            return sun.generateCertPath(inStream, encoding);
        }

        @Override
        public CertPath engineGenerateCertPath(List<? extends Certificate> certificates)
                throws CertificateException {
            return sun.generateCertPath(certificates);
        }

        @Override
        public Iterator<String> engineGetCertPathEncodings() {
            return sun.getCertPathEncodings();
        }

        private static byte[] readFully(InputStream in) throws CertificateException {
            try {
                return in.readAllBytes();
            } catch (IOException e) {
                throw new CertificateException("Unable to read certificate data", e);
            }
        }
    }
}
