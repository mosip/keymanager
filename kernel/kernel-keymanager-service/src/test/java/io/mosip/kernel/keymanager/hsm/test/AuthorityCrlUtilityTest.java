package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.Set;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import io.mosip.kernel.keymanager.hsm.util.AuthorityCertificateUtility;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCrlUtility;
import io.mosip.kernel.keymanager.hsm.util.AuthorityCrlUtility.RevokedEntry;
import io.mosip.kernel.keymanagerservice.dto.AuthorityCertificateParameters.Role;

public class AuthorityCrlUtilityTest {

	private KeyPair rootKeys;
	private X509Certificate root;
	private X509Certificate ds;

	@BeforeClass
	public static void registerProvider() {
		if (Security.getProvider("BC") == null) {
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	@Before
	public void setUp() throws Exception {
		rootKeys = AuthorityCertificateUtilityTest.ec("secp256r1");
		root = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), null,
				rootKeys.getPublic(), AuthorityCertificateUtilityTest.params(Role.IACA_ROOT, 3000), "BC");
		ds = AuthorityCertificateUtility.generateAuthorityX509Certificate(rootKeys.getPrivate(), root,
				AuthorityCertificateUtilityTest.ec("secp256r1").getPublic(),
				AuthorityCertificateUtilityTest.params(Role.DOCUMENT_SIGNER, 300), "BC");
	}

	private X509CRL crl(long number, RevokedEntry... entries) {
		Date now = new Date();
		return AuthorityCrlUtility.generateCrl(rootKeys.getPrivate(), root, Arrays.asList(entries), now,
				new Date(now.getTime() + 7L * 86400000L), number, "BC");
	}

	@Test
	public void crlHasIssuerNumberExtensionsAndEntries() throws Exception {
		X509CRL crl = crl(7, new RevokedEntry(ds.getSerialNumber(), new Date(), 1),
				new RevokedEntry(BigInteger.valueOf(12345), new Date(), 0));
		crl.verify(root.getPublicKey());
		assertEquals(2, crl.getVersion());
		assertTrue(crl.getSigAlgName().toUpperCase().contains("ECDSA"));
		assertTrue(crl.isRevoked(ds));
		assertEquals(2, crl.getRevokedCertificates().size());
		assertEquals(java.security.cert.CRLReason.KEY_COMPROMISE, crl.getRevokedCertificate(ds).getRevocationReason());
		assertTrue(crl.getNonCriticalExtensionOIDs().contains("2.5.29.20")); // CRL number
		assertTrue(crl.getNonCriticalExtensionOIDs().contains("2.5.29.35")); // authority key identifier
		assertEquals(root.getSubjectX500Principal(), crl.getIssuerX500Principal());
		assertTrue(crl.getNextUpdate().after(crl.getThisUpdate()));
	}

	@Test
	public void emptyCrlIsValid() throws Exception {
		X509CRL crl = crl(1);
		crl.verify(root.getPublicKey());
		assertTrue(crl.getRevokedCertificates() == null || crl.getRevokedCertificates().isEmpty());
	}

	@Test
	public void keyIdentifiersMatchBetweenDocumentSignerAndRoot() {
		assertEquals(AuthorityCrlUtility.getSubjectKeyIdHex(root), AuthorityCrlUtility.getAuthorityKeyIdHex(ds));
		// a self-signed root has no AKI: its own SKI is returned
		assertEquals(AuthorityCrlUtility.getSubjectKeyIdHex(root), AuthorityCrlUtility.getAuthorityKeyIdHex(root));
		assertFalse(AuthorityCrlUtility.getSubjectKeyIdHex(root).equals(AuthorityCrlUtility.getSubjectKeyIdHex(ds)));
	}

	private void validate(X509CRL crl) throws Exception {
		CertificateFactory cf = CertificateFactory.getInstance("X.509");
		CertPath path = cf.generateCertPath(Collections.singletonList(ds));
		PKIXParameters params = new PKIXParameters(Collections.singleton(new TrustAnchor(root, null)));
		params.setRevocationEnabled(true);
		params.addCertStore(CertStore.getInstance("Collection",
				new CollectionCertStoreParameters(Collections.singletonList(crl))));
		// the DS carries the critical mDL document signer EKU, which the default PKIX checks do not know
		params.addCertPathChecker(new PKIXCertPathChecker() {
			@Override
			public void init(boolean forward) {
			}

			@Override
			public boolean isForwardCheckingSupported() {
				return true;
			}

			@Override
			public Set<String> getSupportedExtensions() {
				return Collections.singleton("2.5.29.37");
			}

			@Override
			public void check(java.security.cert.Certificate cert, Collection<String> unresolved) {
				unresolved.remove("2.5.29.37");
			}
		});
		CertPathValidator.getInstance("PKIX").validate(path, params);
	}

	@Test
	public void pathValidationAcceptsAnUnrevokedAndRejectsARevokedDocumentSigner() throws Exception {
		validate(crl(1));
		validate(crl(2, new RevokedEntry(BigInteger.valueOf(99), new Date(), 0)));
		try {
			validate(crl(3, new RevokedEntry(ds.getSerialNumber(), new Date(), 1)));
			fail("revoked document signer must fail path validation");
		} catch (CertPathValidatorException expected) {
			assertEquals(CertPathValidatorException.BasicReason.REVOKED, expected.getReason());
		}
	}
}
